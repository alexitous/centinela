package com.alexitous.centinela

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object Prefs {
    fun get(ctx: Context) = ctx.getSharedPreferences("centinela", Context.MODE_PRIVATE)
    fun vtKey(ctx: Context): String = get(ctx).getString("vt_key", "") ?: ""
    fun bool(ctx: Context, k: String, def: Boolean = false) = get(ctx).getBoolean(k, def)
    fun set(ctx: Context, k: String, v: Boolean) = get(ctx).edit().putBoolean(k, v).apply()
    fun long(ctx: Context, k: String) = get(ctx).getLong(k, 0L)
    fun set(ctx: Context, k: String, v: Long) = get(ctx).edit().putLong(k, v).apply()
    fun monitor(ctx: Context) = bool(ctx, "monitor")
    fun webShield(ctx: Context) = bool(ctx, "web_shield")
    fun strSet(ctx: Context, k: String): Set<String> = HashSet(get(ctx).getStringSet(k, emptySet()) ?: emptySet())
    fun setAdd(ctx: Context, k: String, v: String) { get(ctx).edit().putStringSet(k, strSet(ctx, k) + v).apply() }
    fun setRemove(ctx: Context, k: String, v: String) { get(ctx).edit().putStringSet(k, strSet(ctx, k) - v).apply() }
    /** Apps que el usuario ha marcado como de confianza. */
    fun trusted(ctx: Context) = strSet(ctx, "trusted")
    /** Dominios que el usuario ha permitido aunque estén en la lista negra. */
    fun allowedDomains(ctx: Context) = strSet(ctx, "allowed_domains")
}

object EventLog {
    private const val MAX = 500
    @Synchronized
    fun add(ctx: Context, msg: String) {
        try {
            val f = File(ctx.filesDir, "eventos.txt")
            val ts = SimpleDateFormat("dd/MM HH:mm:ss", Locale.getDefault()).format(Date())
            val lines = (if (f.exists()) f.readLines() else emptyList()) + "$ts  $msg"
            f.writeText(lines.takeLast(MAX).joinToString("\n"))
        } catch (_: Exception) {}
    }
    @Synchronized
    fun read(ctx: Context): List<String> {
        val f = File(ctx.filesDir, "eventos.txt")
        return if (f.exists()) f.readLines().reversed() else emptyList()
    }
    @Synchronized
    fun clear(ctx: Context) { File(ctx.filesDir, "eventos.txt").delete() }
}

/** Pequeño almacén JSON en disco (resultados, historial, cachés). */
object Store {
    @Synchronized
    fun read(ctx: Context, name: String): String? = try {
        File(ctx.filesDir, name).takeIf { it.exists() }?.readText()
    } catch (_: Exception) { null }

    @Synchronized
    fun write(ctx: Context, name: String, text: String) {
        try {
            val tmp = File(ctx.filesDir, "$name.tmp")
            tmp.writeText(text)
            tmp.renameTo(File(ctx.filesDir, name))
        } catch (_: Exception) {}
    }

    fun obj(ctx: Context, name: String): JSONObject = try { JSONObject(read(ctx, name) ?: "{}") } catch (_: Exception) { JSONObject() }
    fun arr(ctx: Context, name: String): JSONArray = try { JSONArray(read(ctx, name) ?: "[]") } catch (_: Exception) { JSONArray() }
}

fun http(url: String, headers: Map<String, String> = emptyMap(), timeout: Int = 20000): Pair<Int, ByteArray> {
    val c = URL(url).openConnection() as HttpURLConnection
    try {
        headers.forEach { (k, v) -> c.setRequestProperty(k, v) }
        c.connectTimeout = timeout; c.readTimeout = timeout
        c.instanceFollowRedirects = true
        val code = c.responseCode
        val body = (if (code in 200..299) c.inputStream else c.errorStream)?.use { it.readBytes() } ?: ByteArray(0)
        return Pair(code, body)
    } finally { c.disconnect() }
}

/** VirusTotal v3 (clave gratuita: 4 consultas/min, 500/día). Solo se envía el SHA-256, con caché local. */
object VirusTotal {
    data class Result(val malicious: Int, val suspicious: Int, val total: Int, val name: String?, val known: Boolean) {
        fun text(): String = when {
            !known -> "VirusTotal: archivo desconocido (nadie lo ha analizado antes)"
            else -> "VirusTotal: $malicious/$total motores la detectan" + (name?.takeIf { it.isNotBlank() }?.let { " ($it)" } ?: "")
        }
    }
    private const val FILE = "vt_cache.json"
    private const val DAY = 24L * 3600 * 1000

    fun cached(ctx: Context, sha256: String): Result? {
        val o = Store.obj(ctx, FILE).optJSONObject(sha256) ?: return null
        val known = o.optBoolean("k")
        val age = System.currentTimeMillis() - o.optLong("ts")
        if (age > (if (known) 7 * DAY else DAY)) return null
        return Result(o.optInt("m"), o.optInt("s"), o.optInt("t"), o.optString("n").takeIf { it.isNotBlank() }, known)
    }

    private fun remember(ctx: Context, sha256: String, r: Result) {
        val all = Store.obj(ctx, FILE)
        all.put(sha256, JSONObject().put("m", r.malicious).put("s", r.suspicious).put("t", r.total).put("n", r.name ?: "").put("k", r.known).put("ts", System.currentTimeMillis()))
        if (all.length() > 3000) { val ks = all.keys(); var n = 0; while (ks.hasNext() && n++ < 500) { ks.next(); ks.remove() } }
        Store.write(ctx, FILE, all.toString())
    }

    /** Devuelve null si hay error de red o de cuota. */
    fun lookup(ctx: Context, key: String, sha256: String): Result? = try {
        val (code, body) = http("https://www.virustotal.com/api/v3/files/$sha256", mapOf("x-apikey" to key))
        when (code) {
            404 -> Result(0, 0, 0, null, false).also { remember(ctx, sha256, it) }
            200 -> {
                val a = JSONObject(String(body)).getJSONObject("data").getJSONObject("attributes")
                val s = a.getJSONObject("last_analysis_stats")
                val total = s.optInt("malicious") + s.optInt("suspicious") + s.optInt("undetected") + s.optInt("harmless")
                val name = a.optJSONObject("popular_threat_classification")?.optString("suggested_threat_label")
                Result(s.optInt("malicious"), s.optInt("suspicious"), total, name, true).also { remember(ctx, sha256, it) }
            }
            else -> null
        }
    } catch (_: Exception) { null }
}
