package com.alexitous.centinela

import android.content.Context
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
    fun monitor(ctx: Context): Boolean = get(ctx).getBoolean("monitor", false)
}

object EventLog {
    private const val MAX = 400
    @Synchronized
    fun add(ctx: Context, msg: String) {
        val f = File(ctx.filesDir, "eventos.txt")
        val ts = SimpleDateFormat("dd/MM HH:mm:ss", Locale.getDefault()).format(Date())
        val lines = (if (f.exists()) f.readLines() else emptyList()) + "$ts  $msg"
        f.writeText(lines.takeLast(MAX).joinToString("\n"))
    }
    fun read(ctx: Context): List<String> {
        val f = File(ctx.filesDir, "eventos.txt")
        return if (f.exists()) f.readLines().reversed() else emptyList()
    }
    fun clear(ctx: Context) { File(ctx.filesDir, "eventos.txt").delete() }
}

/** VirusTotal v3 hash lookup (free key: 4 requests/min). Returns null on network error. */
object VirusTotal {
    data class Result(val malicious: Int, val suspicious: Int, val total: Int, val name: String?, val known: Boolean)

    fun lookup(key: String, sha256: String): Result? = try {
        val c = URL("https://www.virustotal.com/api/v3/files/$sha256").openConnection() as HttpURLConnection
        c.setRequestProperty("x-apikey", key)
        c.connectTimeout = 15000; c.readTimeout = 20000
        when (c.responseCode) {
            404 -> Result(0, 0, 0, null, false)
            200 -> {
                val a = JSONObject(c.inputStream.bufferedReader().readText()).getJSONObject("data").getJSONObject("attributes")
                val s = a.getJSONObject("last_analysis_stats")
                val total = s.optInt("malicious") + s.optInt("suspicious") + s.optInt("undetected") + s.optInt("harmless")
                val name = a.optJSONObject("popular_threat_classification")?.optString("suggested_threat_label")
                Result(s.optInt("malicious"), s.optInt("suspicious"), total, name, true)
            }
            else -> null
        }
    } catch (_: Exception) { null }
}
