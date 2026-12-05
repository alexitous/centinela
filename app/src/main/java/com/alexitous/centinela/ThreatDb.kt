package com.alexitous.centinela

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.text.Normalizer

/**
 * Base de datos de amenazas (se empaqueta en el APK y se actualiza a diario desde el repositorio):
 *  - ioc.json      familias de stalkerware/watchware: paquetes, certificados (SHA-1) y dominios C2
 *  - hashes.bin    SHA-256 (16 primeros bytes) de APKs maliciosos conocidos + índice de nombre
 *  - domains.bin   FNV-1a 64 de dominios de phishing/malware, ordenados
 *  - brands.json   apps oficiales conocidas: paquete -> certificados SHA-256 legítimos (assetlinks.json)
 */
object ThreatDb {
    class Ioc(val name: String, val type: String) { val stalker get() = type != "watchware" }
    class Brand(val name: String, val names: Set<String>, val domains: Set<String>, val pkgs: Map<String, Set<String>>, val keyword: String?) {
        val certs: Set<String> by lazy { pkgs.values.flatten().toSet() }
    }

    const val BASE_URL = "https://github.com/alexitous/centinela/releases/download/db/"
    private val FILES = listOf("ioc.json", "brands.json", "hashes.bin", "hashnames.json", "domains.bin", "meta.json")
    private val GENERIC = setOf("orange", "marca", "signal", "claude", "brave", "opera", "phantom", "medium", "steam", "google",
        "amazon", "samsung", "yahoo", "adobe", "canva", "notion", "slack", "github", "chase", "teams", "office", "ledger", "kraken",
        "trust", "garmin", "tesla", "indeed", "quora", "kayak", "proton", "skype", "badoo", "bumble", "strava", "shazam", "deezer",
        "reddit", "twitch", "tumblr", "fitbit", "tinder", "microsoft", "youtube", "discord", "threads", "messenger", "twitter", "xbox",
        "roblox", "viber", "wise", "citi", "bolt", "lime", "line", "zoom", "shop", "digi", "zara", "waze", "omio", "etsy", "uber", "ikea", "klarna", "venmo", "monzo", "lloyds", "starling", "decathlon", "trainline", "expedia", "trivago", "goodreads")

    @Volatile private var loaded = false
    var meta = JSONObject(); private set
    private var pkgIoc = HashMap<String, Ioc>()
    private var certIoc = HashMap<String, Ioc>()
    private var c2 = HashMap<String, String>()
    private var hashes = ByteArray(0)
    private var hashNames: List<String> = emptyList()
    private var domains = LongArray(0)
    var brands: List<Brand> = emptyList(); private set
    private var brandByPkg = HashMap<String, Brand>()
    private var brandByName = HashMap<String, Brand>()
    private var brandKeywords = HashMap<String, Brand>()
    private var brandDomains = HashSet<String>()

    val version: Int get() = meta.optInt("version")

    fun norm(s: String): String = Normalizer.normalize(s.lowercase(), Normalizer.Form.NFD)
        .replace(Regex("\\p{M}+"), "").replace(Regex("[^a-z0-9+@]+"), " ").trim()

    @Synchronized
    fun ensure(ctx: Context) {
        if (loaded) return
        try { load(ctx, File(ctx.filesDir, "db").takeIf { File(it, "meta.json").exists() }) }
        catch (_: Exception) { try { load(ctx, null) } catch (_: Exception) {} }
        // la base empaquetada puede ser más nueva que una descargada antes de actualizar la app
        try {
            val bundled = JSONObject(String(ctx.assets.open("db/meta.json").use { it.readBytes() })).optInt("version")
            if (bundled > version) { File(ctx.filesDir, "db").deleteRecursively(); load(ctx, null) }
        } catch (_: Exception) {}
        loaded = true
    }

    /** Solo para pruebas: carga la base desde una carpeta. */
    fun loadDir(dir: File) { load(null, dir); loaded = true }

    private fun load(ctx: Context?, dir: File?) {
        fun bytes(n: String): ByteArray = if (dir != null) File(dir, n).readBytes() else ctx!!.assets.open("db/$n").use { it.readBytes() }
        val m = JSONObject(String(bytes("meta.json")))
        val pk = HashMap<String, Ioc>(); val ce = HashMap<String, Ioc>(); val cc = HashMap<String, String>()
        val apps = JSONObject(String(bytes("ioc.json"))).getJSONArray("apps")
        for (i in 0 until apps.length()) {
            val a = apps.getJSONObject(i)
            val ioc = Ioc(a.getString("n"), a.optString("t", "stalkerware"))
            a.optJSONArray("p")?.let { for (j in 0 until it.length()) pk[it.getString(j)] = ioc }
            a.optJSONArray("c")?.let { for (j in 0 until it.length()) ce[it.getString(j).lowercase()] = ioc }
            if (ioc.stalker) a.optJSONArray("d")?.let { for (j in 0 until it.length()) cc[it.getString(j)] = ioc.name }
        }
        val hb = bytes("hashes.bin")
        val hn = JSONArray(String(bytes("hashnames.json"))).let { arr -> List(arr.length()) { arr.getString(it) } }
        val db = bytes("domains.bin")
        require(db.size % 8 == 0 && hb.size % 18 == 0)
        val dl = LongArray(db.size / 8).also { ByteBuffer.wrap(db).asLongBuffer().get(it) }
        val bl = ArrayList<Brand>(); val bp = HashMap<String, Brand>(); val bn = HashMap<String, Brand>()
        val bk = HashMap<String, Brand>(); val bd = HashSet<String>()
        val ba = JSONArray(String(bytes("brands.json")))
        for (i in 0 until ba.length()) {
            val o = ba.getJSONObject(i)
            val name = o.getString("n")
            val names = HashSet<String>().apply { add(norm(name)); o.optJSONArray("a")?.let { for (j in 0 until it.length()) add(norm(it.getString(j))) } }
            val doms = HashSet<String>().apply { o.optJSONArray("d")?.let { for (j in 0 until it.length()) add(it.getString(j)) } }
            val pkgs = HashMap<String, Set<String>>()
            o.optJSONObject("p")?.let { p -> p.keys().forEach { k -> val a = p.getJSONArray(k); pkgs[k] = (0 until a.length()).map { a.getString(it) }.toSet() } }
            val kw = norm(name).replace(" ", "").takeIf { it.length >= 4 && it !in GENERIC && it.all { c -> c.isLetterOrDigit() } }
            val b = Brand(name, names, doms, pkgs, kw)
            bl += b; bd += doms
            pkgs.keys.forEach { if (it !in bp) bp[it] = b }
            names.forEach { if (it.length >= 3 && it !in bn) bn[it] = b }
            if (kw != null) bk[kw] = b
        }
        meta = m; pkgIoc = pk; certIoc = ce; c2 = cc; hashes = hb; hashNames = hn; domains = dl
        brands = bl; brandByPkg = bp; brandByName = bn; brandKeywords = bk; brandDomains = bd
    }

    // ------------------------------------------------------------ consultas

    fun iocForPackage(pkg: String): Ioc? = pkgIoc[pkg]
    fun iocForCert(sha1: String): Ioc? = certIoc[sha1.lowercase()]

    /** Nombre de la amenaza si el SHA-256 está en la base de malware conocido. */
    fun lookupHash(sha256: String?): String? {
        if (sha256 == null || sha256.length != 64 || hashes.isEmpty()) return null
        val key = ByteArray(16) { sha256.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        var lo = 0; var hi = hashes.size / 18 - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            var cmp = 0
            for (i in 0 until 16) {
                cmp = (hashes[mid * 18 + i].toInt() and 0xff) - (key[i].toInt() and 0xff)
                if (cmp != 0) break
            }
            if (cmp == 0) {
                val idx = ((hashes[mid * 18 + 16].toInt() and 0xff) shl 8) or (hashes[mid * 18 + 17].toInt() and 0xff)
                return hashNames.getOrNull(idx) ?: "Malware conocido"
            }
            if (cmp < 0) lo = mid + 1 else hi = mid - 1
        }
        return null
    }

    private fun fnv(s: String): Long {
        var h = -0x340d631b7bdddcdbL // 0xcbf29ce484222325
        for (ch in s) { h = h xor (ch.code and 0xff).toLong(); h *= 0x100000001b3L }
        return h
    }

    /** ¿El host (o alguno de sus dominios padre) está en la lista negra? */
    fun domainBlocked(host: String): Boolean {
        var h = host.lowercase().trimEnd('.')
        while (h.count { it == '.' } >= 1) {
            if (java.util.Arrays.binarySearch(domains, fnv(h)) >= 0) return true
            h = h.substringAfter('.')
        }
        return false
    }

    /** Familia de stalkerware si el host es uno de sus servidores. */
    fun c2Family(host: String): String? {
        var h = host.lowercase().trimEnd('.')
        while (h.count { it == '.' } >= 1) { c2[h]?.let { return it }; h = h.substringAfter('.') }
        return null
    }

    fun brandOfPackage(pkg: String): Brand? = brandByPkg[pkg]

    private val SUFFIX = setOf("update", "updater", "actualizacion", "actualizar", "security", "seguridad", "secure", "seguro", "pro", "plus",
        "gold", "premium", "lite", "mod", "new", "nuevo", "app", "mobile", "movil", "online", "verify", "verificacion", "verificar",
        "support", "soporte", "wallet", "pay", "banking", "banca", "es", "espana", "2", "2024", "2025", "2026", "2027", "official", "oficial", "+")

    /** Marca cuyo nombre usa esta etiqueta («WhatsApp», «BBVA Seguridad», «Netflix Premium»…). */
    fun brandOfLabel(label: String): Brand? {
        val n = norm(label)
        if (n.length < 3) return null
        brandByName[n]?.let { return it }
        val words = n.split(' ')
        for (k in words.size - 1 downTo 1) {
            val b = brandByName[words.take(k).joinToString(" ")] ?: continue
            if (words.take(k).joinToString(" ").length >= 4 && words.drop(k).all { it in SUFFIX }) return b
        }
        return null
    }

    fun registrable(host: String): String {
        val p = host.lowercase().trimEnd('.').split('.')
        if (p.size >= 3 && p.last().length == 2 && p[p.size - 2] in setOf("co", "com", "org", "net", "gob", "gov", "edu", "ac")) return p.takeLast(3).joinToString(".")
        return p.takeLast(2).joinToString(".")
    }

    /** Marca conocida que el host imita sin pertenecerle (p. ej. «bbva-seguridad.top»). */
    fun impersonatedBrand(host: String): Brand? {
        val reg = registrable(host)
        if (reg in brandDomains) return null
        val sld = reg.substringBefore('.')
        val tokens = host.lowercase().split('.', '-', '_')
        for ((kw, b) in brandKeywords) {
            if (sld == kw) continue // bbva.pt, netflix.org… dominio propio en otro TLD: no se juzga
            if (tokens.any { it == kw || (kw.length >= 7 && it.contains(kw)) }) return b
        }
        return null
    }

    // ------------------------------------------------------------ actualización

    /** Descarga la base si hay una versión más nueva. Devuelve un mensaje para el registro. */
    fun update(ctx: Context, force: Boolean = false): String {
        ensure(ctx)
        return try {
            val (code, body) = http(BASE_URL + "meta.json")
            if (code != 200) return "No se pudo comprobar la base de amenazas (HTTP $code)"
            val remote = JSONObject(String(body)).optInt("version")
            Prefs.set(ctx, "db_checked", System.currentTimeMillis())
            if (remote <= version && !force) return "Base de amenazas al día (${meta.optString("generated")})"
            val tmp = File(ctx.filesDir, "db_new").apply { deleteRecursively(); mkdirs() }
            for (f in FILES) {
                val (c, b) = http(BASE_URL + f, timeout = 60000)
                if (c != 200 || b.isEmpty()) return "Descarga incompleta de la base ($f: HTTP $c)"
                File(tmp, f).writeBytes(b)
            }
            synchronized(this) {
                val old = meta
                try { load(ctx, tmp) } catch (e: Exception) { meta = old; tmp.deleteRecursively(); try { loaded = false; ensure(ctx) } catch (_: Exception) {}; return "Base descargada no válida: ${e.message}" }
                if (domains.size < 50000 || brands.size < 20) { tmp.deleteRecursively(); loaded = false; ensure(ctx); return "Base descargada incompleta, se conserva la anterior" }
                val dir = File(ctx.filesDir, "db"); dir.deleteRecursively(); tmp.renameTo(dir)
            }
            "Base de amenazas actualizada: ${summary()}"
        } catch (e: Exception) { "No se pudo actualizar la base de amenazas: ${e.message}" }
    }

    fun summary(): String = "${meta.optInt("families")} familias de stalkerware, ${meta.optInt("hashes")} hashes, " +
        "${"%,d".format(meta.optInt("domains"))} dominios maliciosos, ${meta.optInt("brandPackages")} apps oficiales verificables (${meta.optString("generated")})"
}
