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
 *  - c2.bin        FNV-1a 64 de servidores de control de malware Android + índice de familia
 *  - rules.json    reglas de detección sobre el código, certificados públicos, apps objetivo de troyanos
 *                  bancarios, rastreadores (Exodus Privacy) y nombres de familia
 */
object ThreatDb {
    class Ioc(val name: String, val type: String) {
        val stalker get() = type != "watchware"
        val kind get() = if (type == "spyware") "Programa espía" else "Stalkerware"
    }
    /** Regla sobre el código de un APK. sev 3 = amenaza confirmada, 2 = riesgo alto, 1 = indicio. */
    class Rule(val id: String, val name: String?, val sev: Int, val pts: Int, val all: List<String>, val any: List<String>, val min: Int,
               val libs: List<String>, val need: Set<String>, val text: String)
    class Tracker(val name: String, val cat: String, val sigs: List<String>)
    /** Servidor de control conocido: familia y tipo («troyano bancario», «stalkerware»…). */
    class C2(val name: String, val type: String, val label: String) {
        /** Las webs que reparten apps falsas no implican que el móvil esté infectado. */
        val infection get() = type != "phish"
    }
    class Brand(val name: String, val names: Set<String>, val domains: Set<String>, val pkgs: Map<String, Set<String>>, val keyword: String?) {
        val certs: Set<String> by lazy { pkgs.values.flatten().toSet() }
    }

    const val BASE_URL = "https://github.com/alexitous/centinela/releases/download/db/"
    private val FILES = listOf("ioc.json", "brands.json", "hashes.bin", "hashnames.json", "domains.bin", "c2.bin", "rules.json", "meta.json")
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
    private var cert256Ioc = HashMap<String, Ioc>()
    private var c2bin = ByteArray(0)
    private var fams: List<Pair<String, String>> = emptyList()
    private var typeLabels: Map<String, String> = emptyMap()
    private var badCerts: Map<String, String> = emptyMap()
    var rules: List<Rule> = emptyList(); private set
    var trackers: List<Tracker> = emptyList(); private set
    /** Marca -> paquetes de sus apps de banca/cripto (lo que buscan suplantar los troyanos bancarios). */
    var targets: List<Pair<String, List<String>>> = emptyList(); private set
    /** Cambia cuando cambian las reglas: invalida la caché del análisis estático. */
    var rulesSig = 0; private set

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
        val pk = HashMap<String, Ioc>(); val ce = HashMap<String, Ioc>(); val cc = HashMap<String, String>(); val c256 = HashMap<String, Ioc>()
        val apps = JSONObject(String(bytes("ioc.json"))).getJSONArray("apps")
        for (i in 0 until apps.length()) {
            val a = apps.getJSONObject(i)
            val ioc = Ioc(a.getString("n"), a.optString("t", "stalkerware"))
            a.optJSONArray("p")?.let { for (j in 0 until it.length()) pk[it.getString(j)] = ioc }
            a.optJSONArray("c")?.let { for (j in 0 until it.length()) ce[it.getString(j).lowercase()] = ioc }
            a.optJSONArray("c256")?.let { for (j in 0 until it.length()) c256[it.getString(j).uppercase()] = ioc }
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
        // ficheros añadidos en la versión 3: si faltan (base antigua) se sigue sin ellos
        var cb = ByteArray(0); var fl: List<Pair<String, String>> = emptyList(); var tl: Map<String, String> = emptyMap(); var bc: Map<String, String> = emptyMap()
        var rl: List<Rule> = emptyList(); var tr: List<Tracker> = emptyList(); var tg: List<Pair<String, List<String>>> = emptyList(); var sig = 0
        try {
            fun strs(a: JSONArray?): List<String> = if (a == null) emptyList() else List(a.length()) { a.getString(it) }
            val ro = JSONObject(String(bytes("rules.json")))
            rl = ro.optJSONArray("rules")?.let { a -> List(a.length()) { i -> a.getJSONObject(i).let { o ->
                val any = strs(o.optJSONArray("any"))
                Rule(o.getString("id"), o.optString("name").ifBlank { null }, o.optInt("sev", 1), o.optInt("pts", 10), strs(o.optJSONArray("all")), any,
                    o.optInt("min", 1), strs(o.optJSONArray("libs")), strs(o.optJSONArray("need")).toSet(), o.optString("text")) } } } ?: emptyList()
            bc = HashMap<String, String>().apply { ro.optJSONArray("certs")?.let { a -> for (i in 0 until a.length()) a.getJSONObject(i).let { put(it.getString("sha1").lowercase(), it.getString("name")) } } }
            tg = ro.optJSONObject("targets")?.let { t -> t.keys().asSequence().map { k -> Pair(k, strs(t.getJSONArray(k))) }.toList() } ?: emptyList()
            tr = ro.optJSONArray("trackers")?.let { a -> List(a.length()) { i -> a.getJSONArray(i).let { Tracker(it.getString(0), it.getString(1), strs(it.getJSONArray(2))) } } } ?: emptyList()
            fl = ro.optJSONArray("fam")?.let { a -> List(a.length()) { i -> a.getJSONArray(i).let { Pair(it.getString(0), it.getString(1)) } } } ?: emptyList()
            tl = HashMap<String, String>().apply { ro.optJSONObject("types")?.let { t -> t.keys().forEach { k -> put(k, t.getString(k)) } } }
            sig = (ro.optJSONArray("rules").toString() + ro.optJSONObject("targets") + ro.optJSONArray("trackers")).hashCode()
            cb = bytes("c2.bin").also { require(it.size % 10 == 0) }
        } catch (_: Exception) {}
        meta = m; pkgIoc = pk; certIoc = ce; c2 = cc; hashes = hb; hashNames = hn; domains = dl
        brands = bl; brandByPkg = bp; brandByName = bn; brandKeywords = bk; brandDomains = bd
        cert256Ioc = c256; c2bin = cb; fams = fl; typeLabels = tl; badCerts = bc; rules = rl; trackers = tr; targets = tg; rulesSig = sig
    }

    // ------------------------------------------------------------ consultas

    fun iocForPackage(pkg: String): Ioc? = pkgIoc[pkg]
    fun iocForCert(sha1: String): Ioc? = certIoc[sha1.lowercase()]
    fun iocForCert256(sha256: String): Ioc? = cert256Ioc[sha256.uppercase()]
    /** Nombre de la clave si el certificado (SHA-1) es una clave pública que cualquiera puede usar. */
    fun publicKeyName(sha1: String): String? = badCerts[sha1.lowercase()]
    fun typeLabel(type: String): String = typeLabels[type] ?: "malware"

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

    /** Familia de malware si el host (o un dominio padre) es uno de sus servidores de control. */
    fun c2Info(host: String): C2? {
        var h = host.lowercase().trimEnd('.')
        val n = c2bin.size / 10
        val bb = if (n > 0) ByteBuffer.wrap(c2bin) else null
        while (h.count { it == '.' } >= 1) {
            c2[h]?.let { return C2(it, "stalker", "stalkerware") }
            if (bb != null) {
                val key = fnv(h); var lo = 0; var hi = n - 1
                while (lo <= hi) {
                    val mid = (lo + hi) ushr 1
                    val v = bb.getLong(mid * 10)
                    if (v == key) {
                        val f = fams.getOrNull(bb.getShort(mid * 10 + 8).toInt() and 0xffff) ?: return C2("malware Android", "malware", "malware")
                        return C2(f.first, f.second, typeLabel(f.second))
                    }
                    if (v < key) lo = mid + 1 else hi = mid - 1
                }
            }
            h = h.substringAfter('.')
        }
        return null
    }

    fun c2Family(host: String): String? = c2Info(host)?.name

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

    fun summary(): String = "${meta.optInt("families")} familias de stalkerware y spyware, ${"%,d".format(meta.optInt("hashes"))} hashes, " +
        "${"%,d".format(meta.optInt("domains"))} dominios de phishing/malware, ${"%,d".format(c2bin.size / 10)} servidores de control de ${fams.size} familias de malware, " +
        "${rules.size} reglas de código, ${trackers.size} rastreadores, ${meta.optInt("brandPackages")} apps oficiales verificables (${meta.optString("generated")})"
}
