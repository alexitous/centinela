package com.alexitous.centinela

import java.io.InputStream
import java.io.RandomAccessFile
import java.util.zip.ZipFile

/** Resultado del análisis estático de un APK. */
class StaticResult(
    val flags: Set<String>, val embedded: List<String>, val packer: String?, val rat: String?,
    /** Reglas de la base de amenazas cuyas condiciones de código se cumplen. */
    val rules: Set<String> = emptySet(),
    /** Rastreadores publicitarios/analítica encontrados (nombres). */
    val trackers: List<String> = emptyList(),
    /** Marcas de banca/cripto cuyas apps aparecen citadas en el código. */
    val targets: List<String> = emptyList(),
    /** Truco en la estructura del ZIP para burlar analizadores, si lo hay. */
    val zip: String? = null,
)

/** Autómata Aho-Corasick sobre bytes con alfabeto reducido (solo los bytes que aparecen en algún patrón). */
class Automaton(patterns: List<String>) {
    private val cls = IntArray(256)
    private val k: Int
    private val g: IntArray
    private val out: Array<IntArray?>
    val size = patterns.size

    init {
        var kk = 1
        for (p in patterns) for (ch in p) { val c = ch.code and 0xff; if (cls[c] == 0) cls[c] = kk++ }
        k = kk
        val total = patterns.sumOf { it.length } + 1
        val gg = IntArray(total * k) { -1 }
        val o = arrayOfNulls<IntArray>(total)
        val fail = IntArray(total)
        var n = 1
        patterns.forEachIndexed { pi, p ->
            var s = 0
            for (ch in p) {
                val c = cls[ch.code and 0xff]
                if (gg[s * k + c] == -1) gg[s * k + c] = n++
                s = gg[s * k + c]
            }
            if (s != 0) o[s] = (o[s] ?: IntArray(0)) + pi
        }
        val q = IntArray(n); var qh = 0; var qt = 0
        gg[0] = 0
        for (c in 1 until k) { val t = gg[c]; if (t == -1) gg[c] = 0 else { fail[t] = 0; q[qt++] = t } }
        while (qh < qt) {
            val r = q[qh++]
            gg[r * k] = 0 // un byte que no está en ningún patrón devuelve siempre al inicio
            for (c in 1 until k) {
                val t = gg[r * k + c]
                if (t == -1) gg[r * k + c] = gg[fail[r] * k + c]
                else {
                    fail[t] = gg[fail[r] * k + c]
                    o[fail[t]]?.let { o[t] = (o[t] ?: IntArray(0)) + it }
                    q[qt++] = t
                }
            }
        }
        g = gg.copyOf(n * k); out = o.copyOf(n)
    }

    /** Recorre [n] bytes de [buf] desde el estado [state], marca en [hit] los patrones vistos y devuelve el estado final. */
    fun scan(buf: ByteArray, n: Int, state: Int, hit: BooleanArray): Int {
        var st = state
        for (i in 0 until n) {
            st = g[st * k + cls[buf[i].toInt() and 0xff]]
            val o = out[st]
            if (o != null) for (p in o) hit[p] = true
        }
        return st
    }
}

/** Trucos en la estructura del ZIP con los que el malware («BadPack») impide que las herramientas de análisis abran el APK. */
object ZipCheck {
    private fun u16(b: ByteArray, o: Int) = (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8)
    private fun u32(b: ByteArray, o: Int) = u16(b, o).toLong() or (u16(b, o + 2).toLong() shl 16)

    fun inspect(path: String): String? = try {
        RandomAccessFile(path, "r").use { f ->
            val len = f.length()
            if (len < 22) return null
            val tail = ByteArray(minOf(len, 65557L).toInt())
            f.seek(len - tail.size); f.readFully(tail)
            var e = tail.size - 22
            while (e >= 0 && u32(tail, e) != 0x06054b50L) e--
            if (e < 0) return null
            val count = u16(tail, e + 10); val cdSize = u32(tail, e + 12); val cdOff = u32(tail, e + 16)
            if (count == 0xffff || cdSize <= 0 || cdSize > (64L shl 20) || cdOff + cdSize > len) return null
            val cd = ByteArray(cdSize.toInt())
            f.seek(cdOff); f.readFully(cd)
            val issues = LinkedHashSet<String>()
            var p = 0; var i = 0; var manifests = 0
            val lh = ByteArray(30)
            while (i < count && p + 46 <= cd.size && u32(cd, p) == 0x02014b50L) {
                val flag = u16(cd, p + 8); val method = u16(cd, p + 10)
                val nl = u16(cd, p + 28); val xl = u16(cd, p + 30); val cl = u16(cd, p + 32); val lho = u32(cd, p + 42)
                if (p + 46 + nl > cd.size) break
                val name = String(cd, p + 46, nl, Charsets.ISO_8859_1)
                if (name == "AndroidManifest.xml") manifests++
                if (name == "AndroidManifest.xml" || name == "resources.arsc" || (name.startsWith("classes") && name.endsWith(".dex") && !name.contains('/'))) {
                    if (method != 0 && method != 8) issues += "$name declara un método de compresión que no existe"
                    if ((flag and 1) != 0) issues += "$name está marcado como cifrado"
                    if (lho + 30 <= len) {
                        f.seek(lho); f.readFully(lh)
                        if (u32(lh, 0) == 0x04034b50L && u16(lh, 8) != method) issues += "$name tiene cabeceras que se contradicen"
                    }
                }
                if (name == "classes.dex/" || name == "AndroidManifest.xml/" || name.startsWith("classes.dex/") || name.startsWith("AndroidManifest.xml/"))
                    issues += "carpeta trampa «${name.take(40)}»"
                p += 46 + nl + xl + cl; i++
            }
            if (manifests > 1) issues += "lleva $manifests AndroidManifest.xml"
            issues.firstOrNull()?.let { if (issues.size > 1) "$it y ${issues.size - 1} anomalía(s) más" else it }
        }
    } catch (_: Throwable) { null }
}

/**
 * Análisis estático sin dependencias: recorre el ZIP del APK y busca en los DEX, de una sola pasada
 * (Aho-Corasick), las cadenas de las reglas de la base de amenazas, de los rastreadores y de las apps
 * objetivo de los troyanos bancarios; además detecta cargas ocultas, empaquetadores y ZIP manipulados.
 */
object StaticAnalyzer {
    private val PATTERNS: List<Pair<String, String>> = listOf(
        "Ldalvik/system/DexClassLoader;" to "dcl",
        "Ldalvik/system/InMemoryDexClassLoader;" to "dcl",
        "api.telegram.org/bot" to "tgbot",
        "discord.com/api/webhooks" to "webhook",
        "discordapp.com/api/webhooks" to "webhook",
        "pastebin.com/raw" to "pastebin",
        "content://sms" to "smsdb",
        "sendTextMessage" to "smssend",
        "sendMultipartTextMessage" to "smssend",
        "getOriginatingAddress" to "smsread",
        "performGlobalAction" to "a11yact",
        "dispatchGesture" to "a11yact",
        "Landroid/media/projection/MediaProjection;" to "screencap",
        "setComponentEnabledSetting" to "hideicon",
        "/system/xbin/su" to "root",
        "pm install" to "shellpm",
        "pm uninstall" to "shellpm",
        "wipeData" to "wipe",
        ".ngrok.io" to "ddns", "ngrok-free.app" to "ddns", "portmap.io" to "ddns", ".duckdns.org" to "ddns", "serveo.net" to "ddns", ".ddns.net" to "ddns",
        "keylogger" to "keylog", "Keylogger" to "keylog", "KeyLogger" to "keylog",
        "SpyNote" to "rat:SpyNote", "spynote" to "rat:SpyNote",
        "AhMyth" to "rat:AhMyth", "ahmyth" to "rat:AhMyth",
        "DroidJack" to "rat:DroidJack", "droidjack" to "rat:DroidJack",
        "L3MON" to "rat:L3MON",
    )
    private val PACKER_LIBS = mapOf(
        "libjiagu" to "360 Jiagu", "libprotectClass" to "360 Jiagu", "libsecexe" to "Bangcle", "libsecmain" to "Bangcle", "libDexHelper" to "SecNeo",
        "libbaiduprotect" to "Baidu Protect", "libshella" to "Tencent Legu", "libshellx" to "Tencent Legu", "libshell-super" to "Tencent Legu",
        "libnqshield" to "NQ Shield", "libAPKProtect" to "APKProtect", "libexecmain" to "Ijiami",
        "libkonyjsvm" to null, "libnesec" to "NetEase", "libmobisec" to "Alibaba", "libsgmain" to null, "libdexprotector" to "DexProtector",
        "libapkprotect" to "APKProtect", "libkwscmm" to "Kiwi", "libegis" to "Ali/Egis", "libvdog" to "Vdog",
    )
    private val PACKER_APP = mapOf(
        "com.stub.StubApp" to "360 Jiagu", "com.qihoo.util" to "360 Jiagu", "com.tencent.StubShell" to "Tencent Legu", "com.secneo." to "SecNeo",
        "com.shell.SuperApplication" to "Bangcle", "com.secshell." to "Bangcle", "com.baidu.protect" to "Baidu Protect", "s.h.e.l.l" to "Jiagu/Legu",
        "com.wrapper.proxyapplication" to "Tencent Legu", "com.ali.mobisecenhance" to "Alibaba", "com.netease.nis.wrapper" to "NetEase",
    )

    /** Patrones compilados: los fijos más los de la base de amenazas vigente. */
    private class Compiled(val sig: Int) {
        val tags = ArrayList<String>()          // f:flag · r:nombre de RAT · s:cadena de regla · t:índice de rastreador · g:índice de marca objetivo
        val auto: Automaton
        init {
            val pats = ArrayList<String>()
            fun add(p: String, tag: String) { if (p.length >= 4 && p.all { it.code in 1..255 }) { pats += p; tags += tag } }
            for ((p, id) in PATTERNS) add(p, if (id.startsWith("rat:")) "r:" + id.substring(4) else "f:$id")
            for (r in ThreatDb.rules) for (s in (r.all + r.any).distinct()) add(s, "s:$s")
            ThreatDb.trackers.forEachIndexed { i, t -> for (s in t.sigs) add(s, "t:$i") }
            ThreatDb.targets.forEachIndexed { i, t -> for (s in t.second) add(s, "g:$i") }
            auto = Automaton(pats)
        }
    }
    @Volatile private var compiled: Compiled? = null
    private fun compiled(): Compiled {
        val c = compiled
        if (c != null && c.sig == ThreatDb.rulesSig) return c
        return synchronized(this) { compiled?.takeIf { it.sig == ThreatDb.rulesSig } ?: Compiled(ThreatDb.rulesSig).also { compiled = it } }
    }

    private const val MAX_DEX_BYTES = 80L * 1024 * 1024

    fun analyze(apkPaths: List<String>, appClass: String?): StaticResult {
        val cp = compiled()
        val hit = BooleanArray(cp.auto.size)
        val embedded = ArrayList<String>()
        val libs = HashSet<String>()
        var packer: String? = appClass?.let { cls -> PACKER_APP.entries.firstOrNull { cls.startsWith(it.key) }?.value }
        var budget = MAX_DEX_BYTES
        val buf = ByteArray(1 shl 16)
        fun feed(s: InputStream) {
            var st = 0
            while (budget > 0) {
                val n = s.read(buf); if (n <= 0) break
                budget -= n
                st = cp.auto.scan(buf, n, st, hit)
            }
        }
        var zipIssue: String? = null
        for (path in apkPaths) {
            if (zipIssue == null) zipIssue = ZipCheck.inspect(path)
            try {
                ZipFile(path).use { zip ->
                    val en = zip.entries()
                    while (en.hasMoreElements()) {
                        val e = en.nextElement()
                        val name = e.name
                        if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains('/')) {
                            if (budget > 0) zip.getInputStream(e).use { feed(it) }
                        } else if (name.startsWith("assets/") || name.startsWith("res/raw/")) {
                            val low = name.lowercase()
                            if ((low.endsWith(".apk") || low.endsWith(".dex") || low.endsWith(".jar")) && e.size > 4096 && embedded.size < 5) embedded += name
                        } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                            val lib = name.substringAfterLast('/').removeSuffix(".so")
                            if (libs.size < 400) libs += lib
                            if (packer == null) PACKER_LIBS.entries.firstOrNull { it.value != null && lib.startsWith(it.key) }?.let { packer = it.value }
                        }
                    }
                }
            } catch (_: Exception) {}
        }
        return collect(cp, hit, embedded, packer, libs, zipIssue)
    }

    /** Analiza un DEX suelto (no dentro de un APK). */
    fun analyzeDex(s: InputStream): StaticResult {
        val cp = compiled()
        val hit = BooleanArray(cp.auto.size)
        val buf = ByteArray(1 shl 16)
        var st = 0; var left = MAX_DEX_BYTES
        while (left > 0) { val n = s.read(buf); if (n <= 0) break; left -= n; st = cp.auto.scan(buf, n, st, hit) }
        return collect(cp, hit, emptyList(), null, emptySet(), null)
    }

    private fun collect(cp: Compiled, hit: BooleanArray, embedded: List<String>, packer: String?, libs: Set<String>, zip: String?): StaticResult {
        val flags = HashSet<String>(); val strings = HashSet<String>(); val tr = sortedSetOf<Int>(); val tg = sortedSetOf<Int>()
        var rat: String? = null
        hit.forEachIndexed { i, h ->
            if (!h) return@forEachIndexed
            val tag = cp.tags[i]; val v = tag.substring(2)
            when (tag[0]) { 'f' -> flags += v; 'r' -> rat = v; 's' -> strings += v; 't' -> tr += v.toInt(); 'g' -> tg += v.toInt() }
        }
        val rules = HashSet<String>()
        for (r in ThreatDb.rules) {
            val byLib = r.libs.isNotEmpty() && libs.any { l -> r.libs.any { l.startsWith(it) } }
            val hasStr = r.all.isNotEmpty() || r.any.isNotEmpty()
            val byStr = hasStr && r.all.all { it in strings } && (r.any.isEmpty() || r.any.count { it in strings } >= r.min)
            if (byLib || byStr) rules += r.id
        }
        return StaticResult(flags, embedded, packer, rat, rules, tr.mapNotNull { ThreatDb.trackers.getOrNull(it)?.name }.distinct(),
            tg.mapNotNull { ThreatDb.targets.getOrNull(it)?.first }, zip)
    }
}
