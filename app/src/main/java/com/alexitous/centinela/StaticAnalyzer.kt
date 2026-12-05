package com.alexitous.centinela

import java.util.zip.ZipFile

/** Resultado del análisis estático de un APK. */
class StaticResult(val flags: Set<String>, val embedded: List<String>, val packer: String?, val rat: String?)

/**
 * Análisis estático sin dependencias: recorre el ZIP del APK, busca cadenas reveladoras en los DEX
 * (autómata Aho-Corasick sobre bytes), cargas ocultas en assets y empaquetadores conocidos.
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
        "Lcom/metasploit/stage/Payload;" to "rat:Metasploit",
        "SpyNote" to "rat:SpyNote", "spynote" to "rat:SpyNote",
        "AhMyth" to "rat:AhMyth", "ahmyth" to "rat:AhMyth",
        "DroidJack" to "rat:DroidJack", "droidjack" to "rat:DroidJack",
        "L3MON" to "rat:L3MON",
        "Lnet/droidjack/server/" to "rat:DroidJack",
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

    // --- Aho-Corasick ---
    private val goto_: IntArray
    private val out: Array<IntArray?>
    private val ids: List<String> = PATTERNS.map { it.second }
    init {
        val total = PATTERNS.sumOf { it.first.length } + 1
        val g = IntArray(total * 256) { -1 }
        val o = arrayOfNulls<IntArray>(total)
        val fail = IntArray(total)
        var n = 1
        PATTERNS.forEachIndexed { pi, (p, _) ->
            var s = 0
            for (b in p.toByteArray(Charsets.ISO_8859_1)) {
                val c = b.toInt() and 0xff
                if (g[s * 256 + c] == -1) g[s * 256 + c] = n++
                s = g[s * 256 + c]
            }
            o[s] = (o[s] ?: IntArray(0)) + pi
        }
        val q = ArrayDeque<Int>()
        for (c in 0 until 256) { val t = g[c]; if (t == -1) g[c] = 0 else { fail[t] = 0; q.add(t) } }
        while (q.isNotEmpty()) {
            val r = q.removeFirst()
            for (c in 0 until 256) {
                val t = g[r * 256 + c]
                if (t == -1) g[r * 256 + c] = g[fail[r] * 256 + c]
                else {
                    fail[t] = g[fail[r] * 256 + c]
                    o[fail[t]]?.let { o[t] = (o[t] ?: IntArray(0)) + it }
                    q.add(t)
                }
            }
        }
        goto_ = g; out = o
    }

    private const val MAX_DEX_BYTES = 80L * 1024 * 1024

    fun analyze(apkPaths: List<String>, appClass: String?): StaticResult {
        val hit = BooleanArray(PATTERNS.size)
        val embedded = ArrayList<String>()
        var packer: String? = appClass?.let { cls -> PACKER_APP.entries.firstOrNull { cls.startsWith(it.key) }?.value }
        var budget = MAX_DEX_BYTES
        val buf = ByteArray(1 shl 16)
        for (path in apkPaths) {
            try {
                ZipFile(path).use { zip ->
                    val en = zip.entries()
                    while (en.hasMoreElements()) {
                        val e = en.nextElement()
                        val name = e.name
                        if (name.startsWith("classes") && name.endsWith(".dex") && !name.contains('/')) {
                            if (budget <= 0) continue
                            zip.getInputStream(e).use { s ->
                                var st = 0
                                while (budget > 0) {
                                    val n = s.read(buf); if (n <= 0) break
                                    budget -= n
                                    for (i in 0 until n) {
                                        st = goto_[st * 256 + (buf[i].toInt() and 0xff)]
                                        val o = out[st]
                                        if (o != null) for (p in o) hit[p] = true
                                    }
                                }
                            }
                        } else if (name.startsWith("assets/") || name.startsWith("res/raw/")) {
                            val low = name.lowercase()
                            if ((low.endsWith(".apk") || low.endsWith(".dex") || low.endsWith(".jar")) && e.size > 4096 && embedded.size < 5) embedded += name
                        } else if (name.startsWith("lib/") && name.endsWith(".so") && packer == null) {
                            val lib = name.substringAfterLast('/').removeSuffix(".so")
                            PACKER_LIBS.entries.firstOrNull { it.value != null && lib.startsWith(it.key) }?.let { packer = it.value }
                        }
                    }
                }
            } catch (_: Exception) {}
        }
        val flags = HashSet<String>()
        var rat: String? = null
        hit.forEachIndexed { i, h -> if (h) { val id = ids[i]; if (id.startsWith("rat:")) rat = id.substring(4) else flags += id } }
        return StaticResult(flags, embedded, packer, rat)
    }
}
