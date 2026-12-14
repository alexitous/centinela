package com.alexitous.centinela

import org.junit.Assert.*
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class LogicTest {
    companion object {
        @JvmStatic @BeforeClass fun load() { ThreatDb.loadDir(File("src/main/assets/db")) }
        const val PEGASUS = "weather4free.com"
    }

    @Test fun iocLookups() {
        assertEquals("TheTruthSpy", ThreatDb.iocForPackage("com.apspy.app")?.name)
        assertEquals("TheTruthSpy", ThreatDb.iocForCert("31a6ececd97cf39bc4126b8745cd94a7c30bf81c".uppercase())?.name)
        assertNull(ThreatDb.iocForPackage("com.whatsapp"))
        assertEquals("TheTruthSpy", ThreatDb.c2Family("1ca43.appspot.com"))
        assertEquals("TheTruthSpy", ThreatDb.c2Family("x.1ca43.appspot.com"))
        assertNull(ThreatDb.c2Family("google.com"))
    }

    @Test fun hashLookup() {
        assertEquals("Stalkerware 1TopSpy", ThreatDb.lookupHash("2f3bc9ebe8c249f0416f5b0367f34b4b8f6aaa7d351dc5b4912fe2558491b6b7"))
        assertNull(ThreatDb.lookupHash("2f3bc9ebe8c249f0416f5b0367f34b4b8f6aaa7d351dc5b4912fe2558491b6b7".replaceRange(0, 2, "00").replaceRange(30, 32, "ff")))
        assertNull(ThreatDb.lookupHash(null))
    }

    @Test fun domains() {
        assertTrue(ThreatDb.domainBlocked("amiprotected.it"))          // dominio de prueba inofensivo de phishing.army
        assertTrue(ThreatDb.domainBlocked("WWW.AmIProtected.it."))
        for (ok in listOf("google.com", "www.bbva.es", "github.com", "es.wikipedia.org", "web.whatsapp.com", "accounts.google.com", "it", "localhost"))
            assertFalse(ok, ThreatDb.domainBlocked(ok))
    }

    @Test fun brands() {
        assertEquals("WhatsApp", ThreatDb.brandOfPackage("com.whatsapp")?.name)
        assertTrue(ThreatDb.brandOfPackage("com.whatsapp")!!.pkgs["com.whatsapp"]!!.all { it.length == 64 })
        assertEquals("WhatsApp", ThreatDb.brandOfLabel("WhatsApp")?.name)
        assertEquals("WhatsApp", ThreatDb.brandOfLabel("WhatsApp Update")?.name)
        assertEquals("WhatsApp", ThreatDb.brandOfLabel("WhatsApp Plus")?.name)
        assertEquals("BBVA", ThreatDb.brandOfLabel("BBVA Seguridad")?.name)
        assertNull(ThreatDb.brandOfLabel("Stickers for WhatsApp"))
        assertNull(ThreatDb.brandOfLabel("Calculadora"))
        assertNull(ThreatDb.brandOfLabel("Notas"))
    }

    @Test fun impersonation() {
        assertEquals("BBVA", ThreatDb.impersonatedBrand("bbva-seguridad.top")?.name)
        assertEquals("PayPal", ThreatDb.impersonatedBrand("paypal.com.secure-login.xyz")?.name)
        assertEquals("Netflix", ThreatDb.impersonatedBrand("netflix.pago-pendiente.com")?.name)
        assertEquals("CaixaBank", ThreatDb.impersonatedBrand("clientes-caixabank.info")?.name)
        for (ok in listOf("www.bbva.es", "www.paypal.com", "netflix.com", "help.netflix.com", "bbva.pt", "www.google.com", "elpais.com", "example.org", "correos.es"))
            assertNull(ok, ThreatDb.impersonatedBrand(ok))
    }

    @Test fun links() {
        assertEquals(listOf("https://bbva-seguridad.top/login", "www.ejemplo.com/a"), LinkCheck.extract("BBVA: cuenta bloqueada. Entra en https://bbva-seguridad.top/login. o en www.ejemplo.com/a, gracias"))
        assertEquals("evil.com", LinkCheck.hostOf("https://paypal.com@evil.com:8080/x?y"))
        assertEquals(2, LinkCheck.check("https://bbva-seguridad.top/login", emptySet())!!.level)
        assertEquals(2, LinkCheck.check("http://amiprotected.it/", emptySet())!!.level)
        assertEquals(0, LinkCheck.check("http://amiprotected.it/", setOf("amiprotected.it"))!!.level)
        assertEquals(1, LinkCheck.check("http://192.168.4.20/descarga.apk", emptySet())!!.level)
        assertEquals(1, LinkCheck.check("https://correos-envio.entrega.xyz/p", emptySet())!!.level.coerceAtMost(1))
        for (ok in listOf("https://www.bbva.es/personas.html", "https://www.google.com/search?q=login", "https://es.wikipedia.org/wiki/Banco", "https://github.com/login"))
            assertEquals(ok, 0, LinkCheck.check(ok, emptySet())!!.level)
    }

    @Test fun staticAnalysis() {
        val f = File.createTempFile("test", ".apk")
        ZipOutputStream(f.outputStream()).use { z ->
            z.putNextEntry(ZipEntry("classes.dex")); z.write(ByteArray(70000) { 'x'.code.toByte() })
            z.write("\u0000Ldalvik/system/DexClassLoader;\u0000".toByteArray()); z.write(ByteArray(65530)); z.write("https://api.telegram.org/bot123:abc/sendDocument".toByteArray()); z.closeEntry()
            z.putNextEntry(ZipEntry("classes2.dex")); z.write("xxSpyNoteyy getOriginatingAddress".toByteArray()); z.closeEntry()
            z.putNextEntry(ZipEntry("assets/update.apk")); z.write(ByteArray(5000)); z.closeEntry()
            z.putNextEntry(ZipEntry("lib/arm64-v8a/libjiagu_64.so")); z.write(ByteArray(10)); z.closeEntry()
            z.putNextEntry(ZipEntry("res/notdex/classes.dex")); z.write("pastebin.com/raw".toByteArray()); z.closeEntry()
        }
        val r = StaticAnalyzer.analyze(listOf(f.absolutePath), null)
        assertEquals(setOf("dcl", "tgbot", "smsread"), r.flags)
        assertEquals("SpyNote", r.rat)
        assertEquals(listOf("assets/update.apk"), r.embedded)
        assertEquals("360 Jiagu", r.packer)
        f.delete()
        val clean = StaticAnalyzer.analyze(listOf("/nonexistent.apk"), "com.stub.StubApp")
        assertTrue(clean.flags.isEmpty()); assertEquals("360 Jiagu", clean.packer)
    }

    @Test fun controlServers() {
        val c = ThreatDb.c2Info("panel.jabixohetede.tk")!!
        assertEquals("Cerberus", c.name); assertEquals("banker", c.type); assertEquals("troyano bancario", c.label); assertTrue(c.infection)
        assertEquals("stalker", ThreatDb.c2Info("1ca43.appspot.com")!!.type)
        assertEquals("spy", ThreatDb.c2Info(PEGASUS)!!.type)
        assertTrue(ThreatDb.c2Info(PEGASUS)!!.name.contains("Pegasus"))
        for (ok in listOf("google.com", "www.bbva.es", "github.com", "play.google.com", "web.whatsapp.com", "tk", "appspot.com")) assertNull(ok, ThreatDb.c2Info(ok))
        assertEquals(2, LinkCheck.check("https://jabixohetede.tk/gate.php", emptySet())!!.level)
        assertTrue(ThreatDb.rules.size >= 10 && ThreatDb.trackers.size > 200 && ThreatDb.targets.size > 30)
        assertNotNull(ThreatDb.publicKeyName("61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81"))
        assertNull(ThreatDb.publicKeyName("31a6ececd97cf39bc4126b8745cd94a7c30bf81c"))
    }

    @Test fun automaton() {
        val a = Automaton(listOf("he", "she", "his", "hers", "x/y.z"))
        fun run(t: String): Set<Int> { val h = BooleanArray(a.size); val b = t.toByteArray(Charsets.ISO_8859_1); a.scan(b, b.size, 0, h); return h.indices.filter { h[it] }.toSet() }
        assertEquals(setOf(0, 1, 3), run("ushers"))
        assertEquals(setOf(2, 4), run("\u0000his\u00ffx/y.z"))
        assertEquals(emptySet<Int>(), run("xyz h e s"))
        // el estado se conserva entre bloques
        val h = BooleanArray(a.size); var st = a.scan("sh".toByteArray(), 2, 0, h); st = a.scan("e".toByteArray(), 1, st, h)
        assertTrue(h[1] && h[0])
    }

    private fun zipWith(vararg entries: Pair<String, ByteArray>): File {
        val f = File.createTempFile("test", ".apk")
        ZipOutputStream(f.outputStream()).use { z -> for ((n, b) in entries) { z.putNextEntry(ZipEntry(n)); z.write(b); z.closeEntry() } }
        return f
    }

    @Test fun rulesTrackersTargets() {
        val dex = "\u0000Lcom/metasploit/stage/Payload;\u0000Lcom/google/firebase/analytics/FirebaseAnalytics;\u0000com.paypal.android.p2pmobile\u0000com.bbva.bbvacontigo\u0000" +
            "com.revolut.revolut\u0000com.binance.dev\u0000com.coinbase.android\u0000de.number26.android\u0000com.android.permissioncontroller:id/permission_allow_button\u0000lockNow\u0000"
        val f = zipWith("classes.dex" to dex.toByteArray(), "lib/arm64-v8a/libfrida-gadget.so" to ByteArray(8))
        val r = StaticAnalyzer.analyze(listOf(f.absolutePath), null)
        assertTrue(r.rules.toString(), r.rules.containsAll(setOf("msf", "autogrant", "frida")))
        assertFalse("locker necesita también resetPassword", "locker" in r.rules)
        assertTrue(r.trackers.toString(), r.trackers.any { it.contains("Firebase") })
        assertTrue(r.targets.toString(), r.targets.containsAll(listOf("PayPal", "BBVA", "Revolut", "Binance", "Coinbase", "N26")))
        assertNull(r.zip)
        val d = StaticAnalyzer.analyzeDex(dex.byteInputStream(Charsets.ISO_8859_1))
        assertTrue("msf" in d.rules)
        f.delete()
        val clean = zipWith("classes.dex" to "Lcom/ejemplo/linterna/Main;".toByteArray())
        val c = StaticAnalyzer.analyze(listOf(clean.absolutePath), null)
        assertTrue(c.rules.isEmpty() && c.trackers.isEmpty() && c.targets.isEmpty() && c.flags.isEmpty())
        clean.delete()
    }

    @Test fun zipTricks() {
        val f = zipWith("AndroidManifest.xml" to ByteArray(300) { 7 }, "classes.dex" to ByteArray(300) { 9 }, "res/a.png" to ByteArray(50))
        assertNull(ZipCheck.inspect(f.absolutePath))
        val b = f.readBytes()
        // cabecera central de AndroidManifest.xml: método de compresión inexistente (truco «BadPack»)
        var i = b.size - 4
        var patched = false
        while (i >= 0) {
            if (b[i] == 0x50.toByte() && b[i + 1] == 0x4b.toByte() && b[i + 2] == 1.toByte() && b[i + 3] == 2.toByte() && String(b, i + 46, 19) == "AndroidManifest.xml") { b[i + 10] = 0x63; b[i + 11] = 0x12; patched = true; break }
            i--
        }
        assertTrue(patched)
        f.writeBytes(b)
        assertNotNull(ZipCheck.inspect(f.absolutePath))
        assertNotNull(StaticAnalyzer.analyze(listOf(f.absolutePath), null).zip)
        f.delete()
        assertNull(ZipCheck.inspect("/nonexistent.apk"))
    }

    @Test fun eicar() {
        val e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-" + "STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"
        assertEquals(68, e.length)
        assertTrue(FileScanner.isEicar(e.toByteArray()))
        assertTrue(FileScanner.isEicar((e + "\r\n").toByteArray()))
        assertFalse(FileScanner.isEicar((e + "x").toByteArray()))
        assertFalse(FileScanner.isEicar(e.replace('X', 'Y').toByteArray()))
        assertFalse(FileScanner.isEicar(ByteArray(10)))
    }

    private fun query(name: String): ByteArray {
        val dns = java.io.ByteArrayOutputStream()
        dns.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1))
        name.split('.').forEach { dns.write(it.length); dns.write(it.toByteArray()) }
        dns.write(byteArrayOf(0, 0, 1, 0, 1))
        dns.write(byteArrayOf(0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0)) // OPT (EDNS)
        val d = dns.toByteArray()
        val p = ByteArray(28 + d.size)
        p[0] = 0x45; p[9] = 17
        byteArrayOf(10, 111, 222.toByte(), 1).copyInto(p, 12); byteArrayOf(10, 111, 222.toByte(), 2).copyInto(p, 16)
        p[20] = 0xC3.toByte(); p[21] = 0x50; p[22] = 0; p[23] = 53
        d.copyInto(p, 28)
        return p
    }

    @Test fun dnsPackets() {
        val p = query("Sub.AmIProtected.it")
        val q = DnsPackets.parse(p, p.size)!!
        assertEquals("sub.amiprotected.it", q.name)
        assertEquals(0xC350, q.sport)
        val nx = DnsPackets.nxdomain(q)
        assertEquals(0x12, nx[0].toInt()); assertEquals(0x34, nx[1].toInt())
        assertEquals(0x81, nx[2].toInt() and 0xff); assertEquals(0x83, nx[3].toInt() and 0xff)
        assertEquals(12 + 21 + 4, nx.size)                      // sin el registro OPT
        assertEquals(0, nx[11].toInt())
        val w = DnsPackets.wrap(nx, q.src, q.sport, q.dst)
        assertEquals(28 + nx.size, w.size)
        assertEquals(0, DnsPackets.checksum(w, 0, 20))           // cabecera IP con checksum válido
        assertArrayEquals(byteArrayOf(10, 111, 222.toByte(), 2), w.copyOfRange(12, 16))
        assertArrayEquals(byteArrayOf(10, 111, 222.toByte(), 1), w.copyOfRange(16, 20))
        assertEquals(53, w[21].toInt()); assertEquals(0xC3, w[22].toInt() and 0xff); assertEquals(0x50, w[23].toInt())
        // no DNS / TCP / truncado
        val tcp = p.clone(); tcp[9] = 6; assertNull(DnsPackets.parse(tcp, tcp.size))
        val other = p.clone(); other[23] = 80; assertNull(DnsPackets.parse(other, other.size))
        assertNull(DnsPackets.parse(p, 20))
        val broken = p.copyOf(45); assertNull(DnsPackets.parse(broken, broken.size)!!.name)
    }

    @Test fun shizukuParsing() {
        val dump = File("src/test/resources/appops_camera.txt").takeIf { it.exists() }?.readText() ?: return
        assertEquals(listOf("com.android.camera2"), Sh.parseActive(dump))
    }

    /** Control de falsos positivos con APK reales: APK_DIR=/carpeta gradle testDebugUnitTest (resultado en build/realapks.txt). */
    @Test fun realApks() {
        val dir = System.getenv("APK_DIR")?.let { File(it) }?.takeIf { it.isDirectory } ?: return
        val sb = StringBuilder()
        for (f in dir.listFiles().orEmpty().filter { it.name.endsWith(".apk") }.sortedBy { it.name }) {
            val t = System.currentTimeMillis()
            val r = StaticAnalyzer.analyze(listOf(f.absolutePath), null)
            sb.append("${f.name} (${f.length() shr 20} MB, ${System.currentTimeMillis() - t} ms)\n  flags=${r.flags} rat=${r.rat} packer=${r.packer} zip=${r.zip} embedded=${r.embedded}\n  rules=${r.rules} targets=${r.targets}\n  trackers=${r.trackers}\n")
            assertNull(f.name, r.zip)
            assertTrue(f.name, ThreatDb.rules.none { it.id in r.rules && it.sev >= 3 })
        }
        File("build/realapks.txt").writeText(sb.toString())
    }
}
