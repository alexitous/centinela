package com.alexitous.centinela

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import org.json.JSONArray
import org.json.JSONObject
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/** Notificaciones compartidas por todos los servicios. */
object Notify {
    const val CH_MONITOR = "monitor"
    const val CH_ALERT = "alertas"
    const val CH_INFO = "avisos"
    private var nextId = (System.currentTimeMillis() % 100000).toInt() + 100

    fun channels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_MONITOR, "Protección activa", NotificationManager.IMPORTANCE_MIN))
        nm.createNotificationChannel(NotificationChannel(CH_ALERT, "Alertas de seguridad", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CH_INFO, "Avisos informativos", NotificationManager.IMPORTANCE_DEFAULT))
    }

    fun openApp(ctx: Context, tab: Int = -1): PendingIntent = PendingIntent.getActivity(
        ctx, tab + 1, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP).putExtra("tab", tab),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    fun ongoing(ctx: Context, title: String, text: String): Notification {
        channels(ctx)
        return Notification.Builder(ctx, CH_MONITOR).setSmallIcon(R.drawable.ic_notif).setContentTitle(title).setContentText(text)
            .setContentIntent(openApp(ctx)).setOngoing(true).build()
    }

    @Synchronized
    fun alert(ctx: Context, title: String, text: String, info: Boolean = false, tab: Int = 1) {
        channels(ctx)
        EventLog.add(ctx, "$title — $text")
        val n = Notification.Builder(ctx, if (info) CH_INFO else CH_ALERT)
            .setSmallIcon(R.drawable.ic_notif).setContentTitle(title).setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp(ctx, tab)).setAutoCancel(true).build()
        try { ctx.getSystemService(NotificationManager::class.java).notify(nextId++, n) } catch (_: Exception) {}
    }
}

/**
 * Escudo web: VPN local que solo captura las consultas DNS. Los dominios de la lista negra
 * (phishing, malware, servidores de stalkerware) reciben NXDOMAIN; el resto se reenvía al DNS
 * de la red (o a Quad9). El tráfico normal NO pasa por la VPN ni sale del móvil hacia terceros.
 */
class DnsVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var out: FileOutputStream? = null
    private var reader: Thread? = null
    private var pool: ExecutorService? = null
    private val lastAlert = HashMap<String, Long>()
    @Volatile private var allowed: Set<String> = emptySet()
    @Volatile private var upstream: List<InetAddress> = emptyList()
    @Volatile private var upstreamAt = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { shutdown(); stopSelf(); return START_NOT_STICKY }
        val n = Notify.ongoing(this, "Escudo web activo", "Bloqueando phishing, malware y servidores de control")
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(2, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) else startForeground(2, n)
        } catch (_: Exception) {}
        if (intent?.action == ACTION_RELOAD) { allowed = Prefs.allowedDomains(this); upstreamAt = 0; return START_STICKY }
        if (tun == null) startVpn()
        return START_STICKY
    }

    private fun startVpn() {
        try {
            ThreatDb.ensure(this)
            allowed = Prefs.allowedDomains(this)
            val b = Builder().setSession("Centinela · Escudo web")
                .addAddress("10.111.222.1", 32).addDnsServer(DNS_IP).addRoute(DNS_IP, 32)
                .setMtu(10000).setBlocking(true).setConfigureIntent(Notify.openApp(this, 2))
            try { b.addDisallowedApplication(packageName) } catch (_: Exception) {}
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
            val fd = b.establish()
            if (fd == null) { Prefs.set(this, "web_shield", false); EventLog.add(this, "Escudo web: falta el permiso de VPN"); stopSelf(); return }
            tun = fd
            out = FileOutputStream(fd.fileDescriptor)
            pool = Executors.newFixedThreadPool(8)
            running = true
            reader = Thread({ loop(fd) }, "centinela-dns").apply { start() }
            EventLog.add(this, "Escudo web iniciado")
        } catch (e: Exception) {
            EventLog.add(this, "Escudo web: no se pudo iniciar (${e.message})")
            shutdown(); stopSelf()
        }
    }

    private fun shutdown() {
        val was = running
        running = false
        try { tun?.close() } catch (_: Exception) {}
        tun = null; out = null
        pool?.shutdownNow(); pool = null
        reader?.interrupt(); reader = null
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Exception) {}
        if (was) EventLog.add(this, "Escudo web detenido")
    }

    override fun onDestroy() { shutdown(); super.onDestroy() }

    override fun onRevoke() {
        // otra VPN ha tomado el control o el usuario lo ha desconectado desde Ajustes
        Prefs.set(this, "web_shield", false)
        shutdown()
        Notify.alert(this, "Escudo web desactivado", "Otra VPN lo ha sustituido o se desconectó desde Ajustes. Android solo permite una VPN a la vez.", info = true, tab = 2)
        stopSelf()
    }

    // ------------------------------------------------------------------ packets

    private fun loop(fd: ParcelFileDescriptor) {
        val inp = FileInputStream(fd.fileDescriptor)
        val buf = ByteArray(16384)
        while (running) {
            val n = try { inp.read(buf) } catch (_: Exception) { break }
            if (n <= 0) { if (n < 0) break else continue }
            try { handle(buf, n) } catch (_: Exception) {}
        }
    }

    private fun handle(p: ByteArray, n: Int) {
        val q = DnsPackets.parse(p, n) ?: return
        val name = q.name
        if (name != null && !isAllowed(name)) {
            val fam = ThreatDb.c2Info(name)
            if (fam != null || ThreatDb.domainBlocked(name)) {
                write(DnsPackets.nxdomain(q), q.src, q.sport, q.dst)
                blocked(name, fam, q.src, q.sport, q.dst)
                return
            }
        }
        forward(q.dns, q.src, q.sport, q.dst)
    }

    private fun isAllowed(name: String): Boolean {
        if (allowed.isEmpty()) return false
        var h = name
        while (true) { if (h in allowed) return true; if (!h.contains('.')) return false; h = h.substringAfter('.') }
    }

    private fun forward(dns: ByteArray, src: ByteArray, sport: Int, dst: ByteArray) {
        val ex = pool ?: return
        try {
            ex.execute {
                for (srv in servers()) {
                    try {
                        DatagramSocket().use { s ->
                            protect(s); s.soTimeout = 3500
                            s.send(DatagramPacket(dns, dns.size, srv, 53))
                            val rb = ByteArray(9000); val rp = DatagramPacket(rb, rb.size)
                            s.receive(rp)
                            write(rb.copyOf(rp.length), src, sport, dst)
                        }
                        return@execute
                    } catch (_: Exception) {}
                }
            }
        } catch (_: Exception) {}
    }

    private fun servers(): List<InetAddress> {
        if (Prefs.bool(this, "quad9")) return QUAD9
        val now = System.currentTimeMillis()
        if (now - upstreamAt < 15000 && upstream.isNotEmpty()) return upstream
        val list = LinkedHashSet<InetAddress>()
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            cm.activeNetwork?.let { net ->
                val caps = cm.getNetworkCapabilities(net)
                if (caps != null && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) cm.getLinkProperties(net)?.dnsServers?.let { list += it }
            }
            @Suppress("DEPRECATION")
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                cm.getLinkProperties(net)?.dnsServers?.let { list += it }
            }
        } catch (_: Exception) {}
        list.removeAll { it.hostAddress == DNS_IP }
        list += QUAD9 // último recurso
        upstream = list.take(4); upstreamAt = now
        return upstream
    }

    private fun write(dns: ByteArray, cliIp: ByteArray, cliPort: Int, srvIp: ByteArray) {
        val p = DnsPackets.wrap(dns, cliIp, cliPort, srvIp)
        val o = out ?: return
        synchronized(o) { try { o.write(p) } catch (_: Exception) {} }
    }

    private fun blocked(name: String, c2: ThreatDb.C2?, src: ByteArray, sport: Int, dst: ByteArray) {
        val family = c2?.name
        Prefs.set(this, "blocked_count", Prefs.long(this, "blocked_count") + 1)
        val now = System.currentTimeMillis()
        synchronized(lastAlert) {
            if (now - (lastAlert[name] ?: 0) < 30 * 60_000) return
            if (lastAlert.size > 500) lastAlert.clear()
            lastAlert[name] = now
        }
        var app: String? = null
        var pkg: String? = null
        try {
            if (Build.VERSION.SDK_INT >= 29) {
                val uid = getSystemService(ConnectivityManager::class.java).getConnectionOwnerUid(OsConstants.IPPROTO_UDP,
                    InetSocketAddress(InetAddress.getByAddress(src), sport), InetSocketAddress(InetAddress.getByAddress(dst), 53))
                if (uid >= android.os.Process.FIRST_APPLICATION_UID) { pkg = packageManager.getPackagesForUid(uid)?.firstOrNull(); app = pkg?.let { Scanner.labelOf(this, it) } }
            }
        } catch (_: Throwable) {}
        val who = app?.let { " (pedido por $it)" } ?: ""
        synchronized(DnsVpnService::class.java) {
            val arr = Store.arr(this, "blocked.json")
            arr.put(JSONObject().put("t", now).put("d", name).put("a", app ?: "").put("f", family ?: "").put("l", c2?.label ?: ""))
            val trimmed = JSONArray(); for (i in maxOf(0, arr.length() - 80) until arr.length()) trimmed.put(arr.get(i))
            Store.write(this, "blocked.json", trimmed.toString())
        }
        // si se sabe qué app lo pidió (y no es un navegador, donde basta con pulsar un enlace), queda anotado para el análisis de apps
        if (c2 != null && c2.infection && pkg != null && !isBrowser(pkg)) synchronized(DnsVpnService::class.java) {
            val o = Store.obj(this, "netioc.json")
            o.put(pkg, JSONObject().put("t", now).put("d", name).put("n", c2.name).put("l", c2.label))
            Store.write(this, "netioc.json", o.toString())
        }
        if (c2 != null && c2.type == "stalker") Notify.alert(this, "🛑 Conexión a servidor de STALKERWARE bloqueada",
            "El móvil intentó contactar con $name, servidor del programa espía «$family»$who. Es muy probable que lo tengas instalado: analiza el móvil.", tab = 2)
        else if (c2 != null && c2.infection) Notify.alert(this, "🛑 Conexión a servidor de MALWARE bloqueada",
            "El móvil intentó contactar con $name, servidor de control del ${c2.label} «$family»$who. Si no acabas de pulsar un enlace, es probable que haya una app infectada: analiza el móvil.", tab = 2)
        else if (c2 != null) Notify.alert(this, "🛡 Web de apps falsas bloqueada", "$name reparte malware (${c2.name})$who. No instales nada que venga de ahí.", info = true, tab = 2)
        else Notify.alert(this, "🛡 Sitio peligroso bloqueado", "$name está en las listas de phishing/malware$who. Si es un error puedes permitirlo en la pestaña Web.", info = true, tab = 2)
    }

    private fun isBrowser(pkg: String): Boolean = try {
        packageManager.queryIntentActivities(Intent(Intent.ACTION_VIEW, android.net.Uri.parse("https://example.com")).addCategory(Intent.CATEGORY_BROWSABLE), 0)
            .any { it.activityInfo?.packageName == pkg }
    } catch (_: Throwable) { false }

    companion object {
        @Volatile var running = false
        const val ACTION_STOP = "stop"
        const val ACTION_RELOAD = "reload"
        const val DNS_IP = "10.111.222.2"
        private val QUAD9: List<InetAddress> = listOf(InetAddress.getByAddress(byteArrayOf(9, 9, 9, 9)), InetAddress.getByAddress(byteArrayOf(149.toByte(), 112, 112, 112)))
        fun start(ctx: Context) { try { ctx.startForegroundService(Intent(ctx, DnsVpnService::class.java)) } catch (_: Exception) {} }
        fun stop(ctx: Context) { if (running) try { ctx.startService(Intent(ctx, DnsVpnService::class.java).setAction(ACTION_STOP)) } catch (_: Exception) {} }
        fun reload(ctx: Context) { if (running) try { ctx.startService(Intent(ctx, DnsVpnService::class.java).setAction(ACTION_RELOAD)) } catch (_: Exception) {} }
    }
}

/** Lectura y construcción de paquetes IPv4/UDP/DNS (sin estado, comprobable con pruebas unitarias). */
object DnsPackets {
    class Query(val src: ByteArray, val sport: Int, val dst: ByteArray, val dns: ByteArray, val name: String?, val qend: Int)

    /** Devuelve la consulta si el paquete es IPv4/UDP con destino al puerto 53; si no, null. */
    fun parse(p: ByteArray, n: Int): Query? {
        if (n < 28 || (p[0].toInt() and 0xf0) != 0x40 || p[9].toInt() != 17) return null
        val ihl = (p[0].toInt() and 0x0f) * 4
        if (ihl < 20 || n < ihl + 8 + 12) return null
        val sport = ((p[ihl].toInt() and 0xff) shl 8) or (p[ihl + 1].toInt() and 0xff)
        val dport = ((p[ihl + 2].toInt() and 0xff) shl 8) or (p[ihl + 3].toInt() and 0xff)
        if (dport != 53) return null
        val dns = p.copyOfRange(ihl + 8, n)
        val sb = StringBuilder(); var o = 12; var ok = (dns[2].toInt() and 0x80) == 0 && dns[4].toInt() == 0 && dns[5].toInt() == 1
        while (ok) {
            if (o >= dns.size) { ok = false; break }
            val l = dns[o].toInt() and 0xff
            if (l == 0) { o++; break }
            if (l > 63 || o + 1 + l > dns.size) { ok = false; break }
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(dns, o + 1, l, Charsets.ISO_8859_1)); o += 1 + l
        }
        val qend = o + 4
        if (qend > dns.size || sb.isEmpty()) ok = false
        return Query(p.copyOfRange(12, 16), sport, p.copyOfRange(16, 20), dns, if (ok) sb.toString().lowercase() else null, qend)
    }

    /** Respuesta «ese dominio no existe» para la consulta dada. */
    fun nxdomain(q: Query): ByteArray {
        val r = q.dns.copyOfRange(0, q.qend)
        r[2] = (0x80 or (q.dns[2].toInt() and 0x79)).toByte()   // QR=1, conserva opcode y RD
        r[3] = 0x83.toByte()                                    // RA=1, RCODE=3
        r[4] = 0; r[5] = 1; for (i in 6..11) r[i] = 0
        return r
    }

    /** Envuelve una respuesta DNS en IPv4+UDP desde el servidor virtual hacia el cliente. */
    fun wrap(dns: ByteArray, cliIp: ByteArray, cliPort: Int, srvIp: ByteArray): ByteArray {
        val len = 28 + dns.size
        val p = ByteArray(len)
        p[0] = 0x45; p[2] = (len shr 8).toByte(); p[3] = len.toByte(); p[6] = 0x40; p[8] = 64; p[9] = 17
        System.arraycopy(srvIp, 0, p, 12, 4); System.arraycopy(cliIp, 0, p, 16, 4)
        val sum = checksum(p, 0, 20)
        p[10] = (sum shr 8).toByte(); p[11] = sum.toByte()
        p[20] = 0; p[21] = 53; p[22] = (cliPort shr 8).toByte(); p[23] = cliPort.toByte()
        val ul = 8 + dns.size
        p[24] = (ul shr 8).toByte(); p[25] = ul.toByte() // checksum UDP 0 = sin comprobar (válido en IPv4)
        System.arraycopy(dns, 0, p, 28, dns.size)
        return p
    }

    fun checksum(p: ByteArray, off: Int, len: Int): Int {
        var sum = 0
        for (i in off until off + len step 2) sum += ((p[i].toInt() and 0xff) shl 8) or (p[i + 1].toInt() and 0xff)
        while (sum shr 16 != 0) sum = (sum and 0xffff) + (sum shr 16)
        return sum.inv() and 0xffff
    }
}
