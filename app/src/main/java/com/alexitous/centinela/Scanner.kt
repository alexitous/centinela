package com.alexitous.centinela

import android.Manifest
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Process
import android.provider.Settings
import android.provider.Telephony
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Locale

/** [fix] es un código de acción que la interfaz convierte en un botón «Arreglar». */
data class Finding(val text: String, val points: Int, val fix: String? = null)

class AppReport(
    val pkg: String,
    val label: String,
    val uid: Int,
    val system: Boolean,
    val findings: MutableList<Finding> = mutableListOf(),
) {
    var sha256: String? = null
    var installer: String? = null
    var version: String = ""
    var fgMinutes7d: Long = -1
    var fgServiceMinutes7d: Long = -1
    var bgRxBytes: Long = 0
    var bgTxBytes: Long = 0
    var fgRxBytes: Long = 0
    var fgTxBytes: Long = 0
    var vtResult: String? = null
    /** Amenaza confirmada (firma/hash/paquete en la base de datos, o VirusTotal). */
    var threat: String? = null
    var trusted: Boolean = false
    var verified: String? = null
    /** Ruta si el informe es de un archivo APK sin instalar. */
    var apkPath: String? = null
    /** Rastreadores de publicidad/analítica que lleva dentro (Exodus Privacy). */
    var trackers: List<String> = emptyList()
    val score: Int get() = if (threat != null) 100 else findings.sumOf { it.points }.coerceIn(0, 100)
    val level: Int get() = when { threat != null -> 2; trusted -> 0; score >= 60 -> 2; score >= 30 -> 1; else -> 0 }

    fun toJson(): JSONObject = JSONObject().apply {
        put("pkg", pkg); put("label", label); put("uid", uid); put("system", system)
        put("sha", sha256 ?: ""); put("inst", installer ?: ""); put("ver", version)
        put("fg", fgMinutes7d); put("fgs", fgServiceMinutes7d)
        put("brx", bgRxBytes); put("btx", bgTxBytes); put("frx", fgRxBytes); put("ftx", fgTxBytes)
        put("vt", vtResult ?: ""); put("threat", threat ?: ""); put("trusted", trusted); put("verified", verified ?: "")
        put("tr", JSONArray(trackers))
        put("f", JSONArray().apply { findings.forEach { put(JSONObject().put("t", it.text).put("p", it.points).put("x", it.fix ?: "")) } })
    }

    companion object {
        fun fromJson(o: JSONObject): AppReport = AppReport(o.getString("pkg"), o.getString("label"), o.optInt("uid"), o.optBoolean("system")).apply {
            sha256 = o.optString("sha").ifBlank { null }; installer = o.optString("inst").ifBlank { null }; version = o.optString("ver")
            fgMinutes7d = o.optLong("fg", -1); fgServiceMinutes7d = o.optLong("fgs", -1)
            bgRxBytes = o.optLong("brx"); bgTxBytes = o.optLong("btx"); fgRxBytes = o.optLong("frx"); fgTxBytes = o.optLong("ftx")
            vtResult = o.optString("vt").ifBlank { null }; threat = o.optString("threat").ifBlank { null }
            trusted = o.optBoolean("trusted"); verified = o.optString("verified").ifBlank { null }
            o.optJSONArray("tr")?.let { a -> trackers = List(a.length()) { a.getString(it) } }
            o.optJSONArray("f")?.let { a -> for (i in 0 until a.length()) a.getJSONObject(i).let { findings += Finding(it.getString("t"), it.optInt("p"), it.optString("x").ifBlank { null }) } }
        }
    }
}

data class DeviceReport(val findings: List<Finding>) {
    val score: Int get() = findings.sumOf { it.points }.coerceIn(0, 100)
}

data class NetUse(var bgRx: Long = 0, var bgTx: Long = 0, var fgRx: Long = 0, var fgTx: Long = 0)

class Certs(val sha256: Set<String>, val sha1: Set<String>, val debug: Boolean)

object Scanner {
    const val DAY = 24L * 3600 * 1000

    private val TRUSTED_INSTALLERS = setOf(
        "com.android.vending", "com.google.android.feedback", "com.amazon.venezia",
        "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.xiaomi.market",
        "com.xiaomi.mipicks", "com.heytap.market", "com.oppo.market", "com.bbk.appstore",
        "com.vivo.appstore", "org.fdroid.fdroid", "com.aurora.store", "com.google.android.packageinstaller.playstore",
    )
    /** Nombres con los que el malware se disfraza de componente del sistema. */
    private val SYSTEM_NAMES = setOf(
        "google play services", "servicios de google play", "google play store", "play store", "google play", "play protect", "google play protect",
        "android system", "sistema android", "android", "system update", "actualizacion del sistema", "actualizacion de sistema", "system service",
        "servicio del sistema", "servicios del sistema", "system services", "android services", "android service", "settings", "ajustes", "configuracion",
        "system ui", "sync services", "sync service", "update service", "security update", "actualizacion de seguridad", "device health",
        "wifi", "wi fi", "wifi service", "sim toolkit", "flash player", "adobe flash player", "google services", "google service", "android update",
        "system", "sistema", "device care", "battery", "bateria", "google", "chrome", "google chrome", "android system webview", "carrier services",
    )

    fun hasUsageAccess(ctx: Context): Boolean {
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        val mode = if (Build.VERSION.SDK_INT >= 29)
            ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        else @Suppress("DEPRECATION") ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
        return mode == AppOpsManager.MODE_ALLOWED
    }

    private fun opAllowed(ctx: Context, op: String, uid: Int, pkg: String): Boolean? = try {
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        val mode = if (Build.VERSION.SDK_INT >= 29) ops.unsafeCheckOpNoThrow(op, uid, pkg)
        else @Suppress("DEPRECATION") ops.checkOpNoThrow(op, uid, pkg)
        mode == AppOpsManager.MODE_ALLOWED
    } catch (e: Exception) { null }

    private fun sysProp(k: String): String = try {
        Class.forName("android.os.SystemProperties").getMethod("get", String::class.java).invoke(null, k) as? String ?: ""
    } catch (_: Throwable) { "" }

    // ---------------------------------------------------------------- device

    fun scanDevice(ctx: Context): DeviceReport {
        val f = mutableListOf<Finding>()
        val cr = ctx.contentResolver
        fun gInt(k: String): Int? = try { Settings.Global.getInt(cr, k) } catch (_: Throwable) { null }
        if (gInt(Settings.Global.ADB_ENABLED) == 1)
            f += Finding("Depuración USB activada: cualquiera con un cable puede instalar apps o extraer datos", 15, "dev")
        if (gInt("adb_wifi_enabled") == 1)
            f += Finding("Depuración INALÁMBRICA activada: se puede controlar el móvil desde la misma red WiFi", 15, "dev")
        if (gInt(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) == 1)
            f += Finding("Opciones de desarrollador activadas", 5, "dev")
        val km = ctx.getSystemService(KeyguardManager::class.java)
        if (!km.isDeviceSecure) f += Finding("El móvil no tiene bloqueo de pantalla (PIN, patrón o huella)", 25, "lock")
        try {
            val patch = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(Build.VERSION.SECURITY_PATCH)
            if (patch != null) {
                val months = (System.currentTimeMillis() - patch.time) / (30 * DAY)
                if (months >= 12) f += Finding("Parche de seguridad muy antiguo (${Build.VERSION.SECURITY_PATCH}, hace $months meses): hay fallos públicos sin corregir", 20, "update")
                else if (months >= 4) f += Finding("Parche de seguridad desactualizado (${Build.VERSION.SECURITY_PATCH}, hace $months meses)", 8, "update")
            }
        } catch (_: Exception) {}
        if (Build.VERSION.SDK_INT < 31) f += Finding("Android ${Build.VERSION.RELEASE} ya no recibe parches de seguridad de Google", 10, "update")
        val suPaths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sbin/su", "/vendor/bin/su", "/data/local/xbin/su", "/data/local/bin/su", "/system/app/Superuser.apk")
        val magisk = listOf("com.topjohnwu.magisk", "eu.chainfire.supersu", "me.weishu.kernelsu", "io.github.vvb2060.magisk").any {
            try { ctx.packageManager.getApplicationInfo(it, 0); true } catch (_: Exception) { false } }
        if (suPaths.any { File(it).exists() } || Build.TAGS?.contains("test-keys") == true || magisk)
            f += Finding("Indicios de root: las apps con root pueden saltarse todas las protecciones de Android", 20)
        val vb = sysProp("ro.boot.verifiedbootstate")
        if (vb == "orange" || vb == "red" || sysProp("ro.boot.flash.locked") == "0")
            f += Finding("Bootloader desbloqueado o arranque no verificado: el sistema puede haber sido modificado", 15)
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        try {
            val enc = dpm.storageEncryptionStatus
            if (enc == DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE || enc == DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED)
                f += Finding("El almacenamiento NO está cifrado: quien tenga el móvil puede leer tus datos", 15, "security")
        } catch (_: Exception) {}
        // Certificados raíz instalados por el usuario: permiten descifrar tráfico HTTPS (ataque de intermediario)
        try {
            val ks = KeyStore.getInstance("AndroidCAStore"); ks.load(null)
            val user = ks.aliases().toList().filter { it.startsWith("user:") }
            if (user.isNotEmpty()) {
                val names = user.take(3).mapNotNull { a ->
                    (ks.getCertificate(a) as? java.security.cert.X509Certificate)?.subjectX500Principal?.name?.let { dn ->
                        Regex("(?:CN|O)=([^,]+)").find(dn)?.groupValues?.get(1) ?: dn.take(30) } }
                f += Finding("${user.size} certificado(s) raíz instalados por el usuario (${names.joinToString()}): quien los instaló puede espiar tu tráfico HTTPS", 15, "ca")
            }
        } catch (_: Throwable) {}
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        try {
            val proxy = cm.defaultProxy
            if (proxy != null && !proxy.host.isNullOrBlank() && proxy.host != "localhost" && proxy.host != "127.0.0.1")
                f += Finding("Tu tráfico pasa por un proxy (${proxy.host}:${proxy.port}): puede ser inspeccionado", 10, "wifi")
        } catch (_: Throwable) {}
        try {
            if (Settings.Global.getString(cr, "private_dns_mode") == "hostname") {
                val host = Settings.Global.getString(cr, "private_dns_specifier") ?: "?"
                f += Finding("DNS privado fijado a «$host»" + if (Prefs.webShield(ctx)) ": el Escudo web NO puede filtrar mientras esté así (ponlo en Automático)" else "", if (Prefs.webShield(ctx)) 5 else 0, "dns")
            }
        } catch (_: Throwable) {}
        try {
            @Suppress("DEPRECATION")
            for (n in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(n) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && !DnsVpnService.running) {
                    f += Finding("Hay una VPN activa: todo tu tráfico pasa por ella (correcto solo si la pusiste tú)", 0, "vpn"); break
                }
            }
        } catch (_: Throwable) {}
        if (gInt("package_verifier_user_consent") == -1 || gInt("package_verifier_enable") == 0)
            f += Finding("Google Play Protect está desactivado", 15, "playprotect")
        try {
            if (Build.VERSION.SDK_INT >= 31) {
                @Suppress("DEPRECATION")
                val t = ctx.applicationContext.getSystemService(WifiManager::class.java).connectionInfo?.currentSecurityType
                if (t == 0 /* OPEN */ || t == 1 /* WEP */)
                    f += Finding("Conectado a una WiFi " + (if (t == 0) "abierta, sin contraseña" else "con cifrado WEP (roto)") + ": otros pueden ver tu tráfico sin cifrar", 10, "wifi")
            }
        } catch (_: Throwable) {}
        val admins = dpm.activeAdmins.orEmpty().map { it.packageName }.filter { it != ctx.packageName }
        if (admins.isNotEmpty()) f += Finding("Administradores de dispositivo activos: ${admins.joinToString { labelOf(ctx, it) }}", 0, "admin")
        if (!hasUsageAccess(ctx)) f += Finding("Sin «Acceso de uso»: no puedo medir actividad ni datos por app", 0, "usage")
        return DeviceReport(f)
    }

    // ---------------------------------------------------------------- usage / network

    fun usageMap(ctx: Context, days: Int = 7): Map<String, Pair<Long, Long>> {
        if (!hasUsageAccess(ctx)) return emptyMap()
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        val end = System.currentTimeMillis()
        val agg = usm.queryAndAggregateUsageStats(end - days * DAY, end)
        return agg.mapValues { (_, s) ->
            val fgs = if (Build.VERSION.SDK_INT >= 29) s.totalTimeForegroundServiceUsed else -1L
            Pair(s.totalTimeInForeground / 60000, if (fgs >= 0) fgs / 60000 else -1)
        }
    }

    fun netMap(ctx: Context, start: Long, end: Long): Map<Int, NetUse> {
        val out = HashMap<Int, NetUse>()
        if (!hasUsageAccess(ctx)) return out
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java)
        @Suppress("DEPRECATION")
        for (type in listOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            try {
                val st = nsm.querySummary(type, null, start, end)
                val b = NetworkStats.Bucket()
                while (st.hasNextBucket()) {
                    st.getNextBucket(b)
                    val u = out.getOrPut(b.uid) { NetUse() }
                    if (b.state == NetworkStats.Bucket.STATE_FOREGROUND) { u.fgRx += b.rxBytes; u.fgTx += b.txBytes }
                    else { u.bgRx += b.rxBytes; u.bgTx += b.txBytes }
                }
                st.close()
            } catch (_: Exception) {}
        }
        return out
    }

    // ---------------------------------------------------------------- helpers

    fun labelOf(ctx: Context, pkg: String): String = try {
        val pm = ctx.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
    } catch (_: Exception) { pkg }

    @Suppress("DEPRECATION")
    fun installedPackages(ctx: Context): List<PackageInfo> =
        ctx.packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS)

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    fun certsOf(pi: PackageInfo?): Certs {
        val s256 = HashSet<String>(); val s1 = HashSet<String>(); var debug = false
        try {
            val sigs = ArrayList<android.content.pm.Signature>()
            if (Build.VERSION.SDK_INT >= 28) pi?.signingInfo?.let { si ->
                si.apkContentsSigners?.let { sigs += it }
                si.signingCertificateHistory?.let { sigs += it }
            }
            @Suppress("DEPRECATION")
            if (sigs.isEmpty()) pi?.signatures?.let { sigs += it }
            for (s in sigs) {
                val raw = s.toByteArray()
                s256 += hex(MessageDigest.getInstance("SHA-256").digest(raw)).uppercase()
                s1 += hex(MessageDigest.getInstance("SHA-1").digest(raw))
                try {
                    val c = java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(raw.inputStream()) as java.security.cert.X509Certificate
                    if (c.subjectX500Principal.name.contains("Android Debug", true)) debug = true
                } catch (_: Exception) {}
            }
        } catch (_: Exception) {}
        return Certs(s256, s1, debug)
    }

    @Suppress("DEPRECATION")
    private fun fullInfo(pm: PackageManager, pkg: String): PackageInfo? = try {
        pm.getPackageInfo(pkg, PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
            (if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES))
    } catch (_: Exception) { null }

    @Volatile private var sysCertsCache: Set<String>? = null
    /** Certificados con los que están firmadas las apps preinstaladas (fabricante, Google, operador). */
    @Suppress("DEPRECATION")
    fun systemCerts(ctx: Context): Set<String> {
        sysCertsCache?.let { return it }
        val pm = ctx.packageManager
        val out = HashSet<String>()
        val flag = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        for (ai in pm.getInstalledApplications(0)) {
            if ((ai.flags and ApplicationInfo.FLAG_SYSTEM) == 0) continue
            try { out += certsOf(pm.getPackageInfo(ai.packageName, flag)).sha256 } catch (_: Exception) {}
        }
        sysCertsCache = out
        return out
    }

    class ScanCtx(
        val enabledA11y: Set<String>,
        val enabledNotif: Set<String>?,
        val admins: Set<String>,
        val defaultSms: String?,
        val usage: Map<String, Pair<Long, Long>>,
        val net: Map<Int, NetUse>,
        val sysCerts: Set<String>,
        val trusted: Set<String>,
        val staticCache: JSONObject,
        val netIoc: JSONObject = JSONObject(),
    )

    fun enabledA11y(ctx: Context): Set<String> = (Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: "")
        .split(':').mapNotNull { it.substringBefore('/').takeIf { p -> p.isNotBlank() } }.toSet()

    fun enabledNotif(ctx: Context): Set<String>? = try {
        (Settings.Secure.getString(ctx.contentResolver, "enabled_notification_listeners") ?: "")
            .split(':').mapNotNull { it.substringBefore('/').takeIf { p -> p.isNotBlank() } }.toSet()
    } catch (_: Throwable) { null }

    fun activeAdmins(ctx: Context): Set<String> =
        ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().map { it.packageName }.toSet()

    fun buildContext(ctx: Context, behaviour: Boolean = true): ScanCtx {
        ThreatDb.ensure(ctx)
        val sms = try { Telephony.Sms.getDefaultSmsPackage(ctx) } catch (_: Exception) { null }
        val end = System.currentTimeMillis()
        return ScanCtx(enabledA11y(ctx), enabledNotif(ctx), activeAdmins(ctx), sms,
            if (behaviour) usageMap(ctx) else emptyMap(), if (behaviour) netMap(ctx, end - 7 * DAY, end) else emptyMap(),
            systemCerts(ctx), Prefs.trusted(ctx), Store.obj(ctx, "static_cache.json"), Store.obj(ctx, "netioc.json"))
    }

    fun saveStaticCache(ctx: Context, c: ScanCtx) = Store.write(ctx, "static_cache.json", c.staticCache.toString())

    private fun staticFor(pkg: String, stamp: Long, paths: List<String>, appClass: String?, c: ScanCtx?): StaticResult {
        val sig = ThreatDb.rulesSig
        c?.staticCache?.optJSONObject(pkg)?.takeIf { it.optLong("t") == stamp && it.optInt("v") == 3 && it.optInt("rs") == sig }?.let { o ->
            fun list(k: String) = o.optJSONArray(k)?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList()
            return StaticResult(list("f").toSet(), list("e"), o.optString("p").ifBlank { null }, o.optString("r").ifBlank { null },
                list("ru").toSet(), list("tk"), list("tg"), o.optString("z").ifBlank { null })
        }
        val r = StaticAnalyzer.analyze(paths, appClass)
        c?.staticCache?.put(pkg, JSONObject().put("t", stamp).put("v", 3).put("rs", sig).put("f", JSONArray(r.flags.toList())).put("e", JSONArray(r.embedded))
            .put("p", r.packer ?: "").put("r", r.rat ?: "").put("ru", JSONArray(r.rules.toList())).put("tk", JSONArray(r.trackers)).put("tg", JSONArray(r.targets)).put("z", r.zip ?: ""))
        return r
    }

    /** Hallazgos comunes a apps instaladas y archivos APK: base de amenazas, suplantación y análisis estático. */
    private fun identityAndStatic(
        r: AppReport, certs: Certs, vendorSigned: Boolean, fromStore: Boolean, st: StaticResult?,
        declaresA11y: Boolean, declaresAdmin: Boolean, requested: Set<String>, add: (String, Int, String?) -> Unit,
    ) {
        val pkg = r.pkg
        // --- base de amenazas
        if (!r.system) {
            val ioc = certs.sha1.firstNotNullOfOrNull { ThreatDb.iocForCert(it) } ?: certs.sha256.firstNotNullOfOrNull { ThreatDb.iocForCert256(it) }
                ?: ThreatDb.iocForPackage(pkg)?.takeIf { !vendorSigned }
            if (ioc != null) {
                if (ioc.type == "spyware" && fromStore) add("Su paquete coincide con el del programa espía «${ioc.name}» (instalada desde una tienda: puede ser una coincidencia de nombre)", 35, "uninstall")
                else if (ioc.stalker) { r.threat = "${ioc.kind} ${ioc.name}"; add("${ioc.kind.uppercase()} conocido: «${ioc.name}». Es una app de espionaje: quien la instaló puede leer tus mensajes, ubicación y llamadas", 100, "uninstall") }
                else add("App de monitorización/control parental conocida («${ioc.name}»): permite a otra persona ver tu actividad", 35, "uninstall")
            }
            ThreatDb.lookupHash(r.sha256)?.let { name ->
                r.threat = name; add("MALWARE conocido: el archivo coincide exactamente con una muestra de «$name»", 100, "uninstall")
            }
        }
        // --- suplantación de apps conocidas (certificados oficiales publicados en assetlinks.json)
        val brand = ThreatDb.brandOfPackage(pkg)
        if (brand != null) {
            val ok = brand.pkgs[pkg].orEmpty().any { it in certs.sha256 }
            if (ok) r.verified = brand.name
            else if (!vendorSigned && !r.system) {
                if (fromStore) add("La firma no coincide con la publicada por ${brand.name} (instalada desde una tienda: suele ser una variante regional)", 0, null)
                else add("Usa el paquete oficial de ${brand.name} pero NO está firmada por su desarrollador: es una copia MODIFICADA", 45, "uninstall")
            }
        } else if (!r.system && !vendorSigned) {
            val lb = ThreatDb.brandOfLabel(r.label)
            if (lb != null && lb.pkgs.isNotEmpty() && lb.certs.none { it in certs.sha256 })
                add("Se llama «${r.label}» como la app de ${lb.name}, pero ni el paquete ($pkg) ni la firma son los oficiales: posible SUPLANTACIÓN", if (fromStore) 12 else 40, "uninstall")
            else if (lb == null && ThreatDb.norm(r.label) in SYSTEM_NAMES)
                add("Se hace llamar «${r.label}» como un componente del sistema, pero no es del fabricante ni de Google", if (fromStore) 10 else 30, "uninstall")
        }
        if (vendorSigned && r.verified == null && !r.system) r.verified = "fabricante/Google"

        if (!r.system && !vendorSigned) certs.sha1.firstNotNullOfOrNull { ThreatDb.publicKeyName(it) }?.let {
            add("Firmada con la $it: cualquiera puede firmar apps con ella, así que no identifica a ningún desarrollador", 25, null) }

        // --- análisis estático
        if (st == null || r.system) return
        r.trackers = st.trackers
        val sw = if (fromStore || r.verified != null) 0.5 else 1.0
        fun sadd(t: String, p: Int) = add(t, (p * sw).toInt(), null)
        st.zip?.let { add("El APK está manipulado para que las herramientas de análisis no puedan abrirlo ($it)", 35, null) }
        var confirmed = false
        val smsReq = requested.any { it == Manifest.permission.READ_SMS || it == Manifest.permission.RECEIVE_SMS || it == Manifest.permission.SEND_SMS }
        for (rule in ThreatDb.rules) {
            if (rule.id !in st.rules) continue
            val ctxOk = rule.need.all { when (it) {
                "a11y" -> declaresA11y; "admin" -> declaresAdmin; "sms" -> smsReq; "notstore" -> !fromStore
                "overlay" -> Manifest.permission.SYSTEM_ALERT_WINDOW in requested; "install" -> Manifest.permission.REQUEST_INSTALL_PACKAGES in requested
                else -> false } }
            if (!ctxOk) continue
            if (rule.sev >= 3 && r.verified == null) {
                confirmed = true
                r.threat = r.threat ?: (rule.name ?: "Malware")
                add("MALWARE: ${rule.text}", 100, "uninstall")
            } else sadd(rule.text, if (rule.sev >= 3) 30 else rule.pts)
        }
        if (!confirmed) st.rat?.let { sadd("Su código contiene la herramienta de control remoto «$it» (RAT)", 60) }
        if (st.targets.size >= 5) {
            sadd("Su código cita ${st.targets.size} apps de banca y criptomonedas (${st.targets.take(4).joinToString()}…): los troyanos bancarios llevan esa lista para saber a quién suplantar", 22)
            if (declaresA11y || Manifest.permission.SYSTEM_ALERT_WINDOW in requested) sadd("…y además puede leer la pantalla o dibujar encima de esas apps", 18)
        }
        st.packer?.let { sadd("Empaquetada con $it: su código real va cifrado para que no se pueda analizar", if (fromStore) 8 else 18) }
        val dyn = "dcl" in st.flags
        if (st.embedded.isNotEmpty() && dyn) {
            sadd("Lleva otro programa escondido (${st.embedded.first()}) y código para cargarlo: patrón «dropper»", 15)
            if (Manifest.permission.REQUEST_INSTALL_PACKAGES in requested) sadd("…y además pide permiso para instalar apps", 10)
        } else if (st.embedded.isNotEmpty()) sadd("Incluye un APK/DEX dentro de sus recursos (${st.embedded.first()})", 4)
        if ("tgbot" in st.flags) sadd("Envía datos a un bot de Telegram (canal habitual para robar información)", 20)
        if ("webhook" in st.flags) sadd("Envía datos a un webhook de Discord (canal habitual para robar información)", 15)
        if ("ddns" in st.flags) sadd("Se conecta a un túnel/DNS dinámico (ngrok, duckdns…), típico de servidores de control caseros", 12)
        if ("pastebin" in st.flags) sadd("Descarga instrucciones desde Pastebin", 5)
        if ("a11yact" in st.flags && declaresA11y && ("smsdb" in st.flags || "smsread" in st.flags || "screencap" in st.flags))
            sadd("Código para manejar la pantalla por accesibilidad junto con lectura de SMS o captura de pantalla", 15)
        if ("wipe" in st.flags && declaresAdmin) sadd("Puede borrar el dispositivo como administrador", 8)
        if ("keylog" in st.flags) sadd("Contiene un registrador de teclas (keylogger)", 12)
        if ("shellpm" in st.flags && "root" in st.flags) sadd("Intenta instalar/desinstalar apps con root", 8)
        if ("hideicon" in st.flags && "smsread" in st.flags && !fromStore) sadd("Puede ocultar su icono y lee los SMS entrantes", 8)
    }

    // ---------------------------------------------------------------- installed app

    fun analyze(ctx: Context, base: PackageInfo, c: ScanCtx, deep: Boolean = true): AppReport {
        val pm = ctx.packageManager
        val pkg = base.packageName
        val ai = base.applicationInfo!!
        val system = (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
        val label = try { pm.getApplicationLabel(ai).toString() } catch (_: Exception) { pkg }
        val r = AppReport(pkg, label, ai.uid, system)
        r.version = base.versionName ?: ""
        r.trusted = pkg in c.trusted
        val f = r.findings

        val req = base.requestedPermissions.orEmpty()
        val flags = base.requestedPermissionsFlags
        val granted = HashSet<String>()
        val requested = req.toHashSet()
        req.forEachIndexed { i, p ->
            if (flags != null && i < flags.size && (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) granted += p
        }

        val full = fullInfo(pm, pkg)
        val services = full?.services.orEmpty()
        val receivers = full?.receivers.orEmpty()
        val certs = certsOf(full)
        val vendorSigned = certs.sha256.any { it in c.sysCerts }
        val declaresA11y = services.any { it.permission == Manifest.permission.BIND_ACCESSIBILITY_SERVICE }
        val declaresNotif = services.any { it.permission == Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE }
        val declaresAdmin = receivers.any { it.permission == Manifest.permission.BIND_DEVICE_ADMIN }

        val inst = if (system) null else try {
            if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
            else @Suppress("DEPRECATION") pm.getInstallerPackageName(pkg)
        } catch (_: Exception) { null }
        r.installer = inst
        val fromStore = inst != null && inst in TRUSTED_INSTALLERS

        if (deep && !system) {
            val ho = c.staticCache.optJSONObject("#$pkg")
            r.sha256 = ho?.takeIf { it.optLong("t") == base.lastUpdateTime }?.optString("h")?.takeIf { it.length == 64 }
                ?: sha256(ai.sourceDir)?.also { c.staticCache.put("#$pkg", JSONObject().put("t", base.lastUpdateTime).put("h", it)) }
        }
        val st = if (deep && !system) staticFor(pkg, base.lastUpdateTime, listOf(ai.sourceDir) + ai.splitSourceDirs.orEmpty(), ai.className, c) else null

        // identidad primero: decide cuánto pesan los permisos
        val idFindings = ArrayList<Finding>()
        identityAndStatic(r, certs, vendorSigned, fromStore, st, declaresA11y, declaresAdmin, requested) { t, p, x -> idFindings += Finding(t, p, x) }
        val w = when { system -> 0.4; r.verified != null -> 0.5; else -> 1.0 }
        fun add(text: String, pts: Int, fix: String? = null) { f += Finding(text, (pts * w).toInt(), fix) }
        f += idFindings

        // --- accesibilidad / administrador / notificaciones (vectores principales de troyanos bancarios y stalkerware)
        val a11yOn = pkg in c.enabledA11y
        if (a11yOn) add("Servicio de ACCESIBILIDAD activo: puede leer la pantalla, pulsar botones y capturar lo que escribes", 30, "a11y")
        else if (declaresA11y) add("Incluye un servicio de accesibilidad (ahora desactivado)", 8)
        val adminOn = pkg in c.admins
        if (adminOn) add("Es ADMINISTRADOR del dispositivo: puede bloquear/borrar el móvil y resistirse a ser desinstalada", 25, "admin")
        else if (declaresAdmin) add("Puede pedir ser administrador del dispositivo", 6)
        val notifOn = c.enabledNotif?.contains(pkg) == true
        if (notifOn) add("Lee TODAS tus notificaciones (incluye códigos SMS/2FA y mensajes)", 15, "notif")
        else if (declaresNotif && c.enabledNotif == null) add("Puede leer notificaciones si se le concede el acceso", 4, "notif")

        // --- permisos
        val isSmsApp = pkg == c.defaultSms
        val sms = listOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS, Manifest.permission.SEND_SMS).filter { it in granted }
        if (sms.isNotEmpty() && !isSmsApp) add("Acceso a SMS concedido (${sms.joinToString { it.substringAfterLast('.') }}) sin ser tu app de mensajes", 20, "perms")
        if (Manifest.permission.READ_CALL_LOG in granted) add("Lee el registro de llamadas", 8, "perms")
        if (Manifest.permission.RECORD_AUDIO in granted) add("Puede grabar con el micrófono", 5, "perms")
        if (Manifest.permission.CAMERA in granted) add("Puede usar la cámara", 3, "perms")
        if (Manifest.permission.ACCESS_BACKGROUND_LOCATION in granted) add("Ubicación en segundo plano (te localiza aunque no la uses)", 12, "perms")
        else if (Manifest.permission.ACCESS_FINE_LOCATION in granted) add("Ubicación precisa", 2, "perms")
        if (Manifest.permission.READ_CONTACTS in granted) add("Lee tus contactos", 3, "perms")
        if (Manifest.permission.SYSTEM_ALERT_WINDOW in requested) {
            val on = opAllowed(ctx, "android:system_alert_window", ai.uid, pkg)
            if (on == true) add("Puede dibujar ENCIMA de otras apps (técnica de pantallas falsas de login)", 12, "overlay")
            else add("Pide dibujar sobre otras apps", 3)
        }
        if (Manifest.permission.REQUEST_INSTALL_PACKAGES in requested) {
            val on = opAllowed(ctx, "android:request_install_packages", ai.uid, pkg)
            if (on == true) add("Autorizada a INSTALAR otras apps (patrón «dropper»)", 15, "install")
            else add("Pide instalar otras apps", 4)
        }
        if ("android.permission.BIND_VPN_SERVICE" in services.mapNotNull { it.permission }) add("Puede crear una VPN y ver tu tráfico", 6)
        if (Manifest.permission.RECEIVE_BOOT_COMPLETED in requested) add("Se ejecuta al encender el móvil", 2)
        if (Manifest.permission.QUERY_ALL_PACKAGES in requested) add("Enumera todas tus apps instaladas", 2)
        if (Build.VERSION.SDK_INT >= 30 && "android.permission.MANAGE_EXTERNAL_STORAGE" in requested) add("Pide acceso a TODOS los archivos", 6)

        // --- combinaciones
        if ((a11yOn || declaresA11y) && Manifest.permission.SYSTEM_ALERT_WINDOW in requested && (sms.isNotEmpty() || notifOn))
            add("Combinación típica de TROYANO BANCARIO: accesibilidad + superposición + SMS/notificaciones", 25)
        if (Manifest.permission.RECORD_AUDIO in granted && Manifest.permission.ACCESS_BACKGROUND_LOCATION in granted && (sms.isNotEmpty() || Manifest.permission.READ_CALL_LOG in granted))
            add("Combinación típica de STALKERWARE: micrófono + ubicación en 2º plano + SMS/llamadas", 20)

        if (!system) {
            if (inst == null) add("Instalada desde un APK suelto (origen desconocido)", 15)
            else if (!fromStore) add("Instalada por «${labelOf(ctx, inst)}», no por una tienda oficial", 10)

            if (pm.getLaunchIntentForPackage(pkg) == null && !declaresA11y && services.none { it.permission == "android.permission.BIND_INPUT_METHOD" || it.permission == "android.permission.BIND_WALLPAPER" || it.permission == "android.permission.BIND_QUICK_SETTINGS_TILE" })
                add("No tiene icono en el lanzador (app oculta)", if (fromStore) 5 else 15)
            if ((ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) add("Compilada en modo depuración (no es una versión de tienda)", 6)
            if (ai.targetSdkVersion < 23) add("Apunta a Android antiguo (targetSdk ${ai.targetSdkVersion}) para obtener permisos sin preguntar", 15)
            else if (ai.targetSdkVersion < 28) add("targetSdk antiguo (${ai.targetSdkVersion})", 4)
            if (certs.debug) add("Firmada con el certificado de depuración genérico", 10)

            val ageDays = (System.currentTimeMillis() - base.firstInstallTime) / DAY
            if (ageDays <= 3 && f.sumOf { it.points } >= 20) add("Instalada hace ${ageDays} día(s)", 5)
        }

        // --- comportamiento (uso + red)
        c.usage[pkg]?.let { (fg, fgs) -> r.fgMinutes7d = fg; r.fgServiceMinutes7d = fgs }
        c.net[ai.uid]?.let { n -> r.bgRxBytes = n.bgRx; r.bgTxBytes = n.bgTx; r.fgRxBytes = n.fgRx; r.fgTxBytes = n.fgTx }
        if (!system && ai.uid >= Process.FIRST_APPLICATION_UID) {
            val mb = 1024L * 1024
            val unused = r.fgMinutes7d in 0..5
            if (r.bgTxBytes > 50 * mb && unused) add("Envió ${fmtBytes(r.bgTxBytes)} en segundo plano esta semana sin que la usaras (posible exfiltración)", 25)
            else if (r.bgTxBytes > 200 * mb && r.bgTxBytes > r.bgRxBytes) add("Sube muchos datos en segundo plano (${fmtBytes(r.bgTxBytes)} en 7 días)", 10)
            if (r.bgRxBytes > 500 * mb && unused) add("Descargó ${fmtBytes(r.bgRxBytes)} en segundo plano sin usarla", 8)
            if (r.fgServiceMinutes7d > 24 * 60 && unused) add("Se mantuvo activa ${r.fgServiceMinutes7d / 60} h en segundo plano esta semana sin abrirla", 10)
        }
        // contactó con un servidor de control conocido (lo vio el Escudo web)
        c.netIoc.optJSONObject(pkg)?.takeIf { System.currentTimeMillis() - it.optLong("t") < 30 * DAY }?.let { o ->
            val strong = !system && !fromStore && r.verified == null
            f += Finding("Intentó conectar con ${o.optString("d")}, servidor del ${o.optString("l", "malware")} «${o.optString("n")}» (${SimpleDateFormat("dd/MM", Locale.getDefault()).format(java.util.Date(o.optLong("t")))})",
                if (strong) 70 else 25, if (strong) "uninstall" else null)
        }
        // VirusTotal en caché (sin gastar cuota)
        r.sha256?.let { h -> VirusTotal.cached(ctx, h)?.let { applyVt(r, it) } }
        return r
    }

    fun applyVt(r: AppReport, v: VirusTotal.Result) {
        r.findings.removeAll { it.text.startsWith("VirusTotal:") }
        r.vtResult = v.text()
        if (!v.known) return
        if (v.malicious >= 5) { r.threat = r.threat ?: (v.name?.takeIf { it.isNotBlank() } ?: "Malware (VirusTotal)"); r.findings += Finding("VirusTotal: ${v.malicious} de ${v.total} antivirus la detectan como MALWARE", 80, "uninstall") }
        else if (v.malicious >= 2) r.findings += Finding("VirusTotal: ${v.malicious} antivirus la marcan como maliciosa", 40, "uninstall")
        else if (v.malicious == 1) r.findings += Finding("VirusTotal: 1 antivirus la marca (suele ser falso positivo)", 8)
        else if (v.total > 0) r.findings += Finding("VirusTotal: limpia en ${v.total} antivirus", -10)
    }

    // ---------------------------------------------------------------- APK file (not installed)

    @Suppress("DEPRECATION")
    fun analyzeApk(ctx: Context, file: File): AppReport? {
        ThreatDb.ensure(ctx)
        val pm = ctx.packageManager
        val path = file.absolutePath
        val baseFlags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        var pi: PackageInfo? = null
        for (sig in listOf(if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else 0, PackageManager.GET_SIGNATURES, 0)) {
            pi = try { pm.getPackageArchiveInfo(path, baseFlags or sig) } catch (_: Exception) { null }
            if (pi != null && (sig == 0 || certsOf(pi).sha256.isNotEmpty())) break
        }
        val info = pi ?: return null
        val ai = info.applicationInfo ?: return null
        ai.sourceDir = path; ai.publicSourceDir = path
        val label = try { pm.getApplicationLabel(ai).toString() } catch (_: Exception) { info.packageName }
        val r = AppReport(info.packageName, label, -1, false)
        r.apkPath = path
        r.version = info.versionName ?: ""
        r.sha256 = sha256(path)
        val certs = certsOf(info)
        // una actualización de Centinela firmada con nuestra misma clave: sus propias reglas no cuentan como hallazgos
        if (info.packageName == ctx.packageName && certs.sha256.isNotEmpty() && certs.sha256.any { it in certsOf(fullInfo(pm, ctx.packageName)).sha256 }) {
            r.verified = "Centinela"
            return r
        }
        val vendorSigned = certs.sha256.any { it in systemCerts(ctx) }
        val requested = info.requestedPermissions.orEmpty().toHashSet()
        val services = info.services.orEmpty(); val receivers = info.receivers.orEmpty()
        val declaresA11y = services.any { it.permission == Manifest.permission.BIND_ACCESSIBILITY_SERVICE }
        val declaresNotif = services.any { it.permission == Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE }
        val declaresAdmin = receivers.any { it.permission == Manifest.permission.BIND_DEVICE_ADMIN }
        val st = StaticAnalyzer.analyze(listOf(path), ai.className)
        val f = r.findings
        fun add(t: String, p: Int, x: String? = null) { f += Finding(t, p, x) }
        identityAndStatic(r, certs, vendorSigned, false, st, declaresA11y, declaresAdmin, requested) { t, p, x -> add(t, p, if (x == "uninstall") "delete" else x) }
        val w = if (r.verified != null) 0.4 else 1.0
        fun padd(t: String, p: Int) = add(t, (p * w).toInt())
        if (declaresA11y) padd("Pedirá ACCESIBILIDAD: podría leer la pantalla y pulsar por ti", 15)
        if (declaresAdmin) padd("Pedirá ser administrador del dispositivo", 10)
        if (declaresNotif) padd("Pedirá leer tus notificaciones (códigos 2FA incluidos)", 8)
        val sms = listOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS, Manifest.permission.SEND_SMS).filter { it in requested }
        if (sms.isNotEmpty()) padd("Pide acceso a tus SMS", 12)
        if (Manifest.permission.SYSTEM_ALERT_WINDOW in requested) padd("Pide dibujar sobre otras apps (pantallas falsas)", 6)
        if (Manifest.permission.REQUEST_INSTALL_PACKAGES in requested) padd("Pide instalar otras apps", 8)
        if (Manifest.permission.READ_CALL_LOG in requested) padd("Pide leer el registro de llamadas", 5)
        if (Manifest.permission.ACCESS_BACKGROUND_LOCATION in requested) padd("Pide ubicación en segundo plano", 6)
        if (Manifest.permission.RECORD_AUDIO in requested) padd("Pide el micrófono", 3)
        if (declaresA11y && Manifest.permission.SYSTEM_ALERT_WINDOW in requested && (sms.isNotEmpty() || declaresNotif))
            padd("Combinación típica de TROYANO BANCARIO: accesibilidad + superposición + SMS/notificaciones", 30)
        if (Manifest.permission.RECORD_AUDIO in requested && Manifest.permission.ACCESS_BACKGROUND_LOCATION in requested && (sms.isNotEmpty() || Manifest.permission.READ_CALL_LOG in requested))
            padd("Combinación típica de STALKERWARE: micrófono + ubicación en 2º plano + SMS/llamadas", 20)
        if (ai.targetSdkVersion < 23) padd("Apunta a Android antiguo (targetSdk ${ai.targetSdkVersion}) para obtener permisos sin preguntar", 15)
        if (certs.debug) padd("Firmada con el certificado de depuración genérico", 10)
        if (certs.sha256.isEmpty()) add("No se pudo leer su firma", 5)
        // ¿sustituiría a una app instalada con otra firma?
        try {
            val cur = certsOf(fullInfo(pm, info.packageName))
            if (cur.sha256.isNotEmpty() && certs.sha256.isNotEmpty() && cur.sha256.none { it in certs.sha256 })
                add("Ya tienes instalada «${labelOf(ctx, info.packageName)}» con OTRA firma: este archivo no es del mismo autor", 25)
        } catch (_: Exception) {}
        r.sha256?.let { h -> VirusTotal.cached(ctx, h)?.let { applyVt(r, it) } }
        return r
    }

    fun sha256(path: String?): String? = try {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(path!!).use { s ->
            val buf = ByteArray(1 shl 16)
            while (true) { val n = s.read(buf); if (n <= 0) break; md.update(buf, 0, n) }
        }
        hex(md.digest())
    } catch (_: Exception) { null }

    fun fmtBytes(b: Long): String = when {
        b >= 1L shl 30 -> "%.1f GB".format(b / (1024.0 * 1024 * 1024))
        b >= 1L shl 20 -> "%.1f MB".format(b / (1024.0 * 1024))
        b >= 1L shl 10 -> "%.0f KB".format(b / 1024.0)
        else -> "$b B"
    }
}

/** Análisis completo reutilizable (interfaz y tarea programada), con resultados persistentes. */
object ScanRunner {
    class Result(val device: DeviceReport, val apps: List<AppReport>, val total: Int, val time: Long)
    @Volatile var running = false

    fun run(ctx: Context, progress: (Int, Int, String) -> Unit = { _, _, _ -> }): Result? {
        if (running) return null
        running = true
        try {
            val dev = Scanner.scanDevice(ctx)
            progress(0, 1, "Recopilando actividad y tráfico…")
            val c = Scanner.buildContext(ctx)
            val pkgs = Scanner.installedPackages(ctx).filter { it.packageName != ctx.packageName && it.applicationInfo != null }
            val out = ArrayList<AppReport>()
            pkgs.forEachIndexed { i, p ->
                if (i % 3 == 0) progress(i, pkgs.size, Scanner.labelOf(ctx, p.packageName))
                try { out += Scanner.analyze(ctx, p, c) } catch (_: Throwable) {}
            }
            Scanner.saveStaticCache(ctx, c)
            out.sortByDescending { it.score + (if (it.threat != null) 1000 else 0) }
            val res = Result(dev, out, pkgs.size, System.currentTimeMillis())
            save(ctx, res)
            return res
        } finally { running = false }
    }

    fun save(ctx: Context, r: Result) {
        val o = JSONObject().put("time", r.time).put("total", r.total)
            .put("device", JSONArray().apply { r.device.findings.forEach { put(JSONObject().put("t", it.text).put("p", it.points).put("x", it.fix ?: "")) } })
            .put("apps", JSONArray().apply { r.apps.forEach { put(it.toJson()) } })
        Store.write(ctx, "last_scan.json", o.toString())
    }

    fun load(ctx: Context): Result? = try {
        val o = JSONObject(Store.read(ctx, "last_scan.json")!!)
        val d = o.getJSONArray("device"); val a = o.getJSONArray("apps")
        val trusted = Prefs.trusted(ctx)
        Result(DeviceReport((0 until d.length()).map { d.getJSONObject(it).let { f -> Finding(f.getString("t"), f.optInt("p"), f.optString("x").ifBlank { null }) } }),
            (0 until a.length()).map { AppReport.fromJson(a.getJSONObject(it)).apply { this.trusted = pkg in trusted } }, o.optInt("total"), o.optLong("time"))
    } catch (_: Exception) { null }

    /** Nota global 0-100 (100 = todo bien). */
    fun globalScore(ctx: Context, r: Result?): Int {
        if (r == null) return -1
        var s = 100.0 - r.device.score * 0.5
        for (a in r.apps) { if (a.system && a.threat == null) continue; s -= when { a.threat != null -> 45.0; a.level == 2 -> 12.0; a.level == 1 -> 3.0; else -> 0.0 } }
        s -= minOf(30, FileScanner.pending(ctx).count { it.level == 2 } * 10)
        if (!Prefs.monitor(ctx)) s -= 5
        if (!Prefs.webShield(ctx)) s -= 5
        return s.toInt().coerceIn(0, 100)
    }

    fun addHistory(ctx: Context, r: Result, auto: Boolean) {
        val h = Store.arr(ctx, "history.json")
        h.put(JSONObject().put("time", r.time).put("total", r.total).put("score", globalScore(ctx, r)).put("auto", auto)
            .put("high", r.apps.count { it.level == 2 }).put("mid", r.apps.count { it.level == 1 }).put("threats", r.apps.count { it.threat != null }))
        val trimmed = JSONArray(); val from = maxOf(0, h.length() - 60)
        for (i in from until h.length()) trimmed.put(h.get(i))
        Store.write(ctx, "history.json", trimmed.toString())
    }

    /** Consulta VirusTotal para las apps sin resultado en caché (las más sospechosas primero). */
    fun vtPass(ctx: Context, r: Result, max: Int, progress: (Int, Int, String) -> Unit = { _, _, _ -> }): Int {
        val key = Prefs.vtKey(ctx)
        if (key.isBlank()) return 0
        val targets = r.apps.filter { it.sha256 != null && !it.system && it.vtResult == null }.take(max)
        var done = 0
        for ((i, a) in targets.withIndex()) {
            if (i > 0) Thread.sleep(15500)
            progress(i + 1, targets.size, a.label)
            val v = VirusTotal.lookup(ctx, key, a.sha256!!) ?: break
            Scanner.applyVt(a, v); done++
            if (a.threat != null) EventLog.add(ctx, "VirusTotal confirma malware: ${a.label} (${a.pkg})")
        }
        if (done > 0) save(ctx, r)
        return done
    }
}
