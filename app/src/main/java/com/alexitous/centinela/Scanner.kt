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
import android.os.Build
import android.os.Process
import android.provider.Settings
import android.provider.Telephony
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale

data class Finding(val text: String, val points: Int)

class AppReport(
    val pkg: String,
    val label: String,
    val uid: Int,
    val system: Boolean,
    val findings: MutableList<Finding> = mutableListOf(),
) {
    var sha256: String? = null
    var installer: String? = null
    var fgMinutes7d: Long = -1
    var fgServiceMinutes7d: Long = -1
    var bgRxBytes: Long = 0
    var bgTxBytes: Long = 0
    var fgRxBytes: Long = 0
    var fgTxBytes: Long = 0
    var vtResult: String? = null
    val score: Int get() = findings.sumOf { it.points }.coerceIn(0, 100)
    val level: Int get() = when { score >= 60 -> 2; score >= 30 -> 1; else -> 0 }
}

data class DeviceReport(val findings: List<Finding>) {
    val score: Int get() = findings.sumOf { it.points }.coerceIn(0, 100)
}

data class NetUse(var bgRx: Long = 0, var bgTx: Long = 0, var fgRx: Long = 0, var fgTx: Long = 0)

object Scanner {
    private const val DAY = 24L * 3600 * 1000

    private val TRUSTED_INSTALLERS = setOf(
        "com.android.vending", "com.google.android.feedback", "com.amazon.venezia",
        "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.xiaomi.market",
        "com.xiaomi.mipicks", "com.heytap.market", "com.oppo.market", "com.bbk.appstore",
        "com.vivo.appstore", "org.fdroid.fdroid", "com.aurora.store", "com.google.android.packageinstaller.playstore",
    )
    private val SPOOF_WORDS = listOf(
        "google", "android", "system", "sistema", "update", "actualiza", "play store", "chrome",
        "whatsapp", "banco", "bank", "security", "seguridad", "service", "servicio", "flash player", "correos", "dhl", "fedex",
    )
    private val TRUSTED_PREFIXES = listOf(
        "com.google.", "com.android.", "android", "com.samsung.", "com.sec.", "com.miui.", "com.xiaomi.",
        "com.huawei.", "com.oneplus.", "com.oppo.", "com.coloros.", "com.motorola.", "com.whatsapp", "com.facebook.",
        "com.microsoft.", "org.mozilla.", "com.opera.", "com.brave.", "com.alexitous.",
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

    // ---------------------------------------------------------------- device

    fun scanDevice(ctx: Context): DeviceReport {
        val f = mutableListOf<Finding>()
        val cr = ctx.contentResolver
        try {
            if (Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1)
                f += Finding("Depuración USB activada: cualquiera con un cable puede instalar o extraer datos", 15)
            if (Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
                f += Finding("Opciones de desarrollador activadas", 5)
        } catch (_: Exception) {}
        val km = ctx.getSystemService(KeyguardManager::class.java)
        if (!km.isDeviceSecure) f += Finding("El móvil no tiene bloqueo de pantalla (PIN, patrón o huella)", 25)
        try {
            val patch = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(Build.VERSION.SECURITY_PATCH)
            if (patch != null) {
                val months = (System.currentTimeMillis() - patch.time) / (30 * DAY)
                if (months >= 12) f += Finding("Parche de seguridad muy antiguo (${Build.VERSION.SECURITY_PATCH}, hace $months meses)", 20)
                else if (months >= 4) f += Finding("Parche de seguridad desactualizado (${Build.VERSION.SECURITY_PATCH}, hace $months meses)", 8)
            }
        } catch (_: Exception) {}
        val suPaths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sbin/su", "/vendor/bin/su", "/data/local/xbin/su", "/data/local/bin/su", "/system/app/Superuser.apk")
        if (suPaths.any { File(it).exists() } || Build.TAGS?.contains("test-keys") == true)
            f += Finding("Indicios de root: las apps con root pueden saltarse todas las protecciones de Android", 20)
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        val admins = dpm.activeAdmins.orEmpty().map { it.packageName }.filter { it != ctx.packageName }
        if (admins.isNotEmpty()) f += Finding("Administradores de dispositivo activos: ${admins.joinToString { labelOf(ctx, it) }}", 0)
        if (!hasUsageAccess(ctx)) f += Finding("Sin «Acceso de uso»: no puedo medir actividad ni datos por app (concédelo arriba)", 0)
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

    // ---------------------------------------------------------------- apps

    fun labelOf(ctx: Context, pkg: String): String = try {
        val pm = ctx.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
    } catch (_: Exception) { pkg }

    @Suppress("DEPRECATION")
    fun installedPackages(ctx: Context): List<PackageInfo> =
        ctx.packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS)

    class Context2(
        val enabledA11y: Set<String>,
        val enabledNotif: Set<String>?,
        val admins: Set<String>,
        val defaultSms: String?,
        val usage: Map<String, Pair<Long, Long>>,
        val net: Map<Int, NetUse>,
    )

    fun buildContext(ctx: Context): Context2 {
        val cr = ctx.contentResolver
        val a11y = (Settings.Secure.getString(cr, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: "")
            .split(':').mapNotNull { it.substringBefore('/').takeIf { p -> p.isNotBlank() } }.toSet()
        val notif = try {
            (Settings.Secure.getString(cr, "enabled_notification_listeners") ?: "")
                .split(':').mapNotNull { it.substringBefore('/').takeIf { p -> p.isNotBlank() } }.toSet()
        } catch (_: Exception) { null }
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        val admins = dpm.activeAdmins.orEmpty().map { it.packageName }.toSet()
        val sms = try { Telephony.Sms.getDefaultSmsPackage(ctx) } catch (_: Exception) { null }
        val end = System.currentTimeMillis()
        return Context2(a11y, notif, admins, sms, usageMap(ctx), netMap(ctx, end - 7 * DAY, end))
    }

    fun analyze(ctx: Context, base: PackageInfo, c: Context2, withHash: Boolean = true): AppReport {
        val pm = ctx.packageManager
        val pkg = base.packageName
        val ai = base.applicationInfo!!
        val system = (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
        val label = try { pm.getApplicationLabel(ai).toString() } catch (_: Exception) { pkg }
        val r = AppReport(pkg, label, ai.uid, system)
        val f = r.findings
        val w = if (system) 0.4 else 1.0
        fun add(text: String, pts: Int) { f += Finding(text, (pts * w).toInt()) }

        val req = base.requestedPermissions.orEmpty()
        val flags = base.requestedPermissionsFlags
        val granted = HashSet<String>()
        val requested = req.toHashSet()
        req.forEachIndexed { i, p ->
            if (flags != null && i < flags.size && (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) granted += p
        }

        // full info: components + signatures
        val full: PackageInfo? = try {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or
                (if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES))
        } catch (_: Exception) { null }
        val services = full?.services.orEmpty()
        val receivers = full?.receivers.orEmpty()
        val declaresA11y = services.any { it.permission == Manifest.permission.BIND_ACCESSIBILITY_SERVICE }
        val declaresNotif = services.any { it.permission == Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE }
        val declaresAdmin = receivers.any { it.permission == Manifest.permission.BIND_DEVICE_ADMIN }

        // --- accessibility / admin / notifications (the main banking-trojan & stalkerware vectors)
        val a11yOn = pkg in c.enabledA11y
        if (a11yOn) add("Servicio de ACCESIBILIDAD activo: puede leer la pantalla, pulsar botones y capturar lo que escribes", 30)
        else if (declaresA11y) add("Incluye un servicio de accesibilidad (ahora desactivado)", 8)
        val adminOn = pkg in c.admins
        if (adminOn) add("Es ADMINISTRADOR del dispositivo: puede bloquear/borrar el móvil y resistirse a ser desinstalada", 25)
        else if (declaresAdmin) add("Puede pedir ser administrador del dispositivo", 6)
        val notifOn = c.enabledNotif?.contains(pkg) == true
        if (notifOn) add("Lee TODAS tus notificaciones (incluye códigos SMS/2FA y mensajes)", 15)
        else if (declaresNotif && c.enabledNotif == null) add("Puede leer notificaciones si se le concede el acceso", 4)

        // --- permissions
        val isSmsApp = pkg == c.defaultSms
        val sms = listOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS, Manifest.permission.SEND_SMS).filter { it in granted }
        if (sms.isNotEmpty() && !isSmsApp) add("Acceso a SMS concedido (${sms.joinToString { it.substringAfterLast('.') }}) sin ser tu app de mensajes", 20)
        if (Manifest.permission.READ_CALL_LOG in granted) add("Lee el registro de llamadas", 8)
        if (Manifest.permission.RECORD_AUDIO in granted) add("Puede grabar con el micrófono", 5)
        if (Manifest.permission.CAMERA in granted) add("Puede usar la cámara", 3)
        if (Manifest.permission.ACCESS_BACKGROUND_LOCATION in granted) add("Ubicación en segundo plano (te localiza aunque no la uses)", 12)
        else if (Manifest.permission.ACCESS_FINE_LOCATION in granted) add("Ubicación precisa", 2)
        if (Manifest.permission.READ_CONTACTS in granted) add("Lee tus contactos", 3)
        if (Manifest.permission.SYSTEM_ALERT_WINDOW in requested) {
            val on = opAllowed(ctx, "android:system_alert_window", ai.uid, pkg)
            if (on == true) add("Puede dibujar ENCIMA de otras apps (técnica de pantallas falsas de login)", 12)
            else add("Pide dibujar sobre otras apps", 3)
        }
        if (Manifest.permission.REQUEST_INSTALL_PACKAGES in requested) {
            val on = opAllowed(ctx, "android:request_install_packages", ai.uid, pkg)
            if (on == true) add("Autorizada a INSTALAR otras apps (patrón «dropper»)", 15)
            else add("Pide instalar otras apps", 4)
        }
        if ("android.permission.BIND_VPN_SERVICE" in services.mapNotNull { it.permission }) add("Puede crear una VPN y ver tu tráfico", 6)
        if (Manifest.permission.RECEIVE_BOOT_COMPLETED in requested) add("Se ejecuta al encender el móvil", 2)
        if (Manifest.permission.QUERY_ALL_PACKAGES in requested) add("Enumera todas tus apps instaladas", 2)
        if (Build.VERSION.SDK_INT >= 30 && "android.permission.MANAGE_EXTERNAL_STORAGE" in requested) add("Pide acceso a TODOS los archivos", 6)

        // --- combos
        if ((a11yOn || declaresA11y) && Manifest.permission.SYSTEM_ALERT_WINDOW in requested && (sms.isNotEmpty() || notifOn))
            add("Combinación típica de TROYANO BANCARIO: accesibilidad + superposición + SMS/notificaciones", 25)
        if (Manifest.permission.RECORD_AUDIO in granted && Manifest.permission.ACCESS_BACKGROUND_LOCATION in granted && (sms.isNotEmpty() || Manifest.permission.READ_CALL_LOG in granted))
            add("Combinación típica de STALKERWARE: micrófono + ubicación en 2º plano + SMS/llamadas", 20)

        if (!system) {
            // --- install source
            val inst = try {
                if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
                else @Suppress("DEPRECATION") pm.getInstallerPackageName(pkg)
            } catch (_: Exception) { null }
            r.installer = inst
            if (inst == null) add("Instalada desde un APK suelto (origen desconocido)", 15)
            else if (inst !in TRUSTED_INSTALLERS) add("Instalada por «${labelOf(ctx, inst)}», no por una tienda oficial", 10)

            // --- hidden / spoofed
            if (pm.getLaunchIntentForPackage(pkg) == null && !declaresA11y && services.none { it.permission == "android.permission.BIND_INPUT_METHOD" })
                add("No tiene icono en el lanzador (app oculta)", 15)
            val low = label.lowercase()
            if (SPOOF_WORDS.any { low.contains(it) } && TRUSTED_PREFIXES.none { pkg.startsWith(it) })
                add("Su nombre «$label» imita a una app de sistema/conocida pero el paquete es $pkg", 20)
            if ((ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) add("Compilada en modo depuración (no es una versión de tienda)", 6)
            if (ai.targetSdkVersion < 23) add("Apunta a Android antiguo (targetSdk ${ai.targetSdkVersion}) para obtener permisos sin preguntar", 15)
            else if (ai.targetSdkVersion < 28) add("targetSdk antiguo (${ai.targetSdkVersion})", 4)

            // --- certificate
            try {
                val sigs = if (Build.VERSION.SDK_INT >= 28) full?.signingInfo?.apkContentsSigners
                else @Suppress("DEPRECATION") full?.signatures
                val cert = sigs?.firstOrNull()?.let {
                    CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(it.toByteArray())) as X509Certificate
                }
                val dn = cert?.subjectX500Principal?.name ?: ""
                if (dn.contains("Android Debug", true)) add("Firmada con el certificado de depuración genérico", 10)
            } catch (_: Exception) {}

            // --- age
            val ageDays = (System.currentTimeMillis() - base.firstInstallTime) / DAY
            if (ageDays <= 3 && f.sumOf { it.points } >= 20) add("Instalada hace ${ageDays} día(s)", 5)
        }

        // --- behaviour (usage + network)
        c.usage[pkg]?.let { (fg, fgs) -> r.fgMinutes7d = fg; r.fgServiceMinutes7d = fgs }
        c.net[ai.uid]?.let { n ->
            // shared uids (e.g. system) are ambiguous: only judge apps with their own uid
            r.bgRxBytes = n.bgRx; r.bgTxBytes = n.bgTx; r.fgRxBytes = n.fgRx; r.fgTxBytes = n.fgTx
        }
        if (!system && ai.uid >= Process.FIRST_APPLICATION_UID) {
            val mb = 1024L * 1024
            val unused = r.fgMinutes7d in 0..5
            if (r.bgTxBytes > 50 * mb && unused) add("Envió ${fmtBytes(r.bgTxBytes)} en segundo plano esta semana sin que la usaras (posible exfiltración)", 25)
            else if (r.bgTxBytes > 200 * mb && r.bgTxBytes > r.bgRxBytes) add("Sube muchos datos en segundo plano (${fmtBytes(r.bgTxBytes)} en 7 días)", 10)
            if (r.bgRxBytes > 500 * mb && unused) add("Descargó ${fmtBytes(r.bgRxBytes)} en segundo plano sin usarla", 8)
            if (r.fgServiceMinutes7d > 24 * 60 && unused) add("Se mantuvo activa ${r.fgServiceMinutes7d / 60} h en segundo plano esta semana sin abrirla", 10)
        }

        if (withHash && !system) r.sha256 = sha256(ai.sourceDir)
        return r
    }

    fun sha256(path: String?): String? = try {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(path!!).use { s ->
            val buf = ByteArray(1 shl 16)
            while (true) { val n = s.read(buf); if (n <= 0) break; md.update(buf, 0, n) }
        }
        md.digest().joinToString("") { "%02x".format(it) }
    } catch (_: Exception) { null }

    fun fmtBytes(b: Long): String = when {
        b >= 1L shl 30 -> "%.1f GB".format(b / (1024.0 * 1024 * 1024))
        b >= 1L shl 20 -> "%.1f MB".format(b / (1024.0 * 1024))
        b >= 1L shl 10 -> "%.0f KB".format(b / 1024.0)
        else -> "$b B"
    }
}
