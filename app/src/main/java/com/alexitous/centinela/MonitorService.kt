package com.alexitous.centinela

import android.Manifest
import android.app.Service
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.hardware.camera2.CameraManager
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.net.VpnService
import android.os.Build
import android.os.Environment
import android.os.FileObserver
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import android.provider.Telephony
import java.io.File
import kotlin.concurrent.thread

/**
 * Vigilancia en tiempo real:
 *  - una app obtiene accesibilidad / administrador / lectura de notificaciones / SMS por defecto
 *  - cámara o micrófono usados con la pantalla apagada, o por una app que no es la que está en pantalla
 *  - análisis inmediato de cada app instalada o actualizada y de cada APK descargado
 *  - subidas de datos anómalas en segundo plano
 */
class MonitorService : Service() {
    private lateinit var worker: Handler
    private lateinit var thread: HandlerThread
    private var cameraCb: CameraManager.AvailabilityCallback? = null
    private var audioCb: AudioManager.AudioRecordingCallback? = null
    private var pkgReceiver: BroadcastReceiver? = null
    private var settingsObs: ContentObserver? = null
    private val fileObservers = ArrayList<FileObserver>()
    private val openCameras = HashSet<String>()
    private var micActive = false
    private var lastSoftAlert = 0L
    private var usageWarned = false
    private val scannedFiles = HashMap<String, Long>()
    private var mediaObs: ContentObserver? = null
    private var watchingDl = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val n = Notify.ongoing(this, "Centinela vigilando", "Permisos críticos, cámara, micrófono, apps nuevas y descargas")
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE) else startForeground(1, n)
        } catch (e: Exception) { EventLog.add(this, "No se pudo iniciar la vigilancia: ${e.message}"); stopSelf(); return }
        alive = true
        thread = HandlerThread("centinela").apply { start() }
        worker = Handler(thread.looper)

        val cm = getSystemService(CameraManager::class.java)
        cameraCb = object : CameraManager.AvailabilityCallback() {
            override fun onCameraUnavailable(cameraId: String) {
                if (openCameras.add(cameraId) && openCameras.size == 1) worker.postDelayed({ if (openCameras.isNotEmpty()) hardwareEvent("Cámara", "CAMERA", Manifest.permission.CAMERA) }, 700)
            }
            override fun onCameraAvailable(cameraId: String) { openCameras.remove(cameraId) }
        }
        cm.registerAvailabilityCallback(cameraCb!!, worker)

        val am = getSystemService(AudioManager::class.java)
        audioCb = object : AudioManager.AudioRecordingCallback() {
            override fun onRecordingConfigChanged(configs: MutableList<AudioRecordingConfiguration>?) {
                // 1999 = HOTWORD («Ok Google»): escucha de bajo consumo del sistema, no es una grabación
                val active = configs.orEmpty().any { it.clientAudioSource != 1999 }
                if (active && !micActive) worker.postDelayed({ if (micActive) hardwareEvent("Micrófono", "RECORD_AUDIO", Manifest.permission.RECORD_AUDIO) }, 700)
                micActive = active
            }
        }
        am.registerAudioRecordingCallback(audioCb!!, worker)

        pkgReceiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val pkg = i.data?.schemeSpecificPart ?: return
                val replacing = i.getBooleanExtra(Intent.EXTRA_REPLACING, false)
                worker.postDelayed({ scanNew(pkg, replacing) }, 1500)
            }
        }
        val filter = IntentFilter().apply { addAction(Intent.ACTION_PACKAGE_ADDED); addDataScheme("package") }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(pkgReceiver, filter, RECEIVER_EXPORTED) else registerReceiver(pkgReceiver, filter)

        // permisos críticos: aviso en el momento en que cambian
        settingsObs = object : ContentObserver(worker) {
            override fun onChange(selfChange: Boolean) { worker.removeCallbacks(stateCheck); worker.postDelayed(stateCheck, 800) }
        }
        try {
            contentResolver.registerContentObserver(Settings.Secure.getUriFor(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES), false, settingsObs!!)
            contentResolver.registerContentObserver(Settings.Secure.getUriFor("enabled_notification_listeners"), false, settingsObs!!)
        } catch (_: Throwable) {}

        worker.post(stateCheck)
        worker.postDelayed(tick, 60_000)
        worker.postDelayed(netCheck, 90_000)
        worker.post { watchDownloads() }
        EventLog.add(this, "Vigilancia en tiempo real iniciada")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        alive = false
        cameraCb?.let { getSystemService(CameraManager::class.java).unregisterAvailabilityCallback(it) }
        audioCb?.let { getSystemService(AudioManager::class.java).unregisterAudioRecordingCallback(it) }
        pkgReceiver?.let { try { unregisterReceiver(it) } catch (_: Exception) {} }
        settingsObs?.let { contentResolver.unregisterContentObserver(it) }
        fileObservers.forEach { it.stopWatching() }
        mediaObs?.let { contentResolver.unregisterContentObserver(it) }
        if (::worker.isInitialized) { worker.removeCallbacksAndMessages(null); thread.quitSafely() }
        EventLog.add(this, "Vigilancia en tiempo real detenida")
        super.onDestroy()
    }

    // ------------------------------------------------------------------ permisos críticos

    private val stateCheck = Runnable { try { checkState() } catch (_: Throwable) {} }
    private val tick = object : Runnable {
        override fun run() {
            try { checkState() } catch (_: Throwable) {}
            try { if (!watchingDl) watchDownloads() else pollDownloads(false) } catch (_: Throwable) {}
            if (!Scanner.hasUsageAccess(this@MonitorService)) {
                if (!usageWarned) { usageWarned = true; Notify.alert(this@MonitorService, "Centinela ha perdido el «Acceso de uso»", "Sin él no puedo ver la actividad de las apps. Si no lo quitaste tú, alguna app puede haberlo hecho: revísalo.", tab = 0) }
            } else usageWarned = false
            worker.postDelayed(this, 60_000)
        }
    }

    private fun checkState() {
        val now = mapOf(
            "a11y" to Scanner.enabledA11y(this), "notif" to (Scanner.enabledNotif(this) ?: emptySet()), "admin" to Scanner.activeAdmins(this),
            "sms" to setOfNotNull(try { Telephony.Sms.getDefaultSmsPackage(this) } catch (_: Exception) { null }))
        val p = Prefs.get(this)
        val first = !p.getBoolean("st_init", false)
        val ed = p.edit()
        for ((k, cur) in now) {
            val prev = p.getStringSet("st_$k", emptySet()) ?: emptySet()
            if (!first) for (pkg in cur - prev) if (pkg != packageName) privilegeGained(k, pkg)
            if (cur != prev) ed.putStringSet("st_$k", HashSet(cur))
        }
        ed.putBoolean("st_init", true).apply()
    }

    private fun privilegeGained(kind: String, pkg: String) {
        val what = when (kind) {
            "a11y" -> "ACCESIBILIDAD (puede leer la pantalla y pulsar por ti)"
            "notif" -> "acceso a TODAS tus notificaciones (códigos 2FA incluidos)"
            "admin" -> "ADMINISTRADOR del dispositivo (puede bloquear/borrar el móvil)"
            else -> "ser tu app de SMS (lee y envía todos tus mensajes)"
        }
        val r = try {
            @Suppress("DEPRECATION")
            Scanner.analyze(this, packageManager.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS), Scanner.buildContext(this, behaviour = false))
        } catch (_: Throwable) { null }
        val label = r?.label ?: Scanner.labelOf(this, pkg)
        val danger = r == null || r.threat != null || (r.level >= 1 && !r.trusted) || (r.installer == null && !r.system && r.verified == null)
        if (danger) {
            val why = r?.findings?.filter { it.points >= 15 }?.sortedByDescending { it.points }?.take(2)?.joinToString("; ") { it.text } ?: ""
            Notify.alert(this, "🛑 $label acaba de obtener un permiso crítico",
                "Ahora tiene $what. Riesgo ${r?.score ?: "?"}/100. $why Si no lo activaste tú a propósito, quítaselo YA y desinstálala.")
        } else Notify.alert(this, "ℹ $label ahora tiene un permiso crítico", "Ha obtenido $what. Si lo acabas de activar tú, todo en orden.", info = true)
    }

    // ------------------------------------------------------------------ cámara / micrófono

    private fun foregroundApp(): String? {
        if (!Scanner.hasUsageAccess(this)) return null
        val usm = getSystemService(UsageStatsManager::class.java)
        val end = System.currentTimeMillis()
        val ev = usm.queryEvents(end - 30 * 60_000, end)
        val e = UsageEvents.Event()
        var last: String? = null
        val resumed = if (Build.VERSION.SDK_INT >= 29) UsageEvents.Event.ACTIVITY_RESUMED else @Suppress("DEPRECATION") UsageEvents.Event.MOVE_TO_FOREGROUND
        while (ev.hasNextEvent()) { ev.getNextEvent(e); if (e.eventType == resumed) last = e.packageName }
        return last
    }

    private fun hardwareEvent(what: String, op: String, perm: String) {
        val pm = getSystemService(PowerManager::class.java)
        val km = getSystemService(android.app.KeyguardManager::class.java)
        val am = getSystemService(AudioManager::class.java)
        val screenOn = pm.isInteractive
        val locked = km.isKeyguardLocked
        val inCall = am.mode == AudioManager.MODE_IN_CALL || am.mode == AudioManager.MODE_IN_COMMUNICATION || am.mode == AudioManager.MODE_RINGTONE
        val fg = foregroundApp()
        val fgLabel = fg?.let { Scanner.labelOf(this, it) } ?: "desconocida"
        val users = Sh.activeOp(op).filter { it != packageName }          // solo con Shizuku
        val usersTxt = users.joinToString { Scanner.labelOf(this, it) }
        val state = when { !screenOn -> "con la PANTALLA APAGADA"; locked -> "con el móvil BLOQUEADO"; else -> "(en pantalla: $fgLabel)" }
        EventLog.add(this, "$what en uso $state" + if (users.isNotEmpty()) " por $usersTxt" else "")
        if (inCall && what == "Micrófono") return
        if (!screenOn || locked) {
            if (users.isNotEmpty()) Notify.alert(this, "⚠ $usersTxt usa ${what.lowercase()} $state", "Si no estabas en una llamada o grabando a propósito, es una señal clara de espionaje. Revisa esa app.")
            else Notify.alert(this, "⚠ $what activado $state", "Algo usó ${what.lowercase()} sin que estuvieras usando el móvil. Última app abierta: $fgLabel. Si no estabas en una llamada o grabando, analiza el móvil.")
            return
        }
        if (!Prefs.bool(this, "hw_screen_on", true)) return
        val now = System.currentTimeMillis()
        if (users.isNotEmpty()) {
            val bg = users.filter { it != fg }
            if (bg.isNotEmpty() && fg != null && now - lastSoftAlert > 5 * 60_000) {
                lastSoftAlert = now
                Notify.alert(this, "⚠ ${bg.joinToString { Scanner.labelOf(this, it) }} usa ${what.lowercase()} en segundo plano", "Mientras tienes $fgLabel en pantalla. Si no es una llamada o el dictado por voz, desconfía.")
            }
        } else if (fg != null && fg != packageName && packageManager.checkPermission(perm, fg) != PackageManager.PERMISSION_GRANTED && now - lastSoftAlert > 10 * 60_000) {
            lastSoftAlert = now
            Notify.alert(this, "ℹ $what en uso por una app en segundo plano", "$fgLabel (la app en pantalla) no tiene ese permiso, así que lo está usando otra. Puede ser el dictado por voz del teclado o el asistente; si no, analiza el móvil.", info = true)
        }
    }

    // ------------------------------------------------------------------ apps nuevas / APK descargados

    private fun scanNew(pkg: String, replacing: Boolean) {
        try {
            @Suppress("DEPRECATION")
            val pi = packageManager.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            val c = Scanner.buildContext(this)
            val r = Scanner.analyze(this, pi, c)
            Scanner.saveStaticCache(this, c)
            val verb = if (replacing) "actualizada" else "instalada"
            EventLog.add(this, "App $verb: ${r.label} ($pkg) — riesgo ${r.score}/100" + (r.verified?.let { " · firma verificada" } ?: ""))
            val key = Prefs.vtKey(this)
            if (r.threat == null && key.isNotBlank() && r.sha256 != null && r.vtResult == null && r.verified == null)
                VirusTotal.lookup(this, key, r.sha256!!)?.let { Scanner.applyVt(r, it) }
            report(r, "App $verb")
        } catch (e: Exception) { EventLog.add(this, "No se pudo analizar $pkg: ${e.message}") }
    }

    private fun report(r: AppReport, origin: String, tab: Int = 1) {
        val top = r.findings.filter { it.points > 0 }.sortedByDescending { it.points }.take(3).joinToString("; ") { it.text }
        when {
            r.threat != null -> Notify.alert(this, "🛑 MALWARE: ${r.label}", "$origin. ${r.threat}. $top", tab = tab)
            r.trusted -> {}
            r.level == 2 -> Notify.alert(this, "🛑 Riesgo ALTO: ${r.label} (${r.score}/100)", "$origin. $top", tab = tab)
            r.level == 1 -> Notify.alert(this, "⚠ Riesgo medio: ${r.label} (${r.score}/100)", "$origin. $top", info = true, tab = tab)
        }
    }

    private fun apkDirs(): List<File> {
        val root = Environment.getExternalStorageDirectory()
        return (FileScanner.quickDirs().filter { it.name != "Documents" && it.name != "Telegram" } + File(root, "Telegram/Telegram Documents").takeIf { it.isDirectory }).filterNotNull()
    }

    /** Tres vías para enterarse de un APK nuevo: inotify, avisos de MediaStore y un repaso cada minuto. */
    private fun watchDownloads() {
        if (!canReadFiles(this) || !Prefs.bool(this, "dl_watch", true)) return
        val dirs = apkDirs()
        pollDownloads(baseline = true)
        for (d in dirs) {
            val mask = FileObserver.CLOSE_WRITE or FileObserver.MOVED_TO
            val cb = { path: String? -> if (path != null && !path.endsWith(".crdownload") && !path.endsWith(".part") && !path.startsWith(".pending")) { val f = File(d, path); worker.postDelayed({ scanFile(f) }, 1500) } }
            @Suppress("DEPRECATION")
            val fo = if (Build.VERSION.SDK_INT >= 29) object : FileObserver(d, mask) { override fun onEvent(event: Int, path: String?) { cb(path) } }
            else object : FileObserver(d.absolutePath, mask) { override fun onEvent(event: Int, path: String?) { cb(path) } }
            fo.startWatching(); fileObservers += fo
        }
        try {
            mediaObs = object : ContentObserver(worker) {
                override fun onChange(selfChange: Boolean) { worker.removeCallbacks(dlPoll); worker.postDelayed(dlPoll, 2500) }
            }
            contentResolver.registerContentObserver(android.provider.MediaStore.Files.getContentUri("external"), true, mediaObs!!)
        } catch (_: Throwable) {}
        watchingDl = true
        EventLog.add(this, "Vigilando archivos descargados en ${dirs.size} carpeta(s)")
    }

    private val dlPoll = Runnable { try { pollDownloads(false) } catch (_: Throwable) {} }

    private fun pollDownloads(baseline: Boolean) {
        if (!canReadFiles(this)) return
        for (d in apkDirs()) for (f in d.listFiles().orEmpty()) {
            if (!f.isFile) continue
            if (baseline) scannedFiles[f.absolutePath] = f.length() + f.lastModified() else scanFile(f)
        }
    }

    private fun scanFile(f: File) {
        try {
            if (!f.isFile || f.length() < 60) return
            val stamp = f.length() + f.lastModified()
            if (scannedFiles[f.absolutePath] == stamp) return
            scannedFiles[f.absolutePath] = stamp
            val isApk = f.name.endsWith(".apk", true)
            val hit = FileScanner.check(this, f)
            val r = hit?.report
            if (hit == null) {
                if (isApk) EventLog.add(this, "APK descargado: ${f.name} — sin señales de riesgo")
                return
            }
            if (r != null) {
                val key = Prefs.vtKey(this)
                if (r.threat == null && key.isNotBlank() && r.sha256 != null && r.vtResult == null) VirusTotal.lookup(this, key, r.sha256!!)?.let { Scanner.applyVt(r, it) }
                EventLog.add(this, "APK descargado: ${f.name} → ${r.label} — riesgo ${r.score}/100" + (r.verified?.let { " · firma oficial de $it" } ?: ""))
            }
            val threat = r?.threat ?: hit.threat
            if (threat != null && Prefs.bool(this, "auto_quarantine", true) && Quarantine.add(this, f, threat)) {
                Notify.alert(this, "🛑 MALWARE en cuarentena: ${f.name}", "$threat. ${hit.why} El archivo se ha movido a la cuarentena de Centinela, donde no puede hacer daño; puedes eliminarlo o restaurarlo en la pestaña Archivos.", tab = 5)
                return
            }
            FileScanner.remember(this, hit)
            if (r != null) report(r, "Archivo ${f.name} (aún sin instalar: bórralo)", 5)
            else Notify.alert(this, (if (threat != null) "🛑 MALWARE: " else "⚠ Archivo sospechoso: ") + f.name, hit.why, info = threat == null, tab = 5)
        } catch (_: Throwable) {}
    }

    // ------------------------------------------------------------------ tráfico

    private val netCheck = object : Runnable {
        override fun run() {
            try {
                val end = System.currentTimeMillis()
                val net = Scanner.netMap(this@MonitorService, end - 3600_000, end)
                val usage = Scanner.usageMap(this@MonitorService, 1)
                val trusted = Prefs.trusted(this@MonitorService)
                for ((uid, n) in net) {
                    if (uid < Process.FIRST_APPLICATION_UID || uid == Process.myUid()) continue
                    if (n.bgTx < 80L * 1024 * 1024) continue
                    val pkgs = packageManager.getPackagesForUid(uid)?.toList().orEmpty()
                    if (pkgs.isEmpty() || pkgs.any { it in trusted }) continue
                    val usedRecently = pkgs.any { (usage[it]?.first ?: 0) > 2 }
                    val label = Scanner.labelOf(this@MonitorService, pkgs[0])
                    EventLog.add(this@MonitorService, "$label subió ${Scanner.fmtBytes(n.bgTx)} en segundo plano en la última hora")
                    if (!usedRecently) Notify.alert(this@MonitorService, "⚠ Tráfico sospechoso: $label",
                        "Subió ${Scanner.fmtBytes(n.bgTx)} en segundo plano en la última hora sin que la abrieras. Puede ser una copia de seguridad… o robo de datos.", info = true)
                }
            } catch (_: Exception) {}
            worker.postDelayed(this, 3600_000)
        }
    }

    companion object {
        @Volatile var alive = false
        fun start(ctx: Context) { try { ctx.startForegroundService(Intent(ctx, MonitorService::class.java)) } catch (e: Exception) { EventLog.add(ctx, "Android impidió arrancar la vigilancia en segundo plano: abre Centinela") } }
        fun stop(ctx: Context) { ctx.stopService(Intent(ctx, MonitorService::class.java)) }
        fun canReadFiles(ctx: Context): Boolean = if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
            else ctx.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        MaintJob.schedule(context)
        if (Prefs.monitor(context)) MonitorService.start(context)
        if (Prefs.webShield(context)) try { if (VpnService.prepare(context) == null) DnsVpnService.start(context) } catch (_: Exception) {}
    }
}

/**
 * Mantenimiento periódico: resucita los servicios si el sistema los mató, actualiza la base de
 * amenazas una vez al día y lanza el análisis automático diario.
 */
class MaintJob : JobService() {
    override fun onStartJob(params: JobParameters?): Boolean {
        thread {
            try { work(this) } catch (_: Throwable) {}
            try { jobFinished(params, false) } catch (_: Throwable) {}
        }
        return true
    }
    override fun onStopJob(params: JobParameters?): Boolean = false

    companion object {
        fun schedule(ctx: Context) {
            try {
                val js = ctx.getSystemService(JobScheduler::class.java)
                if (js.getPendingJob(7) != null) return
                js.schedule(JobInfo.Builder(7, ComponentName(ctx, MaintJob::class.java)).setPeriodic(30 * 60_000L).setPersisted(true).build())
            } catch (_: Throwable) {}
        }

        fun work(ctx: Context) {
            val now = System.currentTimeMillis()
            if (Prefs.monitor(ctx) && !MonitorService.alive) { EventLog.add(ctx, "La vigilancia no estaba activa: reiniciando"); MonitorService.start(ctx) }
            if (Prefs.webShield(ctx) && !DnsVpnService.running) try { if (VpnService.prepare(ctx) == null) DnsVpnService.start(ctx) } catch (_: Throwable) {}
            if (now - Prefs.long(ctx, "db_checked") > 20 * 3600_000L) {
                val before = ThreatDb.version
                val msg = ThreatDb.update(ctx)
                if (ThreatDb.version != before) EventLog.add(ctx, msg)
            }
            // el primer análisis lo lanza el usuario; el automático empieza un día después de instalar
            if (Prefs.long(ctx, "first_run") == 0L) Prefs.set(ctx, "first_run", now)
            if (Prefs.bool(ctx, "auto_scan", true) && now - maxOf(Prefs.long(ctx, "last_scan"), Prefs.long(ctx, "first_run")) > 24 * 3600_000L) autoScan(ctx)
        }

        fun autoScan(ctx: Context) {
            val prev = ScanRunner.load(ctx)
            val res = ScanRunner.run(ctx) ?: return
            Prefs.set(ctx, "last_scan", res.time)
            ScanRunner.vtPass(ctx, res, 12)
            if (MonitorService.canReadFiles(ctx)) try {
                val fs = FileScanner.scan(ctx, full = false)
                if (fs.hits.any { it.level == 2 }) Notify.alert(ctx, "🛑 ${fs.hits.count { it.level == 2 }} archivo(s) peligroso(s) en tus descargas",
                    fs.hits.filter { it.level == 2 }.take(3).joinToString("; ") { "${it.name}: ${it.threat ?: it.why.take(80)}" }, tab = 5)
            } catch (_: Throwable) {}
            ScanRunner.addHistory(ctx, res, true)
            val old = prev?.apps?.filter { it.level == 2 }?.map { it.pkg }?.toSet() ?: emptySet()
            val fresh = res.apps.filter { it.level == 2 && it.pkg !in old && !(it.system && it.threat == null) }
            EventLog.add(ctx, "Análisis automático: ${res.total} apps, ${res.apps.count { it.level == 2 }} de riesgo alto, nota ${ScanRunner.globalScore(ctx, res)}/100")
            if (fresh.isNotEmpty() && prev != null) Notify.alert(ctx, "🛑 El análisis diario encontró ${fresh.size} amenaza(s) nueva(s)",
                fresh.take(4).joinToString("; ") { "${it.label} (${it.threat ?: "${it.score}/100"})" })
        }
    }
}
