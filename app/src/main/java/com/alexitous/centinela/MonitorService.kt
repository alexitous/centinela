package com.alexitous.centinela

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.hardware.camera2.CameraManager
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.PowerManager
import android.os.Process

/**
 * Real-time watch:
 *  - camera / microphone opened while the screen is off or locked
 *  - every newly installed or updated app is analysed at once
 *  - hourly check for apps uploading lots of data in the background
 */
class MonitorService : Service() {
    private lateinit var worker: Handler
    private lateinit var thread: HandlerThread
    private var cameraCb: CameraManager.AvailabilityCallback? = null
    private var audioCb: AudioManager.AudioRecordingCallback? = null
    private var pkgReceiver: BroadcastReceiver? = null
    private val openCameras = HashSet<String>()
    private var micActive = false
    private var alertId = 100

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        channels(this)
        val n = Notification.Builder(this, CH_MONITOR)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle("Centinela vigilando")
            .setContentText("Cámara, micrófono, apps nuevas y tráfico en segundo plano")
            .setContentIntent(openApp())
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(1, n)

        thread = HandlerThread("centinela").apply { start() }
        worker = Handler(thread.looper)

        // camera
        val cm = getSystemService(CameraManager::class.java)
        cameraCb = object : CameraManager.AvailabilityCallback() {
            override fun onCameraUnavailable(cameraId: String) {
                if (openCameras.add(cameraId) && openCameras.size == 1) hardwareEvent("Cámara")
            }
            override fun onCameraAvailable(cameraId: String) { openCameras.remove(cameraId) }
        }
        cm.registerAvailabilityCallback(cameraCb!!, worker)

        // microphone
        val am = getSystemService(AudioManager::class.java)
        audioCb = object : AudioManager.AudioRecordingCallback() {
            override fun onRecordingConfigChanged(configs: MutableList<AudioRecordingConfiguration>?) {
                val active = !configs.isNullOrEmpty()
                if (active && !micActive) hardwareEvent("Micrófono")
                micActive = active
            }
        }
        am.registerAudioRecordingCallback(audioCb!!, worker)

        // new / updated apps
        pkgReceiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) {
                val pkg = i.data?.schemeSpecificPart ?: return
                val replacing = i.getBooleanExtra(Intent.EXTRA_REPLACING, false)
                worker.postDelayed({ scanNew(pkg, replacing) }, 1500)
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addDataScheme("package")
        }
        if (Build.VERSION.SDK_INT >= 33) registerReceiver(pkgReceiver, filter, RECEIVER_EXPORTED)
        else registerReceiver(pkgReceiver, filter)

        worker.postDelayed(netCheck, 60_000)
        EventLog.add(this, "Vigilancia en tiempo real iniciada")
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        cameraCb?.let { getSystemService(CameraManager::class.java).unregisterAvailabilityCallback(it) }
        audioCb?.let { getSystemService(AudioManager::class.java).unregisterAudioRecordingCallback(it) }
        pkgReceiver?.let { unregisterReceiver(it) }
        worker.removeCallbacksAndMessages(null)
        thread.quitSafely()
        EventLog.add(this, "Vigilancia en tiempo real detenida")
        super.onDestroy()
    }

    // ------------------------------------------------------------------

    private fun foregroundApp(): String? {
        if (!Scanner.hasUsageAccess(this)) return null
        val usm = getSystemService(UsageStatsManager::class.java)
        val end = System.currentTimeMillis()
        val ev = usm.queryEvents(end - 10 * 60_000, end)
        val e = UsageEvents.Event()
        var last: String? = null
        val resumed = if (Build.VERSION.SDK_INT >= 29) UsageEvents.Event.ACTIVITY_RESUMED else @Suppress("DEPRECATION") UsageEvents.Event.MOVE_TO_FOREGROUND
        while (ev.hasNextEvent()) { ev.getNextEvent(e); if (e.eventType == resumed) last = e.packageName }
        return last
    }

    private fun hardwareEvent(what: String) {
        val pm = getSystemService(PowerManager::class.java)
        val km = getSystemService(android.app.KeyguardManager::class.java)
        val screenOn = pm.isInteractive
        val locked = km.isKeyguardLocked
        val fg = foregroundApp()
        val fgLabel = fg?.let { Scanner.labelOf(this, it) } ?: "desconocida"
        val state = when { !screenOn -> "con la PANTALLA APAGADA"; locked -> "con el móvil BLOQUEADO"; else -> "(app en primer plano: $fgLabel)" }
        EventLog.add(this, "$what en uso $state")
        if (!screenOn || locked) {
            alert("⚠ $what activado $state",
                "Algo usó el $what sin que estuvieras usando el móvil. Última app abierta: $fgLabel. Si no estabas en una llamada o grabando, analiza el móvil.")
        }
    }

    private fun scanNew(pkg: String, replacing: Boolean) {
        try {
            @Suppress("DEPRECATION")
            val pi = packageManager.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            val r = Scanner.analyze(this, pi, Scanner.buildContext(this))
            val verb = if (replacing) "actualizada" else "instalada"
            EventLog.add(this, "App $verb: ${r.label} ($pkg) — riesgo ${r.score}/100")
            var vtTxt = ""
            val key = Prefs.vtKey(this)
            if (key.isNotBlank() && r.sha256 != null) {
                VirusTotal.lookup(key, r.sha256!!)?.let { v ->
                    if (v.known) {
                        vtTxt = " VirusTotal: ${v.malicious}/${v.total} motores la detectan."
                        EventLog.add(this, "VirusTotal ${r.label}: ${v.malicious}/${v.total} ${v.name ?: ""}")
                        if (v.malicious >= 3) {
                            alert("🛑 MALWARE detectado: ${r.label}", "VirusTotal: ${v.malicious}/${v.total} motores la marcan como maliciosa (${v.name ?: "sin nombre"}). Desinstálala.")
                            return
                        }
                    }
                }
            }
            if (r.level >= 1) {
                val top = r.findings.sortedByDescending { it.points }.take(3).joinToString("; ") { it.text }
                alert((if (r.level == 2) "🛑 Riesgo ALTO" else "⚠ Riesgo medio") + ": ${r.label} (${r.score}/100)", top + vtTxt)
            }
        } catch (e: Exception) {
            EventLog.add(this, "No se pudo analizar $pkg: ${e.message}")
        }
    }

    private val netCheck = object : Runnable {
        override fun run() {
            try {
                val end = System.currentTimeMillis()
                val net = Scanner.netMap(this@MonitorService, end - 3600_000, end)
                val usage = Scanner.usageMap(this@MonitorService, 1)
                for ((uid, n) in net) {
                    if (uid < Process.FIRST_APPLICATION_UID || uid == Process.myUid()) continue
                    if (n.bgTx < 80L * 1024 * 1024) continue
                    val pkgs = packageManager.getPackagesForUid(uid)?.toList().orEmpty()
                    if (pkgs.isEmpty()) continue
                    val usedRecently = pkgs.any { (usage[it]?.first ?: 0) > 2 }
                    val label = Scanner.labelOf(this@MonitorService, pkgs[0])
                    EventLog.add(this@MonitorService, "$label subió ${Scanner.fmtBytes(n.bgTx)} en segundo plano en la última hora")
                    if (!usedRecently) alert("⚠ Tráfico sospechoso: $label",
                        "Subió ${Scanner.fmtBytes(n.bgTx)} en segundo plano en la última hora sin que la abrieras. Puede ser una copia de seguridad... o robo de datos.")
                }
            } catch (_: Exception) {}
            worker.postDelayed(this, 3600_000)
        }
    }

    private fun alert(title: String, text: String) {
        val n = Notification.Builder(this, CH_ALERT)
            .setSmallIcon(R.drawable.ic_notif)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp())
            .setAutoCancel(true)
            .build()
        try { getSystemService(NotificationManager::class.java).notify(alertId++, n) } catch (_: Exception) {}
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    companion object {
        const val CH_MONITOR = "monitor"
        const val CH_ALERT = "alertas"
        fun channels(ctx: Context) {
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(CH_MONITOR, "Vigilancia activa", NotificationManager.IMPORTANCE_MIN))
            nm.createNotificationChannel(NotificationChannel(CH_ALERT, "Alertas de seguridad", NotificationManager.IMPORTANCE_HIGH))
        }
        fun start(ctx: Context) { ctx.startForegroundService(Intent(ctx, MonitorService::class.java)) }
        fun stop(ctx: Context) { ctx.stopService(Intent(ctx, MonitorService::class.java)) }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (Prefs.monitor(context)) try { MonitorService.start(context) } catch (_: Exception) {}
    }
}
