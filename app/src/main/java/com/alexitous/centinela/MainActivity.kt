package com.alexitous.centinela

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private val ui = Handler(Looper.getMainLooper())
    private lateinit var content: LinearLayout
    private lateinit var scroll: ScrollView
    private lateinit var tabBar: LinearLayout
    private var tab = 0
    private var result: ScanRunner.Result? = null
    private var scanning = false
    private var scanMsg = ""
    private var scanPct = 0
    private var vtMsg = ""
    private var appFilter = 0
    private var appQuery = ""
    private var appLimit = 60
    private var statusView: TextView? = null
    private var progressView: ProgressBar? = null

    private val BG = Color.parseColor("#0B1320")
    private val CARD = Color.parseColor("#16213A")
    private val CARD2 = Color.parseColor("#1F2D4D")
    private val WARN = Color.parseColor("#3A2A12")
    private val ACCENT = Color.parseColor("#2EC4B6")
    private val TXT = Color.parseColor("#E8EEF7")
    private val SUB = Color.parseColor("#8FA3BF")
    private val LVL = intArrayOf(Color.parseColor("#2EC4B6"), Color.parseColor("#F4A259"), Color.parseColor("#E63946"))
    private val LVL_TXT = arrayOf("Bajo", "Medio", "ALTO")
    private val TABS = arrayOf("🛡\nEstado", "📱\nApps", "🌐\nWeb", "📋\nEventos", "⚙\nAjustes", "📁\nArchivos")
    /** Orden en pantalla (los números de pestaña se conservan porque las notificaciones los usan). */
    private val TAB_ORDER = intArrayOf(0, 1, 5, 2, 3, 4)
    private var fileScanning = false
    private var fileCancel = false
    private var fileMsg = ""
    private var fileHits: List<FileHit>? = null
    private var fileStatusView: TextView? = null

    private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()
    private fun post(r: () -> Unit) { ui.post { if (!isFinishing && !isDestroyed) r() } }
    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()
    private fun fmtTime(t: Long) = SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.getDefault()).format(Date(t))

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Notify.channels(this)
        MaintJob.schedule(this)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundColor(BG) }
        scroll = ScrollView(this).apply { isFillViewport = true }
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(12), dp(16), dp(24)) }
        scroll.addView(content)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        tabBar = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; setBackgroundColor(CARD) }
        root.addView(tabBar, LinearLayout.LayoutParams(-1, dp(58)))
        root.setOnApplyWindowInsetsListener { v, insets ->
            if (Build.VERSION.SDK_INT >= 30) {
                val b = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
                v.setPadding(b.left, b.top, b.right, b.bottom)
            } else @Suppress("DEPRECATION") v.setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop, insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
            insets
        }
        setContentView(root)

        if (Prefs.monitor(this)) MonitorService.start(this)
        if (Prefs.webShield(this) && !DnsVpnService.running) try { if (VpnService.prepare(this) == null) DnsVpnService.start(this) } catch (_: Exception) {}
        thread {
            ThreatDb.ensure(this)
            val r = ScanRunner.load(this)
            post { if (result == null) result = r; show() }
            if (System.currentTimeMillis() - Prefs.long(this, "db_checked") > 20 * 3600_000L) {
                val before = ThreatDb.version
                val msg = ThreatDb.update(this)
                if (ThreatDb.version != before) { EventLog.add(this, msg); post { show() } }
            }
        }
        show()
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); setIntent(intent); handleIntent(intent) }
    override fun onResume() { super.onResume(); if (!scanning) show(keepScroll = true) }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 10) {
            if (resultCode == RESULT_OK) { Prefs.set(this, "web_shield", true); DnsVpnService.start(this) }
            else { Prefs.set(this, "web_shield", false); toast("Sin el permiso de VPN el Escudo web no puede funcionar") }
            ui.postDelayed({ show() }, 600)
        }
    }

    // ---------------------------------------------------------------- intents (compartir enlace / abrir APK)

    private fun handleIntent(i: Intent?) {
        if (i == null) return
        val t = i.getIntExtra("tab", -1)
        if (t in 0..5) { tab = t; i.removeExtra("tab"); show() }
        when (i.action) {
            Intent.ACTION_SEND -> {
                @Suppress("DEPRECATION") val stream = i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
                val text = i.getStringExtra(Intent.EXTRA_TEXT)
                if (stream != null) scanUri(stream) else if (!text.isNullOrBlank()) { tab = 2; show(); checkLinks(text) }
                i.action = null
            }
            Intent.ACTION_VIEW -> { i.data?.let { scanUri(it) }; i.action = null }
        }
    }

    private fun scanUri(uri: Uri) {
        val dlg = AlertDialog.Builder(this).setTitle("Analizando archivo…").setMessage("Comprobando firma, base de amenazas y código.").setCancelable(false).show()
        thread {
            var rep: AppReport? = null; var err: String? = null
            try {
                val f = File(cacheDir, "analizar.apk")
                contentResolver.openInputStream(uri)!!.use { inp -> f.outputStream().use { inp.copyTo(it) } }
                rep = Scanner.analyzeApk(this, f)
                if (rep != null) {
                    val key = Prefs.vtKey(this)
                    if (rep.threat == null && key.isNotBlank() && rep.sha256 != null && rep.vtResult == null) VirusTotal.lookup(this, key, rep.sha256!!)?.let { Scanner.applyVt(rep, it) }
                    EventLog.add(this, "APK analizado a mano: ${rep.label} (${rep.pkg}) — riesgo ${rep.score}/100")
                } else err = "No es un APK válido o está corrupto."
            } catch (e: Throwable) { err = "No se pudo leer el archivo: ${e.message}" }
            post { try { dlg.dismiss() } catch (_: Exception) {}; if (rep != null) detail(rep, fromFile = true) else AlertDialog.Builder(this).setTitle("Archivo").setMessage(err).setPositiveButton("Cerrar", null).show() }
        }
    }

    // ---------------------------------------------------------------- UI helpers

    private fun text(s: CharSequence, size: Float, color: Int, bold: Boolean = false) = TextView(this).apply {
        text = s; textSize = size; setTextColor(color); if (bold) setTypeface(typeface, Typeface.BOLD)
    }

    private fun card(color: Int = CARD): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(14), dp(14), dp(14), dp(14))
        background = GradientDrawable().apply { setColor(color); cornerRadius = dp(14).toFloat() }
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) }
    }

    private fun bigButton(label: String, onClick: () -> Unit) = Button(this).apply {
        text = label; setTextColor(BG); textSize = 16f; setTypeface(typeface, Typeface.BOLD); isAllCaps = false
        background = GradientDrawable().apply { setColor(ACCENT); cornerRadius = dp(10).toFloat() }
        layoutParams = LinearLayout.LayoutParams(-1, dp(52)).apply { topMargin = dp(10) }
        setOnClickListener { onClick() }
    }

    private fun smallButton(label: String, color: Int = CARD2, onClick: () -> Unit) = TextView(this).apply {
        text = label; setTextColor(TXT); textSize = 13.5f; gravity = Gravity.CENTER; setTypeface(typeface, Typeface.BOLD)
        setPadding(dp(14), dp(9), dp(14), dp(9))
        background = GradientDrawable().apply { setColor(color); cornerRadius = dp(18).toFloat() }
        layoutParams = LinearLayout.LayoutParams(-2, -2).apply { topMargin = dp(8); rightMargin = dp(8) }
        setOnClickListener { onClick() }
    }

    private fun badge(score: Int, level: Int, label: String? = null) = TextView(this).apply {
        text = label ?: "$score"; textSize = if (label != null) 11f else 15f; setTextColor(Color.WHITE); gravity = Gravity.CENTER; setTypeface(typeface, Typeface.BOLD)
        setPadding(dp(8), 0, dp(8), 0)
        background = GradientDrawable().apply { setColor(LVL[level]); cornerRadius = dp(20).toFloat() }
        minWidth = dp(44)
        layoutParams = LinearLayout.LayoutParams(-2, dp(34))
    }

    private fun title(s: String) = text(s, 15f, SUB, true).apply { setPadding(dp(4), dp(20), 0, 0) }

    private var switchBusy = false
    private fun switchRow(parent: LinearLayout, label: String, sub: String?, checked: Boolean, onChange: (Boolean, Switch) -> Unit): Switch {
        val sw = Switch(this).apply {
            text = label; setTextColor(TXT); textSize = 15.5f; isChecked = checked
            setOnCheckedChangeListener { v, on ->
                if (!switchBusy) { switchBusy = true; try { onChange(on, v as Switch) } finally { switchBusy = false } }
            }
            setPadding(0, dp(4), 0, dp(2))
        }
        parent.addView(sw)
        if (sub != null) parent.addView(text(sub, 12.5f, SUB).apply { setPadding(0, 0, dp(50), dp(6)) })
        return sw
    }

    private fun open(vararg intents: Intent) {
        for (i in intents) { try { startActivity(i); return } catch (_: Exception) {} }
        toast("No se pudo abrir ese ajuste en este móvil")
    }

    /** Anillo con la nota global. */
    private inner class Ring(ctx: Context, val score: Int, val color: Int) : View(ctx) {
        private val p = Paint(Paint.ANTI_ALIAS_FLAG)
        override fun onDraw(c: Canvas) {
            val s = minOf(width, height).toFloat(); val st = s * 0.09f
            val r = RectF(st, st, s - st, s - st)
            p.style = Paint.Style.STROKE; p.strokeWidth = st; p.strokeCap = Paint.Cap.ROUND
            p.color = CARD2; c.drawArc(r, 0f, 360f, false, p)
            p.color = color; c.drawArc(r, -90f, 360f * (if (score < 0) 0 else score) / 100f, false, p)
            p.style = Paint.Style.FILL; p.color = TXT; p.textAlign = Paint.Align.CENTER; p.typeface = Typeface.DEFAULT_BOLD
            p.textSize = s * 0.34f
            c.drawText(if (score < 0) "?" else "$score", s / 2, s / 2 + p.textSize * 0.35f, p)
        }
    }

    // ---------------------------------------------------------------- shell

    private fun show(keepScroll: Boolean = false) {
        val y = scroll.scrollY
        tabBar.removeAllViews()
        TAB_ORDER.forEach { i ->
            val t = TABS[i]
            tabBar.addView(TextView(this).apply {
                text = t; gravity = Gravity.CENTER; textSize = 11f; setTextColor(if (i == tab) ACCENT else SUB)
                if (i == tab) setTypeface(typeface, Typeface.BOLD)
                setOnClickListener { if (tab != i) { tab = i; show() } }
            }, LinearLayout.LayoutParams(0, -1, 1f))
        }
        content.removeAllViews()
        statusView = null; progressView = null; fileStatusView = null
        when (tab) { 0 -> tabStatus(); 1 -> tabApps(); 2 -> tabWeb(); 3 -> tabEvents(); 5 -> tabFiles(); else -> tabSettings() }
        if (keepScroll) scroll.post { scroll.scrollTo(0, y) } else scroll.scrollTo(0, 0)
    }

    // ---------------------------------------------------------------- tab: estado

    private fun tabStatus() {
        val res = result
        val score = ScanRunner.globalScore(this, res)
        val threats = res?.apps?.filter { it.threat != null }.orEmpty()
        val high = res?.apps?.count { it.level == 2 && it.threat == null && !it.system } ?: 0
        val mid = res?.apps?.count { it.level == 1 && !it.system } ?: 0
        val lvl = when { res == null -> 1; threats.isNotEmpty() || score < 50 -> 2; score < 80 -> 1; else -> 0 }

        val head = card()
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        row.addView(Ring(this, score, LVL[lvl]), LinearLayout.LayoutParams(dp(104), dp(104)))
        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(14), 0, 0, 0) }
        col.addView(text("Centinela", 22f, TXT, true))
        col.addView(text(when {
            res == null -> "Aún no has analizado el móvil"
            threats.isNotEmpty() -> "${threats.size} AMENAZA(S) confirmada(s)"
            high > 0 -> "$high app(s) de riesgo alto"
            lvl == 0 -> "Protegido"
            else -> "Hay cosas que mejorar"
        }, 15f, LVL[lvl], true))
        if (res != null) col.addView(text("Último análisis: ${fmtTime(res.time)}\n${res.total} apps · $mid de riesgo medio", 12.5f, SUB))
        row.addView(col, LinearLayout.LayoutParams(0, -2, 1f))
        head.addView(row)
        statusView = text(if (scanning) scanMsg else vtMsg, 13f, SUB).apply { visibility = if (scanning || vtMsg.isNotEmpty()) View.VISIBLE else View.GONE; setPadding(0, dp(8), 0, 0) }
        head.addView(statusView)
        progressView = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { max = 100; progress = scanPct; visibility = if (scanning) View.VISIBLE else View.GONE }
        head.addView(progressView, LinearLayout.LayoutParams(-1, dp(16)).apply { topMargin = dp(6) })
        head.addView(bigButton(if (scanning) "Analizando…" else "Analizar ahora") { scan() }.apply { isEnabled = !scanning; alpha = if (scanning) 0.5f else 1f })
        content.addView(head)

        // amenazas confirmadas
        for (a in threats) {
            val c = card(Color.parseColor("#4A1420"))
            c.addView(text("🛑 ${a.label}", 16f, TXT, true))
            c.addView(text(a.threat ?: "", 13.5f, Color.parseColor("#FFB4BC")))
            c.addView(text(a.pkg, 11f, SUB))
            c.setOnClickListener { detail(a) }
            content.addView(c)
        }

        val fh = FileScanner.pending(this)
        if (fh.isNotEmpty()) {
            val bad = fh.count { it.level == 2 }
            val c = card(if (bad > 0) Color.parseColor("#4A1420") else WARN)
            c.addView(text(if (bad > 0) "🛑 $bad archivo(s) peligroso(s) en el almacenamiento" else "⚠ ${fh.size} archivo(s) sospechoso(s)", 16f, TXT, true))
            c.addView(text(fh.take(3).joinToString("\n") { "• ${it.name}" + (it.threat?.let { t -> " — $t" } ?: "") }, 13f, Color.parseColor("#FFB4BC")))
            c.addView(smallButton("Revisar →", ACCENT) { tab = 5; show() }.apply { setTextColor(BG) })
            c.setOnClickListener { tab = 5; show() }
            content.addView(c)
        }

        // permisos que faltan
        if (!Scanner.hasUsageAccess(this)) permCard("Falta «Acceso de uso»", "Sin él no puedo ver qué apps trabajan en segundo plano ni cuántos datos envían. Busca Centinela en la lista y actívalo.", "Conceder") { fix("usage", null) }
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            permCard("Notificaciones desactivadas", "Las necesito para avisarte de amenazas en tiempo real.", "Permitir") { askNotif() }
        if (Prefs.monitor(this) && !batteryExempt())
            permCard("El sistema puede cerrar la vigilancia", "Centinela no está exento del ahorro de batería: Android (sobre todo Xiaomi, Samsung, Huawei, Oppo) lo cerrará a las pocas horas.", "Permitir en segundo plano") { askBattery() }

        if (!Prefs.monitor(this)) permCard("Vigilancia en tiempo real desactivada", "Actívala para que Centinela te avise en el momento en que una app obtenga un permiso crítico, se instale algo peligroso o se use la cámara o el micrófono a escondidas.", "Activar") {
            Prefs.set(this, "monitor", true); askNotif(); MonitorService.start(this); if (!batteryExempt()) askBattery(); show(keepScroll = true) }
        if (!Prefs.webShield(this)) permCard("Escudo web desactivado", "Bloquea páginas de phishing, malware y los servidores de control de ${ThreatDb.meta.optInt("c2families")} familias de troyanos en todas las apps.", "Configurar") { tab = 2; show() }
        if (!MonitorService.canReadFiles(this)) permCard("Sin acceso a archivos", "Con él Centinela analiza lo que descargas (APK, ZIP, apps disfrazadas de documento) y lo pone en cuarentena antes de que lo abras.", "Configurar") { tab = 5; show() }

        // protección
        val pc = card()
        pc.addView(text("Protección", 16f, TXT, true))
        fun line(ok: Boolean, t: String, go: Int) = pc.addView(text((if (ok) "✓  " else "✗  ") + t, 13.5f, if (ok) TXT else LVL[1]).apply { setPadding(0, dp(6), 0, 0); setOnClickListener { tab = go; show() } })
        line(Prefs.monitor(this), "Vigilancia en tiempo real" + if (Prefs.monitor(this)) "" else " — desactivada", 4)
        line(Prefs.webShield(this) && DnsVpnService.running, "Escudo web (phishing y malware)" + if (Prefs.webShield(this)) (if (DnsVpnService.running) " · ${Prefs.long(this, "blocked_count")} bloqueos" else " — detenido") else " — desactivado", 2)
        line(NotifListener.enabled(this), "Revisión de enlaces en SMS y mensajes" + if (NotifListener.enabled(this)) "" else " — desactivada", 2)
        val qn = Quarantine.list(this).size
        line(MonitorService.canReadFiles(this) && Prefs.bool(this, "dl_watch", true), "Análisis de descargas y cuarentena" + (if (!MonitorService.canReadFiles(this)) " — sin permiso" else if (qn > 0) " · $qn en cuarentena" else ""), 5)
        line(Prefs.bool(this, "auto_scan", true), "Análisis automático diario", 4)
        line(Prefs.vtKey(this).isNotBlank(), "VirusTotal (70 antivirus)" + if (Prefs.vtKey(this).isBlank()) " — sin clave" else "", 4)
        line(true, "Base de amenazas: ${ThreatDb.meta.optString("generated", "cargando…")} · ${ThreatDb.rules.size} reglas", 4)
        content.addView(pc)

        // dispositivo
        res?.device?.let { d ->
            val c = card()
            val r2 = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            val dl = when { d.score >= 40 -> 2; d.score >= 15 -> 1; else -> 0 }
            r2.addView(text("Estado del dispositivo", 16f, TXT, true), LinearLayout.LayoutParams(0, -2, 1f))
            r2.addView(badge(d.score, dl))
            c.addView(r2)
            if (d.findings.none { it.points > 0 }) c.addView(text("✓ Bloqueo, parches, cifrado, certificados, depuración y root: todo correcto.", 13f, SUB))
            d.findings.forEach { f ->
                c.addView(text((if (f.points > 0) "• " else "ℹ ") + f.text, 13f, if (f.points >= 15) LVL[2] else if (f.points > 0) LVL[1] else SUB).apply { setPadding(0, dp(8), 0, 0) })
                f.fix?.let { x -> c.addView(smallButton("Arreglar →") { fix(x, null) }) }
            }
            content.addView(c)
        }

        // historial
        val h = Store.arr(this, "history.json")
        if (h.length() > 0) {
            val c = card()
            c.addView(text("Historial de análisis", 16f, TXT, true))
            for (i in h.length() - 1 downTo maxOf(0, h.length() - 8)) {
                val o = h.getJSONObject(i)
                c.addView(text("${fmtTime(o.optLong("time"))}${if (o.optBoolean("auto")) " (auto)" else ""} · nota ${o.optInt("score")} · ${o.optInt("threats")} amenazas, ${o.optInt("high")} alto, ${o.optInt("mid")} medio", 12.5f, SUB).apply { setPadding(0, dp(5), 0, 0) })
            }
            content.addView(c)
        }
    }

    private fun permCard(t: String, s: String, btn: String, act: () -> Unit) {
        val c = card(WARN)
        c.addView(text(t, 16f, TXT, true)); c.addView(text(s, 13f, SUB)); c.addView(smallButton(btn, ACCENT) { act() }.apply { setTextColor(BG) })
        content.addView(c)
    }

    private fun askNotif() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            if (!Prefs.bool(this, "notif_asked") || shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS)) {
                Prefs.set(this, "notif_asked", true); requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
            } else open(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
        }
    }
    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) { show(keepScroll = true) }

    private fun batteryExempt() = getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)
    private fun askBattery() = open(
        @Suppress("BatteryLife") Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")),
        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))

    /** Abre el ajuste que corrige un hallazgo. */
    private fun fix(code: String, pkg: String?) {
        val app = pkg?.let { Uri.parse("package:$it") }
        val sec = Intent(Settings.ACTION_SECURITY_SETTINGS)
        when (code) {
            "dev" -> open(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS), Intent(Settings.ACTION_SETTINGS))
            "lock" -> open(Intent("android.app.action.SET_NEW_PASSWORD"), sec)
            "update" -> open(Intent("android.settings.SYSTEM_UPDATE_SETTINGS"), Intent(Settings.ACTION_DEVICE_INFO_SETTINGS))
            "security" -> open(sec)
            "ca" -> open(Intent("com.android.settings.TRUSTED_CREDENTIALS_USER"), sec)
            "wifi" -> open(Intent(Settings.ACTION_WIFI_SETTINGS))
            "dns" -> open(Intent("android.settings.PRIVATE_DNS_SETTINGS"), Intent(Settings.ACTION_WIRELESS_SETTINGS))
            "vpn" -> open(Intent(Settings.ACTION_VPN_SETTINGS))
            "playprotect" -> open(Intent().setClassName("com.google.android.gms", "com.google.android.gms.security.settings.VerifyAppsSettingsActivity"), sec)
            "admin" -> open(Intent().setComponent(ComponentName("com.android.settings", "com.android.settings.DeviceAdminSettings")), sec)
            "usage" -> open(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS, Uri.parse("package:$packageName")), Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
            "a11y" -> open(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            "notif" -> open(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
            "overlay" -> open(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, app), Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION))
            "install" -> open(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, app), Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES))
            "perms" -> open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, app))
            "uninstall" -> uninstall(pkg ?: return)
        }
    }

    private fun uninstall(pkg: String) {
        if (pkg in Scanner.activeAdmins(this)) {
            AlertDialog.Builder(this).setTitle("Primero quítale el administrador")
                .setMessage("Esta app es administradora del dispositivo y Android no deja desinstalarla así. Desactívala en la lista que se abrirá y vuelve a pulsar Desinstalar. Si la pantalla se bloquea o se cierra sola al intentarlo, reinicia en modo seguro y repítelo.")
                .setPositiveButton("Abrir administradores") { _, _ -> fix("admin", null) }.setNegativeButton("Cancelar", null).show()
        } else open(Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")))
    }

    // ---------------------------------------------------------------- scan

    private fun scan() {
        if (scanning || ScanRunner.running) return
        scanning = true; scanPct = 0; scanMsg = "Preparando…"
        show()
        thread {
            val t0 = System.currentTimeMillis()
            val res = try { ScanRunner.run(this) { i, n, label ->
                scanPct = i * 100 / maxOf(n, 1); scanMsg = if (n <= 1) label else "Analizando ${i + 1}/$n: $label"
                post { statusView?.text = scanMsg; progressView?.progress = scanPct }
            } } catch (e: Throwable) { EventLog.add(this, "Error en el análisis: ${e.message}"); null }
            if (res == null) { scanning = false; post { show() }; return@thread }
            Prefs.set(this, "last_scan", res.time)
            val secs = (System.currentTimeMillis() - t0) / 1000.0
            EventLog.add(this, "Análisis completo: ${res.total} apps en %.0f s, ${res.apps.count { it.threat != null }} amenazas, ${res.apps.count { it.level == 2 }} alto, ${res.apps.count { it.level == 1 }} medio".format(secs))
            ScanRunner.addHistory(this, res, false)
            if (MonitorService.canReadFiles(this)) try {
                scanMsg = "Analizando archivos descargados…"; post { statusView?.text = scanMsg; progressView?.progress = 100 }
                val fs = FileScanner.scan(this, full = false)
                fileHits = fs.hits
                if (fs.hits.isNotEmpty()) EventLog.add(this, "Archivos descargados: ${fs.scanned} revisados, ${fs.hits.size} señalados")
            } catch (_: Throwable) {}
            scanning = false
            post { result = res; show() }
            if (Prefs.vtKey(this).isNotBlank()) {
                val n = ScanRunner.vtPass(this, res, 40) { i, total, label ->
                    vtMsg = "VirusTotal $i/$total: $label (la clave gratuita permite 4 consultas por minuto)"
                    post { if (!scanning) { statusView?.visibility = View.VISIBLE; statusView?.text = vtMsg } }
                }
                vtMsg = ""
                if (n > 0) { EventLog.add(this, "VirusTotal: $n apps consultadas"); post { if (!scanning) show(keepScroll = true) } }
            }
        }
    }

    // ---------------------------------------------------------------- tab: apps

    private fun tabApps() {
        val res = result
        content.addView(text("Apps", 22f, TXT, true))
        if (res == null) { content.addView(text("Pulsa «Analizar ahora» en la pestaña Estado.", 14f, SUB)); return }
        val trusted = Prefs.trusted(this)
        res.apps.forEach { it.trusted = it.pkg in trusted }
        val chips = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val names = listOf("Con riesgo", "Instaladas", "Sistema", "De confianza")
        names.forEachIndexed { i, n -> chips.addView(smallButton(n, if (appFilter == i) ACCENT else CARD2) { appFilter = i; appLimit = 60; show() }.apply { if (appFilter == i) setTextColor(BG) }) }
        content.addView(HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = false; addView(chips) })
        val search = EditText(this).apply {
            hint = "Buscar app…"; setHintTextColor(SUB); setTextColor(TXT); textSize = 14f; setText(appQuery); isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setOnEditorActionListener { v, _, _ -> appQuery = v.text.toString().trim(); show(); true }
        }
        content.addView(search)
        var list = when (appFilter) {
            0 -> res.apps.filter { it.level >= 1 && (!it.system || it.level == 2) }
            1 -> res.apps.filter { !it.system }
            2 -> res.apps.filter { it.system }
            else -> res.apps.filter { it.trusted }
        }
        if (appQuery.isNotBlank()) list = list.filter { it.label.contains(appQuery, true) || it.pkg.contains(appQuery, true) }
        list = list.sortedByDescending { (if (it.threat != null) 1000 else 0) + (if (it.trusted) -500 else 0) + it.score }
        content.addView(text("${list.size} apps" + if (appFilter == 0 && list.isEmpty()) " — ninguna app con riesgo medio o alto 👍" else "", 13f, SUB).apply { setPadding(dp(4), dp(6), 0, 0) })
        val pm = packageManager
        for (r in list.take(appLimit)) {
            val c = card()
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            val icon = ImageView(this)
            try { icon.setImageDrawable(pm.getApplicationIcon(r.pkg)) } catch (_: Exception) {}
            row.addView(icon, LinearLayout.LayoutParams(dp(40), dp(40)))
            val tt = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(10), 0, dp(6), 0) }
            tt.addView(text(r.label, 15f, TXT, true))
            val tags = listOfNotNull(if (r.system) "sistema" else null, r.verified?.let { "✓ firma verificada" }, if (r.trusted) "de confianza" else null)
            tt.addView(text(r.pkg + if (tags.isNotEmpty()) "\n" + tags.joinToString(" · ") else "", 11f, SUB))
            row.addView(tt, LinearLayout.LayoutParams(0, -2, 1f))
            row.addView(if (r.threat != null) badge(100, 2, "MALWARE") else badge(r.score, r.level))
            c.addView(row)
            val top = r.findings.filter { it.points > 0 }.sortedByDescending { it.points }.take(if (r.level > 0 || r.threat != null) 3 else 1)
            top.forEach { c.addView(text("• " + it.text, 12.5f, if (it.points >= 15) LVL[r.level.coerceAtLeast(1)] else SUB)) }
            r.vtResult?.let { c.addView(text(it, 12f, ACCENT)) }
            c.setOnClickListener { detail(r) }
            content.addView(c)
        }
        if (list.size > appLimit) content.addView(smallButton("Mostrar ${minOf(60, list.size - appLimit)} más") { appLimit += 60; show(keepScroll = true) })
    }

    private val DANGEROUS = listOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS, Manifest.permission.SEND_SMS, Manifest.permission.READ_CALL_LOG,
        Manifest.permission.RECORD_AUDIO, Manifest.permission.CAMERA, Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION,
        Manifest.permission.ACCESS_BACKGROUND_LOCATION, Manifest.permission.READ_CONTACTS, Manifest.permission.READ_PHONE_STATE, Manifest.permission.CALL_PHONE)

    private fun detail(r: AppReport, fromFile: Boolean = false) {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(8), dp(20), dp(8)) }
        val sv = ScrollView(this).apply { addView(box) }
        var dlg: AlertDialog? = null
        fun t(s: String, size: Float = 13.5f, bold: Boolean = false, color: Int? = null) = box.addView(TextView(this).apply {
            text = s; textSize = size; if (bold) setTypeface(typeface, Typeface.BOLD); color?.let { setTextColor(it) }; setPadding(0, dp(5), 0, 0); setTextIsSelectable(true) })
        fun btn(label: String, act: () -> Unit) = box.addView(Button(this).apply { text = label; isAllCaps = false; setOnClickListener { act() } })

        if (fromFile) t("Archivo APK sin instalar", 12.5f)
        t(if (r.threat != null) "🛑 AMENAZA: ${r.threat}" else "Riesgo: ${r.score}/100 (${LVL_TXT[r.level]})" + if (r.trusted) " — marcada de confianza" else "", 16f, true, LVL[r.level])
        r.verified?.let { t("✓ Firma verificada: $it", 13f, false, Color.parseColor("#1B9E91")) }
        if (r.findings.isEmpty()) t("Sin señales de riesgo.")
        val shown = HashSet<String>()
        r.findings.sortedByDescending { it.points }.forEach { f ->
            t("• ${f.text}  [${if (f.points >= 0) "+" else ""}${f.points}]", 13.5f, false, if (f.points >= 25) LVL[2] else null)
            val x = f.fix
            if (x != null && x != "uninstall" && x != "delete" && !fromFile && shown.add(x)) btn(when (x) {
                "a11y" -> "Quitar accesibilidad →"; "admin" -> "Quitar administrador →"; "notif" -> "Quitar acceso a notificaciones →"
                "overlay" -> "Quitar «mostrar sobre otras apps» →"; "install" -> "Quitar permiso de instalar apps →"; else -> "Revisar permisos →" }) { fix(x, r.pkg) }
        }
        if (!fromFile) {
            t("\nComportamiento (últimos 7 días)", 14f, true)
            t("Uso en pantalla: ${if (r.fgMinutes7d >= 0) "${r.fgMinutes7d} min" else "sin datos"}" +
                (if (r.fgServiceMinutes7d >= 0) "\nActiva en 2º plano (servicio): ${r.fgServiceMinutes7d} min" else "") +
                "\nDatos en 2º plano: ↑${Scanner.fmtBytes(r.bgTxBytes)} ↓${Scanner.fmtBytes(r.bgRxBytes)}" +
                "\nDatos en uso: ↑${Scanner.fmtBytes(r.fgTxBytes)} ↓${Scanner.fmtBytes(r.fgRxBytes)}")
            t("\nInstalada por: ${r.installer?.let { Scanner.labelOf(this, it) } ?: if (r.system) "sistema" else "APK suelto"}")
        }
        if (r.trackers.isNotEmpty()) {
            t("\nPrivacidad", 14f, true)
            t("Lleva ${r.trackers.size} rastreador(es) de publicidad o analítica: ${r.trackers.take(14).joinToString()}${if (r.trackers.size > 14) "…" else ""}. No es malware, pero comparten datos de uso con terceros.", 12.5f)
        }
        t("Paquete: ${r.pkg}  ·  versión ${r.version}", 12f)
        r.vtResult?.let { t(it, 13f, true) }
        r.sha256?.let { t("SHA-256: $it", 11f) }

        t("\nAcciones", 14f, true)
        if (fromFile) {
            if (r.level == 0 && r.threat == null) t("No he visto nada peligroso; aun así, instala solo si confías en el origen.", 12.5f)
            else t("Recomendación: NO lo instales y borra el archivo.", 13f, true, LVL[2])
            val fp = r.apkPath?.takeIf { !it.startsWith(cacheDir.absolutePath) }?.let { File(it) }?.takeIf { it.exists() }
            if (fp != null && (r.level >= 1 || r.threat != null)) {
                btn("Mover a cuarentena") { thread { val ok = Quarantine.add(this, fp, r.threat ?: "Riesgo ${r.score}/100: ${r.label}"); post { toast(if (ok) "En cuarentena" else "No se pudo mover (¿falta el permiso de archivos?)"); dlg?.dismiss(); show(keepScroll = true) } } }
                btn("Borrar archivo") { val ok = fp.delete(); toast(if (ok) "Borrado" else "No se pudo borrar"); dlg?.dismiss(); show(keepScroll = true) }
            }
        } else {
            btn("Desinstalar") { dlg?.dismiss(); uninstall(r.pkg) }
            btn("Ajustes de la app") { open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${r.pkg}"))) }
            if (r.threat == null) btn(if (r.trusted) "Dejar de confiar en esta app" else "Confío en esta app (no avisar más)") {
                if (r.trusted) Prefs.setRemove(this, "trusted", r.pkg) else { Prefs.setAdd(this, "trusted", r.pkg); EventLog.add(this, "Marcada de confianza: ${r.label} (${r.pkg})") }
                r.trusted = !r.trusted; dlg?.dismiss(); show(keepScroll = true)
            }
            if (Sh.granted()) {
                btn("⚡ Forzar cierre") { thread { val ok = Sh.forceStop(r.pkg); post { toast(if (ok) "Cerrada" else "No se pudo") } } }
                btn("⚡ Congelar (desactivar sin desinstalar)") { thread { val ok = Sh.freeze(r.pkg); if (ok) EventLog.add(this, "Congelada: ${r.label} (${r.pkg})"); post { toast(if (ok) "Congelada. Puedes reactivarla en Ajustes." else "No se pudo congelar"); dlg?.dismiss() } } }
                btn("⚡ Revocar permisos sensibles") { thread { val n = Sh.revoke(r.pkg, DANGEROUS); EventLog.add(this, "Permisos sensibles revocados a ${r.label}"); post { toast("Permisos revocados ($n órdenes aceptadas). Vuelve a analizar para verlo.") } } }
            }
        }
        r.sha256?.let { h -> btn("Ver en VirusTotal") { open(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/file/$h"))) } }
        dlg = AlertDialog.Builder(this).setTitle(r.label).setView(sv).setPositiveButton("Cerrar", null).show()
    }

    // ---------------------------------------------------------------- tab: web

    private fun tabWeb() {
        content.addView(text("Protección web", 22f, TXT, true))
        val c = card()
        switchRow(c, "Escudo web", "Bloquea ${"%,d".format(ThreatDb.meta.optInt("domains") + ThreatDb.meta.optInt("c2"))} dominios de phishing y malware y los servidores de control de troyanos bancarios, stalkerware y spyware (Pegasus, Predator…) en todas las apps y navegadores. Funciona como una VPN local: solo pasan por ella las consultas DNS, tu tráfico no sale del móvil hacia ningún servidor nuestro.", Prefs.webShield(this)) { on, sw ->
            if (on) {
                val i = try { VpnService.prepare(this) } catch (_: Exception) { null }
                if (i != null) { sw.isChecked = false; @Suppress("DEPRECATION") startActivityForResult(i, 10) }
                else { Prefs.set(this, "web_shield", true); DnsVpnService.start(this); ui.postDelayed({ show(keepScroll = true) }, 700) }
            } else { Prefs.set(this, "web_shield", false); DnsVpnService.stop(this); ui.postDelayed({ show(keepScroll = true) }, 500) }
        }
        if (Prefs.webShield(this)) {
            c.addView(text(if (DnsVpnService.running) "● Activo · ${Prefs.long(this, "blocked_count")} conexiones bloqueadas" else "○ Detenido (¿otra VPN activa? Android solo permite una)", 13f, if (DnsVpnService.running) ACCENT else LVL[1], true))
            try { if (Settings.Global.getString(contentResolver, "private_dns_mode") == "hostname") {
                c.addView(text("⚠ Tienes un «DNS privado» fijo: las consultas van cifradas a ese servidor y el escudo no las ve. Ponlo en «Automático».", 12.5f, LVL[1]))
                c.addView(smallButton("Abrir ajuste de DNS privado") { fix("dns", null) })
            } } catch (_: Throwable) {}
        }
        switchRow(c, "Resolver con Quad9 (9.9.9.9)", "En vez del DNS de tu operador usa Quad9, que además bloquea malware por su cuenta. Las consultas van sin cifrar, igual que con el operador.", Prefs.bool(this, "quad9")) { on, _ -> Prefs.set(this, "quad9", on); DnsVpnService.reload(this) }
        content.addView(c)

        val lc = card()
        val le = NotifListener.enabled(this)
        switchRow(lc, "Revisar enlaces de SMS y mensajes", "Lee las notificaciones entrantes (SMS, WhatsApp, Telegram, correo) y te avisa si traen un enlace de phishing. El análisis es local: ningún texto sale del móvil.", le) { _, sw ->
            sw.isChecked = le
            if (!le) AlertDialog.Builder(this).setTitle("Acceso a notificaciones")
                .setMessage("Activa «Centinela» en la lista que se abrirá.\n\nSi aparece en gris con el aviso «ajuste restringido»: abre Ajustes → Apps → Centinela → menú ⋮ → «Permitir ajustes restringidos» y vuelve a intentarlo (Android lo exige a las apps instaladas fuera de Play).")
                .setPositiveButton("Abrir") { _, _ -> fix("notif", null) }.setNegativeButton("Cancelar", null).show()
            else fix("notif", null)
        }
        content.addView(lc)

        val cc = card()
        cc.addView(text("Comprobar un enlace", 16f, TXT, true))
        cc.addView(text("Pega aquí un enlace o un mensaje sospechoso. También puedes usar «Compartir → Centinela» desde cualquier app.", 12.5f, SUB))
        val et = EditText(this).apply { hint = "https://…"; setHintTextColor(SUB); setTextColor(TXT); textSize = 14f; maxLines = 4 }
        cc.addView(et)
        cc.addView(smallButton("Comprobar", ACCENT) { checkLinks(et.text.toString()) }.apply { setTextColor(BG) })
        content.addView(cc)

        val arr = Store.arr(this, "blocked.json")
        content.addView(title("Últimos bloqueos"))
        if (arr.length() == 0) content.addView(text("Nada bloqueado todavía.", 13f, SUB).apply { setPadding(dp(4), dp(6), 0, 0) })
        val allowed = Prefs.allowedDomains(this)
        for (i in arr.length() - 1 downTo maxOf(0, arr.length() - 30)) {
            val o = arr.getJSONObject(i); val d = o.optString("d")
            val b = card()
            b.addView(text(d, 14f, TXT, true))
            b.addView(text(fmtTime(o.optLong("t")) + (o.optString("a").takeIf { it.isNotBlank() }?.let { " · pedido por $it" } ?: "") + (o.optString("f").takeIf { it.isNotBlank() }?.let { " · ${o.optString("l").ifBlank { "stalkerware" }.uppercase()} $it" } ?: ""), 12f, SUB))
            if (d !in allowed) b.addView(smallButton("Es un error: permitir") { Prefs.setAdd(this, "allowed_domains", d); DnsVpnService.reload(this); EventLog.add(this, "Dominio permitido a mano: $d"); show(keepScroll = true) })
            else b.addView(text("Permitido por ti", 12f, ACCENT))
            content.addView(b)
        }
        if (allowed.isNotEmpty()) {
            content.addView(title("Dominios que has permitido"))
            for (d in allowed.sorted()) content.addView(smallButton("$d  ✕") { Prefs.setRemove(this, "allowed_domains", d); DnsVpnService.reload(this); show(keepScroll = true) })
        }
    }

    private fun checkLinks(text: String) {
        val urls = LinkCheck.extract(text).ifEmpty { listOfNotNull(text.trim().takeIf { LinkCheck.hostOf(it) != null && !it.contains(' ') }) }
        if (urls.isEmpty()) { toast("No encuentro ningún enlace en ese texto"); return }
        thread {
            val vs = urls.mapNotNull { LinkCheck.check(this, it) }
            val sb = StringBuilder()
            for (v in vs) {
                sb.append(when (v.level) { 2 -> "🛑 PELIGROSO"; 1 -> "⚠ SOSPECHOSO"; else -> "✓ Sin señales de peligro" }).append("\n").append(v.host).append("\n")
                v.reasons.forEach { sb.append("  • ").append(it).append("\n") }
                if (v.level == 0) sb.append("  No está en las listas negras ni tiene rasgos de phishing. No es una garantía: desconfía si te mete prisa o te pide claves.\n")
                sb.append("\n")
            }
            val worst = vs.maxOfOrNull { it.level } ?: 0
            if (worst > 0) EventLog.add(this, "Enlace comprobado: ${vs.first { it.level == worst }.host} → ${if (worst == 2) "PELIGROSO" else "sospechoso"}")
            post { AlertDialog.Builder(this).setTitle(if (worst == 2) "No lo abras" else if (worst == 1) "Cuidado" else "Enlace comprobado").setMessage(sb.toString().trim()).setPositiveButton("Cerrar", null).show() }
        }
    }

    // ---------------------------------------------------------------- tab: eventos

    private fun tabEvents() {
        content.addView(text("Eventos", 22f, TXT, true))
        val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        row.addView(smallButton("Exportar informe") { exportReport() })
        row.addView(smallButton("Borrar registro") { AlertDialog.Builder(this).setMessage("¿Borrar todo el registro de eventos?").setPositiveButton("Borrar") { _, _ -> EventLog.clear(this); show() }.setNegativeButton("Cancelar", null).show() })
        content.addView(row)
        val lines = EventLog.read(this)
        if (lines.isEmpty()) content.addView(text("Aún no hay eventos.", 13f, SUB).apply { setPadding(dp(4), dp(10), 0, 0) })
        val c = card()
        for (l in lines.take(200)) {
            val hot = l.contains("🛑") || l.contains("MALWARE") || l.contains("STALKERWARE")
            c.addView(text(l, 12.5f, if (hot) LVL[2] else if (l.contains("⚠")) LVL[1] else SUB).apply { setPadding(0, dp(5), 0, dp(5)); setTextIsSelectable(true) })
        }
        if (lines.isNotEmpty()) content.addView(c)
    }

    private fun exportReport() {
        val res = result
        val sb = StringBuilder("INFORME DE CENTINELA — ${fmtTime(System.currentTimeMillis())}\n")
        sb.append("${Build.MANUFACTURER} ${Build.MODEL} · Android ${Build.VERSION.RELEASE} · parche ${Build.VERSION.SECURITY_PATCH}\n")
        sb.append("Base de amenazas: ${ThreatDb.summary()}\n")
        if (res == null) sb.append("\nSin análisis todavía.\n") else {
            sb.append("Nota global: ${ScanRunner.globalScore(this, res)}/100 · análisis del ${fmtTime(res.time)} · ${res.total} apps\n\nDISPOSITIVO (${res.device.score}/100)\n")
            res.device.findings.forEach { sb.append("  - ${it.text} [+${it.points}]\n") }
            sb.append("\nAPPS CON RIESGO\n")
            res.apps.filter { it.level >= 1 }.forEach { a ->
                sb.append("\n${a.label} (${a.pkg}) ${a.version} — ${a.threat ?: "${a.score}/100"}${if (a.trusted) " [de confianza]" else ""}\n")
                a.findings.filter { it.points != 0 }.sortedByDescending { it.points }.forEach { sb.append("  - ${it.text} [${it.points}]\n") }
                a.vtResult?.let { sb.append("  $it\n") }; a.sha256?.let { sb.append("  SHA-256 $it\n") }
            }
        }
        val fhs = FileScanner.pending(this); val qs = Quarantine.list(this)
        if (fhs.isNotEmpty()) { sb.append("\nARCHIVOS SEÑALADOS\n"); fhs.forEach { sb.append("  - ${it.path} — ${it.threat ?: it.why}\n") } }
        if (qs.isNotEmpty()) { sb.append("\nEN CUARENTENA\n"); qs.forEach { sb.append("  - ${it.name} (${it.threat}) · ${fmtTime(it.time)} · estaba en ${it.path}\n") } }
        sb.append("\nEVENTOS RECIENTES\n"); EventLog.read(this).take(80).forEach { sb.append("$it\n") }
        open(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_SUBJECT, "Informe de Centinela").putExtra(Intent.EXTRA_TEXT, sb.toString()), "Compartir informe"))
    }

    // ---------------------------------------------------------------- tab: ajustes

    private fun tabSettings() {
        content.addView(text("Ajustes", 22f, TXT, true))

        val m = card()
        switchRow(m, "Vigilancia en tiempo real", "Avisa al instante si una app obtiene accesibilidad, administrador o acceso a notificaciones; si se usa cámara o micrófono a escondidas; y analiza cada app o APK nuevo.", Prefs.monitor(this)) { on, _ ->
            Prefs.set(this, "monitor", on)
            if (on) { askNotif(); MonitorService.start(this); if (!batteryExempt()) askBattery() } else MonitorService.stop(this)
        }
        switchRow(m, "Avisar de cámara/micro también con la pantalla encendida", "Cuando la app que tienes abierta no tiene ese permiso (lo usa otra en segundo plano).", Prefs.bool(this, "hw_screen_on", true)) { on, _ -> Prefs.set(this, "hw_screen_on", on) }
        switchRow(m, "Análisis automático diario", "Repasa todas las apps una vez al día y avisa solo si aparece algo nuevo.", Prefs.bool(this, "auto_scan", true)) { on, _ -> Prefs.set(this, "auto_scan", on) }
        m.addView(text(if (batteryExempt()) "✓ Exento del ahorro de batería" else "✗ Sin exención de batería: el sistema puede cerrar la vigilancia", 12.5f, if (batteryExempt()) ACCENT else LVL[1]))
        if (!batteryExempt()) m.addView(smallButton("Permitir en segundo plano") { askBattery() })
        m.addView(text("En Xiaomi/Redmi/POCO activa además «Inicio automático» para Centinela; en Samsung, añádela a «Apps que nunca se suspenden»; en Huawei/Oppo/Vivo, «Inicio manual / permitir en segundo plano».", 12f, SUB).apply { setPadding(0, dp(6), 0, 0) })
        content.addView(m)

        val f = card()
        f.addView(text("Archivos y cuarentena", 16f, TXT, true))
        f.addView(text("El análisis del almacenamiento, la vigilancia de descargas y la cuarentena están en la pestaña Archivos.", 12.5f, SUB))
        f.addView(smallButton("Abrir Archivos") { tab = 5; show() })
        content.addView(f)

        val v = card()
        v.addView(text("VirusTotal", 16f, TXT, true))
        v.addView(text("Con una clave gratuita (virustotal.com → tu perfil → API key) Centinela contrasta todas tus apps instaladas con más de 70 antivirus. Nunca se sube el APK: solo se envía su huella SHA-256, y los resultados se guardan para no repetir consultas.", 12.5f, SUB))
        val et = EditText(this).apply { setText(Prefs.vtKey(this@MainActivity)); hint = "Clave de API"; setHintTextColor(SUB); setTextColor(TXT); textSize = 14f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD }
        v.addView(et)
        v.addView(smallButton("Guardar clave") { Prefs.get(this).edit().putString("vt_key", et.text.toString().trim()).apply(); toast("Guardada") })
        content.addView(v)

        val d = card()
        d.addView(text("Base de amenazas", 16f, TXT, true))
        d.addView(text(ThreatDb.summary() + "\nSe actualiza sola cada día.", 12.5f, SUB))
        d.addView(smallButton("Actualizar ahora") { toast("Actualizando…"); thread { val msg = ThreatDb.update(this); EventLog.add(this, msg); post { toast(msg); show(keepScroll = true) } } })
        content.addView(d)

        val s = card()
        s.addView(text("Modo avanzado (Shizuku)", 16f, TXT, true))
        val st = when { Sh.granted() -> "✓ Activo: Centinela puede decirte QUÉ app usa la cámara o el micrófono, y forzar cierre, congelar o revocar permisos desde la ficha de cada app."
            Sh.running() -> "Shizuku está en marcha; falta autorizar a Centinela."
            Sh.installed(this) -> "Shizuku está instalado pero no iniciado. Ábrelo y arráncalo (por depuración inalámbrica; hay que repetirlo tras cada reinicio)."
            else -> "Opcional. Shizuku es una app gratuita que da a Centinela permisos de nivel ADB sin root. Sin ella todo lo demás funciona igual." }
        s.addView(text(st, 12.5f, if (Sh.granted()) ACCENT else SUB))
        if (Sh.running() && !Sh.granted()) s.addView(smallButton("Autorizar") { if (!Sh.request(20)) toast("No se pudo pedir el permiso"); ui.postDelayed({ show(keepScroll = true) }, 4000) })
        else if (!Sh.installed(this)) s.addView(smallButton("Ver Shizuku") { open(Intent(Intent.ACTION_VIEW, Uri.parse("https://shizuku.rikka.app/"))) })
        else if (!Sh.running()) s.addView(smallButton("Abrir Shizuku") { packageManager.getLaunchIntentForPackage("moe.shizuku.privileged.api")?.let { open(it) } })
        val frozen = Sh.frozen(this)
        if (frozen.isNotEmpty()) {
            s.addView(text("Apps desactivadas/congeladas:", 13f, TXT, true).apply { setPadding(0, dp(8), 0, 0) })
            for (p in frozen) s.addView(smallButton("Reactivar ${Scanner.labelOf(this, p)}") {
                if (Sh.granted()) thread { val ok = Sh.unfreeze(p); post { toast(if (ok) "Reactivada" else "No se pudo"); show(keepScroll = true) } }
                else open(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$p")))
            })
        }
        content.addView(s)

        val trusted = Prefs.trusted(this)
        if (trusted.isNotEmpty()) {
            val tc = card()
            tc.addView(text("Apps de confianza", 16f, TXT, true))
            tc.addView(text("No generan alertas ni bajan la nota. Toca para dejar de confiar.", 12.5f, SUB))
            for (p in trusted.sorted()) tc.addView(smallButton("${Scanner.labelOf(this, p)}  ✕") { Prefs.setRemove(this, "trusted", p); show(keepScroll = true) })
            content.addView(tc)
        }

        val a = card()
        a.addView(text("Qué puede y qué no puede hacer", 16f, TXT, true))
        a.addView(text("Android no deja a ninguna app (tampoco a los antivirus comerciales) leer la memoria ni los datos privados de otras apps. Centinela detecta por firma, por certificado, por reglas sobre el código del APK, por comportamiento, por las conexiones a servidores de control conocidos y por reputación en VirusTotal, y bloquea por DNS. Los archivos peligrosos sí van a cuarentena; las apps ya instaladas no se pueden aislar: te lleva a desinstalarlas (o las congela con Shizuku).\n\nFuentes de la base de amenazas: Echap (stalkerware), MVT/Amnistía Internacional y Citizen Lab (spyware mercenario), Maltrail Trails (revisión MIT), phishing.army, HaGeZi, URLhaus, Exodus Privacy (ODbL).\n\nVersión ${packageManager.getPackageInfo(packageName, 0).versionName}", 12.5f, SUB))
        content.addView(a)
    }

    // ---------------------------------------------------------------- tab: archivos

    private fun askFiles() {
        if (Build.VERSION.SDK_INT >= 30) open(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")), Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
        else requestPermissions(arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), 2)
    }

    private fun tabFiles() {
        content.addView(text("Archivos", 22f, TXT, true))
        val can = MonitorService.canReadFiles(this)
        if (!can) permCard("Falta el «Acceso a todos los archivos»", "Lo necesito para revisar lo que descargas y poder apartarlo a la cuarentena. Sin él puedes seguir analizando un archivo suelto con «Abrir con → Centinela» o compartiéndolo con la app.", "Conceder") { askFiles() }

        val sum = FileScanner.load(this)
        val c = card()
        c.addView(text("Analizar el almacenamiento", 16f, TXT, true))
        c.addView(text("Busca apps maliciosas (APK) aunque vengan disfrazadas de foto o documento o metidas en un ZIP/XAPK, ejecutables conocidos y APK manipulados para burlar a los analizadores.", 12.5f, SUB))
        if (sum != null && sum.time > 0) c.addView(text("Último análisis ${if (sum.full) "completo" else "rápido"}: ${fmtTime(sum.time)} · ${"%,d".format(sum.scanned)} archivos en ${sum.secs} s", 12.5f, ACCENT).apply { setPadding(0, dp(6), 0, 0) })
        if (fileScanning) {
            fileStatusView = text(fileMsg, 13f, TXT).apply { setPadding(0, dp(8), 0, 0) }
            c.addView(fileStatusView)
            c.addView(ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { isIndeterminate = true }, LinearLayout.LayoutParams(-1, dp(16)).apply { topMargin = dp(6) })
            c.addView(smallButton("Cancelar") { fileCancel = true })
        } else if (can) {
            c.addView(bigButton("Análisis rápido (descargas)") { scanFiles(false) })
            c.addView(smallButton("Análisis completo del almacenamiento") { scanFiles(true) })
        }
        content.addView(c)

        val okSet = FileScanner.allowed(this)
        val hits = (fileHits ?: sum?.hits.orEmpty()).filter { it.path !in okSet && File(it.path).exists() }
        if (hits.isNotEmpty()) content.addView(title("Archivos señalados (${hits.size})"))
        else if (sum != null && sum.time > 0 && !fileScanning) content.addView(text("✓ Ningún archivo peligroso pendiente.", 13.5f, ACCENT).apply { setPadding(dp(4), dp(12), 0, 0) })
        for (h in hits.take(60)) {
            val hc = card(if (h.level == 2) Color.parseColor("#4A1420") else WARN)
            hc.addView(text((if (h.level == 2) "🛑 " else "⚠ ") + h.name, 15f, TXT, true))
            h.threat?.let { hc.addView(text(it, 13.5f, Color.parseColor("#FFB4BC"), true)) }
            hc.addView(text(h.why, 12.5f, TXT))
            hc.addView(text("${h.path} · ${Scanner.fmtBytes(h.size)}", 11f, SUB))
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            val f = File(h.path)
            row.addView(smallButton("Cuarentena", ACCENT) { thread { val ok = Quarantine.add(this, f, h.threat ?: h.why.take(60)); post { toast(if (ok) "Movido a la cuarentena" else "No se pudo mover el archivo"); show(keepScroll = true) } } }.apply { setTextColor(BG) })
            row.addView(smallButton("Borrar") { AlertDialog.Builder(this).setMessage("¿Borrar definitivamente «${h.name}»?").setPositiveButton("Borrar") { _, _ ->
                val ok = f.delete(); if (ok) EventLog.add(this, "Archivo borrado: ${h.name}"); toast(if (ok) "Borrado" else "No se pudo borrar"); show(keepScroll = true) }.setNegativeButton("Cancelar", null).show() })
            h.report?.let { r -> row.addView(smallButton("Detalle") { detail(r, fromFile = true) }) }
            row.addView(smallButton("Es seguro") { FileScanner.allow(this, h.path); EventLog.add(this, "Archivo marcado como seguro: ${h.name}"); show(keepScroll = true) })
            hc.addView(HorizontalScrollView(this).apply { isHorizontalScrollBarEnabled = false; addView(row) })
            content.addView(hc)
        }

        val qs = Quarantine.list(this)
        content.addView(title("Cuarentena (${qs.size})"))
        if (qs.isEmpty()) content.addView(text("Vacía. Aquí se guardan, sin poder ejecutarse, los archivos peligrosos que Centinela aparta.", 13f, SUB).apply { setPadding(dp(4), dp(6), 0, 0) })
        for (q in qs.sortedByDescending { it.time }) {
            val qc = card()
            qc.addView(text("🔒 " + q.name, 15f, TXT, true))
            qc.addView(text(q.threat, 13f, LVL[2]))
            qc.addView(text("${fmtTime(q.time)} · ${Scanner.fmtBytes(q.size)} · estaba en ${q.path}", 11f, SUB))
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(smallButton("Eliminar para siempre", LVL[2]) { Quarantine.delete(this, q.id); show(keepScroll = true) })
            row.addView(smallButton("Restaurar") { AlertDialog.Builder(this).setTitle("¿Restaurar «${q.name}»?").setMessage("Volverá a ${q.path} y Centinela dejará de señalarlo. Hazlo solo si estás seguro de que es un falso positivo.")
                .setPositiveButton("Restaurar archivo") { _, _ -> thread { val r = Quarantine.restore(this, q.id); post { toast(if (r != null) "Restaurado en ${r.parent}" else "No se pudo restaurar"); show(keepScroll = true) } } }.setNegativeButton("Cancelar", null).show() })
            qc.addView(row)
            content.addView(qc)
        }

        val o = card()
        o.addView(text("Protección de descargas", 16f, TXT, true))
        switchRow(o, "Analizar las descargas en tiempo real", "Revisa cada archivo que llega a Descargas, Telegram, WhatsApp o Bluetooth antes de que lo abras. Necesita la vigilancia en tiempo real activada.", Prefs.bool(this, "dl_watch", true)) { on, _ ->
            Prefs.set(this, "dl_watch", on); if (Prefs.monitor(this)) { MonitorService.stop(this); ui.postDelayed({ MonitorService.start(this) }, 500) } }
        switchRow(o, "Cuarentena automática", "Las amenazas confirmadas (malware conocido, stalkerware, troyanos) se apartan solas a la cuarentena. Lo sospechoso solo se avisa.", Prefs.bool(this, "auto_quarantine", true)) { on, _ -> Prefs.set(this, "auto_quarantine", on) }
        if (!Prefs.monitor(this)) o.addView(text("✗ La vigilancia en tiempo real está desactivada (pestaña Ajustes).", 12.5f, LVL[1]))
        content.addView(o)
    }

    private fun scanFiles(full: Boolean) {
        if (fileScanning) return
        fileScanning = true; fileCancel = false; fileMsg = "Preparando…"
        show(keepScroll = true)
        thread {
            val s = try { FileScanner.scan(this, full, { n, dir -> fileMsg = "${"%,d".format(n)} archivos · $dir"; post { fileStatusView?.text = fileMsg } }, { fileCancel }) }
                catch (e: Throwable) { EventLog.add(this, "Error analizando archivos: ${e.message}"); null }
            fileScanning = false
            if (s != null) {
                fileHits = s.hits
                EventLog.add(this, "Análisis ${if (full) "completo" else "rápido"} de archivos: ${s.scanned} archivos en ${s.secs} s, ${s.hits.size} señalados" + if (fileCancel) " (cancelado)" else "")
            }
            post { show(keepScroll = true) }
        }
    }
}
