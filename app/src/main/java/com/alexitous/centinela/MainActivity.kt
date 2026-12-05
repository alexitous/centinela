package com.alexitous.centinela

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private val ui = Handler(Looper.getMainLooper())
    private lateinit var content: LinearLayout
    private lateinit var permBox: LinearLayout
    private lateinit var results: LinearLayout
    private lateinit var status: TextView
    private lateinit var progress: ProgressBar
    private lateinit var scanBtn: Button
    private var reports: List<AppReport> = emptyList()
    private var device: DeviceReport? = null
    private var scanning = false

    private val BG = Color.parseColor("#0B1320")
    private val CARD = Color.parseColor("#16213A")
    private val ACCENT = Color.parseColor("#2EC4B6")
    private val TXT = Color.parseColor("#E8EEF7")
    private val SUB = Color.parseColor("#8FA3BF")
    private val LVL = intArrayOf(Color.parseColor("#2EC4B6"), Color.parseColor("#F4A259"), Color.parseColor("#E63946"))
    private val LVL_TXT = arrayOf("Bajo", "Medio", "ALTO")

    private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        MonitorService.channels(this)
        val scroll = ScrollView(this).apply { setBackgroundColor(BG); isFillViewport = true }
        content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(16), dp(16), dp(24)) }
        scroll.addView(content)
        scroll.setOnApplyWindowInsetsListener { v, insets ->
            if (Build.VERSION.SDK_INT >= 30) {
                val b = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(b.left, b.top, b.right, b.bottom)
            } else @Suppress("DEPRECATION") v.setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop, insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
            insets
        }
        setContentView(scroll)

        // header
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(ImageView(this).apply { setImageResource(R.mipmap.ic_launcher) }, LinearLayout.LayoutParams(dp(52), dp(52)))
        val ht = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(10), 0, 0, 0) }
        ht.addView(text("Centinela", 26f, TXT, true))
        ht.addView(text("Antimalware por comportamiento", 13f, SUB))
        head.addView(ht, LinearLayout.LayoutParams(0, -2, 1f))
        head.addView(Button(this).apply { this.text = "⚙"; setOnClickListener { settingsDialog() } }, LinearLayout.LayoutParams(dp(52), dp(52)))
        content.addView(head)

        permBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        content.addView(permBox)

        // scan card
        val sc = card()
        status = text("Pulsa «Analizar» para revisar el móvil: permisos peligrosos, apps ocultas, origen de instalación, accesibilidad, administradores, consumo de datos en segundo plano y más.", 14f, SUB)
        sc.addView(status)
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply { visibility = View.GONE; max = 100 }
        sc.addView(progress, LinearLayout.LayoutParams(-1, dp(18)).apply { topMargin = dp(8) })
        val includeSys = CheckBox(this).apply {
            this.text = "Incluir apps del sistema"; setTextColor(SUB)
            isChecked = Prefs.get(this@MainActivity).getBoolean("include_sys", false)
            setOnCheckedChangeListener { _, c -> Prefs.get(this@MainActivity).edit().putBoolean("include_sys", c).apply() }
        }
        sc.addView(includeSys)
        scanBtn = bigButton("ANALIZAR AHORA") { scan() }
        sc.addView(scanBtn)
        content.addView(sc)

        // monitor card
        val mc = card()
        val sw = Switch(this).apply {
            this.text = "Vigilancia en tiempo real"; setTextColor(TXT); textSize = 16f
            isChecked = Prefs.monitor(this@MainActivity)
            setOnCheckedChangeListener { _, on ->
                Prefs.get(this@MainActivity).edit().putBoolean("monitor", on).apply()
                if (on) { askNotif(); MonitorService.start(this@MainActivity) } else MonitorService.stop(this@MainActivity)
            }
        }
        mc.addView(sw)
        mc.addView(text("Avisa si la cámara o el micrófono se activan con la pantalla apagada o bloqueada, analiza cada app nueva al instalarse y vigila subidas de datos en segundo plano.", 13f, SUB))
        mc.addView(Button(this).apply { this.text = "Ver registro de eventos"; setOnClickListener { logDialog() } })
        content.addView(mc)

        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        content.addView(results)

        if (Prefs.monitor(this)) try { MonitorService.start(this) } catch (_: Exception) {}
    }

    override fun onResume() {
        super.onResume()
        refreshPerms()
    }

    // ---------------------------------------------------------------- UI helpers

    private fun text(s: String, size: Float, color: Int, bold: Boolean = false) = TextView(this).apply {
        text = s; textSize = size; setTextColor(color); if (bold) setTypeface(typeface, Typeface.BOLD)
    }

    private fun card(color: Int = CARD): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(14), dp(14), dp(14), dp(14))
        background = GradientDrawable().apply { setColor(color); cornerRadius = dp(14).toFloat() }
        layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(12) }
    }

    private fun bigButton(label: String, onClick: () -> Unit) = Button(this).apply {
        text = label; setTextColor(BG); textSize = 16f; setTypeface(typeface, Typeface.BOLD)
        background = GradientDrawable().apply { setColor(ACCENT); cornerRadius = dp(10).toFloat() }
        layoutParams = LinearLayout.LayoutParams(-1, dp(52)).apply { topMargin = dp(8) }
        setOnClickListener { onClick() }
    }

    private fun badge(score: Int, level: Int) = TextView(this).apply {
        text = "$score"; textSize = 15f; setTextColor(Color.WHITE); gravity = Gravity.CENTER; setTypeface(typeface, Typeface.BOLD)
        background = GradientDrawable().apply { setColor(LVL[level]); cornerRadius = dp(20).toFloat() }
        layoutParams = LinearLayout.LayoutParams(dp(44), dp(36))
    }

    // ---------------------------------------------------------------- permissions

    private fun askNotif() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
    }

    private fun refreshPerms() {
        permBox.removeAllViews()
        if (!Scanner.hasUsageAccess(this)) {
            val c = card(Color.parseColor("#3A2A12"))
            c.addView(text("Falta «Acceso de uso»", 16f, TXT, true))
            c.addView(text("Sin él no puedo ver qué apps trabajan en segundo plano ni cuántos datos envían. Busca Centinela en la lista y actívalo.", 13f, SUB))
            c.addView(Button(this).apply { text = "Conceder acceso"; setOnClickListener {
                try { startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS, Uri.parse("package:$packageName"))) }
                catch (_: Exception) { startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
            } })
            permBox.addView(c)
        }
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            val c = card(Color.parseColor("#3A2A12"))
            c.addView(text("Notificaciones desactivadas", 16f, TXT, true))
            c.addView(text("Las necesito para avisarte de amenazas en tiempo real.", 13f, SUB))
            c.addView(Button(this).apply { text = "Permitir"; setOnClickListener { askNotif() } })
            permBox.addView(c)
        }
    }

    // ---------------------------------------------------------------- scan

    private fun scan() {
        if (scanning) return
        scanning = true
        scanBtn.isEnabled = false
        progress.visibility = View.VISIBLE
        progress.progress = 0
        results.removeAllViews()
        val includeSys = Prefs.get(this).getBoolean("include_sys", false)
        thread {
            val t0 = System.currentTimeMillis()
            val dev = Scanner.scanDevice(this)
            post { status.text = "Recopilando actividad y tráfico…" }
            val c = Scanner.buildContext(this)
            val pkgs = Scanner.installedPackages(this).filter { it.packageName != packageName && it.applicationInfo != null }
            val out = ArrayList<AppReport>()
            pkgs.forEachIndexed { i, p ->
                try {
                    val r = Scanner.analyze(this, p, c)
                    if (!r.system || includeSys || r.score >= 30) out += r
                } catch (_: Exception) {}
                if (i % 5 == 0) post {
                    progress.progress = (i + 1) * 100 / pkgs.size
                    status.text = "Analizando ${i + 1}/${pkgs.size}: ${Scanner.labelOf(this, p.packageName)}"
                }
            }
            out.sortByDescending { it.score }
            val secs = (System.currentTimeMillis() - t0) / 1000.0
            post {
                reports = out; device = dev; scanning = false
                scanBtn.isEnabled = true; progress.visibility = View.GONE
                val hi = out.count { it.level == 2 }; val mid = out.count { it.level == 1 }
                status.text = "Analizadas ${pkgs.size} apps en %.1f s. ".format(secs) +
                    when { hi > 0 -> "$hi de riesgo ALTO y $mid de riesgo medio."; mid > 0 -> "$mid de riesgo medio, ninguna alta."; else -> "Nada sospechoso." }
                EventLog.add(this, "Análisis completo: ${pkgs.size} apps, $hi alto, $mid medio")
                render()
            }
            vtCheck(out)
        }
    }

    private fun post(r: () -> Unit) { ui.post { if (!isFinishing) r() } }

    /** With a VirusTotal key, check the riskiest apps (free tier: 4/min). */
    private fun vtCheck(list: List<AppReport>) {
        val key = Prefs.vtKey(this)
        if (key.isBlank()) return
        val targets = list.filter { it.sha256 != null && it.score >= 25 }.take(12)
        targets.forEachIndexed { i, r ->
            if (i > 0) Thread.sleep(15500)
            post { status.text = "VirusTotal: comprobando ${r.label} (${i + 1}/${targets.size})…" }
            val v = VirusTotal.lookup(key, r.sha256!!)
            r.vtResult = when {
                v == null -> "VirusTotal: error de consulta"
                !v.known -> "VirusTotal: hash desconocido (nunca analizado)"
                else -> "VirusTotal: ${v.malicious}/${v.total} motores la detectan" + (v.name?.takeIf { it.isNotBlank() }?.let { " ($it)" } ?: "")
            }
            if (v != null && v.known && v.malicious >= 3) r.findings += Finding("VirusTotal: ${v.malicious} antivirus la marcan como MALWARE", 70)
            else if (v != null && v.known && v.malicious >= 1) r.findings += Finding("VirusTotal: ${v.malicious} antivirus la marcan como sospechosa", 20)
            else if (v != null && v.known && v.total > 0) r.findings += Finding("VirusTotal: limpia", -10)
        }
        post { reports = reports.sortedByDescending { it.score }; status.text = status.text.toString().substringBefore(" VirusTotal") + " VirusTotal completado."; render() }
    }

    private fun render() {
        results.removeAllViews()
        device?.let { d ->
            val c = card()
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            val lvl = when { d.score >= 40 -> 2; d.score >= 15 -> 1; else -> 0 }
            row.addView(text("Estado del dispositivo", 17f, TXT, true), LinearLayout.LayoutParams(0, -2, 1f))
            row.addView(badge(d.score, lvl))
            c.addView(row)
            if (d.findings.isEmpty()) c.addView(text("✓ Bloqueo, parches, depuración y root: todo correcto.", 13f, SUB))
            d.findings.forEach { c.addView(text((if (it.points > 0) "• " else "ℹ ") + it.text, 13f, if (it.points >= 15) LVL[2] else SUB)) }
            results.addView(c)
        }
        results.addView(text("Apps (${reports.size}) — ordenadas por riesgo", 15f, SUB, true).apply { setPadding(dp(4), dp(18), 0, dp(2)) })
        val pm = packageManager
        for (r in reports) {
            val c = card()
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            val icon = ImageView(this)
            try { icon.setImageDrawable(pm.getApplicationIcon(r.pkg)) } catch (_: Exception) {}
            row.addView(icon, LinearLayout.LayoutParams(dp(40), dp(40)))
            val tt = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(10), 0, dp(6), 0) }
            tt.addView(text(r.label + if (r.system) "  · sistema" else "", 15f, TXT, true))
            tt.addView(text(r.pkg, 11f, SUB))
            row.addView(tt, LinearLayout.LayoutParams(0, -2, 1f))
            row.addView(badge(r.score, r.level))
            c.addView(row)
            val top = r.findings.filter { it.points > 0 }.sortedByDescending { it.points }.take(if (r.level > 0) 3 else 1)
            top.forEach { c.addView(text("• " + it.text, 12.5f, if (it.points >= 15) LVL[r.level.coerceAtLeast(1)] else SUB)) }
            r.vtResult?.let { c.addView(text(it, 12.5f, ACCENT)) }
            c.setOnClickListener { detail(r) }
            results.addView(c)
        }
    }

    private fun detail(r: AppReport) {
        val sb = StringBuilder()
        sb.append("Riesgo: ${r.score}/100 (${LVL_TXT[r.level]})\n\n")
        if (r.findings.isEmpty()) sb.append("Sin señales de riesgo.\n")
        r.findings.sortedByDescending { it.points }.forEach { sb.append("• ${it.text}  [${if (it.points >= 0) "+" else ""}${it.points}]\n") }
        sb.append("\nComportamiento (últimos 7 días)\n")
        sb.append("Uso en pantalla: ${if (r.fgMinutes7d >= 0) "${r.fgMinutes7d} min" else "sin datos"}\n")
        if (r.fgServiceMinutes7d >= 0) sb.append("Activa en 2º plano (servicio): ${r.fgServiceMinutes7d} min\n")
        sb.append("Datos en 2º plano: ↑${Scanner.fmtBytes(r.bgTxBytes)} ↓${Scanner.fmtBytes(r.bgRxBytes)}\n")
        sb.append("Datos en uso: ↑${Scanner.fmtBytes(r.fgTxBytes)} ↓${Scanner.fmtBytes(r.fgRxBytes)}\n")
        sb.append("\nInstalada por: ${r.installer?.let { Scanner.labelOf(this, it) } ?: if (r.system) "sistema" else "APK suelto"}\n")
        r.vtResult?.let { sb.append("$it\n") }
        r.sha256?.let { sb.append("SHA-256: $it\n") }
        val b = AlertDialog.Builder(this).setTitle(r.label).setMessage(sb.toString())
            .setPositiveButton("Desinstalar") { _, _ ->
                startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:${r.pkg}")))
            }
            .setNeutralButton("Ajustes de la app") { _, _ ->
                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${r.pkg}")))
            }
        r.sha256?.let { h ->
            b.setNegativeButton("VirusTotal") { _, _ ->
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/file/$h")))
            }
        }
        b.show()
    }

    private fun logDialog() {
        val lines = EventLog.read(this)
        AlertDialog.Builder(this).setTitle("Registro de eventos")
            .setMessage(if (lines.isEmpty()) "Aún no hay eventos." else lines.take(150).joinToString("\n"))
            .setPositiveButton("Cerrar", null)
            .setNeutralButton("Borrar") { _, _ -> EventLog.clear(this) }
            .show()
    }

    private fun settingsDialog() {
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(8), dp(20), 0) }
        box.addView(TextView(this).apply {
            text = "Clave de API de VirusTotal (opcional, gratis en virustotal.com → perfil → API key). Con ella, Centinela consulta automáticamente las apps sospechosas en más de 70 antivirus. El APK nunca se sube: solo se envía su huella SHA-256."
            textSize = 13f
        })
        val et = EditText(this).apply {
            setText(Prefs.vtKey(this@MainActivity)); hint = "Clave de VirusTotal"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        box.addView(et, ViewGroup.LayoutParams(-1, -2))
        AlertDialog.Builder(this).setTitle("Ajustes").setView(box)
            .setPositiveButton("Guardar") { _, _ -> Prefs.get(this).edit().putString("vt_key", et.text.toString().trim()).apply() }
            .setNegativeButton("Cancelar", null)
            .show()
    }
}
