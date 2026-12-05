package com.alexitous.centinela

import android.content.Context
import android.content.pm.PackageManager
import rikka.shizuku.Shizuku
import java.util.concurrent.TimeUnit

/**
 * Modo avanzado opcional mediante Shizuku (permisos de ADB sin root). Permite saber QUÉ app usa
 * la cámara/micrófono y actuar sobre apps (forzar cierre, congelar, revocar permisos).
 */
object Sh {
    fun installed(ctx: Context): Boolean = try { ctx.packageManager.getApplicationInfo("moe.shizuku.privileged.api", 0); true } catch (_: Exception) { false }
    fun running(): Boolean = try { Shizuku.pingBinder() } catch (_: Throwable) { false }
    fun granted(): Boolean = try { Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED } catch (_: Throwable) { false }
    fun request(code: Int): Boolean = try { Shizuku.requestPermission(code); true } catch (_: Throwable) { false }

    /** Ejecuta un comando con privilegios de shell. Devuelve la salida o null si falla. */
    fun exec(cmd: String, timeoutMs: Long = 8000): String? {
        if (!granted()) return null
        return try {
            val m = Shizuku::class.java.getDeclaredMethod("newProcess", Array<String>::class.java, Array<String>::class.java, String::class.java)
            m.isAccessible = true
            val p = m.invoke(null, arrayOf("sh", "-c", cmd), null, null) as Process
            val sb = StringBuilder()
            val t = Thread { try { p.inputStream.bufferedReader().forEachLine { if (sb.length < 400_000) sb.append(it).append('\n') } } catch (_: Exception) {} }
            t.start()
            t.join(timeoutMs)
            try { if (android.os.Build.VERSION.SDK_INT >= 26) p.waitFor(200, TimeUnit.MILLISECONDS) } catch (_: Throwable) {}
            try { p.destroy() } catch (_: Throwable) {}
            sb.toString()
        } catch (_: Throwable) { null }
    }

    /** Paquetes que están usando ahora mismo una operación («CAMERA», «RECORD_AUDIO»). */
    fun activeOp(op: String): List<String> { val d = exec("dumpsys appops --op $op") ?: return emptyList(); return parseActive(d) }

    fun parseActive(dump: String): List<String> {
        val out = LinkedHashSet<String>()
        var pkg: String? = null
        val re = Regex("""^\s*Package ([\w.]+):""")
        for (line in dump.lineSequence()) {
            re.find(line)?.let { pkg = it.groupValues[1] }
            if (pkg != null && line.contains("Running start")) out += pkg!!
        }
        return out.toList()
    }

    fun forceStop(pkg: String) = exec("am force-stop $pkg") != null
    fun freeze(pkg: String) = exec("pm disable-user --user 0 $pkg")?.contains("disabled") == true
    fun unfreeze(pkg: String) = exec("pm enable --user 0 $pkg")?.contains("enabled") == true
    fun revoke(pkg: String, perms: List<String>): Int = perms.count { exec("pm revoke $pkg $it")?.contains("Exception") == false }
    fun frozen(ctx: Context): List<String> = try {
        @Suppress("DEPRECATION")
        ctx.packageManager.getInstalledApplications(PackageManager.MATCH_DISABLED_COMPONENTS).filter {
            !it.enabled && (it.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) == 0 }.map { it.packageName }
    } catch (_: Exception) { emptyList() }
}
