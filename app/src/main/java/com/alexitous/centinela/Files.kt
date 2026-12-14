package com.alexitous.centinela

import android.content.Context
import android.os.Environment
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

/** Un archivo peligroso o sospechoso encontrado en el almacenamiento. */
class FileHit(val path: String, val name: String, val size: Long, val level: Int, val threat: String?, val why: String, val sha: String?) {
    /** Informe completo si es un APK (no se guarda en disco). */
    var report: AppReport? = null

    fun toJson(): JSONObject = JSONObject().put("p", path).put("n", name).put("s", size).put("l", level).put("t", threat ?: "").put("w", why).put("h", sha ?: "")
    companion object {
        fun fromJson(o: JSONObject) = FileHit(o.getString("p"), o.getString("n"), o.optLong("s"), o.optInt("l"), o.optString("t").ifBlank { null }, o.optString("w"), o.optString("h").ifBlank { null })
    }
}

/**
 * Análisis de archivos: APK (aunque vengan disfrazados con otra extensión o dentro de un ZIP/XAPK),
 * ejecutables contra la base de hashes y el archivo de prueba EICAR.
 */
object FileScanner {
    /** SHA-256 de los 68 bytes del archivo de prueba EICAR (no se guarda la cadena para no hacer saltar a otros antivirus). */
    private const val EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    private val APK_EXT = setOf("apk", "apks", "xapk", "apkm", "apex")
    private val ARCHIVE_EXT = setOf("zip", "xapk", "apks", "apkm")
    private val EXEC_EXT = setOf("dex", "jar", "so", "elf", "bin", "sh", "exe", "dll", "scr", "msi", "bat", "cmd", "ps1", "vbs", "jse", "lnk")
    private val SKIP_DIRS = setOf(".thumbnails", ".trashed", ".Trash")
    private const val FILE = "file_scan.json"

    class Summary(val time: Long, val scanned: Int, val secs: Int, val full: Boolean, val hits: List<FileHit>)

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    fun isEicar(b: ByteArray): Boolean {
        if (b.size < 68 || b.size > 128) return false
        for (i in 68 until b.size) if (b[i].toInt() !in listOf(9, 10, 13, 26, 32)) return false
        return hex(MessageDigest.getInstance("SHA-256").digest(b.copyOf(68))) == EICAR
    }

    private fun worse(a: FileHit?, b: FileHit?): FileHit? = when {
        a == null -> b; b == null -> a
        (b.threat != null && a.threat == null) || b.level > a.level -> b
        else -> a
    }

    private fun fromReport(f: File, r: AppReport, prefix: String = ""): FileHit? {
        if (r.threat == null && r.level < 1) return null
        val top = r.findings.filter { it.points > 0 }.sortedByDescending { it.points }.take(2).joinToString("; ") { it.text }
        return FileHit(f.absolutePath, f.name, f.length(), if (r.threat != null) 2 else r.level, r.threat,
            prefix + "App «${r.label}» (${r.pkg}) — " + (if (r.threat != null) "" else "riesgo ${r.score}/100. ") + top, r.sha256).also { it.report = r }
    }

    @Volatile private var allowedCache: Set<String> = emptySet()
    @Volatile private var allowedAt = 0L
    /** Archivos que el usuario ha restaurado de la cuarentena o marcado como seguros: no se vuelven a señalar. */
    fun allowed(ctx: Context): Set<String> {
        val now = System.currentTimeMillis()
        if (now - allowedAt > 5000) { allowedCache = Prefs.strSet(ctx, "allowed_files"); allowedAt = now }
        return allowedCache
    }
    fun allow(ctx: Context, path: String) { Prefs.setAdd(ctx, "allowed_files", path); allowedAt = 0 }

    /** Analiza un archivo. Devuelve null si no hay nada que señalar. */
    fun check(ctx: Context, f: File): FileHit? {
        try {
            val len = f.length()
            if (len < 60 || !f.isFile || !f.canRead() || f.absolutePath in allowed(ctx)) return null
            val ext = f.name.substringAfterLast('.', "").lowercase()
            if (len <= 128) {
                if (isEicar(f.readBytes())) return FileHit(f.absolutePath, f.name, len, 2, "EICAR-Test-File",
                    "Archivo de prueba estándar de los antivirus. Es inofensivo: sirve para comprobar que la protección funciona.", EICAR)
                return null
            }
            val head = ByteArray(8)
            val n = FileInputStream(f).use { it.read(head) }
            if (n < 4) return null
            val isZip = head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte() && head[2].toInt() == 3 && head[3].toInt() == 4
            val isDex = head[0] == 'd'.code.toByte() && head[1] == 'e'.code.toByte() && head[2] == 'x'.code.toByte() && head[3].toInt() == 10
            val isElf = head[0].toInt() == 0x7f && head[1] == 'E'.code.toByte() && head[2] == 'L'.code.toByte() && head[3] == 'F'.code.toByte()
            val isPe = head[0] == 'M'.code.toByte() && head[1] == 'Z'.code.toByte()
            if (isZip) {
                var isApk = false
                val nested = ArrayList<String>()
                var broken = false
                try {
                    ZipFile(f).use { z ->
                        isApk = z.getEntry("AndroidManifest.xml") != null
                        if (!isApk && (ext in ARCHIVE_EXT || ext in APK_EXT)) {
                            val en = z.entries()
                            while (en.hasMoreElements() && nested.size < 6) {
                                val e = en.nextElement()
                                if (!e.isDirectory && e.name.endsWith(".apk", true) && e.size in 1024..(400L shl 20)) nested += e.name
                            }
                        }
                    }
                } catch (_: Exception) { broken = true }
                if (broken && ext in APK_EXT) {
                    val issue = ZipCheck.inspect(f.absolutePath)
                    val r = try { Scanner.analyzeApk(ctx, f) } catch (_: Throwable) { null }
                    return worse(r?.let { fromReport(f, it) }, if (issue != null) FileHit(f.absolutePath, f.name, len, 2, null,
                        "APK manipulado para que los analizadores no puedan abrirlo ($issue). Es una técnica propia del malware.", null) else null)
                }
                if (isApk) {
                    val r = Scanner.analyzeApk(ctx, f) ?: return null
                    if (ext !in APK_EXT && ext != "zip" && ext.isNotEmpty())
                        r.findings += Finding("Es una app (APK) disfrazada de archivo «.$ext»", 35)
                    else if (Regex("""\.(pdf|jpe?g|png|docx?|xlsx?|mp4|txt)\.apk$""", RegexOption.IGNORE_CASE).containsMatchIn(f.name))
                        r.findings += Finding("Doble extensión («${f.name.takeLast(12)}»): quiere pasar por un documento o una foto", 20)
                    return fromReport(f, r)
                }
                var worst: FileHit? = null
                if (nested.isNotEmpty()) ZipFile(f).use { z ->
                    for ((i, name) in nested.withIndex()) {
                        val tmp = File(ctx.cacheDir, "nested_$i.apk")
                        try {
                            z.getInputStream(z.getEntry(name)).use { inp -> tmp.outputStream().use { inp.copyTo(it) } }
                            Scanner.analyzeApk(ctx, tmp)?.let { r ->
                                fromReport(f, r, "Dentro lleva «${name.substringAfterLast('/')}»: ")?.let { h -> worst = worse(worst, h) }
                            }
                        } catch (_: Throwable) {} finally { tmp.delete() }
                    }
                }
                return worst
            }
            if ((isDex || isElf || isPe || ext in EXEC_EXT) && len <= (150L shl 20)) {
                val sha = Scanner.sha256(f.absolutePath)
                ThreatDb.lookupHash(sha)?.let { return FileHit(f.absolutePath, f.name, len, 2, it, "El archivo coincide exactamente con una muestra conocida de «$it».", sha) }
                if (isDex) {
                    val st = FileInputStream(f).use { StaticAnalyzer.analyzeDex(it) }
                    ThreatDb.rules.firstOrNull { it.id in st.rules && it.sev >= 3 }?.let {
                        return FileHit(f.absolutePath, f.name, len, 2, it.name ?: "Malware", "Código ejecutable suelto (DEX). ${it.text}.", sha) }
                }
            }
        } catch (_: Throwable) {}
        return null
    }

    fun quickDirs(): List<File> {
        val root = Environment.getExternalStorageDirectory()
        return listOf(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), File(root, "Download/Telegram"), File(root, "Telegram"),
            File(root, "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents"), File(root, "Android/media/com.whatsapp.w4b/WhatsApp Business/Media/WhatsApp Business Documents"),
            File(root, "Bluetooth"), File(root, "Documents")).filter { it.isDirectory }
    }

    /** Recorre el almacenamiento (completo) o solo las carpetas de descargas (rápido). */
    fun scan(ctx: Context, full: Boolean, progress: (Int, String) -> Unit = { _, _ -> }, cancelled: () -> Boolean = { false }): Summary {
        ThreatDb.ensure(ctx)
        val t0 = System.currentTimeMillis()
        val hits = ArrayList<FileHit>()
        var count = 0
        val seen = HashSet<String>()
        val stack = ArrayDeque<Pair<File, Int>>()
        if (full) stack.add(Pair(Environment.getExternalStorageDirectory(), 0)) else quickDirs().forEach { stack.add(Pair(it, 0)) }
        val maxDepth = if (full) 14 else 4
        while (stack.isNotEmpty() && !cancelled() && count < 400_000) {
            val (dir, depth) = stack.removeLast()
            val path = try { dir.canonicalPath } catch (_: Exception) { dir.absolutePath }
            if (!seen.add(path)) continue
            val list = try { dir.listFiles() } catch (_: Throwable) { null } ?: continue
            for (f in list) {
                if (cancelled()) break
                if (f.isDirectory) {
                    if (depth < maxDepth && f.name !in SKIP_DIRS && !(dir.name == "Android" && (f.name == "data" || f.name == "obb"))) stack.add(Pair(f, depth + 1))
                    continue
                }
                count++
                if (count % 25 == 0) progress(count, f.parentFile?.name ?: "")
                check(ctx, f)?.let { hits += it }
            }
        }
        hits.sortByDescending { (if (it.threat != null) 10 else 0) + it.level }
        val s = Summary(System.currentTimeMillis(), count, ((System.currentTimeMillis() - t0) / 1000).toInt(), full, hits)
        if (!cancelled()) save(ctx, s)
        return s
    }

    @Synchronized
    fun save(ctx: Context, s: Summary) {
        Store.write(ctx, FILE, JSONObject().put("time", s.time).put("n", s.scanned).put("secs", s.secs).put("full", s.full)
            .put("hits", JSONArray().apply { s.hits.forEach { put(it.toJson()) } }).toString())
    }

    fun load(ctx: Context): Summary? = try {
        val o = JSONObject(Store.read(ctx, FILE)!!)
        val a = o.getJSONArray("hits")
        Summary(o.optLong("time"), o.optInt("n"), o.optInt("secs"), o.optBoolean("full"), (0 until a.length()).map { FileHit.fromJson(a.getJSONObject(it)) })
    } catch (_: Exception) { null }

    /** Archivos señalados en el último análisis que siguen en el almacenamiento. */
    fun pending(ctx: Context): List<FileHit> { val ok = allowed(ctx); return load(ctx)?.hits?.filter { it.path !in ok && File(it.path).exists() } ?: emptyList() }

    /** Añade al último resultado un hallazgo de la vigilancia en tiempo real. */
    @Synchronized
    fun remember(ctx: Context, h: FileHit) {
        val s = load(ctx)
        val hits = (s?.hits.orEmpty().filter { it.path != h.path } + h)
        save(ctx, Summary(s?.time ?: 0, s?.scanned ?: 0, s?.secs ?: 0, s?.full ?: false, hits))
    }
}

/**
 * Cuarentena de archivos: se mueven a una carpeta privada de Centinela (ilegible para otras apps y
 * codificados para que no puedan ejecutarse ni indexarse) y se pueden restaurar o eliminar después.
 */
object Quarantine {
    class Item(val id: String, val path: String, val name: String, val threat: String, val time: Long, val size: Long)
    private const val INDEX = "quarantine.json"
    private const val KEY = 0x5A

    private fun dir(ctx: Context) = File(ctx.filesDir, "quarantine").apply { mkdirs() }

    @Synchronized
    fun list(ctx: Context): List<Item> {
        val a = Store.arr(ctx, INDEX)
        return (0 until a.length()).map { a.getJSONObject(it).let { o -> Item(o.getString("id"), o.getString("p"), o.getString("n"), o.optString("t"), o.optLong("ts"), o.optLong("s")) } }
            .filter { File(dir(ctx), it.id).exists() }
    }

    private fun write(ctx: Context, items: List<Item>) = Store.write(ctx, INDEX, JSONArray().apply {
        items.forEach { put(JSONObject().put("id", it.id).put("p", it.path).put("n", it.name).put("t", it.threat).put("ts", it.time).put("s", it.size)) } }.toString())

    private fun copyXor(from: File, to: File) {
        FileInputStream(from).use { i -> FileOutputStream(to).use { o ->
            val buf = ByteArray(1 shl 16)
            while (true) { val n = i.read(buf); if (n <= 0) break; for (k in 0 until n) buf[k] = (buf[k].toInt() xor KEY).toByte(); o.write(buf, 0, n) }
        } }
    }

    /** Mueve el archivo a la cuarentena. Devuelve false si no se pudo (sin permiso, sin espacio…). */
    @Synchronized
    fun add(ctx: Context, f: File, threat: String): Boolean {
        val id = "q" + System.currentTimeMillis() + "_" + (f.name.hashCode() and 0xffff)
        val dst = File(dir(ctx), id)
        return try {
            val size = f.length()
            if (size > ctx.filesDir.usableSpace - (50L shl 20)) return false
            copyXor(f, dst)
            if (dst.length() != size || !f.delete()) { dst.delete(); return false }
            write(ctx, list(ctx) + Item(id, f.absolutePath, f.name, threat, System.currentTimeMillis(), size))
            EventLog.add(ctx, "En cuarentena: ${f.name} ($threat)")
            true
        } catch (_: Throwable) { dst.delete(); false }
    }

    /** Devuelve el archivo a su sitio (con otro nombre si el original ya existe). */
    @Synchronized
    fun restore(ctx: Context, id: String): File? {
        val item = list(ctx).firstOrNull { it.id == id } ?: return null
        val src = File(dir(ctx), id)
        var dst = File(item.path)
        return try {
            dst.parentFile?.mkdirs()
            if (dst.exists()) dst = File(dst.parentFile, "restaurado_" + dst.name)
            copyXor(src, dst)
            if (dst.length() != src.length()) { dst.delete(); return null }
            FileScanner.allow(ctx, dst.absolutePath)
            src.delete()
            write(ctx, list(ctx).filter { x -> x.id != id })
            EventLog.add(ctx, "Restaurado de la cuarentena: ${item.name}")
            dst
        } catch (_: Throwable) { null }
    }

    @Synchronized
    fun delete(ctx: Context, id: String) {
        val all = list(ctx)
        File(dir(ctx), id).delete()
        all.firstOrNull { it.id == id }?.let { EventLog.add(ctx, "Eliminado definitivamente: ${it.name}") }
        write(ctx, all.filter { it.id != id })
    }
}
