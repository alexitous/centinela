package com.alexitous.centinela

import android.app.Notification
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/** Comprobación de enlaces: lista negra + heurísticas de phishing. */
object LinkCheck {
    class Verdict(val url: String, val host: String, val level: Int, val reasons: List<String>)

    private val URL_RE = Regex("""(?i)\b((?:https?://|www\.)[^\s<>"'）)\]]+|(?:[a-z0-9-]+\.)+[a-z]{2,24}/[^\s<>"'）)\]]*)""")
    private val CHEAP_TLDS = setOf("top", "xyz", "click", "icu", "cfd", "sbs", "cyou", "buzz", "rest", "quest", "monster", "lol", "tk", "ml", "ga", "cf", "gq",
        "work", "support", "live", "shop", "vip", "fit", "bond", "cc", "pw", "zip", "mov", "loan", "win", "bid", "men", "club", "online", "site", "website", "space", "fun")
    private val BAIT = listOf("login", "signin", "verify", "verific", "secure", "segur", "account", "cuenta", "update", "actualiz", "confirm", "banco", "bank",
        "paquete", "envio", "entrega", "aduana", "multa", "pago", "factura", "premio", "wallet", "soporte", "support", "cliente", "bloque", "suspend")
    private val SHORTENERS = setOf("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "lnkd.in", "buff.ly")

    fun extract(text: String): List<String> = URL_RE.findAll(text).map { it.value.trimEnd('.', ',', ';', ':', '!', '?') }.distinct().take(8).toList()

    fun hostOf(url: String): String? {
        var u = url.trim()
        u = u.substringAfter("://", u)
        u = u.substringBefore('/').substringBefore('?').substringBefore('#')
        u = u.substringAfterLast('@').substringBefore(':')
        return u.lowercase().trimEnd('.').takeIf { it.contains('.') && it.length in 4..253 }
    }

    fun check(ctx: Context, url: String): Verdict? {
        ThreatDb.ensure(ctx)
        return check(url, Prefs.allowedDomains(ctx))
    }

    fun check(url: String, allowed: Set<String>): Verdict? {
        val host = hostOf(url) ?: return null
        val reasons = ArrayList<String>(); var level = 0
        fun hit(l: Int, r: String) { reasons += r; if (l > level) level = l }
        var h = host; var userAllowed = false
        while (true) { if (h in allowed) { userAllowed = true; break }; if (!h.contains('.')) break; h = h.substringAfter('.') }
        if (!userAllowed) {
            ThreatDb.c2Info(host)?.let { hit(2, if (it.infection) "Servidor de control del ${it.label} «${it.name}»" else "Web que reparte malware (${it.name})") }
            if (ThreatDb.domainBlocked(host)) hit(2, "Está en las listas negras de phishing/malware")
        }
        val authority = url.substringAfter("://", url).substringBefore('/')
        val tld = host.substringAfterLast('.')
        val isIp = host.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))
        if (isIp) hit(1, "Usa una dirección IP en lugar de un nombre: los sitios legítimos no lo hacen")
        if (host.split('.').any { it.startsWith("xn--") }) hit(1, "Dominio con caracteres especiales (punycode): puede imitar visualmente a otro")
        if (authority.contains('@')) hit(1, "La dirección lleva un «@»: lo que hay antes es un señuelo, el destino real es $host")
        if (url.substringBefore('?').lowercase().endsWith(".apk")) hit(1, "Descarga directa de una app (APK) fuera de la tienda")
        val brand = if (isIp) null else ThreatDb.impersonatedBrand(host)
        if (brand != null) hit(2, "Menciona a ${brand.name} pero el dominio real es «${ThreatDb.registrable(host)}», que no es de ${brand.name}")
        val bait = BAIT.count { host.contains(it) }
        if (!isIp && brand == null && tld in CHEAP_TLDS && bait >= 1) hit(1, "Dominio barato (.$tld) con palabras gancho de phishing")
        if (!isIp && host.count { it == '.' } >= 4 && bait >= 1) hit(1, "Demasiados subdominios encadenados para aparentar una dirección oficial")
        if (url.startsWith("http://", true) && bait >= 1) hit(1, "Sin cifrado (http) en una página que parece pedir datos")
        if (ThreatDb.registrable(host) in SHORTENERS) reasons += "Enlace acortado: no se ve el destino real hasta abrirlo"
        return Verdict(url, host, level, reasons)
    }
}

/**
 * Revisa los enlaces de las notificaciones entrantes (SMS, WhatsApp, correo…) y avisa si alguno es peligroso.
 * Todo el análisis es local: el texto no sale del móvil.
 */
class NotifListener : NotificationListenerService() {
    private val seen = HashMap<String, Long>()

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        try {
            if (sbn == null || sbn.packageName == packageName || !Prefs.bool(this, "link_scan", true)) return
            val ex = sbn.notification?.extras ?: return
            val sb = StringBuilder()
            for (k in listOf(Notification.EXTRA_TITLE, Notification.EXTRA_TEXT, Notification.EXTRA_BIG_TEXT, Notification.EXTRA_SUB_TEXT))
                ex.getCharSequence(k)?.let { sb.append(it).append('\n') }
            ex.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)?.forEach { sb.append(it).append('\n') }
            @Suppress("DEPRECATION")
            ex.getParcelableArray(Notification.EXTRA_MESSAGES)?.forEach { m -> (m as? Bundle)?.getCharSequence("text")?.let { sb.append(it).append('\n') } }
            if (sb.length < 8) return
            for (url in LinkCheck.extract(sb.toString())) {
                val v = LinkCheck.check(this, url) ?: continue
                if (v.level < 2) continue
                val now = System.currentTimeMillis()
                synchronized(seen) {
                    if (now - (seen[v.host] ?: 0) < 6 * 3600_000L) return
                    if (seen.size > 300) seen.clear()
                    seen[v.host] = now
                }
                Notify.alert(this, "⚠ Enlace peligroso en ${Scanner.labelOf(this, sbn.packageName)}",
                    "No abras ${v.host} — ${v.reasons.joinToString("; ")}", tab = 2)
            }
        } catch (_: Throwable) {}
    }

    companion object {
        fun enabled(ctx: Context): Boolean = try {
            val cn = ComponentName(ctx, NotifListener::class.java)
            if (Build.VERSION.SDK_INT >= 27) ctx.getSystemService(android.app.NotificationManager::class.java).isNotificationListenerAccessGranted(cn)
            else Scanner.enabledNotif(ctx)?.contains(ctx.packageName) == true
        } catch (_: Throwable) { false }
    }
}
