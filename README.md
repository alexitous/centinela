# Centinela

Antimalware para Android (Kotlin). Detecta por firma, certificado, análisis estático, comportamiento y reputación, y bloquea phishing por DNS.

**Descarga:** [última versión](https://github.com/alexitous/centinela/releases/latest/download/Centinela.apk)

## Qué hace

- **Base de amenazas** (se actualiza sola cada día): familias de stalkerware por paquete, certificado y hash ([Echap](https://github.com/AssoEchap/stalkerware-indicators)), ~450.000 dominios de phishing/malware (phishing.army, HaGeZi TIF, URLhaus) y los certificados oficiales de cientos de apps conocidas (sacados del `assetlinks.json` de cada marca).
- **Anti-clones:** si algo usa el paquete o el nombre de WhatsApp, tu banco, etc. y no lo firma su desarrollador, es una copia.
- **Análisis estático del APK:** carga dinámica de código, cargas ocultas en assets (droppers), empaquetadores, RATs conocidos, exfiltración por Telegram/Discord.
- **Heurística de permisos y comportamiento:** accesibilidad, administrador, notificaciones, SMS, superposición, origen de instalación, apps ocultas, tráfico en segundo plano.
- **Tiempo real:** aviso al instante cuando una app obtiene accesibilidad / administrador / acceso a notificaciones; cámara o micrófono usados a escondidas; análisis de cada app instalada y de cada APK descargado.
- **Escudo web:** VPN local solo-DNS que bloquea dominios maliciosos en todas las apps. Revisión de enlaces en SMS y mensajes (notificaciones) y comprobador manual («Compartir → Centinela»).
- **Estado del dispositivo:** bloqueo, parches, cifrado, root, bootloader, certificados raíz de usuario, proxy, DNS privado, Play Protect, depuración USB/WiFi.
- **VirusTotal** opcional (solo se envía el SHA-256, con caché), **modo avanzado con Shizuku** opcional (qué app usa cámara/micro, forzar cierre, congelar, revocar permisos).
- Análisis diario automático, historial, apps de confianza, informe exportable.

## Límites

Android no permite a ninguna app leer la memoria ni los datos de otras: no hay cuarentena, se guía al usuario a desinstalar. El escudo web no ve consultas DNS cifradas (DNS privado fijo o DoH dentro de una app).

## Desarrollo

- `tools/build_db.py <dir>` genera la base de amenazas (workflow diario `db.yml` → release `db`).
- `gradle testDebugUnitTest` pruebas de lógica; `tools/emu_test.sh` prueba de extremo a extremo en emulador con apps-señuelo inofensivas (`tools/make_fakes.sh`).
