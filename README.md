# Centinela

Antimalware para Android (Kotlin). Detecta por firma, certificado, análisis estático, comportamiento y reputación, y bloquea phishing por DNS.

**Descarga:** [última versión](https://github.com/alexitous/centinela/releases/latest/download/Centinela.apk)

## Qué hace

- **Base de amenazas** (se actualiza sola cada día, sin sacar versión de la app):
  - stalkerware por paquete, certificado y hash ([Echap](https://github.com/AssoEchap/stalkerware-indicators));
  - spyware mercenario — Pegasus, Predator, RCS Lab, NoviSpy… — por dominio, hash, paquete y certificado ([MVT](https://github.com/mvt-project/mvt-indicators), Amnistía Internacional, Citizen Lab);
  - ~145.000 servidores de control de ~240 familias de malware Android (Cerberus, Hydra, Ermac, SpyNote, FluBot, Joker…), con el nombre de la familia;
  - ~360.000 dominios de phishing/malware (phishing.army, HaGeZi TIF, URLhaus);
  - certificados oficiales de cientos de apps conocidas (del `assetlinks.json` de cada marca);
  - **reglas de detección** sobre el código (`tools/rules.json`) y firmas de ~390 rastreadores ([Exodus Privacy](https://exodus-privacy.eu.org)).
- **Motor de reglas sobre el código (DEX):** una sola pasada Aho-Corasick busca RATs (Metasploit, AhMyth, DroidJack, L3MON, Rafel, AndroRAT), mineros, retransmisión NFC, autoconcesión de permisos y desactivación de Play Protect por accesibilidad, virtualización, Frida, y **listas de apps de banca/cripto objetivo** (lo que delata a un troyano bancario genérico).
- **Anti-evasión:** APK con el ZIP manipulado para que los analizadores no lo abran («BadPack»), empaquetadores, cargas ocultas (droppers), apps firmadas con las claves públicas de AOSP.
- **Anti-clones:** si algo usa el paquete o el nombre de WhatsApp, tu banco, etc. y no lo firma su desarrollador, es una copia.
- **Heurística de permisos y comportamiento:** accesibilidad, administrador, notificaciones, SMS, superposición, origen de instalación, apps ocultas, tráfico en segundo plano.
- **Archivos y cuarentena:** análisis rápido (descargas) o completo del almacenamiento; detecta APK disfrazados de foto/documento, con doble extensión o dentro de ZIP/XAPK, ejecutables conocidos y el archivo de prueba EICAR. Lo confirmado va solo a una **cuarentena** (carpeta privada, codificado) desde la que se puede restaurar o eliminar.
- **Tiempo real:** aviso al instante cuando una app obtiene accesibilidad / administrador / acceso a notificaciones; cámara o micrófono usados a escondidas; análisis de cada app instalada y de cada archivo descargado.
- **Escudo web:** VPN local solo-DNS que bloquea phishing, malware y servidores de control en todas las apps; si se sabe qué app intentó hablar con un servidor de control, queda señalada en el análisis. Revisión de enlaces en SMS y mensajes (notificaciones) y comprobador manual («Compartir → Centinela»).
- **Privacidad:** rastreadores de publicidad y analítica que lleva cada app.
- **Estado del dispositivo:** bloqueo, parches, cifrado, root, bootloader, certificados raíz de usuario, proxy, DNS privado, Play Protect, depuración USB/WiFi.
- **VirusTotal** opcional (solo se envía el SHA-256, con caché), **modo avanzado con Shizuku** opcional (qué app usa cámara/micro, forzar cierre, congelar, revocar permisos).
- Análisis diario automático, historial, apps de confianza, informe exportable.

## Límites

Android no permite a ninguna app leer la memoria ni los datos de otras: las apps instaladas no se pueden aislar, se guía al usuario a desinstalarlas (los archivos sí van a cuarentena). El escudo web no ve consultas DNS cifradas (DNS privado fijo o DoH dentro de una app) y normalmente no puede saber qué app hizo una consulta, porque Android las resuelve en nombre de todas. La base de hashes es pequeña (stalkerware y spyware): para reputación por hash se usa VirusTotal, o MalwareBazaar si se configura el secreto `ABUSE_CH_KEY` (clave gratuita de abuse.ch) en el repositorio.

## Desarrollo

- `tools/build_db.py <dir>` genera la base de amenazas (workflow diario `db.yml` → release `db`). Las reglas de código se editan en `tools/rules.json`.
- `APK_DIR=/carpeta gradle testDebugUnitTest` pasa el motor estático por APK reales para vigilar falsos positivos (`app/build/realapks.txt`).
- `gradle testDebugUnitTest` pruebas de lógica; `tools/emu_test.sh` prueba de extremo a extremo en emulador con apps-señuelo inofensivas (`tools/make_fakes.sh`).

## Datos de terceros

- Stalkerware: [AssoEchap/stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators).
- Spyware mercenario: [mvt-project/mvt-indicators](https://github.com/mvt-project/mvt-indicators) (Amnistía Internacional, Citizen Lab, Meta, Cisco Talos y otros).
- Servidores de control: Maltrail Trails, **solo** la revisión `e7d704c8` (la última con licencia MIT). Copyright (c) 2014-2026 Maltrail developers. Lo publicado después tiene una licencia que no permite redistribuirlo y no se usa.
- Rastreadores: base de datos de [Exodus Privacy](https://exodus-privacy.eu.org), bajo Open Database License (ODbL) 1.0.
- Dominios: phishing.army, HaGeZi DNS blocklists, URLhaus (abuse.ch, vía malware-filter).
