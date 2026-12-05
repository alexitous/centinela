# Centinela

Antimalware para Android basado en comportamiento y heurística (Kotlin, sin dependencias).

- Análisis de apps: permisos peligrosos concedidos, servicios de accesibilidad / administrador / lector de notificaciones activos, combinaciones típicas de troyano bancario y stalkerware, origen de instalación, apps ocultas, nombres que imitan apps del sistema, certificado de depuración, targetSdk antiguo.
- Comportamiento: tiempo en pantalla, tiempo en segundo plano y datos subidos/descargados en segundo plano por app (UsageStats + NetworkStats).
- Estado del dispositivo: bloqueo de pantalla, parche de seguridad, depuración USB, root.
- Vigilancia en tiempo real: cámara/micrófono activados con la pantalla apagada o bloqueada, análisis inmediato de cada app nueva, picos de subida de datos en segundo plano.
- VirusTotal opcional (solo envía el hash SHA-256).

Descarga: [última versión](https://github.com/alexitous/centinela/releases/latest/download/Centinela.apk)
