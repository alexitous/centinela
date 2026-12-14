#!/usr/bin/env bash
# Prueba de extremo a extremo en un emulador: instala Centinela y apps-señuelo y comprueba que las detecta.
set -u
P=com.alexitous.centinela
UI="python3 tools/ui.py"
mkdir -p out
FAIL=0
check() { if grep -qiE "$2" "$1"; then echo "OK   $3"; else echo "FALLO $3"; FAIL=1; fi | tee -a out/resultado.txt; }
events() { adb shell run-as $P cat files/eventos.txt > out/eventos.txt 2>/dev/null; }
notifs() { adb shell dumpsys notification --noredact > out/notifs_$1.txt; }

adb logcat -c
adb shell settings put global window_animation_scale 0; adb shell settings put global transition_animation_scale 0; adb shell settings put global animator_duration_scale 0
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell appops set $P GET_USAGE_STATS allow
adb shell pm grant $P android.permission.POST_NOTIFICATIONS
adb shell appops set $P MANAGE_EXTERNAL_STORAGE allow
adb shell appops set $P ACTIVATE_VPN allow
adb shell dumpsys deviceidle whitelist +$P
adb shell cmd notification allow_listener $P/$P.NotifListener

# señuelos presentes ANTES del análisis
adb install fakes/whatsapp.apk; adb install fakes/stalker.apk; adb install fakes/normal.apk; adb install fakes/payload.apk
adb push fakes/eicar.com /sdcard/Download/eicar.com
adb push fakes/factura.pdf /sdcard/Download/factura.pdf

adb shell am start -W -n $P/.MainActivity; sleep 6
$UI shot 01_inicio
$UI tap "Analizar ahora"; sleep 3; $UI shot 02_analizando
$UI gone "Analizando" 400; sleep 2
$UI shot 03_estado; $UI dump > out/ui_estado.txt
adb shell input swipe 500 1600 500 400 300; sleep 1; $UI shot 04_estado_abajo

$UI tap "Apps"; sleep 2; $UI shot 05_apps; $UI dump > out/ui_apps.txt
$UI tap "com.whatsapp"; sleep 2; $UI shot 06_detalle_whatsapp; $UI dump > out/ui_detalle.txt; adb shell input keyevent BACK
$UI tap "Instaladas"; sleep 2; $UI shot 07_apps_todas; $UI dump > out/ui_apps_todas.txt
$UI tap "Con riesgo"; sleep 1; $UI tap "com.juegos.gratis.mod"; sleep 2; $UI shot 07b_detalle_payload; $UI dump > out/ui_payload.txt; adb shell input keyevent BACK

# --- archivos: análisis y cuarentena manual
$UI tap "Archivos"; sleep 2; $UI shot 07c_archivos; $UI dump > out/ui_archivos.txt
$UI scrolltap "Cuarentena"; sleep 4; $UI shot 07d_cuarentena; $UI dump > out/ui_archivos2.txt
adb shell ls -la /sdcard/Download/ > out/descargas_1.txt 2>&1

# --- escudo web
$UI tap "Web"; sleep 2
adb shell ping -c1 -W4 example.com > out/dns_antes.txt 2>&1
$UI tap "Escudo web"; sleep 6; $UI shot 08_web
adb shell dumpsys connectivity | grep -iE "VPN|10\.111" | head -20 > out/vpn.txt
adb shell ping -c1 -W4 example.com > out/dns_ok.txt 2>&1
adb shell ping -c1 -W4 amiprotected.it > out/dns_bloqueado.txt 2>&1
adb shell ping -c1 -W4 www.wikipedia.org >> out/dns_ok.txt 2>&1
adb shell ping -c1 -W4 jabixohetede.tk > out/dns_c2.txt 2>&1
sleep 3
adb shell am start -W -n $P/.MainActivity; sleep 2; $UI tap "Web"; sleep 2; $UI shot 09_web_bloqueos; $UI dump > out/ui_web.txt
adb shell input swipe 500 1600 500 500 300; sleep 1; $UI shot 09b_web_bloqueos; $UI dump >> out/ui_web.txt

# comprobar un enlace a mano (vía «compartir»)
adb shell am start -W -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT "BBVA:\ cuenta\ bloqueada\ https://bbva-seguridad.top/login" -n $P/.MainActivity; sleep 4
$UI shot 10_enlace; $UI dump > out/ui_enlace.txt; adb shell input keyevent BACK

# --- vigilancia en tiempo real
$UI tap "Ajustes"; sleep 2; $UI shot 11_ajustes
$UI tap "Vigilancia en tiempo real"; sleep 5
adb shell input keyevent BACK; sleep 1
adb shell am start -W -n $P/.MainActivity; sleep 2
adb shell dumpsys activity services $P | grep -E "ServiceRecord|isForeground" > out/servicios.txt

adb install fakes/banker.apk; sleep 12; notifs 1_instalacion
adb shell settings put secure enabled_accessibility_services com.seguridad.cliente.app/.Svc; sleep 8; notifs 2_accesibilidad
adb push fakes/banker.apk /sdcard/Download/actualizacion_banco.apk; sleep 10; notifs 3_descarga
adb shell cmd notification post -S bigtext -t "Correos" aviso1 "Su\ paquete\ esta\ retenido.\ Pague\ las\ tasas\ en\ https://correos-aduanas.paypal.verificacion-cliente.top/pago"; sleep 6; notifs 4_enlace
adb push fakes/stalker.apk /sdcard/Download/sync.apk; sleep 8
adb push fakes/eicar.com /sdcard/Download/prueba2.com; sleep 8
adb shell ls -la /sdcard/Download/ > out/descargas_2.txt 2>&1

# quién usa la cámara (formato real de appops, para el analizador del modo Shizuku)
adb shell am start -a android.media.action.STILL_IMAGE_CAMERA
for i in 1 2 3 4 5 6 7 8; do sleep 1; adb shell dumpsys appops --op CAMERA > out/appops_tmp.txt; if grep -q "Running start" out/appops_tmp.txt; then cp out/appops_tmp.txt out/appops_camera.txt; break; fi; done
[ -f out/appops_camera.txt ] || cp out/appops_tmp.txt out/appops_camera.txt
$UI shot 11b_camara
adb shell dumpsys media.camera | head -60 > out/media_camera.txt
adb shell input keyevent HOME; sleep 3

adb shell am start -W -n $P/.MainActivity; sleep 2; $UI tap "Eventos"; sleep 2; $UI shot 12_eventos
$UI tap "Estado"; sleep 2; $UI shot 13_estado_final
# analizar un APK «abriéndolo con» Centinela
adb shell am start -W -a android.intent.action.VIEW -d file:///sdcard/Download/actualizacion_banco.apk -t application/vnd.android.package-archive -n $P/.MainActivity; sleep 8
$UI shot 14_apk_archivo; $UI dump > out/ui_apk.txt; adb shell input keyevent BACK
# restaurar de la cuarentena: el archivo vuelve a su sitio y no se vuelve a apartar
$UI tap "Archivos"; sleep 2; $UI shot 15_archivos_final
$UI scrolltap "Restaurar"; sleep 2; $UI shot 16_restaurar; $UI dump > out/ui_dialogo.txt; adb shell cat /sdcard/ui.xml > out/ui_dialogo.xml
# uiautomator no siempre vuelca la ventana del diálogo: si no encuentra el botón, se pulsa por posición (pixel_6, 1080x2400)
if $UI tap "Restaurar archivo"; then echo "boton por texto" > out/restaurar_via.txt; else adb shell input tap 760 1368; echo "boton por coordenadas" > out/restaurar_via.txt; fi; sleep 8
$UI shot 17_restaurado
adb shell ls -la /sdcard/Download/ > out/descargas_3.txt 2>&1
adb shell run-as $P ls -la files/quarantine > out/cuarentena.txt 2>&1

events
adb logcat -d > out/logcat.txt
adb shell dumpsys notification --noredact > out/notifs_final.txt

: > out/resultado.txt
check out/ui_estado.txt "AMENAZA" "estado: muestra amenaza confirmada"
check out/ui_apps.txt "MALWARE" "apps: el stalkerware señuelo sale como MALWARE"
check out/ui_apps.txt "TheTruthSpy" "apps: identifica la familia TheTruthSpy"
check out/ui_detalle.txt "MODIFICADA" "detalle: WhatsApp falso detectado por firma"
check out/ui_apps_todas.txt "Linterna" "apps: la app inofensiva aparece en la lista"
check out/dns_ok.txt "bytes from|1 packets transmitted" "dns: los dominios normales resuelven con el escudo activo"
if grep -qiE "unknown host|bad address" out/dns_bloqueado.txt; then echo "OK   dns: amiprotected.it bloqueado" | tee -a out/resultado.txt; else echo "FALLO dns: amiprotected.it NO bloqueado" | tee -a out/resultado.txt; FAIL=1; fi
if grep -qiE "unknown host|bad address" out/dns_ok.txt; then echo "FALLO dns: un dominio legítimo no resolvió" | tee -a out/resultado.txt; FAIL=1; fi
check out/ui_web.txt "amiprotected.it" "web: el bloqueo aparece en la lista"
check out/ui_enlace.txt "PELIGROSO" "enlace compartido marcado como peligroso"
check out/eventos.txt "BBVA Seguridad.*(riesgo|Riesgo)" "tiempo real: analiza la app recién instalada"
check out/eventos.txt "permiso crítico" "tiempo real: avisa al activarse la accesibilidad"
check out/eventos.txt "APK descargado: actualizacion_banco.apk" "tiempo real: analiza el APK descargado"
check out/eventos.txt "Enlace peligroso" "tiempo real: enlace de phishing en una notificación"
check out/eventos.txt "MALWARE: .*Sync Services|sync.apk" "tiempo real: stalkerware en un APK descargado"
check out/ui_apk.txt "BBVA|Riesgo" "abrir APK con Centinela: informe mostrado"
check out/ui_apps.txt "Metasploit" "regla de código: carga de Metasploit detectada como malware"
check out/ui_payload.txt "Meterpreter" "detalle: explica la regla que ha saltado"
check out/ui_archivos.txt "EICAR" "archivos: detecta el archivo de prueba EICAR"
check out/ui_archivos.txt "disfrazada" "archivos: app disfrazada de PDF"
check out/eventos.txt "En cuarentena: eicar.com" "cuarentena manual desde la pestaña Archivos"
if grep -q "eicar.com" out/descargas_1.txt; then echo "FALLO cuarentena: eicar.com sigue en Descargas" | tee -a out/resultado.txt; FAIL=1; else echo "OK   cuarentena: el archivo ya no está en Descargas" | tee -a out/resultado.txt; fi
check out/eventos.txt "En cuarentena: prueba2.com" "tiempo real: EICAR descargado va solo a cuarentena"
check out/eventos.txt "En cuarentena: sync.apk" "tiempo real: stalkerware descargado va solo a cuarentena"
if grep -qE "prueba2.com|sync.apk" out/descargas_2.txt; then echo "FALLO cuarentena automática: los archivos siguen en Descargas" | tee -a out/resultado.txt; FAIL=1; else echo "OK   cuarentena automática: archivos retirados de Descargas" | tee -a out/resultado.txt; fi
check out/eventos.txt "Restaurado de la cuarentena" "restaurar un archivo de la cuarentena"
if grep -qE "prueba2.com|sync.apk|eicar.com" out/descargas_3.txt; then echo "OK   restaurar: el archivo vuelve a Descargas y no se aparta otra vez" | tee -a out/resultado.txt; else echo "FALLO restaurar: el archivo no ha vuelto a Descargas" | tee -a out/resultado.txt; FAIL=1; fi
check out/ui_web.txt "jabixohetede.tk" "web: servidor de control de troyano bancario bloqueado"
check out/eventos.txt "servidor de control del troyano bancario" "web: alerta de conexión a servidor de control"
if grep -q "FATAL EXCEPTION" out/logcat.txt && grep -A3 "FATAL EXCEPTION" out/logcat.txt | grep -q "$P"; then echo "FALLO la app se ha cerrado con un error" | tee -a out/resultado.txt; grep -A25 "FATAL EXCEPTION" out/logcat.txt | head -80 > out/crash.txt; FAIL=1; else echo "OK   sin cierres inesperados" | tee -a out/resultado.txt; fi
cat out/resultado.txt
exit $FAIL
