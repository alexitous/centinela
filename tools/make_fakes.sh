#!/usr/bin/env bash
# Construye APKs de prueba INOFENSIVOS (solo manifiesto, sin código) que imitan los rasgos que Centinela debe detectar.
set -euo pipefail
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/root/android-sdk}}"
BT="$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)"
JAR="$(ls -d "$SDK"/platforms/android-* | sort -V | tail -1)/android.jar"
OUT="${1:-fakes}"; mkdir -p "$OUT"; TMP="$(mktemp -d)"
KS="$TMP/k.jks"
keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias k -keyalg RSA -keysize 2048 -validity 9999 -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1

mk() { # nombre paquete etiqueta cuerpo-de-application permisos
  local name="$1" pkg="$2" label="$3" body="$4" perms="$5"
  cat > "$TMP/AndroidManifest.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="$pkg" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34" />
  $perms
  <application android:label="$label" android:hasCode="false">$body</application>
</manifest>
XML
  "$BT/aapt2" link -o "$TMP/u.apk" --manifest "$TMP/AndroidManifest.xml" -I "$JAR"
  if [ -n "${DEX:-}" ]; then python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1],'a',zipfile.ZIP_STORED).writestr('classes.dex', sys.argv[2])" "$TMP/u.apk" "$DEX"; fi
  "$BT/zipalign" -f 4 "$TMP/u.apk" "$TMP/a.apk"
  "$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android --out "$OUT/$name.apk" "$TMP/a.apk"
  rm -f "$OUT/$name.apk.idsig"
}
P() { for p in "$@"; do echo "<uses-permission android:name=\"android.permission.$p\" />"; done; }

# 1) copia de WhatsApp firmada por otro
mk whatsapp com.whatsapp "WhatsApp" "" "$(P INTERNET READ_CONTACTS)"
# 2) paquete de un stalkerware conocido (TheTruthSpy)
mk stalker com.apspy.app "Sync Services" "" "$(P INTERNET RECORD_AUDIO READ_SMS ACCESS_FINE_LOCATION)"
# 3) troyano bancario de libro: suplanta a un banco, accesibilidad + superposición + SMS
mk banker com.seguridad.cliente.app "BBVA Seguridad" '
    <service android:name=".Svc" android:exported="true" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE">
      <intent-filter><action android:name="android.accessibilityservice.AccessibilityService" /></intent-filter>
    </service>
    <receiver android:name=".Adm" android:exported="true" android:permission="android.permission.BIND_DEVICE_ADMIN">
      <intent-filter><action android:name="android.app.action.DEVICE_ADMIN_ENABLED" /></intent-filter>
    </receiver>' "$(P INTERNET SYSTEM_ALERT_WINDOW RECEIVE_SMS READ_SMS REQUEST_INSTALL_PACKAGES RECEIVE_BOOT_COMPLETED)"
# 4) app normal e inofensiva (control: no debe alertar como alta)
mk normal com.ejemplo.linterna "Linterna" '
    <activity android:name=".Main" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN" /><category android:name="android.intent.category.LAUNCHER" /></intent-filter></activity>' ""
# 5) «juego» con una carga de control remoto dentro (solo las cadenas que busca la regla: no es código ejecutable)
DEX='dex-falso Lcom/metasploit/stage/Payload; Lcom/metasploit/stage/MainService;' mk payload com.juegos.gratis.mod "Juego Gratis MOD" '
    <activity android:name=".Main" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN" /><category android:name="android.intent.category.LAUNCHER" /></intent-filter></activity>' "$(P INTERNET)"
# 6) app disfrazada de documento y archivo de prueba EICAR (inofensivo por definición)
cp "$OUT/banker.apk" "$OUT/factura.pdf"
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD' '-ANTIVIRUS-TEST-FILE!$H+H*' > "$OUT/eicar.com"
rm -rf "$TMP"; ls -la "$OUT"; sha256sum "$OUT/eicar.com"
