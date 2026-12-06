#!/usr/bin/env bash
# Builds and signs the Baak SAL Android app without Gradle or Android Studio (Ubuntu / Debian / Mint):
#   sudo apt-get install -y default-jdk-headless android-sdk-platform-23 aapt dalvik-exchange zipalign apksigner zip curl
#   ./build.sh                       # -> build/baaksal-<version>.apk
# Signing key: KEYSTORE (default ~/.baaksal/baaksal-release.jks), password in KEYSTORE_PASS (default file ~/.baaksal/keystore.pass).
# Keep the same key for every release, otherwise Android refuses to update the installed app.
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-1.3.0}"
VERSION_CODE="${VERSION_CODE:-$(echo "$VERSION" | awk -F. '{print $1*10000 + $2*100 + $3}')}"
SDK="${ANDROID_SDK:-/usr/lib/android-sdk}"
# Compiles against the Android 14 (API 34) framework from Maven Central (Robolectric's android-all, about 140 MB,
# downloaded once to ~/.baaksal/): it has the API 34 classes and resources that dl.google.com would give.
ANDROID_ALL_URL="https://repo1.maven.org/maven2/org/robolectric/android-all/14-robolectric-10818077/android-all-14-robolectric-10818077.jar"
ANDROID_JAR="${ANDROID_JAR:-$HOME/.baaksal/android-all-14.jar}"
if [ ! -s "$ANDROID_JAR" ]; then
  mkdir -p "$(dirname "$ANDROID_JAR")"
  echo "== downloading the Android 14 framework (once): $ANDROID_ALL_URL"
  curl -fL --retry 3 -o "$ANDROID_JAR.part" "$ANDROID_ALL_URL" && mv "$ANDROID_JAR.part" "$ANDROID_JAR"
fi
BT="$SDK/build-tools/debian"
JAVA_STUBS="${JAVA_STUBS:-$SDK/platforms/android-23/android.jar}"   # java.* classes (android-all has only android.*)
AAPT2="$(command -v aapt2 || echo "$BT/aapt2")"
DX="$(command -v dx || echo "$BT/dx")"
KEYSTORE="${KEYSTORE:-$HOME/.baaksal/baaksal-release.jks}"
PASSFILE="${PASSFILE:-$HOME/.baaksal/keystore.pass}"
OUT=build
rm -rf "$OUT" && mkdir -p "$OUT/gen/com/baak/sal" "$OUT/classes" "$OUT/res"

echo "== resources"
"$AAPT2" compile --dir res -o "$OUT/res/res.zip"
"$AAPT2" link -I "$ANDROID_JAR" --manifest AndroidManifest.xml -o "$OUT/unsigned.apk" \
  --java "$OUT/gen" --min-sdk-version 24 --target-sdk-version 34 \
  --version-code "$VERSION_CODE" --version-name "$VERSION" --auto-add-overlay "$OUT/res/res.zip"
cat > "$OUT/gen/com/baak/sal/BuildInfo.java" <<JAVA
package com.baak.sal;
final class BuildInfo { private BuildInfo() { } static final String VERSION = "$VERSION"; static final int CODE = $VERSION_CODE; }
JAVA

echo "== java"
find src "$OUT/gen" -name '*.java' > "$OUT/sources.txt"
javac -nowarn -Xlint:-options -source 8 -target 8 -encoding UTF-8 -bootclasspath "$ANDROID_JAR:$JAVA_STUBS" \
  -d "$OUT/classes" @"$OUT/sources.txt"

echo "== dex"
"$DX" --dex --min-sdk-version=24 --output="$OUT/classes.dex" "$OUT/classes"
(cd "$OUT" && zip -q -j unsigned.apk classes.dex)

echo "== sign"
if [ ! -f "$KEYSTORE" ]; then
  mkdir -p "$(dirname "$KEYSTORE")"; chmod 700 "$(dirname "$KEYSTORE")"
  [ -f "$PASSFILE" ] || (head -c 24 /dev/urandom | base64 | tr -d '/+=' > "$PASSFILE"; chmod 600 "$PASSFILE")
  keytool -genkeypair -keystore "$KEYSTORE" -storepass "$(cat "$PASSFILE")" -keypass "$(cat "$PASSFILE")" \
    -alias baaksal -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=Baak SAL, O=Baak, C=BD" >/dev/null
  echo "   new signing key: $KEYSTORE (back it up together with $PASSFILE)"
fi
PASS="${KEYSTORE_PASS:-$(cat "$PASSFILE")}"
zipalign -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
apksigner sign --ks "$KEYSTORE" --ks-key-alias baaksal --ks-pass "pass:$PASS" --key-pass "pass:$PASS" \
  --min-sdk-version 24 --out "$OUT/baaksal-$VERSION.apk" "$OUT/aligned.apk"
apksigner verify --min-sdk-version 24 "$OUT/baaksal-$VERSION.apk"
echo "== done: $OUT/baaksal-$VERSION.apk ($(du -h "$OUT/baaksal-$VERSION.apk" | cut -f1))"
# PUBLISH=1: put the APK into the portal (portal/app/static/app/), so phones update themselves (GET /api/app/version)
if [ "${PUBLISH:-0}" = "1" ]; then
  PUB=../portal/app/static/app
  mkdir -p "$PUB" && cp "$OUT/baaksal-$VERSION.apk" "$PUB/baaksal.apk"
  printf '{"version": "%s", "code": %s, "file": "baaksal.apk", "sha256": "%s", "size": %s}\n' "$VERSION" "$VERSION_CODE" \
    "$(sha256sum "$PUB/baaksal.apk" | cut -d' ' -f1)" "$(stat -c %s "$PUB/baaksal.apk")" > "$PUB/version.json"
  echo "== published to the portal: $PUB/baaksal.apk ($(cat "$PUB/version.json"))"
fi
