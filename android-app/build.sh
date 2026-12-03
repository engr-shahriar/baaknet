#!/usr/bin/env bash
# Builds and signs the Baak SAL Android app without Gradle or Android Studio (Ubuntu / Debian / Mint):
#   sudo apt-get install -y openjdk-17-jdk-headless android-sdk-platform-23 aapt dalvik-exchange zipalign apksigner
#   ./build.sh                       # -> build/baaksal-<version>.apk
# Signing key: KEYSTORE (default ~/.baaksal/baaksal-release.jks), password in KEYSTORE_PASS (default file ~/.baaksal/keystore.pass).
# Keep the same key for every release, otherwise Android refuses to update the installed app.
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-1.0.0}"
VERSION_CODE="${VERSION_CODE:-$(echo "$VERSION" | awk -F. '{print $1*10000 + $2*100 + $3}')}"
SDK="${ANDROID_SDK:-/usr/lib/android-sdk}"
ANDROID_JAR="${ANDROID_JAR:-$SDK/platforms/android-23/android.jar}"
BT="$SDK/build-tools/debian"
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
final class BuildInfo { private BuildInfo() { } static final String VERSION = "$VERSION"; }
JAVA

echo "== java"
find src "$OUT/gen" -name '*.java' > "$OUT/sources.txt"
javac -nowarn -Xlint:-options -source 8 -target 8 -encoding UTF-8 -bootclasspath "$ANDROID_JAR" \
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
