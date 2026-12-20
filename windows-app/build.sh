#!/usr/bin/env bash
# Builds the Baak SHOILI Windows app and its installer on Linux (Ubuntu / Debian / Mint), no Windows needed:
#   sudo apt-get install -y dotnet-sdk-8.0 nsis        # (Mint 22 / Ubuntu 24.04 have both in apt)
#   ./build.sh                          # -> build/BaakSHOILI-Setup-<version>.exe
#   VERSION=1.0.1 PUBLISH=1 ./build.sh  # also copies it to the portal (portal/app/static/app/windows/), so every
#                                       # installed app updates itself from the portal; commit it with the release
# The app targets .NET Framework 4.8 (part of Windows 10 1903+ and 11) and Microsoft Edge WebView2 (part of Windows 11).
# NuGet packages (WebView2 SDK, .NET Framework reference assemblies) come from api.nuget.org on the first build.
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-1.0.1}"
CODE="$(echo "$VERSION" | awk -F. '{print $1*10000 + $2*100 + $3}')"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
OUT=build
rm -rf "$OUT" bin obj && mkdir -p "$OUT"

echo "== app $VERSION"
dotnet build BaakShoili.csproj -c Release -p:AppVersion="$VERSION" -nologo -v:q
SRC="$PWD/bin/Release/net48"
test -f "$SRC/BaakSHOILI.exe" && test -f "$SRC/runtimes/win-x64/native/WebView2Loader.dll"

echo "== installer"
SETUP="$PWD/$OUT/BaakSHOILI-Setup-$VERSION.exe"
(cd installer && makensis -V2 -DVERSION="$VERSION" -DSRC="$SRC" -DOUTFILE="$SETUP" BaakShoili.nsi)
SHA="$(sha256sum "$SETUP" | cut -d' ' -f1)"
SIZE="$(stat -c %s "$SETUP")"
echo "   $SETUP ($SIZE bytes, sha256 $SHA)"

if [ "${PUBLISH:-0}" = "1" ]; then
  DEST=../portal/app/static/app/windows
  mkdir -p "$DEST"
  cp "$SETUP" "$DEST/BaakSHOILI-Setup.exe"
  printf '{"version": "%s", "code": %s, "file": "BaakSHOILI-Setup.exe", "sha256": "%s", "size": %s, "notes": "%s"}\n' \
    "$VERSION" "$CODE" "$SHA" "$SIZE" "${NOTES:-}" > "$DEST/version.json"
  echo "== published to $DEST (installed apps update within 6 hours of the portal upgrade)"
fi
