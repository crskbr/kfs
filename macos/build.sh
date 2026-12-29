#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Builds dist/KFS.app and dist/KFS.dmg. Needs Rust and the Xcode command line tools, and macOS 27.
#
# By default the app is signed for local use only. To give it to others without
# a security warning, use a Developer ID certificate and a notarytool profile:
#   SIGN_ID="Developer ID Application: …" NOTARY_PROFILE=name macos/build.sh
# Instead of a profile, NOTARY_KEY, NOTARY_KEY_ID and NOTARY_ISSUER can give an App Store
# Connect team key: the path of its .p8 file, its ID and its issuer. GitHub uses these.
#
# The pool mount is an FSKit extension. It can only mount pools when it is signed with the
# FSKit entitlement, which Apple grants with a provisioning profile. Give that as
# VOLUME_PROFILE, with the team ID (TEAM_ID, or the certificate's organizational unit).
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH" MACOSX_DEPLOYMENT_TARGET=27.0
SIGN_ID=${SIGN_ID:--}
TEAM_ID=${TEAM_ID:-}
if [ -z "$TEAM_ID" ] && [ "$SIGN_ID" != - ]; then
    TEAM_ID=$(security find-certificate -c "$SIGN_ID" -p | openssl x509 -noout -subject -nameopt multiline |
        sed -n 's/^ *organizationalUnitName *= //p' | head -1)
fi
# The app group is shared by the app, kfs and the extension. kfs only knows it when it is built with one.
APP_GROUP="${TEAM_ID:-unset}.kfs"
if [ -n "$TEAM_ID" ]; then
    export KFS_APP_GROUP=$APP_GROUP
fi
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
# Orders builds for the app's updater. 0, outside git, turns the updater off.
BUILD=$(git log -1 --format=%ct 2>/dev/null || echo 0)
ARCH=$(uname -m)
APP=dist/KFS.app

cargo build --release
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
rm -rf "$APP" dist/KFS.dmg
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources"

swiftc -O -swift-version 5 -parse-as-library -target "$ARCH-apple-macos27.0" \
    macos/App.swift macos/InviteCode.swift macos/InviteScanner.swift macos/Alerts.swift macos/Engine.swift macos/MainView.swift macos/InfoWindow.swift \
    macos/Updater.swift -o "$APP/Contents/MacOS/KFSApp"
# The Finder extension: its entry point is in the system, not in our code.
FINDER="$APP/Contents/PlugIns/KFSFinder.appex"
mkdir -p "$FINDER/Contents/MacOS"
swiftc -O -swift-version 5 -parse-as-library -application-extension -module-name KFSFinder \
    -target "$ARCH-apple-macos27.0" -Xlinker -e -Xlinker _NSExtensionMain \
    macos/Finder/FinderMenu.swift -o "$FINDER/Contents/MacOS/KFSFinder"
sed "s/@VERSION@/$VERSION/" macos/Finder/Info.plist > "$FINDER/Contents/Info.plist"
# The FSKit extension that mounts pools. Like every app extension it has to start in
# NSExtensionMain, which then runs the @main type. Xcode adds this flag by itself.
VOLUME="$APP/Contents/Extensions/KFSVolume.appex"
mkdir -p "$VOLUME/Contents/MacOS"
swiftc -O -swift-version 5 -parse-as-library -application-extension -module-name KFSVolume \
    -target "$ARCH-apple-macos27.0" -Xlinker -e -Xlinker _NSExtensionMain \
    macos/Volume/*.swift -o "$VOLUME/Contents/MacOS/KFSVolume"
sed "s/@VERSION@/$VERSION/; s/@APP_GROUP@/$APP_GROUP/" macos/Volume/Info.plist > "$VOLUME/Contents/Info.plist"
sed "s/@APP_GROUP@/$APP_GROUP/" macos/kfs.entitlements > "$WORK/kfs.entitlements"
sed "s/@APP_GROUP@/$APP_GROUP/" macos/Volume/Volume.entitlements > "$WORK/Volume.entitlements"
cp target/release/kfs "$APP/Contents/Helpers/kfs"
cp LICENSE SOURCE.txt "$APP/Contents/Resources/"
if revision=$(git rev-parse --verify HEAD 2>/dev/null); then
    echo "Source for this revision: https://github.com/crskbr/kfs/tree/$revision" >> "$APP/Contents/Resources/SOURCE.txt"
fi
cp assets/kfs-mascot.png "$APP/Contents/Resources/Mascot.png"
swiftc macos/icon.swift -o "$WORK/icon"
"$WORK/icon" assets/kfs-mascot.png "$WORK/KFS.iconset" "$APP/Contents/Resources"
iconutil -c icns "$WORK/KFS.iconset" -o "$APP/Contents/Resources/KFS.icns"
sed "s/@VERSION@/$VERSION/; s/@BUILD@/$BUILD/" macos/Info.plist > "$APP/Contents/Info.plist"

if [ "$SIGN_ID" != - ] && [ -n "$TEAM_ID" ] && [ -n "${VOLUME_PROFILE:-}" ] && [ -f "$VOLUME_PROFILE" ]; then
    FULL=true
    cp "$VOLUME_PROFILE" "$VOLUME/Contents/embedded.provisionprofile"
    plutil -replace 'com\.apple\.application-identifier' -string "$TEAM_ID.io.kmbr.kfs.fs" "$WORK/Volume.entitlements"
    plutil -replace 'com\.apple\.developer\.team-identifier' -string "$TEAM_ID" "$WORK/Volume.entitlements"
else
    FULL=false
    case $SIGN_ID in
    "Developer ID"*) echo "A build for others must be able to mount pools: set VOLUME_PROFILE and TEAM_ID." >&2; exit 1 ;;
    esac
    echo "Warning: this build cannot mount pools. It needs SIGN_ID, TEAM_ID and VOLUME_PROFILE."
fi

sign() {
    file=$1
    shift
    if [ "$SIGN_ID" = - ]; then
        codesign --force --sign - "$@" "$file"
    else
        case $SIGN_ID in
        "Developer ID"*) codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$@" "$file" ;;
        *) codesign --force --options runtime --sign "$SIGN_ID" "$@" "$file" ;;
        esac
    fi
}
# Inner code first, so that the app's signature covers it.
if [ "$FULL" = true ]; then
    sign "$APP/Contents/Helpers/kfs" --entitlements "$WORK/kfs.entitlements"
    sign "$VOLUME" --entitlements "$WORK/Volume.entitlements"
else
    sign "$APP/Contents/Helpers/kfs"
    # macOS only loads extensions that run in a sandbox.
    sign "$VOLUME" --entitlements macos/Finder/KFSFinder.entitlements
fi
sign "$FINDER" --entitlements macos/Finder/KFSFinder.entitlements
# Without this entitlement the hardened runtime denies the camera, which scans invites.
sign "$APP" --entitlements macos/App.entitlements
codesign --verify --deep --strict "$APP"

mkdir "$WORK/dmg"
cp "$APP/Contents/Resources/SOURCE.txt" "$WORK/dmg/"
cp -R "$APP" "$WORK/dmg/"
ln -s /Applications "$WORK/dmg/Applications"
hdiutil create -quiet -volname KFS -srcfolder "$WORK/dmg" -format UDZO dist/KFS.dmg
if [ -n "${NOTARY_PROFILE:-}" ]; then
    set -- --keychain-profile "$NOTARY_PROFILE"
elif [ -n "${NOTARY_KEY:-}" ]; then
    set -- --key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER"
else
    set --
fi
if [ $# -gt 0 ]; then
    sign dist/KFS.dmg
    xcrun notarytool submit dist/KFS.dmg "$@" --wait --timeout 20m
    # Fails if Apple did not accept it.
    xcrun stapler staple dist/KFS.dmg
fi
echo "Built dist/KFS.dmg ($VERSION, $ARCH)"
