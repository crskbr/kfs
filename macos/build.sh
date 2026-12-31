#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Builds dist/Puddle.app and dist/Puddle.dmg. Needs Rust and the Xcode command line tools, and macOS 27.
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
# IDENTITY_PROFILE optionally grants the main app shared personal Keychain access.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH" MACOSX_DEPLOYMENT_TARGET=27.0
SIGN_ID=${SIGN_ID:--}
TEAM_ID=${TEAM_ID:-}
if [ -z "$TEAM_ID" ] && [ "$SIGN_ID" != - ]; then
    TEAM_ID=$(security find-certificate -c "$SIGN_ID" -p | openssl x509 -noout -subject -nameopt multiline |
        sed -n 's/^ *organizationalUnitName *= //p' | head -1)
fi
# The app group is shared by the app, puddle and the extension. puddle only knows it when it is built with one.
APP_GROUP="${TEAM_ID:-unset}.puddle"
if [ -n "$TEAM_ID" ]; then
    export PUDDLE_APP_GROUP=$APP_GROUP
fi
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
# Orders builds for the app's updater. 0, outside git, turns the updater off.
BUILD=$(git log -1 --format=%ct 2>/dev/null || echo 0)
ARCH=$(uname -m)
APP=dist/Puddle.app

cargo build --release
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
rm -rf "$APP" dist/Puddle.dmg
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources"

swiftc -import-objc-header macos/FinderFavorite.h -O -swift-version 5 -parse-as-library -target "$ARCH-apple-macos27.0" \
    ios/Shared/IdentityKeychain.swift ios/Shared/TrustedDomains.swift macos/IdentitySync.swift macos/App.swift macos/InviteCode.swift macos/InviteScanner.swift macos/Alerts.swift macos/Engine.swift macos/MainView.swift macos/InfoWindow.swift \
    macos/Updater.swift -o "$APP/Contents/MacOS/PuddleApp"
# The Finder extension: its entry point is in the system, not in our code.
FINDER="$APP/Contents/PlugIns/PuddleFinder.appex"
mkdir -p "$FINDER/Contents/MacOS"
swiftc -O -swift-version 5 -parse-as-library -application-extension -module-name PuddleFinder \
    -target "$ARCH-apple-macos27.0" -Xlinker -e -Xlinker _NSExtensionMain \
    macos/Finder/FinderMenu.swift -o "$FINDER/Contents/MacOS/PuddleFinder"
sed "s/@VERSION@/$VERSION/" macos/Finder/Info.plist > "$FINDER/Contents/Info.plist"
# The FSKit extension that mounts pools. Like every app extension it has to start in
# NSExtensionMain, which then runs the @main type. Xcode adds this flag by itself.
VOLUME="$APP/Contents/Extensions/PuddleVolume.appex"
mkdir -p "$VOLUME/Contents/MacOS"
swiftc -O -swift-version 5 -parse-as-library -application-extension -module-name PuddleVolume \
    -target "$ARCH-apple-macos27.0" -Xlinker -e -Xlinker _NSExtensionMain \
    macos/Volume/*.swift -o "$VOLUME/Contents/MacOS/PuddleVolume"
sed "s/@VERSION@/$VERSION/; s/@APP_GROUP@/$APP_GROUP/" macos/Volume/Info.plist > "$VOLUME/Contents/Info.plist"
sed "s/@APP_GROUP@/$APP_GROUP/" macos/puddle.entitlements > "$WORK/puddle.entitlements"
sed "s/@APP_GROUP@/$APP_GROUP/" macos/Volume/Volume.entitlements > "$WORK/Volume.entitlements"
cp target/release/puddle "$APP/Contents/Helpers/puddle"
cp LICENSE SOURCE.txt "$APP/Contents/Resources/"
if revision=$(git rev-parse --verify HEAD 2>/dev/null); then
    echo "Source for this revision: https://github.com/puddlefs/puddle/tree/$revision" >> "$APP/Contents/Resources/SOURCE.txt"
fi
cp assets/puddle-mascot.png "$APP/Contents/Resources/Mascot.png"
swiftc macos/icon.swift -o "$WORK/icon"
"$WORK/icon" assets/puddle-mascot.png "$WORK/Puddle.iconset" "$APP/Contents/Resources"
iconutil -c icns "$WORK/Puddle.iconset" -o "$APP/Contents/Resources/Puddle.icns"
sed "s/@VERSION@/$VERSION/; s/@BUILD@/$BUILD/" macos/Info.plist > "$APP/Contents/Info.plist"

if [ "$SIGN_ID" != - ] && [ -n "$TEAM_ID" ] && [ -n "${VOLUME_PROFILE:-}" ] && [ -f "$VOLUME_PROFILE" ]; then
    FULL=true
    cp "$VOLUME_PROFILE" "$VOLUME/Contents/embedded.provisionprofile"
    plutil -replace 'com\.apple\.application-identifier' -string "$TEAM_ID.io.kmbr.puddle.fs" "$WORK/Volume.entitlements"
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
    sign "$APP/Contents/Helpers/puddle" --entitlements "$WORK/puddle.entitlements"
    sign "$VOLUME" --entitlements "$WORK/Volume.entitlements"
else
    sign "$APP/Contents/Helpers/puddle"
    # macOS only loads extensions that run in a sandbox.
    sign "$VOLUME" --entitlements macos/Finder/PuddleFinder.entitlements
fi
sign "$FINDER" --entitlements macos/Finder/PuddleFinder.entitlements
# Without this entitlement the hardened runtime denies the camera, which scans invites.
cp macos/App.entitlements "$WORK/App.entitlements"
if [ -n "${IDENTITY_PROFILE:-}" ]; then
    [ "$SIGN_ID" != - ] && [ -n "$TEAM_ID" ] || { echo "IDENTITY_PROFILE needs a signing identity and team"; exit 1; }
    group="$TEAM_ID.io.kmbr.puddle.identity"
    # A profile for the volume or another team would leave a signed app unable to launch.
    security cms -D -i "$IDENTITY_PROFILE" -o "$WORK/identity.plist"
    python3 - "$WORK/identity.plist" "$TEAM_ID" "$group" <<'PYTHON'
import datetime, plistlib, sys

path, team, group = sys.argv[1:]
with open(path, "rb") as f:
    profile = plistlib.load(f)
entitlements = profile["Entitlements"]
def allows(pattern, value):
    return pattern == value or (pattern.endswith(".*") and value.startswith(pattern[:-1]))
if (profile["ExpirationDate"] <= datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        or team not in profile["TeamIdentifier"]
        or not allows(entitlements.get("com.apple.application-identifier", ""), team + ".io.kmbr.puddle")
        or not any(allows(pattern, group) for pattern in entitlements.get("keychain-access-groups", []))):
    sys.exit("IDENTITY_PROFILE must authorize the main Puddle app and its shared Keychain group")
PYTHON
    cp "$IDENTITY_PROFILE" "$APP/Contents/embedded.provisionprofile"
    plutil -insert PuddleIdentityGroup -string "$group" "$APP/Contents/Info.plist"
    plutil -insert 'com\.apple\.application-identifier' -string "$TEAM_ID.io.kmbr.puddle" "$WORK/App.entitlements"
    plutil -insert 'com\.apple\.developer\.team-identifier' -string "$TEAM_ID" "$WORK/App.entitlements"
    plutil -insert keychain-access-groups -array "$WORK/App.entitlements"
    plutil -insert keychain-access-groups.0 -string "$group" "$WORK/App.entitlements"
fi
sign "$APP" --entitlements "$WORK/App.entitlements"
codesign --verify --deep --strict "$APP"

mkdir "$WORK/dmg"
cp "$APP/Contents/Resources/SOURCE.txt" "$WORK/dmg/"
cp -R "$APP" "$WORK/dmg/"
ln -s /Applications "$WORK/dmg/Applications"
hdiutil create -quiet -volname Puddle -srcfolder "$WORK/dmg" -format UDZO dist/Puddle.dmg
if [ -n "${NOTARY_PROFILE:-}" ]; then
    set -- --keychain-profile "$NOTARY_PROFILE"
elif [ -n "${NOTARY_KEY:-}" ]; then
    set -- --key "$NOTARY_KEY" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER"
else
    set --
fi
if [ $# -gt 0 ]; then
    sign dist/Puddle.dmg
    xcrun notarytool submit dist/Puddle.dmg "$@" --wait --timeout 20m
    # Fails if Apple did not accept it.
    xcrun stapler staple dist/Puddle.dmg
fi
echo "Built dist/Puddle.dmg ($VERSION, $ARCH)"
