#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Builds dist/KFS.app and dist/KFS.dmg. Needs Rust and the Xcode command line tools.
#
# By default the app is signed for local use only. To give it to others without
# a security warning, use a Developer ID certificate and a notarytool profile:
#   SIGN_ID="Developer ID Application: …" NOTARY_PROFILE=name macos/build.sh
# Instead of a profile, NOTARY_KEY, NOTARY_KEY_ID and NOTARY_ISSUER can give an App Store
# Connect team key: the path of its .p8 file, its ID and its issuer. GitHub uses these.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH" MACOSX_DEPLOYMENT_TARGET=14.0
SIGN_ID=${SIGN_ID:--}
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

swiftc -O -swift-version 5 -parse-as-library -target "$ARCH-apple-macos14.0" \
    macos/App.swift macos/Alerts.swift macos/Engine.swift macos/MainView.swift macos/InfoWindow.swift \
    macos/Updater.swift -o "$APP/Contents/MacOS/KFSApp"
# The Finder extension: its entry point is in the system, not in our code.
FINDER="$APP/Contents/PlugIns/KFSFinder.appex"
mkdir -p "$FINDER/Contents/MacOS"
swiftc -O -swift-version 5 -parse-as-library -application-extension -module-name KFSFinder \
    -target "$ARCH-apple-macos14.0" -Xlinker -e -Xlinker _NSExtensionMain \
    macos/Finder/FinderMenu.swift -o "$FINDER/Contents/MacOS/KFSFinder"
sed "s/@VERSION@/$VERSION/" macos/Finder/Info.plist > "$FINDER/Contents/Info.plist"
cp target/release/kfs "$APP/Contents/Helpers/kfs"
cp LICENSE SOURCE.txt "$APP/Contents/Resources/"
if revision=$(git rev-parse --verify HEAD 2>/dev/null); then
    echo "Source for this revision: https://github.com/crskbr/kfs/tree/$revision" >> "$APP/Contents/Resources/SOURCE.txt"
fi
cp assets/kfs-mascot.png "$APP/Contents/Resources/Mascot.png"
swiftc macos/icon.swift -o "$WORK/icon"
"$WORK/icon" assets/kfs-mascot.png "$WORK/KFS.iconset"
iconutil -c icns "$WORK/KFS.iconset" -o "$APP/Contents/Resources/KFS.icns"
sed "s/@VERSION@/$VERSION/; s/@BUILD@/$BUILD/" macos/Info.plist > "$APP/Contents/Info.plist"

sign() {
    file=$1
    shift
    if [ "$SIGN_ID" = - ]; then
        codesign --force --sign - "$@" "$file"
    else
        codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$@" "$file"
    fi
}
sign "$APP/Contents/Helpers/kfs"
# macOS only loads extensions that run in a sandbox.
sign "$FINDER" --entitlements macos/Finder/KFSFinder.entitlements
sign "$APP"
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
