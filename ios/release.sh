#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Usage: ios/release.sh [--skip-engine] [--upload]. Makes ios/build/export/Puddle.ipa, signed for
# TestFlight and the App Store, or with --upload sends the build to App Store Connect.
set -eu
cd "$(dirname "$0")"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
engine=yes
destination=export
for arg do
    case "$arg" in
        --skip-engine) engine=no ;;
        --upload) destination=upload ;;
        *) echo "Usage: $0 [--skip-engine] [--upload]" >&2; exit 2 ;;
    esac
done
# The build number is the time of the last commit, so it has to name what is in the build.
if [ "$destination" = upload ] && [ -n "$(git status --porcelain)" ]; then
    echo "Commit your changes before uploading." >&2
    exit 1
fi
if [ "$engine" = yes ]; then ./build-engine.sh; fi
if [ "$destination" = upload ] && ! grep -qx "CURRENT_PROJECT_VERSION = $(git log -1 --format=%ct)" build/Version.xcconfig; then
    echo "The engine is from another commit. Run without --skip-engine." >&2
    exit 1
fi
rm -rf build/Puddle.xcarchive build/export
# Xcode registers the app IDs and makes the certificates and profiles that are missing. That
# needs an Apple account of the team in Xcode's settings.
xcodebuild -quiet -project Puddle.xcodeproj -scheme Puddle -configuration Release \
    -destination generic/platform=iOS -derivedDataPath build/DerivedArchive \
    -archivePath build/Puddle.xcarchive -allowProvisioningUpdates archive
cat >build/ExportOptions.plist <<EOF
<plist version="1.0">
<dict>
    <key>method</key>
    <string>app-store-connect</string>
    <key>destination</key>
    <string>$destination</string>
    <key>manageAppVersionAndBuildNumber</key>
    <false/>
</dict>
</plist>
EOF
xcodebuild -exportArchive -archivePath build/Puddle.xcarchive -exportPath build/export \
    -exportOptionsPlist build/ExportOptions.plist -allowProvisioningUpdates
