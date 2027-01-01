#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Usage: ios/build.sh [--skip-engine] [--ui]. PUDDLE_SIMULATOR may name an existing UDID.
set -eu
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
engine=yes
tests=-only-testing:PuddleTests
for arg do
    case "$arg" in
        --skip-engine) engine=no ;;
        --ui) tests= ;;
        *) echo "Usage: $0 [--skip-engine] [--ui]" >&2; exit 2 ;;
    esac
done
if [ "$engine" = yes ]; then
    for target in aarch64-apple-ios aarch64-apple-ios-sim; do
        if ! rustup target list --installed | grep -qx "$target"; then
            echo "Install the Rust targets with: rustup target add aarch64-apple-ios aarch64-apple-ios-sim" >&2
            exit 1
        fi
    done
    ./build-engine.sh
fi
if [ ! -d build/PuddleEngine.xcframework ] || [ ! -d build/files/PuddleFilesEngine.xcframework ] || [ ! -s build/puddle_engine.swift ]; then
    echo "Run ios/build.sh without --skip-engine first." >&2
    exit 1
fi
# Exercise the macOS Keychain queries against an in-memory store.
swiftc -swift-version 6 Shared/IdentityKeychain.swift ../tests/IdentityKeychainTests.swift -o build/IdentityKeychainTests
build/IdentityKeychainTests
if [ -z "${PUDDLE_SIMULATOR:-}" ]; then
    # Some runtimes are for one device only, and can share an identifier with another one.
    runtime=$(xcrun simctl list runtimes -j | python3 -c '
import json, sys
runtimes = [r for r in json.load(sys.stdin)["runtimes"] if r["isAvailable"]
            and ".iOS-" in r["identifier"] and int(r["version"].split(".")[0]) >= 26]
names = [r["identifier"] for r in runtimes]
available = [r for r in runtimes if names.count(r["identifier"]) == 1
             and any(d["identifier"].endswith(".iPhone-17-Pro") for d in r["supportedDeviceTypes"])]
if not available: sys.exit("Install an iOS 26 or later simulator runtime for iPhone 17 Pro in Xcode.")
print(max(available, key=lambda r: list(map(int, r["version"].split("."))))["identifier"])')
    PUDDLE_SIMULATOR=$(xcrun simctl create "Puddle-$(uuidgen)" com.apple.CoreSimulator.SimDeviceType.iPhone-17-Pro "$runtime")
    trap 'xcrun simctl shutdown "$PUDDLE_SIMULATOR" || :; xcrun simctl delete "$PUDDLE_SIMULATOR"' EXIT
fi
# A simulator that is still starting for the first time refuses to open apps.
xcrun simctl bootstatus "$PUDDLE_SIMULATOR" -b >/dev/null
# Unsigned simulator hosts still need the entitlement section for Keychain.
# The device build gets its entitlements through normal automatic signing.
xcodebuild -project Puddle.xcodeproj -scheme Puddle -derivedDataPath build/DerivedData \
    -destination "platform=iOS Simulator,id=$PUDDLE_SIMULATOR" -parallel-testing-enabled NO \
    ENABLE_DEBUG_DYLIB=NO PUDDLE_SIM_ENTITLEMENTS="-Wl,-sectcreate,__TEXT,__entitlements,App/Simulator.entitlements" \
    PUDDLE_SIM_FILES_ENTITLEMENTS="-Wl,-sectcreate,__TEXT,__entitlements,Files/Simulator.entitlements" \
    CODE_SIGNING_ALLOWED=NO test $tests
