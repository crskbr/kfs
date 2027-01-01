#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Run without arguments for an unsigned XCFramework, or --host for the Swift test.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
export IPHONEOS_DEPLOYMENT_TARGET=26.0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
out="$PWD/ios/build"
cargo build --locked -p puddle-engine --features bindgen --bin puddle-bindgen
generate() {
    mkdir -p "$2/Headers"
    "$CARGO_TARGET_DIR/debug/puddle-bindgen" generate --no-format --language swift --out-dir "$2" "$1"
    mv "$2/puddle_engineFFI.h" "$2/Headers/"
    mv "$2/puddle_engineFFI.modulemap" "$2/Headers/module.modulemap"
    cat ios/engine/Transfers.swift >>"$2/puddle_engine.swift"
}

if [ "${1:-}" = --host ]; then
    cargo rustc --locked -p puddle-engine --lib --crate-type staticlib
    generate "$CARGO_TARGET_DIR/debug/libpuddle_engine.a" "$out/host"
    exit
fi
package() {
    destination="$1"
    framework="$2"
    shift 2
    for triple in aarch64-apple-ios aarch64-apple-ios-sim; do
        cargo rustc --locked -p puddle-engine --lib --crate-type staticlib --release --target "$triple" "$@"
    done
    device="$CARGO_TARGET_DIR/aarch64-apple-ios/release/libpuddle_engine.a"
    sim="$CARGO_TARGET_DIR/aarch64-apple-ios-sim/release/libpuddle_engine.a"
    if [ "$framework" = PuddleFilesEngine ]; then
        files_device="$(dirname "$device")/libpuddle_files_engine.a"
        files_sim="$(dirname "$sim")/libpuddle_files_engine.a"
        cp "$device" "$files_device"
        cp "$sim" "$files_sim"
        device="$files_device"
        sim="$files_sim"
    fi
    generate "$device" "$destination"
    if [ "$framework" = PuddleFilesEngine ]; then
        # Xcode copies the headers of both engines into one folder, so this module gets its own.
        module="$destination/Headers/puddle_files_engineFFI"
        rm -rf "$module"
        mkdir "$module"
        mv "$destination/Headers/puddle_engineFFI.h" "$module/puddle_files_engineFFI.h"
        mv "$destination/Headers/module.modulemap" "$module/"
        sed -i '' 's/puddle_engineFFI/puddle_files_engineFFI/g' "$destination/puddle_engine.swift" "$module/module.modulemap"
    fi
    rm -rf "$destination/$framework.xcframework"
    xcodebuild -create-xcframework -library "$device" -headers "$destination/Headers" \
        -library "$sim" -headers "$destination/Headers" -output "$destination/$framework.xcframework"
    wc -c "$device" "$sim"
}
package "$out/files" PuddleFilesEngine
package "$out" PuddleEngine --features console
version=$(cargo metadata --no-deps --format-version 1 --locked | python3 -c '
import json, sys
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "puddle"))')
build="${PUDDLE_BUILD:-$(git log -1 --format=%ct 2>/dev/null || echo 1)}"
case "$build" in ''|*[!0-9]*) build=1 ;; esac
printf 'MARKETING_VERSION = %s\nCURRENT_PROJECT_VERSION = %s\n' "$version" "$build" >"$out/Version.xcconfig"
