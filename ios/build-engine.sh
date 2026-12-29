#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Run without arguments for an unsigned XCFramework, with --simulator-only for one that
# leaves out devices, or with --host for the Swift test.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
export IPHONEOS_DEPLOYMENT_TARGET=26.0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
out="$PWD/ios/build"
cargo build --locked -p kfs-engine --features bindgen --bin kfs-bindgen
generate() {
    mkdir -p "$2/Headers"
    "$CARGO_TARGET_DIR/debug/kfs-bindgen" generate --no-format --language swift --out-dir "$2" "$1"
    mv "$2/kfs_engineFFI.h" "$2/Headers/"
    mv "$2/kfs_engineFFI.modulemap" "$2/Headers/module.modulemap"
    cat ios/engine/Transfers.swift >>"$2/kfs_engine.swift"
}

if [ "${1:-}" = --host ]; then
    cargo rustc --locked -p kfs-engine --lib --crate-type staticlib
    generate "$CARGO_TARGET_DIR/debug/libkfs_engine.a" "$out/host"
    exit
fi
triples="aarch64-apple-ios aarch64-apple-ios-sim"
[ "${1:-}" != --simulator-only ] || triples=aarch64-apple-ios-sim
set --
for triple in $triples; do
    cargo rustc --locked -p kfs-engine --lib --crate-type staticlib --release --target "$triple"
    lib="$CARGO_TARGET_DIR/$triple/release/libkfs_engine.a"
    wc -c "$lib"
    set -- "$@" -library "$lib" -headers "$out/Headers"
done
generate "$lib" "$out"
version=$(cargo metadata --no-deps --format-version 1 --locked | python3 -c '
import json, sys
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "kfs"))')
build="${KFS_BUILD:-$(git log -1 --format=%ct 2>/dev/null || echo 1)}"
case "$build" in ''|*[!0-9]*) build=1 ;; esac
printf 'MARKETING_VERSION = %s\nCURRENT_PROJECT_VERSION = %s\n' "$version" "$build" >"$out/Version.xcconfig"
rm -rf "$out/KfsEngine.xcframework"
xcodebuild -create-xcframework "$@" -output "$out/KfsEngine.xcframework"
