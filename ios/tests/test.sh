#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu
cd "$(dirname "$0")/../.."
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
ios/build-engine.sh --host
host=ios/build/host
xcrun swiftc -swift-version 6 -parse-as-library -I "$host/Headers" \
    "$host/puddle_engine.swift" ios/Tests/Smoke.swift "${CARGO_TARGET_DIR:-target}/debug/libpuddle_engine.a" \
    -lresolv -lsqlite3 -framework Network -framework SystemConfiguration -o "$host/smoke"
HOME=$(mktemp -d)
export HOME
trap 'rm -rf "$HOME"' EXIT
"$host/smoke" "$HOME"
