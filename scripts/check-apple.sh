#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Type-checks the Rust code for macOS and iOS. Works on Linux, without Apple's SDK. It does
# not link or run anything, and does not look at the Swift code: only a Mac can do that.
set -eu
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
export MACOSX_DEPLOYMENT_TARGET=27.0 IPHONEOS_DEPLOYMENT_TARGET=26.0
rustup target add aarch64-apple-darwin aarch64-apple-ios

if [ "$(uname)" != Darwin ]; then
    # Some dependencies compile C for the target, which needs the SDK. cargo check never
    # links the result, so empty object files will do.
    stubs=$(mktemp -d)
    trap 'rm -rf "$stubs"' EXIT
    cat > "$stubs/cc" <<'STUB'
#!/bin/sh
# Without -c this is a question about which compiler it is, which a real one answers.
case " $* " in *" -c "*) ;; *) exec /usr/bin/cc "$@" ;; esac
while [ $# -gt 0 ]; do
    if [ "$1" = -o ]; then
        shift
        : > "$1"
    fi
    shift
done
STUB
    printf '#!/bin/sh\necho /no-apple-sdk\n' > "$stubs/xcrun"
    chmod +x "$stubs/cc" "$stubs/xcrun"
    export CC_aarch64_apple_darwin="$stubs/cc" CC_aarch64_apple_ios="$stubs/cc"
    # Only for finding xcrun. The host's own cc must stay first for build scripts.
    export PATH="$PATH:$stubs"
fi

cargo check --locked --workspace --all-targets --target aarch64-apple-darwin
# On its own, so that puddle is built without the cli feature, as in the app.
cargo check --locked -p puddle-engine --lib --target aarch64-apple-ios
cargo check --locked -p puddle-engine --lib --features console --target aarch64-apple-ios
