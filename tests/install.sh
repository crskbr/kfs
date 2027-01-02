#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Installs a packaged Linux build with install.sh, here and in Alpine:
#   tests/install.sh puddle-linux-x86_64.tar.gz
# Needs Docker. Installs nothing outside a temporary folder and the container.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 755 "$tmp"
mkdir "$tmp/release" "$tmp/home"
cp "$1" "$tmp/release"
(cd "$tmp/release" && sha256sum "$(basename "$1")" > SHA256SUMS)

run() { HOME="$tmp/home" PUDDLE_DOWNLOAD="file://$tmp/release" sh < "$repo/install.sh"; }

run
"$tmp/home/.local/bin/puddle" --version
# Again, as an update while the old one runs.
"$tmp/home/.local/bin/puddle" --home "$tmp/data" start --no-mount > /dev/null 2>&1 &
pid=$!
sleep 2
run
kill "$pid"
wait "$pid" || true

# A damaged download must leave the installed one alone.
before=$(stat -c %i "$tmp/home/.local/bin/puddle")
echo damaged >> "$tmp/release/$(basename "$1")"
if run; then
    echo "install.sh installed a damaged download" >&2
    exit 1
fi
[ "$(stat -c %i "$tmp/home/.local/bin/puddle")" = "$before" ]
[ "$(ls -A "$tmp/home/.local/bin")" = puddle ]
cp "$1" "$tmp/release"

# A system with another C library and shell, and no bash.
docker run --rm -v "$tmp/release:/release:ro" -v "$repo/install.sh:/install.sh:ro" \
    -e PUDDLE_DOWNLOAD=file:///release alpine:3 \
    sh -c 'apk add -q curl && sh < /install.sh && puddle --version'
