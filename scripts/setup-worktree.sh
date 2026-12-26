#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copies the main checkout's debug build into this worktree, so that the first build here
# does not compile every dependency. On APFS and Btrfs the copy takes no extra space.
set -eu
cd "$(dirname "$0")/.."
main=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")
if [ "$main" = "$(pwd -P)" ]; then
    echo "This is the main checkout; there is nothing to copy."
    exit 0
fi
if [ -e target/debug ]; then
    echo "target/debug is already here; nothing copied."
    exit 0
fi
if [ ! -d "$main/target/debug" ]; then
    echo "$main has no debug build to copy; the first build here will be a full one."
    exit 0
fi

# Copy under another name first, so that an interrupted copy is not taken for a build.
mkdir -p target
part=target/debug.partial.$$
trap 'rm -rf "$part"' EXIT
trap 'exit 1' HUP INT TERM
# Both keep the files' times, which cargo uses to tell what is up to date.
if [ "$(uname)" = Darwin ]; then
    cp -Rcp "$main/target/debug" "$part"
else
    cp -a --reflink=auto "$main/target/debug" "$part"
fi
# The main checkout may have built other code after this worktree was made. Cargo compares
# times, so without this it would take that build for one of the code here.
touch src/main.rs
if [ -f src/lib.rs ]; then
    touch src/lib.rs
fi
mv "$part" target/debug
echo "Copied the debug build from $main."
