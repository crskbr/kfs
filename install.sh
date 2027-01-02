#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Installs the newest Puddle release on Linux, or updates the one that is there:
#
#   curl -fsSL https://puddlefs.com/install.sh | sh
#
# Puts the puddle command in ~/.local/bin, or in /usr/local/bin when run as root. It changes
# nothing else. PUDDLE_DOWNLOAD installs from another address, such as that of an older release:
# https://github.com/puddlefs/puddle/releases/download/v0.5.0
set -eu

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

# Called on the last line, so that a download cut short runs nothing.
main() {
    from=${PUDDLE_DOWNLOAD:-https://github.com/puddlefs/puddle/releases/download/latest}
    case $(uname -s) in
        Linux) ;;
        Darwin) fail "on a Mac, use the app: https://github.com/puddlefs/puddle/releases/download/latest/Puddle.dmg" ;;
        *) fail "Puddle runs on Linux and macOS, not on $(uname -s)" ;;
    esac
    case $(uname -m) in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) fail "there is no download for $(uname -m). Build it from source: https://github.com/puddlefs/puddle" ;;
    esac
    for tool in curl tar sha256sum; do
        command -v "$tool" > /dev/null || fail "this needs $tool, which is not installed"
    done

    root=$(id -u)
    if [ "$root" = 0 ]; then
        dir=/usr/local/bin
    else
        dir=$HOME/.local/bin
    fi
    file=puddle-linux-$arch.tar.gz
    new=
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp" ${new:+"$new"}' EXIT
    trap 'exit 1' HUP INT TERM

    echo "Downloading Puddle for Linux ($arch)"
    for name in "$file" SHA256SUMS; do
        curl -fsSL --proto-redir '=https' --retry 3 -o "$tmp/$name" "$from/$name" || fail "could not download $from/$name"
    done
    grep " $file\$" "$tmp/SHA256SUMS" > "$tmp/sum" || fail "SHA256SUMS does not list $file"
    (cd "$tmp" && sha256sum -c sum > /dev/null 2>&1) ||
        fail "the download does not match its checksum. If a release is being published right now, try again in a few minutes"
    tar -xzf "$tmp/$file" -C "$tmp" puddle

    # Moved into place in one step, which also works while the old one runs.
    mkdir -p "$dir"
    [ ! -d "$dir/puddle" ] || fail "$dir/puddle is a folder. Move it away first"
    new=$dir/.puddle.$$
    cp "$tmp/puddle" "$new"
    chmod 755 "$new"
    version=$("$new" --version) || fail "the downloaded program does not run on this system"
    mv -f "$new" "$dir/puddle"
    echo "Installed $version in $dir"

    if [ "$(command -v puddle || true)" != "$dir/puddle" ]; then
        echo
        echo "Typing puddle does not run it yet. Put $dir first in your PATH:"
        echo "  export PATH=\"$dir:\$PATH\""
    fi
    if ! command -v fusermount3 > /dev/null; then
        echo
        echo "To show pools as folders, Puddle needs the fuse3 package. Install it with:"
        sudo=sudo
        [ "$root" != 0 ] || sudo=
        for line in "apt-get install" "dnf install" "pacman -S" "zypper install" "apk add"; do
            if command -v "${line%% *}" > /dev/null; then
                echo "  ${sudo:+$sudo }$line fuse3"
                break
            fi
        done
    fi
    echo
    echo "Next:"
    echo "  puddle up      # sign in to the console"
    echo "  puddle start   # run your pools; restart it after an update"
}

main
