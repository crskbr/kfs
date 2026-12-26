#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 DEVICE_ID TEAM_ID" >&2
    exit 2
fi
device=$1
team=$2
export PATH="$HOME/.cargo/bin:$PATH"
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
export IPHONEOS_DEPLOYMENT_TARGET=26.0
cd "$(dirname "$0")/../.."
repo=$(pwd -P)
derived="$repo/target/memory-device"
bundle=io.kmbr.kfs.ios.spike
token=$(uuidgen)
results="$derived/results-$token"
mkdir -p "$results"

check_disk() {
    if [ "$(df -Pk "$repo" | awk 'NR == 2 {print $4}')" -lt 20971520 ]; then
        echo "Less than 20 GiB free on the build volume" >&2
        exit 1
    fi
}

check_disk
cargo build --locked --release --lib --target aarch64-apple-ios
check_disk
xcodebuild -project ios/spike/KFSMemory.xcodeproj -scheme KFSMemory -configuration Release \
    -destination 'generic/platform=iOS' -derivedDataPath "$derived" \
    DEVELOPMENT_TEAM="$team" CODE_SIGN_STYLE=Automatic \
    -allowProvisioningUpdates clean build

app="$derived/Build/Products/Release-iphoneos/KFSMemory.app"
xcrun devicectl device install app --device "$device" "$app"
DEVICECTL_CHILD_KFS_MEMORY_RUN=1 DEVICECTL_CHILD_KFS_MEMORY_TOKEN="$token" \
    xcrun devicectl device process launch --device "$device" --terminate-existing "$bundle"

copy_document() {
    xcrun devicectl device copy from --device "$device" --timeout 15 \
        --domain-type appDataContainer --domain-identifier "$bundle" \
        --source "Documents/$1" --destination "$results/$1"
}

echo "If prompted, enable KFS Memory Spike in Files > Browse > ... > Edit, then return to the app."
echo "Keep the iPhone unlocked and the spike app in the foreground. Waiting for results."
deadline=$(( $(date +%s) + 1800 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    marker="$results/kfs-memory-done.txt"
    if copy_document kfs-memory-done.txt >"$results/poll.log" 2>&1 &&
        [ "$(head -n 1 "$marker")" = "$token" ]; then
        copy_document kfs-memory-results.txt
        echo "Results: $results/kfs-memory-results.txt"
        [ "$(sed -n '2p' "$marker")" = Finished ]
        exit $?
    fi
    sleep 5
done

echo "Timed out waiting for $token. Last copy attempt: $results/poll.log" >&2
xcrun devicectl device copy from --device "$device" --timeout 15 \
    --domain-type appGroupDataContainer --domain-identifier group.io.kmbr.kfs.spike \
    --source measurements.tsv --destination "$results/partial-measurements.tsv" || :
exit 1
