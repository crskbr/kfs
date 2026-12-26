<!-- SPDX-License-Identifier: MPL-2.0 -->
# iOS File Provider memory spike

The app generates disposable pools in its spike app group. The app registers one File Provider domain and triggers it for each stage. The extension exits after syncing its result, and the report records the PID so process isolation can be verified. An exclusive claim prevents an interrupted stage from retrying after a provider relaunch.

The extension samples physical footprint and available process memory every 5 ms. It syncs the starting record, sampled extrema twice a second, and the final row to `measurements.tsv`. Available memory is instantaneous at the final checkpoint and the minimum over samples. The endpoint and node stages include a one-second observation window after startup. Final footprints are taken with the measured resources still live, before shutdown. The read stage includes starting the node with one local blob, then reading all 500,000,000 bytes in 1 MiB ranges. The seal stage calls the engine’s streaming seal directly. A stage without a final row is marked interrupted after a sampling gap. A phone’s jetsam report is needed to attribute that interruption to the memory limit.

Both worker variants use Tokio’s multithread scheduler with the indicated worker count. The blob store has its usual durability, GC, and cache behavior. The locked iroh-blobs version does not expose its redb cache size through its store API. Synthetic many-file pools contain the encrypted bucket blobs and real index root, plus one record per file. They omit file data blobs. The endpoint uses loopback with relay and discovery disabled.

## Run on an iPhone

Use an iPhone running iOS 26 or newer. Connect it to this Mac, trust the Mac, and enable Developer Mode on the phone. In Xcode, sign in with the Apple Developer team that can provision the two spike bundle IDs and their shared app group. The team must have App Groups capability access. If the app group is already registered, use the team that owns it and make sure both bundle IDs are associated with it.

```sh
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
xcrun devicectl list devices
ios/spike/run-on-device.sh DEVICE_ID TEAM_ID
```

The script builds the release Rust library and app, authorizes Xcode to update provisioning for the supplied team, installs the app, and launches the run. If the app prompts on first launch, enable **KFS Memory Spike** in **Files → Browse → … → Edit**, then return to the spike app. Keep the iPhone unlocked and leave the spike app in the foreground during measurement. The script prints the path to the text report under `target/memory-device`. An interrupted or failed stage produces a report and a nonzero exit status. If the app itself stops responding, the script also attempts to retrieve the synced App Group records when its wait expires.

## Build for a simulator

```sh
export PATH="$HOME/.cargo/bin:$PATH"
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer IPHONEOS_DEPLOYMENT_TARGET=26.0
cargo build --locked --release --lib --target aarch64-apple-ios-sim
xcodebuild -project ios/spike/KFSMemory.xcodeproj -scheme KFSMemory -configuration Release \
  -destination 'generic/platform=iOS Simulator' -derivedDataPath target/memory-sim ARCHS=arm64 build
```

Install `target/memory-sim/Build/Products/Release-iphonesimulator/KFSMemory.app` on a booted simulator. Open it and tap Run, or set `SIMCTL_CHILD_KFS_MEMORY_RUN=1` when launching it via `simctl`. The app displays the results and can share the text report. The simulator footprints alone cannot establish the phone’s memory limit.
