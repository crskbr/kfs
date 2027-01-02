# Publishing an alpha

1. Choose a three-part number such as `0.1.0`. For a new package version, update
   `Cargo.toml` and the `puddle` entry in `Cargo.lock` in a PR. Wait for the PR to merge.
2. In GitHub Actions, open **Build**, select **Run workflow**, choose the `main` branch,
   and enter the exact package version. The workflow checks that the version increases
   and that the commit is newer than the build currently offered to installed apps.
3. After the tests and notarization pass, the workflow publishes the GitHub prerelease
   as `vVERSION` and updates the Mac download and updater at `releases/download/latest/`.
   The same release gets the Linux downloads with their `SHA256SUMS`, `install.sh` and `compose.yaml`.
   `puddlefs.com/install.sh` and `puddlefs.com/compose.yaml` redirect to those last two, so a
   change to either reaches people with the next release.
   It then publishes the Docker image as `ghcr.io/puddlefs/puddle:vVERSION`,
   `:sha-<short-commit>`, and `:latest`. Share the numbered prerelease link to point
   someone at that specific version.

Each push to `main` publishes the image as `:edge` once the Linux tests pass.

Push CI builds the Docker image and the Linux downloads, and on `main` also a locally signed Mac artifact. Publishing uses the
protected `release` environment, which must allow deployments only from the `main`
branch. Its `VOLUME_PROFILE_B64` secret is the base64 of a Developer ID provisioning profile
for `com.puddlefs.fs` with the FSKit Module capability. It lets the file system extension
mount pools. The release fails without it, so the app is never published unable to mount.

For personal identity sync, set `IDENTITY_PROFILE_B64` to the base64 of the main
Mac app's Developer ID profile for `com.puddlefs`. It must authorize the Keychain
group `TEAM_ID.com.puddlefs.identity` on the same team as iOS. For a local signed
build, pass its file path as `IDENTITY_PROFILE` to `macos/build.sh`. Without that
profile the app omits the iCloud controls. The FSKit profile is separate.

Before shipping sync, save a test identity on a signed Mac, compare its ID on
another device and restore it on a fresh Mac. Verify that the local ID still
works offline and that deleting the synced test item leaves local copies intact.

Keep the existing `latest` prerelease and its `Puddle.json` asset. Installed Mac apps
read that asset and compare its commit timestamp with their bundled build number. The
release version comes from Cargo for both the app bundle and engine. Device build
timestamps can coexist with the numbered version.

If publication fails, rerun the failed release workflow for the same commit and version.
If the numbered prerelease already exists for that commit, the workflow copies its
original assets to the updater. GitHub replaces assets individually, so a Mac update
check or download may need a retry during publication. If the updater manifest was
removed during a failed upload, recover it from the numbered prerelease whose DMG is
served at the updater URL before dispatching again.

To check the version gate locally without publishing, create a temporary JSON file
containing `{"build":0}` and pass its path to
`RELEASE_VERSION=0.1.0 python3 scripts/check-release.py`. Use the package version from your
checkout. Pushes to a PR branch exercise the CI build without release credentials.

## iPhone and iPad

CI does not publish the iOS app. On a Mac whose Xcode is signed in to the team, run:

    ios/release.sh            # ios/build/export/Puddle.ipa, signed for TestFlight and the App Store
    ios/release.sh --upload   # sends the build to App Store Connect

Xcode makes the app IDs, certificates and profiles that are missing. The app itself,
`com.puddlefs.ios`, must exist in App Store Connect before the first upload. The version
comes from Cargo and the build number is the time of the last commit, so each upload needs a
newer commit than the one before. `--upload` refuses uncommitted changes.

`ios/Common/PrivacyInfo.xcprivacy` states why the app reads file times, free space and its
settings. Update it when the app or engine starts using another API on Apple's list.
