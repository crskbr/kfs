# Working on Puddle

Puddle is a peer-to-peer encrypted file pool in Rust, with a Mac app in `macos/`. People keep
their only copy of a file in it, so losing or leaking data is the worst thing a change can do.
[README.md](README.md) is the user's guide.

## Never break these

- **Storage devices never get a pool key,** and never see a file name or contents. The
  `storage` scenario searches one's disk for both. That is the storage role. In a pool made in the
  console only a backup server has it, and `a_backup_server_holds_every_file_and_can_read_none`
  searches its disk. Every other member there has the key, also an always-on server.
- **In a pool made in the console, only passkeys and the recovery code change who is a member.**
  No device can, and a removal is final.
- **Encrypt only what was hashed.** A file's key comes from its contents, so encrypting other
  contents under that key breaks the cipher. `seal_file` hashes again while it encrypts and
  fails if the file changed. Keep that check.
- **Merging gives the same result in any order.** This holds for the index and the member
  log. Never let the result depend on arrival order or on this device's clock.
- **Nothing is overwritten silently.** Two edits made apart both survive, one under a
  conflict name.
- **Everything from another device is untrusted:** sizes, counts, names and paths. Check the
  signature and the limits before using it. Join requests come from strangers.
- **Pools mix Puddle versions.** For any change to what devices send or store, work out what an
  older Puddle build does with it, and say so in the pull request. Fields can be added at the end of
  an `Announcement`. A new kind of member operation must be safe to ignore: older versions
  keep it without acting on it.

## Ways to do damage

- **Killing by name.** Never `pkill puddle` or `pkill -f e2e.py`. Other sessions run test suites
  on the same machine, and a real pool may be mounted. Kill only a process you started.
- **Using real pools.** Never run a test build against `~/.puddle`, `~/Library/Puddle` or `~/puddle`.
  By hand, give it a temporary `HOME` and `--home`, and `--relay none --no-discovery`. The e2e suite does this.
- **Touching the server puddle's data.** See below. It holds a live pool.
- **Formatting everything.** The code is not formatted with `cargo fmt`, which would rewrite
  most files. Match the code around your change.
- **Working over another session.** If `git status` shows changes you did not make, leave them
  alone and use a worktree.

## Read first

| Changing | Read |
| --- | --- |
| The index, merging, conflicts, history: `src/index.rs` | [design.md](docs/design.md), Files and history |
| Members, invites, removal: `src/members.rs`, `src/node/join.rs`, `src/gate.rs` | [design.md](docs/design.md), Members; [SECURITY.md](SECURITY.md) |
| Encryption and keys: `src/crypto.rs`, `src/config.rs` | [design.md](docs/design.md), Encryption; [SECURITY.md](SECURITY.md) |
| What devices send: `src/wire.rs`, `src/node.rs`, `src/swarm.rs` | [design.md](docs/design.md), Large pools and Compatibility |
| The mounted folder: `src/mount.rs`, `src/mount/`, `macos/Volume/`, `src/node/storage.rs` | [design.md](docs/design.md), The mounted folder |

## Where a change must reach

A change often works in one place and is missing in another. Check each of these:

- **Both mounts.** FSKit on macOS (`macos/Volume/` and `src/mount/fskit.rs`) and FUSE on Linux (`src/mount/fuse.rs`).
- **The command line and the Mac app.** The app runs `puddle` and reads its `--json` output
  (`macos/Engine.swift`), so changing that output can break it.
- **Every role.** Decide what admins, editors, readers and storage devices each get.
- **Docker.** Storage devices run from `compose.yaml` without a mount.
- **The way back.** What can be set, joined or made can also be seen and undone.
- **Docs.** The README for users, `docs/design.md` for decisions, `SECURITY.md` for what is
  protected. Correct the text that is there; do not append a note about the change.

## Build and test

    cargo test --workspace                            # unit tests, seconds
    PUDDLE_MODEL_SEEDS=2000 cargo test index::model   # more random pools, on the index alone
    cargo build && python3 tests/e2e.py sharing       # only the scenarios you name
    python3 tests/random_pool.py --seed 1 --steps 10  # one random pool after cargo build
    cargo build && python3 tests/e2e.py               # all of them, about 80 s on the Mac mini
    python3 tests/stress.py store_removed burst       # lost disks, dead servers, fast overwrites
    python3 tests/scale.py --files 10000              # CPU, memory and disk after cargo build --release
    tests/install.sh puddle-linux-x86_64.tar.gz       # install.sh with a packaged build, on Linux with Docker
    macos/build.sh                                    # dist/Puddle.app and dist/Puddle.dmg
    ios/release.sh                                    # signed iOS build; see docs/releases.md
    scripts/check-apple.sh                            # type-check for macOS and iOS, also on Linux

- For a longer local run use `python3 tests/random_pool.py --minutes 20`. Run it separately
  from the full suite. The seed repeats the operations, but crash timing can change.
- The unit tests include some random pools on the index alone (`src/index/model.rs`). For a change
  to merging, versions or history run some thousands with `PUDDLE_MODEL_SEEDS`, about 50 s for
  2000. A failure names its seed; `PUDDLE_MODEL_SEEDS=41..42` repeats that one.
- `tests/stress.py` takes about fifteen minutes in full. Each push runs it with `--quick`, and
  `nightly.yml` runs the slower scenarios. `upgrade` needs `PUDDLE_PREVIOUS`, a puddle built
  from the last release, and `burst_mounted` a mounted folder. Run what fits your change:
  anything that stores, drops, repairs or publishes copies needs it.
- While editing, run the unit tests and the scenarios your change affects. Run the full
  suite once before pushing.
- Run one full suite at a time on a machine. First check that no other session is
  running one: `pgrep -fl e2e.py`. Two at once slow each other down and can cause timeouts.
- The suite mostly waits on timers, so it picks how many scenarios to run at once from the
  cores and memory. Do not split it into parallel runs yourself.
- Test with the debug build. Rebuilding the release build after an edit costs more CPU
  than it saves. If `macos/build.sh` has just run, `PUDDLE_BIN=target/release/puddle` is cheaper.
- Logic gets a unit test beside it. What needs real processes or mounts goes into an existing
  e2e scenario where one fits. A fix for lost data, leaked data or devices that disagree
  always comes with a test that fails without it.

## New worktrees

A clean build compiles every dependency, about 610 CPU-seconds. Copy the main checkout's
build output instead, before the first build. In the new worktree, run:

    scripts/setup-worktree.sh

Use a worktree when another session is working in the main checkout. Otherwise work there.
Put worktrees next to the main checkout, and remove them when done.

## The server puddle

The server puddle has 2 GB of memory and runs a live Puddle container. Do not compile or build Docker images
on the server puddle: push, and let it pull `ghcr.io/puddlefs/puddle`. Its `/tmp` is held in memory, so put large
files in `/var/tmp`. Tests that have to run on the server puddle run alone, with `PUDDLE_E2E_JOBS` at 4 or less.

## Making changes

`main` only takes changes through a pull request; direct and force pushes are refused.

- Start a branch from an up-to-date `main`, push it, and open a pull request.
- The `linux`, `macos` and `docker` jobs must pass before it can merge. No review is required.
- Pull requests are squashed into one commit, which takes the pull request's title and
  description, so write those as the commit message. The branch is deleted after the merge.
- No Mac tests a branch in CI. If you changed Swift code or what only a Mac runs, build and
  test it on a Mac before pushing: `macos/build.sh` for the Mac app, `ios/build.sh` for iOS.
  Say in the pull request what you ran.
- Merge only when the user asks. `gh pr merge --squash --auto` merges once the jobs pass.
- Do not commit plans, research notes or scratch files.

## CI

Every push runs the Linux tests, then the Docker image. The `linux-binary` job builds the static
Linux downloads for x86-64 and ARM and runs the e2e suite on them. The `apple-check` job type-checks the
Rust code for macOS and iOS on Linux, and `stress` loses disks and devices on purpose. The
`macos` job, with the Mac tests and both apps, runs only on `main` and for releases. On a
branch it is skipped, or fails if `apple-check`, `stress` or `linux-binary` failed.
`nightly.yml` runs the randomised tests for an hour each on `main`, the slower stress
scenarios, and this version together with the last release. If one fails, its log has the seed to
repeat it: fix it before other work.
Only a numbered release dispatched from `main` publishes the app, the Linux downloads and the `latest` image
(see [docs/releases.md](docs/releases.md)). Each push to `main` publishes the `edge` image. A new push cancels the same branch's older run,
except on `main`. A branch that changes only Markdown files skips the tests and builds, and
GitHub counts the skipped jobs as passed. `main` always runs everything.
Mac runners are scarce: GitHub cancels a job that has queued for 15 minutes. If that is why a
run failed, rerun the failed jobs; the code is not at fault. Push finished work rather than
each small commit.
