# Working on kfs

kfs is a peer-to-peer encrypted file pool in Rust, with a Mac app in `macos/`. The README
says how it works and which file does what. The pool format's design is in `docs/design-v2.md`.

## Build and test

    cargo test                                        # unit tests, seconds
    cargo build && python3 tests/e2e.py sharing       # only the scenarios you name
    cargo build && python3 tests/e2e.py               # all of them, about 80 s on the Mac mini
    macos/build.sh                                    # dist/KFS.app and dist/KFS.dmg

- While editing, run the unit tests and the scenarios your change affects. Run the full
  suite once before pushing.
- Run one full suite at a time on a machine. First check that no other session is
  running one: `pgrep -fl e2e.py`. Two at once slow each other down and can cause timeouts.
- The suite mostly waits on timers, so it picks how many scenarios to run at once from the
  cores and memory. Do not split it into parallel runs yourself.
- Test with the debug build. Rebuilding the release build after an edit costs more CPU
  than it saves. If `macos/build.sh` has just run, `KFS_BIN=target/release/kfs` is cheaper.

## New worktrees

A clean build compiles every dependency, about 610 CPU-seconds. Copy the main checkout's
build output instead, before the first build. On APFS the copy takes no extra space:

    mkdir -p target && cp -Rcp <main checkout>/target/debug target/debug

Keep the `-p`. Without it cargo sees the copied files as newer than the source and can keep
using an old binary. Do not use a worktree for a change that can be made in the main checkout.

## The server, puddle

It has 2 GB of memory and runs a live kfs container. Do not compile or build Docker images
there: push, and let it pull `ghcr.io/crskbr/kfs`. Its `/tmp` is held in memory, so put large
files in `/var/tmp`. Tests that have to run there run alone, with `KFS_E2E_JOBS` at 4 or less.

## Making changes

`main` only takes changes through a pull request; direct and force pushes are refused.

- Start a branch from an up-to-date `main`, push it, and open a pull request.
- The `linux`, `macos` and `docker` jobs must pass before it can merge. No review is required.
- Pull requests are squashed into one commit, which takes the pull request's title and
  description, so write those as the commit message. The branch is deleted after the merge.
- Merge only when the user asks. `gh pr merge --squash --auto` merges once the jobs pass.

## CI

Every push to any branch runs Linux tests, then the Docker image and the Mac tests and app
side by side. The image is published even if the Mac job fails. A new push cancels
the same branch's older run.
Mac runners are scarce: GitHub cancels a job that has queued for 15 minutes. If that is why a
run failed, rerun the failed jobs; the code is not at fault. Push finished work rather than
each small commit.
