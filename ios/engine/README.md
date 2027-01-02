<!-- SPDX-License-Identifier: MPL-2.0 -->

# Swift bindings

Run `ios/build-engine.sh` with the Rust targets `aarch64-apple-ios` and
`aarch64-apple-ios-sim` installed. Link `ios/build/PuddleEngine.xcframework`
as a static library, add `ios/build/puddle_engine.swift` to the app target, and
link `-lresolv -framework Network -framework SystemConfiguration`. Both slices
target iOS 26. The Files target links the separate
`ios/build/files/PuddleFilesEngine.xcframework` and its generated Swift source,
built without console support. Run `ios/Tests/test.sh` on a Mac for the Swift 6
smoke test.

## Lifetime

Keep one `Engine(base:keys:relay:)` per private app directory. Pass an absolute
directory and a relay of `none`, `default` or a relay URL. Calls are synchronous
except for the async overloads of `importFile` and `exportFile`. Run blocking
calls off the main thread. The engine owns the runtime and the running pools.

- `KeyStore` must work on any thread. Atomically replace an opaque record in
  `save`, return nil from `load` for an absent record, and let `delete` succeed
  if it is already absent. Throw on failure. Never call the engine from the
  store or wait for the UI. Keep records, invites and recovery codes out of logs.
- `create` returns a recovery code for the user to save. `join` and `recover`
  return a pool name. Start the pool to complete a pending join. A nil role
  means the device is outside the membership. Check `status` again on changes.
- `pools` needs no keys. `start` accepts an optional `Changes` observer.
  `changed()` is a coalesced invalidation on a separate thread. Schedule a
  refresh and return promptly. Avoid retaining the engine from the observer.
- `stop(name:deadlineMs:)` takes a relative budget for final publication.
  Blocking file and key store calls, commits, shutdown and an active observer
  can take longer. Calling stop inside the observer skips waiting for itself.
  Stops are idempotent. Discard old pool handles, including after a restart.
  On `Failed`, stop before restarting. If shutdown itself fails, retain the
  engine and report the failure instead of opening another writer.
- Leave a running pool with an existing destination folder outside the pool.
  `UnsafeLeave` reports file counts and whether leaving will lose the recovery code.
  Force only with informed consent. Even force refuses unapplied Files edits with
  `Waiting`. Let them finish or save them before explicitly discarding them.
  The result names the folder of saved files, or nil when empty. If `pools`
  reports `leaving`, repeat `leave` without starting. `Unsaved` means that the copies
  of some files are damaged. It has their number and some names, and nothing was deleted.
  Repeat with `lose_unsaved` only once the user has agreed to lose those. The original destination
  is recorded in the marker. Keep it intact until leave finishes. If iOS has moved the
  app's folders since, it is looked for by name in the destination given now.
- `start` throws `KeysMissing` when the key store has no record for a pool, as on a phone
  restored from a backup. What the pool stores on the phone can then never be read again.
  After warning the user, `forget` removes it, so that they can join again with a new
  invite. It saves files that were not yet encrypted and, in a folder of their own, those that
  wait from the Files app. It returns one of the two folders, and how many of the changes could not
  be read and are lost. It throws `NotRunning`, and changes nothing, if the keys are there after
  all. `checkForget` throws the same without removing anything. If `filesTakeEdits` is true, let iOS hand
  over its edits before `forget`: the Files app has keys of its own.
- `filesWaiting` has a problem when changes from the Files app cannot be made. `saveFilesWaiting`
  goes on after a file that cannot be read, and says how many it saved and how many not. Both
  include a journal that was damaged as a whole and set aside. `dropFilesWaiting` removes that,
  and with `onlyDamaged` nothing else.
- `filesPools` throws if a pool that is turned on cannot be read. Remove no place from the Files
  app then, as iOS may hold edits for it. `readableFilesPools` has the others.
- When `change` throws `NotFound` and there are contents, pass them to `saveEdit` before telling iOS.

## Files

Use relative pool paths and the empty string for the root. `list` takes the
last child name as its exclusive cursor. `members` and `history` take zero-based
offsets. Limits are clamped to 1–500. Read at most 8 MiB per call. Pass the
32-byte version from `stat` or `list` as the base for edits and file deletions.
Use nil for a new file or folder deletion. `rename` has the mount's replacement
semantics. History version IDs are separate strings for `restore`.

Use a new `Transfer()` for each import or export. Poll `progress()` for copied
bytes and source size. Encryption and publication may still be pending when
the copy reaches its full size. Use `try await` so Swift task cancellation
signals the transfer. Always inspect the returned import result.

- `cancelled` means this request admitted no edit.
- `accepted(version:)` means a complete local edit awaits publication.
- `published(version:)` means the index was committed.

Keep the source safe until `backup` reports a copy on an online non-transient
member. An export needs a new destination on a filesystem supporting hard links.
The app owns the protection and cleanup of exported plaintext.
