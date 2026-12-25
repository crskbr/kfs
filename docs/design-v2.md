# Pool format v2: shared editing, membership, large pools and encryption

Status: built as pool format v2, except where the status table below says otherwise.
It covers four changes that all alter
what peers send each other, so they should ship as one new format:

1. Any member can edit and delete any file, and mistakes can be undone.
2. Members can be removed.
3. A small change in a large pool costs little.
4. Contents are encrypted, so a server can store a pool without being able to read it.

The first user is one person replacing Syncthing across their own devices. The same
design should then hold for families, small teams and, later, companies.

## Status

What the code does, checked against the source on 2026-12-25. Built means the code
does it. Notes marked *Built as* in each section say where the code differs from the text.

| Part | Status |
| --- | --- |
| Edits, deletions, conflicts, history and restore (section 1) | Built. History is 90 days unless an admin changes it, up to 30 older versions per file |
| Snapshots | Built as `kfs tag` and `kfs checkout`. Any editor can delete one |
| Roles, invites, removal with a new key (section 2) | Built. Only admins invite |
| Index in buckets (section 3) | Built, as one merged index |
| Encryption and storage members (section 4) | Built. The recovery code is printed, not asked back |
| Keys in the Keychain | Not built. Keys are in `config.json`, readable only by your user |
| Passphrase on the recovery code | Not built |
| Asking for part of the recovery code | Not built |
| Pausing after mass deletions | Not built |
| Sharing dotfiles, or an ignore file | Not built. Dot names stay on the device |
| Symlinks (entry type reserved) | Not built. No entry type is reserved |
| Upgrading v1 pools (`kfs upgrade`) | Not built. Decided: no upgrade path, copy files by hand |
| Forgetting deletions after 180 days | Not built. Old versions are pruned, but the record of a deletion stays |
| Sending only changed parts of a file | Not built |
| Outside review of the key handling | Not done |
| Measurements (stage 0) | Not done. The sizes in this document are estimates |
| Syncing an existing folder in place | Decided against. The kfs folder is enough |
| Recovery code, invites, members and history in the Mac app | Built |

## Decisions

1. **Encryption is always on.** No per-pool choice. Built.
2. **A storage server is storage only.** It never gets a key and never mounts. Devices
   that should read files are editors or readers. Built.
3. **The kfs folder is enough.** kfs does not sync an existing folder in place.
   Decided against.
4. **v2 lives in `~/.kfs`,** the same place v1 used. `--home` changes it. v2 does not read
   old pools or old invites, so delete an old `~/.kfs` first. Built.
5. **Editors can delete other people's files,** with 90 days of history. Built.
6. **Only admins invite.** No pool setting for it. Built.
7. **No upgrade path.** Copy files by hand into a new pool. This replaces `kfs upgrade`.

## Where v1 stands

- Each device signs a list of the files *it* added. The pool is the union of the
  lists. Nobody else can change an entry, including the same person's other device.
- Deleting a file removes it from the list. There is no record that it was deleted,
  so an older version from someone else can reappear.
- Holding the invite is membership. It never expires and cannot be withdrawn.
- Any change sends the whole list again. At 100,000 files the two lists are roughly
  12 MB (estimate: 90 bytes per file plus 32 per hash), for every peer, every time.
- Each device rescans its own files every two seconds.

## 1. Edits and deletions

### Versions

Every entry gains a version vector: a small map of device to counter, saying which
edits the author had seen. An entry is either content or a deletion.

    Entry { path, version, modified, author, Content { hash, size, executable } | Deleted }

To change a file, a device publishes a new entry for the path whose vector covers
every version it can see, plus one for itself. When merging:

- A version covered by another one is replaced and disappears.
- If neither covers the other, the two were edited independently. Both stay, one
  under its conflict name, as today. Nothing is overwritten silently.
- An edit made without seeing a deletion wins over it. Losing an edit is worse than
  seeing a file come back.

Clocks no longer decide who wins. They only choose which conflicting version keeps
the plain name.

*Built as:* the newest modification time keeps the plain name, and a version that is
available beats one that is not. Each path has one record. It holds its concurrent
versions, each with a version vector, a modified time, an author and a body. The body
is a file (encrypted hash, size, file key, plain hash, executable bit), a folder or a
deletion. Replaced versions go into the record's history.

### Through the mounted folder

| Action | What happens |
| --- | --- |
| Open for writing | The file is copied into this device's own storage first, which may download it. A truncating open skips the download |
| Save | Published once the file has settled, as now |
| Rename | A new entry with the same hash plus a deletion. No data moves |
| Delete | A deletion entry |

When another device replaces a file, the device holding the old one moves its copy
into history. It does not delete it.

*Built as:* the mount records folder changes, deletes and renames at once. Content
changes are found by a scan every two seconds, and a file is published once it has not
changed for one full scan.

### History and undo

*Built as:* 90 days, and at most 30 older versions for each file. An admin can change the
days for the whole pool (`kfs set --history`). The setting is an operation in the signed
member log (`KeepHistory`), so every device applies the same one. Devices prune at the
start, every hour and when the setting changes. There is no separate size limit. The mass-deletion pause below is not built.

Replaced and deleted versions stay for 30 days by default, within a size limit of
their own, separate from the cache. `kfs history <path>` lists them and
`kfs restore <path>` publishes one as a new edit. This is not optional: once one
device can delete everyone's files, a bad script on it can too.

A mass deletion (say over 1,000 files or half the pool in a minute) should pause
and ask on the receiving devices.

### Forgetting deletions

*Not built.* Old versions are pruned after 90 days, as above, but the deletion itself is kept. The 180-day rule, and the setting
aside of files from devices away for longer, are not built.

A deletion has to outlive every device that might still list the file. Keep each for
180 days. A device that was away for longer rejoins as if new: files it has that the
pool does not are set aside for the user to decide, not published again.

## 2. Membership

### Who is in the pool

The pool gets a signed member list. Each device has its own key, as today, and
belongs to a named person. Roles:

| Role | Read | Edit | Invite and remove |
| --- | --- | --- | --- |
| Reader | yes | no | no |
| Editor | yes | yes | no |
| Admin | yes | yes | yes |

The connection already proves which device is on the other end. Each device checks it
against the member list before serving files or accepting announcements. That check
is what makes removal real. Listing entries from readers are ignored.

*Built as:* admins can remove any device that is not an admin. An admin can remove an
admin only if it brought that admin in, directly or through admins it brought in. Editors
and readers can only leave.

### Invites

An invite becomes a pass signed by an admin: a role, an expiry (default seven days)
and a number of uses (default one). A member that is online exchanges it for an entry
in the member list. The use count cannot be exact when two members are out of
contact, so two people could briefly use the same single-use invite. Both appear in
the list, and an admin can remove one.

*Built as:* an invite records its role, expiry, uses and the key epoch it was made in.
It stops working once the epoch changes, which happens when a device that held the key
is removed. The member who takes the join checks this (`check_join`).

### Removing a device

An admin publishes the removal. The pool then moves to a new secret, handed directly
to the remaining devices, so the removed one can no longer listen in or find peers.

What removal cannot do, and the app must say so:

- It does not erase what the removed device already downloaded.
- A member that has not heard of the removal keeps serving the removed device until
  it reconnects.

If admins act at the same time, removal wins over adding. If two admins remove each
other, the one who joined first stays.

*Built as:* a removal names the removed device's last operation (`last`) and how many of
its operations stay valid (`upto`). Every operation names the one before it by the same
author (`prev`). An admin who removes a device that held the key publishes a new key,
sealed to the remaining devices. Storage devices never hold a key, so removing one leaves
the key alone. So does a device that leaves on its own.

### Files of a removed device

They stay in the pool as long as another member has a copy. Before removing, show how
many files exist only on that device.

## 3. Large pools

Split each device's list into buckets by a hash of the path, and publish a small root
naming each bucket's hash. A peer fetches the root and only the buckets that changed.
The list of held files works the same way.

*Built as:* one merged index, not one list per device. Every editor publishes the same
merged index, in 16 buckets under 2,000 paths, 256 up to 200,000 paths, and 4,096 above
that. Only buckets whose hash changed are fetched. Storage devices get a separate list of
the blobs the pool needs.

At 100,000 files and 256 buckets, one edit costs roughly 60 KB instead of 12 MB (same
estimate as above). The bucket count grows with the pool. This reuses the existing
content-addressed transfer. An append-only log was the alternative, but it needs
compaction and lets a peer that was away for long fall off the end.

The mounted folder is the only intended way to change files, so it can report writes
directly. A full scan then runs at startup and about once an hour as a safety net.

*Built as:* the mount reports folder changes and deletes directly. Content changes are
found by a scan every two seconds. There is no hourly full scan.

## 4. Encryption

### What it is for

Traffic between devices is already encrypted. What is not: every member keeps the
files it caches as plain data on its disk, and an always-on server can read all of
them.

| Threat | Protected by this design? |
| --- | --- |
| Someone reads the disk of a storage server, or its provider does | Yes. It never has the keys |
| Someone copies the kfs folder from a member's disk | Yes, if the keys are in the system keychain. On a server without one, only if a passphrase is set |
| A removed device obtains files added after its removal | Yes, together with removal in section 2 |
| A removed device keeps files it already had | No. Nothing can take them back |
| Malware running as you on a trusted device | No. It can open the mounted folder like you can |
| A storage server sees how many files there are, their sizes and when they change | No. Padding could hide sizes later |

*Built as:* keys are in `config.json`, not the Keychain, and there is no passphrase.
Anyone who can read that file can read the pool. Storage devices also see device names,
roles and which device holds which blob, because the member list is not encrypted.

### A new kind of member: storage

A storage member holds and serves encrypted files but gets no keys. It sees file
hashes and sizes, never names, folders or contents. An always-on server such as a
Docker container would normally be one. It cannot be mounted. *Built as:* it gets the list of blobs the pool
needs, with their encrypted sizes, and never a key.

### How files are encrypted

- Each file has its own key. The key is derived from the file's contents and a secret
  only trusted members have. Two members adding the same photo therefore produce the
  same encrypted file, so it is still stored once and fetched from both. Without the
  secret, nobody can test whether the pool contains some known file.
- Contents are cut into 64 KiB segments, each encrypted with a standard authenticated
  cipher and numbered, with the last one marked. Segments cannot be reordered or cut
  off, and seeking into a video still fetches only the parts needed. The overhead is
  16 bytes per segment, about 0.02%.
- File hashes are taken over the encrypted data. Transfer, checking and swarming work
  as now, and storage members can check what they hold.
- Names, folders, dates and file keys are in the listings, which are encrypted with the
  pool's current key. Storage members get a separate list of hashes and sizes only.

One trap to respect: the key depends on the contents, so the file must not change
between computing its key and encrypting it. Otherwise two different contents would be
encrypted under one key, which breaks the cipher. kfs must work from a frozen copy and
verify it while encrypting.

Only established, reviewed libraries, no home-made ciphers. The key handling needs an
outside review before anyone is told to rely on it. *Built as: no outside review has
happened.*

### Keys

- **Pool key.** A random key, replaced each time a member is removed. It encrypts the
  listings and yields the secret for new file keys. It is sealed separately to each
  trusted device's public key and kept with the member list, so a device that was
  offline can fetch its copy from anyone, storage members included.
- **After a removal** only the listings are encrypted again. Existing files keep their
  keys, since the removed device could already read them. Removal therefore stays quick
  however large the pool is.
- **On disk.** macOS: the Keychain. Linux: the keyring where there is one, else a file
  only the user can read, with an optional passphrase. *Not built: keys are in
`config.json`, readable only by the user, with no passphrase.*
- **Recovery.** If every trusted device is lost, the copies on a storage server are
  useless without a key. Creating an encrypted pool must produce a recovery code to
  print or save, and must ask for part of it back. The code acts as an admin device
  that is always offline, so it can be replaced like any other. *Built as: create prints
the code once. It does not ask for part of it back, and there is no passphrase.*

### What it costs

**Disk space.** Today your own files take no extra space on a Mac, because the file and
the copy kfs serves share disk blocks. An encrypted copy shares nothing. The way out is
to keep only the encrypted copy and decrypt when the mounted folder is read. Files are
then encrypted on your own disk too, and take the same space as now. While a file is
being edited, it exists in both forms.

Two consequences:

- `kfs leave` has to decrypt files back into a normal folder, which needs free space.
- Syncing an existing folder in place needs readable files in that folder, so those
  take twice the space on that device.

*Built as:* readable copies exist only in the work folder while a file is being edited,
and for about a minute after. Otherwise only encrypted blobs are kept on disk. `kfs leave`
decrypts them into a normal folder.

**Speed.** Modern processors encrypt faster than a home network or most disks deliver.
To be measured on the slowest device that matters. *Not measured yet.*

### Alternatives considered

| Option | Why not |
| --- | --- |
| Rely on disk encryption (FileVault, LUKS) | Good, and still recommended, but a running server can read everything |
| Encrypt only what is sent to storage members | Saves disk space for folders synced in place, but every file then has two identities, and devices could not combine downloads from both kinds of member. Could be added later for that case |
| One key for the whole pool | After a removal, every file would have to be encrypted and sent again |
| A random key per file | Simpler, but the same file added twice is stored and sent twice |

## Moving from v1

*Not built. This plan was replaced by a decision: there is no `kfs upgrade` and no
upgrade path, and pools are moved by hand. Built: v2 uses new protocol names, refuses
old invites, and every announcement carries a version. Older announcements are refused.
The steps below are the original plan.*

v2 uses new protocol identifiers, so v1 and v2 devices ignore each other instead of
misreading each other. Every message carries a version from now on, and readers skip
fields they do not know.

1. Update kfs on every device. It still runs v1 pools as they are.
2. On one device run `kfs upgrade`. It creates the v2 pool, becomes its admin, and
   offers every device it currently sees for approval.
3. Approved devices switch over. Each encrypts the files it already has. The same file
   gives the same result everywhere, so nothing is sent again between trusted devices.
   A server that becomes a storage member receives everything once more.
4. A device that was offline switches when it returns.

v1 has no notion of an admin, so anyone in the pool could run the upgrade first. For
the few pools that exist today, agreeing on who does it is enough.

## Replacing Syncthing: other gaps

Not part of the format decision, except where marked, but they decide whether the
switch works in practice.

| Syncthing has | kfs v2 today | Status or suggestion |
| --- | --- | --- |
| Syncs an existing folder in place | Only its own mounted folder | Decided against: the kfs folder is enough |
| Full copy on each device, works offline | `--replicas 1000`, now also "Every file" in the app | Built |
| Dotfiles | Skipped | Not built. Needed for project folders. Allow, with an ignore file |
| Ignore patterns | None | Not built: `.kfsignore`, same syntax as `.gitignore` |
| Empty folders, executable bit | Kept | Built |
| Symlinks | Skipped | Not built, and no entry type is reserved |
| Sends only changed parts of a file | Whole file again | Not built. Matters for disk images and databases |
| Send-only and receive-only folders | Readers cannot change files | Built, through roles |
| File versioning | Snapshots and history | Built |

## Later, for companies

Single sign-on, an audit log and managed settings. The member list leaves room for the
first two.

## Plan

Each stage ends with something that can be tested on its own. No real pool moves to v2
before stage 6, so the format can still change until then.

*Status: stages 1 to 3 are built. Stage 4 is built. Stage 0 (measurements), stage 5 (review) and stage 6 (move over)
are not done. Stage 6 is replaced by copying files by hand. Nothing was measured for the
"done when" points.*

### Stage 0: experiments

- Refuse a device per connection, and drop its open connections. The hooks exist in the
  libraries in use: iroh protocol handlers can be wrapped, and iroh-blobs has its own
  check. Still to prove: that a removed device also disappears from gossip.
- List sizes and merge time at 100,000 and 1,000,000 files.
- Encryption speed and random reads through the mounted folder, on a Mac and on a
  small server.

**Done when:** measurements replace the estimates in this document.

### Stage 1: foundation (section 3, and the formats for all four)

New entry format, versions in every message, bucketed lists, a member list in which
everyone is an admin, and the check on every connection. Behaviour as today.

**Done when:** all current tests pass on v2, one edit in a 100,000-file pool sends under
100 KB, and an unlisted device holding the pool secret is refused.

### Stage 2: encryption

Encrypted files and listings, keys on disk, the recovery code, storage members.

**Done when:** a search of a storage member's disk finds no known name or content, a
storage member can restore a pool to a new device using only the recovery code, and
seeking in a large file still fetches only a few MB.

### Stage 3: edits, deletions and history (section 1)

Edit, rename and delete anything, conflicts by version, history, restore, and the
pause on mass deletion.

**Done when:** randomised tests with devices going on and offline always end with every
device agreeing and no version lost, and a deleted folder can be restored in full.

### Stage 4: members (section 2)

Roles, expiring invites, removal with a new pool key, and the app screens.

**Done when:** a removed device can neither connect, read new files nor see new names,
while a device that was offline during the removal carries on normally.

### Stage 5: review

Outside review of the key handling, fault testing, and a few weeks on throwaway data.

### Stage 6: move over

`kfs upgrade`, then the switch from Syncthing with Syncthing still running alongside
for a while. Syncing an existing folder in place comes here if it is wanted.

Encryption comes before editing because it changes how files are stored and what their
hashes mean. Doing it second means the editing code is written once.

## Decisions needed (answered at the top)

1. **Is encryption always on, or a choice for each pool?** Recommendation: always on in
   v2. A choice means two storage paths to build and test, and pools that turn out to be
   unprotected.
2. **Should your always-on server be storage only, or a trusted member?** Storage only
   means it can never show you the files itself, for example through a web page or a
   media server. Recommendation: storage only by default, trusted if you choose.
3. **Does kfs need to sync an existing folder in place?** It costs double the space for
   those files. Recommendation: yes, but in stage 6.
4. **Can editors delete other people's files?** Recommendation: yes, with 30 days of
   history.
5. **Who can invite by default?** Recommendation: admins only, with a pool setting.
6. **Is one manual upgrade acceptable for existing pools?** Recommendation: yes. It
   avoids carrying both formats inside one pool.
