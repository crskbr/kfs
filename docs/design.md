# Design

How the pool format (version 2) works and why. It covers decisions and limits that are hard
to see from the code. The code has the details, and the README explains use.
[SECURITY.md](../SECURITY.md) lists what is protected and from whom.

The first user is one person replacing Syncthing across their own devices. The same design
should then hold for families, small teams and, later, companies.

## Decisions

1. **Encryption is always on.** A choice would mean two storage paths to build and test, and
   pools that turn out to be unprotected.
2. **A storage device only stores.** It never gets a key and never mounts. A device that
   should read files is an editor or a reader.
3. **The kfs folder is enough.** kfs does not sync an existing folder in place. That would
   take twice the space, since files are kept encrypted.
4. **Editors can delete other people's files.** History makes that safe, so it is not optional.
5. **Only admins invite.** There is no pool setting for it.
6. **No upgrade from version 1.** Copy files by hand into a new pool.
7. **Discovery is opt-in.** Local mDNS and the public BitTorrent Mainline DHT are independent
   (`--local-discovery` and `--dht`) and off by default for `start`, `get` and `recover`.
   The DHT library can answer unrelated directory requests. Only create each service when
   requested, even for a short-lived download. Relays work independently of discovery.
   Devices rely on invites, links, saved addresses and other members by default. If all
   those addresses go stale, they may lose contact.

## Files and history

One index is shared by the whole pool. Each path has a record with its current versions and
its replaced ones. A version holds a version vector (which edits its author had seen), a
modified time, an author, and a file, a folder or a deletion. When records merge:

- A version covered by another is replaced, and goes into the history.
- If neither covers the other, the two were edited apart. Both stay, one under a conflict name.
- An edit made without seeing a deletion wins over it. Losing an edit is worse than seeing a
  file come back.

Clocks never decide which edit survives. They only choose which conflicting version keeps the
plain name: the newest, except that a version some online device can serve goes before one
that none can. A conflict name that would be too long, or that a file already has, is changed
until the version can be shown.

A device counts its own edits in version vectors under a random name. The name belongs to one
copy of the pool's data: a copy restored from a backup gets a new one, or it would reuse old
numbers and others would take its edits for ones they have already replaced. It is recognised
by the inode of `life.json`. Rolling back a whole disk or virtual machine is not noticed.

Replaced and deleted versions are kept for 90 days, without a limit on their number: with one,
a program that saves every few seconds pushed out the last good version within minutes. The
number of days is an operation in the member log, so that every device applies the same one. The record of a
deletion is kept for good: forgetting it would let a device that was away bring the file back.

A wrong clock must not cost history. An edit is never dated before what it replaces or before
the time that other members' announcements show. A device drops old versions only while
members that are online agree on the time, unless it is the only member. The newest
announcement of a device wins, so one whose clock was ahead continues from its own last
announcement, which other members send back to it.

Each device saves its index as blobs. Before replacing `index.json`, it commits the local
file blobs, index buckets, root and their tags to the store in its power-loss mode. The
index pointer, keys and member log are each written to a private file and synced before
rename, then the directory is synced. If a sync fails, the publication failed and is tried
again. The old and the new index both point to committed blobs.

The index has the newest 30 replaced versions of each file, which is all that an older kfs
accepts. The others are in a second listing, which `history.json` points to. It is split by
path and by the day a version was replaced, so saving a file with a long history sends that
day again and not all of it.

In that mode the store flushes the whole volume when it opens, which iOS does not allow an
app to do. There, `src/store_flush.rs` answers the call and syncs each of the store's files.

## The mounted folder

The mount shows the pool's tree with the `work` folder on top. A file being written or edited
is a plain file in `work`. Anything else is decrypted as it is read.

- Opening a file to write copies it into `work` first, which may download it. Opening it to
  replace all of it skips the download.
- Folder changes, deletes and renames are recorded at once. A rename moves no data.
- Deletions are counted, and past a limit refused until the user answers. Holding them back from
  other devices instead would also hold back the edits made after them. Ordinary devices keep
  the count in memory. A phone stops whenever the app goes into the background, so it saves
  the pause and up to 1,000 recent deletions in a private, checksummed `deletes.bin` before
  changing the index. A failed operation can count once too. A missing file means a fresh
  start, a damaged file pauses deletions, and future times count as recent. An answer allowing
  more deletions expires on restart. Moving a file to a trash counts, since others
  lose it. Moving one out of the pool does too, because programs copy it and then delete it.
- The Mac volume refuses to have a `.Trashes` folder, so Finder deletes at once, as on a network
  drive. A trash is only on one device, so moving a file there deletes it for the others anyway,
  and first had to download it. The history is what brings files back. A trash with files in it from an older kfs
  stays until it is empty. An older kfs on the same pool makes a trash as before.
- Overwritten files are counted too, apart from deletions and with the same limit, against programs
  that scramble files. The change itself is refused, before the file is touched. Each file counts
  once, when it is first written to or when another is renamed over it, and one that is
  counted can still be changed, so that no program is stopped in the middle of a file. A program that
  has many files open at that moment can go somewhat past the limit. Undoing puts back what each file
  held first, unless another device changed it since, even if it was then renamed or deleted here. The
  count is in memory, so a restart ends the pause and forgets what to put back; history still has
  it. A program that writes new files and deletes the old ones meets the limit on deletions.
  Phones do not count: they have no mount, and change one file at a time.
- Dot names are shared like others, without a setting: people who keep a project here expect
  all of it on the other device. Versions before that kept them on one device. At the first
  start after the update they are added as new files, so different ones become conflicts.
- A symbolic link is stored as a file with the target as contents. The last 8 bytes of its key
  are a hash of the rest and of the contents' hash, which marks it as a link: a device sees that
  in the file list, without fetching the contents. An older kfs shows a small file with the
  target in it. If someone edits that there, it becomes a file everywhere.
- The system follows links on the computer that reads them, so a link that leaves the pool could
  have a program there change any file of the user. kfs refuses to make one, and to say where
  it leads if another device made it or it was moved. ".." may only come first in a target, as
  after another link it goes up from an unknown place. Links in a trash stay on the device and
  may lead anywhere, so a shared one may not lead to a name that stays on the device.
- A new link goes straight into the index and never into `work`, where kfs itself could follow
  it. When a device leaves the pool, links are saved as links.
- Changed contents are found by a scan every two seconds, and published once the file has
  stayed the same for one full scan.
- A file that keeps changing is shared every five minutes anyway, or it would be on one
  device for as long as a program writes to it. Large files wait longer, one second for each
  256 KiB, because all of it is read and encrypted again. Only changed chunks are sent.
  kfs encrypts a copy made in one moment, as contents must not change while they are
  encrypted. On Linux, changes through the mount do not wait for the copy of a file over 64 MB,
  so it can mix two moments. The next such version replaces the last one without putting it in
  the history, unless another device edited it.
- The readable copy normally goes away about a minute after the last change. This spares
  editors that save often from encrypting and decrypting each time. When kfs stops,
  it removes unused copies without waiting for that minute. An edit stays until
  its index is safely on disk. Failed publications are retried. After a restart the scan
  checks the files again if the list of edits in `work.json` was lost.

`kfs keep` saves paths in the pool's private `keep.json`. They stay on this device.
A mark belongs to a name, so a rename needs no special handling and a replacement at
the same name is kept. The live tree gives the current blobs under each marked path,
including visible conflict copies. Names are compared in NFC. Eviction waits for this
set to catch up after a change. History and snapshots get no extra protection.

Marked copies go first in the same queue as replicas, even with replication off. They
count against the cache like other copies but can exceed the limit. Background copies
reserve their missing bytes and leave 256 MiB plus room for overhead on disk. The space
offered to peers is bounded by both the cache and the disk after reservations. A long
copy checks the disk again before asking for each piece.

On a Mac, pools are mounted in `~/Library/KFS`, out of sight. Each pool is a file system
extension (FSKit) volume with the pool's own name. It is a local disk, and no server is
involved. The earlier NFS mount always showed the socket path as the server's name.
Both pools and the shared KFS volume mount with `nobrowse` to keep drive icons off the
desktop without changing how Finder shows other disks. Once the shared volume mounts,
the Mac app uses SharedFileList to add its path to Finder’s Favorites. This API is
deprecated, so the app also opens the mount paths directly. It remembers a successful
addition or an existing Favorite in user defaults so removing it in Finder sticks.
A File Provider extension, as cloud drives use, was still rejected: macOS would keep readable
copies of files on disk. While kfs is stopped the mount folder is removed, so that nobody saves
files in what only looks like the pool.

The extension is a thin client. It connects to kfs on a socket in the app group's folder.
Only the user can open the socket: it is mode 0600, and kfs accepts only peers with the same
user ID. The extension holds no keys and no pool logic, and
its sandbox gives it no network access. It forwards each file operation,
and kfs does the rest. A write is answered only once it is in the `work` folder. When a
file or folder changes on another device, kfs tells the extension, which drops what it had
cached. Linux uses FUSE.

`kfs set --mount off` unmounts a pool that keeps running (`mount` in `settings.json`). It is
separate from ejecting, which macOS and other programs also do, and which kfs undoes. kfs
never forces this unmount: a program with a file open could then not save it, so kfs keeps
trying until the pool is no longer in use. An older kfs ignores the setting and mounts the pool.

## The Files app

iOS stops a Files extension at 20 MiB of memory, which is too little for the engine. So on an
iPhone or iPad the app and the extension share the work:

- **The app keeps a list** of each pool shown in the Files app, in SQLite. Each file has a
  random ID that stays the same through edits and through renames made on the device. The
  list can always be made again from the index. Names, sizes and keys in it are encrypted.
- **The extension reads that list** and fetches one file at a time through a small client, in
  pieces, straight into a file for iOS. It checks and decrypts each piece as the engine does.
- **They take turns.** Both lock the pool's folder to use it. When the app opens it asks the
  extension to stop. While the app has the pool, the Files app can list files but not fetch
  them, and iOS tries again when the app lets go.
- **The list is as new as the app's last run.** The extension does not hear of changes from
  other devices. A file that changed since then is fetched as it was, if a device still has it.
- **Edits go into a journal.** The extension encrypts what was changed, and it is on the disk
  before iOS is told that it is saved. The extension shows the list with the journal on top.
  The app makes the changes in the pool in the same order when it runs, so other devices get
  them the next time KFS is opened or syncs in the background. Each change is marked before it is made, and
  again once the pool has saved it: after a crash the app checks what is in the pool instead of
  making it twice.
- **An edit from the Files app never replaces what it did not start from.** If a file has
  changed in the pool meanwhile, both versions stay. If the name of a new file is taken it
  gets a number, and if its folder is gone it goes to the top folder. A deletion does nothing
  if the file has changed since.

A pool is shown only after the user turns it on, because iOS keeps readable copies.

iOS also wakes the app now and then to sync: for about half a minute, and for some minutes while
the device is idle. The app opens its pools, makes the changes waiting in the journals, and
closes them again once other devices have the files and it has heard what is new, or when the
time is up. It leaves a pool alone that the extension is using. iOS decides when this happens,
and it never does after the user closes KFS in the app switcher or turns off Background App
Refresh. So a phone cannot be counted on to hold a copy for others.

## Members

The member list is a signed log of operations that only grows. Every device works out the
same list from the same operations, in whatever order they arrive. Each operation names the
one before it by the same author.

- **Connections.** The transport proves which device is at the other end. Each side checks it
  against the member list, which is what makes removal real. Only asking to join and
  downloading a file with a link are open to others.
- **User directory.** A keyed admin signs a label for a personal ID in this
  pool. Seal it with the current pool key and bind the ciphertext to the pool
  and ID. An empty payload clears the label. Keep that operation as the head
  so delayed edits cannot resurrect the previous value. Each edit cites the
  previous label operation for that ID. Replay follows the longest complete
  chain from a first edit, breaking ties by the smallest operation hash.
  Concurrent edits remain in the log. No label participates in authorization.
  The admin view combines current names, signed permissions and linked devices.
  Only the issuer can check its local permission guard.
- **Changing roles.** Replace a single issuer's permission under the membership
  writer lock. The old proof cannot authorize a new device under the replacement
  grant. Admitted devices retain their roles. An explicit device reset instead
  revokes the group and writes a fresh grant under the new key in the same
  local transaction. This requires new device keys and expires all invites.
  Other people's enabled permissions renew automatically on their issuing
  admins. Different issuers grant independently.
- **One-device approval.** A separate signed request binds the personal ID
  to the pool, admin, complete device and action. The transport proves device
  possession. The client saves the keys and pins the admin before transmission.
  The recipient admin stores its own queue. Pending requests receive an empty reply.
  The queue lock serializes decisions and withdrawals. Under the membership
  writer lock, recheck the current key and signature, write the ordinary Add,
  a signed approval linking its predecessor to the personal proof and epoch,
  and the key grant. Publish them together. Replay attributes only the winning
  matching admission. The device retrieves the log on retry and verifies its
  attribution and current key. No standing enrollment grant is created.
  A withdrawal cannot discard keys once approval has won the race.
  Limit new requests to 16 per minute per running admin, four pending per
  identity and 64 pending per pool on that admin. Keep at most 64 recent
  declines. The admin's clock expires local requests after 24 hours. Rotation
  invalidates requests on previous keys. Neither clock nor queue is consulted
  when replaying membership.
- **Storage forwarding.** An explicit option in the CLI, Mac app and iOS app
  selects a storage endpoint separately from the pinned admin. The requester
  signs the usual personal proof and signs the envelope with the device key, binding both endpoints,
  the pool, epoch, time and personal proof. The storage peer checks device
  transport identity, signatures, membership, epoch and age before writing
  its own bounded queue. It retries delivery to online admins until acknowledged.
  The admin authenticates the storage peer and rechecks the envelope before
  adding it to the ordinary queue. Direct withdrawal leaves a bounded decline
  record to suppress delayed copies. A decline outlives a request by ten minutes,
  so a copy dated slightly ahead of the admin's clock cannot reopen it.
  Expiry applies only to local queues.
  The requester can collect the normal signed log from storage after admission
  and must verify attribution and open the current key before publishing.
- **Personal enrollment.** An admin with the current key can authorize a personal
  public key on that admin device. A signed operation records the role and current
  key ID. Only the last permission in that author's valid chain counts. Disabling
  it ends future enrollment through that admin. The issuer keeps its enabled
  `user -> grant hash` map locally in a checksummed `enrollments-v2.bin` file.
  After a pool key change, each issuing admin automatically signs its own enabled
  permissions again under the new key while it is a keyed admin holding that key,
  no rotation or pending removal remains, and the member log is not near its cap.
  Immediately before each automatic renewal's `Enrollment`, the issuer writes a
  signed `RenewEnrollment` marker naming the previous grant hash. Replay gives
  every grant an origin epoch: an ordinary `Enrollment` starts a fresh origin at
  its own epoch, while a marked `Enrollment` inherits the origin of that author's
  current head permission for the same user. An invalid, dangling or mismatched
  marker fails closed without affecting other operations or people. If the log
  drops the end of a chain, an old permission cannot become usable again without
  a matching local entry. A missing, damaged or unknown-format local file fails
  closed: nothing is renewed and nothing is enrolled, though revoking a person
  never depends on reading it. If it is missing, enable the permission again. If it is
  damaged, delete it first, then enable each permission again.
- **Proof.** A new device connects as itself and presents a signed request bound to
  the pool, issuer, device signing and sealing keys and device name. The issuer
  returns the current permission hash. The client saves its device keys for a
  retry before signing again with that hash included. Under the membership writer
  lock the issuer checks the permission again, adds the device with the approved
  role and seals the pool key to it. The client verifies the signed log and opens
  the current key before making the pool visible. A lost reply can be retried with
  the same device. The resulting membership lasts independently of the permission.
- **Code pairing.** When both optional features are built, a linked new device
  opens a bounded service mailbox and shows a short code locally. The code
  authenticates a sealed exchange with an existing device that holds the
  person's identity. The approver selects locally known permissions, checks
  roles again after confirmation, and signs enrollment proofs. The new device
  checks local pool names and trusted domains before creating directories or
  sending device records. For a trusted domain, it keeps only the saved admin's
  peer and proof. It saves its keys before sending device records, then uses
  the ordinary enrollment request and final member check. Unfinished keys and
  proofs stay in a private pairing directory until admission is checked. An
  entry with only keys needs `kfs up --code` to reuse those keys, or
  `kfs up --cancel` to drop them. An entry with proofs can finish with
  `kfs up --retry`. Cancelling clears staged files and any unfinished local
  home, and prints the device ID for entries that had proofs so an admin can
  remove an already admitted device. Attempt counters persist across service
  failures and are cleared on completion, cancellation, expiry, the attempt
  limit, unlinking, relinking, or a request disappearing from the mailbox. For
  storage, an admin sends a single-use invite through the sealed exchange. The
  service can relay or block messages but cannot choose a pool or a role.
- **Personal devices.** Immediately after the ordinary Add, the issuing admin
  records the signed personal proof and permission hash. Replay links the
  device only if that Add won admission, the full device and role match, and
  the grant was present on the issuer's chain. This evidence supplies the
  roster and identifies revocation targets. It cannot admit a device or
  authorize a key grant. Disabling enrollment preserves these links. Removing the device takes it off the active roster.
  Older readers that preserve unknown operations pass the evidence through.
- **Personal revocation.** Under the membership writer lock, check every linked
  device against the existing removal rules. Refuse self-removal or a partial
  group. Write ordinary removals and rotate once, even for a permission with no
  devices. Publish the batch together locally. Rotation expires every outstanding
  invite. Other people's enabled permissions renew automatically on their issuing
  admins. A signed revocation immediately after the rotation names the personal
  ID. Replay compares each admitted device's origin epoch (inherited from the
  grant that admitted it) against the revoker's rotation: any lower epoch number
  or equal epoch number under a different key is covered. Because automatic
  renewals preserve the original human-approved origin epoch in the signed log,
  updated peers withhold further keys from and remove devices admitted through
  renewals on any competing branch length when the revoker was a keyed admin with
  removal authority over that device, even if the issuing admin is removed or
  never returns. A permission whose origin is covered by a keyed admin's
  revocation cannot enroll devices and is never renewed. A revocation written
  beyond a removed keyed admin's cut (or by a keyed admin cut when its parent
  was removed) stays void for membership and never withholds or removes devices,
  but still stops automatic renewal and invalidates already-renewed grants while
  leaving direct human approvals under the current key usable. A device already
  admitted through a renewal before such a merge stays a member and must be
  removed by hand. A deliberate human
  approval made under the revocation's own epoch or a later one starts a fresh
  origin and keeps renewing across future key changes; if a competing equal-number
  revocation exists on the current epoch, the admin rotates first so the fresh
  origin is strictly above it. What remains outside automatic cutoff is a
  deliberate human approval made on a longer competing branch that had not seen
  the revocation, a device with missing attribution, or an admin outside the
  revoker's authority. Check the member list after partitions heal.
- **Invites.** An invite has a role, an expiry and a number of uses, and any member can accept
  it. Two members out of contact can both accept a single-use invite. Both devices then show
  in the list, and an admin can remove one. Changing the pool key ends every earlier invite.
  The member that accepts a device checks these limits. The list itself cannot: it has no
  clock, and cannot tell which of two joins came first. So a dishonest member can still add
  a device to the list. The others then do not hand it the pool key.
- **Having the key is what makes an admin count.** Such an extra device could hold an admin
  invite. So a new pool key or a history setting only counts from a device that was given the
  key by the recovery code, or by a device that was itself given it that way. A device let in
  by an admin without the key is not handed it either. This needs no clock and does not depend
  on order. A new admin can invite once it has the key, usually within seconds. An older kfs
  does not check this, and would follow the extra admin's key.
- **Size.** The log holds 20,000 operations and 32 MB. Anybody can sign operations and any
  member can pass them on, so beyond that a fixed order decides what stays: the root's, then
  admins' and joins, then other members', then strangers'. Within a group every author gets
  the same share.
- **Removal.** It names the last operation of the removed device that still counts, so the
  device cannot rewrite its past. If it held the pool key, a new key is sealed to the
  remaining devices. A member that has not heard of the removal keeps serving the device
  until it does.
- **Admins** can remove other admins only if they brought them in, directly or through
  admins they brought in.
- **The recovery code** is the pool's first admin, kept offline.

## Encryption

- **Each file has its own key,** made from its contents and a secret that storage devices do
  not have. The same photo added twice gives the same encrypted file, so it is stored once
  and fetched from every device that has it. Without the secret, nobody can test for a known
  file.
- **The file must not change** between computing its key and encrypting it, or two contents
  would share a key. kfs hashes the file, then hashes it again while encrypting, and gives up
  if the two differ.
- **Contents are cut into 64 KiB segments,** numbered and with the last one marked, so none
  can be moved or cut off. Seeking in a video fetches only the parts it needs. The cost is 16
  bytes for each segment.
- **Blobs are named by the hash of their encrypted bytes,** so storage devices can check what
  they hold. `kfs verify` streams each complete file blob from the local store and hashes
  it again. It bypasses the swarm so a check cannot fetch data or refresh cache use.
  The daemon's inventory determines which copies to expect. A rename or restore can
  make this device the latest author without it ever having read the file.
- **Every copy is checked about once a month,** at 20 MB/s at most, and at once when reading it
  fails. `checked.json` holds how far the check got. Phones check only when asked. A damaged
  copy is announced as a partial one, so nobody drops a good copy because of it. The
  replacement is fetched into a separate store and checked there, then takes the place of the
  damaged copy in one rename. Until there is one, the damaged copy stays: most of it may still
  be readable. Deleting it first was rejected for that reason.
- **Names, folders, dates and file keys** are in the index, encrypted with the pool key.
- **The pool key** changes when a device that held it is removed. Only the index is encrypted
  again. Files keep their keys, because the removed device could already read them, so removal
  is quick however large the pool is.
- **Only the encrypted copy is kept on disk.** A readable copy exists only while a file is
  being edited. `kfs leave` therefore needs free space to decrypt into. It writes each file
  under a temporary name first, so one cut short is never taken for a saved one.

| Alternative | Why not |
| --- | --- |
| Rely on disk encryption | Still recommended, but a running server could read everything |
| Encrypt only what goes to storage devices | Every file would have two identities, and downloads could not be combined |
| One key for all files | After a removal, every file would have to be encrypted and sent again |
| A random key for each file | The same file added twice would be stored and sent twice |

## Large files

A file up to 4 MiB is one blob. A larger file is cut into chunks, and its list of chunks is a
blob of its own.

- **Cut by contents.** The cut points depend on the bytes. An edit changes only the chunks
  near it, and the others keep their hashes, so they are already stored and are not sent
  again. Cuts at fixed offsets would move every chunk after an insertion.
- **Sizes.** Every device uses the same table of cut points, so it cuts a file the same way.
  The average chunk is 1 MiB for a file up to 1 GiB, 4 MiB up to 64 GiB, 16 MiB up to 1 TiB,
  and 64 MiB above that. No chunk is smaller than a quarter of its average, or larger than
  four times it.
- **Chunks.** Each chunk is an ordinary sealed blob. Its key comes from its own contents and
  the pool's file secret, so the same bytes give the same blob in any file and any version.
- **The list.** It starts with a readable notice, which an older kfs shows, followed by each
  chunk's hash, size and key: about 68 bytes a chunk. It is sealed as one blob and never cut.
  Its key carries the real file size, masked, and a mark. So the index shows that a file is
  chunked, and how large it is, without fetching the list. A list over 64 MiB is refused,
  which is about 980,000 chunks.
- **Phones.** A phone reads a list of up to 4 MiB, about 61,000 chunks. That is a file of about
  960 GiB in the 16 MiB tier, or about 3.8 TiB in the 64 MiB tier. A phone refuses a larger file
  before it fetches anything, and says that it is too large to fetch while the app is closed.
- **Wanted.** Editors list the list and every chunk, with its sealed size, in what the pool
  needs (`wanted`). Storage devices cannot read lists, so they keep what `wanted` names and
  count blobs. An editor publishes `wanted` only from lists it has read.
- **A list that cannot be read.** An editor keeps its last complete list and adds any new blobs
  to it, so storage never keeps less than before. If it has never had a complete list, it
  publishes none. While a list is unread, the editor drops nothing for being unwanted. It can
  still offload a copy that a storage device has. It retries a failed read after 15 seconds.
  `kfs info` says that the chunk list has not been read on this device, so it is not known
  whether a storage device has all of the file. A damaged local copy of a list is repaired like
  any other damaged copy.
- **Departed editors.** A storage device keeps a departed editor's `wanted` list for 30 days.
  After that it keeps it while a remaining editor does not know chunks or has not published
  `wanted`. The list is in `departed.bin`, with the time of the last departure and a checksum.
  Editors need that time to merge the departed editor's last index and fetch its chunk lists.
  If `departed.bin` is damaged, the device keeps every copy. It saves the time it found the
  damage, and the same rule clears the flag and removes the file. Nothing is evicted until then.
- **After a restart.** A storage device drops nothing as unneeded until it has the `wanted` list
  of every editor it had heard from. A blob that only one of them needs is in no other list.
  `peers.bin` says who they are, and is written as soon as a new editor's list arrives. Later
  heartbeats change only times and free space, so it is written again only when something else
  changes, and once an hour. If it cannot be read, the device waits for every editor in the pool. An editor removed before its
  list was read counts as a damaged `departed.bin`.
- **Old versions.** After its blobs, each bucket of `wanted` has a bit for each one that only
  old versions need. A device copies those only once every current file it should hold fits. A
  storage device without room for a current file drops an old version's blob if an online editor
  that marks it as old holds a full copy. That editor in turn never drops its copy because of a
  storage device's, or both could go at once. So under pressure an old version can be left with
  one copy, but never none. If that frees too little, `kfs status` on the storage device and its
  log say that there is no room.
- **Copies.** A large file counts as held on a device only with its list and every chunk.
- **Links.** A link to a large file holds the list's key and two grants with the same id,
  maker and expiry. The first names the list. The second names a commitment: a BLAKE3 hash of
  the number and order of the chunk hashes, repeats included. The downloader reads the list,
  and asks for the chunks by their hashes. The serving device checks the hashes against the
  commitment before it sends any chunk. The downloader checks the same commitment, then the
  whole file's hash. So a device serving the link cannot put in other chunks.

## Links to files

A link lets somebody outside the pool download one version of one file. Each file has its own
key, so the link holds that key and never the pool's. It also holds a grant: the hash of the
encrypted file, an expiry and an id, signed by the device that made the link. The key and the
file's name are not sent to the device that serves it, so a storage device can serve links and
still learns neither. A large file's grant names its list. See [Large files](#large-files).

- **A protocol of its own.** The one members use serves any blob by its hash, so strangers
  cannot be let in there. The one for links sends the file that the grant names, and only if
  it is a file and the maker of the link is still a member that may edit. For a large file it
  sends the chunks as well, once they match the commitment.
- **Cancelling.** Each device lists the links it cancelled in its announcements. The member log
  would have been the other place, but a new operation there makes older versions reject the
  log. A device that has no announcement from the maker of a link refuses it, since it cannot
  know. A device keeps 500 links at most, so that the list fits in a gossip message.
- **Versions are not kept for links.** The version goes when its history does. Keeping it
  longer would need shared state for a rare case: links last 30 days at most, and history 90
  unless an admin changes it.
- **Pool names** are not in links. The pool's id is, because names need not be unique.

| Alternative | Why not |
| --- | --- |
| A role that sees part of a pool | Needs a key and an index for each part. A second pool does that |
| A web page for people without kfs | Whoever serves the page could take the key |

## Large pools

Sending the whole index after every change would cost megabytes in a pool of 100,000 files.
The index is split into 16, 256 or 4,096 buckets by a hash of the path, depending on the
number of paths. A device fetches a small root that names each bucket's hash, then only the
buckets that changed. The list of blobs a device holds works the same way. Storage devices
cannot read the index, so they get a separate list of the blobs the pool needs, which names
every chunk of a large file. Buckets are
handled one by one as they arrive, and a member's lists are refused beyond 4 GB for the index
and 256 MB for each of the others.

A full copy counts on any ordinary member, including a reader or a storage device.
Replication and eviction use online members. Status and the checks before leaving also
remember offline copies for 30 days on ordinary devices. A transient device such as a phone
can supply a download, even the only copy, but never counts towards the target. It offers
no free space and defaults to zero automatic copies. Explicitly kept paths still download.

On a phone, only a full copy reported by another online, non-transient member counts as a
backup. Until then the phone lists its copy and keeps its own uploads even over the cache
limit. Afterwards they can be evicted like other cached files. Ordinary devices always
keep their own current files. The backup count includes unsaved edits as still waiting.
It can fall when a member goes offline. No device can prove that a peer kept what it listed.

A computer can be set to offload (`offload` in `settings.json`). It then announces itself
as transient, so its copies do not count for the others, and it evicts them. Its copies leave
only while an online storage device holds a full copy. Another computer's copy is not enough,
since two offloading computers could each rely on the other, and a pool without a storage device
removes nothing. Phones keep the rule above. Other members may have counted on the copies until
the announcement is heard, so a run evicts nothing for the first 80 seconds after it announces
the change. By then each member has heard it or taken the device for offline, and any copy such
a member dropped before that has been withdrawn, or the member is offline here. Automatic copying
is off, since copies that do not count would be made and dropped forever. A storage device
ignores the setting. Turning it off makes the copies count again with the next announcement.
Evicting stops first.

`recent` is a second key, read only together with `offload`, so `offload` stays a bool that
older builds can read. With both, copies are kept until space is needed. A limit set with
`--cache` applies as before, and without one there is no limit. Space is needed when the
cache is over a set limit, or when less than 5% of the volume is free, kept between 2 GB and
20 GB. The rounds that free space remove only the shortfall, copies of old versions before
current ones, then least recently used first.
After a round that removed something, no round runs for 90 seconds. If the disk did not get back
half of what was removed by then, rounds wait an hour, and twice as long each time that happens
again, up to a day. The blob store collects garbage only every
30 seconds, and snapshots or clones can keep the space for good, so without this a device could
empty itself. The times when files were used are kept in memory only. A restart forgets them, and
the order starts again there. Phones ignore `recent`.

An append-only log was the alternative. It needs compaction, and a device that was away for
long can fall off its end.

## Connection and transfer status

Each peer’s optional `connection` in local status comes from the paths selected for
application data on open member connections. It is `direct`, `relay` or `mixed` when
different connections use both. A standby relay does not count. With no selected path
the field is absent, as it is on older builds. This is independent of online status,
which comes from recent announcements. No addresses or routes are added to announcements.

The Mac app samples local daemon status to measure the rate of verified piece downloads.
A whole-blob fetch also reports its verified and total sealed bytes for a progress bar.
The app estimates time remaining from that fetch's own progress over successive samples.
The running pool makes a new status each second and keeps it in memory. The command line asks
for it over the control socket, so nothing is written for it. An older kfs writes
`status.json` each second instead, and the command line reads that if the pool cannot be asked.
Older versions can omit the transfer counters, and the peer protocol and disk formats are
independent of this data.

## Personal identity sync

The main Mac and iOS apps share the team-prefixed Keychain group
`io.kmbr.kfs.identity`. The CLI, volume and Files extensions do not get that
entitlement. The synchronizable generic password service uses one account per
public ID. Only the personal credential is synchronized. The app adds a new
item only when the service appears empty and never updates an existing item.
Concurrent creations can arrive as distinct accounts. A missing account can
mean a delayed sync. The user chooses which ID to restore.

The Mac app reads the private local record without following symlinks. The
bundled helper checks the binary record from a pipe and returns only public
fields. Installation verifies the selected ID again before publishing a new
file exclusively. The CLI and app continue using that local copy offline.
Deleting the synchronized item leaves independent local copies in place.
iOS uses the same Rust record decoder through the engine bindings.

## Domain discovery

Only explicit commands look up `_kfs.<domain>.`. Each TXT record identifies a pool,
a peer and a public HTTPS relay origin. Accept up to four records, each at most 255
bytes, all for the same pool. Reject conflicting records. Domain enrollment requires
an independently verified pool ID and admin endpoint ID, and selects only a configured
relay. An explicit trust command saves both IDs under the canonical domain in
`domains.json` in the kfs home. It takes the directory lock and writes the file
atomically. A lookup checks any saved IDs, even when explicit IDs are supplied.
Forgetting requires the matching pair. The Mac app checks that the saved pair still
matches the displayed selection when enrollment starts. A DNS answer alone never
authorizes enrollment or updates the saved IDs. These local bindings are independent
of pool membership and survive leaving a pool.

The Apple apps can explicitly save a domain in a separate synchronizable Keychain
service scoped to a personal ID. Each account identifies the full canonical domain,
pool and issuing admin tuple. Concurrent saves with different IDs coexist. The
apps refuse to use a synced binding until conflicts are resolved. Mac imports use
the same local trust command. Removing a synced binding leaves local pins intact.

On iOS the app checks the selected tuple again and loads the selected identity
before asking the system DNS-SD resolver for TXT records. The app rechecks
the binding after lookup. Rust checks the personal ID again before contacting
the admin and uses the same TXT parser and relay rules as the CLI. Enrollment
runs outside the queue used to stop open pools when the app backgrounds.
During admission, `enrolling/` contains
only public metadata, the owner and issuer IDs, and a device-only Keychain
reference. The final pool config reuses that reference. A retry after a lost
reply uses the original device keys. Discarding them requires the pending device
ID and refuses a published or retiring pool.

The optional Bash and Zsh function maps an explicit `cd /kfs/DOMAIN` to
`kfs path DOMAIN`. Lookup matches local pool metadata by saved pool ID and rejects
duplicate matches or a conflicting local name. The running daemon checks membership,
read access and pool ID over its local control socket. The CLI verifies the reported
path against the platform mount table. A stale status file cannot supply the path.

Only `path --enroll` (or `KFS_CD_ENROLL=1` for the shortcut) may enroll a missing
pool. It requires a live all-pool supervisor advertising mount support under the
start lock. After enrollment the CLI waits up to 12 seconds for a mount. A timeout
leaves the membership intact. No filesystem lookup performs enrollment.

The Mac app enables the shared root on first launch if the home has no saved
root preference. It checks and writes the preference under the same lock as
explicit changes. An existing `root.json`, including one that disables the
volume or selects another path, takes precedence. The CLI alone still requires
`kfs root on` or `kfs start --root`.

The shared root mounts a read-only filesystem (`~/Library/KFS-Root/KFS`
with Finder volume name **KFS** via FSKit on macOS, `~/kfs-root` via FUSE on Linux).
It reads only the supervisor’s live mounted-pool registry, local pool metadata and
`domains.json`. Mounted pools appear as symlinks under both their local name and
matching saved domains, keeping file I/O direct to each pool’s mount and usable
offline. Saved domains whose pool is not joined or not mounted appear as read-only
folders containing a plain notice file directing the user to an explicit join or
mount command. Unknown names return `ENOENT` immediately and mutations return
`EROFS`. Inode IDs are monotonic and never reused when an entry changes kind, so
FSKit push notifications (`GONE` and `CHANGED`) refresh Finder live without type
collisions. The FSKit root server uses the existing wire version 2 protocol, so
`KFSVolume.appex` requires no changes. Storage devices never register mounted pools,
and `--no-mount` disables the shared root.

The optional Mac `/kfs` shortcut uses a dedicated `/etc/synthetic.d/com.kfs.root`
manifest. macOS makes the link at boot. It has one target for the whole
machine, so the app offers it only for the current user’s default shared
volume and asks for administrator authorization. Removal checks the exact
manifest contents. Neither operation edits `synthetic.conf`. The Finder
volume works independently of the shortcut.

The Mac join sheet classifies invitations and public addresses through the
bundled helper’s ticket decoder before choosing a join flow. Both inspection
and invitation joining accept the ticket over standard input. An explicit
`--local-name` changes the name used to create the local pool configuration
after validation. The pool ID stays the same. Addresses and invitations
generated on this device carry that name in the existing ticket field.

## Compatibility

- The shared root volume stores its setting in `root.json` and runtime
  summary in `root-mount.json` in the kfs home. Older builds ignore both files,
  and the existing FSKit wire version 2 extension serves the root volume without
  protocol changes. No peer message or pool format changes here.

- Older supervisors leave the start lock empty and cannot opt into automatic
  enrollment. Older local daemons reject the new mount path request. Restart kfs
  after updating to use the shortcut. No peer message or pool format changes here.

- Personal enrollment uses an additional join request and trailing member
  operations (`Enrollment`, `EnrolledDevice`, `RenewEnrollment`). Peers that
  preserve unknown operations keep and forward `RenewEnrollment` unchanged
  without acting on it, leaving `prev`-chain rules unaffected. They understand
  the resulting ordinary admin add and key grant. Older servers cannot answer
  enrollment requests, older admins do not renew automatically, and builds
  predating unknown operations reject the updated log. Upgrade those devices
  before enabling enrollment. Existing pools create no permissions automatically.
  On first settled run with only legacy `enrollments.bin`, only permissions
  usable right now under the current key are migrated to `enrollments-v2.bin`
  and already-expired entries are dropped; `enrollments.bin` is then deleted so
  downgrading to an older kfs sees no `enrollments.bin` and fails closed.

- Storage forwarding appends three join requests. Older storage peers cannot
  take deposits and older admins cannot receive them. Direct approval still
  works between supporting peers. The storage queue is local and does not
  change the membership log or file format.

- Explicit approval adds a trailing join request and a trailing member
  operation. Older servers cannot answer the request. Peers supporting unknown
  operations forward the attribution and enforce ordinary adds, grants and
  removals. They cannot include these devices in identity-wide revocation.
  Upgrade admins before relying on the roster. Older desktop clients cannot
  resume the new three-field pending record. Automatic enrollment retains
  its two-field record. On iOS, the staged owner metadata includes the
  approval mode alongside the personal and admin IDs. An older engine cannot
  resume it as automatic enrollment. The device-only Keychain reference
  survives approval and interrupted publication. Withdrawal deletes the
  staged keys only after the admin acknowledges it. No peer format changes
  are needed for iOS.

- The encrypted name is a trailing operation. Peers supporting unknown kinds
  retain it without displaying it. Older daemons reject the new user commands.
  Role replacement and device reset use existing permission, removal and
  rotation operations. Builds predating unknown kinds reject the updated log.

- Peers that preserve unknown operations forward the personal revocation and
  renewal markers. They enforce ordinary removals and rotations, but builds from
  before `RenewEnrollment` and the equal-number competing-epoch rule only withhold
  keys from admissions with a lower epoch number and can grant keys to a device
  admitted through a renewal on an equal- or higher-number competing branch until
  an updated admin removes it. Older daemons reject the local revoke command. No
  new network request is required.

- Version 2 has its own protocol names and invite prefix, so versions 1 and 2 ignore each
  other instead of misreading each other.
- Announcements carry a version, and readers ignore bytes after the fields they know. New
  fields go at the end. One that older versions leave out is read on its own, as the list of
  cancelled links is. Its absence shows that a device cannot serve links.
- The member log is stricter: an operation has exactly one valid encoding, and one that is not
  valid makes a device reject the log it came in. The exception is a kind of operation the
  device does not know. It keeps that and passes it on, and it has no effect there. So a new
  kind must be safe to ignore: a device with an older kfs goes on as if it had not been sent.
  Contents of a new kind that a newer kfs cannot use are ignored too, never rejected, so that
  all versions hold the same log.
- A kfs from before unknown kinds were accepted still rejects the log. After
  `kfs set --history`, devices with a kfs from before that setting stop syncing with those that
  have it.
- After the cancelled links come the device's kfs version and build, then one byte saying
  whether the device is transient. Only 1 after a valid version and build means yes. Older
  readers stop at the build, after the links or before them. A missing or malformed version
  leaves earlier fields usable and the device counts as an ordinary member.
  Devices compare the builds in the latest announcements they have from members with
  their own. These builds are claims by members, used only for display.
- Next comes the hash of the listing with the replaced versions beyond the newest 30 per file,
  if there are any. An older kfs does not read it. It goes on syncing, shows the newest 30 and
  removes its copies of the others, even of versions made on it. What it sends back takes
  nothing away from the history on newer devices. An older kfs started on a newer one's data
  ignores `history.json`. After the next upgrade other devices supply what that lost.
- Older readers count every complete copy they see. To avoid discouraging a second ordinary
  copy, a phone withdraws even partial listings for blobs that an online ordinary member lists
  in full. It waits for signed announcements and verified listing buckets. A changed claim
  under review, a withdrawal or a timeout makes the phone offer its copy again. Phones never
  withdraw in favour of each other. On a clean stop the final announcement also takes account
  of ordinary members heard live during this run, even if now offline.
- An old reader can still count the phone before withdrawal, after a crash or missed update,
  or when the phone cannot see the other holder. Two phones alone can look like two copies
  to an old reader. This may postpone replication or permit eviction of the last ordinary
  copy. Upgrade all members to enforce the counting rule.
- Members treat an offloading computer as they do a phone, so builds that do not know the
  transient byte have the same limits with it. Builds from before `offload` ignore it in
  `settings.json` and keep files as before. A build with `offload` but not `recent` ignores
  `recent`, so it treats `offload` as plain offload with the old rule: a copy leaves once any
  ordinary member has a full copy. Until every member runs this version, that is what such a
  device does, so upgrade them all before relying on the storage rule.
- Running as a phone belongs to one run. Older builds and ordinary sessions ignore
  `deletes.bin`. It contains local paths and version hashes, so use a current build to
  leave a pool that has run in transient mode. Older builds leave the file behind.
- Large files need a kfs that knows them, so update storage devices first, then the other
  devices. Storage devices come first because an older one does not keep a departed editor's
  list, so it can drop chunks that the remaining editors still need.
- An older storage device does not read the bits for old versions in `wanted`, and works as
  before: once full, it copies nothing new. An older editor does not send them, so while one is
  online, a storage device takes everything on its list for current.
- An older editor or reader cannot read a large file. It sees a short file that starts with the
  notice, and it does not list the chunks in `wanted`. While a newer editor is online, its list
  keeps the chunks, so an older editor does no harm. If an older editor saves over the file, the
  file is replaced there, and the earlier version stays in the history.
- An older phone shows a large file as the notice and cannot fetch it. A newer phone refuses
  a list over 4 MiB (see Large files). An older phone that saves a large file saves it as one
  blob, which a newer kfs reads like any other file.
- An older `kfs get` refuses a link to a large file, and needs a newer kfs. A device that serves
  such a link needs a newer kfs too, so update storage devices first.

## Mac notifications

The app uses its usual local pool status poll. The conflict count comes from the tree,
so a file with a name that happens to look like a conflict does not trigger an alert.
The pools command checks free space even when a full disk keeps the pool from running.
Only the Mac holding the last known copy can warn about that copy. Its evidence is
the same remembered peer inventory used in the window.

The app saves incident times and delivery state under short device IDs in local
preferences. Time away counts toward the grace periods. After a pool starts, the app
allows a minute for devices to reconnect before checking copies or offline storage.
Missing status does not resolve an incident. Alerts of one kind due in the same poll
share one notification. No notification data is exchanged between devices.

## Updating the Mac app

A maintainer publishes a numbered alpha from `main` after choosing the package version.
The updater keeps its original download URLs so installed copies can follow the releases.
Builds are ordered by the time of their commit in seconds. The same number goes in the
app, the `KFS.json` published beside it and the kfs binary. Docker builds get it from
the workflow. A build without a known commit time uses zero and cannot be compared.

An app never installs an older build. The new app is downloaded and checked while the
pools run. They then stop as they do on Quit, and the two apps swap places in
one step, so a failure leaves the old app whole.

GitHub signs and notarizes releases from `main`, with secrets only `main` can read. A signed
app only accepts updates signed by the same developer, so a build that cannot be signed fails
instead of being published unsigned.

Installing without asking was rejected: it would unmount pools while files in them are open.

## Not built

| Missing | Notes |
| --- | --- |
| Desktop pool keys in the Keychain or a keyring | Desktop pool keys remain in `config.json`, readable only by the user |
| A passphrase on the recovery code | |
| Asking for part of the recovery code back on the command line | The Mac app does |
| An ignore file | Only names that systems make for themselves stay on the device |
| Forgetting old deletions | Their records stay in the index |
| Files of about 60 TiB or more | A chunk list would be over 64 MiB. The index allows files up to 1 PiB |
| Measurements | Index size and merge time in pools of 100,000 files and more, and encryption speed |
| Outside review of the encryption | |
| Single sign-on and an audit log, for companies | |
