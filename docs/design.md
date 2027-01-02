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
3. **The Puddle folder is enough.** Puddle does not sync an existing folder in place. That would
   take twice the space, since files are kept encrypted.
4. **Editors can delete other people's files.** History makes that safe, so it is not optional.
5. **Only admins invite.** There is no pool setting for it. In a pool made in the console no
   device invites: the owner's passkeys decide.
6. **No upgrade from version 1.** Copy files by hand into a new pool.
7. **Discovery is opt-in.** Local mDNS and the public BitTorrent Mainline DHT are independent
   (`--local-discovery` and `--dht`) and off by default for `start`, `get`, `recover` and `enroll`.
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

A record has limits, because devices refuse what is over them: 1,024 current versions, 4,096
entries in a version vector, and 8,192 in all of those with more than 16 entries. Only a hostile
member comes near. If merging would go over a limit, the device keeps what it had and
does not take over that record, so for this one path the result depends on what came first. No rule
was found that drops some of the versions, loses none and gives the same result in any order. An
edit or deletion covers the versions that its device has, which makes room there. Two devices that
are both at the limit agree again once the path was edited on each of them. An edit that would make its own vector too long covers only the versions that fit, and the others stay as
conflicts. Records over the limits in another device's list are left out, and the rest of the list is read. Older
builds refuse the whole bucket of 1 to 4,096 that such a record is in, so a device never sends one.
Versions before this could save one. At the start it is brought within the limits, with the files for
which there is no room in the history.

Clocks never decide which edit survives. They only choose which conflicting version keeps the
plain name: the newest, except that a version some online device can serve goes before one
that none can. A conflict name that would be too long, or that a file already has, is changed
until the version can be shown. Restoring an old version replaces the one that is shown, and
other conflicting ones stay. The restored one keeps the plain name, so it may get a later time than it had.

A device counts its own edits in version vectors under a random name. The name belongs to one
copy of the pool's data: a copy restored from a backup gets a new one, or it would reuse old
numbers and others would take its edits for ones they have already replaced. It is recognised
by the inode of `life.json`. A number says that its author had seen all lower ones. So a change
that leaves a version of the same name alone, such as deleting one of two conflict copies, is
counted under a second name, which that device uses for that file only. Puddle up to 0.4.1 did
not do that. Where its numbers claim too much, a version may come back as a conflict copy after
it was replaced, which is better than losing one.

**Rolling back a whole disk or virtual machine is not noticed, and can lose edits without a trace.** The
device reuses its old numbers, so others take what is written there for versions they have
already replaced, and it is not in the history either. That lasts until the device has heard
from a member that has its latest numbers. After a rollback, let it connect before anything writes to
the pool. Files that other devices have are not affected. A copy of the pool's folder put back from a backup is safe. It must not
sign member operations before it has heard from another member, see [Members](#members).

Replaced and deleted versions are kept for 90 days, without a limit on their number: with one,
a program that saves every few seconds pushed out the last good version within minutes. The
number of days is an operation in the member log, so that every device applies the same one. The record of a
deletion is kept for good: forgetting it would let a device that was away bring the file back.

The history of a replaced version is part of the change that replaces it, so a member can leave it
out, and nothing would then keep the contents. Merging still drops the version, or devices would
disagree. But each device that had it, and finds no readable and recent entry for it in the merged
record, notes it in `spared.bin`. That list is sealed like the index, is never sent, and is saved
before the index that lacks the version. Its versions count as old ones: editors name them in the
list of needed blobs, they show in the history, and they expire with it. An entry goes once the
index and `filelist.bin` are saved with a recent entry of their own for that version, as when older
history arrives later than the change. A list that cannot be read is set aside as `spared-….bin`.
If only its key was missing, it is taken in again when the key is there. Snapshots are spared with
all their files. They are listed as `name (kept 1a2b3c4d)`, and deleting one only removes it from
this device's list. Older builds ignore the file and keep nothing.

A file that is still being written is shared every few minutes, and on purpose those versions
leave no history. So a version is not spared if it came here less than an hour ago from the same
member that now replaces it, and was not known here under that name before, in any form. Then only
that member may still have it. Who made a change and when is only a claim in the list, so it does
not count: a member could announce an old version of somebody else as its own, and then delete it.
Each device goes by what it saw itself, and by a clock of its own that nobody can set and that goes
on during sleep. It remembers up to 50,000 such versions, in memory. Without room, and after a
restart, the version is spared. At worst a copy of it is kept for a while.

The list has no limit, and no change is ever refused because of it. A limit has to refuse changes
or drop versions when it is reached. To a device that was away for long an honest deletion looks
like a bad one, since the history of both is old or has expired, so it would refuse honest changes.
And whoever can fill the list could choose which versions are dropped. A limit would not protect
anything either: a member has to send a version before it can be spared, which costs as much as
an entry in the history, and that has no limit. Both expire.

An entry is one version: the same encrypted file, key, contents and size. A member can claim the
contents of a file with a key or blob that nobody can read, and that is another version. Both have
the same ID, which comes from the contents. The history then shows the one that can be read, and
restoring by ID takes it. Best is one whose key opens the blob here, with all its chunks here or on
a device that is online. Next is one that another device offers, since a key cannot be tried on a
blob that is not here. Of a large file only the chunk list is opened, so this does not notice other
contents in its chunks.

A wrong clock must not cost history. An edit is never dated before what it replaces or before
the time that other members' announcements show. The time of the only other member is believed up to a year ahead, or in
full on a device whose own clock says it is before 2025. A clock that is before the time this Puddle was
built is plainly wrong, as on a board without a battery. The device then goes on from its own
last change. This does not help a device without a change of its own here that hears from nobody,
if its build is older than the keep time: what is replaced there is dated to the build, and expires
once the time is right. A device drops old versions only while
members that are online agree on the time, unless it is the only member. Until then it also
shows and restores all of them. The newest
announcement of a device wins, so one whose clock was ahead continues from its own last
announcement, which other members send back to it.

A device counts as online only after a live announcement with a higher number than any before.
The same signed bytes prove nothing, since anyone can repeat them: a lost device could seem to
still hold its copies. So a device that was first heard of second-hand shows as online from its
next heartbeat, within about ten seconds. A member can still hold back an announcement that
others did not hear and pass it on later, which makes its author look online for that moment once.

Each device saves its index as blobs. Before replacing `index.json`, it commits the local
file blobs, index buckets, root and their tags to the store in its power-loss mode. The
index pointer, keys and member log are each written to a private file and synced before
rename, then the directory is synced. If a sync fails, the publication failed and is tried
again. The old and the new index both point to committed blobs.

The index has the key of every file, so a device that loses it is left with encrypted files that
nothing can open. `filelist.bin` is therefore a second copy of it outside the `blobs` folder,
encrypted with the same key. It is written when Puddle stops and at most every ten minutes, since
it always costs as much as the whole list. Puddle uses it only after finding that the published
list is missing or damaged, never after an error that may pass. It adds every part of its
lists that is still in the store, which has the long history too. Changes of the last minutes may
then be missing until another device sends them. So for 30 days the device drops no blob that the
list does not name, and it counts its writes under a new name, since it may have used the next
numbers already. The storage devices still have the list that this device announced last. So it
announces nothing until it has read the newest one that they name, for at most ten minutes, or until
the device that came last had 15 seconds to name one and did not. A restart goes on with this.
It asks with an announcement numbered 0, which older versions ignore. Those send the last
one only when a device connects. A missing `index.json` is a loss too, and not a new pool, if either is there.

The index has the newest 30 replaced versions of each file. The others are in a second listing, which `history.json` points to. It is split by
path and by the day a version was replaced, so saving a file with a long history sends that
day again and not all of it.

In that mode the store flushes the whole volume when it opens, which iOS does not allow an
app to do. There, `src/store_flush.rs` answers the call and syncs each of the store's files.

## The mounted folder

On Linux a folder that cannot be mounted does not stop the pool: a server without `/dev/fuse` still
stores copies, which other devices count on, and tries the folder again every 30 seconds. On a Mac
the pool stops with the reason, which the app shows, as when its extension is off.

The mount shows the pool's tree with the `work` folder on top. A file being written or edited
is a plain file in `work`. Anything else is decrypted as it is read.

- Opening a file to write copies it into `work` first, which may download it. Opening it to
  replace all of it skips the download.
- An open file keeps the version it was opened at. When another device changes the file, its
  name gets a new file ID and shows the new version to whoever opens it from then on, as when a
  file is replaced on a disk. A write through the file that was open before goes to a copy of
  the version it opened, and is shared as an edit made apart: both stay, one under a conflict
  name. Writing it into the new version instead would replace that with a mix of the two. A
  file that a program keeps open in `work`, such as a log, stays there while it is open, so a
  change from another device likewise becomes a conflict with what is written next. A file
  that is closed after its name came to show another version keeps its own until the system
  forgets it: a program that mapped it can still have pages to read and to write. At most 256
  closed files are kept so.
- Folder changes, deletes and renames are recorded at once. A rename moves no data. A folder
  cannot be renamed to where a path below it would be longer than 1,024 bytes: those files
  would be deleted under the old name and fit under no new one. Nor to where a file in `work`
  would have a longer path than its disk takes, which on a Mac is 1,023 bytes with the path of
  `work` itself: the file could be neither opened nor shared. The scan passes over such a path
  and logs it, and shares the other files. What it passed over counts as not shared, for the
  status and before the device leaves.
- A Mac's disk takes `README.md` and `Readme.md` for one name, and so the two ways of writing
  an accented letter. A pool tells them apart, so `work` can hold only one of such files at a
  time. Before one is put there, a shared copy of the other is removed, and a folder that holds
  only files of this device takes the wanted spelling. A file takes the place of a folder only
  if nothing but shared copies was in it, and never renames it. While the other is still being changed,
  the operation waits up to six seconds for it to be shared and then fails. A file cannot be
  moved into the folder whose place it has. Both can always be read. A name that a Mac program writes with the other form of an accent means the file that
  is there, unless the pool holds both forms.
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
  and first had to download it. The history is what brings files back.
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
  in the file list, without fetching the contents. On platforms without symlink support it shows as a small file with the
  target in it. If someone edits that there, it becomes a file everywhere.
- The system follows links on the computer that reads them, so a link that leaves the pool could
  have a program there change any file of the user. Puddle refuses to make one, and to say where
  it leads if another device made it or it was moved. ".." may only come first in a target, as
  after another link it goes up from an unknown place. Links in a trash stay on the device and
  may lead anywhere, so a shared one may not lead to a name that stays on the device. A member can
  still share a link under such a name, so only a link found on this disk may lead out.
- A new link goes straight into the index and never into `work`, where Puddle itself could follow
  it. When a device leaves the pool, links are saved as links.
- Changed contents are found by a scan every two seconds, and published once the file has
  stayed the same for one full scan.
- A file that keeps changing is shared every five minutes anyway, or it would be on one
  device for as long as a program writes to it. Large files wait longer, one second for each
  256 KiB, because all of it is read and encrypted again. Only changed chunks are sent.
  Puddle encrypts a copy made in one moment, as contents must not change while they are
  encrypted. On Linux, changes through the mount do not wait for the copy of a file over 64 MB,
  so it can mix two moments. The next such version replaces the last one without putting it in
  the history, unless another device edited it.
- The readable copy normally goes away about a minute after the last change. This spares
  editors that save often from encrypting and decrypting each time. When Puddle stops,
  it removes unused copies without waiting for that minute. An edit stays until
  its index is safely on disk. A copy goes only when the file list has its very version,
  current or in the history, and the encrypted copy of that is whole on this device, with its
  file there, or on one that stays. A version that the list had once, which `work.json` notes, and
  no longer has was replaced: its copy goes too, or an old or deleted file would come back for
  everybody. The note does not count for a list that came from its copy. A copy of a version
  that the list never had is all there is of it, and is shared again like a changed file. If no
  whole encrypted copy of a current version is known, here or on a device that is online, the
  readable one is encrypted again, with the pool key that the listed copy was made with, so the
  list does not change. Until then it counts as not shared, also for `puddle leave`. A copy of which
  only the time changed, while others replaced or deleted its version, is no edit.
  Failed publications are retried. A file that cannot be
  encrypted, as when the disk is full, is tried again after ten seconds and then after twice
  as long each time, up to ten minutes, or at once when it changes.
- `work.json` lists the files in `work` with the version each started from, which is the
  one its next version replaces. It also names the versions imported since the last one that is
  known to be in `index.json`. After a crash the newest of them that the saved list has is what
  the file started from. A change to one file is added to `work.log`, so that the
  list is not written in full for each file. The log starts with the hash of the `work.json`
  that it continues and counts for no other, so a version without it reads the list as it was
  last written in full. A clean stop writes the list in full and removes the log, which such
  a version would leave behind when the device leaves the pool. If the list cannot be written
  then, the log stays. Neither is forced to the disk. A file that a crash leaves without an
  entry counts as new, and is kept beside the version it replaced. At a start, entries whose
  file is gone are dropped, and the scan checks the files again if the list was lost. After
  a start from `filelist.bin`, every file whose version that older file list does not have is
  marked as changed, and the list is written before anything else. Such files wait up to two
  minutes for the lists of other devices, which may have the version or a later deletion. A copy
  under a name that was never shared, as after a crash right after its folder was renamed, is
  removed once its version is in the pool under another name.

`puddle keep` saves paths in the pool's private `keep.json`. They stay on this device.
A mark belongs to a name, so a rename needs no special handling and a replacement at
the same name is kept. The live tree gives the current blobs under each marked path,
including visible conflict copies. Names are compared in NFC. Eviction waits for this
set to catch up after a change, and for every chunk list in it. Downloads do not wait for a
missing chunk list: one file that no online device has must not hold up the others. History and snapshots get no extra protection.

The console can set or remove the mark on the whole pool (`set_offline`), for a portable computer
that should have every file but goes away too often to count as a copy. Like the cache time it is a
local setting and stays out of the member log, where older versions could not read it. A device
reports `offline` if it knows this order, and the console offers it only then. Making a device a
computer (`set_fallback`) works the same way: the device reports `fallback`. A device that has not
joined cannot take it yet, so the console keeps the choice and offers the order once it reports.

Marked copies go first in the same queue as replicas, even on unstable devices. They
count against the cache like other copies but can exceed the limit. Background copies
reserve their missing bytes and leave 256 MiB plus room for overhead on disk. The space
offered to peers is bounded by both the cache and the disk after reservations. A long
copy checks the disk again before asking for each piece.

On a Mac, pools are mounted in `~/Library/Puddle`, out of sight. Each pool is a file system
extension (FSKit) volume with the pool's own name. It is a local disk, and no server is
involved. The earlier NFS mount always showed the socket path as the server's name.
Both pools and the shared Puddle volume mount with `nobrowse` to keep drive icons off the
desktop without changing how Finder shows other disks. Once the shared volume mounts,
the Mac app uses SharedFileList to add its path to Finder’s Favorites. This API is
deprecated, so the app also opens the mount paths directly. It remembers a successful
addition or an existing Favorite in user defaults so removing it in Finder sticks.
A File Provider extension, as cloud drives use, was still rejected: macOS would keep readable
copies of files on disk. While Puddle is stopped the mount folder is removed, so that nobody saves
files in what only looks like the pool.

The extension is a thin client. It connects to Puddle on a socket in the app group's folder.
Only the user can open the socket: it is mode 0600, and Puddle accepts only peers with the same
user ID. The extension holds no keys and no pool logic, and
its sandbox gives it no network access. It forwards each file operation,
and Puddle does the rest. A write is answered only once it is in the `work` folder. A sync
hands the file to the drive, which may still have it in its own cache. Emptying that for each
file makes copying many small files several times slower, and a program cannot ask for it:
FSKit passes no `F_FULLFSYNC` on. So Puddle empties it once, a second after files were
synced. When a
file or folder changes on another device, Puddle tells the extension, which drops what it had
cached. Linux uses FUSE, where a sync reaches the disk before it is answered.

The CLI has its own control socket. On Linux it uses the pool home if the socket path fits.
Otherwise it uses a short name under the user's private temporary directory, as on macOS.
With a shared temporary directory it makes a private subdirectory. If the name still exceeds
the system limit, the error asks for a shorter `TMPDIR`.

`puddle set --mount off` unmounts a pool that keeps running (`mount` in `settings.json`). It is
separate from ejecting, which macOS and other programs also do, and which Puddle undoes. Puddle
never forces this unmount: a program with a file open could then not save it, so Puddle keeps
trying until the pool is no longer in use.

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
  them, and iOS tries again when the app lets go. If someone opens a file while the app works with
  nothing on screen, the extension asks for the pool and the app closes it, except during an
  add that iOS shows.
- **The list is as new as the app's last run.** The extension does not hear of changes from
  other devices. A file that changed since then is fetched as it was, if a device still has it.
- **Edits go into a journal.** The extension encrypts what was changed, and it is on the disk
  before iOS is told that it is saved. The extension shows the list with the journal on top.
  The app makes the changes in the pool in the same order when it runs, so other devices get
  them the next time Puddle is opened or syncs in the background. Each change is marked before it is made, and
  again once the pool has saved it: after a crash the app checks what is in the pool instead of
  making it twice. Each change also holds where its items were, as a list that is made again gives
  them other IDs. A change that cannot be read holds up the later ones until the user discards
  the changes, and the others can be saved as files first. A journal that is damaged as a whole is set
  aside as `damaged-….sqlite`, and a new one takes its place, so that later changes go on. The app
  says so until the user discards it, and what can still be read of it can be saved first. iOS then
  lists the pool anew, as nobody knows which items the lost changes were about. If such a journal can be read
  in full at a later start, it is taken back, but only while nothing was ever added to the new one: its
  changes have to come first.
- **An edit from the Files app never replaces what it did not start from.** If a file has
  changed in the pool meanwhile, both versions stay. If the name of a new file is taken it
  gets a number, and if its folder is gone it goes to the top folder. An edit of a file that
  another device deleted, renamed or moved becomes a new file, since iOS deletes its own copy when
  it hears that the file is gone. A deletion does nothing if the file has changed since.

iOS keeps readable copies of files it opens. For a manually joined pool, the user
chooses **Show in Files app**. For a console pool, the signed device setting
(`mount`) decides. Before either turns it off, the app asks iOS to hand over its edits, and the
pool stays in the Files app until iOS has done so and the pool has saved the journal. iOS may never do so,
as when this device may no longer edit, so the user can go on without those edits. iOS has no way to
remove a place and keep what it still holds. For the same reason no place is removed while
a pool that is turned on cannot be read.

The app does as much as iOS allows with nothing on screen:

- **When the user leaves** it keeps its pools open until other devices have what was changed,
  for at most about 25 seconds.
- **Files the user adds** may take longer. iOS then shows the progress and a way to stop it, and
  the app goes on until another device has them, nobody takes them, or iOS or the user stops it.
- **iOS wakes the app now and then to sync:** for about half a minute, and for some minutes while
  the device is idle. The app opens its pools, makes the changes waiting in the journals, and
  closes them again once other devices have the files and it has heard what is new, or when the
  time is up. It leaves a pool alone that the extension is using. After an edit the extension
  asks iOS to do this soon, if iOS lets it ask.

Each pool counts on its own, so one that nobody else has open does not hold up the others. Adding
that stopped because the app had to close goes on by itself the next time, up to five times. A file
over 100 MB waits for a longer run or for the app to be opened. What the user stopped waits for
them. iOS does not say who stopped an add that it showed, so that waits as well. Files that wait are kept as they are, with the same protection as the pool's keys, as the
device is often locked when iOS runs the app.

iOS decides when it wakes the app, and never does after the user closes Puddle in the app switcher
or turns off Background App Refresh. So a phone cannot be counted on to hold a copy for others.

## Members

The member list is a signed log of operations that only grows. Every device works out the
same list from the same operations, in whatever order they arrive. Each operation names the
one before it by the same author.

- **Connections.** The transport proves which device is at the other end. Each side checks it
  against the member list, which is what makes removal real. Only asking to join and
  downloading a file with a link are open to others. A device answers up to eight join
  requests at once and up to two per device. A nonmember has five seconds to send its request.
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
- **An invite that stops counting** because its maker was removed by somebody who had not heard
  of it takes the device off the list, without a removal. A device that reaches nobody asks up to eight
  members where it stands. If those that answer do not list it, it shows a notice. It only tells, and
  changes nothing: an admin that was away may simply not have heard of it yet. One member
  that does list it is enough, so a single dishonest one cannot cause this while another answers.
  Once its own list drops it as well, it has no role left and waits with the same text.
- **Having the key is what makes an admin count.** Such an extra device could hold an admin
  invite. So a new pool key, history setting or copy target only counts from a device given the
  key by the recovery code, or by a device that was itself given it that way. A device let in
  by an admin without the key is not handed it either. This needs no clock and does not depend
  on order. A new admin can invite once it has the key, usually within seconds.
- **Size.** The log holds 20,000 operations and 32 MB. Anybody can sign operations and any
  member can pass them on, so beyond that a fixed order decides what stays: the root's, then
  admins' and joins, then other members', then strangers'. Within a group every author gets
  the same share.
- **Removal.** It names the last operation of the removed device that still counts, so the
  device cannot rewrite its past. If it held the pool key, a new key is sealed to the
  remaining devices. The removal stands even if the key cannot be changed at that moment; that
  is tried again until it is done. A member that has not heard of the removal keeps serving the
  device until it does.
- **What a removal takes from others.** The cut also voids a key that the removed device handed to
  somebody the remover had not heard of. That device gets nothing new, as its invite predates the
  new key. To read the file list that it saved itself, at the start and when it leaves, a device
  therefore tries every key that was ever sealed to it, also by operations that do not count.
  Otherwise the only copy of a file could not be opened any more. What is encrypted now never
  depends on those keys. A storage device opens none, also if its own invite stopped counting: a
  device off the list needs an invite or admission in the log with a role that gets keys.
- **A number used twice.** Two operations by one author with the same number are both void, or a
  removed device could rewrite its past. An honest author can do that too: an admin restored from
  a backup does not know what it signed since, and the recovery code can be used on two devices
  that are out of contact. If one of the two was a removal, the device is a member again. Counting
  both instead is not possible, because older versions would work out another member list and another
  current key. So replay stays as it is, and the members do this:
  - A copy restored from a backup signs no operation, and does not help with the recovery code,
    until it has merged the log of a member that it hears from live. `restored.json` records that
    across restarts. The only member of a pool has nobody to wait for, and `puddle members --alone` says
    that no other device is left. This cannot help if that member is behind as well, nor if the
    backup is from when the device was the only member: it then finds nobody else in its list, and signs.
  - Every device finds the same void removals in the log. While somebody who signed one may still
    remove that device, nobody hands it a key or seals a new one to it. Void removals by others are
    not looked at: a removed admin could otherwise keep the key from everybody.
  - A device that finds its own removal void signs it again under a new number and then changes
    the key. The key always changes, because an older version may have handed it over meanwhile.
  - Any removal of such a device, also by hand or by another admin, cuts it where the void one
    did. So nothing counts that it did while it was back, such as its invites and removals.
  - Nobody can do that for the recovery code. `puddle status`, `puddle members`, their `--json` output
    (`removal_undone`), the Mac app and the log name the devices until somebody removes them again. They
    still have the key from before. Changing it at once was rejected: an older version would
    hand over each new key, and each time the key would change again.
- **A new key** is sealed to at most 256 devices at once, and the others are granted it
  afterwards. At most 256 older keys travel with it, taking turns between the members that made
  them. Every key opens the older ones that came with it, so the rest are still found.
- **Admins** can remove other admins only if they brought them in, directly or through
  admins they brought in.
- **The recovery code** is the pool's first admin, kept offline.
- **Console orders (optional).** An admin device keeps its own
  passkey public keys, RP IDs, origins and organization IDs in a private local
  file. A local `puddle passkey add` shows a check code derived from the key
  and the derived pool ID, and asks for that code before saving it; `list` and `remove` use the same
  local record. This is per admin device rather than a member-log operation:
  it gives each admin an independent way to revoke a browser credential without
  changing the pool's authorization rules or exposing credential IDs to storage
  members. A removed admin cannot execute an order because the device checks its
  current role again. Its local passkey list remains on disk; if that same device
  key becomes an admin again, remove unwanted passkeys locally. Different admins do not merge passkey lists; register or
  revoke a credential on each admin device that should accept it. Older builds
  ignore these local files, so a mixed-version pool retains the same member log.
  Each linked device reports its own public key in the pool, and the key of the
  person it was enrolled for, because an order has to name them. Each key signs
  the service URL, the machine's ID there and the derived pool ID, so one member
  cannot report another's key as their own and have the wrong device removed.
  A service that checks nothing can still mislabel a target. The executor checks
  its member log, never the report.
  A linked admin device that trusts a passkey keeps one request for orders open,
  so an approval takes effect within seconds rather than at the next report.
  An order binds the organization, derived pool ID, one executor, exact target
  keys and values, random ID, issue time and expiry. The challenge is BLAKE3
  `derive_key` over the canonical encoding in `tests/order_vectors.json`.
  The executor checks ES256, exact origin and RP ID hash, user presence and
  verification, then records the order ID durably before acting. A journal entry
  also keeps the issue time for each action and target, so an earlier signed
  setting cannot overwrite a newer one when a server reorders delivery. A crash
  after the record but before the action loses that order: the admin must sign a
  new one. A record is written at once, and taken back if the disk is full. One that was cut
  off is filled up with zeros: its order did not run, and any order that its ID could name stays
  refused, while others go on. An order that is delivered again after it was used up is
  reported as done while the value it asked for is in force, and otherwise refused, since it would
  undo what was decided later. No local clock participates in member-log
  merge. WebAuthn signature counters are not used as replay protection: synced
  passkeys commonly report zero, and the durable order IDs provide it instead.
  In a pool that was not made in the console, an order can only change the
  executor's own settings, remove a member, or revoke a person.

### Pools made in the console

A device links once, by browser approval or an organization admin’s sign-in key.
Both ways save the same machine token and pin the same first passkeys. Before sending
a key the device saves a private random seed and derives a retry secret from it, the
console address and the key. A lost reply can then be retried after a restart. The
console can replace the token of that same device until the token is used, while the
key is valid. Sign-in changes no pool and issues no pool key. From then on any pool can be
sent to it, with nothing to type there.

On iPhone and iPad the app checks for orders and welcomes
while it is running, including during its existing background sync. A paused app
leaves work waiting until it runs again or the order expires. The Files extension
has its own engine build without the console client.

The phone signs in through the browser. It stores the pending poll secret or the
machine token, pinned passkeys and current join key as one device-only Keychain
record. It replaces the pending record before using a token and saves new pool
keys in the existing per-pool Keychain records. If the console ends the link, the phone keeps
the passkeys it trusts for the next sign-in, like a computer. Only Sign Out forgets them.

All members are equal, apart from backup servers, which never get the key. A server is only a
member that is told to keep everything. The owner's passkeys decide who is in the pool, not any device, so there is no
admin device to lose or to steal.

- **Founding.** The device named in the order makes a root key, as for any pool. The root admits
  itself, then signs a `Founding` operation: the owner's passkeys and the signed order that asked
  for the pool. Its presence switches that pool to other rules, for good.
- **Who is a member** is a pure function of the log. Members are the devices in the founding order,
  in each `Ordered` operation that adds devices, and those the root added with the recovery code.
  An order counts if a founding passkey signed it for this pool and any device that was ever
  a member wrote it down. It does not matter which, because the passkey approved it, not the device.
- **Backup servers** have the storage role. Order 14, `add_backups`, lets them in, and not a role
  in `add_devices`: older versions reject the log when an order in it has a field they do not know, and
  give the key to every device that an order they do know lets in. An unknown kind of order is kept
  and has no effect. The members with the key are worked out first, without looking at
  backup servers, so all versions agree on who may have and make the key. Then the backup servers are added.
  Only what members with the key write down counts: orders, pool keys, grants, copies and history. A
  backup server's own entries count only for its name and its leaving. A device that orders name both ways is
  neither, until an order removes it: which order came first cannot be told from the log, and it may
  have the key. So one only becomes the other by being removed and joining again with new keys. The key
  changes once if such a device has it. A later grant does not count: an older version takes the device
  for a member and grants it every new key, so the two would change and grant it for ever.
  `create_pool` names only members with the key, so a backup server is added to a pool by a second order.
- **Removal is final**, by order, by the root, or by the device itself. An order that waited, or
  arrives late, can then never undo a removal, whatever the order of arrival. A computer
  comes back with new keys. The device that carries out a removal changes the pool key at once, unless
  it removed a backup server, which never had it.
  Keys made by a removed device no longer count as the pool's key, but open old files.
- **Time.** The executor checks the expiry before it writes an order down. The log has no clock,
  so nobody checks it afterwards: a dishonest member could write down an expired order. That gives
  nothing the owner did not approve, and removal still wins.
- **Settings** of a device travel in the orders too. The device applies its own; the others read
  only whether it keeps everything, to count it as a copy. A backup server takes only its space limit
  from an order, and no order about the pool. Phones report
  `kind: "phone"` and no complete copy or keeper capacity. They use a bounded
  on-demand cache for both `all` and `used`. `recent` uses the same limit
  and evicts least recently used eligible files first. The device applies the
  signed size limit, or 5 GiB by default. Cache time is a separate local
  order (tag 3), verified against the founding passkeys and recorded in the replay journal.
  Older devices refuse it. Adding a field to signed settings would make an older member
  unable to read that order in the log. Instead only reports include `cache_days`, including
  zero to advertise support without setting a time limit.
- **Pool storage.** A member advertising `can_set_copies` checks the founding
  passkey on order 10, which signs the current and requested targets as two bytes.
  Under the member writer lock it checks the current value and consumes the order
  before issuing the usual local `SetCopies` operation. Only that operation goes
  into the log, so 0.4.0 peers can apply it. Reports include the missing replica
  bytes from status so spread copies count even without a complete device.
- **Sizes in reports.** A storage device only knows the sizes of encrypted blobs, and reports their
  sum as the pool's size. The others report the size of the files, and in `stored` what the storage
  device would count. The console compares a copy only with sizes of its own kind, and counts it only if nothing any device says
  speaks against it: it has to match the largest of both sizes, from one device that reported both, and
  whatever an online device reports. Otherwise each could have heard of a file that the other has not.
  A device on an older version leaves `stored` out. Beside a storage device nothing is then known
  of the copies, and the console says which device to update. While every editor is away, a
  storage device goes by what they last said to leave out old versions.
- **How long old versions are kept.** Order 12 signs the current and requested days, four bytes
  each, with 0 for ever. It is checked and carried out like order 10 and leaves an ordinary
  `KeepHistory` operation. A report of `history_days` gives the current time and says that the
  device understands the order. The console asks for consent before a shorter time, since the
  versions it removes cannot come back.
- **Size.** Approved orders, and that a device left, are the last things dropped from a full log,
  next to the root's operations. Each counts once, so a member cannot push them out with repeats.
  Orders are stored as the canonical JSON that was signed. A welcome holds all of them and may be
  256 KiB, so a pool can add and replace roughly a hundred devices, one order each. After that it
  needs a shorter form.
- **A key that nobody has.** Any member can announce a new pool key, also a false one. Until that
  member is removed, no device can be added. Removal therefore does not need the current key.
- **Keeping less.** A device that is told to stop keeping everything drops nothing until the
  others have had time to hear of it. Otherwise it and another keeper could go by different rules
  and both drop the last copy.
- **Join keys.** A linked device makes the keys for its next pool ahead of time and reports the
  public halves with a signature. They are used for one pool only, so pools cannot be linked by
  their members' keys. An order names a device by those keys.
- **Pinned passkeys.** A device takes the owner's passkeys from the service with its approval,
  or the first ones offered later if there were none, and never changes them after that, also when it signs in again. If none of them is offered then,
  it refuses and shows both lists. `puddle down` forgets them. A pool made there trusts exactly
  these.
- **Welcome.** The executor seals to each new device the pool's ID, some addresses and the
  operations that prove its membership, and signs that. The service passes it on. The device joins
  only if the sender is the executor named in the order, and every founding passkey is one it
  pinned. The first check is needed because the service has the order as well, and could found
  a pool of its own with it. The welcome has no pool key: that comes from a member over the
  ordinary connection, once both are online. It names the role, and the device refuses one that
  differs from its order.
- **Another organization's pool** trusts passkeys that the guest's device never pinned, so that
  device needs its own owner's word first. Its passkey signs `accept_pool` (tag 11) with the pool's ID and
  the settings there. The ID comes from the root key that signed the founding passkeys, so it settles
  whose orders count. The device joins only that pool, with those settings, and only if the
  pool's owner signs an ordinary `add_devices` within 7 days. It may fetch that up to 30 days later.
  Members on older versions need no change. Joining uses the consent up, and `puddle leave` makes
  sure of it, so the owner cannot bring back a device that left. The consent is for the device, not
  for its join key at that moment: joining another pool first changes the key. The device takes
  orders only from its own organization, so the pool's owner cannot send it `set_device`.
  The consent never enters a log. The guest's passkeys have no say in the pool, which is why the
  device's settings there cannot be changed later without joining again. The consent does not say that
  the device gets no key, so a guest's device cannot be a backup server.
- **Interruption.** A new pool is prepared in `making-pool` and appears under `pools/` in one rename.
  What is left to do is a file in it: `welcome-<order>` until the service has the welcomes,
  `recovery.key` until the code is saved. Orders are repeated safely: the log is asked first
  whether it was done. An order in the log is finished even after it expired.
- **Recovery backup.** The browser derives a P-256 key from the passkey (WebAuthn PRF) and
  registers its public half. The device that made the pool seals the recovery code to it with
  HPKE, bound to the pool and the passkey, uploads it once, reads it back and then deletes its own copy. The
  service refuses to replace a backup, and can still lose it. Without such a key the code stays on that device, and
  `puddle leave` refuses until `puddle recovery-code` has shown it.

- **People.** The owner of an organization can invite others with a link that works once, within seven
  days. An invited person links their own devices, and can approve nothing. Access is per device and
  for a whole pool: an order adds the device, which then has the key and is an equal. Read-only
  access is not offered, since nothing in such a pool would enforce it. The console refuses to remove a person
  while it knows of a device of theirs in a pool, because that would not take the device out.
- **Changing passkeys.** The passkeys in the `Founding` operation never change. Deleting one in the
  console stops new orders there, but pools and devices still trust it, and a new one works only
  for pools made by devices linked after it was added.

## Encryption

- **Time Machine leaves the Puddle folder out.** The keys are in it beside the encrypted files, so
  a backup of it would open every pool. Puddle sets the attribute that `tmutil addexclusion` sets
  on the folder when it makes it, and on one from an earlier version whenever a command runs.
  The Mac app does the same for its log, which names files. Leaving out only the files with keys
  was rejected: a restored pool folder without its keys cannot be opened, is not listed, and is
  in the way when the Mac joins again. The price is that Time Machine cannot bring back a file
  that only this Mac had.
- **Each file has its own key,** made from its contents and a secret that storage devices do
  not have. The same photo added twice gives the same encrypted file, so it is stored once
  and fetched from every device that has it. Without the secret, nobody can test for a known
  file.
- **The file must not change** between computing its key and encrypting it, or two contents
  would share a key. Puddle hashes the file, then hashes it again while encrypting, and gives up
  if the two differ.
- **Contents are cut into 64 KiB segments,** numbered and with the last one marked, so none
  can be moved or cut off. Seeking in a video fetches only the parts it needs. The cost is 16
  bytes for each segment.
- **Blobs are named by the hash of their encrypted bytes,** so storage devices can check what
  they hold. `puddle verify` streams each complete file blob from the local store and hashes
  it again. It bypasses the swarm so a check cannot fetch data or refresh cache use.
  The daemon's inventory determines which copies to expect. A rename or restore can
  make this device the latest author without it ever having read the file.
- **Every copy is checked about once a month,** at 20 MB/s at most, and at once when reading it
  fails. `checked.json` holds how far the check got. Phones skip the monthly check, but
  replace a copy that could not be read: at once while the user waits for it, and otherwise in the
  background, where tries without a good copy get rarer, down to one in ten minutes. The Files
  extension replaces the copy it is reading. A damaged
  copy is announced as a partial one, so nobody drops a good copy because of it. The
  replacement is fetched into a separate store and checked there, then takes the place of the
  damaged copy in one rename. Until there is one, the damaged copy stays: most of it may still
  be readable. Deleting it first was rejected for that reason.
- **A file that disappears is noticed within a minute or so.** The store's database goes on
  listing a blob whose file somebody deleted. Puddle compares the two when it starts, when the
  folder of the blobs changes, and every half hour including the sizes. Lost copies count as damaged
  and are fetched again together. If the database itself goes while the pool runs, the pool stops
  without deleting any readable copy, starts again with an empty store and fetches everything. One started with `--pool` ends, for
  systemd or Docker to start it again.
- **Nobody drops a copy on another device's word alone.** Before a device deletes a complete blob
  because others have it, those others each send a random 1 KiB piece, which is checked against the
  blob's hash. One that cannot is not counted for that blob. This is an ordinary download, so
  devices of any version can answer. It always finds a lost file, and a truncated or damaged one only
  if the piece is from the bad part.
- **Names, folders, dates and file keys** are in the index, encrypted with the pool key.
- **The pool key** changes when a device that held it is removed. Only the index is encrypted
  again. Files keep their keys, because the removed device could already read them, so removal
  is quick however large the pool is.
- **Only the encrypted copy is kept on disk.** A readable copy exists only while a file is
  being edited. `puddle leave` therefore needs free space to decrypt into. It writes each file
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
- **The list.** It starts with a readable notice, followed by each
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
  still release a surplus copy under the normal placement rules. It retries a failed read after 15 seconds.
  `puddle info` says that the chunk list has not been read on this device, so it is not known
  whether a storage device has all of the file. A damaged local copy of a list is repaired like
  any other damaged copy.
- **Departed editors.** A storage device keeps a departed editor's `wanted` list for 30 days.
  After that it keeps it while a remaining editor does not know chunks or has not published
  `wanted`. The list is in `departed.bin`, with the time of the last departure and a checksum.
  Editors that already merged the departed editor's last index need that time to publish what
  they need of it.
- **What a departed editor had not passed on is lost.** Only devices with the pool key can merge
  its index, and none accepts the list of a device that is no longer a member: it could have
  changed it after it was removed, and nothing signed before the removal says which list was
  its last. Every device lets go of the listings it kept for a removed member. So `puddle leave`
  refuses until other editors' published lists hold every current version and conflict in this
  device's list. History is not compared, since each device prunes it by its own clock. An older
  build's list is read the same way. `puddle remove` can only warn, when the removed device was
  not online or its last list was not read. A removal in the console does not warn.
  If `departed.bin` is damaged, the device keeps every copy. It saves the time it found the
  damage, and the same rule clears the flag and removes the file. Nothing is evicted until then.
- **After a restart.** A storage device drops nothing as unneeded until it has the `wanted` list
  of every editor it had heard from. A blob that only one of them needs is in no other list.
  `peers.bin` says who they are, and is written as soon as a new editor's list arrives. Later
  heartbeats change only times and free space, so it is written again only when something else
  changes, and once an hour. If it cannot be read, the device waits for every editor in the pool. An editor removed before its
  list was read counts as a damaged `departed.bin`.
- **Old versions.** After its blobs, each bucket of `wanted` has a bit for each one that only
  old versions need. A device copies those only once every current file it should hold fits.
  Old versions still have the pool's copy target. A device that cannot free enough space
  without losing a required copy reports the shortage in `puddle status` and its log.
- **Limits.** Anyone who can edit may list files with any number of chunks, so a device keeps track of
  32 million chunks at most, about 1.3 GB in memory and enough for 32 TB in the smallest ones. With more it says so in its
  log, evicts nothing as unneeded, and keeps the last published `wanted` list with what it knows added.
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
  would have been the other place, but the versions of that time rejected a log with an operation
  they did not know. A device that has no announcement from the maker of a link refuses it, since it cannot
  know. A device keeps 500 links at most, so that the list fits in a gossip message.
- **Versions are not kept for links.** The version goes when its history does. Keeping it
  longer would need shared state for a rare case: links last 30 days at most, and history 90
  unless an admin changes it.
- **Pool names** are not in links. The pool's id is, because names need not be unique.

| Alternative | Why not |
| --- | --- |
| A role that sees part of a pool | Needs a key and an index for each part. A second pool does that |
| A web page for people without Puddle | Whoever serves the page could take the key |

## Large pools

Sending the whole index after every change would cost megabytes in a pool of 100,000 files.
The index is split into 16, 256 or 4,096 buckets by a hash of the path, depending on the
number of paths. A device fetches a small root that names each bucket's hash, then only the
buckets that changed. The list of blobs a device holds works the same way. Storage devices
cannot read the index, so they get a separate list of the blobs the pool needs, which names
every chunk of a large file. Buckets are
handled one by one as they arrive, and the mount gets its turn every 50 ms while one is merged. A member's lists are refused beyond 4 GB for the index
and 256 MB for each of the others. Each bucket is refused beyond 64 MB, so an index whose buckets would be
larger is split into more of them.

The pool sets how many distinct stable devices should hold each encrypted blob: one to
sixteen, with two as the default. With one, losing its holder can lose the data. Extend
makes no copies at all. A file split into chunks needs its list and every chunk
protected. Different chunks can be on different devices.

In a manually created pool any stable computer can hold a copy, including a reader.
Storage members are stable and phones are unstable. A computer in a pool made in the console
also needs the owner's instruction to keep everything before its copies count toward
placement. The permission to read or edit files is independent of placement.

Such a device is a server or a computer. The owner makes it a computer with a passkey order,
`set_fallback` (tag 15), which the device carries out itself and saves in its own
`settings.json`, like `set_offline`; nothing goes in the member log. The order means nothing
while the device does not keep everything, and a backup server takes no such order. A computer
holds copies only while there are not enough servers that hold a blob or have room for it, so
that files move to the servers. A computer is a better holder than a laptop and a worse one
than a server. Its copies count in status and toward the target like any other, until it is
about to drop them. Every stable
device says which it is in its announcements. One that says nothing, an older build, is a server.

An unstable device can supply a download, even the only copy, but never counts toward
the target. It offers no free space and makes no automatic replicas. It can still cache
what it reads and download explicitly kept paths. Replication and eviction use online
members. The checks before leaving also remember offline copies for 30 days on ordinary
devices, except those of computers in a pool with enough servers, which may be gone since. A device that slept takes every peer for offline until it hears from it again: the
clock that times heartbeats stands still during sleep, so the wall clock is compared with it. Like eviction, leaving does not trust the list of what the pool needs while it is
incomplete or older than the latest change to the index: every blob without another counted
copy then stands in the way.

Status reports current files for a readable pool, and wanted encrypted blobs on a storage
device. The online protection check needs the configured number of stable holders of every
blob. Uploads, history and partial blobs all count toward the local storage limit. Room
for more data is limited by both that allowance and the disk budget. A transient device reports how many current files it holds in full as a separate
count, since its ordinary blob listing can omit copies it may drop. Only the listing is
used for transfers, replication and eviction.

An admin may set `copies` to 0 through 16 in the signed member log, or clear it. In a pool made
in the console any device except a backup server may. Selecting
Extend, one copy or lowering the target requires acknowledging possible data loss. Like the
history setting, the highest change number wins, with the smallest operation hash breaking a
tie. Wall clocks do not choose the value. Storage devices can read this operation without a
pool key. A missing or cleared value means two copies, regardless of any old local
`replicas` setting. A stable device signs its availability and capacity in trailing
announcement fields. Capacity is the smaller of its cache limit and volume size. A device that the
console told to keep every file, with no limit set, has only its volume as a limit. A device without
the stable marker still supplies downloads but does not count toward the target. Free space is
announced separately and can change often. Both the size of a wanted blob and a peer's claim
to free space are untrusted. The existing limits and local disk check still apply.

Only a blob itself proves its size, by its last chunk. Of several claimed sizes the smallest
is used, and a complete copy on the device that makes the list corrects it. If a copy turns out to have another size, the device
checks that there is room for that one and goes on. Above 256 MB it asks for the last chunk first. Older builds
copy a blob only if the size in the list is right.

For each blob, stable devices use a rendezvous score `-ln(U) / capacity`, where U is made
from the blob hash and device ID. Complete holders count first, whatever their scores. If M of the N copies are
missing, the M lowest eligible scores among the other devices win. So a file added on a stable device is one of its
copies, and no more are made than are missing. Older builds let the N lowest scores of all win, holders
included. Those are never fewer devices, so together they can make more copies but never leave one out.
Such a device must announce enough free space. This spreads equal-sized boxes
roughly evenly and gives a larger box proportionally more blobs. A full box falls out of the
missing candidates, so the next box takes its place. Free space is only a claim: a box that
has completed nothing for 15 minutes while copies are owed is passed over until it does. A single blob owed for a day is copied by the next box in
any case.

A server counts only the copies on servers, ranks only servers, and so makes its own copy even
if computers already bring the count to the target. A computer counts every copy, and ranks every
eligible server ahead of itself, whatever their scores. A blob with fewer copies than the target,
on all devices together, is a repair. One that only the servers hold too few of is a takeover. It
waits like a move until no repair is ready, and needs room for two blobs of that size, so it never
takes a server's last slot from a file that has too few copies. Servers that are nearly full can
therefore leave files on computers. The copy loop launches at most eight
placement moves per two-second pass, with the existing transfer budget, and checks disk space
again before each transfer. Joining, removal and a changed limit alter the candidate set.
Extra copies may remain while there is room, except with a target of one, which
releases idle surplus copies even without space pressure. A blob that has its N copies
moves only when that lets a nearly full device drop one. The new holder must rank ahead of the old one in the order of deletion below.
Servers make these moves between servers. Computers make them between computers only when servers
are too few, as below, since otherwise no deletion goes by a copy on a computer.
A stable device repairs shortages before making these moves, so moving an extra copy
cannot take space from a repair the device is ready to make.

An offline stable member's last complete listing is reserved for 15 minutes after its last
live announcement. The timer is monotonic, not the sender's clock; after restart an old
listing gets a fresh 15-minute grace period. A server reserves only servers' listings. A removed
member is excluded immediately. If no online stable device has a complete copy, the grace period is bypassed so an online
computer can supply it. A partition can therefore produce extra copies. After reconnection,
the normal surplus checks apply. An unavailable file still needs a source.

Extend is a `SetCopies` of zero. In the order that makes a pool it is signed as 255, since zero
there stands for no choice. A device then fetches only marked paths, files that are opened, and a damaged copy
of its own that no stable device has whole. Nothing counts as short. Dropping a copy still follows the rules for a target of one:
a stable device must hold it. So a full laptop keeps what only it has, and also what it opened from
another laptop. Letting it rely on that one instead would need a promise that no build gives.

Until a stable device knows the wanted list, for example after a restart, it treats every
complete blob as wanted. Capacity can change while announcements are delayed, so the weighted
placement order is unsuitable for deciding deletion. A server drops a wanted surplus copy only if
it still sees N other online, confirmed, complete servers ahead of it in a fixed hash-and-ID
order. Every such deletion points to N holders strictly earlier in one order that never changes.
Even if the devices have stale holdings or different capacity views and delete concurrently, the
earliest N holders in that chain cannot all delete; following the chain ends at N retained
holders. Older builds use the same order and count every holder, so what a server relies on is a
part of what they would, and they mix safely.

A computer may drop what any N servers hold, in any order, so no order keeps a computer and a
server from relying on each other. It drops in two steps instead. When it would drop a copy that the pool
wants, N servers first have to show theirs, since nobody can fetch a copy that is not listed. Then it only leaves the blob out of what it says it holds, as complete or partial, and keeps
it. This copy no longer counts in its own status either. 150 seconds after the first announcement
without the blob has gone out, it may drop it, if N servers still show it. By then every member
has heard the new list or takes the computer for offline: an announcement can be 35 seconds on
the way, and a device stays online to others for 35 seconds after it was last heard. A device that
dropped its own copy just before, relying on the computer's, can still answer a proof until its
blob store collects that copy, up to 30 seconds later. The wait is twice the offline time and the
collection time together, with two heartbeats to spare. The computer lists the blob again as soon
as the reasons to drop it are gone: fewer than N servers, a mark, a recent use, a higher target,
no more need for the space, no longer being a computer, or a server that could not show its
copy, which is then not asked for five minutes. A restart forgets what was left out and
begins again.

A computer made a server lists everything again and drops by the fixed order at once. A server
made a computer has to withdraw and wait, and drops nothing in the first 225 seconds after that
change or a start: others may have taken it for a server until then. Neither depends on what the others have heard, on their version or on
who they know as members. A server or an older build that still takes a computer for a server may
rely on it, but only until the computer's withdrawal reaches it, long before the computer drops.
A device goes by the tier its peers announced and by its own setting, never by the member log or
the console.

A pool can have fewer than N members that keep copies and are servers, as a pool of only Macs
does. A computer then also goes by computers ahead of it in the fixed order, so that copies can
still move and be dropped among them. Every member that keeps copies counts as a server unless it
has announced that it is a computer, also one that is offline or was never heard from, and this
is read again before each deletion. The same two steps apply, and a copy that was left out of a
listing is never relied on. Either the wait or the order is enough to keep computers safe from
each other, whatever the number of servers is believed to be. The order is what lets one of two drop: in any order each
could stop listing its copy for the other, find the other's gone and list its own again.

The wait covers one device that relied on the computer, and nobody relies on that one in turn
unless it is a server that took the computer for one: it has an older build, or had not yet heard
of the computer's tier. A chain of three, each dropping a copy
while relying on a proof from the one before that had just dropped its own, and each not hearing
of that drop for most of 30 seconds, could outlast it. Announcements normally arrive within
seconds, and this is accepted.

When N holders already
exist, a device makes a placement move only while another server has less than a tenth
of its capacity free, or no room for one more blob of that size. The receiving device needs room
for two blobs of that size, so one slot stays free after the move. A box that just freed a slot
under pressure does not immediately copy the surplus again. An incomplete download may always
be dropped. Before every individual
deletion, it rereads membership, holdings and the announced tiers, checks the setting and generation again, and
aborts on a change. A false or malicious claim of a complete copy remains outside this
guarantee, as it did before. A copy used in the last minute, explicitly kept, staged,
unpublished or needed by an unread listing keeps its existing protection. History and
snapshots remain wanted until their normal expiry. Fixed-order caution can leave extra
copies on a full box, so a pool may need more capacity than the theoretical minimum.

An unstable device needs N distinct online stable holders, servers or computers, before it drops a wanted
copy. Status counts the actual complete holdings reported by online stable devices. Its shortfall sums missing copies times sealed
blob size. A readable device counts affected current files and a storage device counts
blobs. Loss tolerance is the smallest reported holder count for a wanted blob, minus one.
For capacities sorted largest first, usable unique data at N copies is the minimum, for
`k = 0..N-1`, of the sum of capacities after the k largest divided by `N-k`, rounded down.
This enforces that a single box cannot hold two copies of one blob. It is a capacity bound,
not a promise of successful placement or a backup of unannounced edits.

An unstable device retains uploads over its cache limit while protection is pending.
Unsaved edits count as waiting. Protection can fall when a device goes offline.
No device can prove that a peer kept what it listed.

Selecting Unstable on a computer saves `offload` and `recent` together. It announces itself
as transient, so other devices stop counting its copies. Selecting Stable clears offload
and timed expiry. Other members may have counted on the copies until
the announcement is heard, so a run evicts nothing for the first 80 seconds after it announces
the change. By then each member has heard it or taken the device for offline, and any copy such
a member dropped before that has been withdrawn, or the member is offline here. Automatic copying
is off while unstable, since copies that do not count would be made and dropped forever.
A storage device ignores the setting. On returning to Stable the device stops offloading
before it announces that its copies can count again.

`recent` is a second key, read only together with `offload`, so `offload` stays a bool that
older builds can read. Legacy offload without recent still releases eligible copies immediately.
With both, copies stay until space is needed or they expire. A limit set with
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

A nonzero `cache_days` also withdraws copies from replica counts and stops automatic
copying, even without `offload`. Expiry uses the monotonic last use of each blob, initialized
when the store opens. It supplies a reason to free space through the same eviction checks
as a full cache, including the announcement delay and required online stable copies.
Older devices ignore this local setting. Storage devices and phones do too.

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
for it over the control socket, so nothing is written for it. The peer protocol and disk formats are
independent of this data.

## Personal identity sync

The main Mac and iOS apps share the team-prefixed Keychain group
`com.puddlefs.identity`. The CLI, volume and Files extensions do not get that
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

## Admin address enrollment and shared root

Personal enrollment and one-device approval take the issuing admin's public
address from `puddle address`. Both desktop and iOS apps decode the address and
show the pool ID and admin device ID so the person can compare them with the
admin before continuing.

On iOS the app checks the selected identity and the confirmed pool and admin IDs
before contacting the admin. Enrollment runs outside the queue used to stop open
pools when the app backgrounds. During admission, `enrolling/` contains only
public metadata, the owner and issuer IDs, and a device-only Keychain reference.
The final pool config reuses that reference. A retry after a lost reply uses the
original device keys. Discarding them requires the pending device ID and refuses
a published or retiring pool.

The optional Bash and Zsh function maps an explicit `cd /puddle/POOL` to
`puddle path POOL`. Lookup matches local pool metadata by local pool name and
rejects ambiguous matches. The running daemon checks membership, read access and
pool ID over its local control socket. The CLI verifies the reported path
against the platform mount table. A stale status file cannot supply the path.

The Mac app enables the shared root on first launch if the home has no saved
root preference. It checks and writes the preference under the same lock as
explicit changes. An existing `root.json`, including one that disables the
volume or selects another path, takes precedence. The CLI alone still requires
`puddle root on` or `puddle start --root`.

The shared root mounts a read-only filesystem (`~/Library/Puddle-Root/Puddle`
with Finder volume name **Puddle** via FSKit on macOS, `~/puddle-root` via FUSE
on Linux). It reads only the supervisor's live mounted-pool registry. Mounted
pools appear as symlinks under their local names, keeping file I/O direct to
each pool's mount and usable offline. Case-insensitive duplicate pool names keep
only the first entry. Unknown names return `ENOENT` immediately and mutations
return `EROFS`. Inode IDs are monotonic and never reused, so FSKit push
notifications (`GONE` and `CHANGED`) refresh Finder live without collisions. The
FSKit root server uses the existing wire version 2 protocol, so
`PuddleVolume.appex` requires no changes. Storage devices never register mounted
pools, and `--no-mount` disables the shared root.

The optional Mac `/puddle` shortcut uses a dedicated
`/etc/synthetic.d/com.puddlefs.root` manifest. macOS makes the link at boot. It
has one target for the whole machine, so the app offers it only for the current
user's default shared volume and asks for administrator authorization. Removal
checks the exact manifest contents. Neither operation edits `synthetic.conf`.
The Finder volume works independently of the shortcut.

The Mac join sheet classifies invitations and public addresses through the
bundled helper's ticket decoder before choosing a join flow. Both inspection and
invitation joining accept the ticket over standard input. An explicit
`--local-name` changes the name used to create the local pool configuration
after validation. The pool ID stays the same. Addresses and invitations
generated on this device carry that name in the existing ticket field.

## Compatibility

- Announcements carry a version, and readers ignore bytes after the fields they know. New
  fields go at the end. Optional trailing fields (cancelled links, Puddle version and build,
  the transient flag, and the older-history root) are each decoded in order; missing or
  malformed trailing bytes leave earlier fields usable.
- The member log is stricter: an operation has exactly one valid encoding, and one that is not
  valid makes a device reject the log it came in. The exception is a kind of operation the
  device does not know. It keeps that and passes it on, and it has no effect there. So a new
  kind must be safe to ignore: a device with an older Puddle build goes on as if it had not been sent.
  Contents of a new kind that a newer Puddle build cannot use are ignored too, never rejected, so that
  all versions hold the same log.
- Pool modes reuse `SetCopies`. Builds predating that operation keep it without acting on it.
  Builds that already understand it apply the target only to storage devices or console
  keepers. They keep their old local replication and eviction rules when the target is unset.
  Stable devices use tag `0xfd` on the capacity field. Older readers ignore this suffix,
  so they cannot mistake these devices for holders following the former placement rules.
  Updated readers recognize the previous capacity tag `0xff` but treat it as unconfirmed
  availability. They can download from peers without the stable marker but do not rely on them to
  satisfy the target or release a wanted copy. Upgrade all holders before relying on the
  displayed protection level. A mixed pool can keep extra copies or show a shortfall.
- Up to 0.4.3 a `SetCopies` of zero is kept but ignored, so such a device goes by the target before
  it and keeps at least as many copies as asked for. It cannot join a pool made in the console with Extend.
- A device that does not know `accept_pool` could not read a list of orders with one in it.
  Devices therefore report `can_accept_pools`, and the console refuses the order for others. The same
  goes for `add_backups` and `can_add_backups`, for the device that carries it out and for the one it adds.
- A member that does not know `add_backups` keeps the order without acting on it. To it, the
  backup server is a stranger: it does not connect to it, gives it no key and does not count its copies. It may
  then hold more copies itself, and never fewer. It cannot fetch a file that only the backup server has until
  it is updated. It cannot remove one either, so the console asks an updated device to, and holds the
  order back if that one has gone back to an older version.
- Member operations keep their rules about numbers used twice, so all versions work out the same
  members and the same key. Up to 0.4.1 a device still hands the current key to a device whose
  removal is void, does not make its own removal again, and signs at once after it was restored from a backup.
  It accepts a removal made again like any other, and the key change that comes with it ends
  what it handed over.
- `Founding` and `Ordered` operations are kept but ignored by an older build. It cannot join a
  pool made in the console, and a device that goes back to one stops there: it sees only the root as
  a member, so it refuses to connect to the others and changes nothing.
- Capacity follows the existing optional announcement fields. Older readers verify the same
  signature, read the fields they know, and ignore the short trailing marker and capacity.
  An older storage device can still exchange blobs with an updated one. An announcement from
  a transient device can carry a short, separately marked file count in place of the capacity
  suffix. Builds that predate the count ignore it and continue using the same blob listings.
  New builds show peer holdings as unknown when an older transient device omits the count.
- The tier is announced in the byte that says whether a device is transient: 2 for a server
  and 3 for a computer, which older builds read as not transient. It could not follow the other
  fields, since 0.4.2 ignores the capacity of an announcement with anything after it. Up to 0.4.2
  every device is a server to itself: it counts computers' copies as it does any other, so it may
  leave a server without its own copy, and it drops by the fixed order alone, also relying on a
  computer. That is safe, since a computer stops listing a copy long before it drops it. An older
  device also refuses `set_fallback`, and the console gets it no such order, as it reports no `fallback`.
- Protocol version 2 has its own protocol names and invite prefix (`puddle2`), so incompatible
  formats ignore each other instead of misreading each other.
- Local preference and state files (`root.json`, `root-mount.json`,
  `identity.bin`, `deletes.bin`, `enrollments-v2.bin`, `settings.json`) stay private to the
  device and do not change the peer wire format.
- When the shared root or enrollment features are updated, restart `puddle` so the local daemon
  and supervisor speak the current control socket protocol.
- Devices compare the builds in the latest announcements they have from members with
  their own. These builds are claims by members, used only for display.
- A phone withdraws even partial listings for blobs that an online ordinary member lists
  in full, waiting for signed announcements and verified listing buckets. Phones never
  withdraw in favour of each other. On a clean stop the final announcement also takes account
  of ordinary members heard live during this run, even if now offline.
- Large chunked files keep their chunk list prefixed with a readable notice and carry a
  chunk-list mark and masked size in the key. `wanted` buckets append one bit per blob to
  distinguish old versions from current files. Links to large files use link version 2.

## Mac notifications

The app uses its usual local pool status poll. The conflict count comes from the tree,
so a file with a name that happens to look like a conflict does not trigger an alert.
The pools command checks free space even when a full disk keeps the pool from running.
A Mac warns about files with fewer stable copies than the pool asks for, whether or not it
holds them. Only copies on stable devices that are online count, its own included if it is
one.

The app saves incident times and delivery state under short device IDs in local
preferences. Time away counts toward the grace periods. After a pool starts, the app
allows a minute for devices to reconnect before checking copies or offline storage.
Missing status does not resolve an incident. Alerts of one kind due in the same poll
share one notification. No notification data is exchanged between devices.

The app also reports each device that appears in a pool, naming both. In a pool made in the
console one passkey approval on a web page adds a device and gives it the pool key, so a
compromised console could have one added that the owner did not mean to add. There is no
confirmation step. Noticing it afterwards is the safeguard. For each pool the app saves the
short IDs of the members it has seen, taken from the member list, which also holds offline
devices. The first look at a pool, including the first after turning notifications on,
records them without a notification. IDs are kept for as long as the pool is, as a removed
device needs a new key, and so a new ID, to come back. A device is recorded once its
notification is posted. Each has its own.

## Updating the Mac app

A maintainer publishes a numbered alpha from `main` after choosing the package version.
The updater keeps its original download URLs so installed copies can follow the releases.
Builds are ordered by the time of their commit in seconds. The same number goes in the
app, the `Puddle.json` published beside it and the Puddle binary. Docker builds get it from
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
| Desktop pool keys in the Keychain or a keyring | Desktop pool keys remain in `config.json`, readable only by the user. On a Mac the folder is left out of Time Machine |
| A passphrase on the recovery code | |
| Asking for part of the recovery code back on the command line | The Mac app does |
| An ignore file | Only names that systems make for themselves stay on the device |
| Forgetting old deletions | Their records stay in the index |
| Files of about 60 TiB or more | A chunk list would be over 64 MiB. The index allows files up to 1 PiB |
| Measurements | Index size and merge time in pools of 100,000 files and more, and encryption speed |
| Outside review of the encryption | |
| Single sign-on and an audit log, for companies | |
