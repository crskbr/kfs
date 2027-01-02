# Puddle

<img src="assets/puddle-mascot.png" alt="Puddle the platypus holding a folder" width="240">

A peer-to-peer filesystem for macOS and Linux. A pool is a folder that you and the
people you invite share. On a Mac it is a volume in Finder; on Linux it is `~/puddle/<pool>`.
Devices talk to each other directly, with no central server. Files are encrypted
before they leave the device that made them.

- **Mac:** download the [Mac app](#mac-app).
- **Linux:** run the [install script](#linux).
- **Docker:** use the [compose file](#docker), for a server that is always on.

To build it from source instead:

    git clone https://github.com/puddlefs/puddle.git puddle-src && cd puddle-src
    cargo build --release
    alias puddle=$PWD/target/release/puddle

Do not clone into `~/puddle`: that is where Puddle mounts your pools on Linux.

## Linux

    curl -fsSL https://puddlefs.com/install.sh | sh

This puts the newest numbered alpha in `~/.local/bin/puddle`, or in `/usr/local/bin` if you run it as
root. It works on any distribution, on x86-64 and 64-bit ARM. Puddle itself runs as your normal
user, not root. Showing pools as folders goes through FUSE and needs `fusermount3`, from the
fuse3 package (`sudo apt install fuse3`, or the same package on your distro). Then sign in to
[the console](#the-console) and start it:

    puddle up
    puddle start

Puddle does not update itself on Linux. Run the install command again, then restart `puddle start`.
To install a particular [release](https://github.com/puddlefs/puddle/releases), name its address:

    curl -fsSL https://puddlefs.com/install.sh | PUDDLE_DOWNLOAD=https://github.com/puddlefs/puddle/releases/download/vVERSION sh

To uninstall, stop Puddle and delete that one file. Your pools stay in `~/.puddle`.

## Docker

For an x86-64 server. In an empty folder, which should not be `~/puddle`:

    curl -fsSLO https://puddlefs.com/compose.yaml
    docker compose up -d
    docker compose exec puddle puddle up

Approve the link that the last command prints, and add the device to a pool in
[the console](#the-console). Choose **Backup server** if it should not be able to read the files, or
**Always-on server** if you trust it with them. The console also sets how much space it may use.
Without a limit, Puddle leaves 5% of the disk free (at least 2 GB, at most 20 GB).

The container keeps its keys and its encrypted copies in the volume `data`. To keep them on another
disk, put its path in place of `data` in `compose.yaml`. `docker compose down --volumes` deletes
that volume, and with it any file that no other device holds.

To update, run `docker compose pull` and then `docker compose up -d`. To show the pools as
folders, see [Give another Docker container access to a pool](#give-another-docker-container-access-to-a-pool).
To join with an invite instead of the console, see [Storage devices](#storage-devices).

## Mac app

macOS 27 needs one setting turned on, once, described below.

Download [Puddle.dmg](https://github.com/puddlefs/puddle/releases/download/latest/Puddle.dmg), the
newest numbered alpha for Apple silicon Macs, or build `dist/Puddle.dmg` yourself:

    macos/build.sh

Maintainers can follow the [alpha release instructions](docs/releases.md).

Drag Puddle to Applications and open it. Once the file system extension is on,
the app adds **Puddle** to Finder’s **Favorites** when the shared volume first mounts.
Open it to see all your mounted pools, or choose **Open Puddle in Finder** from the menu bar.
You can close the app window and keep working in Finder.

Click **Sign In** and approve this Mac in the browser page that opens. Then add it to a pool in
[the console](#the-console), and the pool appears by itself. The console also manages the devices
and settings of its pools; **Manage in Console** in a pool's ⋯ menu opens it.

To use Puddle without the console, click **+** in the Puddle window:

- **Join Pool** accepts an invitation or an admin's public address.
  You can also scan a QR code. Compare the pool ID and admin ID with the admin
  before enrolling.
- **Create Pool** makes a pool. Give it a name such as `Family`.
  Save the recovery code offline. Puddle shows it once and asks for part of it
  back to check that you saved it.

If you lost your devices, choose **Use Recovery Code** in the toolbar's ⋯ menu. See
[Recover a pool](#recover-a-pool).

Pools mount through a file system extension, which macOS 27 starts turned off. Turn it
on once in System Settings > General > Login Items & Extensions: choose By Category, then the ⓘ next
to File System Extensions. The Puddle switch under By App does not work. Until it is on, no pool mounts.

Open **Advanced Settings** from the menu bar to start Puddle at login or turn on
**Pool notifications**. Allow notifications when macOS asks.
Puddle warns you about conflicting edits and less than 512 MiB free on the pool disk.
It waits an hour before warning that some files have fewer stable copies than the pool asks
for, and a day before warning that a stable device is offline. It also tells you when a
device is added to a pool, with the names of both, so you can remove one you did not add.
Devices added while notifications are off are not reported. Open the Puddle window
to see which pool needs attention and choose **Devices** from the pool's ⋯ menu to check connections.
The other alerts leave out pool, file and device names. Each warning appears once until the
problem clears. Turn the same switch off to stop notifications and forget the timers and
the devices seen.

The app stays in the menu bar with the window closed. Quitting it stops every pool. It
uses the same pools as the command line. Snapshots are only on the command line.

The app looks for a newer alpha release on GitHub when it starts and every six hours, and
shows it in the window and the menu bar. To look right away, choose Check for
Updates in the Puddle menu. It installs one only
when you choose Update and Restart, because your pools close for a moment. Turn the checks
off with **Check for updates automatically** in **Advanced Settings**. A `puddle` you built for the command line is
not updated.

The app needs macOS 27 and runs on the kind of Mac that built it. The download
from the release page is signed and notarized. One you build yourself is not, so other Macs block a
downloaded copy until you allow it under System Settings > Privacy & Security.
`macos/build.sh` explains how to sign and notarize it. Without the extension's
provisioning profile, a build cannot mount pools.

The pool window shows the recent receive speed for verified file pieces. Whole-file
downloads show how much is already available locally, including previously downloaded
pieces. A time estimate appears while a download is making measurable progress. Files
opened on demand can fetch just the pieces they need, so they may show receive speed
without a whole-file progress bar.

For troubleshooting, choose **Advanced Settings → Save Diagnostics**. Review the
text file before sharing it. It includes app and macOS versions, roles, file
counts and connection counts. Puddle leaves out names, paths and logs and sends
nothing automatically.

## iPhone and iPad app

Tap **Sign In**, approve this device in the browser, and return to Puddle.
Add the device to a pool in [the console](#the-console). The pool appears in
Puddle and, when enabled in the console, under **Browse → Locations** in Files.
Open Puddle to pick up changes. iOS may also give it time to sync in the background.
After you leave Puddle it goes on for up to about 25 seconds, so that other devices get what you
changed. Adding large files can take longer, and iOS then shows the progress. Closing Puddle
in the app switcher stops all of this until you open it again.

Use **Settings** to see whether the device is signed in, open **Manage in Console**,
or **Sign Out**. Leave all console-managed pools before signing out. Other pools
stay connected to their peers.

You can still use Puddle without signing in. Use **+** to join with an invitation,
enroll with a Personal Identity and an admin's address, or create a pool.
For those pools, turn on **Show in Files app** in the pool’s details. **Remove files once
synced** is there too: while Puddle is open, files you have not used for about a minute leave this
device, once enough online stable devices hold them to meet the pool's copy target. To open one
again, a device that has it must be online.

A phone or tablet keeps files you open. In the console, **Stable storage** works like **Keep the
files used here** on these devices. **Keep recent files only** clears older cached files
first as space is needed. The cache uses the
pool's limit, or 5 GB by default, and has no cache time. Edits that still need another
copy can take extra space. A phone or tablet never counts as a lasting copy.

## Start from the command line

    puddle start

This runs every pool you have created or joined, and mounts each at `~/Library/Puddle/<pool>` on
a Mac and `~/puddle/<pool>` on Linux. On a Mac, pools and the shared **Puddle** volume stay off
the desktop. Open pools from **Puddle** in Finder’s Favorites, from the Puddle app or use
**Go > Go to Folder** in Finder and enter the mount path. For a shorter path in
Terminal, run `ln -s ~/Library/Puddle ~/puddle`; the examples here use `~/puddle`. A pool you eject
comes back in a few seconds. To keep it away, unmount it:

    puddle --pool family set --mount off    # keeps syncing, but no longer shows as a folder
    puddle --pool family set --mount on     # mount it again, the default

The Mac app has this as **Unmount** in the pool's ⋯ menu. It lasts through restarts and is only for
this device. A pool in use is unmounted once no program has a file or folder in it open.
`--mount` and `--no-mount` given to `puddle start` take precedence.

Leave it running. Pools you create or join later are mounted within a few seconds.
Stop everything with Ctrl-C. Only one `puddle start` can run for each Puddle home. If one pool
cannot start, the others keep running, and Puddle retries it every 30 seconds. `puddle pools`
shows why. On Linux, a pool whose folder cannot be mounted runs all the same, and Puddle tries
the folder again. Puddle keeps its data in `~/.puddle`. Use `--home DIR` for another place.

Only copy files into a running mount. Puddle will not mount over a folder that has files in
it. On Linux, if Puddle stops, the mount shows an error until you restart it or run
`fusermount3 -u <mount>`. Run `puddle status` to see which devices report copies, which
files still need a backup, and how much pool data is stored here. The backup check uses
online devices that count towards replication. A phone or a computer set to keep recent
files can report a full copy even though it may drop it later. Offline devices show their
last reported holdings. The stored bytes include your uploads, old versions and partly
downloaded blobs. Room for more data is an estimate based on current free space and the
cache limit, if set.

By default, Puddle uses addresses from invites, links, other members and previous connections.
Relays stay enabled. The Mac app and Docker use the same defaults. If all known addresses
stop working, devices may be unable to reconnect until a member becomes reachable again.

For `puddle start`, `puddle get`, `puddle recover` and `puddle enroll`, you can enable
either or both kinds of discovery for that run. Both are off by default. Older commands
with `--no-discovery` still work.

- `--local-discovery` advertises this device and finds others on the local network using mDNS.
- `--dht` publishes and looks up addresses on the public BitTorrent Mainline DHT. Other DHT
  nodes can see your IP address. Your device may also answer unrelated directory requests.

## Create a pool

    puddle create family

This makes a pool named `family` and prints its recovery code. The device becomes the
pool's first admin. `--name` sets the name other members see for this device. The
default is the computer's name.

The recovery code is shown once. Write it down and keep it offline. Whoever has it can
read everything in the pool, make any device an admin with `puddle recover`, and remove any
device with `puddle remove --recovery`. If you lose every admin device, it is the only way
back in.

Once Puddle reports that `family` is mounted, copy files in: `cp -R Photos ~/puddle/family/`.

## Invite a device

    puddle invite                          # editor, one device, seven days
    puddle invite --role reader --uses 3 --days 14

Only admins can invite. Invitations and personal identities are for pools made without the
console. To add a device to a pool made there, see [the console](#make-a-pool-in-the-console).

Use `--pool NAME` if you have more than one pool.
On Mac, choose **Invite** from the pool’s ⋯ menu to copy the invitation or show
a QR code. On the other Mac, choose **+ > Join Pool** and paste the invitation or
scan its code with the camera.

- `admin` reads and changes files, invites, and removes devices (see Members).
- `editor` reads and changes files. It cannot invite or remove other devices.
- `reader` reads files and cannot change them.
- `storage` keeps encrypted copies for the others. It cannot read names or contents,
  and it never mounts. See Storage devices.

`--uses` is how many devices may join, 1 to 1000, default 1. `--days` is how long the
invite lasts, 1 to 365, default 7. Send the ticket privately. Anyone who has it can join
until it is used up or expires. It also stops working once a device that held the pool
key is removed. Tickets start with `puddle2`.

On the new device, `puddle join <ticket> --name laptop`. It waits until a member that can
answer is online, and keeps retrying if the member has not heard of the invite yet.

To choose a folder name on this device, use `puddle join --local-name Family <ticket>`
or `puddle enroll --local-name Family <admin-address>`. This leaves other devices’
folders alone. The name appears in addresses and invitations you generate here,
so choose one you can share. For a pending request, use the same local name
when checking or withdrawing it. The separate `--name` flag names the device.

## Enroll another device with a personal identity

Regular invitations also work. See [design.md](docs/design.md) for the protocol
and security details.

On a Mac, open **Personal Identity** from the toolbar’s ⋯ menu to create an identity or restore
a backup. Copy the public ID and verify it with the pool admin. On the admin Mac,
open the pool’s ⋯ menu, choose **Device Enrollment**, enter the ID and choose a
role. Select **Allow Enrollment** and confirm, then **Copy Address**. On the new
Mac, paste that address into **Personal Identity** and select **Enroll This Mac**.
The admin Mac must be online. Use **Disable** to stop future enrollments through
that Mac. Review existing members in **Devices**.

**Save Backup** writes a new file. The Mac app refuses known Puddle folders, including
paths through symbolic links. Choose private offline storage. **Forget** removes
only the local identity, so make a backup first.

Create an identity once. `puddle identity` shows its name and full public ID. Add
`--json` for a script. Choose a new backup file on private removable storage.

    puddle identity create Chris
    puddle identity
    puddle identity backup /path/to/private/backup

**Anyone with the backup can act as you.** The app and CLI share the secret in a private
file named `identity.bin` in the Puddle home. Both that file and the backup are
unencrypted. Keep them outside all pools. The pool recovery code remains separate.

### Use the same identity with iCloud Keychain

Enable Passwords & Keychain in iCloud on both devices using the same Apple Account.
On a Mac with the shared Keychain entitlement, open **Personal Identity → iCloud
Keychain** and choose **Save This Identity to iCloud Keychain**. On a second Mac
without a local identity, open the same panel, compare the full public ID and choose
**Use on This Mac**. This creates a local copy for the app and CLI. Enroll the new
Mac separately in each pool. No pool, device or recovery keys are copied.

On iPhone or iPad, tap the person icon in **Pools** to check and share the public
ID or create an identity in Keychain. Choose **Join with Admin Address** below the
approved ID to enroll without an invitation. Paste or scan the admin's public
address, compare the pool ID and admin ID with the admin, and choose **Enroll This
Device** or **Request Approval**. Invitations still work without iCloud.
If an ID hasn't arrived, wait and choose **Refresh**. Saving on one device cannot
confirm delivery to another. If two devices created identities offline, compare
the IDs with the one your admin approved. Puddle never switches your local identity
automatically.

**Remove** deletes the selected copy from iCloud Keychain across synced devices.
It leaves local Mac copies and permissions in place. **Forget** on the Mac removes
only that Mac’s local copy. Keep an offline backup before removing either copy.
Mac builds without the shared signing profile offer backup transfer only.

On a running admin device, verify the full ID with the person before granting
permission. Use `--pool NAME` if you have several pools.

    puddle enrollment allow USER_ID --role editor
    puddle enrollment list
    puddle address

Choose reader, editor or admin. Keep using invitations for storage. The permission
allows any number of new devices through this admin while it is online. Obtain its
address directly from the admin. On the new device, restore the identity if needed,
then enroll using the address.

    puddle identity recover < /path/to/private/backup
    puddle enroll ADDRESS --name laptop

Start Puddle if it isn't running. If the reply was lost, run the same enrollment command
again to reuse the device keys. To abandon a pending attempt, run
`puddle enrollment pending` on the new device, check with the admin whether that device
was already admitted and remove it if so. Then `puddle enrollment cancel DEVICE_ID`
discards the pending keys. Use the same `--pool` selection as for enrollment, or
`--pool NAME` for an additional pool.

### Request approval for one device

Use **Request Approval** in **Personal Identity** on Mac, or **Join with Admin
Address** on iPhone and iPad, with the admin's public address. On the CLI, pass
the admin's public address from `puddle address`. Create or restore your personal
identity first.

    puddle enroll --request ADDRESS --name laptop

For a direct request the admin must be online. Pending means the device
has no access yet. Compare the full personal ID and device ID with the admin
over an independent channel. A device name is supplied by the requester.

On that admin Mac, open **Device Enrollment → Requests** and refresh. Verify
both IDs, choose reader, editor or admin, and approve or decline. On the CLI,
list pending requests, then choose one action.

    puddle enrollment requests --json
    puddle enrollment approve DEVICE_ID --user USER_ID --role reader
    puddle enrollment decline DEVICE_ID

Approval makes that device a member immediately. It creates no standing
permission. To require approval for each new device, leave automatic
enrollment disabled for the identity on every admin. Existing permissions
continue to work independently. Use invitations for storage devices.

Choose **Check Approval** or repeat the same request command to finish.
If you closed the window, request again with the original identity and admin
address. To withdraw before approval, choose **Withdraw Request** or run
`puddle enroll --withdraw ADDRESS`. Once approved, ask an admin to remove the
device instead. After a decline, use `puddle enrollment pending` and
`puddle enrollment cancel DEVICE_ID` to discard the local keys. Local cancellation
alone does not withdraw a request.

The admin keeps a local request queue. Pending requests expire after
24 hours or a pool key change. Retrying after expiry can submit a new
request. Opening a folder never queues a request. On iPhone and iPad, review
pending keys under **Pending Devices** and keep the same identity and admin
address until you finish. Review incoming requests on the Mac or CLI that
received them.

### Queue a request while the admin is offline

Use a trusted storage device as a temporary mailbox when the admin is offline.
Obtain its public address from `puddle address` on that device. Verify it
independently before sending your public IDs and device name. A storage address
is separate from the admin address.

    puddle enroll --request ADDRESS --via-storage STORAGE_ADDRESS --name laptop

On Mac, enable **Queue via storage device (admin offline)** in **Personal
Identity**. On iPhone and iPad, enable **Queue via storage device** in **Join
with Admin Address**. A pending reply means the storage peer accepted the
request. Leave storage running. When the selected admin and storage peer
reconnect, the request appears in the admin's **Requests** list. Verify both
IDs and approve as usual. After the membership change syncs to storage, repeat
the request or tap **Check via Storage** to finish, even if the admin is offline
again.

Only the selected admin can approve. Storage cannot grant access or read
pool files. It can delay or discard the request. To check for a decline or
withdraw a request, contact the original admin directly when online, omitting
`--via-storage` (or using **Withdraw Request** in the apps). Pending requests
expire after 24 hours or a pool key change. Keep the requester’s clock accurate.

### Manage users in a pool

On a running admin, open **Device Enrollment → Users** on Mac or use the CLI.

    puddle users name USER_ID --name "Alex"
    puddle users list --json
    puddle users role USER_ID --role reader
    puddle users disable USER_ID
    puddle users unname USER_ID

Verify the full ID independently. Two people can share a name. Saving a name
grants no access. Names sync across admins, survive key changes and stay listed
after access ends until you clear them. Anyone with the pool key can read names
in the signed history, including past names. Storage devices see the public ID
and encrypted label. Clearing a name leaves membership and permissions alone.

`puddle users list` shows named users and IDs with active devices or current signed
permissions. **Role here** applies to future enrollments through this admin.
**Issuers** counts admins with a current signed permission. An issuer may be
offline or missing its local approval record. **Devices** counts linked devices
across admins. Check `puddle enrollment devices` for their actual roles.

`users role` sets or replaces one permission. `users disable` stops just that
ID on this admin. Other admins' permissions and existing devices stay unchanged.
To replace access on linked devices, review the list and choose **Reset Devices
and Re-enroll** from the role menu on Mac, or run the following command.

    puddle users role USER_ID --role reader --reset-devices

**This removes all linked devices and expires every outstanding invite.**
Other people's enabled permissions renew automatically after the key change.
If you cannot remove every device, nothing changes. A successful reset grants
the chosen role on this admin. The person must enroll again with fresh device
keys. The same limits as revocation below apply. For a stolen identity, revoke
it without issuing a new grant.

### Check enrolled devices

To stop future enrollments on the issuing admin, run
`puddle enrollment disable USER_ID`. This leaves existing members in place. On any
running admin device, `puddle enrollment devices` (or `--json`) lists active devices
enrolled with a personal identity, showing each personal ID, device ID, name, role
and issuing admin. Entries remain after disabling enrollment and disappear once a
device is removed. Devices joined by invite are omitted. On Mac, open
**Device Enrollment → Enrolled Devices** to see devices grouped by personal ID.
Anyone with the signed member log, including storage peers, can see these links.

### Revoke a personal identity in one pool

Review `puddle enrollment devices`, then run `puddle enrollment revoke USER_ID` on
an admin device outside that group. On Mac, use the revoke action for the group
in **Enrolled Devices**. This removes all known devices linked to the ID across
issuing admins. If you cannot remove every device, the command changes nothing.
Use an admin that brought the affected admins into the pool.

**The pool key changes. All outstanding invites expire, and this identity's
permissions end across admins.** Other people's enabled permissions renew
automatically once their issuing admin is online. A new permission can allow
the same identity back in. If you suspect theft, use a new identity.

Check `puddle members` for invited devices and remove those separately.
Check again when offline admins reconnect. Peers withhold new keys from
late enrollments whose original human approval predated the revocation (lower
epoch or competing equal-number epoch), including devices admitted through
automatic renewals on longer competing branches even if the issuer never
returns, when the revoking admin has authority over the device. An authorized
admin must be online to finish removal. A deliberate human approval made
on a longer branch that had not seen the revocation is not caught automatically;
remove those devices manually after sync. Devices can keep files they already had. Forgetting a local
identity with `puddle identity forget USER_ID` leaves devices, permissions and
backups intact.

## Browse pools in one shared Puddle volume

The **Puddle** volume groups your mounted pools in Finder (macOS FSKit) or at
`~/puddle-root` (Linux FUSE). The top level is read-only. Open a pool inside it
to work with files according to your role. The Mac app turns the volume on if
you have no saved preference. It keeps an existing custom path or explicit off
setting. On the command line, use these commands to enable, disable or inspect
the volume.

    puddle root on
    puddle root status
    puddle root off

You can also change **Shared Puddle volume** in the Mac app's **Advanced
Settings**, or pass `puddle start --root` for a single session. On macOS, choose
**Open Puddle in Finder** from the menu bar or go to
`~/Library/Puddle-Root/Puddle` by default. On Linux, it mounts at
`~/puddle-root`. You can pass `--path PATH` to `puddle root on` or a path to
`puddle start --root PATH` to choose another location outside `~/.puddle` and
the per-pool mount folder.

To remove the **Puddle** Favorite, Control-click it in Finder and choose **Remove
from Sidebar**. The app leaves it removed. If it is missing or you want it back,
choose **Advanced Settings > Add Puddle to Finder Favorites** while the shared
volume is mounted.

The volume lists your mounted pools under their local names. Storage devices do
not mount pools, and `--no-mount` never mounts the shared root.

### Use /puddle in Finder, Terminal and other Mac apps

The Finder volume works without a restart. For a shorter path, open
**Advanced Settings** and turn on **Use /puddle shortcut**. This requires the
default shared volume location, administrator approval and a restart. After
restarting, open Puddle and try `/puddle/Family` in Finder's **Go → Go to
Folder**.

The shortcut is system-wide and points to one Mac user's shared volume.
On a shared Mac, use the Finder volume directly if each person needs their
own path. To remove the shortcut, turn it off before uninstalling Puddle and
restart. Removing the shortcut leaves pools and their contents alone.

### Enter a pool from Bash or Zsh

With Puddle running, load the shortcut in the current shell.

    source /dev/stdin <<<"$(puddle shell)"
    cd /puddle/Family
    cd "/puddle/Family/Shared notes"

The shortcut goes to the actual mounted folder, so `pwd` shows its local path.
Use `puddle path Family` to print that path from a script. Both commands fail if
the pool is not mounted. They leave your mount settings alone.

The shortcut only changes `cd` in this shell. It leaves existing `cd`
customizations and a real `/puddle` alone. Run `unset -f cd` to remove the
function if you installed it.

## Editing, deleting and conflicts

A changed file is shared when it has stayed the same for a few seconds. One that never
stops changing, such as a recording or a log, is shared as it is every five minutes, and
less often from about 75 MB. What others get then may be unfinished. Only the finished file goes
into the history, along with what was there before.

A file over 4 MiB is cut into parts at points set by its contents. A small change to a large
file stores and sends only the parts that changed.

Any admin or editor can add, change, rename or delete any file in the pool, including
files another member added. Readers can see changes but cannot make them.

Puddle stops a script, or a slip, that deletes a large part of the pool. Once a quarter of its
files are deleted on one device within 10 minutes, but at least 100 and at most 1000, that
device refuses to delete more until you answer. The Mac app asks. On the command line:

    puddle deletes          # how many files were deleted on this device lately
    puddle deletes undo     # bring them back
    puddle deletes allow    # delete what you like for 10 minutes

Files deleted before the pause are gone on every device until you bring them back.

On a Mac, a pool has no Trash. Finder asks and then deletes at once, as on a network drive.
Use `puddle restore` to bring a file back (see History and restore).

Puddle also stops a program that changes many files, such as ransomware, at the same limit.
Each file counts once. New files, renames and files that were already counted go on. Saving any other
file fails until you answer. The Mac app asks. On the command line:

    puddle overwrites          # how many files were changed on this device lately
    puddle overwrites undo     # put back what they held before
    puddle overwrites allow    # change what you like for 10 minutes

`undo` also puts back a file that was renamed or deleted after it was changed. It leaves files that
another device has changed since. What it replaces goes into the history. Answer before you
quit Puddle: a restart ends the pause and forgets which files to put back. After that, bring each back with
`puddle restore`. Run `allow` first if you are about to change many files yourself, for example
when you edit the tags of a photo collection.

If two members change the same file before either sees the other's change, Puddle keeps
both. The version with the newest modification time keeps the name. The other appears
next to it as `name (conflict 1a2b3c4d).ext`. The eight hex digits come from the
contents, so every device shows the same name. A long name is cut short to make room.
The same happens when a program had the file open while another member changed it, and
writes to it after that.

## History and restore

    puddle history                        # what changed or was deleted in the pool
    puddle history docs/cat.jpg           # every version of one file
    puddle restore docs/cat.jpg           # bring back the version it replaced
    puddle restore docs/cat.jpg 3f9c2a1b  # bring back one version, by its id
    puddle restore docs                   # bring back every file deleted in docs

Every replaced and deleted version is kept for 90 days, however many there are. After that they
are removed from every device for good. The current version of a file always stays, however old
it is. A deleted file has no current version, so it is gone 90 days after the delete.
Snapshots keep their files regardless.

    puddle set --history 30         # keep old versions for 30 days instead, 1 to 3650
    puddle set --history forever    # never remove them because of their age

This applies to the whole pool, and only an admin can change it, while Puddle is running. In a
pool made in the console, every device except a backup server can. A
shorter time removes older versions within seconds on every device that is online. Setting
it back does not return them.

For a pool made in the console, you can also open **Pools**, select the pool and look under
**Old versions**. Approve the change with a founding passkey. At least one device that is online
must run a Puddle version with this setting.

Each version takes the space of the whole file, on every device that keeps a copy, unless the
file is large. A large file shares its unchanged parts with the versions before it, so a version
takes only the space of what changed. If large files change often, a shorter time saves space.

Any leading part of a version id works. `puddle history --json` prints the same data as JSON.
A restore is a change like any other, so it shows in the history too. Conflict copies of the file
stay.

If a member replaces or deletes a file without recording the old version, as a faulty or hostile
device could, each device that had that version keeps it just as long. You see and restore it the
same way, on one of those devices.

## Where a file is

    puddle info docs/cat.jpg        # does it meet the copy target, who has it, its versions
    puddle info ~/puddle/family/docs   # a full path works too; a folder lists what is not there yet

File Info counts a version as stored when every part has the pool’s required number of
stable copies. It counts reports from offline devices for 30 days after they were last
heard from. An edit you just made does not count until it meets the target too.

In the Mac app, drop a file on the window or choose File Info from the pool's menu. To
right-click a file in Finder and choose Puddle Info and History, first click Turn On in the Puddle
window and switch on Puddle in System Settings. Finder Menu Settings in the Puddle menu opens the
same place, to turn it on or off later.

## Keep files on this device

    puddle keep docs/cat.jpg        # one file
    puddle keep ~/puddle/family/docs   # a folder, including files added later
    puddle keep .                   # the whole pool
    puddle keep                     # what is marked here and how much has arrived
    puddle keep --stop docs         # remove the mark on docs

In File Info on a Mac, turn on **Keep on this Mac**. Before going offline, check
`puddle keep` or File Info for “Available offline”. If space runs short, free some disk
space and Puddle will try again. `puddle keep --json` gives the same progress as JSON.

Anyone who can read the pool can do this while Puddle is running. The marks stay on this
device and apply to the latest version in the live pool. If you rename a marked folder
or file, mark the new name too. The old mark covers anything put back at the old name.
Stopping one mark leaves any others in place, including a mark on a parent folder.

## Share a file with somebody outside the pool

    puddle share docs/cat.jpg            # prints a link that works for 7 days
    puddle share docs/cat.jpg --days 30  # 1 to 30 days
    puddle share                         # links made on this device that still work
    puddle share --cancel 3f9c2a1b       # stop one, by its id

Admins and editors can share. The other person needs Puddle, but no pool:

    puddle get puddle://share/...           # saves the file in the current folder
    puddle get puddle://share/... --to ~/Downloads

A link is for one file, in the version you see when you make it. Later edits are not shared. If a
newer version arrives just as you share, Puddle makes no link and asks you to look at the file first.
You cannot make one for a file whose name starts with a dot.
It gives no access to anything else in the pool. Send it privately: whoever has it can
download the file until it expires. `puddle get` never replaces a file that is there already.

A device that has the file must be online. A storage device is best for this, and
`puddle share` says so if none has the file yet.

A link stops early if you cancel it, if the device that made it leaves or is removed, or if
the pool no longer keeps that version (see History and restore). A device that is offline
when you cancel can still serve the link until it hears of it. Nobody can take back what was
downloaded.

## Snapshots

    puddle snapshot holiday         # save every file in the pool under a name
    puddle snapshot                 # list snapshots; the one on display has a star
    puddle checkout holiday         # show a snapshot in your mount, read-only
    puddle checkout HEAD            # back to the live pool
    puddle snapshot -d holiday      # delete a snapshot

`puddle snapshot` refuses while changes from this device are still being shared. While a
snapshot is shown, your mount is read-only. A snapshot keeps its files in the pool. Any
admin or editor can delete a snapshot, not only the device that made it. One that was replaced or
deleted without a record stays listed as `holiday (kept 1a2b3c4d)` on devices that had it. Show or delete
it by that name.

## Members and removal

    puddle members                    # devices, their roles and whether they are online
    puddle remove laptop              # by name, or by the id that puddle members shows
    puddle remove --recovery laptop   # with the recovery code, typed or piped in

The Mac app's Devices list, `puddle members` and `puddle status` show how this device connects
to each other member. **Direct** means traffic goes straight to the other device.
**Via relay** means a relay forwards the encrypted traffic. You can see both if separate
connections use different routes. A device can be online without a route shown, for
example if another member passed on its latest announcement.

You can also see which version of Puddle each device runs. The version number can stay the same across
many builds. “Older version” means another device in the pool has a newer build. For an offline device you see its last report,
if one is available.

In a pool made in the console, you remove devices there. Only `puddle leave` and
`puddle remove --recovery` also work. In other pools:

- An editor or reader can remove only itself, with `puddle leave`.
- An admin can remove any device that is not an admin. It can remove an admin only if
  it brought that admin in, directly or through admins it brought in.
- The recovery code can remove any device. Use it on a device that you trust with the files: a storage
  device or backup server refuses it, as whoever runs that could read every file with it.

Removing a device that held the pool key changes the key. The remaining devices get the
new key from members that hold it. Storage devices and backup servers never hold the key, so
removing one does not change it.

A removed device gets no further changes and keeps every file it already had. It learns
it was removed when it next tries to reach the pool. It can save its files with
`puddle leave`.

Changes that a removed device made and no device with the pool key had received are lost to
the pool, even if a storage device has their contents. Let a computer that still works sync
before you remove it.

The others stop fetching from a removed device at once, so a file that only it has is lost to the
pool. In the console, the question before a removal warns you unless enough other devices are known
to have every file. Then add another device first, or wait until the copies are made. Remove a lost or
stolen device anyway.

If `puddle status` or the Mac app says that a device was removed but **is still a member**, remove
it again. This can happen after you use the recovery code on two devices that cannot reach each
other, or restore an admin device from a backup. Use the recovery code on one device at a time.

A device can also show that the others do not have it in their member list. Start every device of
the pool once, so that they can catch up. If it still says so, its invite stopped counting because
the device that made the invite, or the one that accepted it, was removed. Run `puddle leave`, which
saves the files, and join again with a new invite.

### After restoring a device from a backup

Time Machine leaves Puddle's folder out, so a Mac restored from it has no pools. Sign in to the
console again and add the Mac to each pool there, or join with a new invite or the recovery code.
The files come from the other devices of the pool: a file that only the lost Mac had is gone.
Restore your personal identity from its own backup if you use one.

With a backup that does hold Puddle's folder, such as a disk image, let the device reach another device of the pool first. Until then it cannot invite, remove or
change settings of the pool, because it does not know what changed since the backup. Your files
are available meanwhile. If no other device is left, run:

    puddle members --alone

Never use this while another device still exists, even if it is switched off. It can undo removals.

## Recover a pool

Use the recovery code when every admin device is lost, or a new device needs to become
an admin. One device of the pool must be online. On that device, run `puddle address` and
copy the output. Then, on the new device:

    puddle recover --from <address> --name replacement
    puddle start

Puddle asks for the recovery code, or you can pipe it in. The new device becomes an admin.
`puddle address` only says where to find the pool. It does not let anyone in.

If only a storage device or a backup server survives, use its address. Enter the recovery code on
the replacement computer. The surviving device never needs the code or a pool key. For a pool made in
the console, **Show recovery code** there shows the code if you did not write it down.
Open the recovered files and copy them to a separate backup while that
device is online. The code cannot restore data that no surviving device holds.
Once you have checked the backup, remove the lost devices as described above.

## Check the copies on this device

    puddle verify
    puddle --pool family verify --json
    puddle verify --repair

While Puddle is running, any member, including a storage device, can check every encrypted
file copy this device lists as complete. Puddle reads each distinct copy once and compares
its hash with its content ID. It prints the IDs of missing, corrupt or unreadable copies
and exits with an error if it finds any. With `--repair` it replaces each of them with a good
copy from a device that is online. Without a good copy the damaged one stays as it is, since
most of it may still be readable.

Puddle also does this by itself: it checks every copy about once a month, and one that could not
be read right away. If somebody deletes Puddle's encrypted files, it notices within about a minute
and fetches them again from the other devices. This works only while another device has them. `puddle status` and the Mac app show damaged copies that still wait for a good
one. Other devices do not count on them meanwhile. Phones skip the
monthly check, and replace only copies that are missing or could not be read.

Uncached files and partial downloads are normal and are counted separately. A copy evicted
during the scan is skipped. The counts reflect what this device knows when the scan starts.
A clean result says nothing about other devices, unpublished edits or copies that have
already disappeared from the local inventory.

## Settings

An admin chooses one storage policy for the whole pool. Changes require a running
device and spread through the signed member log. New pools and pools without an
explicit target use **Replicate (2)**.

For a pool made in the console, open **Pools**, select the pool and look under
**Pool storage**. Approve changes with a founding passkey. Any device that can read the pool,
so not a backup server, can also change the target with `puddle set`, without a passkey. At least one online
member must support console storage changes. Version 0.4.0 can receive the new
target from that member. When creating a pool in the console, choose up to eight
copies. After creation you can raise the target to sixteen.

    puddle create family --mode replicate --replicas 3
    puddle set --mode replicate --replicas 3
    puddle set --replicas 1 --acknowledge-risk
    puddle set --mode extend --acknowledge-risk
    puddle set                       # show pool policy and local settings
    puddle status                    # check progress and available capacity

There are four choices:

- **Extend** leaves each file on the device where it was added. No device copies it by itself, so
  losing that device permanently loses the file, and nobody can open it while the device is off.
  Opening it elsewhere keeps a copy there, which may go again when space is needed and a stable
  device has the file. A laptop cannot free the space of files that no stable device has.
- **Replicate (1)** keeps at least one copy on a stable device. Losing that device can
  permanently lose files.
- **Replicate (2)** keeps at least two copies, on different stable devices.
- **Custom** keeps the number you choose, up to 16.

In a pool made in the console the stable devices are the backup servers and always-on servers, and
computers while there are not enough of those. A file added on a stable device counts as one
copy and stays there, unless that device is nearly full. So with Replicate (2) only one more is made.

Reducing the target, or choosing one copy or Extend, requires `--acknowledge-risk`.
Changing the target takes effect gradually. Check the shortfall before disconnecting
a device. Extra copies may remain until space is needed.

Choose availability separately on each computer, in the Mac pool settings or with:

    puddle set --availability unstable    # laptop
    puddle set --availability stable      # always-on computer
    puddle set --cache 20G                # limit for this device and pool
    puddle set --cache default            # clear the saved limit

Computers start stable. Storage-only servers are always stable and phones always
unstable. In a console-managed pool, the console chooses which devices keep copies.
Availability does not grant permission to read or edit files.

With a stable NAS, a stable backup server and an unstable laptop, Replicate (2)
needs a copy on each server. The laptop keeps new work while the servers are away.
It caches opened files and can free space once both servers confirm their copies.
Use `puddle keep` to retain files offline. Pins and files awaiting protection can
take the device over its limit. Stable computers default to 5G. An unstable computer
without a saved limit frees space when its disk runs low. A limit given to
`puddle start` overrides the saved limit until it stops.

Upgrade every device before relying on this policy. Up to version 0.4.2 Extend meant one stable
copy, which is now Replicate (1), and a pool set to that keeps it. Devices with those versions ignore
Extend. Earlier builds can transfer files
but their copies do not satisfy the new target. Existing signed copy targets carry
over. Old per-device replica counts are ignored. Computers with offloading or cache
expiry enabled remain unstable and retain their previous cache behavior until you
choose availability again.

## Leave a pool

    puddle --pool family leave

Leaving stops the pool here and deletes its data from this device. Puddle first checks your
files. It refuses, and says how many are affected, while any of these is true:

- Some of your files have no other copy that counts towards replication.
- Some data kept on behalf of the pool has no other counted copy.
- Some files are still being indexed.
- Your latest changes have not reached another device that can edit the pool. Bring one online
  and wait. A reader or a storage device cannot pass them on, so if there is no other editor,
  only `--force` leaves.
- Puddle does not yet know what the pool still needs, and some data here is on no other device
  it has seen. This passes by itself shortly after a start or a change. It lasts while a list
  from another device is missing: keep Puddle running and bring the other devices online.

`--force` skips the check. Leaving while Puddle is not running also needs it.

Puddle then unmounts the pool and saves every file stored here, decrypted, into
`~/family (left puddle)`. If that name is taken it uses ` 2`, ` 3` and so on. Anything in the
work folder moves there too. If the disk cannot tell two names apart, such as `Notes.txt`
and `notes.txt` on a Mac, the second is saved as `notes (conflict 1a2b3c4d).txt`. The folder must be on the same disk as `~/.puddle`;
`--files-to DIR` picks another place on it. Then Puddle deletes the pool's keys, settings,
index, cache and snapshots from this device. Other pools are not touched. If leaving is
interrupted, Puddle will not start that pool until you finish with
`puddle --pool family leave --force`.

If a file cannot be saved, for example because the disk is full, Puddle saves all the others,
lists the ones it could not save, and deletes nothing. The same command tries again. If the
copies here of some files are damaged, trying again does not help.
`puddle --pool family leave --force --lose-unsaved` then deletes those with the rest. It never
deletes a file that could still be saved.

## Storage devices

This is about devices that join with a storage invite. In a pool made in
[the console](#make-a-pool-in-the-console) a **Backup server** is the same and needs no invite. An
**Always-on server** there holds the pool key and can read the files.

A storage device keeps encrypted copies of files for the other members. It cannot read
file names, folder names or contents, and it never gets the pool key. It can see how large
each stored part is, including each part of a large file. Run one on a server
that is always on, so the pool stays available while your laptops are off. It participates in the same
storage policy as other stable computers. `puddle set --json` and `puddle status --json`
show the setting. A storage device that fills is passed over for one with room. An offline device
gets 15 minutes to return before a replacement copy is made, unless no online stable device has
the blob. A removed device counts as gone immediately. A spare copy stays until a device needs room.
`puddle status` shows the shortfall, the total and usable capacity for the target, and how many
stable devices can currently be lost without losing a copy. Usable capacity can be much less than
total capacity divided by the target: one device cannot hold two copies of the same blob.
A full device can retain extra copies until enough other holders confirm them.
Check `puddle status` for files that still need space.

On an admin device, `puddle invite --role storage`. On the storage device,
`puddle join <ticket> --name server`, or run it in [Docker](#docker). There, put the invite in a
file named `.env` next to `compose.yaml`, then run `docker compose up -d`:

    PUDDLE_JOIN=<ticket>
    PUDDLE_NAME=server
    PUDDLE_CACHE=100G

`PUDDLE_CACHE` is the space it may use for each pool. Without it, a device that joined with an invite
keeps up to 5 GB.

`PUDDLE_JOIN` takes several invites separated by spaces, and also works for `puddle start`
outside Docker. Pools the device is already in are skipped, so it can stay set after the
invite is used up or expires. If an invite stops working before the device is let in, put
a new one in its place and run `docker compose up -d` again. Taking an invite out does not
leave the pool. If you leave a pool, take its invite out, or the next start tries to join
again. `docker compose exec puddle puddle join <ticket>` still works too.

`docker compose logs -f` shows whether the device was let in, which members come online and
go offline, each file copied, and the totals at least every 10 minutes. To see failed
connections too, add `PUDDLE_LOG=error,puddle=debug` to `.env` and run `docker compose up -d`
again. `docker compose exec puddle puddle status` prints the current state.

To use a Docker storage device as a temporary mailbox for `--via-storage` offline-admin
approval requests, print its public address with:

    docker compose exec puddle puddle address
    docker compose exec puddle puddle --pool family address   # when holding multiple pools

Verify that address independently before giving it to a joining device.

In the container `HOME` is `/data`, so data lives in `/data/.puddle`.
After a change of `PUID`, the next start hands that folder to the new user.

Published images are `ghcr.io/puddlefs/puddle:latest`, the last numbered release, and `:edge`,
which follows `main`. To sign a container in to the console on first start, put
`PUDDLE_KEY` in the private `.env` file and keep the data volume. Remove the key from the
environment after sign-in. Restarts use the saved link even if the key has expired. To sign
in by hand, run `docker compose exec puddle puddle up` and approve the link there.

### Give another Docker container access to a pool

On a trusted Linux server, choose **Always-on server** for the device in the
console. It stores copies for the pool and lets apps read and write files. For example,
a downloader can save videos to `/puddle/YouTube`. The server holds the pool key.
A backup server, or a device joined with a storage invite, cannot mount the folder.

1. Create an empty directory such as `/srv/puddle` owned by the Puddle container's
   `PUID` and `PGID`. Its host mount must support shared propagation.
2. In `compose.yaml`, remove `--no-mount` so the console controls mounting, and
   uncomment the `rshared` bind mount and FUSE settings. Keep the
   existing `/data` volume private to Puddle.
3. Run the app as the same user and group. Add this bind mount under the app's
   `volumes` so it sees the pools even after Puddle restarts.

   ```yaml
   - type: bind
     source: /srv/puddle
     target: /puddle
     read_only: true
     bind:
       propagation: rslave
       recursive: writable
   ```

Run `docker compose up -d` and check that the pool is mounted before starting a
download. The parent directory is read-only so the app cannot write there while
Puddle is down. The app can change files in **every mounted pool** under it.
To stop showing one pool, close its open files and run
`docker compose exec puddle puddle --pool NAME set --mount off`; the console then shows the server
as **Always-on server, no folder**. To show no folders at all, put `--no-mount` back. To take the
pool's key from a server, remove it from the pool and add it again as a **Backup server**.

## The console

Optional. Sign in at [console.puddlefs.com](https://console.puddlefs.com) to add devices and
make pools there. The device signs in only when you choose **Sign In** in the app, run `puddle up`
or start it with `PUDDLE_KEY`.

    puddle up --name laptop
    puddle up --status
    puddle down

`--service https://service.example` uses a console of your own instead.

`puddle up` prints what the service will see and a sign-in URL on the configured console host.
It requires HTTPS unless the console itself uses HTTP on a loopback address. Approve the
device there with your passkey, and it belongs to your organization. The link is saved in
`service.json` (mode `0600`). While `puddle start` runs, the device reports its Puddle version,
the version of its system, the free and total space of the disk with its pools, storage use, limit, offload setting, which passkeys it trusts, and each pool's derived ID, name,
size, role, held bytes and completeness, with this device's own public key there and its
owner's. A device that keeps everything also reports how much of the pool it could hold, and how
many copies the pool asks for. In a pool made in the console, each device also reports the IDs of
the latest removals you signed that it has heard of. A device also reports whether unlinking
is blocked, including when a managed pool is stopped. It never sends file names, paths, contents, private keys or
pool invites. When you add a device to a pool, the member list and some addresses pass through the
service, sealed so that only that device can open them.

`puddle up --status` shows whether this device is linked and when it last reported, without
printing the token. Before using **Unlink from console**, run
`puddle leave` on the device for every console-managed pool, and wait for it to report that it
has left. Removing it from the pool in the console does not do this for you. **Sign Out** and
`puddle down` also refuse until you have left those pools. They check that on the device, so they work offline, and
leave other pools alone. A pool keeps working while the service is down.

A device removed in the console can sign in again with `puddle up`. It keeps trusting the
passkeys it knew. If the console no longer offers any of them, it refuses: run `puddle down`
first if you replaced them yourself.

### Sign in a server without a browser

In **Add a device**, an organization admin can make a sign-in key. Give it a label and,
if you like, tags for the new devices. It works once by default. Choose reusable for a
group of servers. It expires in 1, 7 (the default), 30 or 90 days. Copy it when shown
and save it in a file only the server account can read.

    puddle up --key-file /run/secrets/puddle-key

You can also set `PUDDLE_KEY` for `puddle up` or `puddle start`. Avoid `puddle up --key KEY`
on shared machines because the key can appear in shell history and process lists.
Puddle removes `PUDDLE_KEY` from its environment at startup so child processes do not
inherit it. For your own console set `PUDDLE_SERVICE` to its address. If a reply is lost, retry with
the same key and data directory. An older console refuses key sign-in. Use the browser
flow with older versions.

A key only links devices to the organization. Adding one to a pool still takes an order
signed with a passkey. **Revoke** stops new sign-ins and leaves linked devices alone.
Remove the environment variable before running `puddle down` to avoid signing in again.

### Make a pool in the console

Choose a name, the devices, and one of them to make it, then approve with your passkey. That
device makes the pool and tells the others, which join when they are next online. You type
nothing on any of them. A phone may be asleep. Open Puddle to let it pick up work.
An order can expire while the device is away, in which case approve it again.

All devices in such a pool except backup servers are equals: each one can read and change every
file. What differs is how each is set up, which you also choose in the console:

- **Backup server** stores encrypted copies for the pool and never gets its key, so it cannot read
  the files or their names. Use it for a server at a friend's house or a rented one.
  [SECURITY.md](SECURITY.md#what-a-storage-device-learns) says what it can still see.
- **Always-on server** stores copies and shows the folder, so apps can open and change files there.
  It has the pool key and can read the files, so only use a server you trust. In Docker the folder
  [needs the mount setup](#give-another-docker-container-access-to-a-pool). Without it, and on a
  Linux server that cannot mount, it still stores copies.
- **Computer** shows the folder too, and stores copies for the pool only when there aren't enough
  servers that hold them or have room. It is for a computer that stays in one place and is usually
  on. Files move from it to the servers: a server with room makes its own copy, and the computer
  gives up its copy only once enough **servers** have shown theirs, a few minutes after it stops
  counting it. Servers that are nearly full can leave files on computers. With fewer servers than
  copies wanted, computers also move files among themselves. It then keeps the file while it has
  room, for quick access, and drops it when it needs the space; with Replicate (1) it drops it at once. Its
  copies count toward the target meanwhile. Choose Portable for a computer that is often off or
  moves around. A device added as a computer stores copies like a server until you choose **Leave
  copies to servers** on its page, which appears once it has joined. A computer whose Puddle is too
  old to know this works like an Always-on server.
- **Portable** shows the folder and keeps recently used files until it needs space and enough other
  devices report copies. Its own copies do not count. Phones are always Portable.
  On a computer, turn on **Download every file** on the device's page to have the whole pool there
  offline. It still does not count as a copy. It can go over the space limit. This is the same as
  `puddle keep .`, and `puddle keep --stop .` also turns it off.

All but Portable make the copies that the pool asks for. Each device can have a space limit.
Without one, a device that stores copies leaves 5% of the disk free (at least 2 GB, at most 20 GB),
and a phone uses up to 5 GB. A device set up in the console before as **Computer** keeps its settings
and shows as **Custom** until you choose another. A device with the pool key set up to show no
folder shows as **Always-on server, no folder**, and saving its settings turns the folder on.

Add a backup server once the pool exists, with **Add devices** on its page, and approve it
separately from other devices. It must run a version of Puddle that knows backup servers, and so must a
device that is in the pool and online. The console says what to update. Update the other devices too: an older
version does not connect to the backup server or count its copies, so it cannot get a file that is
only there. Phones and devices from another organization cannot be backup servers. A backup server
cannot be changed into another kind of device, or the other way round: bring it back as described
below for a removed device.

Adding a device, removing one and changing its settings here are also approved with a passkey.
No device can add or remove another by itself, so `puddle invite` refuses in such a pool, and
`puddle remove` needs the recovery code. On the device itself, `puddle set` can still change its
space limit and whether it shows the folder, until the console next changes its settings.

A removed device is out for good. To bring that computer back, run `puddle --pool NAME leave` there
for every pool made in the console, then `puddle down` and `puddle up`. Approve it again, and add it as a new device.

A pool always trusts the passkeys it was made with, and no others. A passkey you add
later cannot approve changes to it. One you delete in the console can no longer be used there, but
the pool and its devices still trust it. See [SECURITY.md](SECURITY.md).

### Share a pool with someone outside your organization

Open the pool in the console, choose **Share pool** and send the link to that person privately:
whoever opens it first and signs in can use it. It works once, for 7 days. They sign in with GitHub, which gives them an organization of their own, link a device, choose it under
**Shared with you** and approve with their passkey. The pool's page then shows that device. Check
with them that it is theirs, and choose **Approve**. It joins when it is next online. Each further
device takes the same two approvals.

This shares the whole pool: their devices can read, change and delete every file, like yours. They cannot be backup servers. Only
you can add or remove devices. Removing one stops new changes from reaching it, but cannot take
back the files it has. They can take a device out with `puddle leave`. To put it back or change how it
is set up, remove it in the console first, and let them offer it again. Their device needs a version
of Puddle that can join shared pools; the console says so if it does not.

### Keep the recovery code

The recovery code is sealed for your passkeys and kept in the console. Only a browser in which
you use one of those passkeys can open it, not the service. If none of your passkeys can do that,
the console says so. Run this on the device that made the pool and write the code down:

    puddle recovery-code

Type `saved` when you have it, and the device erases its copy. It also does that by itself once the
console has the code, and then the command no longer works. In that case open the
pool in the console, choose **Show recovery code** and write it down too, in case the console is ever gone. Until the code is saved in one of these ways, that device refuses to leave the pool
without `--force`, which loses the code.
With the code, [recover the pool](#recover-a-pool) as usual. It opens only what some device still
holds: the console has no copy of your files.

### Invite people to the console

In **People**, the owner can choose **Invite someone**. This makes a link for one person, which works once
and lasts seven days. Send it privately: whoever first signs in through it with a GitHub account
that is new to the console takes the place.

They can sign in, link their own devices, and see the pools those devices are in. They get no
files until you add one of their devices to a pool. That device can then read and change every file
in the pool, like any other. There is no read-only access in such a pool. Only the owner can
approve changes to pools, and make sign-in keys and invitations.

To remove a person, first remove their devices from every pool.

### Approve changes to other pools

On a running admin device, `puddle passkey add --org-id ID --credential-id ID
--public-key KEY --rp-id HOST --origin URL` registers one ES256 passkey for a pool that was not
made in the console. Use `--pool NAME` when you have several pools. The command shows
a check code and requires you to type it locally. `puddle passkey list` shows
registered keys and `puddle passkey remove ID` revokes one on this device. Add
or remove it separately on other admin devices. The admin device can then change its own storage
limit or offload mode for that pool, remove a member, and revoke a person's enrollment, each
approved with the passkey. A crash after an order is recorded may leave it unapplied; sign a
fresh order then.

Console orders have not had an outside security review.

## How it works

| Part | Approach |
| --- | --- |
| Volume | macOS: an FSKit extension (`macos/Volume`) that forwards each file operation to Puddle over a private socket (`src/mount/fskit.rs`). Linux: FUSE (`src/mount/fuse.rs`) |
| Membership | A signed log of operations: adds, invites, joins, removals, key changes. Every device computes the same member list from it (`src/members.rs`) |
| Index | One merged index with version vectors. Editors publish it as encrypted buckets: 16, 256 or 4096, by file count. Devices fetch only the buckets that changed (`src/index.rs`) |
| Encryption | Files are cut into 64 KiB segments, each encrypted with ChaCha20-Poly1305. A file's key comes from its contents and the pool secret. Listings use XChaCha20-Poly1305. Keys reach each device through HPKE with X25519. BLAKE3 derives keys. Device identities are Ed25519 (`src/crypto.rs`) |
| Transfer | 1 MiB pieces, each from the peer expected to be fastest. Blobs are named by the BLAKE3 hash of their encrypted bytes and checked on arrival (`src/swarm.rs`) |
| Networking | [iroh](https://iroh.computer): encrypted QUIC with hole punching. Peers use known addresses by default. Local mDNS and public BitTorrent DHT discovery are optional |

Only members can connect, except to ask to join or to download a file with a link. Every
other connection is checked against the member list in both directions. Removing a device
closes its open connections.

## Know before you share

- **Encryption has not had an outside security review.** It uses standard parts:
  ChaCha20-Poly1305, XChaCha20-Poly1305, BLAKE3, HPKE with X25519, and Ed25519. How Puddle
  combines them is Puddle's own code. Keep another copy of anything important.
- **Keys are in `config.json`,** readable only by your user. They are not in the Keychain.
- **Time Machine does not copy your pools.** On a Mac, Puddle leaves its folder, with the keys,
  the encrypted files and the file names, and the app's log out of Time Machine. Other backup
  tools and disk images copy everything, keys included.
- **Files being edited are on disk in plain form,** in the pool's `work` folder, until
  about a minute after the last change.
- **Members, including storage devices, can see** how many blobs there are, their sizes
  (for a large file, the size of each part), when they change, device names, roles, Puddle
  versions and builds, and which device holds which blobs. A storage device serving a link to
  a large file also learns which parts make it up. See [SECURITY.md](SECURITY.md).
  People on the network can see traffic between addresses.
- **Anyone with the pool key can check for a known file.** The same contents always
  encrypt to the same bytes. Without the key, the sizes of a large file's parts can still
  show that a known file is in the pool.
- **Files with dot names are shared too,** such as `.env`, which often holds passwords, and
  everything in `.git`. Let two people work in one git repository at the same time only
  through a copy each: Puddle keeps both versions of a file, and git expects one.
- **Programs may run what is in a shared folder.** Git runs the hooks in `.git`, and some
  editors run tasks from a project's settings. Any editor of the pool can change those files.
- **Files that systems make for themselves stay on the device,** such as `.DS_Store` and
  trash folders. macOS keeps tags and other extra data in files that start with `._`; those
  stay too. Owners and permissions other than the executable bit are not shared.
- **A Mac takes `README.md` and `Readme.md` for one name.** A pool can hold both, for example
  from a Linux computer, and a Mac can read both. It can edit only one of them at a time:
  saving the second waits a few seconds for the first to be shared, and fails if that takes
  longer. Try again then.
- **Symbolic links only work within the pool.** One that leads elsewhere, or that starts with
  `/`, is refused, because it would lead to something else on another computer. On an iPhone,
  a link is a small file that holds the path.
- **A removed device keeps what it had.** Removal stops its access to new changes, but
  cannot take back files it already copied. A device that leaves on its own does not
  change the pool key, so it keeps that key. Removing another device does change it.
- **Puddle is not a backup.** A delete removes the file on every device. History helps for
  90 days, unless an admin changes that, and then the old versions are removed.
- **Whoever has a link sees addresses.** It holds the IP addresses of up to four devices, and
  the pool's id. The device that serves the file sees the address of whoever downloads it.
- **Members see each other's IP addresses.** When a direct connection is impossible,
  traffic passes through a relay run by n0. Use `puddle start --relay URL` for your own, or
  `--relay none` to turn relays off.

## License

The Puddle source code is licensed under the [Mozilla Public License 2.0](LICENSE).
For a numbered release, the [source repository](https://github.com/puddlefs/puddle/tags)
has a matching version tag. Dependencies retain their own licenses.

## Tests

    cargo test
    cargo build && python3 tests/e2e.py     # real processes and mounts, 1-3 min

Linux CI also tests each branch against `main`. To check a particular older build,
run `PUDDLE_PREVIOUS=/path/to/older/puddle python3 tests/e2e.py mixed_versions` after
building the current version. Each version takes a turn hosting the pool, both
edit a file, then the older device upgrades in place.
