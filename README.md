# kfs

<img src="assets/kfs-mascot.png" alt="Puddle the platypus holding a folder" width="240">

A peer-to-peer filesystem for macOS and Linux. A pool is a folder that you and the
people you invite share. On a Mac it is a volume in Finder; on Linux it is `~/kfs/<pool>`.
Devices talk to each other directly, with no central server. Files are encrypted
before they leave the device that made them.

    git clone https://github.com/crskbr/kfs.git kfs-src && cd kfs-src
    cargo build --release
    alias kfs=$PWD/target/release/kfs

Do not clone into `~/kfs`: that is where kfs mounts your pools on Linux.

macOS 27 needs one setting turned on, once, described under Mac app. Linux mounts through FUSE and needs `fusermount3`, from the
fuse3 package (`sudo apt install fuse3`, or the same package on your distro). kfs runs
as your normal user, not root.

## Mac app

Download [KFS.dmg](https://github.com/crskbr/kfs/releases/download/latest/KFS.dmg), the
newest numbered alpha for Apple silicon Macs, or build `dist/KFS.dmg` yourself:

    macos/build.sh

Maintainers can follow the [alpha release instructions](docs/releases.md).

Drag KFS to Applications and open it. Once the file system extension is on,
the app adds **KFS** to Finder’s **Favorites** when the shared volume first mounts.
Open it to see all your mounted pools, or choose **Open KFS in Finder** from the menu bar.
You can close the app window and keep working in Finder.

Click **+** in the KFS window to add a pool:

- **Join Pool** accepts a domain, an invitation or an admin's public address.
  You can also scan an invitation QR code. A private pool needs no DNS record.
  To join by domain, check the pool and admin IDs with the admin first.
- **Create Pool** makes a private pool. Give it a name such as `Family`.
  Save the recovery code offline. KFS shows it once and asks for part of it
  back to check that you saved it. You can invite others without publishing a domain.

Pools mount through a file system extension, which macOS 27 starts turned off. Turn it
on once in System Settings > General > Login Items & Extensions: choose By Category, then the ⓘ next
to File System Extensions. The KFS switch under By App does not work. Until it is on, no pool mounts.

Open **Advanced Settings** from the menu bar to start KFS at login or turn on
**Pool notifications**. Allow notifications when macOS asks.
KFS warns you about conflicting edits and less than 512 MiB free on the pool disk.
It waits an hour before warning that this Mac appears to have the only copy of some
files, and a day before warning that a storage device is offline. Open the KFS window
to see which pool needs attention and choose **Devices** from the pool's ⋯ menu to check connections.
Alerts leave out pool, file and device names. Each warning appears once until the
problem clears. Turn the same switch off to stop notifications and forget the timers.

The app stays in the menu bar with the window closed. Quitting it stops every pool. It
uses the same pools as the command line. Snapshots are only on the command line.

The app looks for a newer alpha release on GitHub when it starts and every six hours, and
shows it in the window and the menu bar. To look right away, choose Check for
Updates in the KFS menu. It installs one only
when you choose Update and Restart, because your pools close for a moment. Turn the checks
off with **Check for updates automatically** in **Advanced Settings**. A copy from before
this was added has to be replaced by hand once. A `kfs` you built for the command line is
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
counts and connection counts. KFS leaves out names, paths and logs and sends
nothing automatically.

## Start from the command line

    kfs start

This runs every pool you have created or joined, and mounts each at `~/Library/KFS/<pool>` on
a Mac and `~/kfs/<pool>` on Linux. On a Mac, pools and the shared **KFS** volume stay off
the desktop. Open pools from **KFS** in Finder’s Favorites, from the KFS app or use
**Go > Go to Folder** in Finder and enter the mount path. For a shorter path in
Terminal, run `ln -s ~/Library/KFS ~/kfs`; the examples here use `~/kfs`. A pool you eject
comes back in a few seconds. To keep it away, unmount it:

    kfs --pool family set --mount off    # keeps syncing, but no longer shows as a folder
    kfs --pool family set --mount on     # mount it again, the default

The Mac app has this as **Unmount** in the pool's ⋯ menu. It lasts through restarts and is only for
this device. A pool in use is unmounted once no program has a file or folder in it open.
`--mount` and `--no-mount` given to `kfs start` take precedence.

Leave it running. Pools you create or join later are mounted within a few seconds.
Stop everything with Ctrl-C. Only one `kfs start` can run for each kfs home. If one pool
cannot start, the others keep running, and kfs retries it every 30 seconds. `kfs pools`
shows why. kfs keeps its data in `~/.kfs`. Use `--home DIR` for another place.

Only copy files into a running mount. kfs will not mount over a folder that has files in
it. On Linux, if kfs stops, the mount shows an error until you restart it or run
`fusermount3 -u <mount>`. Before you turn a device off, run `kfs status`. If it says "All
your files have a copy on another device", they stay available without this one.

By default, kfs uses addresses from invites, links, other members and previous connections.
Relays stay enabled. The Mac app and Docker use the same defaults. If all known addresses
stop working, devices may be unable to reconnect until a member becomes reachable again.

For `kfs start`, `kfs get`, `kfs recover`, `kfs enroll` and `kfs path`, you can enable
either or both kinds of discovery for that run. Both are off by default. Older commands
with `--no-discovery` still work.

- `--local-discovery` advertises this device and finds others on the local network using mDNS.
- `--dht` publishes and looks up addresses on the public BitTorrent Mainline DHT. Other DHT
  nodes can see your IP address. Your device may also answer unrelated directory requests.

## Create a pool

    kfs create family

This makes a pool named `family` and prints its recovery code. The device becomes the
pool's first admin. `--name` sets the name other members see for this device. The
default is the computer's name.

The recovery code is shown once. Write it down and keep it offline. Whoever has it can
read everything in the pool, make any device an admin with `kfs recover`, and remove any
device with `kfs remove --recovery`. If you lose every admin device, it is the only way
back in.

Once the running kfs reports that `family` is mounted, copy files in: `cp -R Photos ~/kfs/family/`.

## Invite a device

    kfs invite                          # editor, one device, seven days
    kfs invite --role reader --uses 3 --days 14

Only admins can invite. Use `--pool NAME` if you have more than one pool.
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
key is removed. Tickets start with `kfs2`.

On the new device, `kfs join <ticket> --name laptop`. It waits until a member that can
answer is online, and keeps retrying if the member has not heard of the invite yet.

To choose a folder name on this device, use `kfs join --local-name Family <ticket>`
or `kfs enroll --local-name Family <admin-address>`. This leaves other devices’
folders alone. The name appears in addresses and invitations you generate here,
so choose one you can share. For a pending request, use the same local name
when checking or withdrawing it. The separate `--name` flag names the device.

## Enroll another device with a personal identity

This feature needs a recent kfs on both the issuing admin and the new device.
Regular invitations still work. See [design.md](docs/design.md) for the protocol
and security details.

On a Mac, open **Personal Identity** from the toolbar’s ⋯ menu to create an identity or restore
a backup. Copy the public ID and verify it with the pool admin. On the admin Mac,
open the pool’s ⋯ menu, choose **Device Enrollment**, enter the ID and choose a
role. Select **Allow Enrollment** and confirm, then **Copy Address**. On the new
Mac, paste that address into **Personal Identity** and select **Enroll This Mac**.
The admin Mac must be online. Use **Disable** to stop future enrollments through
that Mac. Review existing members in **Devices**.

**Save Backup** writes a new file. The Mac app refuses known KFS folders, including
paths through symbolic links. Choose private offline storage. **Forget** removes
only the local identity, so make a backup first.

Create an identity once. `kfs identity` shows its name and full public ID. Add
`--json` for a script. Choose a new backup file on private removable storage.

    kfs identity create Chris
    kfs identity
    kfs identity backup /path/to/private/backup

**Anyone with the backup can act as you.** The app and CLI share the secret in a private
file named `identity.bin` in the kfs home. Both that file and the backup are
unencrypted. Keep them outside all pools. The pool recovery code remains separate.

### Use the same identity with iCloud Keychain

Enable Passwords & Keychain in iCloud on both devices using the same Apple Account.
On a Mac with the shared Keychain entitlement, open **Personal Identity → iCloud
Keychain** and choose **Save This Identity to iCloud Keychain**. On a second Mac
without a local identity, open the same panel, compare the full public ID and choose
**Use on This Mac**. This creates a local copy for the app and CLI. Enroll the new
Mac separately in each pool. No pool, device or recovery keys are copied.

On iPhone or iPad, tap the person icon in **Pools** to check and share the public
ID or create an identity in Keychain. Choose **Join by Domain** below the approved
ID to enroll without an invitation. Invitations still work without iCloud.
If an ID hasn't arrived, wait and choose **Refresh**. Saving on one device cannot
confirm delivery to another. If two devices created identities offline, compare
the IDs with the one your admin approved. KFS never switches your local identity
automatically.

**Remove** deletes the selected copy from iCloud Keychain across synced devices.
It leaves local Mac copies and permissions in place. **Forget** on the Mac removes
only that Mac’s local copy. Keep an offline backup before removing either copy.
Mac builds without the shared signing profile offer backup transfer only.

On a running admin device, verify the full ID with the person before granting
permission. Use `--pool NAME` if you have several pools.

    kfs enrollment allow USER_ID --role editor
    kfs enrollment list
    kfs address

Choose reader, editor or admin. Keep using invitations for storage. The permission
allows any number of new devices through this admin while it is online. Obtain its
address directly from the admin. On the new device, restore the identity if needed,
then enroll using the address.

    kfs identity recover < /path/to/private/backup
    kfs enroll ADDRESS --name laptop

Start kfs if it isn't running. If the reply was lost, run the same enrollment command
again to reuse the device keys. To abandon a pending attempt, run
`kfs enrollment pending` on the new device, check with the admin whether that device
was already admitted and remove it if so. Then `kfs enrollment cancel DEVICE_ID`
discards the pending keys. Use the same `--pool` selection as for enrollment, or
`--pool NAME` for an additional pool.

### Request approval for one device

Use **Request Approval** on Mac with a saved, verified domain or an address
from the admin. On the CLI, use a domain you already trust or substitute the
admin's public address. Create or restore your personal identity first.

    kfs enroll --request kmbr.io --name laptop

For a direct request the admin must be online. Pending means the device
has no access yet. Compare the full personal ID and device ID with the admin
over an independent channel. A device name is supplied by the requester.

On that admin Mac, open **Device Enrollment → Requests** and refresh. Verify
both IDs, choose reader, editor or admin, and approve or decline. On the CLI,
list pending requests, then choose one action.

    kfs enrollment requests --json
    kfs enrollment approve DEVICE_ID --user USER_ID --role reader
    kfs enrollment decline DEVICE_ID

Approval makes that device a member immediately. It creates no standing
permission. To require approval for each new device, leave automatic
enrollment disabled for the identity on every admin. Existing permissions
continue to work independently. Use invitations for storage devices.

Choose **Check Approval** or repeat the same request command to finish.
If you closed the window, request again with the original identity and admin.
To withdraw before approval, choose **Withdraw Request** or run
`kfs enroll --withdraw kmbr.io`. Once approved, ask an admin to remove the
device instead. After a decline, use `kfs enrollment pending` and
`kfs enrollment cancel DEVICE_ID` to discard the local keys. Local cancellation
alone does not withdraw a request.

The admin keeps a local request queue. Pending requests expire after
24 hours or a pool key change. Retrying after expiry can submit a new
request. Merely looking up a domain or opening a folder never queues one.
On iPhone and iPad you can also request approval through a verified domain.
Review incoming requests on the Mac or CLI that received them.

### Queue a request while the admin is offline

Use a trusted storage device as a temporary mailbox when the admin is offline.
Obtain its public address from `kfs address` on that device. Verify it
independently before sending your public IDs and device name. A storage address
is separate from the admin address or trusted domain.

    kfs enroll --request kmbr.io --via-storage STORAGE_ADDRESS --name laptop

You can substitute the admin’s public address for the domain. On Mac, enable
**Queue via storage device (admin offline)** in **Personal Identity** or
**Join by Domain**. On iPhone and iPad, enable **Queue via storage device** in
**Join by Domain**. A pending reply means the storage peer accepted the request.
Leave storage running. When the selected admin and storage peer reconnect, the
request appears in the admin’s **Requests** list. Verify both IDs and approve as
usual. After the membership change syncs to storage, repeat the request or tap
**Check via Storage** to finish, even if the admin is offline again.

Only the selected admin can approve. Storage cannot grant access or read
pool files. It can delay or discard the request. To check for a decline or
withdraw a request, contact the original admin directly when online, omitting
`--via-storage` (or using **Withdraw Request** in the apps). Pending requests
expire after 24 hours or a pool key change. Keep the requester’s clock accurate.
Use updated versions on all three devices.

### Manage users in a pool

On a running admin, open **Device Enrollment → Users** on Mac or use the CLI.

    kfs users name USER_ID --name "Alex"
    kfs users list --json
    kfs users role USER_ID --role reader
    kfs users disable USER_ID
    kfs users unname USER_ID

Verify the full ID independently. Two people can share a name. Saving a name
grants no access. Names sync across admins, survive key changes and stay listed
after access ends until you clear them. Anyone with the pool key can read names
in the signed history, including past names. Storage devices see the public ID
and encrypted label. Clearing a name leaves membership and permissions alone.

`kfs users list` shows named users and IDs with active devices or current signed
permissions. **Role here** applies to future enrollments through this admin.
**Issuers** counts admins with a current signed permission. An issuer may be
offline or missing its local approval record. **Devices** counts linked devices
across admins. Check `kfs enrollment devices` for their actual roles.

`users role` sets or replaces one permission. `users disable` stops just that
ID on this admin. Other admins' permissions and existing devices stay unchanged.
To replace access on linked devices, review the list and choose **Reset Devices
and Re-enroll** from the role menu on Mac, or run the following command.

    kfs users role USER_ID --role reader --reset-devices

**This removes all linked devices and expires every outstanding invite.**
Other people's enabled permissions renew automatically after the key change.
If you cannot remove every device, nothing changes. A successful reset grants
the chosen role on this admin. The person must enroll again with fresh device
keys. The same limits as revocation below apply. For a stolen identity, revoke
it without issuing a new grant.

### Check enrolled devices

To stop future enrollments on the issuing admin, run
`kfs enrollment disable USER_ID`. This leaves existing members in place. On any
running admin device, `kfs enrollment devices` (or `--json`) lists active devices
enrolled with a personal identity, showing each personal ID, device ID, name, role
and issuing admin. Entries remain after disabling enrollment and disappear once a
device is removed. Devices joined by invite or enrolled with an older kfs are
omitted. Older supported kfs versions ignore the record. On Mac, open
**Device Enrollment → Enrolled Devices** to see devices grouped by personal ID.
Anyone with the signed member log, including storage peers, can see these links.

### Revoke a personal identity in one pool

Review `kfs enrollment devices`, then run `kfs enrollment revoke USER_ID` on
an admin device outside that group. On Mac, use the revoke action for the group
in **Enrolled Devices**. This removes all known devices linked to the ID across
issuing admins. If you cannot remove every device, the command changes nothing.
Use an admin that brought the affected admins into the pool.

**The pool key changes. All outstanding invites expire, and this identity's
permissions end across admins.** Other people's enabled permissions renew
automatically once their issuing admin is online. A new permission can allow
the same identity back in. If you suspect theft, use a new identity.

Check `kfs members` for older or invited devices and remove those separately.
Check again when offline admins reconnect. Updated peers withhold new keys from
late enrollments whose original human approval predated the revocation (lower
epoch or competing equal-number epoch), including devices admitted through
automatic renewals on longer competing branches even if the issuer never
returns, when the revoking admin has authority over the device. An authorized
updated admin must be online to finish removal. A deliberate human approval made
on a longer branch that had not seen the revocation is not caught automatically;
remove those devices manually after sync. Older peers may still share keys until
they see a removal. Devices can keep files they already had. Forgetting a local
identity with `kfs identity forget USER_ID` leaves devices, permissions and
backups intact.

## Find a pool by domain

On the admin Mac, open **Device Enrollment → Domain Setup**. Enter your domain
and generate a TXT record. Publish it with your DNS provider, then use **Copy
Verification Details** to send the domain and both public IDs directly to the
person you approved. Never take the IDs from an unverified DNS lookup.

On the new Mac, open **Personal Identity → Join by Domain**. Paste the details,
check the IDs with the admin and choose **Trust and Save**. Choose **Enroll** for an existing permission or **Request Approval** for one device. **Forget** removes the saved domain from this Mac and leaves
existing memberships alone.

To share a saved domain with your other devices, choose **iCloud Keychain** in
**Join by Domain**, then **Save to iCloud** beside that domain. On another Mac,
use **Trust on This Mac** to make the binding available offline to the app and CLI.
A synced domain belongs to the selected personal ID. Saving it does not enroll a
device or change a different local binding.

On iPhone or iPad, choose **Join a pool → Join by Domain with iCloud Keychain**,
then **Join by Domain** under your identity. Select a synced domain or paste the
admin’s verification details under **Add a domain** and choose **Review**.
Compare both IDs and set your device name. Choose **Enroll This Device** for
automatic enrollment or **Request Approval** for one device. For approval,
compare your full personal and pending device IDs with the admin. Return to
the same domain and choose **Check Approval** to finish, or **Withdraw Request**
before approval. Keep the original identity and domain until you finish.
The device keys stay in this device’s Keychain while you wait.
The issuing admin must be online. If a reply is lost, retry with the same identity
and domain. **Pending Devices** shows the device ID to check with the admin
before discarding pending keys. Discarding keys cannot withdraw a request or remove an admitted device.

If two entries for the same domain disagree, verify both IDs with the admin.
Remove only the obsolete entry and refresh. **Remove from iCloud** affects all
synced devices. Local Mac bindings, personal identities and memberships remain.
Remove synced domains before deleting your last copy of the personal identity.

On a running device with an HTTPS relay, `kfs dns kmbr.io` prints a TXT record to
publish at `_kfs.kmbr.io.` with your DNS provider. It exposes the pool ID, this
device's ID and its relay. Anyone can read those. Nothing is published automatically.

    kfs resolve kmbr.io
    kfs resolve kmbr.io --expect POOL_ID

A lookup uses the system DNS resolver and shows unverified contact details. For
enrollment, publish the issuing admin's record and obtain **both** IDs from that
admin over a trusted channel. The relay must be in the configured relay list.

    kfs domain trust kmbr.io POOL_ID ADMIN_DEVICE_ID
    kfs domain list
    kfs enroll kmbr.io --name laptop

The saved IDs apply to `resolve` and domain enrollment. If either ID changes, check
with the admin, then use `kfs domain forget kmbr.io OLD_POOL_ID OLD_ADMIN_DEVICE_ID`
before saving the new details. A different relay is fine if it is configured locally.
For a one-time enrollment without saving the IDs, use
`kfs enroll kmbr.io --expect POOL_ID --admin ADMIN_DEVICE_ID` on an unsaved domain.

This uses the domain as the local pool name. The pool ID and admin device ID differ
from the personal ID. Once enrolled, the device uses its saved membership.

### Use /kfs in Finder, Terminal and other Mac apps

The Finder volume works without a restart. For a shorter path, open
**Advanced Settings** and turn on **Use /kfs shortcut**. This requires the
default shared volume location, administrator approval and a restart. After
restarting, open KFS and try `/kfs/Family` or `/kfs/kmbr.io` in Finder’s
**Go → Go to Folder**.

The shortcut is system-wide and points to one Mac user’s shared volume.
On a shared Mac, use the Finder volume directly if each person needs their
own path. To remove the shortcut, turn it off before uninstalling KFS and
restart. Removing the shortcut leaves pools and their contents alone.

### Enter a saved domain from Bash or Zsh

With kfs running and the domain saved using `kfs domain trust` or the Mac app,
load the shortcut in the current shell.

    source <(kfs shell)
    cd /kfs/kmbr.io
    cd "/kfs/kmbr.io/Shared notes"

The shortcut goes to the actual mounted folder, so `pwd` shows its local path.
It finds an existing pool by ID even under a different name, without DNS. Use
`kfs path kmbr.io` to print that path from a script. Both commands fail if the
mount is unavailable. They leave your mount settings alone.

To enroll a new device as you enter the pool, start kfs with mounting enabled,
restore your personal identity and check with the admin that enrollment is allowed.
Then opt in for that command.

    KFS_CD_ENROLL=1 cd /kfs/kmbr.io

This allows a DNS lookup and enrollment only for a saved domain with no matching
local pool. It can rejoin a pool you previously left. If mounting takes too long,
check `kfs status` and retry ordinary `cd`. The equivalent CLI is `kfs path --enroll kmbr.io`.

The shortcut only changes `cd` in this shell. It leaves existing `cd` customizations
and a real `/kfs` alone. Finder, other commands and tab completion see the usual
mount locations and cannot trigger enrollment. Run `unset -f cd` to remove the
function if you installed it.

### Browse pools and domains in one shared KFS volume

The **KFS** volume groups your pools in Finder (macOS FSKit) or at `~/kfs-root`
(Linux FUSE). The top level is read-only. Open a pool inside it to work with
files according to your role. The Mac app turns the volume on if you have
no saved preference. It keeps an existing custom path or explicit off setting.
On the command line, use these commands to
enable, disable or inspect the volume.

    kfs root on
    kfs root status
    kfs root off

You can also change **Shared KFS volume** in the Mac app’s **Advanced Settings**, or
pass `kfs start --root` for a single session. On macOS, choose **Open KFS in Finder**
from the menu bar or go to `~/Library/KFS-Root/KFS` by default. On Linux, it mounts
at `~/kfs-root`. You can pass `--path PATH` to `kfs root on` or a path
to `kfs start --root PATH` to choose another location outside `~/.kfs` and the
per-pool mount folder.

To remove the **KFS** Favorite, Control-click it in Finder and choose **Remove from
Sidebar**. The app leaves it removed. If it’s missing or you want it back, choose
**Advanced Settings > Add KFS to Finder Favorites** while the shared volume is mounted.

The volume lists your mounted pools under both their local names and any saved
trusted domain pointing to them. Saved domains that are not yet joined appear as
read-only folders containing `Join this pool.txt` with explicit join instructions.
Opening the volume, searching with Spotlight or using tab completion reads only
local state and never sends DNS queries, access requests or approval prompts.
Storage devices do not mount pools, and `--no-mount` never mounts the shared root.

## Editing, deleting and conflicts

A changed file is shared when it has stayed the same for a few seconds. One that never
stops changing, such as a recording or a log, is shared as it is every five minutes, and
less often from about 75 MB. What others get then may be unfinished. Only the finished file goes
into the history, along with what was there before.

A file over 4 MiB is cut into parts at points set by its contents. A small change to a large
file stores and sends only the parts that changed. Update your storage devices first, then the
other devices. An older kfs shows a large file as a short notice that asks for an update, and
cannot open the file.

Any admin or editor can add, change, rename or delete any file in the pool, including
files another member added. Readers can see changes but cannot make them.

kfs stops a script, or a slip, that deletes a large part of the pool. Once a quarter of its
files are deleted on one device within 10 minutes, but at least 100 and at most 1000, that
device refuses to delete more until you answer. The Mac app asks. On the command line:

    kfs deletes          # how many files were deleted on this device lately
    kfs deletes undo     # bring them back
    kfs deletes allow    # delete what you like for 10 minutes

Files deleted before the pause are gone on every device until you bring them back.

On a Mac, a pool has no Trash. Finder asks and then deletes at once, as on a network drive.
Use `kfs restore` to bring a file back (see History and restore). If the Trash still holds files
from an older kfs, it stays in use until you have emptied it and kfs has started again.

kfs also stops a program that changes many files, such as ransomware, at the same limit.
Each file counts once. New files, renames and files that were already counted go on. Saving any other
file fails until you answer. The Mac app asks. On the command line:

    kfs overwrites          # how many files were changed on this device lately
    kfs overwrites undo     # put back what they held before
    kfs overwrites allow    # change what you like for 10 minutes

`undo` also puts back a file that was renamed or deleted after it was changed. It leaves files that
another device has changed since. What it replaces goes into the history. Answer before you
quit kfs: a restart ends the pause and forgets which files to put back. After that, bring each back with
`kfs restore`. Run `allow` first if you are about to change many files yourself, for example
when you edit the tags of a photo collection.

If two members change the same file before either sees the other's change, kfs keeps
both. The version with the newest modification time keeps the name. The other appears
next to it as `name (conflict 1a2b3c4d).ext`. The eight hex digits come from the
contents, so every device shows the same name. A long name is cut short to make room.

## History and restore

    kfs history                        # what changed or was deleted in the pool
    kfs history docs/cat.jpg           # every version of one file
    kfs restore docs/cat.jpg           # bring back the version it replaced
    kfs restore docs/cat.jpg 3f9c2a1b  # bring back one version, by its id
    kfs restore docs                   # bring back every file deleted in docs

Every replaced and deleted version is kept for 90 days, however many there are. After that they
are removed from every device for good. The current version of a file always stays, however old
it is. A deleted file has no current version, so it is gone 90 days after the delete.
Snapshots keep their files regardless.

    kfs set --history 30         # keep old versions for 30 days instead, 1 to 3650
    kfs set --history forever    # never remove them because of their age

This applies to the whole pool, and only an admin can change it, while kfs is running. A
shorter time removes older versions within seconds on every device that is online. Setting
it back does not return them. Update kfs on every device before you change it: older
versions of kfs cannot read the setting and stop syncing with devices that have it.

Each version takes the space of the whole file, on every device that keeps a copy, unless the
file is large. A large file shares its unchanged parts with the versions before it, so a version
takes only the space of what changed. If large files change often, a shorter time saves space.
A kfs from before this had a limit of 30 versions per file. It keeps working in the same pool,
but shows only the newest 30 and drops its copies of older ones, so update every device.

Any leading part of a version id works. `kfs history --json` prints the same data as JSON.
A restore is a change like any other, so it shows in the history too.

## Where a file is

    kfs info docs/cat.jpg        # is it on a storage device, who else has it, its versions
    kfs info ~/kfs/family/docs   # a full path works too; a folder lists what is not there yet

A file counts as on a storage device once one reports a full copy of the exact version you
see. A storage device that is offline still counts, for 30 days after it was last heard
from; kfs says when that was. An edit you just made does not count until it is copied too.

In the Mac app, drop a file on the window or choose File Info from the pool's menu. To
right-click a file in Finder and choose KFS Info and History, first click Turn On in the KFS
window and switch on KFS in System Settings. Finder Menu Settings in the KFS menu opens the
same place, to turn it on or off later.

## Keep files on this device

    kfs keep docs/cat.jpg        # one file
    kfs keep ~/kfs/family/docs   # a folder, including files added later
    kfs keep .                   # the whole pool
    kfs keep                     # what is marked here and how much has arrived
    kfs keep --stop docs         # remove the mark on docs

In File Info on a Mac, turn on **Keep on this Mac**. Before going offline, check
`kfs keep` or File Info for “Available offline”. If space runs short, free some disk
space and kfs will try again. `kfs keep --json` gives the same progress as JSON.

Anyone who can read the pool can do this while kfs is running. The marks stay on this
device and apply to the latest version in the live pool. If you rename a marked folder
or file, mark the new name too. The old mark covers anything put back at the old name.
Stopping one mark leaves any others in place, including a mark on a parent folder.

## Share a file with somebody outside the pool

    kfs share docs/cat.jpg            # prints a link that works for 7 days
    kfs share docs/cat.jpg --days 30  # 1 to 30 days
    kfs share                         # links made on this device that still work
    kfs share --cancel 3f9c2a1b       # stop one, by its id

Admins and editors can share. The other person needs kfs, but no pool:

    kfs get kfs://share/...           # saves the file in the current folder
    kfs get kfs://share/... --to ~/Downloads

A link is for one file, in the version you see when you make it. Later edits are not shared.
It gives no access to anything else in the pool. Send it privately: whoever has it can
download the file until it expires. `kfs get` never replaces a file that is there already.

A device that has the file must be online. A storage device is best for this, and
`kfs share` says so if none has the file yet. Every device that serves links needs a kfs that
knows them, so update your storage devices first.

A link stops early if you cancel it, if the device that made it leaves or is removed, or if
the pool no longer keeps that version (see History and restore). A device that is offline
when you cancel can still serve the link until it hears of it. Nobody can take back what was
downloaded.

## Snapshots

    kfs snapshot holiday         # save every file in the pool under a name
    kfs snapshot                 # list snapshots; the one on display has a star
    kfs checkout holiday         # show a snapshot in your mount, read-only
    kfs checkout HEAD            # back to the live pool
    kfs snapshot -d holiday      # delete a snapshot

`kfs snapshot` refuses while changes from this device are still being shared. While a
snapshot is shown, your mount is read-only. A snapshot keeps its files in the pool. Any
admin or editor can delete a snapshot, not only the device that made it.

## Members and removal

    kfs members                    # devices, their roles and whether they are online
    kfs remove laptop              # by name, or by the id that kfs members shows
    kfs remove --recovery laptop   # with the recovery code, typed or piped in

The Mac app's Devices list, `kfs members` and `kfs status` show how this device connects
to each other member. **Direct** means traffic goes straight to the other device.
**Via relay** means a relay forwards the encrypted traffic. You can see both if separate
connections use different routes. A device can be online without a route shown, for
example if another member passed on its latest announcement.

You can also see which kfs each device runs. The version number can stay the same across
many builds. “Older kfs” means another device in the pool has a newer build. Some devices
run a kfs too old to report its version. For an offline device you see its last report,
if one is available.

Who may remove whom:

- An editor or reader can remove only itself, with `kfs leave`.
- An admin can remove any device that is not an admin. It can remove an admin only if
  it brought that admin in, directly or through admins it brought in.
- The recovery code can remove any device.

Removing a device that held the pool key changes the key. The remaining devices get the
new key from members that hold it. Storage devices never hold the key, so removing one
does not change it.

A removed device gets no further changes and keeps every file it already had. It learns
it was removed when it next tries to reach the pool. It can save its files with
`kfs leave`.

## Recover a pool

Use the recovery code when every admin device is lost, or a new device needs to become
an admin. One device of the pool must be online. On that device, run `kfs address` and
copy the output. Then, on the new device:

    kfs recover --from <address> --name replacement
    kfs start

kfs asks for the recovery code, or you can pipe it in. The new device becomes an admin.
`kfs address` only says where to find the pool. It does not let anyone in.

If only a storage device survives, use its address. Enter the recovery code on
the replacement computer. The storage device never needs the code or a pool key.
Open the recovered files and copy them to a separate backup while the storage
device is online. The code cannot restore data that no surviving device holds.
Once you have checked the backup, remove the lost devices as described above.

## Check the copies on this device

    kfs verify
    kfs --pool family verify --json
    kfs verify --repair

While kfs is running, any member, including a storage device, can check every encrypted
file copy this device lists as complete. kfs reads each distinct copy once and compares
its hash with its content ID. It prints the IDs of missing, corrupt or unreadable copies
and exits with an error if it finds any. With `--repair` it replaces each of them with a good
copy from a device that is online. Without a good copy the damaged one stays as it is, since
most of it may still be readable.

kfs also does this by itself: it checks every copy about once a month, and one that could not
be read right away. `kfs status` and the Mac app show damaged copies that still wait for a good
one. Other devices do not count on them meanwhile. Phones check only when asked.

Uncached files and partial downloads are normal and are counted separately. A copy evicted
during the scan is skipped. The counts reflect what this device knows when the scan starts.
A clean result says nothing about other devices, unpublished edits or copies that have
already disappeared from the local inventory.

## Settings

    kfs set --cache 20G --replicas 3    # saves the values for this pool
    kfs set                             # prints them; "(default)" marks unset ones

`--cache` is the disk space this device uses for other members' files, per pool (default
5G). `--replicas` is how many copies of each file the pool keeps (default 2). A storage
device keeps as many as it can fit. `--replicas 0` stops automatic replication. Files
kept with `kfs keep` still download. Other members’ files kept this way count toward
the cache limit and can take it over the limit. A running pool
applies a change within seconds. `kfs set --history` is different: it changes the whole
pool (see History and restore). A `--cache` or `--replicas` given to `kfs start` wins
until that kfs stops. Lowering the cache never removes a copy used in the last minute.

To keep little on this device, let files leave it once a storage device has them:

    kfs --pool family set --offload on         # files leave once a storage device has them
    kfs --pool family set --offload recent     # keep recently used files, see below
    kfs --pool family set --offload off        # keep them, the default

The Mac app has this in a pool's settings under "Files on this Mac", and the iPhone app,
without `recent`, in the pool's details. It is off by default and belongs to one pool on one
device. A file goes once an online storage device has a full copy and it has not been used
here for a minute; one added on a computer first stays readable for a minute after its last
change. Turning it on takes about a minute and a half to have an effect. Then:

- Files still show, and download again when you open them. That needs a device with a copy
  to be online. Files marked with `kfs keep` stay.
- A computer removes a file only while an online storage device holds a full copy. A copy on
  another computer is not enough. A pool without a storage device removes nothing, and
  `kfs set` and `kfs status` say so.
- A device with this setting does not count its copies for the other members. A phone never
  counts. A phone's file can still leave once another computer holds a full copy.
- This device makes no automatic copies for the pool, whatever `--replicas` says.

`recent` keeps the files this device used lately, and removes the least recently used ones
only when space is needed. Space is needed when a `--cache` limit has been set and the cache
is over it, or when the disk has less than 5% of its size free. That threshold stays between
2 GB and 20 GB. Without a `--cache` limit, only a low disk removes files. Removing a copy
does not always free the space at once (snapshots of the disk, such as Time Machine's, hold
it), so kfs removes only what it needs, waits 90 seconds, and if the disk did not get back
half of what was removed, waits an hour before it removes more, then two hours, and up to a
day. Copies of old versions go before current ones. Files used in the last minute stay. When
kfs restarts it forgets when each file was used, so the order starts again then.

    kfs set --cache 2G       # a limit for recent mode
    kfs set --cache default  # removes the saved limit: 5G in the other modes, none in recent

A storage device cannot use this setting. A phone ignores `recent`.

## Leave a pool

    kfs --pool family leave

Leaving stops the pool here and deletes its data from this device. kfs first checks your
files. It refuses, and says how many are affected, while any of these is true:

- Some of your files exist only on this device.
- This device holds the last copy of files from other members.
- Some files are still being indexed.

`--force` skips the check. Leaving while kfs is not running also needs it.

kfs then unmounts the pool and saves every file stored here, decrypted, into
`~/family (left kfs)`. If that name is taken it uses ` 2`, ` 3` and so on. Anything in the
work folder moves there too. If the disk cannot tell two names apart, such as `Notes.txt`
and `notes.txt` on a Mac, the second is saved as `notes (conflict 1a2b3c4d).txt`. The folder must be on the same disk as `~/.kfs`;
`--files-to DIR` picks another place on it. Then kfs deletes the pool's keys, settings,
index, cache and snapshots from this device. Other pools are not touched. If leaving is
interrupted, kfs will not start that pool until you finish with
`kfs --pool family leave --force`.

## Storage devices

A storage device keeps encrypted copies of files for the other members. It cannot read
file names, folder names or contents, and it never gets the pool key. It can see how large
each stored part is, including each part of a large file. Run one on a server
that is always on, so the pool stays available while your laptops are off. It keeps as
many files as its cache allows (5G by default). Once that is full, it gives up old versions
that an online device also has, to make room for current files. If there is still no room,
`kfs status` there says so.

On an admin device, `kfs invite --role storage`. On the storage device,
`kfs join <ticket> --name server`. The repository's `compose.yaml` runs one in Docker
(`kfs start --no-mount --cache 100G`, up to 100 GB for each pool). Put the invite in a
file named `.env` next to it, then run `docker compose up -d`:

    KFS_JOIN=<ticket>
    KFS_NAME=server

`KFS_JOIN` takes several invites separated by spaces, and also works for `kfs start`
outside Docker. Pools the device is already in are skipped, so it can stay set after the
invite is used up or expires. If an invite stops working before the device is let in, put
a new one in its place and run `docker compose up -d` again. Taking an invite out does not
leave the pool. If you leave a pool, take its invite out, or the next start tries to join
again. `docker compose exec kfs kfs join <ticket>` still works too.

`docker compose logs -f` shows whether the device was let in, which members come online and
go offline, each file copied, and the totals at least every 10 minutes. To see failed
connections too, add `KFS_LOG=error,kfs=debug` to `.env` and run `docker compose up -d`
again. `docker compose exec kfs kfs status` prints the current state.

To use a Docker storage device as a temporary mailbox for `--via-storage` offline-admin
approval requests, print its public address with:

    docker compose exec kfs kfs address
    docker compose exec kfs kfs --pool family address   # when holding multiple pools

Verify that address independently before giving it to a joining device.

In the container `HOME` is `/data`, so data lives in `/data/.kfs`.

## Hosted service (optional feature)

Only available in builds with the `service` feature (`cargo build --features service`).
There is no public service yet.

    kfs up --service https://service.example --name laptop
    kfs up --status
    kfs down

`kfs up` prints what the service will see and a URL to open in your browser. Once you
confirm there, it saves the link in `service.json` (mode `0600`). While `kfs start` runs,
it reports this device's kfs version, storage use, limit, offload setting, and each
pool's derived ID, name, size, role, held bytes and completeness. It never sends file
names, paths, contents, member lists, addresses, keys, invites or recovery codes.

`kfs up --status` shows whether this device is linked and when it last reported, without
printing the token. `kfs down` removes `service.json` offline and stops reporting without
touching any pool.

### Add a device with a code

Only in builds with both `service` and `pairing` (`cargo build --features service,pairing`).
After linking a device with no pools, `kfs up` shows a six-character code. Use
`kfs up --code` to show a code or resume an unfinished request. On a device that
already has your personal identity, run `kfs approve` and enter the code at the
prompt. It shows the new device and the pools before asking you to confirm. Use
repeated `--pool NAME` options to choose pools. For storage, use
`kfs up --code --storage` and `kfs approve --storage` on an admin device. For a
saved domain, pairing only uses its saved admin. If an issuing admin is offline,
run `kfs up --retry` later. If pairing stopped with saved keys but no proof, run
`kfs up --code` to finish with those keys, or `kfs up --cancel` to drop them.
Run `kfs start` to mount joined personal pools or connect a storage device.
`kfs up --status` lists unfinished pairings. `kfs up --cancel` discards them,
even when offline. If proofs were already saved, it prints each device ID
because an admin may already have admitted it and may need to remove it.

## How it works

| Part | Approach |
| --- | --- |
| Volume | macOS: an FSKit extension (`macos/Volume`) that forwards each file operation to kfs over a private socket (`src/mount/fskit.rs`). Linux: FUSE (`src/mount/fuse.rs`) |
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
  ChaCha20-Poly1305, XChaCha20-Poly1305, BLAKE3, HPKE with X25519, and Ed25519. How kfs
  combines them is kfs's own code. Keep another copy of anything important.
- **Keys are in `config.json`,** readable only by your user. They are not in the Keychain.
- **Files being edited are on disk in plain form,** in the pool's `work` folder, until
  about a minute after the last change.
- **Members, including storage devices, can see** how many blobs there are, their sizes
  (for a large file, the size of each part), when they change, device names, roles, kfs
  versions and builds, and which device holds which blobs. A storage device serving a link to
  a large file also learns which parts make it up. See [SECURITY.md](SECURITY.md).
  People on the network can see traffic between addresses.
- **Anyone with the pool key can check for a known file.** The same contents always
  encrypt to the same bytes. Without the key, the sizes of a large file's parts can still
  show that a known file is in the pool.
- **Files with dot names are shared too,** such as `.env`, which often holds passwords, and
  everything in `.git`. Let two people work in one git repository at the same time only
  through a copy each: kfs keeps both versions of a file, and git expects one.
- **Programs may run what is in a shared folder.** Git runs the hooks in `.git`, and some
  editors run tasks from a project's settings. Any editor of the pool can change those files.
- **Files that systems make for themselves stay on the device,** such as `.DS_Store` and
  trash folders. macOS keeps tags and other extra data in files that start with `._`; those
  stay too. Owners and permissions other than the executable bit are not shared.
- **Symbolic links only work within the pool.** One that leads elsewhere, or that starts with
  `/`, is refused, because it would lead to something else on another computer. On an iPhone,
  and with an older kfs, a link is a small file that holds the path.
- **A removed device keeps what it had.** Removal stops its access to new changes, but
  cannot take back files it already copied. A device that leaves on its own does not
  change the pool key, so it keeps that key. Removing another device does change it.
- **kfs is not a backup.** A delete removes the file on every device. History helps for
  90 days, unless an admin changes that, and then the old versions are removed.
- **Whoever has a link sees addresses.** It holds the IP addresses of up to four devices, and
  the pool's id. The device that serves the file sees the address of whoever downloads it.
- **Members see each other's IP addresses.** When a direct connection is impossible,
  traffic passes through a relay run by n0. Use `kfs start --relay URL` for your own, or
  `--relay none` to turn relays off.

## License

The kfs source code is licensed under the [Mozilla Public License 2.0](LICENSE).
For a numbered release, the [source repository](https://github.com/crskbr/kfs/tags)
has a matching version tag. Dependencies retain their own licenses.

## Tests

    cargo test
    cargo build && python3 tests/e2e.py     # real processes and mounts, 1-3 min

Linux CI also tests each branch against `main`. To check a particular older build,
run `KFS_PREVIOUS=/path/to/older/kfs python3 tests/e2e.py mixed_versions` after
building the current version. Each version takes a turn hosting the pool, both
edit a file, then the older device upgrades in place.
