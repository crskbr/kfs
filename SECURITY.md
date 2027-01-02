# Security

What Puddle protects, what it does not, and which rules a change must keep. How the parts work
is in [docs/design.md](docs/design.md).

**Encryption and console orders have not had an outside review.** They use established libraries, but how Puddle
combines them is its own code. Keep another copy of anything important.

To report a problem, open an issue that asks for a private contact. Leave the details out.

## Who can do what

| Who | Can | Cannot |
| --- | --- | --- |
| Someone on the network | See traffic between addresses, and ask to join | Connect for anything else, or read anything |
| Someone with a personal credential or its backup | Ask an admin to approve one device, or enroll automatically through each admin that enabled that identity | Join a pool solely by claiming the same name |
| Someone with an unused invite | Join with the role in the invite until it expires | Choose another role |
| Someone with a link to a file | Download that version of that file until the link expires or is cancelled. See its name, the pool's id and the addresses of up to four devices | Read, list or test for anything else |
| Storage device that joined with an invite, or a backup server in a pool made in the console (an always-on server there is a device with the key, below) | Keep encrypted files, serve them to members and to people with a link, and, in a pool that was not made in the console, let in devices that have an invite. See blob sizes, including the size of each chunk of a large file, when they change, device names, roles, Puddle versions and builds, advertised availability, capacity, holdings and the number of current files cached by a transient device. For a large file whose link it serves, see which chunks make it up | Read file names, folders or contents, or hold a key |
| Reader | Read everything in the pool | Change files |
| Editor | Also change, delete and restore any file, and make links to files | Invite or remove others |
| Admin | Also invite, set how long history is kept and the pool copy target, remove devices that are not admins, and remove admins it brought in | Remove other admins |
| Holder of the recovery code | Read everything, make any device an admin, remove any device | |
| Device in a pool made in the console, apart from a backup server | Read, change, delete and restore any file, make links, set how long history is kept and the pool copy target, and change the pool key. The device that made the pool also holds the recovery code until it is saved elsewhere | Add or remove devices, or change the settings of another device |
| Device of someone in another organization, in a pool shared with them | The same as any device in a pool made in the console | Add or remove devices, or share the pool further through the console |
| Holder of one of your passkeys, signed in to the console | Make pools, set their copy targets and how long they keep old versions, add any device to a pool made in the console, accept a pool that another organization shares, for one of your devices at a time, remove any device from it, and open its recovery code if that passkey was given a backup key. So also everything the holder of the recovery code can | |
| Someone with an unused link to join an organization | Join it with their own GitHub account, within seven days | Read anything in a pool |
| Person invited to an organization | Link their own devices, and see the pools those are in, with the devices and people there. Once the owner adds one of their devices to a pool, everything a device in that pool can | Approve orders, make sign-in keys or invitations, or open recovery codes |
| Holder of a sign-in key | Link a device to the organization until the key expires, is used up or is revoked | Sign in to the console, obtain a pool key or access any files with the sign-in key alone |
| Optional hosted service (after `puddle up` or starting with `PUDDLE_KEY`) | See IP addresses, when linked devices are online, device names, platforms, Puddle versions, storage use, limits, offload state, and per-pool derived IDs, names, sizes, roles, held bytes, completeness, room for more, missing replica bytes, number of copies asked for and how long old versions are kept, with the public keys of the linked device and its owner in each pool. Also the system version, free and total disk space, each device's settings in a pool, which passkeys it trusts, which removals it has heard of, and whether a recovery code is not yet saved. Of each person, the GitHub account, name and email address, and the name written on their invitation. An order also reveals its exact target public keys, value, timing and passkey assertion, and one that makes a pool its name, devices and settings. It makes the links that invite people to an organization, and gets the public keys each device will use in its next pool. It holds sealed recovery codes and sealed member logs | Open those, read file or folder names, contents, pool keys, pool invites or recovery codes, or change a pool or setting without an assertion by a passkey that the devices know |

## Threats

| Threat | Protected? |
| --- | --- |
| Someone reads the disk of a storage device | Partly, if it joined with a storage invite or is a backup server. It never has a key, so names and contents stay hidden. Sizes do not. See [What a storage device learns](#what-a-storage-device-learns). An always-on server in a pool made in the console has the key, so its disk gives away the whole pool |
| A device advertises itself through mDNS or contacts the public BitTorrent DHT | Yes, by default. `--local-discovery` advertises addresses on the local network. `--dht` publishes the endpoint ID and relay address, and DHT nodes contacted can see the source IP. Peers and relays still see connections with discovery off |
| Someone steals a personal identity | The CLI protects the local credential and backup with file permissions. They contain the private key. Opting into iCloud Keychain also makes the personal key available to the signed Puddle apps on synced devices. Removing it there leaves independent local copies intact. Revoke the identity in each pool and replace it. Check separately for devices joined by invite or without recorded attribution. Offline issuers can still admit devices until they sync. Peers withhold new keys from and remove devices whose original human approval predated the revocation (lower or competing equal-number epoch), including automatic renewals on longer competing branches even if the issuer never returns. A revocation written beyond a removed admin's cut stays void for membership so it cannot withhold or remove devices, though it still stops automatic renewal; any device already admitted through a renewal before the merge stays a member and must be removed by hand. A deliberate human approval made on a longer branch that had not seen the revocation must still be removed manually after sync. Recheck after sync, especially with admins outside the revoker's removal authority. Forgetting one copy cannot revoke another |
| Someone copies a pool's data from a member's disk | No. The keys are beside it in `config.json`, readable only by the user. Disk encryption helps. A disk image or another backup tool copies them too |
| Someone reads a Time Machine backup of a member's Mac | Yes. Puddle's folder, with the keys, the encrypted files and the file names, is left out of Time Machine, and so is the Mac app's log. So the backup cannot bring a pool back either: add a restored Mac to the pool again. A file that only that Mac had is lost with it. A personal identity backup that you saved yourself is copied like any other file |
| A removed device reads files added later | Yes, once the other members have heard of the removal. The pool key changes |
| A removal is undone because its signer used one number twice: an admin device restored from a backup, or the recovery code used on two devices that are out of contact | Partly. The removed device is a member again. Members hand it no new key, unless they run Puddle 0.4.1 or older. An admin device makes its own removal again and changes the key as soon as it notices. For the recovery code `puddle status`, the Mac app and the log name the device, and until you remove it again it can read what is added, with the key it had. An undone admin can also still do what admins can, including making the next key. A restored device waits for news from another member before it signs anything, which prevents most of this, but not if that member is behind too, or if a whole disk or virtual machine was rolled back. If the admin that signed the undone removal is itself removed first, nobody holds back the key any more: remove the other device before it. Pools made in the console are not affected |
| A removed device keeps files it already had | No. Nothing can take them back |
| A device that left on its own keeps the pool key | No. Remove a device that held the key, which changes it, if this matters |
| Malware running as the user | No. It can open the mounted folder too |
| Someone with the pool key checks whether the pool has a known file | No. The same contents always encrypt to the same bytes |
| Someone who can publish to the Puddle repository on GitHub ships a harmful Mac app | No. GitHub signs releases dispatched from `main`. Someone who can change `main` can put harmful code in the next signed release. The checksum beside each build only catches damaged or mismatched downloads. A signed copy refuses updates without the same developer's signature, which stops someone who can only replace the published files. A copy you built yourself does not check who signed an update. Nothing is installed until the user agrees |
| GitHub learns which addresses run the Mac app | No. It sees each check for updates. They can be turned off, and send nothing about the pools |
| Another user of the same computer reaches a pool through the mount's socket | Yes. It has no network port, the socket is open only to the user, and the extension holds no keys |
| An invite was altered to say it is for a storage device when it gives another role | Yes. The joining device compares it with the role in the signed member list and refuses to join if they differ, before it keeps the pool key |
| A member with an invite that was used up, expired or cancelled lets in another device | Partly. The device appears in the member list and can fetch encrypted files, but honest members give it no key. With an admin invite it can still remove devices that are not admins and let in others, until an admin that brought it in, or the recovery code, removes it. Those get no key either, and members ignore a new key, history setting or copy target from it. A member that has the key can always pass it on. When a storage device accepted it, the expiry is only enforced a week later |
| A link is passed on, or used after it was cancelled | Partly. Anyone who has it can use it. A cancelled link is refused by every device that has heard of it, and one that has not heard from the link's maker at all refuses it too. An offline device can serve it until it hears, or until it expires |
| A member lies about keeping a copy, loses it or stops serving it | Partly. Before a device drops its copy to make room, the devices it relies on must each show a random piece of theirs. That does not prove they keep it afterwards. A stale or false full listing can still suppress replication, make a phone withdraw its offer, show a backup that does not exist, or let a device leave. An unstable member does not satisfy the copy target. A stable member can still lose its copy |
| Files opened from the Files app on an iPhone or iPad | No. iOS keeps a readable copy of each file opened there, and its list of names, protected by the device's passcode. Turning off "Show in Files app" removes them. Edits made there wait for the app encrypted. Puddle's own list for the Files app is encrypted under a key in the Keychain, and shows only how many files there are and when they change |
| Files waiting to be added in the iPhone or iPad app | Partly. Puddle keeps a readable copy of each until it is in the pool, so that adding can go on while the device is locked. Like the keys of its pools, the copies cannot be read after a restart until the device is first unlocked. They are left out of backups |
| An editor replaces or deletes files and hides that from the history | Mostly. Devices that had the replaced version notice, keep it as long as the pool keeps old versions, and ask storage devices to keep it. Devices that never had it cannot know. An editor can still delete files openly, and they are gone when that time is over |
| An editor puts a symbolic link in the pool that leads to a file elsewhere on another member's computer | Yes. Puddle neither makes nor follows a link that leads out of the pool |
| Files being edited, on disk | No. They are in plain form in the pool's `work` folder until about a minute after the last change |
| An optional hosted service is linked or compromised | Partly. It is contacted when you link a device by browser or sign-in key and while it stays linked. It sees device names, IP addresses, online status, pool names, derived pool IDs, the sizes of pools before and after encryption, roles, storage use, and each linked device's public keys. Orders also reveal target public keys, values and passkey assertions. It never receives file names, contents, private keys or pool invites, and gets member logs and recovery codes only sealed. It can hide, delay or lie about an order on the page, or ask a person to sign a different order; a registered passkey must sign the exact bytes before a device acts. If a compromised page asks for a new recovery backup or shows a recovery code, it can read what your passkey opens there. If it supplies both the first passkey and its check code, matching codes do not establish who owns the key. Check registration against an independent authenticator source. With Pool Notifications on, the Mac app notifies you when a device is added to a pool it is in. That reports an addition after it happened and does not prevent it. `puddle down` unlinks locally and stops reporting. It refuses until the device has left every pool made in the console |
| The service is compromised while a new device is linked | Partly. A device takes the organization's passkeys from the service when it is first approved, or the first ones offered later if there were none, and keeps those, also when it signs in again, until `puddle down`. A service that lies at that moment can put the device in a pool of its own making. It could also name its own backup key for your passkey, and so open the recovery code of a pool made by that device. A device refuses to join a pool that trusts a passkey or backup key it was not given. `puddle up --status` shows a code for each passkey: compare it with your other devices |
| A passkey is stolen, and you delete it in the console | No. Every pool made while devices trusted it goes on trusting it, and so do those devices. The console refuses new orders signed with it, but a dishonest service or any device of the pool could still pass one on. Make a new pool if this matters |
| The service holds back an approved order | No. An order that adds or removes a device counts whenever a device writes it down in the pool, and devices refuse to start one after it expires. A removal that is held back has not happened: check that the device is gone from `puddle members`. An order delivered twice runs once. Each device reports the signed removals it has heard of, so the console can say whether a second one confirms it, but a dishonest console can make that up. An old order cannot bring back a device that was removed |
| The phone’s console sign-in credentials copied from a backup | They are stored in a non-synchronizing, device-only Keychain item. The app replaces the pending poll secret with the machine token when approval completes. Sign Out deletes that item. |
| The service loses or deletes the sealed recovery code | No. The device erases its copy once the service has returned the backup. Open it in the console and write the code down as well. The pool keeps working without it |
| The console or a member turns a backup server into a device with the key, or passes a device with the key off as a backup server | Yes. Your passkey signs which of the two a device is, and every member works that out from the signed orders. One that two orders name as both is neither. It may hold the key, so remove it: up-to-date members stop giving it keys and change the key once, but a member on an older version goes on giving it each new one until it is removed. To change a device from one to the other, remove it and add it again with new keys. A device that has the key can always pass it on, as any member can |
| The recovery code is typed on a storage device or backup server | Partly. `puddle remove --recovery` and `puddle recover` refuse there before they ask for it, and so does the Mac app. Whoever controls that computer can replace Puddle, or the list it goes by, so only type the code on a device that you trust with the files |
| The console offers a device another pool under your pool's name | Yes. The device joins only if the message comes from the device that your passkey ordered to make or extend the pool, and the pool trusts only passkeys that the joining device already knew. For a pool of another organization, your passkey must first have signed for that pool's ID |
| The console lies while a pool is shared with another organization | Partly. Nobody joins without a passkey approval on both sides, but both learn the pool's ID and the device's key from the console. A dishonest one can show the guest another pool under the same name, or have the owner approve a device of its own, which could then read and change the whole pool. Before you approve, ask the other person whether they offered that device. Afterwards compare `puddle members` on both sides |
| Someone you shared a pool with passes it on | No. They can copy every file, and the pool key, to anyone. Share only with people you trust with the whole pool |

## Access requests

A request discloses the personal ID, device keys (public only) and device
name to the contacted admin. When you explicitly choose storage forwarding, that peer also sees the public
IDs, device name and signed request. It can drop or delay delivery. The admin
verifies both signatures and the current storage membership before queuing
the request. Neither a pending request nor a decline grants access. Expired entries are ignored and
discarded on the next queue write. The queue is bounded but can fill.
Verify both IDs independently before approving. Approval makes the device
a member immediately, even if the requester never collects the reply.
Declining a request leaves separate automatic permissions intact.

## What a storage device learns

This is about the storage role, which a backup server in a pool made in the console also has. Every other
device there has the key, also an always-on server.

A backup server also sees the pool's name, the orders in the member log, with every device's
settings, and the public keys of the passkeys. It cannot change the pool: what it writes in the log about
members, keys, copies or history does not count. It can only leave, and change its own name.

A storage device sees encrypted blobs, never a pool key. The member log also reveals
public IDs used for enrollment or directory entries, the issuing admins, the granted roles and which
devices enrolled under each personal ID. The roster command is admin-only, but
anyone with the signed log can read these links even after a device leaves. Reusing an
identity can link activity across pools. User labels are encrypted under a pool
key. Storage peers see their length and when they change. Anyone with the
corresponding key can read historical labels even after clearing them. Names
may collide and never prove identity. Its view still says things about the files:

- **Sizes.** It sees the size of every blob. For a large file, that is the size of each chunk
  and of the list. These sizes are not secret.
- **Arrival.** The chunks of a large file arrive together, when the file is first sent or
  changed. So the device can see that a group of chunks came from one change.
- **Shared chunks.** Two versions that differ by a small edit share most of their chunks. The
  device sees which chunks they share, so it knows the versions are related. It does not know
  what they are.
- **Guessing a file.** Where a file is cut depends on its contents, and the cut points are
  public. So someone who already has a file can cut it the same way and compare the chunk sizes
  with the blob sizes on a storage device. If many sizes match, in order, the pool very likely
  holds that file. The check needs no key. The stored sizes are sealed sizes, which add 16 bytes
  for each 64 KiB of contents, so the check must add them too. Cutting by contents is what keeps
  edits small, so this cost comes with that.
- **Old versions.** Editors tell it which blobs only the history still needs, so that it can
  put current files first. So it knows when a blob's file was changed or deleted, and when an
  old version is restored.
- **Pool copy target.** Storage devices can read the signed copy target and see which devices
  announce themselves as stable, and which of those say they are computers. They see
  capacity, free space and encrypted blob holdings.
  With Extend no copies are made, so losing the device where a file was added permanently loses
  it. Replicate (1) requires just one stable copy. Losing that device can permanently lose data.
  Replicate needs enough distinct stable devices online with room for all the required
  copies. Devices can share a failure, for example if they use the same physical disk.
  Keep an independent backup.
- **Serving a link.** To serve a link to a large file, the device reads the chunk hashes from the
  person downloading it, and checks them against the link. So it learns which chunks make up that
  file, and from their sizes roughly how large it is. It learns no name and no key.

## What counts as a vulnerability

1. A device that is not a member gets anything beyond an answer to its request to join,
   or the one encrypted file named by a valid link.
2. A device with the storage role gets a key, a file name or readable contents.
3. A device does more than its role allows, or a removed device still gets new changes from
   a member that knows of the removal.
4. An invite works after it has expired, or after a removal has changed the pool key. A link
   works after it has expired, or on a device that knows it was cancelled or its maker removed.
5. Two different contents are encrypted under one key and nonce.
6. Data from another device writes outside the pool's folders, crashes Puddle or uses unlimited
   memory or disk.
7. Keys, invites or recovery codes end up in logs or in files other users can read.

These are known limits, not findings: the rows marked No above, members seeing each other's
IP addresses, and one invite letting in an extra device when two members that are out of
contact both accept it.
