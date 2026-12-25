# kfs

<img src="assets/kfs-mascot.png" alt="Puddle the platypus holding a folder" width="240">

A peer-to-peer filesystem for macOS and Linux. Copy files into a mounted pool to publish
them. Open a file to stream it from the members who have it. kfs manages local
storage automatically. No separate share folder or kernel extension is needed.
Macs and Linux machines can share the same pools.

    git clone https://github.com/crskbr/kfs.git kfs-src && cd kfs-src
    cargo build --release
    alias kfs=$PWD/target/release/kfs

Do not clone into `~/kfs`: that is where kfs mounts your pools.

macOS needs nothing else. Linux mounts through FUSE and needs `fusermount3`,
which many desktops already include. kfs runs as your normal user, not root.

    sudo apt install fuse3      # Debian, Ubuntu
    sudo dnf install fuse3      # Fedora
    sudo pacman -S fuse3        # Arch

## Start

    kfs start

This mounts the public pool at `~/kfs/public` and every pool you have created or
joined at `~/kfs/<pool>`. Leave it running. Pools you create or join later are
mounted within a few seconds, without a restart. Stop everything with Ctrl-C.

**Anyone can read files copied into the public pool**, and its members can see
your IP address. To stay out of it, run a single pool with
`kfs start --pool family`. `kfs start --global` runs only the public pool.

## Create and share a pool

With kfs running, use another terminal.

    kfs create family

Once the running kfs reports that `family` is mounted, copy files in and print
an invite.

    cp -R Photos ~/kfs/family/
    kfs invite --pool family

Send the ticket privately. The recipient runs `kfs join <ticket>`, and the pool
appears in their running kfs too.

Only copy files into a running mount. A stopped mount is an ordinary empty
directory. kfs refuses to mount over existing files. If a pool cannot start, the
others keep running and kfs retries it every 30 seconds.

## Choosing pools and options

| Command | Without `--pool` or `--global` |
| --- | --- |
| `kfs start` | Runs the public pool and all your pools. Only one can run at a time |
| `kfs status` | Shows every running pool. `--json` prints a list instead of a single object |
| `kfs invite`, `kfs tag`, `kfs checkout` | Use your first pool. They do not apply to the public pool |

A single-pool `kfs start` does not pick up pools you join later.

| `kfs start` option | Effect |
| --- | --- |
| `--cache 20G` | Disk space for other members' files, for each pool separately (default 5G) |
| `--replicas N` | Copies to keep across a private pool (default 2). Affects the public pool only with `--global` (default 0) |
| `--name NAME` | Name shown to private pool members (default `$USER`). You are `anonymous` in the public pool unless you also pass `--global` |
| `--mount DIR` | Mount elsewhere. Needs `--pool` or `--global` |
| `--no-mount` | Take part without mounting anything |
| `--no-discovery` | Do not search the local network or DHT. Leaves out the public pool |

If you previously used `~/PoolShare`, copy its contents into your mounted
pool. kfs no longer scans that folder. To reuse an older identity,
pass `--home ~/.poolfs`.

## Tags and read-only checkout

With a private pool running, use another terminal to create and browse snapshots.

    kfs --pool family tag holiday
    kfs --pool family tag
    kfs --pool family checkout holiday
    kfs --pool family checkout HEAD
    kfs --pool family tag --delete holiday

A tag captures the shared files currently indexed and available to the creator.
Wait for remote changes to arrive first. Pending local changes block tagging.
Empty folders, dotfiles and symlinks are outside the index. Tag names are
immutable. If two members independently use the same name for different
snapshots, checkout reports the conflict.

Checkout affects only your mount and survives a restart. The live pool keeps
syncing in the background. Returning to HEAD shows the latest files without
restoring or overwriting anything. Close files before switching and allow a few
seconds for Finder or your file manager to refresh. Running `kfs tag` lists known tags and marks
the current view with an asterisk.

Creating a tag pins the manifest and files on the creator. Pool members
automatically copy complete snapshots toward their `--replicas` target (two
copies by default, including the creator). Once a replica finishes, it
advertises the tag and can serve new checkouts with the creator offline.
Replication runs in the background. Creating a tag does not wait for another
copy. If the creator leaves too soon, the tag may be unavailable.

Automatic copies count toward `--cache`. A replica needs room for all missing
content, with identical blobs stored once across snapshots. Complete replicas
survive restarts and ordinary cache eviction. Use `--replicas 0` to opt out.
Lowering the cache budget or disabling replication at restart can release
automatic copies. Creator pins and explicit checkouts use space outside the
cache budget. Checkout pins last until you switch away. Deleting a live file
leaves its tagged versions readable.

Only the member that created a tag can delete it. Use `kfs tag -d holiday`
or `kfs tag --delete holiday`. The creator signs the deletion and members
relay it to peers as they reconnect. A disconnected member may still see the
old tag until it syncs. Upgrade all members for deletion support.

Existing checkouts stay read-only and usable until you switch away. The name
can be reused for a new snapshot. Deletion releases the old snapshot's pins
while preserving live files, other tags and active checkouts. Cached bytes can
remain until eviction. Deleting a tag does not securely erase other copies.

## How it works

| Part | Approach |
| --- | --- |
| Volume | macOS: a writable NFSv3 server on localhost, mounted by the built-in NFS client (`src/mount/nfs.rs`). Linux: FUSE (`src/mount/fuse.rs`). Both present the same volume (`src/mount.rs`) |
| Index | Each peer signs a listing of its own files. Listings spread by gossip and are merged locally, so there is no master copy (`src/index.rs`) |
| Transfer | 1 MiB pieces, each from the peer expected to be fastest; slow pieces are requested a second time elsewhere. Partial holders serve too. Reads prefetch up to 32 MiB (`src/swarm.rs`) |
| Integrity | Files are addressed by BLAKE3 hash and every piece is checked on arrival |
| Durability | Members copy files that have fewer than `--replicas` holders, within `--cache` (`src/node.rs`) |
| Networking | [iroh](https://iroh.computer): encrypted QUIC with NAT hole punching. Peers are found through the ticket, other members, the local network and the BitTorrent DHT |

Same path, same content: listed once. Same path, different content: the newest
keeps the name, the others appear as `name (conflict 1a2b3c4d).ext`. A file is
listed while at least one online member has all of it.

## Know before you share

- **A pool ticket grants permanent, full access.** Anyone holding it can read everything,
  add files and pass it on. Members cannot be removed; start a new pool instead.
- **Members see each other's IP addresses**, and files are not encrypted on the
  disks of members who cache them.
- **You may store and serve other members' files**, up to `--cache` per pool. In the
  public pool this covers only files you open, unless you raise `--replicas`.
  `--replicas 0` disables automatic copies. Creating or checking out a tag can still download the entire snapshot.
- Any member can publish a "newer" version of any path. The original stays
  available under its conflict name.
- You can add, rename and remove your own files. Files from other members
  are read-only. Copies appear on peers after indexing. Empty folders stay local.
- Dotfiles and symlinks are never shared.
- `--cache` is enforced after the fact: a file larger than the limit still
  streams, and is evicted about a minute after you stop reading it.
- On Linux, only the user running kfs can open the mount, not even root. If kfs
  is killed, the mount point reports "Transport endpoint is not connected" until
  you start kfs again or run `fusermount3 -u <mount>`.
- Your own files are also kept in the blob store. On APFS, Btrfs and XFS the two
  share disk blocks. On ext4, they take up twice the space.
- Finder and other file manager previews read files, which downloads the parts they need.
- When a direct connection is impossible, encrypted traffic passes through a
  public relay run by n0. Use `--relay URL` for your own or `--relay none`.

## Tests

    cargo test
    cargo build && python3 tests/e2e.py     # real processes and mounts, ~1 min
