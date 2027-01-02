// SPDX-License-Identifier: MPL-2.0

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use iroh::{RelayMode, SecretKey};
use puddle::{
    Event, MountOptions, StartOptions, device_name, read_status, start_pool,
    cli::{
        ago, crypto, human, layout, node, settings, supervisor, join_all,
        config::{Config, Ticket},
        index::Keep,
        members::{Log, Role},
        node::control::{Request, request},
        share::Link,
    },
};
use serde_json::Value;
use tokio::sync::watch;

#[derive(Subcommand)]
enum RootAction {
    /// Show shared root status, mount path and exposed entries
    Status { #[arg(long)] json: bool },
    /// Mount a shared read-only Puddle root volume listing mounted pools
    On {
        /// Optional custom mount point outside ~/.puddle and per-pool mount folders
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Disable and unmount the shared root volume
    Off,
    /// Enable the default root only if no root preference has been saved yet
    Default,
}

#[derive(Subcommand)]
enum UserAction {
    /// Show labels, enrollment roles here, signed issuer counts and active device counts
    List { #[arg(long)] json: bool },
    /// Save a shared label for an ID without giving access
    Name { id: iroh::EndpointId, #[arg(long)] name: String },
    /// Clear the label without changing access
    Unname { id: iroh::EndpointId },
    /// Set the role for future enrollments on this admin
    Role {
        id: iroh::EndpointId,
        #[arg(long)] role: Role,
        /// Remove linked devices and require re-enrollment. Expires all invites.
        #[arg(long)] reset_devices: bool,
    },
    /// Stop future enrollments on this admin for one ID
    Disable { id: iroh::EndpointId },
}

#[derive(Subcommand)]
enum EnrollmentAction {
    /// List pending requests on this admin. Verify both full IDs independently.
    Requests { #[arg(long)] json: bool },
    /// Admit only this device after checking both full IDs
    Approve { device: iroh::EndpointId, #[arg(long)] user: iroh::EndpointId, #[arg(long)] role: Role },
    /// Decline one pending request
    Decline { device: iroh::EndpointId, #[arg(long)] user: Option<iroh::EndpointId> },
    /// Show active devices linked to personal identities across all issuing admins
    Devices { #[arg(long)] json: bool },
    /// Show the local device ID saved for an interrupted or pending enrollment
    Pending { #[arg(long)] json: bool },
    /// Discard pending local keys. Remove the device separately if it was admitted.
    Cancel { device: iroh::EndpointId },
    /// Permit new devices until disabled or revoked
    Allow { id: iroh::EndpointId, #[arg(long)] role: Role },
    /// Stop new enrollments here. Existing devices remain members.
    Disable { id: iroh::EndpointId },
    /// Remove this identity's enrolled devices and end its permissions. Rotating the key ends all invites.
    Revoke { id: iroh::EndpointId },
    /// Show active permissions issued by this admin device
    List { #[arg(long)] json: bool },
}

#[cfg(feature = "service")]
#[derive(Subcommand)]
enum PasskeyAction {
    /// List passkeys allowed to give orders on this admin device
    List,
    /// Add an ES256 passkey public key after comparing its check code
    Add {
        #[arg(long)] org_id: String,
        #[arg(long)] credential_id: String,
        #[arg(long)] public_key: String,
        #[arg(long)] rp_id: String,
        #[arg(long)] origin: String,
    },
    /// Remove a passkey from this admin device
    Remove { credential_id: String },
}

#[derive(Subcommand)]
enum IdentityAction {
    /// Validate a binary Keychain record from stdin. Install only by exact public ID.
    #[command(hide = true)]
    KeychainRecord { #[arg(long)] install: Option<iroh::EndpointId> },
    /// Show the local identity if present, or null with --json
    Status,
    /// Show the name and public ID
    Show,
    /// Create a new personal identity
    Create { name: String },
    /// Write a private recovery code to a new file. Keep it offline.
    Backup { file: PathBuf },
    /// Read a personal recovery code from standard input
    Recover,
    /// Forget the specified local identity. This does not revoke any device.
    Forget { id: String },
}

/// A peer-to-peer pool of files, encrypted and mounted as one folder.
#[derive(Parser)]
#[command(version, after_help = "Mozilla Public License 2.0. Source code: https://github.com/puddlefs/puddle")]
struct Cli {
    /// Where this device keeps its identity and encrypted data [default: ~/.puddle]
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Select a named pool
    #[arg(long, global = true)]
    pool: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

impl Cli {
    fn pool_empty(&self) -> bool { self.pool.is_none() }
    fn selected_pool(&self) -> Option<&str> { self.pool.as_deref() }
}

#[derive(Subcommand)]
enum Cmd {
    /// Identify a public address or invitation read from standard input
    #[command(hide = true)]
    InspectTicket {
        #[arg(long)]
        json: bool,
    },
    /// Manage named users and their enrollment permissions in a pool
    Users { #[command(subcommand)] action: UserAction },
    /// Manage automatic enrollment on this admin device
    Enrollment {
        #[command(subcommand)]
        action: EnrollmentAction,
    },
    /// Manage which passkeys can order changes in this pool on this admin device
    #[cfg(feature = "service")]
    Passkey { #[command(subcommand)] action: PasskeyAction },
    /// Join with your personal identity and a public address from the authorizing admin
    Enroll {
        /// Request approval for this device, or finish an approved request
        #[arg(long, conflicts_with = "withdraw")]
        request: bool,
        /// Queue or collect one-device approval through a trusted storage address
        #[arg(long, requires = "request")]
        via_storage: Option<String>,
        /// Withdraw a pending approval request from the original admin
        #[arg(long)]
        withdraw: bool,
        /// Require this local personal ID before contacting the admin
        #[arg(long)]
        identity_id: Option<iroh::EndpointId>,
        /// Local folder name for this pool
        #[arg(long)]
        local_name: Option<String>,
        /// Public address from the authorizing admin (- reads it from stdin)
        address: String,
        #[arg(long = "name")]
        device: Option<String>,
        #[arg(long, default_value = "default", value_parser = parse_relay, hide = true)]
        relay: RelayMode,
        #[command(flatten)]
        discovery: node::Discovery,
    },
    /// Print the live mount for a local pool
    Path {
        #[arg(value_name = "POOL")]
        name: String,
    },
    /// Print a Bash/Zsh function for cd /puddle/POOL
    Shell,
    /// Manage the shared Puddle root volume listing mounted pools
    Root {
        #[command(subcommand)]
        action: Option<RootAction>,
        /// Print status as JSON
        #[arg(long, global = true)]
        json: bool,
    },
    /// Manage the personal identity shared by this home's pools
    Identity {
        #[command(subcommand)]
        action: Option<IdentityAction>,
        /// Print only public fields as JSON
        #[arg(long, global = true)]
        json: bool,
    },
    /// Link this device to a puddle service, or show the link status
    #[cfg(feature = "service")]
    Up {
        /// Base URL of another console than console.puddlefs.com (https://, or http:// on loopback)
        #[arg(long, conflicts_with = "status")]
        service: Option<String>,
        /// Name for this device in the console [default: the computer's name]
        #[arg(long, conflicts_with = "status")]
        name: Option<String>,
        /// Sign in without a browser. Prefer --key-file or PUDDLE_KEY to keep it out of process lists
        #[arg(long, conflicts_with_all = ["status", "key_file"])]
        key: Option<String>,
        /// Read the sign-in key from this file
        #[arg(long, conflicts_with = "status", value_name = "PATH")]
        key_file: Option<PathBuf>,
        /// Show whether this device is linked and when it last reported
        #[arg(long)]
        status: bool,
        /// Print JSON. Without --status, first a line with the `link` to open, then the status
        #[arg(long)]
        json: bool,
    },
    /// Unlink this device from the puddle service and stop reporting
    #[cfg(feature = "service")]
    Down,
    /// Create a new pool and print its recovery code
    ///
    /// Write the code down and keep it offline. It is the only way back in if you lose
    /// every admin device, and anyone who has it controls the pool.
    Create {
        name: String,
        #[command(flatten)]
        policy: PolicyArgs,
        /// What other members see this device as [default: the computer's name]
        #[arg(long = "name")]
        device: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Join a pool using an invite from an admin
    Join {
        ticket: String,
        /// Local folder name for this pool
        #[arg(long)]
        local_name: Option<String>,
        /// What other members see this device as [default: the computer's name]
        #[arg(long = "name")]
        device: Option<String>,
    },
    /// Show the recovery code of a pool that the console made on this device
    ///
    /// Only until it is saved: in the console, or by you. Then this device forgets it.
    #[cfg(feature = "service")]
    RecoveryCode,
    /// Get back into a pool with its recovery code, as an admin
    ///
    /// One device of the pool must be online. Run `puddle address` there and pass its output
    /// to --from. The code is read from standard input.
    Recover {
        #[arg(long)]
        from: String,
        /// Only say whether the code may be entered here. The Mac app runs this before it asks for it
        #[arg(long, hide = true)]
        check: bool,
        /// What other members see this device as [default: the computer's name]
        #[arg(long = "name")]
        device: Option<String>,
        #[arg(long, default_value = "default", value_parser = parse_relay, hide = true)]
        relay: RelayMode,
        #[command(flatten)]
        discovery: node::Discovery,
    },
    /// Mount every pool you belong to (runs until Ctrl-C)
    ///
    /// Pools created or joined while this runs are mounted automatically. Use
    /// --pool to run a single pool instead.
    Start(StartArgs),
    /// List, create or delete a snapshot of the pool
    Snapshot {
        /// Delete a snapshot
        #[arg(short, long, requires = "name")]
        delete: bool,
        name: Option<String>,
    },
    /// List, create or delete a snapshot of the pool (use `snapshot`)
    #[command(hide = true)]
    Tag {
        #[arg(short, long, requires = "name")]
        delete: bool,
        name: Option<String>,
    },
    /// Show a snapshot read-only, or return to the live pool with HEAD
    Checkout { version: String },
    /// List older versions of a file, or what was changed and deleted in a folder
    ///
    /// Replaced and deleted versions are kept for 90 days, or as `puddle set --history` says.
    History {
        /// A path inside the pool, e.g. photos/cat.jpg [default: the whole pool]
        #[arg(default_value = "")]
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Check complete encrypted blobs on this device without fetching or repairing them
    Verify {
        /// Replace damaged blobs with good ones from other devices
        #[arg(long)]
        repair: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show which devices hold a file, whether it meets the copy target, and its versions
    ///
    /// For a folder, counts the files that meet the copy target and lists the rest.
    Info {
        /// A path inside the pool, or the full path of something in a mounted pool
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// Keep a file or folder offline here, or list marked paths and progress
    Keep {
        /// A pool path, a full mounted path, or . for the whole pool
        path: Option<String>,
        #[arg(long, requires = "path")]
        stop: bool,
        #[arg(long)]
        json: bool,
    },
    /// Make a link to one file, for somebody outside the pool to download with `puddle get`
    ///
    /// The link is for the version shown now. Later edits are not shared. Send it over
    /// something private: whoever has it can download the file until it expires. With no
    /// path, lists the links made on this device that still work.
    Share {
        /// A path inside the pool, or the full path of something in a mounted pool
        path: Option<String>,
        /// Days until it expires, 1 to 30
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// Stop a link made on this device, by the id `puddle share` lists
        #[arg(long, value_name = "ID", conflicts_with = "path")]
        cancel: Option<String>,
        #[arg(long, conflicts_with = "cancel")]
        json: bool,
    },
    /// Download the file a link is for
    ///
    /// Needs no pool. A file that is there already is never replaced.
    Get {
        link: String,
        /// The folder to put it in, or a name for it [default: the current folder]
        #[arg(long)]
        to: Option<PathBuf>,
        #[arg(long, default_value = "default", value_parser = parse_relay)]
        relay: RelayMode,
        #[command(flatten)]
        discovery: node::Discovery,
    },
    /// Bring back an older version of a file, or every deleted file in a folder
    Restore {
        /// A path inside the pool
        path: String,
        /// Which version, as listed by `puddle history` [default: the latest one replaced]
        version: Option<String>,
    },
    /// Show how many files were deleted on this device lately, bring them back, or allow more
    ///
    /// After a quarter of the pool (at least 100 files, at most 1000) is deleted on this
    /// device within 10 minutes, no more can be until you choose `undo` or `allow`.
    Deletes {
        #[command(subcommand)]
        answer: Option<Answer>,
    },
    /// Show how many files were changed on this device lately, put them back, or allow more
    ///
    /// After a quarter of the pool (at least 100 files, at most 1000) is changed on this
    /// device within 10 minutes, no others can be until you choose `undo` or `allow`.
    Overwrites {
        #[command(subcommand)]
        answer: Option<OverwriteAnswer>,
    },
    /// Print an invite for one device (admins only)
    ///
    /// Send it over something private: whoever has it can join until it is used or expires.
    Invite {
        /// admin, editor, reader, or storage, which holds encrypted copies it cannot read
        #[arg(long, default_value = "editor")]
        role: Role,
        /// How many devices may join with it
        #[arg(long, default_value_t = 1)]
        uses: u32,
        /// Days until it expires
        #[arg(long, default_value_t = 7)]
        days: u32,
    },
    /// Print where to find this pool, for `puddle recover --from` or `puddle enroll` (lets nobody in by itself)
    Address,
    /// List the devices in a pool
    Members {
        #[arg(long)]
        json: bool,
        /// On a device restored from a backup, when no other device of the pool is left: let it
        /// change the members again. Never use it while another device still exists
        #[arg(long, conflicts_with = "json")]
        alone: bool,
    },
    /// Remove a device from a pool and change the pool's key
    Remove {
        /// Its name or id, as listed by `puddle members`
        device: String,
        /// Use the recovery code, read from standard input, to remove any device
        #[arg(long)]
        recovery: bool,
    },
    /// List every pool you belong to, running or not
    Pools {
        #[arg(long)]
        json: bool,
    },
    /// Show peers and transfer totals
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Show or change a pool's settings; a running pool applies them within seconds
    ///
    /// With no options, prints the current values. Admins set mode, replicas and history
    /// for the pool. Availability, cache and mount apply to this device.
    Set {
        #[arg(long)]
        json: bool,
        /// Disk space for pool files, e.g. 500M or 20G, or "default" [default: 5G]
        ///
        /// "default" removes the saved value. On unstable devices and no limit, files leave
        /// when the disk runs low.
        #[arg(long, value_parser = parse_cache_arg)]
        cache: Option<CacheArg>,
        /// Drop unused copies after 1, 7, 30 or 90 days if safely backed up. 0 turns expiry off.
        #[arg(long, hide = true, value_parser = parse_cache_days)]
        cache_days: Option<u32>,
        #[command(flatten)]
        policy: PolicyArgs,
        /// Stable devices hold pool copies. Unstable devices cache files as space permits.
        #[arg(long, value_parser = ["stable", "unstable"], conflicts_with_all = ["offload", "cache_days"])]
        availability: Option<String>,
        #[arg(long, hide = true)]
        offload: Option<settings::Offload>,
        /// "off" unmounts the pool on this device and leaves it running, "on" mounts it again
        /// [default: on]
        ///
        /// A pool in use is unmounted once no program has a file or folder in it open. --mount
        /// and --no-mount given to `puddle start` take precedence.
        #[arg(long, value_name = "on|off", value_parser = clap::builder::BoolishValueParser::new())]
        mount: Option<bool>,
        /// Days every device in the pool keeps replaced and deleted versions, 1 to 3650, or
        /// "forever" [default: 90]. Admins only, while puddle is running
        ///
        /// Older versions are removed for good. The current version of a file always stays.
        #[arg(long, value_name = "DAYS")]
        history: Option<Keep>,
        /// Copies on distinct storage devices, 1 to 16, or "default" to use the old rule.
        /// Admins only, while puddle is running.
        #[arg(long, hide = true, conflicts_with_all = ["mode", "replicas"], value_parser = parse_copies_arg)]
        copies: Option<CopiesArg>,
    },
    /// Leave a pool and delete its data from this device
    ///
    /// Every file stored on this device is saved to ~/<pool> (left puddle) first. Refuses
    /// while files exist only on this device, unless --force is given.
    Leave {
        /// Leave even if files would be lost or stop being available
        #[arg(long)]
        force: bool,
        /// Also delete the files that could not be saved, which an earlier attempt listed
        #[arg(long, requires = "force")]
        lose_unsaved: bool,
        /// Folder to save your files in, instead of your home folder
        #[arg(long, hide = true)]
        files_to: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum Answer {
    /// Bring back the files deleted on this device in the last 10 minutes or before the pause
    Undo,
    /// Allow deleting any number of files on this device for 10 minutes
    Allow,
}

#[derive(Subcommand)]
enum OverwriteAnswer {
    /// Put back what files held before they were changed here in the last 10 minutes or before the pause
    Undo,
    /// Allow changing any number of files on this device for 10 minutes
    Allow,
}

#[derive(Args)]
struct PolicyArgs {
    /// Extend leaves files on the devices where they are added. Replicate keeps two unless a count is supplied.
    #[arg(long, value_parser = ["extend", "replicate"])]
    mode: Option<String>,
    /// Stable copies across the pool, 1 to 16.
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=16))]
    replicas: Option<u8>,
    /// Accept possible data loss from extending or reducing the copy count.
    #[arg(long)]
    acknowledge_risk: bool,
}

impl PolicyArgs {
    fn target(&self) -> Result<Option<u8>> {
        match (self.mode.as_deref(), self.replicas) {
            (Some("extend"), Some(_)) => bail!("extend makes no copies; omit --replicas"),
            (Some("extend"), None) => {
                ensure!(self.acknowledge_risk, "extend can lose files if a device fails; pass --acknowledge-risk");
                Ok(Some(0))
            }
            (_, Some(1)) => {
                ensure!(self.acknowledge_risk, "with one copy, files can be lost if a device fails; pass --acknowledge-risk");
                Ok(Some(1))
            }
            (_, Some(n)) => Ok(Some(n)),
            (Some("replicate"), None) => Ok(Some(2)),
            _ => Ok(None),
        }
    }
}

#[derive(Args)]
struct StartArgs {
    #[arg(long, hide = true)]
    transient: bool,
    /// Override the mount point of a single pool [default: ~/Library/Puddle/<pool> on macOS, ~/puddle/<pool> on Linux]
    #[arg(long)]
    mount: Option<PathBuf>,
    /// Take part without mounting anything
    #[arg(long, conflicts_with = "mount")]
    no_mount: bool,
    /// Mount the shared read-only Puddle root volume for this session [default: ~/Library/Puddle-Root/Puddle on macOS, ~/puddle-root on Linux]
    #[arg(long, value_name = "PATH", num_args = 0..=1, conflicts_with = "no_mount")]
    root: Option<Option<PathBuf>>,
    /// Disk space per pool, e.g. 500M or 20G [default: 5G, or `puddle set`]
    ///
    /// A value given here takes precedence over `puddle set` until this puddle stops.
    #[arg(long, value_parser = parse_size)]
    cache: Option<u64>,
    /// "default", "none", or the URL of your own iroh relay
    #[arg(long, default_value = "default", value_parser = parse_relay)]
    relay: RelayMode,
    #[command(flatten)]
    discovery: node::Discovery,
    /// Invites to pools to join first, separated by spaces
    ///
    /// Pools this device is already in are left alone, so the same value can be given at
    /// every start. Set it in the environment to keep it out of the process list.
    #[arg(long, value_name = "TICKETS", env = "PUDDLE_JOIN", hide_env_values = true)]
    join: Option<String>,
    /// Stop when standard input closes, so that puddle cannot outlive the app running it
    #[arg(long, hide = true)]
    exit_with_stdin: bool,
}

/// One line of `puddle pools`.
#[derive(serde::Serialize)]
struct PoolInfo {
    name: String,
    /// Known even when a full disk keeps the pool from running.
    low_disk: Option<bool>,
    /// Absent unless the pool is running.
    status: Option<node::Status>,
    /// Why the running puddle could not start this pool, or show its folder; it keeps retrying.
    error: Option<String>,
}

fn pool_info(base: &Path, home: &Path) -> Result<PoolInfo> {
    let name = puddle::pool_name(home)?;
    let status = read_status(home).ok();
    let failed = status.is_none() && supervisor::running(base);
    let error = failed.then(|| supervisor::last_error(home)).flatten()
        .or_else(|| status.as_ref()?.mount_error.clone());
    let low_disk = rustix::fs::statvfs(home).ok()
        .map(|disk| disk.f_bavail.saturating_mul(disk.f_frsize) < 512 * 1024 * 1024);
    Ok(PoolInfo { name, low_disk, status, error })
}

fn parse_relay(s: &str) -> Result<RelayMode, String> {
    Ok(match s {
        "default" => RelayMode::Default,
        "none" => RelayMode::Disabled,
        url => RelayMode::Custom(url.parse::<iroh::RelayUrl>().map_err(|e| format!("bad relay URL: {e}"))?.into()),
    })
}

/// What `puddle set --cache` takes: a size, or "default" to forget the saved one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CacheArg {
    Bytes(u64),
    Default,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CopiesArg { Count(u8), Default }

fn parse_copies_arg(s: &str) -> Result<CopiesArg, String> {
    if s.eq_ignore_ascii_case("default") { return Ok(CopiesArg::Default) }
    match s.parse::<u8>() {
        Ok(n @ 1..=16) => Ok(CopiesArg::Count(n)),
        _ => Err("copies must be 1 to 16, or default".into()),
    }
}

fn parse_cache_days(s: &str) -> Result<u32, String> {
    s.parse().ok().filter(|&n| settings::valid_cache_days(n))
        .ok_or_else(|| "use 0, 1, 7, 30 or 90 days".into())
}

fn parse_cache_arg(s: &str) -> Result<CacheArg, String> {
    if s.trim().eq_ignore_ascii_case("default") {
        return Ok(CacheArg::Default);
    }
    parse_size(s).map(CacheArg::Bytes)
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim().to_uppercase();
    let (num, mult) = match s.trim_end_matches('B').split_at(s.trim_end_matches('B').len().saturating_sub(1)) {
        (n, "K") => (n.to_string(), 1u64 << 10),
        (n, "M") => (n.to_string(), 1 << 20),
        (n, "G") => (n.to_string(), 1 << 30),
        (n, "T") => (n.to_string(), 1 << 40),
        (a, b) => (format!("{a}{b}"), 1),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(|| format!("{s:?} is not a size like 500M or 20G"))
}

fn parse_enroll_address(address: &str) -> Result<Ticket> {
    ensure!(address.len() <= 16384, "address too long");
    let trimmed = address.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("puddle2") || lower.contains('.') || lower.chars().any(char::is_whitespace) {
        bail!("expected a public address from `puddle address` (starting with \"puddle2\"), not a domain name");
    }
    let t = Ticket::decode(&lower).context("invalid public address from `puddle address`")?;
    ensure!(t.invite.is_none(), "use a public address from `puddle address`, not an invite");
    let admin = t.peers.first().context("the address names no devices")?;
    ensure!(admin.id != t.pool, "invalid admin address");
    layout::validate(&t.name)?;
    Ok(t)
}

async fn enroll_device(
    home: &Path, identity: &puddle::identity::Identity, t: Ticket, device: Option<String>,
    relay: RelayMode, discovery: node::Discovery,
) -> Result<Role> {
    ensure!(t.invite.is_none(), "use a public address from puddle address");
    let mut cfg = Config::new(t.pool, t.name, device_name(device)?);
    cfg.peers = t.peers;
    node::enroll(home, identity, cfg, relay, discovery).await
}

async fn pool_path(base: &Path, name: &str) -> Result<()> {
    layout::validate(name)?;
    let wanted = layout::nfc(name);
    let mut found = None;
    for home in layout::private_homes(base)? {
        let (pool, local) = puddle::cli::pool_metadata(&home)?;
        if layout::nfc(&local) == wanted {
            ensure!(found.is_none(), "multiple local pools named {name:?}");
            found = Some((home, pool));
        }
    }
    let (home, pool) = found.with_context(|| format!("no local pool named {name:?}"))?;
    match request(&home, &Request::MountedPath { pool }).await? {
        Value::String(path) => {
            let dir = Path::new(&path);
            ensure!(dir.is_absolute() && !path.contains(char::is_control), "invalid mount path");
            ensure!(puddle::cli::is_mounted(dir).await?, "pool mount is no longer active");
            println!("{path}");
            Ok(())
        }
        Value::Null => bail!("pool {name:?} is not mounted"),
        _ => bail!("invalid mount response"),
    }
}

#[cfg(feature = "service")]
type StartupKey = Option<Result<zeroize::Zeroizing<String>>>;

fn main() -> Result<()> {
    let key = std::env::var_os("PUDDLE_KEY");
    if key.is_some() {
        // SAFETY: This is the binary entry point, before the runtime or any threads start.
        unsafe { std::env::remove_var("PUDDLE_KEY") };
    }
    #[cfg(feature = "service")]
    let key: StartupKey = key.filter(|key| !key.is_empty()).map(|key| {
        key.into_string().map(zeroize::Zeroizing::new).map_err(|_| anyhow::anyhow!("invalid PUDDLE_KEY"))
    });
    #[cfg(not(feature = "service"))]
    drop(key);

    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(run(
        #[cfg(feature = "service")]
        key,
    ))
}

async fn run(#[cfg(feature = "service")] startup_key: StartupKey) -> Result<()> {
    debug_assert!(std::env::var_os("PUDDLE_KEY").is_none());
    let filter = tracing_subscriber::EnvFilter::try_from_env("PUDDLE_LOG")
        .unwrap_or_else(|_| "error,puddle=info".into());
    let cli = Cli::parse();
    let pool_empty = cli.pool_empty();
    let selected_pool = cli.selected_pool().map(str::to_owned);
    let tag_alias = matches!(&cli.cmd, Cmd::Tag { .. });
    let logs = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    if matches!(cli.cmd, Cmd::Path { .. } | Cmd::Shell) {
        logs.with_writer(std::io::stderr).init();
    } else {
        logs.init();
    }
    if let Cmd::InspectTicket { json } = cli.cmd {
        use std::io::Read;
        let mut text = String::new();
        std::io::stdin().take(16386).read_to_string(&mut text)?;
        ensure!(text.len() < 16386, "address too long");
        let lower = text.trim().to_ascii_lowercase();
        let ticket = Ticket::decode(&lower).context("invalid address or invitation")?;
        layout::validate(&ticket.name)?;
        if json {
            if ticket.invite.is_some() {
                println!("{}", serde_json::json!({ "kind": "invite", "name": ticket.name, "pool": ticket.pool }));
            } else {
                let admin = ticket.peers.first().context("the address names no devices")?.id;
                ensure!(admin != ticket.pool, "invalid admin address");
                println!("{}", serde_json::json!({ "kind": "address", "name": ticket.name, "pool": ticket.pool, "admin": admin }));
            }
        } else {
            println!("{}", if ticket.invite.is_some() { "invite" } else { "address" });
        }
        return Ok(());
    }
    let user = std::env::home_dir().context("no home directory")?;
    let base = cli.home.clone().unwrap_or_else(|| user.join(".puddle"));
    // Now for a home that an older version made, and when the command ends for one it makes.
    struct NoBackup(PathBuf);
    impl Drop for NoBackup {
        fn drop(&mut self) { puddle::cli::exclude_from_backup(&self.0); }
    }
    puddle::cli::exclude_from_backup(&base);
    let _no_backup = NoBackup(base.clone());
    if let Cmd::Shell = cli.cmd {
        // Keep using this executable even when puddle is an alias or PATH changes.
        ensure!(pool_empty, "shell selects pools by name, omit --pool");
        let quote = |path: PathBuf| -> Result<String> {
            let path = path.to_str().context("shell integration requires UTF-8 paths")?;
            Ok(format!("'{}'", path.replace('\'', "'\\''")))
        };
        let quoted = format!("{} --home {}", quote(std::env::current_exe()?)?, quote(std::path::absolute(base)?)?);
        print!("{}", include_str!("puddle-cd.sh.in").replace("__PUDDLE_COMMAND__", &quoted));
        return Ok(());
    }
    if let Cmd::Path { name } = cli.cmd {
        ensure!(pool_empty, "path selects the pool by name, omit --pool");
        return pool_path(&base, &name).await;
    }
    if let Cmd::Root { action, json } = cli.cmd {
        ensure!(pool_empty, "the shared root applies to the whole home, omit --pool");
        return run_root(&base, &user, action.unwrap_or(RootAction::Status { json }), json).await;
    }
    if let Cmd::Identity { action, json } = cli.cmd {
        ensure!(pool_empty, "a personal identity applies to the whole home, omit --pool");
        return identity(&base, action.unwrap_or(IdentityAction::Show), json);
    }
    #[cfg(feature = "service")]
    if let Cmd::Up { service, name, status, json, key, key_file } = cli.cmd {
        ensure!(pool_empty, "linking applies to the whole home, omit --pool");
        return run_up(&base, service, name, status, json, key, key_file, startup_key).await;
    }
    #[cfg(feature = "service")]
    if let Cmd::Down = cli.cmd {
        ensure!(pool_empty, "unlinking applies to the whole home, omit --pool");
        if puddle::cli::service::unlink(&base)? {
            println!("Unlinked from the service. This device will stop reporting.");
        } else {
            println!("This device is not linked to a service.");
        }
        return Ok(());
    }
    // Without a selection, start and status cover every pool.
    let all = pool_empty;
    let home = if let Some(name) = selected_pool.as_ref() {
        layout::validate(name)?;
        layout::private_home(&base, name)?
    } else {
        base.clone()
    };
    // The first pool usually lives in the base folder, but it may have been left.
    let first = if all && !base.join("config.json").is_file() {
        layout::private_homes(&base)?.into_iter().next().unwrap_or_else(|| home.clone())
    } else {
        home.clone()
    };
    match cli.cmd {
        Cmd::InspectTicket { .. } | Cmd::Shell | Cmd::Path { .. } | Cmd::Root { .. } | Cmd::Identity { .. } => unreachable!(),
        #[cfg(feature = "service")]
        Cmd::Up { .. } | Cmd::Down => unreachable!(),
        #[cfg(feature = "service")]
        Cmd::Passkey { action } => {
            use puddle::orders::{Passkey, Registry};
            let home = if all { only_pool(&base)? } else { home };
            let status = read_status(&home)?;
            ensure!(status.role.as_deref() == Some("admin"), "this device must be a running pool admin");
            let (pool, _) = puddle::cli::pool_metadata(&home)?;
            let check = |key: &Passkey| -> Result<()> {
                let code = key.check_code(&pool)?;
                println!("Passkey check code: {code}");
                println!("Compare this with the passkey registration source, then type the code here:");
                let mut typed = String::new();
                std::io::stdin().read_line(&mut typed)?;
                ensure!(typed.trim().eq_ignore_ascii_case(&code), "the check code did not match, so nothing was added");
                Ok(())
            };
            match action {
                PasskeyAction::List => {
                    for key in Registry::load(&home)?.passkeys {
                        println!("{}  {}  {}  check {}", key.credential_id, key.rp_id, key.origin, key.check_code(&pool)?);
                    }
                }
                PasskeyAction::Add { org_id, credential_id, public_key, rp_id, origin } => {
                    let key = Passkey { org_id, credential_id, public_key, rp_id, origin, backup_key: None };
                    check(&key)?;
                    Registry::add(&home, key)?;
                    println!("Passkey added to this admin device for this pool.");
                }
                PasskeyAction::Remove { credential_id } => {
                    Registry::remove(&home, &credential_id)?;
                    println!("Passkey removed from this admin device for this pool.");
                }
            }
            return Ok(());
        }
        Cmd::Users { action } => {
            let home = if all { only_pool(&base)? } else { home };
            let command = match action {
                UserAction::List { json } => {
                    let rows = request(&home, &Request::Users).await?;
                    if json { println!("{rows}"); } else {
                        for row in rows.as_array().context("invalid users list")? {
                            println!("{}  {}  role here {}  issuers {}  devices {}", row["id"].as_str().unwrap_or_default(),
                                row["name"].as_str().unwrap_or("(unnamed)"), row["role"].as_str().unwrap_or("disabled"),
                                row["issuers"], row["devices"]);
                        }
                    }
                    return Ok(());
                }
                UserAction::Name { id, name } => Request::NameUser { user: id, name: Some(name) },
                UserAction::Unname { id } => Request::NameUser { user: id, name: None },
                UserAction::Role { id, role, reset_devices } => Request::UserRole { user: id, role, reset_devices },
                UserAction::Disable { id } => Request::SetEnrollment { user: id, role: None },
            };
            say(request(&home, &command).await?);
        }
        Cmd::Enrollment { action } => {
            let local = matches!(action, EnrollmentAction::Pending { .. } | EnrollmentAction::Cancel { .. });
            let home = if all && !local { only_pool(&base)? } else { home };
            match action {
                EnrollmentAction::Requests { json } => {
                    let rows = request(&home, &Request::AccessRequests).await?;
                    if json { println!("{rows}"); } else {
                        for row in rows.as_array().context("invalid access requests")? {
                            println!("{}  {}  {}", row["device"].as_str().unwrap_or_default(),
                                row["user"].as_str().unwrap_or_default(), row["name"]);
                        }
                    }
                }
                EnrollmentAction::Approve { device, user, role } =>
                    say(request(&home, &Request::DecideAccess { device, user: Some(user), role: Some(role) }).await?),
                EnrollmentAction::Decline { device, user } =>
                    say(request(&home, &Request::DecideAccess { device, user, role: None }).await?),
                EnrollmentAction::Pending { json } => {
                    let rows = if all {
                        node::all_pending_enrollments(&base)?
                    } else {
                        vec![node::pending_enrollment(&home, None)?]
                    };
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rows)?);
                    } else {
                        ensure!(!rows.is_empty(), "no readable pending enrollment here");
                        for row in rows {
                            println!("Pending enrollment in {:?} for device {}", row.pool, row.device);
                        }
                    }
                }
                EnrollmentAction::Cancel { device } => {
                    node::cancel_pending_enrollment(&base, (!all).then_some(home.as_path()), device)?;
                    println!("Discarded local keys. If {device} was admitted, remove it on an admin device.");
                }
                EnrollmentAction::Devices { json } => {
                    let rows = request(&home, &Request::EnrolledDevices).await?;
                    if json {
                        println!("{rows}");
                    } else {
                        for row in rows.as_array().context("invalid device list")? {
                            println!("{}  {}  {}  {}  via {}", row["user"].as_str().unwrap_or_default(),
                                row["device"].as_str().unwrap_or_default(), row["role"].as_str().unwrap_or_default(),
                                row["name"].as_str().unwrap_or_default(), row["admin"].as_str().unwrap_or_default());
                        }
                    }
                }
                EnrollmentAction::List { json } => {
                    let rows = request(&home, &Request::Enrollments).await?;
                    if json {
                        println!("{rows}");
                    } else {
                        for row in rows.as_array().context("invalid enrollment list")? {
                            println!("{}  {}", row["id"].as_str().unwrap_or_default(), row["role"].as_str().unwrap_or_default());
                        }
                    }
                }
                EnrollmentAction::Allow { id, role } => say(request(&home, &Request::SetEnrollment { user: id, role: Some(role) }).await?),
                EnrollmentAction::Revoke { id } => say(request(&home, &Request::RevokeEnrollment { user: id }).await?),
                EnrollmentAction::Disable { id } => say(request(&home, &Request::SetEnrollment { user: id, role: None }).await?),
            }
        }
        Cmd::Enroll { address, device, relay, discovery, identity_id, request, withdraw, via_storage, local_name } => {
            let identity = puddle::identity::Identity::load(&base)?;
            ensure!(identity_id.is_none_or(|id| id == identity.id()), "the local identity changed, check its ID before enrolling");
            let address = if address == "-" {
                use std::io::Read;
                let mut text = String::new();
                std::io::stdin().take(16386).read_to_string(&mut text)?;
                ensure!(text.len() < 16386, "address too long");
                text.trim().to_owned()
            } else { address };
            let mut t = parse_enroll_address(&address)?;
            if let Some(local) = local_name {
                layout::validate(&local)?;
                t.name = local;
            }
            let home = layout::new_home(&home, &t.name, selected_pool.as_deref())?;
            let name = t.name.clone();
            let role = if request || withdraw {
                let mut cfg = Config::new(t.pool, t.name, device_name(device)?);
                cfg.peers = t.peers;
                let storage = if let Some(address) = via_storage {
                    ensure!(address.len() <= 16384, "storage address too long");
                    let via = Ticket::decode(&address.trim().to_ascii_lowercase())?;
                    ensure!(via.invite.is_none() && via.pool == cfg.pool, "use a storage address for this pool");
                    let endpoint = via.peers.into_iter().next().context("empty storage address")?;
                    ensure!(cfg.peers.first().is_some_and(|p| p.id != endpoint.id), "use a separate storage device");
                    Some(endpoint)
                } else { None };
                match node::request_approval(&home, &identity, cfg, relay, discovery, withdraw, storage).await? {
                    node::ApprovalResult::Pending(id) => {
                        println!("Pending approval for device {id} in {name:?}. Verify personal ID {} and this device ID with the admin. Repeat the request to finish.", identity.id());
                        return Ok(());
                    }
                    node::ApprovalResult::Withdrawn => {
                        println!("Withdrew the access request for {name:?}.");
                        return Ok(());
                    }
                    node::ApprovalResult::Enrolled(role) => role,
                }
            } else {
                enroll_device(&home, &identity, t, device, relay, discovery).await?
            };
            println!("Enrolled in {name:?} as {role}. {}", next_step(&base, &name));
        }
        Cmd::Create { name, device, json, policy } => {
            let (name, code) = puddle::create_pool_with_policy(&home, selected_pool.as_deref(), &name, device, None, policy.target()?)?;
            if json {
                println!("{}", serde_json::json!({ "name": name, "recovery": code }));
                return Ok(());
            }
            println!(
                "Pool created. {}\n\nRecovery code:\n\n    {code}\n\n\
                 Write it down and keep it offline. It is shown only once. If you lose every admin\n\
                 device, it is the only way back in. Anyone who has it controls the pool.",
                next_step(&base, &name)
            );
        }
        Cmd::Join { ticket, device, local_name } => {
            let ticket = if ticket == "-" {
                use std::io::Read;
                let mut text = String::new();
                std::io::stdin().take(16386).read_to_string(&mut text)?;
                ensure!(text.len() < 16386, "invite too long");
                text.trim().to_owned()
            } else { ticket };
            let (name, role) = puddle::join_local(&home, selected_pool.as_deref(), &ticket, device, None, local_name.as_deref())?;
            println!("Joining {name:?} as {role}. {}", next_step(&base, &name));
        }
        #[cfg(feature = "service")]
        Cmd::RecoveryCode => {
            use puddle::cli::service::pools;
            use std::io::Write;
            let Some(code) = pools::unsaved_code(&first)? else { bail!("this device does not have a recovery code to save") };
            println!("Recovery code:\n\n    {}\n\nWrite it down and keep it offline. Anyone who has it controls the pool.", code.as_str());
            print!("Type \"saved\" to erase it from this device: ");
            std::io::stdout().flush()?;
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            if line.trim() == "saved" {
                pools::forget_code(&first)?;
                println!("Erased from this device.");
            } else {
                println!("\nIt stays on this device for now.");
            }
        }
        Cmd::Recover { from, check, device, relay, discovery } => {
            let t = Ticket::decode(&from)?;
            layout::validate(&t.name)?;
            puddle::ensure_may_recover(&base, t.pool)?;
            let home = layout::new_home(&home, &t.name, selected_pool.as_deref())?;
            if check { return Ok(()) }
            let root = SecretKey::from_bytes(&crypto::recovery_decode(&read_code()?)?);
            let mut cfg = Config::new(t.pool, t.name.clone(), device_name(device)?);
            cfg.peers = t.peers;
            node::recover(&cfg, &home, &root, relay, discovery).await?;
            println!("This device is now an admin of {:?}. {}", t.name, next_step(&base, &t.name));
        }
        Cmd::Snapshot { name, delete } | Cmd::Tag { name, delete } => {
            if tag_alias {
                eprintln!("Use `puddle snapshot` instead of `puddle tag`.");
            }
            if let Some(name) = name {
                if delete {
                    say(request(&first, &Request::DeleteTag { name }).await?)
                } else {
                    say(request(&first, &Request::Tag { name }).await?)
                }
            } else {
                let reply = request(&first, &Request::Tags).await?;
                let active = reply["active"].as_str();
                println!("{} HEAD", if active.is_none() { "*" } else { " " });
                let mut names: Vec<&str> = reply["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                if let Some(a) = active.filter(|a| !names.contains(a)) {
                    println!("* {a} (deleted)");
                }
                names.sort_unstable();
                for n in names {
                    println!("{} {n}", if active == Some(n) { "*" } else { " " });
                }
            }
        }
        Cmd::Checkout { version } => say(request(&first, &Request::Checkout { name: version }).await?),
        Cmd::History { path, json } => {
            let reply = request(&first, &Request::History { path }).await?;
            if json { println!("{}", serde_json::to_string_pretty(&reply)?) } else { print_history(&reply) }
        }
        Cmd::Keep { path, stop, json } => {
            let (home, path) = match path {
                Some(p) if Path::new(&p).is_absolute() => {
                    let (home, path) = find_mounted(&base, &p)?;
                    (home, Some(path))
                }
                path => (first, path),
            };
            let reply = request(&home, &Request::Keep { path, stop }).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reply)?);
            } else if let Some(rows) = reply.as_array() {
                if rows.is_empty() { println!("No paths marked on this device") }
                for row in rows {
                    println!("{}  {}", row["path"].as_str().unwrap_or_default(), row["message"].as_str().unwrap_or_default());
                }
            } else {
                say(reply);
            }
        }
        Cmd::Info { path, json } => {
            let (home, path) = if Path::new(&path).is_absolute() { find_mounted(&base, &path)? } else { (first, path) };
            let mut reply = request(&home, &Request::Info { path }).await?;
            reply["pool"] = puddle::pool_name(&home)?.into();
            if json { println!("{}", serde_json::to_string_pretty(&reply)?) } else { print_info(&reply) }
        }
        Cmd::Share { cancel: Some(id), .. } => say(request(&first, &Request::CancelShare { id }).await?),
        Cmd::Share { path: None, json, .. } => {
            let reply = request(&first, &Request::Shares).await?;
            if json { println!("{}", serde_json::to_string_pretty(&reply)?) } else { print_shares(&reply) }
        }
        Cmd::Share { path: Some(path), days, json, .. } => {
            let (home, path) = if Path::new(&path).is_absolute() { find_mounted(&base, &path)? } else { (first, path) };
            let reply = request(&home, &Request::Share { path, days }).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reply)?);
                return Ok(());
            }
            println!("{}", reply["link"].as_str().unwrap_or_default());
            // Apart from the link, so that the output can be passed on as it is.
            eprintln!(
                "\nAnyone with this link can download the file with `puddle get` for {days} day{}. To stop it: puddle share --cancel {}",
                if days == 1 { "" } else { "s" },
                reply["id"].as_str().unwrap_or_default()
            );
            if reply["stored"] != true {
                eprintln!("No storage device that can serve links has the file, so the link only works while a device with a copy is online.");
            }
        }
        Cmd::Get { link, to, relay, discovery } => get(&link, to, relay, discovery).await?,
        Cmd::Restore { path, version } => say(request(&first, &Request::Restore { path, version }).await?),
        Cmd::Deletes { answer } => {
            let ask = match answer {
                None => Request::Deletes,
                Some(Answer::Undo) => Request::UndoDeletes,
                Some(Answer::Allow) => Request::AllowDeletes,
            };
            say(request(&first, &ask).await?)
        }
        Cmd::Overwrites { answer } => {
            let ask = match answer {
                None => Request::Overwrites,
                Some(OverwriteAnswer::Undo) => Request::UndoOverwrites,
                Some(OverwriteAnswer::Allow) => Request::AllowOverwrites,
            };
            say(request(&first, &ask).await?)
        }
        Cmd::Invite { role, uses, days } => {
            // Tell "no pool" apart from "not running".
            Config::load(&first)?;
            say(request(&first, &Request::Invite { role, uses, days }).await?)
        }
        Cmd::Verify { repair, json } => {
            let reply = request(&first, if repair { &Request::Repair } else { &Request::Verify }).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&reply)?);
            } else {
                for issue in reply["issues"].as_array().into_iter().flatten() {
                    println!("{}  {}", issue["status"].as_str().unwrap_or_default(), issue["hash"].as_str().unwrap_or_default());
                }
                println!("Blobs: {} verified, {} missing, {} corrupt, {} unreadable, {} uncached, {} partial, {} evicted",
                    reply["verified"], reply["missing"], reply["corrupt"], reply["unreadable"],
                    reply["uncached"], reply["partial"], reply["evicted"]);
                if repair {
                    println!("{} repaired", reply["repaired"]);
                }
                if reply["wanted_known"] == false {
                    println!("The pool's list of blobs is incomplete. More uncached blobs may exist.");
                }
            }
            ensure!(reply["ok"] == true, "local verification failed");
        }
        Cmd::Address => say(request(&first, &Request::Address).await?),
        Cmd::Members { alone: true, .. } => say(request(&first, &Request::Alone).await?),
        Cmd::Members { json, .. } => {
            let mut reply = request(&first, &Request::Members).await?;
            let s = read_status(&first)?;
            if json {
                reply.as_array_mut().context("expected a member list")?.push(serde_json::json!({
                    "id": s.id, "name": s.device, "role": s.role, "online": true,
                    "this_device": true, "removable": false, "puddle": s.puddle,
                }));
                println!("{}", serde_json::to_string_pretty(&reply)?);
                return Ok(());
            }
            println!("{}  {} ({}), this device{}", s.id, s.device, s.role.as_deref().unwrap_or("waiting"), puddle_note(&s.puddle));
            for p in serde_json::from_value::<Vec<node::PeerStatus>>(reply)? {
                let online = if p.online { "online" } else { "offline" };
                let note = if p.removal_undone.is_some() { "; was removed, but that does not count: remove it again, see puddle status" } else if p.withheld { "; no access, because its invite was no longer valid: remove it and invite it again" } else { "" };
                println!("{}  {} ({}), {online}{}{}{note}", p.id, p.name, p.role, connection_note(&p), puddle_note(&p.puddle));
            }
        }
        Cmd::Remove { device, recovery } => {
            if recovery { puddle::ensure_trusted(&first)?; }
            let recovery = recovery.then(read_code).transpose()?;
            say(request(&first, &Request::Remove { device, recovery }).await?)
        }
        Cmd::Pools { json } => {
            let mut pools = layout::private_homes(&base)?
                .iter()
                .map(|h| pool_info(&base, h))
                .collect::<Result<Vec<_>>>()?;
            pools.sort_by(|a, b| a.name.cmp(&b.name));
            if json {
                println!("{}", serde_json::to_string_pretty(&pools)?);
                return Ok(());
            }
            for p in pools {
                let state = match (&p.status, &p.error) {
                    (Some(_), Some(e)) => format!("running without its folder: {e}"),
                    (Some(s), None) => s.mount.as_ref().map_or("running".into(), |m| format!("mounted at {}", m.display())),
                    (None, Some(e)) => format!("failed: {e}"),
                    (None, None) => "not running".into(),
                };
                println!("{}: {state}", p.name);
            }
        }
        Cmd::Status { json } => {
            if !all {
                let s = read_status(&home)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&s)?);
                } else {
                    print_status(&s);
                }
                return Ok(());
            }
            let homes = layout::private_homes(&base)?;
            let running: Vec<_> = homes.iter().filter_map(|h| read_status(h).ok()).collect();
            if running.is_empty() {
                bail!("puddle is not running");
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&running)?);
            } else {
                running.iter().for_each(print_status);
            }
        }
        Cmd::Set { json, cache, cache_days, policy, availability, offload, mount, history, copies } => {
            let copies = policy.target()?.map(CopiesArg::Count).or(copies);
            let acknowledge_risk = policy.acknowledge_risk;
            let offload = match availability.as_deref() {
                Some("unstable") => Some(settings::Offload::Recent),
                Some("stable") => Some(settings::Offload::Off),
                _ => offload,
            };
            let cache_days = availability.as_ref().map(|_| 0).or(cache_days);
            let cfg = Config::load(&first)?;
            let name = &cfg.name;
            let log = Log::decode(cfg.pool, &std::fs::read(first.join("members.bin")).context("reading the member list")?)?;
            if availability.is_some() && log.view().is_governed() {
                bail!("set device availability in the pool console");
            }
            if log.view().keeps_copies(&cfg.key().public()) {
                if cache_days.is_some_and(|n| n != 0) {
                    bail!("a storage device cannot expire its copies");
                }
                if matches!(offload, Some(settings::Offload::On | settings::Offload::Recent)) {
                    bail!("a storage device is there to keep copies, so it cannot offload them");
                }
                if mount == Some(true) && log.view().role(&cfg.key().public()) == Some(Role::Storage) {
                    bail!("a storage device cannot read the pool, so it cannot mount it");
                }
            }
            // First, because it can be refused, and then nothing should have changed.
            if let Some(keep) = history {
                let reply = request(&first, &Request::KeepHistory { keep }).await?;
                if !json { say(reply); }
            }
            if let Some(copies) = copies {
                let value = match copies { CopiesArg::Count(n) => Some(n), CopiesArg::Default => None };
                let reply = request(&first, &Request::SetCopies { copies: value, acknowledge_risk }).await?;
                if !json { say(reply); }
            }
            let mode = offload.map(|m| m.saved()).unwrap_or_default();
            let changes = settings::Saved {
                cache: match cache {
                    Some(CacheArg::Bytes(bytes)) => Some(bytes),
                    _ => None,
                },
                cache_days,
                mount,
                ..mode
            };
            let changing = cache_days.is_some() || cache.is_some() || offload.is_some() || mount.is_some();
            if changing {
                settings::update(&first, changes, cache == Some(CacheArg::Default))?;
            }
            let saved = settings::load(&first)?;
            let view = log.view();
            let me = cfg.key().public();
            let unstable = !view.keeps_copies(&me) && (view.is_governed() || saved.offload == Some(true) || saved.cache_days.unwrap_or(0) != 0);
            let availability = if unstable { "unstable" } else { "stable" };
            if !json { println!("Pool {name:?}: {}, {availability}", describe(saved)); }
            if !json && saved.mount == Some(false) {
                println!("Not mounted on this device (saved)");
            }
            // Read again, since --history changes it.
            let log = Log::decode(cfg.pool, &std::fs::read(first.join("members.bin")).context("reading the member list")?)?;
            let view = log.view();
            if json {
                println!("{}", serde_json::json!({
                    "cache": saved.cache,
                    "cache_days": saved.cache_days.unwrap_or(0),
                    "replicas": view.replicas(),
                    "availability": availability,
                    "mode": if view.extends() { "extend" } else { "replicate" },
                    "offload": saved.offload,
                    "recent": saved.recent,
                    "mount": saved.mount,
                    "history_days": view.keep().days(),
                    "copies": view.copies(),
                }));
                return Ok(());
            }
            let source = if view.keep_set().is_some() { "set by an admin" } else { "default" };
            println!("Old versions are kept {} on every device ({source})", view.keep());
            match view.copy_choice() {
                0 => println!("Extend: files stay on the devices where they are added. Device failure can lose files permanently."),
                1 => println!("Replicate: one stable copy per file. Device failure can lose files permanently."),
                n => println!("Replicate: {n} stable copies per file"),
            }
            if changing {
                println!("A running pool applies this within a few seconds.");
            }
        }
        Cmd::Leave { force, lose_unsaved, files_to } => {
            // A pool that is only half gone counts, so that another one is not left for it.
            let home = if all { puddle::cli::pool_to_leave(&base).map_or_else(|| only_pool(&base), Ok)? } else { home };
            println!("{}", puddle::leave(&base, &home, &user, force, lose_unsaved, files_to.as_deref(), None)?);
        }
        Cmd::Start(args) => {
            if all && args.mount.is_some() {
                bail!("--mount applies to one pool; add --pool <name>");
            }
            if !all && args.root.is_some() {
                bail!("--root covers all pools; omit --pool");
            }
            let stop = stop_signal(args.exit_with_stdin)?;
            #[cfg(feature = "service")]
            if let Some(key) = startup_key && all && puddle::cli::service::load(&base)?.is_none()
            {
                use puddle::cli::service;
                let key = key?;
                let url = environment_service()?;
                let url = url.as_deref().unwrap_or(service::CONSOLE);
                println!("{}", service::disclosure(&service::validate_service_url(url)?));
                match service::link_with_key(&base, url, &device_name(None)?, &key, stop.clone()).await {
                    Ok(service::LinkOutcome::Cancelled) => return Ok(()),
                    Ok(_) => {}
                    // The pools that are here must not stay offline because of an old key.
                    Err(e) if !layout::private_homes(&base)?.is_empty() => tracing::warn!("could not sign in to the console: {e:#}"),
                    Err(e) => return Err(e),
                }
            }
            println!("Press Ctrl-C to stop.");
            tracing::info!("puddle {} started, data in {}", env!("CARGO_PKG_VERSION"), home.display());
            let options = StartOptions {
                transient: args.transient,
                control: true,
                mount: (!args.no_mount).then_some(MountOptions { user, path: args.mount }),
                relay: args.relay,
                discovery: args.discovery,
                settings: settings::Saved { cache: args.cache, ..Default::default() },
            };
            if all {
                supervisor::run(base, options, args.join.as_deref(), args.root, stop, print_event).await?;
            } else {
                if let Some(tickets) = &args.join {
                    join_all(&home, selected_pool.as_deref(), tickets, print_event);
                }
                start_pool(&home, options, stop, print_event, None).await?;
            }
        }
    }
    Ok(())
}

async fn run_root(base: &Path, user: &Path, action: RootAction, json: bool) -> Result<()> {
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (base, user, action, json);
        bail!("the shared root volume is unavailable on this platform");
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        use puddle::cli::root;
        match action {
            RootAction::On { path } => {
                let path = match path {
                    Some(p) => Some(root::validate_path(base, user, &p)?),
                    None => root::load_config(base)?.path,
                };
                if let Some(p) = &path {
                    root::validate_path(base, user, p)?;
                }
                let shown = path.clone().unwrap_or_else(|| layout::shared_root(user));
                root::save_config(base, &root::RootConfig { enabled: true, path })?;
                if supervisor::running(base) {
                    println!("Shared Puddle root enabled at {}. The running puddle will mount it in a few seconds.", shown.display());
                } else {
                    println!("Shared Puddle root enabled at {}. Run `puddle start` to mount it.", shown.display());
                }
            }
            RootAction::Off => {
                let mut cfg = root::load_config(base)?;
                cfg.enabled = false;
                root::save_config(base, &cfg)?;
                if supervisor::running(base) {
                    println!("Shared Puddle root disabled. The running puddle will unmount it once no program is using it.");
                } else {
                    println!("Shared Puddle root disabled.");
                }
            }
            RootAction::Default => {
                let enabled = root::enable_default_if_unconfigured(base)?;
                if enabled {
                    println!("Enabled the default shared Puddle root volume.");
                }
            }
            RootAction::Status { json: sub_json } => {
                let json = json || sub_json;
                let cfg = root::load_config(base)?;
                let running = supervisor::running(base);
                let rt = running.then(|| root::load_runtime(base)).flatten();
                let path = rt
                    .as_ref()
                    .map(|r| r.path.clone())
                    .or(cfg.path)
                    .unwrap_or_else(|| layout::shared_root(user));
                let no_attach = std::env::var("PUDDLE_TEST_NO_ATTACH").as_deref() == Ok("1");
                let mounted = match &rt {
                    Some(r) if r.mounted => {
                        if no_attach {
                            true
                        } else {
                            puddle::cli::is_mounted(&r.path).await.unwrap_or(false)
                        }
                    }
                    _ => false,
                };
                let error = rt.as_ref().and_then(|r| r.error.clone());
                let entries = rt.map(|r| r.entries).unwrap_or_default();
                let status = root::RootStatus { enabled: cfg.enabled, mounted, path, error, entries };
                if json {
                    println!("{}", serde_json::to_string_pretty(&status)?);
                } else {
                    let state = if status.mounted {
                        format!("mounted at {}", status.path.display())
                    } else if status.enabled {
                        format!("enabled, not mounted ({})", status.path.display())
                    } else {
                        format!("disabled ({})", status.path.display())
                    };
                    println!("Shared Puddle root: {state}");
                    if let Some(err) = &status.error {
                        println!("Error: {err}");
                    }
                    if status.entries.is_empty() {
                        println!("No mounted pools yet.");
                    } else {
                        for e in &status.entries {
                            match &e.target {
                                Some(target) => println!("  {}  ({}) -> {}", e.name, e.kind, target.display()),
                                None => println!("  {}  ({})", e.name, e.kind),
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn print_event(event: Event<'_>) {
    match event {
        Event::FilesReady(_) => {}
        Event::Joining { name, role } => println!("Joining {name:?} as {role}."),
        Event::InviteError(e) => eprintln!("Could not use an invite given to `puddle start`: {e:#}"),
        Event::PoolError { home, error } => eprintln!("Pool in {} failed: {error}", home.display()),
        Event::OldMountHasFiles(dir) => eprintln!("{} holds files that are not in the pool. Move them into it", dir.display()),
        Event::Mounted { pool, dir, .. } => println!("Pool {pool:?} is mounted at {}", dir.display()),
        Event::Unmounted { pool } => println!("Pool {pool:?} was unmounted"),
        Event::RootMounted { dir } => println!("Shared Puddle root is mounted at {}", dir.display()),
        Event::RootError { error } => eprintln!("Shared Puddle root failed: {error}"),
        Event::UnmountError(e) => eprintln!("{e:#}"),
        #[cfg(feature = "service")]
        Event::ServiceSnapshot(_) => {}
    }
}

#[cfg(feature = "service")]
fn format_up_status(st: &puddle::cli::service::LinkStatus, json: bool) -> Result<String> {
    if json { return Ok(serde_json::to_string_pretty(st)?); }
    let mut lines = Vec::new();
    if st.linked {
        lines.push(format!("Linked to {}", st.url.as_deref().unwrap_or_default()));
        lines.push(format!("Machine ID: {}", st.machine_id.as_deref().unwrap_or_default()));
        lines.push(match st.pinned_at_ms {
            Some(at) => format!("Pinned passkeys: {} (since {})", st.pinned_passkeys, ago(at)),
            None => "Pinned passkeys: none yet".to_owned(),
        });
        // To compare with another device: the service named these.
        lines.extend(st.passkey_codes.iter().map(|code| format!("  {code}")));
        if st.accepted_pools > 0 {
            lines.push(format!("Shared pools waiting for their owner to add this device: {}", st.accepted_pools));
        }
        match st.last_report {
            Some(ms) => lines.push(format!("Last report: {}", ago(ms))),
            None => lines.push("Last report: none yet".to_owned()),
        }
    } else if st.ended {
        lines.push(format!("Link ended for {}", st.url.as_deref().unwrap_or_default()));
        if let Some(id) = &st.machine_id { lines.push(format!("Machine ID: {id}")); }
        if let Some(ms) = st.last_report { lines.push(format!("Last report: {}", ago(ms))); }
        lines.push("Run `puddle up` to link again, or `puddle down` to clear it.".to_owned());
    } else {
        lines.push("Not linked to a service.".to_owned());
    }
    Ok(lines.join("\n"))
}

#[cfg(feature = "service")]
fn environment_service() -> Result<Option<String>> {
    std::env::var_os("PUDDLE_SERVICE").filter(|s| !s.is_empty())
        .map(|url| url.into_string().map_err(|_| anyhow::anyhow!("invalid PUDDLE_SERVICE"))).transpose()
}

#[cfg(feature = "service")]
async fn run_up(base: &Path, service_url: Option<String>, name: Option<String>, show_status: bool, json: bool, key: Option<String>, key_file: Option<PathBuf>, startup_key: StartupKey) -> Result<()> {
    use puddle::cli::service;
    if show_status {
        println!("{}", format_up_status(&service::status(base)?, json)?);
        return Ok(());
    }
    let device = device_name(name)?;
    let service_url = match service_url {
        Some(url) => Some(url),
        None => environment_service()?,
    };
    let url = service_url.as_deref().unwrap_or(service::CONSOLE);
    let stop = stop_signal(false)?;
    let outcome = if let Some(link) = service::load(base)? && link.is_active() {
        service::LinkOutcome::AlreadyLinked { url: link.url.clone(), machine_id: link.machine_id.clone() }
    } else {
        let key = if let Some(path) = key_file {
            use std::io::Read;
            let mut s = zeroize::Zeroizing::new(String::new());
            std::fs::File::open(path)?.take(257).read_to_string(&mut s)?;
            ensure!(s.len() <= 256, "sign-in key file is too long");
            Some(s)
        } else if let Some(key) = key {
            Some(zeroize::Zeroizing::new(key))
        } else {
            startup_key.transpose()?
        };
        if let Some(key) = key {
            if !json { println!("{}", service::disclosure(&service::validate_service_url(url)?)); }
            service::link_with_key(base, url, &device, &key, stop).await?
        } else {
            service::link_machine(base, url, &device, stop, |msg| if !json { println!("{msg}") }, |link_url| {
                if json { return println!("{}", serde_json::json!({ "link": link_url })); }
                println!("\nOpen this URL to link this device:\n  {link_url}\n\nWaiting for confirmation... Press Ctrl-C to cancel.");
            }).await?
        }
    };
    if json {
        println!("{}", serde_json::to_string(&service::status(base)?)?);
        return Ok(());
    }
    match outcome {
        service::LinkOutcome::AlreadyLinked { url, machine_id } => {
            println!("Already linked to {url} (machine {machine_id}). Run `puddle down` first to unlink.");
        }
        service::LinkOutcome::Linked { url, machine_id } => println!("Linked to {url} as {machine_id}."),
        service::LinkOutcome::Cancelled => println!("Linking cancelled."),
    }
    Ok(())
}

fn say(reply: Value) {
    println!("{}", reply.as_str().map_or_else(|| reply.to_string(), str::to_string));
}

fn identity(base: &Path, action: IdentityAction, json: bool) -> Result<()> {
    use puddle::identity::Identity;
    let identity = match action {
        IdentityAction::Status => match Identity::load_optional(base)? {
            Some(identity) => identity,
            None => {
                println!("{}", if json { "null" } else { "No personal identity on this device." });
                return Ok(());
            }
        },
        IdentityAction::KeychainRecord { install } => {
            use std::io::Read;
            let mut record = zeroize::Zeroizing::new([0u8; 133]);
            let mut input = std::io::stdin().lock().take(record.len() as u64);
            let mut n = 0;
            while n < record.len() {
                let count = input.read(&mut record[n..])?;
                if count == 0 { break }
                n += count;
            }
            let identity = Identity::decode(&record[..n])?;
            if let Some(id) = install {
                ensure!(identity.id() == id, "Keychain identity does not match the selected ID");
                identity.save(base)?;
            }
            identity
        }
        IdentityAction::Show => Identity::load(base)?,
        IdentityAction::Create { name } => {
            let identity = Identity::generate(&name)?;
            identity.save(base)?;
            if !json {
                println!("Save a private copy with `puddle identity backup FILE` and keep it offline.");
            }
            identity
        }
        IdentityAction::Backup { file } => {
            let identity = Identity::load(base)?;
            identity.backup(&file)?;
            if !json {
                println!("Anyone with this file can use your identity. Keep it offline.");
            }
            identity
        }
        IdentityAction::Recover => {
            let identity = Identity::recover(std::io::stdin().lock())?;
            identity.save(base)?;
            identity
        }
        IdentityAction::Forget { id } => {
            Identity::forget(base, &id)?;
            if json {
                println!("{}", serde_json::json!({ "forgotten": id }));
            } else {
                println!("Forgot the local identity. Pool memberships and other copies are unchanged.");
            }
            return Ok(());
        }
    };
    if json {
        println!("{}", public_identity(&identity));
    } else {
        println!("{}  {}", identity.name(), identity.id());
    }
    Ok(())
}

fn public_identity(identity: &puddle::identity::Identity) -> Value {
    serde_json::json!({ "name": identity.name(), "id": identity.id().to_string() })
}

fn read_code() -> Result<String> {
    use std::io::{IsTerminal, Write};
    if std::io::stdin().is_terminal() {
        print!("Recovery code: ");
        std::io::stdout().flush()?;
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line)
}

fn print_history(reply: &Value) {
    let text = |v: &Value, key: &str| v[key].as_str().unwrap_or_default().to_string();
    let when = |v: &Value, key: &str| ago(v[key].as_u64().unwrap_or(0));
    let size = |v: &Value| human(v["size"].as_u64().unwrap_or(0));
    if let Some(versions) = reply["versions"].as_array() {
        for v in versions {
            let fate = if v["current"] == true {
                "current".into()
            } else {
                format!("replaced or deleted {} by {}", when(v, "replaced"), text(v, "replaced_by"))
            };
            println!("{}  {}, changed {} by {}, {fate}", text(v, "version"), size(v), when(v, "modified"), text(v, "by"));
        }
        return;
    }
    let files = reply["files"].as_array().map_or(&[][..], |f| f);
    if files.is_empty() {
        println!("No old versions or deleted files. This pool keeps them {}", text(reply, "kept"));
    }
    for f in files {
        let what = if f["deleted"] == true { "deleted" } else { "changed" };
        println!("{what} {} by {}: {} ({})", when(f, "replaced"), text(f, "replaced_by"), text(f, "path"), size(f));
    }
}

fn print_shares(reply: &Value) {
    let links = reply.as_array().map_or(&[][..], |l| l);
    if links.is_empty() {
        println!("No links made on this device work now");
    }
    for l in links {
        let hours = l["expires"].as_u64().unwrap_or(0).saturating_sub(node::now_ms()) / 3_600_000;
        let left = match hours {
            0 => "less than an hour".into(),
            1 => "1 hour".into(),
            2..48 => format!("{hours} hours"),
            _ => format!("{} days", hours / 24),
        };
        println!("{}  {}, {left} left", l["id"].as_str().unwrap_or_default(), l["path"].as_str().unwrap_or_default());
    }
}

async fn get(link: &str, to: Option<PathBuf>, relay: RelayMode, discovery: node::Discovery) -> Result<()> {
    use std::io::IsTerminal;
    let link = Link::decode(link)?;
    let to = to.unwrap_or_else(|| ".".into());
    let dest = if to.is_dir() { to.join(&link.name) } else { to };
    let shown = std::io::stderr().is_terminal();
    let last = std::cell::Cell::new(None);
    let total = link.file_size();
    let progress = |done: u64| {
        let percent = done * 100 / total.max(1);
        if shown && last.replace(Some(percent)) != Some(percent) {
            eprint!("\r{percent}% of {}", human(total));
        }
    };
    let result = tokio::select! {
        r = node::get(&link, &dest, relay, discovery, progress) => r,
        // Returning, rather than being killed, removes the unfinished file.
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("stopped")),
    };
    if last.get().is_some() {
        eprintln!();
    }
    result?;
    println!("Saved {}", dest.display());
    Ok(())
}

fn print_info(reply: &Value) {
    let text = |v: &Value, key: &str| v[key].as_str().unwrap_or_default().to_string();
    println!("{}\n{}", text(reply, "summary"), text(reply, "detail"));
    for path in reply["pending"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        println!("  {path}");
    }
    if let Some(kept) = reply["kept"].as_bool() {
        if kept {
            println!("Kept on this device: {}", reply["keep_status"].as_str().unwrap_or_default());
        } else {
            println!("Not marked to keep on this device");
        }
    }
    if let Some(devices) = reply["devices"].as_array() {
        println!("\nCopies:");
        for d in devices {
            let holds = match d["holds"].as_str() {
                Some("full") => "full copy",
                Some("part") => "part of it",
                _ => "no copy",
            };
            let heard = match d["heard"].as_u64() {
                _ if d["online"] == true => String::new(),
                Some(at) => format!(", offline, last heard from {}", ago(at)),
                None => ", offline".into(),
            };
            println!("  {} ({}): {holds}{heard}", text(d, "name"), text(d, "role"));
        }
    }
    if reply["versions"].as_array().is_some_and(|v| !v.is_empty()) {
        println!("\nVersions:");
        print_history(reply);
    }
}

/// The running pool that shows a full path, and the path inside that pool.
fn find_mounted(base: &Path, path: &str) -> Result<(PathBuf, String)> {
    let given = Path::new(path);
    // Follow links in the folder's name (or a symlink inside the shared root), but not a dead mount.
    let real = given.parent().and_then(|p| p.canonicalize().ok()).zip(given.file_name()).map(|(p, n)| p.join(n));
    let target = given.canonicalize().ok();
    for home in layout::private_homes(base)? {
        let Some(mount) = read_status(&home).ok().and_then(|s| s.mount) else { continue };
        for p in [Some(given), real.as_deref(), target.as_deref()].into_iter().flatten() {
            let inside = p.strip_prefix(&mount).map(Path::to_path_buf).or_else(|_| {
                let plain = |p: &Path| PathBuf::from(layout::nfc(&p.to_string_lossy()));
                plain(p).strip_prefix(plain(&mount)).map(Path::to_path_buf)
            });
            if let Ok(inside) = inside {
                return Ok((home, inside.to_str().context("the name is not valid text")?.to_string()));
            }
        }
    }
    bail!("{path:?} is not in a pool that is mounted now")
}

/// Without --pool, require an unambiguous selection for pool-scoped commands.
fn only_pool(base: &Path) -> Result<PathBuf> {
    let mut homes = layout::private_homes(base)?;
    match homes.len() {
        1 => Ok(homes.remove(0)),
        0 => bail!("you have no pools"),
        n => bail!("you have {n} pools; choose one with --pool NAME (see `puddle pools`)"),
    }
}

/// What an offload mode does with this device's files, in one line.
fn offloading(governed: bool, recent: bool, has_keeper: bool, target: Option<u8>) -> String {
    let (keeper, keepers) = if governed {
        ("device set to keep everything", "devices set to keep everything")
    } else {
        ("stable device", "stable devices")
    };
    if !has_keeper {
        return format!("To free space by offloading, the pool needs a {keeper}");
    }
    let required = match target {
        None | Some(1) => format!("an online {keeper} has a copy"),
        Some(n) => format!("{n} online {keepers} have copies"),
    };
    let when = if recent { "when space is needed and" } else { "once" };
    format!("Offloading frees space {when} {required}")
}

/// Saved values, and where each comes from.
fn describe(saved: settings::Saved) -> String {
    let recent = saved.offload == Some(true) && saved.recent == Some(true);
    let cache = match saved.cache {
        Some(c) => format!("{} (saved)", human(c)),
        None if recent => "no limit".into(),
        None => format!("{} (default)", human(settings::DEFAULT_CACHE)),
    };
    let time = saved.cache_days.filter(|&n| n != 0).map(|n| format!(", {}", cache_time(n))).unwrap_or_default();
    format!("cache {cache}{time}")
}

fn cache_time(days: u32) -> String {
    match days {
        1 => "unused copies expire after 1 day".into(),
        n => format!("unused copies expire after {n} days"),
    }
}

fn next_step(base: &Path, name: &str) -> String {
    if supervisor::running(base) {
        "The running puddle will mount it in a few seconds.".into()
    } else {
        format!("Run `puddle start` to mount all your pools, or `puddle start --pool {name:?}` for just this one.")
    }
}

fn item_count(n: usize, item: &str) -> String {
    format!("{n} {item}{}", if n == 1 { "" } else { "s" })
}

fn backup_line(s: &node::Status, item: &str) -> Option<String> {
    let inventory = s.inventory.as_ref()?;
    let n = inventory.needs_backup;
    if s.mode == "extend" {
        return (n > 0).then(|| format!("{} not on a stable device that is online", item_count(n, item)));
    }
    if s.replicas == 1 || s.replicas > 2 {
        if n > 0 { return Some(format!("{} below the stable copy target", item_count(n, item))) }
        return (s.files > 0 && s.unindexed == 0).then(|| format!("Every {item} meets the stable copy target"));
    }
    if n > 0 {
        return Some(format!("{} {} no backup online", item_count(n, item), if n == 1 { "has" } else { "have" }));
    }
    (s.files > 0 && s.unindexed == 0).then(|| format!("Every {item} has a backup online"))
}

fn puddle_note(puddle: &Option<node::PuddleStatus>) -> String {
    let Some(k) = puddle else { return String::new() };
    let Some(version) = &k.version else {
        return ", older than the first puddle that reports its version".into();
    };
    let build = if k.build == 0 { "unknown build".into() } else { format!("build {}", k.build) };
    let older = if k.older { ", older puddle" } else { "" };
    format!(", puddle {version} ({build}){older}")
}

fn connection_note(p: &node::PeerStatus) -> &'static str {
    match p.connection.as_deref() {
        Some("direct") => ", direct",
        Some("relay") => ", via relay",
        Some("mixed") => ", direct and via relay",
        _ => "",
    }
}

fn print_status(s: &node::Status) {
    let storage = s.role.as_deref() == Some("storage");
    let item = if storage { "blob" } else { "file" };
    let role = if s.governed && storage { "backup server" } else if s.governed && s.role.is_some() { "member" } else { s.role.as_deref().unwrap_or("not a member yet") };
    let scope = if storage { " wanted" } else { "" };
    println!("Pool {:?}: {}{scope}, this device is {role}{}", s.pool, item_count(s.files, item), puddle_note(&s.puddle));
    if let Some(w) = &s.waiting {
        println!("Note: {w}");
    }
    if s.settings_damaged {
        println!("settings.json is damaged, so this pool may not be using your settings. Delete it in the pool's folder and set them again with `puddle set`");
    }
    if let Some(n) = &s.notice {
        println!("Note: {n}");
    }
    if let Some(e) = &s.mount_error {
        println!("The folder cannot be shown here, and is tried again: {e}");
    }
    for w in s.peers.iter().filter_map(node::PeerStatus::warning) {
        println!("Warning: {w}");
    }
    if let Some(n) = s.deletes_paused {
        println!("Deleting is paused after {n} files. Run `puddle deletes undo` to bring them back or `puddle deletes allow` to go on");
    }
    if let Some(n) = s.overwrites_paused {
        println!("Changing files is paused after {n} files. Run `puddle overwrites undo` to put back what they held or `puddle overwrites allow` to go on");
    }
    if s.unindexed > 0 {
        println!("Still indexing {}", item_count(s.unindexed, "file"));
    }
    if let Some(line) = backup_line(s, item) {
        println!("{line}");
    }
    if s.no_room > 0 {
        println!("No room here for {} of current files. Raise --cache, free some disk space or keep a shorter history", item_count(s.no_room, "blob"));
    }
    if s.damaged > 0 {
        println!("{} damaged here. Repair needs a device with a good copy online", item_count(s.damaged, "blob"));
    }
    if s.unavailable > 0 {
        let n = s.unavailable;
        println!("{} currently unavailable to this device", item_count(n, "file"));
    }
    if let Some(used) = s.used_bytes {
        let held = s.inventory.as_ref().map(|i| format!("{}, ", item_count(i.held, item))).unwrap_or_default();
        let room = s.room_bytes.map(|n| format!(", room for {} more", human(n))).unwrap_or_default();
        println!("This device: {held}{} stored{room}", human(used));
    }
    let computer = if s.fallback { ", a computer that takes a copy only when servers cannot" } else { "" };
    println!("Pool mode: {}. This device: {}{computer}", s.mode, s.availability);
    if let Some(c) = &s.copies {
        if s.mode == "extend" {
            println!("Files stay on the devices where they are added. Online capacity: {} total", human(c.total_capacity));
        } else { println!("Storage target: {} copies per blob, {} short ({} to copy). Online placement capacity: {} total, up to {} at target. Reported copies tolerate {} storage device losses",
            c.target, item_count(c.short_items, item), human(c.short_bytes), human(c.total_capacity), human(c.usable_capacity), c.loss_tolerance) }
    }
    if s.cache_days != 0 { println!("Cache time: {}", cache_time(s.cache_days)) }
    if s.offload {
        let has_keeper = s.peers.iter().any(|p| p.stable == Some(true) || p.keeper || p.role == "storage");
        println!("{}", offloading(s.governed, s.recent, has_keeper, s.copies.as_ref().map(|c| c.target)));
    }
    for p in &s.peers {
        let state = if p.online { "online" } else { "offline" };
        let role = if s.governed {
            if p.role == "storage" { "backup server, ".into() }
            else if p.keeper && p.fallback { "computer, keeps what servers cannot, ".into() }
            else if p.keeper { "keeps everything, ".into() } else { String::new() }
        } else {
            format!("{}, ", p.role)
        };
        let holds = if let Some(n) = p.held_files {
            Some(item_count(n, "file"))
        } else if storage && p.puddle.is_some() {
            Some(format!("{} listed", item_count(p.files, "blob")))
        } else { None };
        let report = match holds {
            Some(holds) if p.online => format!("holds {holds}"),
            Some(holds) => format!("held {holds} when last seen"),
            None => "what it holds is not known".into(),
        };
        let cached = if p.transient == Some(true) { " (may drop them to free space)" } else { "" };
        println!("  {state} {} ({role}{}{}): {report}{cached}{}", p.name, p.id, connection_note(p), puddle_note(&p.puddle));
    }
}

/// Becomes true on Ctrl-C or SIGTERM, and optionally when standard input closes.
fn stop_signal(stdin: bool) -> Result<watch::Receiver<bool>> {
    use tokio::signal::unix::{SignalKind, signal};
    let (mut int, mut term) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
    let (tx, rx) = watch::channel(false);
    if stdin {
        let tx = tx.clone();
        // A plain thread: a blocked read on the runtime would delay shutdown.
        std::thread::spawn(move || {
            std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).ok();
            tx.send_replace(true);
        });
    }
    tokio::spawn(async move {
        tokio::select! {
            _ = int.recv() => {}
            _ = term.recv() => {}
        }
        tx.send_replace(true);
    });
    Ok(rx)
}

#[cfg(test)]
mod tests {
    #[test]
    fn pool_policy_is_shared_by_create_and_set() {
        use super::{Cli, Cmd, Parser};
        for command in ["create docs", "set"] {
            let target = |flags: &str| {
                let args = format!("puddle {command} {flags}");
                match Cli::try_parse_from(args.split_whitespace())?.cmd {
                    Cmd::Create { policy, .. } | Cmd::Set { policy, .. } => policy.target(),
                    _ => unreachable!(),
                }
            };
            assert_eq!(target("").unwrap(), None);
            assert_eq!(target("--mode replicate").unwrap(), Some(2));
            assert_eq!(target("--replicas 3").unwrap(), Some(3));
            assert_eq!(target("--mode extend --acknowledge-risk").unwrap(), Some(0));
            assert_eq!(target("--replicas 1 --acknowledge-risk").unwrap(), Some(1));
            for bad in ["--mode extend", "--replicas 1", "--mode extend --replicas 2 --acknowledge-risk", "--replicas 0", "--replicas 17"] {
                assert!(target(bad).is_err());
            }
        }
    }

    #[test]
    fn personal_identity_json_only_contains_public_fields() {
        use super::{Cli, Cmd, Parser, public_identity};
        for command in ["identity", "identity show", "identity create Chris", "identity backup copy", "identity recover"] {
            let args = format!("puddle {command} --json");
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            assert!(matches!(cli.cmd, Cmd::Identity { json: true, .. }));
        }
        let identity = puddle::identity::Identity::generate("Chris").unwrap();
        assert_eq!(public_identity(&identity), serde_json::json!({
            "name": "Chris", "id": identity.id().to_string()
        }));
    }

    #[test]
    fn discovery_is_opt_in_for_every_network_command() {
        use super::{Cli, Cmd, Parser};
        for command in ["start", "get link", "recover --from address", "enroll address"] {
            let parse = |flags: &str| {
                let args = format!("puddle {command} {flags}");
                Cli::try_parse_from(args.split_whitespace()).map(|cli| match cli.cmd {
                    Cmd::Start(args) => args.discovery,
                    Cmd::Get { discovery, .. } | Cmd::Recover { discovery, .. } | Cmd::Enroll { discovery, .. } => discovery,
                    _ => unreachable!(),
                })
            };
            for (flags, local, public) in [
                ("", false, false),
                ("--no-discovery", false, false),
                ("--local-discovery", true, false),
                ("--dht", false, true),
                ("--local-discovery --dht", true, true),
            ] {
                let d = parse(flags).unwrap();
                assert_eq!((d.local_discovery, d.dht), (local, public), "{command} {flags}");
            }
            assert!(parse("--no-discovery --dht").is_err());
            assert!(parse("--no-discovery --local-discovery").is_err());
        }
    }

    #[test]
    fn enroll_refuses_domains_and_removed_domain_commands() {
        use super::{Cli, Parser, Ticket, parse_enroll_address};
        use iroh::{EndpointAddr, SecretKey};

        for domain in ["kmbr.io", "docs.example.org", "puddle2.example.org", "https://example.org", "not a ticket"] {
            let err = parse_enroll_address(domain).unwrap_err().to_string();
            assert!(err.contains("puddle address") && err.contains("puddle2"), "{domain}: {err}");
        }
        let pool = SecretKey::generate().public();
        let admin = SecretKey::generate().public();
        let good = Ticket {
            pool, name: "kmbr.io".into(), invite: None, peers: vec![EndpointAddr::new(admin)],
        }.encode();
        let decoded = parse_enroll_address(&good).unwrap();
        assert_eq!((decoded.pool, decoded.name.as_str(), decoded.peers[0].id), (pool, "kmbr.io", admin));
        assert_eq!(parse_enroll_address(&format!("  {}\n", good.to_uppercase())).unwrap().pool, pool);

        let invite = Ticket {
            pool, name: "family".into(), peers: vec![EndpointAddr::new(admin)],
            invite: Some(puddle::cli::config::Invite { seed: [1; 32], role: puddle::Role::Editor, expires: 0 }),
        }.encode();
        assert!(parse_enroll_address(&invite).unwrap_err().to_string().contains("not an invite"));

        let same_id = Ticket { pool, name: "family".into(), invite: None, peers: vec![EndpointAddr::new(pool)] }.encode();
        assert!(parse_enroll_address(&same_id).is_err());

        for removed in [
            "puddle dns kmbr.io",
            "puddle resolve kmbr.io",
            "puddle domain list",
            "puddle path kmbr.io --enroll",
            "puddle enroll kmbr.io --expect 11 --admin 22",
            "puddle enroll kmbr.io --require-saved",
        ] {
            assert!(Cli::try_parse_from(removed.split_whitespace()).is_err(), "{removed}");
        }

        let path_cli = Cli::try_parse_from(["puddle", "path", "kmbr.io"]).unwrap();
        assert!(path_cli.pool_empty());
        assert!(matches!(path_cli.cmd, super::Cmd::Path { ref name } if name == "kmbr.io"));
        let path_with_flag = Cli::try_parse_from(["puddle", "--pool", "other", "path", "kmbr.io"]).unwrap();
        assert!(!path_with_flag.pool_empty());
    }

    #[test]
    fn backup_lines() {
        use super::{backup_line, node::{Inventory, Status}};

        let status = |needs_backup, unindexed| Status {
            files: 2, unindexed, inventory: Some(Inventory { held: 2, needs_backup }), ..Status::default()
        };
        assert_eq!(backup_line(&status(2, 0), "file").as_deref(), Some("2 files have no backup online"));
        assert_eq!(backup_line(&status(1, 0), "blob").as_deref(), Some("1 blob has no backup online"));
        assert_eq!(backup_line(&status(0, 0), "file").as_deref(), Some("Every file has a backup online"));
        assert_eq!(backup_line(&status(0, 1), "file"), None);
        assert_eq!(backup_line(&Status::default(), "file"), None);
    }

    #[test]
    fn sizes() {
        assert_eq!(super::parse_size("500M"), Ok(500 << 20));
        assert_eq!(super::parse_size("2gb"), Ok(2 << 30));
        assert_eq!(super::parse_size("42"), Ok(42));
        assert!(super::parse_size("lots").is_err());
        assert!(super::parse_size("").is_err());
    }
}
