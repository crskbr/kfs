// SPDX-License-Identifier: MPL-2.0
//! The puddle pool engine.
mod chunks;
mod config;
pub mod embedded;
mod crypto;
mod enroll;
pub mod files;
mod gate;
pub mod identity;
mod index;
mod layout;
mod leave;
mod members;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod mount;
mod node;
pub mod orders;
mod report;
#[cfg(feature = "service")]
pub mod service;
mod settings;
mod share;
#[cfg(any(target_os = "ios", all(test, target_os = "macos")))]
mod store_flush;
#[cfg(feature = "cli")]
mod supervisor;
mod swarm;
mod wire;

pub use config::{KeyStore, MissingKeys};
pub use enroll::{join, join_local};
pub use files::Files;
#[cfg(feature = "cli")]
pub use leave::leave;
pub use members::Role;
pub use node::{Discovery, PuddleStatus, PeerStatus, Inventory, Status};
pub use settings::Saved;
pub use swarm::TransferSample;

/// Items used by the companion binary.
#[cfg(feature = "cli")]
#[doc(hidden)]
pub mod cli {
    pub use crate::report::{ago, human};
    pub use crate::enroll::join_all;
    pub use crate::config::exclude_from_backup;
    pub mod leave { pub use crate::leave::{try_lock, OWN_FILES, OWN_DIRS}; }
    pub mod supervisor { pub use crate::supervisor::{last_error, run, running}; }
    /// A pool that a leave was cut off on after it deleted `config.json`, so that it no longer
    /// counts as one of the pools.
    pub fn pool_to_leave(base: &std::path::Path) -> Option<std::path::PathBuf> {
        let mut homes = vec![base.to_owned()];
        if let Ok(list) = std::fs::read_dir(base.join("pools")) {
            // A stray file there, such as .DS_Store, is not a pool.
            homes.extend(list.flatten().map(|e| e.path()).filter(|p| p.is_dir()));
        }
        // One that cannot be looked at is not known to be half left.
        homes.into_iter().find(|home| matches!(crate::leave::unfinished(home), Ok(Some(_))))
    }
    pub fn pool_metadata(home: &std::path::Path) -> anyhow::Result<(iroh::EndpointId, String)> {
        let meta = crate::config::metadata(home)?;
        Ok((meta.pool, meta.name))
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub use crate::mount::is_mounted;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub mod root {
        pub use crate::mount::root::{
            RootConfig, RootEntryInfo, RootStatus, enable_default_if_unconfigured, load_config, load_runtime, save_config,
            validate_path,
        };
    }
    pub mod config { pub use crate::config::{Config, Invite, Ticket, write_durable}; }
    pub mod crypto { pub use crate::crypto::recovery_decode; }
    pub mod index { pub use crate::index::Keep; }
    pub mod layout { pub use crate::layout::{new_home, nfc, private_home, private_homes, shared_root, validate}; }
    pub mod members { pub use crate::members::{Log, Role}; }
    pub mod node {
        pub use crate::node::{
            ApprovalResult, Discovery, PuddleStatus, PeerStatus, Inventory, PendingSummary, Status,
            all_pending_enrollments, cancel_pending_enrollment, enroll, get, now_ms, pending_enrollment, recover,
            request_approval,
        };
        pub mod control { pub use crate::node::control::{Request, request}; }
    }
    pub mod settings { pub use crate::settings::{DEFAULT_CACHE, Offload, Saved, load, update, valid_cache_days}; }
    #[cfg(feature = "service")]
    pub use crate::service;
    pub mod share { pub use crate::share::Link; }
}

use std::{path::{Path, PathBuf}, sync::Arc};

use anyhow::{Result, bail, ensure};
use iroh::{RelayMode, SecretKey};
use tokio::sync::watch;

use config::Config;
use members::Log;

/// Create a pool and return its name and recovery code.
pub fn create_pool(home: &Path, selected: Option<&str>, name: &str, device: Option<String>, store: Option<Arc<dyn KeyStore>>) -> Result<(String, String)> {
    create_pool_with_policy(home, selected, name, device, store, None)
}

/// Sign the initial copy target before publishing any pool files.
pub fn create_pool_with_policy(home: &Path, selected: Option<&str>, name: &str, device: Option<String>,
                               store: Option<Arc<dyn KeyStore>>, replicas: Option<u8>) -> Result<(String, String)> {
    let name = layout::nfc(name);
    layout::validate(&name)?;
    let home = layout::new_home(home, &name, selected)?;
    let root = SecretKey::generate();
    let cfg = Config::new(root.public(), name.clone(), device_name(device)?).with_store(store);
    let (mut log, _) = Log::create(&root, cfg.as_device(), node::now_ms())?;
    if let Some(n) = replicas { log.set_copies(&cfg.key(), Some(n), node::now_ms())?; }
    cfg.init(&home, &log)?;
    let code = crypto::recovery_encode(&root.to_bytes());
    Ok((name, code))
}

/// The name of a pool home, readable without access to its key store.
pub fn pool_name(home: &Path) -> Result<String> {
    Ok(config::metadata(home)?.name)
}

/// The pool of a home, readable without access to its key store.
#[cfg(feature = "cli")]
pub fn pool_id(home: &Path) -> Result<iroh::EndpointId> {
    Ok(config::metadata(home)?.pool)
}

/// Refuses the recovery code on a device that only stores the pool, before anybody types it: whoever
/// runs that device is not meant to read the files, and the code opens all of them. Also where
/// nothing says what the device may do.
#[cfg(feature = "cli")]
pub fn ensure_trusted(home: &Path) -> Result<()> {
    use anyhow::Context;
    let cfg = Config::load(home)?;
    let invited = cfg.joining.as_ref().map(|i| i.role.trusted());
    let trusted = match std::fs::read(home.join("members.bin")) {
        // The list is empty until somebody lets this device in, and then only the invite says for what.
        Ok(bytes) => invited != Some(false)
            && Log::decode(cfg.pool, &bytes)?.view().was_trusted(&cfg.key().public()).or(invited) == Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            invited.context("the member list of this pool is missing here, so it is not known whether this device may read the files. \
                If it only stores encrypted copies, never enter its recovery code here. Use the code on a device that you trust with the files")?
        }
        Err(e) => return Err(anyhow::Error::new(e).context("reading the member list")),
    };
    anyhow::ensure!(trusted, NOT_HERE);
    Ok(())
}

/// Refuses the recovery code of a pool if a home under this base only stores that pool.
#[cfg(feature = "cli")]
pub fn ensure_may_recover(base: &Path, pool: iroh::EndpointId) -> Result<()> {
    use anyhow::Context;
    let mut homes = vec![base.to_owned()];
    match std::fs::read_dir(base.join("pools")) {
        Ok(list) => for entry in list { homes.push(entry?.path()) },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow::Error::new(e).context("reading the list of pools on this device")),
    }
    for home in homes {
        // `pool_homes` leaves out a folder that may not be opened. Here that is no answer.
        let other = match home.join("config.json").try_exists() {
            Ok(false) => continue,
            Ok(true) => pool_id(&home),
            // A file, such as the .DS_Store that Finder leaves.
            Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => continue,
            Err(e) => Err(e.into()),
        };
        let other = other.with_context(|| format!("the pool in {} cannot be read, so it is not known whether this device only stores \
            the pool you are recovering. If it does, never enter its recovery code here. If not, move that folder somewhere else and try again", home.display()))?;
        if other == pool { ensure_trusted(&home)? }
    }
    Ok(())
}

pub(crate) const NOT_HERE: &str = "this device only stores encrypted copies of the pool, so never enter its recovery code here. \
    Whoever controls this device could read every file with it. Do this on a device that you trust with the files";

/// Homes of pools under a base directory, including a pool directly in the base.
pub use layout::private_homes as pool_homes;

/// The name given, or the one in PUDDLE_NAME, or what this computer is called.
pub fn device_name(given: Option<String>) -> Result<String> {
    let set = || std::env::var("PUDDLE_NAME").ok().filter(|n| !n.trim().is_empty());
    let name = given.or_else(set).unwrap_or_else(|| {
        let ask = |program: &str, args: &[&str]| {
            let out = std::process::Command::new(program).args(args).output().ok().filter(|o| o.status.success())?;
            let name = String::from_utf8(out.stdout).ok()?.trim().to_string();
            (!name.is_empty()).then_some(name)
        };
        ask("/usr/sbin/scutil", &["--get", "ComputerName"])
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()))
            .or_else(|| ask("hostname", &[]))
            .unwrap_or_else(|| "device".into())
    });
    ensure!(
        !name.trim().is_empty() && name.len() <= 64 && !name.chars().any(char::is_control),
        "a device name is 1–64 bytes without line breaks"
    );
    Ok(name.trim().to_string())
}

/// Read the latest status of a running pool.
#[cfg(feature = "cli")]
pub fn read_status(home: &Path) -> Result<node::Status> {
    use anyhow::Context;
    let s = match node::control::latest_status(home) {
        Ok(s) => s,
        // An older running puddle writes it to a file each second instead.
        Err(_) => {
            let raw = std::fs::read(home.join("status.json")).context("puddle is not running")?;
            serde_json::from_slice(&raw)?
        }
    };
    if node::now_ms().saturating_sub(s.updated) > 10_000 {
        bail!("puddle is not running");
    }
    Ok(s)
}

/// Options for starting one pool, independent of command-line parsing.
#[derive(Clone)]
pub struct StartOptions {
    /// This session can supply files, but its copies must not be relied on.
    pub transient: bool,
    /// Listen for local CLI requests. Always disabled on iOS.
    pub control: bool,
    pub mount: Option<MountOptions>,
    pub relay: RelayMode,
    pub discovery: Discovery,
    pub settings: Saved,
}

/// Mount at an explicit path, or at the platform's usual location under the user's home.
#[derive(Clone)]
pub struct MountOptions {
    pub user: PathBuf,
    pub path: Option<PathBuf>,
}

/// Notifications delivered synchronously to the caller as startup and shutdown progress.
pub enum Event<'a> {
    /// Access to the pool once the engine has started. Drop it when the pool has stopped:
    /// every operation then fails with `Unavailable`.
    FilesReady(Files),
    Joining { name: &'a str, role: Role },
    InviteError(&'a anyhow::Error),
    PoolError { home: &'a Path, error: &'a str },
    OldMountHasFiles(&'a Path),
    Mounted { pool: &'a str, id: iroh::EndpointId, dir: &'a Path },
    Unmounted { pool: &'a str },
    RootMounted { dir: &'a Path },
    RootError { error: &'a str },
    UnmountError(&'a anyhow::Error),
    #[cfg(feature = "service")]
    ServiceSnapshot(service::PoolSnapshot),
}

/// Run one pool until stopped or left. Desktop callers can request a mount.
pub async fn start_pool(home: &Path, options: StartOptions, stop: watch::Receiver<bool>, report: impl Fn(Event<'_>), store: Option<Arc<dyn KeyStore>>) -> Result<()> {
    let pool = pool_name(home)?;
    // Held until this pool has fully stopped, so that `puddle leave` can wait for it.
    let Some(_lock) = leave::try_lock(home)? else {
        bail!("{pool:?} is already running");
    };
    if leave::is_leaving(home) {
        bail!("leaving this pool was interrupted; run `puddle --pool {pool:?} leave --force` to finish");
    }
    // An older puddle that was killed leaves it behind. Nothing here keeps it up to date.
    std::fs::remove_file(home.join("status.json")).ok();
    let cfg = Config::load_with(home, store)?;
    layout::validate(&cfg.name)?;
    let work = layout::work(home)?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let (mount, own) = if let Some(MountOptions { user, path }) = options.mount {
        let own = path.is_none();
        if own && layout::old_mount_root(&user) != layout::mount_root(&user) {
            mount::clear_old(&layout::old_mount_root(&user).join(&cfg.name), |dir| report(Event::OldMountHasFiles(dir))).await;
        }
        let path = path.unwrap_or_else(|| layout::mount_root(&user).join(&cfg.name));
        let dir = resolve(&path)?;
        if dir.starts_with(&work) || work.starts_with(&dir) || dir.is_symlink() {
            bail!("invalid mount point {}", path.display());
        }
        (Some(dir), own)
    } else {
        (None, false)
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        ensure!(options.mount.is_none(), "mounting is unavailable on this platform");
    }
    let mut set = node::Settings::new(home.to_owned(), work, options.relay, options.discovery, options.settings);
    set.transient = options.transient;
    set.control = options.control && !cfg!(target_os = "ios");
    let result = run(cfg, set, &pool, stop,
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        mount.clone(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        own,
        &report,
    ).await;
    // Left there, it would look like the pool, and take files that nobody else gets.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(dir) = mount.filter(|_| own) {
        std::fs::remove_dir(dir).ok(); // fails while mounted, or with files in it
    }
    result
}

/// Canonicalize a path that may not exist, or may be a dead mount.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn resolve(p: &Path) -> Result<PathBuf> {
    let p = std::path::absolute(p)?;
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else { bail!("bad mount point") };
    std::fs::create_dir_all(parent)?;
    Ok(parent.canonicalize()?.join(name))
}

async fn run(
    cfg: Config, set: node::Settings, pool: &str, mut stop: watch::Receiver<bool>,
    #[cfg(any(target_os = "macos", target_os = "linux"))] mount: Option<PathBuf>,
    // Whether it is the usual place, where `puddle set --mount` applies.
    #[cfg(any(target_os = "macos", target_os = "linux"))] own: bool,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(unused_variables))]
    report: &impl Fn(Event<'_>),
) -> Result<()> {
    let home = set.home.clone();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let pool_id = cfg.pool;
    let Some(core) = node::start(cfg, set, &mut stop).await? else { return Ok(()) };
    report(Event::FilesReady(Files::new(core.clone())));
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut mounted: Option<mount::Mounted> = None;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut next_try = std::time::Instant::now();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut mount_error: Option<String> = None;
    // A puddle that crashed leaves a dead mount, which mounting would have cleared away.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(dir) = mount.as_ref().filter(|_| own && !core.set.mount()) {
        mount::clear_dead(dir).await;
    }
    let mut reporter = report::Reporter::default();
    #[cfg(feature = "service")]
    let mut last_service_snapshot: Option<service::PoolSnapshot> = None;
    let result = async {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|s| *s) => break,
                _ = tick.tick() => {
                    // Stop the same way as on Ctrl-C, so `puddle leave` can finish.
                    if leave::is_leaving(&home) {
                        tracing::info!(target: "puddle", "{pool:?} is being left; stopping");
                        core.farewell().await;
                        break;
                    }
                    if core.store_gone() {
                        bail!("the encrypted files of {pool:?} were deleted while it was running; starting again and fetching them from other devices");
                    }
                    core.set.reload();
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    let wanted = !own || core.set.mount();
                    #[cfg(target_os = "macos")]
                    if let Some(m) = &mounted
                        && !m.is_live().await
                    {
                        if wanted {
                            tracing::warn!(target: "puddle", "{pool:?} was unmounted; mounting it again");
                        }
                        mounted = None;
                        report(Event::Unmounted { pool });
                    }
                    // Never by force: a program that has a file open could not save it.
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    if !wanted
                        && let Some(m) = &mounted
                        && next_try <= std::time::Instant::now()
                    {
                        let released = m.release().await.unwrap_or_else(|e| {
                            tracing::warn!(target: "puddle", "unmounting {pool:?}: {e:#}");
                            false
                        });
                        if released {
                            mounted = None;
                            report(Event::Unmounted { pool });
                            tracing::info!(target: "puddle", "{pool:?} is no longer mounted");
                        } else {
                            next_try = std::time::Instant::now() + std::time::Duration::from_secs(3);
                        }
                    }
                    // Left there, it would look like the pool. Fails while mounted, or with files in it.
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    if !wanted && mounted.is_none() && let Some(dir) = &mount {
                        std::fs::remove_dir(dir).ok();
                    }
                    // Nothing to show now. Later it is tried at once, and a failure told again.
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    if (!wanted || !core.readable()) && mount_error.take().is_some() {
                        next_try = std::time::Instant::now();
                    }
                    // Only once there is something to show: a device that is still joining
                    // cannot read the pool, and a storage device never will.
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    if let Some(dir) = mount.as_ref().filter(|_| wanted && mounted.is_none() && core.readable())
                        && (cfg!(target_os = "macos") || next_try <= std::time::Instant::now())
                    {
                        match mount::mount(core.clone(), dir).await {
                            Ok(m) => {
                                mounted = Some(m);
                                mount_error = None;
                                report(Event::Mounted { pool, id: pool_id, dir });
                            }
                            // On a Mac the app shows why the pool stopped, as when its extension is off.
                            Err(e) if cfg!(target_os = "macos") => return Err(e),
                            // A server without what FUSE needs still stores copies, which others count on.
                            Err(e) => {
                                let error = format!("{e:#}");
                                if mount_error.as_ref() != Some(&error) {
                                    tracing::warn!(target: "puddle", "{pool:?} has no folder here: {error}");
                                    mount_error = Some(error);
                                }
                                if own { std::fs::remove_dir(dir).ok(); }
                                next_try = std::time::Instant::now() + std::time::Duration::from_secs(30);
                            }
                        }
                    }
                    let status = node::Status {
                        #[cfg(any(target_os = "macos", target_os = "linux"))]
                        mount: mount.clone().filter(|_| mounted.is_some()),
                        #[cfg(any(target_os = "macos", target_os = "linux"))]
                        mount_error: mount_error.clone(),
                        #[cfg(any(target_os = "macos", target_os = "linux"))]
                        mount_on: (own && core.readable()).then_some(wanted),
                        ..tokio::task::spawn_blocking({ let c = core.clone(); move || c.status() }).await?
                    };
                    reporter.update(&status);
                    #[cfg(feature = "service")]
                    {
                        let snap = core.service_snapshot();
                        if last_service_snapshot.as_ref() != Some(&snap) {
                            last_service_snapshot = Some(snap.clone());
                            report(Event::ServiceSnapshot(snap));
                        }
                    }
                    // Kept in memory, since a file would be written each second even in an idle pool.
                    *core.latest.lock().unwrap() = Some(serde_json::to_value(&status)?);
                }
            }
        }
        anyhow::Ok(())
    }
    .await;
    // Unmount while the server still answers, or the kernel would hang on it.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if let Some(m) = mounted {
        report(Event::Unmounted { pool });
        if let Err(e) = m.unmount().await {
            report(Event::UnmountError(&e));
        }
    }
    core.stop(std::time::Instant::now() + std::time::Duration::from_secs(2)).await;
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn status_before_devices_reported_versions() {
        let mut old = serde_json::to_value(crate::Status { history_days: Some(90), ..Default::default() }).unwrap();
        old.as_object_mut().unwrap().remove("puddle");
        old["peers"] = serde_json::json!([{
            "id": "ab", "name": "box", "role": "storage", "online": false,
            "removable": false, "files": 0, "downloaded": 0
        }]);
        let s: crate::Status = serde_json::from_value(old).unwrap();
        assert!(s.puddle.is_none() && s.peers[0].puddle.is_none());
    }

    #[cfg(feature = "cli")]
    #[test]
    fn the_recovery_code_is_asked_for_only_where_the_device_may_read_the_files() {
        use crate::{config::{Config, Invite}, members::{Log, Role}};
        let base = std::env::temp_dir().join(format!("puddle-trusted-{:016x}", rand::random::<u64>()));
        let root = iroh::SecretKey::generate();
        let config = |name: &str| Config::new(root.public(), "test".into(), name.into());
        let (admin, reader, store) = (config("admin"), config("reader"), config("store"));
        let (mut log, _) = Log::create(&root, admin.as_device(), 1).unwrap();
        log.add(&root, reader.as_device(), Role::Reader, 2).unwrap();
        log.add(&root, store.as_device(), Role::Storage, 3).unwrap();
        let check = |cfg: &Config, log: Option<&Log>| {
            let home = base.join(format!("{:016x}", rand::random::<u64>()));
            std::fs::create_dir_all(&home).unwrap();
            cfg.save(&home).unwrap();
            if let Some(log) = log { std::fs::write(home.join("members.bin"), log.encode()).unwrap() }
            let answer = crate::ensure_trusted(&home).map_err(|e| e.to_string());
            assert!(answer.as_ref().err().is_none_or(|e| e.contains("never enter its recovery code here")), "{answer:?}");
            answer.is_ok()
        };
        assert!(check(&admin, Some(&log)) && check(&reader, Some(&log)) && !check(&store, Some(&log)));
        // A removal does not change what a device was there for, so an owner who was removed can go on.
        let ring = log.view().unlock(&admin.key().public(), &admin.seal());
        for cfg in [&reader, &store] { log.remove(&root, cfg.key().public(), &ring, 4).unwrap() }
        assert!(log.view().role(&store.key().public()).is_none());
        assert!(check(&reader, Some(&log)) && !check(&store, Some(&log)));
        // Nothing says what these are for.
        assert!(!check(&config("unknown"), Some(&log)) && !check(&admin, None) && !check(&store, None));
        // One that was not let in yet knows that from its invite.
        for (role, may) in [(Role::Editor, true), (Role::Storage, false)] {
            let mut cfg = config("new");
            cfg.joining = Some(Invite { seed: [7; 32], role, expires: u64::MAX });
            assert_eq!(check(&cfg, None), may);
            // `puddle join` writes an empty list. One that has the device counts more than the invite.
            assert_eq!(check(&cfg, Some(&Log::new(root.public()))), may);
            assert_eq!(check(&cfg, Some(&log)), may);
            log.add(&root, cfg.as_device(), Role::Storage, 5).unwrap();
            assert!(!check(&cfg, Some(&log)));
        }

        // Every pool here is asked, and one that cannot say which it is could be the one.
        let all = base.join("all");
        std::fs::create_dir_all(all.join("pools")).unwrap();
        std::fs::write(all.join("pools/.DS_Store"), b"finder").unwrap();
        let other = iroh::SecretKey::generate().public();
        for (name, cfg) in [("first", &admin), ("second", &store)] {
            let home = all.join("pools").join(name);
            std::fs::create_dir_all(&home).unwrap();
            cfg.save(&home).unwrap();
            std::fs::write(home.join("members.bin"), log.encode()).unwrap();
        }
        assert!(crate::ensure_may_recover(&all, root.public()).is_err() && crate::ensure_may_recover(&all, other).is_ok());
        std::fs::write(all.join("pools/second/config.json"), b"{").unwrap();
        for pool in [root.public(), other] {
            assert!(crate::ensure_may_recover(&all, pool).unwrap_err().to_string().contains("never enter its recovery code here"));
        }
        // Nor does a folder that cannot be opened count as none. A link to itself fails for root too.
        std::fs::rename(all.join("pools/second"), base.join("aside")).unwrap();
        std::os::unix::fs::symlink("second", all.join("pools/second")).unwrap();
        assert!(crate::ensure_may_recover(&all, root.public()).unwrap_err().to_string().contains("never enter its recovery code here"));
        std::fs::remove_file(all.join("pools/second")).unwrap();
        assert!(crate::ensure_may_recover(&all, root.public()).is_ok());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
