// SPDX-License-Identifier: MPL-2.0
//! Direct, unmounted sessions for an application that owns the pool lifecycle.
use std::{collections::HashSet, fs::{self, File}, path::{Path, PathBuf}, sync::Arc, time::Instant};
use anyhow::{Result, ensure};
use iroh::{RelayMode, SecretKey};
use tokio::sync::watch;

use crate::{Config, Discovery, Files, KeyStore, Role, Status, config, crypto, device_name, enroll, layout, leave, node};
pub use crate::node::control::{History, Revision};
pub use crate::layout::nfc;
pub use crate::index::FileBody;
pub use crate::crypto::{open_bytes, open_file, seal_bytes, seal_file};
use crate::index::{Kind, ROOT, Tree};

#[derive(Debug, Clone)]
pub enum Problem {
    AlreadyRunning, BadInvite, ExpiredInvite, StorageInvite, Exists, BadName, NotRunning,
    /// From `Light`: nobody online has the file; the pool no longer has this device.
    Unavailable, NotMember, NoSpace, Cancelled, Damaged,
    /// From `Light`: the file's chunk list is larger than the light client reads at once.
    TooLarge,
    /// The copies here of some files are damaged, so leaving cannot save them. Has some names.
    Unsaved { files: usize, names: Vec<String> },
    UnsafeLeave { only_here: usize, last_copies: usize, unindexed: usize, recovery: bool },
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for Problem {}

pub fn relay(value: &str) -> Result<RelayMode> {
    Ok(match value {
        "none" => RelayMode::Disabled,
        "default" => RelayMode::Default,
        url => RelayMode::Custom(url.parse::<iroh::RelayUrl>()?.into()),
    })
}

pub fn validate_name(name: &str) -> Result<()> {
    layout::validate(name).map_err(|_| Problem::BadName.into())
}

// Every app pool has its own directory, including the first. This keeps the
// name available even between removal of the retired config and the marker.
fn home(base: &Path, name: &str) -> Result<PathBuf> {
    let name = nfc(name);
    validate_name(&name)?;
    let dir = base.join("pools").join(name);
    ensure!(!dir.is_symlink(), Problem::BadName);
    Ok(dir)
}

pub fn pools(base: &Path) -> Result<Vec<(String, bool)>> {
    let root = base.join("pools");
    let mut out = Vec::new();
    if root.try_exists()? {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() { continue }
            let dir = entry.path();
            let leaving = leave::is_leaving(&dir);
            if leaving || dir.join("config.json").is_file() {
                out.push((nfc(&entry.file_name().to_string_lossy()), leaving));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn vacant(base: &Path, name: &str, device: &str, pool: Option<iroh::EndpointId>) -> Result<PathBuf> {
    device_name(Some(device.into())).map_err(|_| Problem::BadName)?;
    let dir = home(base, name)?;
    ensure!(!dir.join("config.json").try_exists()? && !leave::is_leaving(&dir), Problem::Exists);
    if let Some(id) = pool {
        for other in crate::pool_homes(base)? {
            // A damaged pool cannot say which it is, and must not get in the way of others.
            ensure!(config::metadata(&other).map_or(true, |m| m.pool != id), Problem::Exists);
        }
    }
    Ok(dir)
}

pub fn create(base: &Path, name: &str, device: String, store: Arc<dyn KeyStore>) -> Result<String> {
    let dir = vacant(base, name, &device, None)?;
    Ok(crate::create_pool(&dir, Some(&nfc(name)), name, Some(device), Some(store))?.1)
}

pub fn join(base: &Path, ticket: &str, device: String, store: Arc<dyn KeyStore>) -> Result<String> {
    ensure!(ticket.len() <= 64 * 1024, Problem::BadInvite);
    let ticket = zeroize::Zeroizing::new(ticket.to_ascii_lowercase());
    let (t, invite) = enroll::open(&ticket).map_err(|_| Problem::BadInvite)?;
    ensure!(invite.role != Role::Storage, Problem::StorageInvite);
    enroll::unexpired(&invite).map_err(|_| Problem::ExpiredInvite)?;
    let dir = vacant(base, &t.name, &device, Some(t.pool))?;
    let name = t.name.clone();
    enroll::create(&dir, Some(&name), t, invite, Some(device), Some(store))?;
    Ok(nfc(&name))
}

pub fn pending_devices(base: &Path, store: Arc<dyn KeyStore>) -> Result<std::collections::HashMap<String, String>> {
    let mut pending = std::collections::HashMap::new();
    let root = base.join("pools");
    if !root.try_exists()? { return Ok(pending) }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() { continue }
        let dir = entry.path();
        let stage = dir.join("enrolling");
        if stage.is_symlink() || !stage.join("config.json").try_exists()? ||
            dir.join("config.json").try_exists()? || leave::is_leaving(&dir) { continue }
        let _lock = lock(&dir)?;
        if dir.join("config.json").try_exists()? || leave::is_leaving(&dir) { continue }
        let id = config::staged_device(&stage, store.clone(), None)?;
        pending.insert(nfc(&entry.file_name().to_string_lossy()), id.to_string());
    }
    Ok(pending)
}

pub fn cancel_enrollment(base: &Path, name: &str, device: &str, store: Arc<dyn KeyStore>) -> Result<()> {
    let dir = home(base, name)?;
    let _lock = lock(&dir)?;
    let stage = dir.join("enrolling");
    ensure!(!stage.is_symlink() && !dir.join("config.json").try_exists()? && !leave::is_leaving(&dir), Problem::Exists);
    config::staged_device(&stage, store, Some(device.parse()?))?;
    Ok(())
}

/// Decoded public fields from an admin's public address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddressInfo {
    pub name: String,
    pub pool: String,
    pub admin: String,
}

fn parse_address(address: &str) -> Result<(config::Ticket, String, iroh::EndpointId)> {
    let trimmed = address.trim();
    ensure!(!trimmed.is_empty() && trimmed.len() <= 16384 && !trimmed.chars().any(char::is_whitespace), Problem::BadInvite);
    let lower = trimmed.to_ascii_lowercase();
    let ticket = config::Ticket::decode(&lower).map_err(|_| Problem::BadInvite)?;
    ensure!(ticket.invite.is_none(), Problem::BadInvite);
    let name = nfc(&ticket.name);
    validate_name(&name)?;
    let admin = ticket.peers.first().ok_or(Problem::BadInvite)?.id;
    ensure!(ticket.pool != admin, Problem::BadInvite);
    Ok((ticket, name, admin))
}

pub fn inspect_address(address: &str) -> Result<AddressInfo> {
    let (ticket, name, admin) = parse_address(address)?;
    Ok(AddressInfo { name, pool: ticket.pool.to_string(), admin: admin.to_string() })
}

pub async fn enroll_address(base: &Path, address: &str, expected_pool: &str, expected_admin: &str, device: String,
    identity: &crate::identity::Identity, relay: RelayMode, store: Arc<dyn KeyStore>) -> Result<String> {
    let (dir, cfg) = address_device(base, address, expected_pool, expected_admin, device)?;
    let name = cfg.name.clone();
    node::enroll_with(&dir, identity, cfg, relay, Discovery::default(), Some(store)).await?;
    Ok(name)
}

pub async fn approval_address(base: &Path, address: &str, expected_pool: &str, expected_admin: &str, device: String,
    identity: &crate::identity::Identity, relay: RelayMode, store: Arc<dyn KeyStore>, withdraw: bool,
    storage: Option<&str>) -> Result<Option<String>> {
    ensure!(!(withdraw && storage.is_some()), Problem::BadInvite);
    let (dir, cfg) = address_device(base, address, expected_pool, expected_admin, device)?;
    let storage = storage.map(|address| storage_peer(address, cfg.pool, cfg.peers[0].id)).transpose()?;
    match node::approval_with(&dir, identity, cfg, relay, Discovery::default(), withdraw, Some(store), storage).await? {
        node::ApprovalResult::Pending(id) => Ok(Some(id.to_string())),
        node::ApprovalResult::Enrolled(_) | node::ApprovalResult::Withdrawn => Ok(None),
    }
}

fn storage_peer(address: &str, pool: iroh::EndpointId, admin: iroh::EndpointId) -> Result<iroh::EndpointAddr> {
    let address = address.trim();
    ensure!(!address.is_empty() && address.len() <= 16384 && !address.chars().any(char::is_whitespace), Problem::BadInvite);
    let lower = address.to_ascii_lowercase();
    let via = config::Ticket::decode(&lower).map_err(|_| Problem::BadInvite)?;
    ensure!(via.invite.is_none() && via.pool == pool, Problem::BadInvite);
    let endpoint = via.peers.into_iter().next().ok_or(Problem::BadInvite)?;
    ensure!(endpoint.id != admin, Problem::BadInvite);
    Ok(endpoint)
}

fn address_device(base: &Path, address: &str, expected_pool: &str, expected_admin: &str, device: String) -> Result<(PathBuf, Config)> {
    let (ticket, name, admin) = parse_address(address)?;
    let expected_pool: iroh::EndpointId = expected_pool.parse().map_err(|_| Problem::BadInvite)?;
    let expected_admin: iroh::EndpointId = expected_admin.parse().map_err(|_| Problem::BadInvite)?;
    ensure!(ticket.pool == expected_pool && admin == expected_admin, Problem::BadInvite);
    let dir = vacant(base, &name, &device, Some(ticket.pool))?;
    let mut cfg = Config::new(ticket.pool, name, device_name(Some(device))?);
    cfg.peers = ticket.peers;
    Ok((dir, cfg))
}

pub async fn recover(base: &Path, address: &str, code: &str, device: String, relay: RelayMode, store: Arc<dyn KeyStore>) -> Result<String> {
    ensure!(address.len() <= 64 * 1024, Problem::BadInvite);
    let ticket = config::Ticket::decode(address).map_err(|_| Problem::BadInvite)?;
    let dir = vacant(base, &ticket.name, &device, Some(ticket.pool))?;
    let root = SecretKey::from_bytes(&crypto::recovery_decode(code)?);
    let mut cfg = Config::new(ticket.pool, nfc(&ticket.name), device_name(Some(device))?).with_store(Some(store));
    cfg.peers = ticket.peers;
    node::recover(&cfg, &dir, &root, relay, Discovery::default()).await?;
    Ok(cfg.name)
}

/// Bytes an app may still write on the disk with this folder.
pub fn free_space(dir: &Path) -> Result<u64> {
    let v = rustix::fs::statvfs(dir)?;
    Ok(v.f_bavail.saturating_mul(v.f_frsize))
}

/// The catalog has already been removed when leave retires the active config.
pub fn retired(base: &Path, name: &str) -> Result<bool> {
    let dir = home(base, name)?;
    Ok(leave::is_leaving(&dir) && !dir.join("config.json").try_exists()?)
}

/// The ID of a pool, without its keys.
pub fn pool_id(base: &Path, name: &str) -> Result<String> {
    Ok(data_encoding::HEXLOWER.encode(config::metadata(&home(base, name)?)?.pool.as_bytes()))
}

/// A file or folder that `View::walk` passes. Items in the pool's top folder have depth 0.
pub struct Place<'a> {
    pub depth: usize,
    pub name: &'a str,
    pub mtime: u64,
    pub file: Option<&'a FileBody>,
    /// Written here, and no lasting device is known to have all of it. Never set with Extend.
    pub only_here: bool,
}

/// The pool at one moment: nothing changes between two questions to the same view.
pub struct View<'a> { tree: &'a Tree, only_here: HashSet<iroh_blobs::Hash> }

impl View<'_> {
    pub fn shows(&self, path: &str) -> bool { self.tree.find(path).is_some() }

    /// Every file and folder, each folder before what is in it.
    pub fn walk(&self, visit: &mut dyn FnMut(Place)) {
        let below = |id: &u64| match self.tree.nodes.get(id).map(|n| &n.kind) {
            Some(Kind::Dir(items)) => Some(items.iter()),
            _ => None,
        };
        let mut open: Vec<_> = below(&ROOT).into_iter().collect();
        while let Some(items) = open.last_mut() {
            let Some((name, id)) = items.next() else { open.pop(); continue };
            let Some(node) = self.tree.nodes.get(id) else { continue };
            let file = match &node.kind { Kind::File(f) => Some(f), Kind::Dir(_) => None };
            visit(Place { depth: open.len() - 1, name, mtime: node.mtime, file,
                only_here: file.is_some_and(|f| self.only_here.contains(&f.hash)) });
            open.extend(below(id));
        }
    }
}

/// Stop before dropping. The file lock outlives all engine work.
pub struct Session {
    core: Arc<node::Core>,
    _lock: File,
}

fn lock(dir: &Path) -> Result<File> {
    leave::try_lock(dir)?.ok_or_else(|| Problem::AlreadyRunning.into())
}

impl Session {
    pub async fn start(base: &Path, name: &str, relay: RelayMode, store: Arc<dyn KeyStore>, mut stop: watch::Receiver<bool>) -> Result<Self> {
        let dir = home(base, name)?;
        let lock = lock(&dir)?;
        ensure!(!leave::is_leaving(&dir), Problem::NotRunning);
        let cfg = Config::load_with(&dir, Some(store))?;
        ensure!(nfc(&cfg.name) == nfc(name), Problem::BadName);
        ensure!(cfg.joining.as_ref().is_none_or(|invite| invite.role != Role::Storage), Problem::StorageInvite);
        let work = layout::work(&dir)?;
        let mut settings = node::Settings::new(dir, work, relay, Discovery::default(), Default::default());
        settings.transient = true;
        let core = node::start(cfg, settings, &mut stop).await?.ok_or(Problem::NotRunning)?;
        Ok(Self { core, _lock: lock })
    }

    /// Whether the console wants this pool shown in Files. Manual pools have their own switch.
    pub fn console_mount(&self) -> Option<bool> {
        self.core.console_settings().map(|s| s.mount)
    }

    #[cfg(any(test, feature = "phone-service"))]
    pub fn console_pool_id(&self) -> String {
        self.core.console_pool_id()
    }

    #[cfg(any(test, feature = "phone-service"))]
    pub fn phone_snapshot(&self, machine_id: &str) -> crate::service::phone::Snapshot {
        self.core.phone_snapshot(machine_id)
    }

    #[cfg(any(test, feature = "phone-service"))]
    pub fn run_console_order(&self, order: &crate::orders::Order, assertion: &crate::orders::Assertion) -> Result<String> {
        self.core.run_order(order, assertion)
    }

    #[cfg(any(test, feature = "phone-service"))]
    pub fn console_welcomes(&self, order: &crate::orders::Hex32) -> Result<Vec<(String, String)>> {
        Ok(self.core.console_welcomes(order)?.into_iter().map(|(id, sealed)| (id.to_string(), sealed)).collect())
    }

    pub fn failed(&self) -> bool { self.core.tasks.failed() }
    pub fn files(&self) -> Files { Files::new(self.core.clone()) }
    pub async fn body(&self, path: &str) -> Result<FileBody, crate::files::Error> { self.files().file_body(path).await }
    /// Look at the pool's files and folders. Holds up changes meanwhile.
    pub fn view<T>(&self, look: impl FnOnce(&View) -> T) -> T {
        // With Extend a file may stay on this device for good, so it does not wait for another.
        let only_here = if self.core.extends() { HashSet::new() } else { self.core.only_here() };
        self.core.with_tree(|tree| look(&View { tree, only_here }))
    }

    /// Wait until every change made here so far would survive a crash. False if it takes too long.
    pub async fn saved(&self) -> bool { self.core.saved().await }
    pub fn changes(&self) -> watch::Receiver<u64> { self.core.changes.subscribe() }
    pub fn status(&self) -> Status { self.core.status() }
    pub fn role(&self) -> Option<Role> { self.core.role() }
    pub fn address(&self) -> String { self.core.ticket(None).encode() }
    pub fn invite(&self, role: Role, uses: u32, days: u32) -> Result<String> { self.core.invite(role, uses, days) }
    pub fn remove(&self, device: &str, recovery: Option<String>) -> Result<String> { self.core.remove_member(device, recovery).map(|(name, _)| name) }
    pub async fn history(&self, path: &str, offset: usize, limit: usize) -> Result<History> {
        self.core.history(&self.core.spelled(path), offset, limit).await
    }
    pub async fn restore(&self, path: &str, version: Option<String>) -> Result<usize> {
        Ok(self.core.restore(&self.core.spelled(path), version).await?.len())
    }
    pub async fn keep(&self, path: &str, stop: bool) -> Result<()> { self.core.mark(path, stop).await.map(drop) }
    /// Remove copies from this device once an ordinary member has them.
    pub fn set_offload(&self, on: bool) -> Result<()> { self.core.set_offload(on) }
    /// How many stable copies the pool aims for. Zero is Extend.
    pub fn set_copies(&self, copies: Option<u8>, acknowledge_risk: bool) -> Result<()> {
        self.core.set_copies(copies, acknowledge_risk)
    }
    pub fn deletes(&self) -> (bool, usize) { self.core.deletion_state() }
    pub async fn undo(&self) -> Result<(usize, usize)> { self.core.undo_recent().await }
    pub fn allow(&self) -> Result<()> { self.core.allow_deletes() }

    pub async fn stop(&self, deadline: Instant) { self.core.stop(deadline).await; }

    /// Called with exclusive access, so a later import cannot invalidate the check.
    pub async fn prepare_leave(&self, parent: &Path, force: bool) -> Result<()> {
        if !force {
            let mut status = self.core.fresh_status();
            status.unindexed = self.core.unshared().await?;
            status.unmerged = self.core.unmerged().await;
            let recovery = self.core.set.home.join("recovery.key").try_exists()?;
            if recovery || leave::risks(&status).is_some() {
                // Blobs the pool may still need count as last copies, and changes no other
                // device has as only here.
                return Err(Problem::UnsafeLeave {
                    only_here: status.only_here.max(status.unmerged), last_copies: status.last_copies.max(status.unsure), unindexed: status.unindexed, recovery,
                }.into());
            }
        }
        let parent = outside(&self.core.set.home, parent)?;
        leave::prepare(&self.core.set.home, &self.status().pool, &parent)?;
        self.core.farewell().await;
        Ok(())
    }
}

/// Fetches files while no session runs, without loading the pool's file list. Holds the
/// same lock as a session, so close it before dropping.
pub struct Light {
    light: node::light::Light,
    _lock: File,
}

impl Light {
    pub async fn open(base: &Path, name: &str, relay: RelayMode, store: Arc<dyn KeyStore>) -> Result<Self> {
        let dir = home(base, name)?;
        ensure!(dir.join("config.json").try_exists()?, Problem::NotRunning);
        let lock = lock(&dir)?;
        ensure!(!leave::is_leaving(&dir), Problem::NotRunning);
        let cfg = Config::load_with(&dir, Some(store))?;
        ensure!(nfc(&cfg.name) == nfc(name), Problem::BadName);
        Ok(Self { light: node::light::Light::open(&cfg, dir, relay).await?, _lock: lock })
    }

    pub async fn fetch(&self, file: &FileBody, destination: &Path, progress: impl FnMut(u64, u64)) -> Result<()> {
        self.light.fetch(file, destination, progress).await
    }

    pub async fn close(&self) { self.light.close().await }
}

fn outside(home: &Path, parent: &Path) -> Result<PathBuf> {
    let parent = parent.canonicalize()?;
    ensure!(!parent.starts_with(home.canonicalize()?), Problem::BadName);
    Ok(parent)
}

/// Resume from the durable marker, even if the keys have already gone. Fails with `Unsaved` and
/// deletes nothing if the copies of some files are damaged, unless `lose_unsaved` is set.
pub fn finish_leave(base: &Path, name: &str, parent: &Path, store: Arc<dyn KeyStore>, lose_unsaved: bool) -> Result<Option<PathBuf>> {
    let dir = home(base, name)?;
    ensure!(leave::is_leaving(&dir), Problem::NotRunning);
    let _lock = lock(&dir)?;
    #[cfg(feature = "phone-service")]
    crate::service::phone::before_leaving(base, &*store)?;
    finish(&dir, name, parent, store, false, lose_unsaved)
}

/// Remove a pool whose keys are gone, as after restoring a phone from a backup. It cannot
/// be started or left, and is in the way of joining again. Refuses while there are keys, and
/// changes nothing until `finish`.
pub fn forget(base: &Path, name: &str, store: Arc<dyn KeyStore>) -> Result<Forget> {
    let dir = home(base, name)?;
    ensure!(leave::is_leaving(&dir) || dir.join("config.json").try_exists()?, Problem::NotRunning);
    let lock = lock(&dir)?;
    if !leave::is_leaving(&dir) {
        match Config::load_with(&dir, Some(store.clone())) {
            Ok(_) => return Err(Problem::NotRunning.into()),
            Err(e) if e.is::<crate::MissingKeys>() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Forget { dir, name: name.into(), store, _lock: lock })
}

/// A pool without keys that is about to be removed. Nobody else can open it meanwhile.
pub struct Forget { dir: PathBuf, name: String, store: Arc<dyn KeyStore>, _lock: File }

impl Forget {
    pub fn finish(self, parent: &Path) -> Result<Option<PathBuf>> {
        if !leave::is_leaving(&self.dir) { leave::prepare(&self.dir, &self.name, &outside(&self.dir, parent)?)?; }
        finish(&self.dir, &self.name, parent, self.store.clone(), true, false)
    }
}

/// The caller holds the lock, and the pool is marked as leaving.
fn finish(dir: &Path, name: &str, parent: &Path, store: Arc<dyn KeyStore>, give_up: bool, lose_unsaved: bool) -> Result<Option<PathBuf>> {
    let mut dest = leave::previous(dir)?.ok_or(Problem::NotRunning)?;
    if !dest.try_exists()? {
        // iOS may move the app's folders when it updates the app. The folder then has the
        // same name below the parent the app names now.
        dest = outside(dir, parent)?.join(dest.file_name().ok_or(Problem::BadName)?);
        if dir.join("config.json").try_exists()? && !dest.try_exists()? {
            fs::create_dir(&dest)?;
        }
    }
    let result = if !dir.join("config.json").try_exists()? && !config::retired_path(dir).try_exists()? {
        fs::remove_file(dir.join("pool.lock"))?;
        fs::remove_file(leave::marker(dir))?;
        dest.exists().then_some(dest)
    } else {
        leave::finish(dir, name, dest, Some(store), give_up, lose_unsaved).map_err(|e| match e.downcast_ref::<leave::Unsaved>() {
            Some(unsaved) => {
                tracing::warn!("some files could not be saved: {unsaved}");
                Problem::Unsaved { files: unsaved.0.len(), names: unsaved.0.iter().take(3).map(|f| f.0.clone()).collect() }.into()
            }
            None => e,
        })?.0.filter(|d| d.exists())
    };
    let _ = fs::remove_dir(dir);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::EndpointAddr;

    #[test]
    fn storage_peer_checks_public_address_pool_and_distinct_device() {
        let pool = SecretKey::generate().public();
        let other_pool = SecretKey::generate().public();
        let admin = SecretKey::generate().public();
        let storage = SecretKey::generate().public();
        let good = config::Ticket {
            pool, name: "family".into(), peers: vec![EndpointAddr::new(storage)], invite: None,
        }.encode();
        assert_eq!(storage_peer(&good, pool, admin).unwrap().id, storage);
        assert_eq!(storage_peer(&format!("  {good}\n"), pool, admin).unwrap().id, storage);

        let same_as_admin = config::Ticket {
            pool, name: "family".into(), peers: vec![EndpointAddr::new(admin)], invite: None,
        }.encode();
        assert!(storage_peer(&same_as_admin, pool, admin).is_err());

        let wrong_pool = config::Ticket {
            pool: other_pool, name: "family".into(), peers: vec![EndpointAddr::new(storage)], invite: None,
        }.encode();
        assert!(storage_peer(&wrong_pool, pool, admin).is_err());

        let empty_peers = config::Ticket {
            pool, name: "family".into(), peers: vec![], invite: None,
        }.encode();
        assert!(storage_peer(&empty_peers, pool, admin).is_err());

        let invite = config::Ticket {
            pool, name: "family".into(), peers: vec![EndpointAddr::new(storage)],
            invite: Some(config::Invite { seed: [1; 32], role: Role::Storage, expires: 0 }),
        }.encode();
        assert!(storage_peer(&invite, pool, admin).is_err());

        assert!(storage_peer("", pool, admin).is_err());
        assert!(storage_peer("puddle2 bad", pool, admin).is_err());
        assert!(storage_peer(&format!("puddle2{}", "a".repeat(16378)), pool, admin).is_err());
    }

    #[test]
    fn inspect_and_prepare_admin_address_checks_format_peers_and_pins() {
        let pool = SecretKey::generate().public();
        let admin = SecretKey::generate().public();
        let other = SecretKey::generate().public();
        let good = config::Ticket {
            pool, name: "kmbr.io".into(), peers: vec![EndpointAddr::new(admin), EndpointAddr::new(other)], invite: None,
        }.encode();
        let info = inspect_address(&good).unwrap();
        assert_eq!(info, AddressInfo { name: "kmbr.io".into(), pool: pool.to_string(), admin: admin.to_string() });
        assert_eq!(inspect_address(&format!("  {}\n", good.to_uppercase())).unwrap(), info);

        for bad in ["", "kmbr.io", "puddle2.example.org", "not-a-ticket", "puddle2 bad",
            &format!("puddle2{}", "a".repeat(16378))] {
            assert!(inspect_address(bad).is_err(), "{bad}");
        }
        let invite = config::Ticket {
            pool, name: "family".into(), peers: vec![EndpointAddr::new(admin)],
            invite: Some(config::Invite { seed: [1; 32], role: Role::Editor, expires: 0 }),
        }.encode();
        assert!(inspect_address(&invite).is_err());

        let empty_peers = config::Ticket { pool, name: "family".into(), peers: vec![], invite: None }.encode();
        assert!(inspect_address(&empty_peers).is_err());

        let pool_is_admin = config::Ticket { pool, name: "family".into(), peers: vec![EndpointAddr::new(pool)], invite: None }.encode();
        assert!(inspect_address(&pool_is_admin).is_err());

        let bad_name = config::Ticket { pool, name: "../escape".into(), peers: vec![EndpointAddr::new(admin)], invite: None }.encode();
        assert!(inspect_address(&bad_name).is_err());

        let dir = std::env::temp_dir().join(format!("puddle-addr-dev-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        let (_, cfg) = address_device(&dir, &good, &pool.to_string(), &admin.to_string(), "Phone".into()).unwrap();
        assert_eq!(cfg.pool, pool);
        assert_eq!(cfg.name, "kmbr.io");
        assert_eq!(cfg.peers[0].id, admin);
        assert!(address_device(&dir, &good, &other.to_string(), &admin.to_string(), "Phone".into()).is_err());
        assert!(address_device(&dir, &good, &pool.to_string(), &other.to_string(), "Phone".into()).is_err());
        assert!(address_device(&dir, &good, "not-a-key", &admin.to_string(), "Phone".into()).is_err());
        fs::remove_dir_all(&dir).ok();
    }
}
