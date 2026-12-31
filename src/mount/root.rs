// SPDX-License-Identifier: MPL-2.0
//! Shared read-only root volume listing mounted pools and saved trusted domains.
//! Reads only local state (mounted pool registry, pool metadata and `domains.json`).
//! Never performs DNS lookups, network traffic, enrollment or approval prompts.
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    os::unix::ffi::OsStrExt,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use iroh::EndpointId;
use nfs3_server::nfs3_types::nfs3::nfsstat3::{self, *};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::{config, discovery, index::ROOT, layout};

const CONFIG_FILE: &str = "root.json";
const RUNTIME_FILE: &str = "root-mount.json";
const DOMAINS_FILE: &str = "domains.json";
const MAX_CONFIG_BYTES: u64 = 16 * 1024;
const MAX_DOMAINS_BYTES: u64 = 128 * 1024;
const MAX_DOMAINS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RootKind {
    File,
    Dir,
    Link,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootAttr {
    pub id: u64,
    pub parent: u64,
    pub kind: RootKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub nlink: u32,
    pub secs: i64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RootConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RootEntryInfo {
    pub name: String,
    pub kind: String,
    pub target: Option<PathBuf>,
    pub pool: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RootStatus {
    pub enabled: bool,
    pub mounted: bool,
    pub path: PathBuf,
    pub error: Option<String>,
    pub entries: Vec<RootEntryInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RootRuntime {
    pub path: PathBuf,
    pub mounted: bool,
    pub error: Option<String>,
    #[serde(default)]
    pub entries: Vec<RootEntryInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MountedPool {
    pub name: String,
    pub pool_id: EndpointId,
    pub dir: PathBuf,
}

#[derive(Default)]
pub struct RootRegistry {
    pools: Mutex<BTreeMap<PathBuf, MountedPool>>,
}

impl RootRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_mounted(&self, home: PathBuf, pool: MountedPool) {
        self.pools.lock().unwrap().insert(home, pool);
    }

    pub fn clear_mounted(&self, home: &Path) {
        self.pools.lock().unwrap().remove(home);
    }

    pub fn snapshot(&self) -> Vec<MountedPool> {
        self.pools.lock().unwrap().values().cloned().collect()
    }
}

pub fn load_config(base: &Path) -> Result<RootConfig> {
    let path = base.join(CONFIG_FILE);
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(RootConfig::default()),
        result => {
            let info = result?;
            ensure!(info.is_file() && info.len() <= MAX_CONFIG_BYTES, "invalid shared root config");
        }
    }
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes).context("damaged shared root config")
}

pub fn save_config(base: &Path, cfg: &RootConfig) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
    let dir = File::open(base)?;
    dir.lock()?;
    config::write_durable(&base.join(CONFIG_FILE), &serde_json::to_vec(cfg)?)
}

/// Enable the default root only when no root preference exists yet. The same
/// directory lock as save_config makes this race safely with explicit CLI changes.
pub fn enable_default_if_unconfigured(base: &Path) -> Result<bool> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
    let dir = File::open(base)?;
    dir.lock()?;
    let path = base.join(CONFIG_FILE);
    match path.symlink_metadata() {
        Ok(_) => {
            load_config(base)?;
            return Ok(false);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    config::write_durable(&path, &serde_json::to_vec(&RootConfig { enabled: true, path: None })?)?;
    Ok(true)
}

pub fn load_runtime(base: &Path) -> Option<RootRuntime> {
    let path = base.join(RUNTIME_FILE);
    let info = path.symlink_metadata().ok()?;
    if !info.is_file() || info.len() > MAX_DOMAINS_BYTES {
        return None;
    }
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

pub fn save_runtime(base: &Path, rt: &RootRuntime) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
    config::write_durable(&base.join(RUNTIME_FILE), &serde_json::to_vec(rt)?)
}

pub fn clear_runtime(base: &Path) {
    fs::remove_file(base.join(RUNTIME_FILE)).ok();
}

/// Resolve symlinks in the deepest existing ancestor so comparisons work even
/// when `/var` -> `/private/var` and leaf folders do not exist yet.
pub fn canonicalize_prefix(path: &Path) -> PathBuf {
    let mut cur = path;
    let mut suffix = Vec::new();
    while !cur.try_exists().unwrap_or(false) {
        let Some(name) = cur.file_name() else { return path.to_owned() };
        suffix.push(name.to_owned());
        let Some(parent) = cur.parent() else { return path.to_owned() };
        cur = parent;
    }
    let mut out = cur.canonicalize().unwrap_or_else(|_| cur.to_owned());
    for part in suffix.into_iter().rev() {
        out.push(part);
    }
    out
}

/// Check that a shared root mount path is valid and never overlaps `$PUDDLE_HOME`
/// or the per-pool mount directories.
pub fn validate_path(base: &Path, user: &Path, path: &Path) -> Result<PathBuf> {
    ensure!(
        !path.components().any(|c| matches!(c, std::path::Component::ParentDir)),
        "shared root mount point cannot contain '..'"
    );
    let abs = std::path::absolute(path)?;
    let (Some(_parent), Some(name)) = (abs.parent(), abs.file_name()) else {
        anyhow::bail!("bad shared root mount point");
    };
    let name_str = name.to_str().context("shared root mount name must be valid UTF-8")?;
    ensure!(!name_str.is_empty() && !name_str.chars().any(char::is_control), "bad shared root mount point");
    if let Ok(meta) = abs.symlink_metadata() {
        ensure!(!meta.file_type().is_symlink(), "shared root mount point cannot be a symbolic link");
    }
    let resolved = canonicalize_prefix(&abs);
    let base_abs = std::path::absolute(base).ok().map(|p| canonicalize_prefix(&p));
    let pools_abs = std::path::absolute(layout::mount_root(user)).ok().map(|p| canonicalize_prefix(&p));
    let old_abs = std::path::absolute(layout::old_mount_root(user)).ok().map(|p| canonicalize_prefix(&p));
    for forbidden in [base_abs, pools_abs, old_abs].into_iter().flatten() {
        ensure!(
            resolved != forbidden && !resolved.starts_with(&forbidden) && !forbidden.starts_with(&resolved),
            "shared root mount point cannot overlap {}",
            forbidden.display()
        );
    }
    Ok(resolved)
}

#[derive(Deserialize)]
struct SavedDomain {
    pool: EndpointId,
    admin: EndpointId,
}

/// Local-only, bounded read of `domains.json`. Invalid files yield an empty map
/// rather than breaking the filesystem root.
fn read_domains(base: &Path) -> BTreeMap<String, EndpointId> {
    let path = base.join(DOMAINS_FILE);
    let Ok(info) = path.symlink_metadata() else { return BTreeMap::new() };
    if !info.is_file() || info.len() > MAX_DOMAINS_BYTES {
        return BTreeMap::new();
    }
    let Ok(bytes) = fs::read(path) else { return BTreeMap::new() };
    let Ok(map) = serde_json::from_slice::<BTreeMap<String, SavedDomain>>(&bytes) else {
        return BTreeMap::new();
    };
    if map.len() > MAX_DOMAINS {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    for (name, ids) in map {
        if discovery::owner(&name).is_ok()
            && layout::validate(&name).is_ok()
            && name == name.trim_end_matches('.').to_ascii_lowercase()
            && ids.admin != ids.pool
        {
            out.insert(name, ids.pool);
        }
    }
    out
}

fn read_local_pools(base: &Path) -> Vec<(EndpointId, String)> {
    let Ok(homes) = layout::private_homes(base) else { return Vec::new() };
    homes
        .into_iter()
        .filter_map(|home| {
            let meta = config::metadata(&home).ok()?;
            Some((meta.pool, meta.name))
        })
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum TargetSpec {
    Link(PathBuf),
    Notice { file_name: String, body: String },
}

fn not_joined_body(domain: &str) -> String {
    format!(
        "{domain} is a saved trusted domain on this device, but this pool is not joined yet.\n\
         \n\
         No network request or approval prompt was triggered by opening this folder.\n\
         \n\
         To join explicitly:\n\
         - Mac app: Personal Identity -> Join by Domain\n\
         - Automatic enrollment: puddle enroll {domain}\n\
         - Request one-device approval: puddle enroll --request {domain}\n\
         - Request while admin is offline: puddle enroll --request {domain} --via-storage STORAGE_ADDRESS\n"
    )
}

fn not_mounted_body(domain: &str, local_name: &str) -> String {
    format!(
        "{domain} is on this device as {local_name:?}, but it is not mounted right now.\n\
         \n\
         No network request was made by opening this folder.\n\
         Storage devices do not mount pools. If this pool was unmounted, run:\n\
         - puddle --pool {local_name:?} set --mount on\n\
         Or inspect its status with:\n\
         - puddle --pool {local_name:?} status\n"
    )
}

fn conflict_body(domain: &str) -> String {
    format!(
        "{domain} matches multiple local copies of this pool on this device.\n\
         \n\
         Check `puddle pools` and `puddle domain list` to resolve the ambiguity.\n"
    )
}

fn build_entries(base: &Path, mounted: &[MountedPool]) -> (BTreeMap<String, TargetSpec>, Vec<RootEntryInfo>) {
    let mut specs = BTreeMap::<String, TargetSpec>::new();
    let mut info = BTreeMap::<String, RootEntryInfo>::new();
    // Case-insensitive collision guard for macOS Finder / APFS conventions.
    let mut claimed_lower = HashMap::<String, EndpointId>::new();

    for pool in mounted {
        if layout::validate(&pool.name).is_err() {
            continue;
        }
        let lower = pool.name.to_ascii_lowercase();
        if claimed_lower.contains_key(&lower) {
            continue;
        }
        claimed_lower.insert(lower, pool.pool_id);
        specs.insert(pool.name.clone(), TargetSpec::Link(pool.dir.clone()));
        info.insert(
            pool.name.clone(),
            RootEntryInfo {
                name: pool.name.clone(),
                kind: "pool".into(),
                target: Some(pool.dir.clone()),
                pool: Some(pool.name.clone()),
            },
        );
    }

    let local_pools = read_local_pools(base);
    for (domain, pool_id) in read_domains(base) {
        let lower = domain.to_ascii_lowercase();
        if let Some(&existing_pool) = claimed_lower.get(&lower) {
            // Either the pool is already exposed directly under this domain name,
            // or another local pool already owns this name.
            let _ = existing_pool;
            continue;
        }
        let matching_mounted: Vec<_> = mounted.iter().filter(|p| p.pool_id == pool_id).collect();
        match matching_mounted.as_slice() {
            [only] => {
                claimed_lower.insert(lower, pool_id);
                specs.insert(domain.clone(), TargetSpec::Link(only.dir.clone()));
                info.insert(
                    domain.clone(),
                    RootEntryInfo {
                        name: domain,
                        kind: "domain".into(),
                        target: Some(only.dir.clone()),
                        pool: Some(only.name.clone()),
                    },
                );
            }
            many if many.len() > 1 => {
                claimed_lower.insert(lower, pool_id);
                specs.insert(
                    domain.clone(),
                    TargetSpec::Notice { file_name: "Multiple copies.txt".into(), body: conflict_body(&domain) },
                );
                info.insert(
                    domain.clone(),
                    RootEntryInfo { name: domain, kind: "conflict".into(), target: None, pool: None },
                );
            }
            _ => {
                let matching_local: Vec<_> = local_pools.iter().filter(|(id, _)| *id == pool_id).collect();
                claimed_lower.insert(lower, pool_id);
                match matching_local.as_slice() {
                    [(_, local_name)] => {
                        specs.insert(
                            domain.clone(),
                            TargetSpec::Notice {
                                file_name: "Not mounted.txt".into(),
                                body: not_mounted_body(&domain, local_name),
                            },
                        );
                        info.insert(
                            domain.clone(),
                            RootEntryInfo {
                                name: domain,
                                kind: "not_mounted".into(),
                                target: None,
                                pool: Some(local_name.clone()),
                            },
                        );
                    }
                    many if many.len() > 1 => {
                        specs.insert(
                            domain.clone(),
                            TargetSpec::Notice { file_name: "Multiple copies.txt".into(), body: conflict_body(&domain) },
                        );
                        info.insert(
                            domain.clone(),
                            RootEntryInfo { name: domain, kind: "conflict".into(), target: None, pool: None },
                        );
                    }
                    _ => {
                        specs.insert(
                            domain.clone(),
                            TargetSpec::Notice { file_name: "Join this pool.txt".into(), body: not_joined_body(&domain) },
                        );
                        info.insert(
                            domain.clone(),
                            RootEntryInfo { name: domain, kind: "not_joined".into(), target: None, pool: None },
                        );
                    }
                }
            }
        }
    }

    (specs, info.into_values().collect())
}

/// Local preview of entries when the supervisor is not currently running.
pub fn offline_entries(base: &Path) -> Vec<RootEntryInfo> {
    build_entries(base, &[]).1
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum NodeKey {
    Link(PathBuf),
    NoticeDir(String, String),
    NoticeFile(String, String),
}

enum RootNode {
    Root,
    Link { target: PathBuf, secs: i64 },
    NoticeDir { file_id: u64, file_name: String, secs: i64 },
    NoticeFile { parent: u64, body: Bytes, secs: i64 },
}

struct TreeState {
    next_id: u64,
    root_secs: i64,
    by_key: HashMap<(String, NodeKey), u64>,
    nodes: HashMap<u64, RootNode>,
    children: BTreeMap<String, u64>,
    entries: Vec<RootEntryInfo>,
    digest: blake3::Hash,
}

impl TreeState {
    fn new(now: i64) -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(ROOT, RootNode::Root);
        Self {
            // FSKit reserves directory cookies 0, 1 (".") and 2 ("..").
            next_id: 16,
            root_secs: now,
            by_key: HashMap::new(),
            nodes,
            children: BTreeMap::new(),
            entries: Vec::new(),
            digest: blake3::hash(b"empty"),
        }
    }

    fn alloc(&mut self, name: &str, key: NodeKey) -> u64 {
        let map_key = (name.to_owned(), key);
        if let Some(&id) = self.by_key.get(&map_key) {
            return id;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.by_key.insert(map_key, id);
        id
    }
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

fn specs_digest(specs: &BTreeMap<String, TargetSpec>) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    for (name, spec) in specs {
        h.update(&(name.len() as u64).to_be_bytes());
        h.update(name.as_bytes());
        match spec {
            TargetSpec::Link(p) => {
                h.update(&[1]);
                let b = p.as_os_str().as_bytes();
                h.update(&(b.len() as u64).to_be_bytes());
                h.update(b);
            }
            TargetSpec::Notice { file_name, body } => {
                h.update(&[2]);
                h.update(&(file_name.len() as u64).to_be_bytes());
                h.update(file_name.as_bytes());
                h.update(&(body.len() as u64).to_be_bytes());
                h.update(body.as_bytes());
            }
        }
    }
    h.finalize()
}

pub struct RootFs {
    base: PathBuf,
    uid: u32,
    gid: u32,
    registry: Arc<RootRegistry>,
    state: Mutex<TreeState>,
    changes: watch::Sender<u64>,
}

impl RootFs {
    pub fn new(base: PathBuf, uid: u32, gid: u32, registry: Arc<RootRegistry>) -> Arc<Self> {
        let (changes, _) = watch::channel(0u64);
        let fs = Arc::new(Self {
            base,
            uid,
            gid,
            registry,
            state: Mutex::new(TreeState::new(now_secs())),
            changes,
        });
        fs.refresh();
        fs
    }

    pub fn base(&self) -> &Path {
        &self.base
    }

    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub fn refresh(&self) -> Vec<RootEntryInfo> {
        let mounted = self.registry.snapshot();
        let (specs, entries) = build_entries(&self.base, &mounted);
        let digest = specs_digest(&specs);
        let mut state = self.state.lock().unwrap();
        if state.digest == digest {
            return state.entries.clone();
        }
        let now = now_secs();
        let mut nodes = HashMap::new();
        nodes.insert(ROOT, RootNode::Root);
        let mut children = BTreeMap::new();
        for (name, spec) in specs {
            match spec {
                TargetSpec::Link(target) => {
                    let id = state.alloc(&name, NodeKey::Link(target.clone()));
                    let secs = match state.nodes.get(&id) {
                        Some(RootNode::Link { secs, .. }) => *secs,
                        _ => now,
                    };
                    nodes.insert(id, RootNode::Link { target, secs });
                    children.insert(name, id);
                }
                TargetSpec::Notice { file_name, body } => {
                    let dir_id = state.alloc(&name, NodeKey::NoticeDir(file_name.clone(), body.clone()));
                    let file_id = state.alloc(&name, NodeKey::NoticeFile(file_name.clone(), body.clone()));
                    let secs = match state.nodes.get(&dir_id) {
                        Some(RootNode::NoticeDir { secs, .. }) => *secs,
                        _ => now,
                    };
                    nodes.insert(
                        dir_id,
                        RootNode::NoticeDir { file_id, file_name, secs },
                    );
                    nodes.insert(
                        file_id,
                        RootNode::NoticeFile { parent: dir_id, body: Bytes::from(body), secs },
                    );
                    children.insert(name, dir_id);
                }
            }
        }
        // Keep key cache bounded to currently live entries so deleted entries never
        // recycle an old ID if recreated later, while preventing unbounded growth.
        if state.by_key.len() > 2048 {
            let live: std::collections::HashSet<u64> = nodes.keys().copied().collect();
            state.by_key.retain(|_, id| live.contains(id));
        }
        state.nodes = nodes;
        state.children = children;
        state.entries = entries.clone();
        state.root_secs = now;
        state.digest = digest;
        drop(state);
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        entries
    }

    fn attr_of(&self, state: &TreeState, id: u64, node: &RootNode) -> RootAttr {
        match node {
            RootNode::Root => {
                let subdirs = state
                    .children
                    .values()
                    .filter(|cid| matches!(state.nodes.get(cid), Some(RootNode::NoticeDir { .. })))
                    .count() as u32;
                RootAttr {
                    id: ROOT,
                    parent: ROOT,
                    kind: RootKind::Dir,
                    mode: 0o555,
                    uid: self.uid,
                    gid: self.gid,
                    size: 0,
                    nlink: 2 + subdirs,
                    secs: state.root_secs,
                }
            }
            RootNode::Link { target, secs, .. } => RootAttr {
                id,
                parent: ROOT,
                kind: RootKind::Link,
                mode: 0o777,
                uid: self.uid,
                gid: self.gid,
                size: target.as_os_str().as_bytes().len() as u64,
                nlink: 1,
                secs: *secs,
            },
            RootNode::NoticeDir { secs, .. } => RootAttr {
                id,
                parent: ROOT,
                kind: RootKind::Dir,
                mode: 0o555,
                uid: self.uid,
                gid: self.gid,
                size: 0,
                nlink: 2,
                secs: *secs,
            },
            RootNode::NoticeFile { parent, body, secs, .. } => RootAttr {
                id,
                parent: *parent,
                kind: RootKind::File,
                mode: 0o444,
                uid: self.uid,
                gid: self.gid,
                size: body.len() as u64,
                nlink: 1,
                secs: *secs,
            },
        }
    }

    pub fn getattr(&self, id: u64) -> Result<RootAttr, nfsstat3> {
        let state = self.state.lock().unwrap();
        let node = state.nodes.get(&id).ok_or(NFS3ERR_STALE)?;
        Ok(self.attr_of(&state, id, node))
    }

    pub fn lookup(&self, dir: u64, name: &str) -> Result<RootAttr, nfsstat3> {
        let state = self.state.lock().unwrap();
        let parent = state.nodes.get(&dir).ok_or(NFS3ERR_STALE)?;
        let child_id = match parent {
            RootNode::Root => {
                let nfc = layout::nfc(name);
                state.children.get(name).or_else(|| state.children.get(&nfc)).copied().ok_or(NFS3ERR_NOENT)?
            }
            RootNode::NoticeDir { file_id, file_name, .. } => {
                if name == file_name || layout::nfc(name) == *file_name {
                    *file_id
                } else {
                    return Err(NFS3ERR_NOENT);
                }
            }
            RootNode::Link { .. } | RootNode::NoticeFile { .. } => return Err(NFS3ERR_NOTDIR),
        };
        let node = state.nodes.get(&child_id).ok_or(NFS3ERR_NOENT)?;
        Ok(self.attr_of(&state, child_id, node))
    }

    pub fn list(&self, dir: u64) -> Result<Vec<(u64, String, RootAttr)>, nfsstat3> {
        let state = self.state.lock().unwrap();
        let parent = state.nodes.get(&dir).ok_or(NFS3ERR_STALE)?;
        let mut out = Vec::new();
        match parent {
            RootNode::Root => {
                for (name, &id) in &state.children {
                    if let Some(node) = state.nodes.get(&id) {
                        out.push((id, name.clone(), self.attr_of(&state, id, node)));
                    }
                }
            }
            RootNode::NoticeDir { file_id, file_name, .. } => {
                if let Some(node) = state.nodes.get(file_id) {
                    out.push((*file_id, file_name.clone(), self.attr_of(&state, *file_id, node)));
                }
            }
            RootNode::Link { .. } | RootNode::NoticeFile { .. } => return Err(NFS3ERR_NOTDIR),
        }
        out.sort_unstable_by_key(|(id, ..)| *id);
        Ok(out)
    }

    pub fn open(&self, id: u64) -> Result<(), nfsstat3> {
        let state = self.state.lock().unwrap();
        match state.nodes.get(&id).ok_or(NFS3ERR_STALE)? {
            RootNode::Root | RootNode::NoticeDir { .. } => Err(NFS3ERR_ISDIR),
            RootNode::Link { .. } => Err(NFS3ERR_INVAL),
            RootNode::NoticeFile { .. } => Ok(()),
        }
    }

    pub fn read(&self, id: u64, offset: u64, len: u32) -> Result<(RootAttr, Bytes), nfsstat3> {
        let state = self.state.lock().unwrap();
        let node = state.nodes.get(&id).ok_or(NFS3ERR_STALE)?;
        match node {
            RootNode::NoticeFile { body, .. } => {
                let start = (offset as usize).min(body.len());
                let end = start.saturating_add(len as usize).min(body.len());
                Ok((self.attr_of(&state, id, node), body.slice(start..end)))
            }
            RootNode::Root | RootNode::NoticeDir { .. } => Err(NFS3ERR_ISDIR),
            RootNode::Link { .. } => Err(NFS3ERR_INVAL),
        }
    }

    pub fn readlink(&self, id: u64) -> Result<(RootAttr, Vec<u8>), nfsstat3> {
        let state = self.state.lock().unwrap();
        let node = state.nodes.get(&id).ok_or(NFS3ERR_STALE)?;
        match node {
            RootNode::Link { target, .. } => {
                Ok((self.attr_of(&state, id, node), target.as_os_str().as_bytes().to_vec()))
            }
            _ => Err(NFS3ERR_INVAL),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("puddle-root-test-{tag}-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn root_config_round_trip_and_path_validation() -> Result<()> {
        let dir = temp_dir("cfg");
        let base = dir.join("home");
        let user = dir.join("user");
        fs::create_dir_all(&user)?;
        assert_eq!(load_config(&base)?, RootConfig::default());
        let custom = dir.join("shared");
        let validated = validate_path(&base, &user, &custom)?;
        assert_eq!(validated, custom.parent().unwrap().canonicalize()?.join("shared"));
        save_config(&base, &RootConfig { enabled: true, path: Some(validated.clone()) })?;
        assert_eq!(load_config(&base)?, RootConfig { enabled: true, path: Some(validated) });
        assert!(validate_path(&base, &user, &base.join("sub")).is_err());
        assert!(validate_path(&base, &user, &dir.join("nonexistent/../shared")).is_err());
        assert!(validate_path(&base, &user, &layout::mount_root(&user).join("Puddle")).is_err());
        assert!(validate_path(&base, &user, &layout::old_mount_root(&user)).is_err());
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn default_root_is_created_once_and_never_overrides_saved_cli_preferences() -> Result<()> {
        let dir = temp_dir("default");

        let fresh = dir.join("fresh");
        assert!(enable_default_if_unconfigured(&fresh)?);
        assert_eq!(load_config(&fresh)?, RootConfig { enabled: true, path: None });
        assert!(!enable_default_if_unconfigured(&fresh)?);

        let off = dir.join("off");
        save_config(&off, &RootConfig { enabled: false, path: None })?;
        assert!(!enable_default_if_unconfigured(&off)?);
        assert_eq!(load_config(&off)?, RootConfig { enabled: false, path: None });

        let on = dir.join("on");
        save_config(&on, &RootConfig { enabled: true, path: None })?;
        assert!(!enable_default_if_unconfigured(&on)?);
        assert_eq!(load_config(&on)?, RootConfig { enabled: true, path: None });

        let custom = dir.join("custom");
        let preferred = dir.join("custom-root");
        save_config(&custom, &RootConfig { enabled: true, path: Some(preferred.clone()) })?;
        assert!(!enable_default_if_unconfigured(&custom)?);
        assert_eq!(load_config(&custom)?, RootConfig { enabled: true, path: Some(preferred) });

        let damaged = dir.join("damaged");
        fs::create_dir_all(&damaged)?;
        let raw = b"not json";
        fs::write(damaged.join(CONFIG_FILE), raw)?;
        assert!(enable_default_if_unconfigured(&damaged).is_err());
        assert_eq!(fs::read(damaged.join(CONFIG_FILE))?, raw);

        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn root_tree_shows_pools_domains_and_transitions_cleanly_without_network() -> Result<()> {
        let dir = temp_dir("tree");
        let base = dir.join("home");
        fs::create_dir_all(&base)?;
        let pool_a = SecretKey::generate().public();
        let pool_b = SecretKey::generate().public();
        let admin = SecretKey::generate().public();
        let domains = serde_json::json!({
            "kmbr.io": { "pool": pool_a, "admin": admin },
            "photos.example.org": { "pool": pool_b, "admin": admin },
        });
        fs::write(base.join(DOMAINS_FILE), serde_json::to_vec(&domains)?)?;

        let reg = RootRegistry::new();
        let root = RootFs::new(base.clone(), 501, 20, reg.clone());
        let mut rx = root.changes();

        // Unknown names return ENOENT immediately.
        assert_eq!(root.lookup(ROOT, "stranger.example"), Err(NFS3ERR_NOENT));

        // Unjoined trusted domain appears as a read-only folder with Join this pool.txt.
        let kmbr_dir = root.lookup(ROOT, "kmbr.io").unwrap();
        assert!(kmbr_dir.id >= 16);
        assert_eq!(kmbr_dir.kind, RootKind::Dir);
        assert_eq!(kmbr_dir.mode, 0o555);
        let notice = root.lookup(kmbr_dir.id, "Join this pool.txt").unwrap();
        assert_eq!(notice.kind, RootKind::File);
        assert_eq!(notice.mode, 0o444);
        assert!(root.open(notice.id).is_ok());
        let (_, body) = root.read(notice.id, 0, 4096).unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("puddle enroll kmbr.io") && text.contains("No network request"));

        // Mounting pool_a under local name "family" exposes both "family" and "kmbr.io" as symlinks,
        // and allocates a fresh inode for "kmbr.io" so its type never mutates in place.
        let mount_path = dir.join("mnt/family");
        reg.set_mounted(
            base.join("pools/family"),
            MountedPool { name: "family".into(), pool_id: pool_a, dir: mount_path.clone() },
        );
        root.refresh();
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();

        // Old notice directory inode is now stale.
        assert_eq!(root.getattr(kmbr_dir.id), Err(NFS3ERR_STALE));
        let kmbr_link = root.lookup(ROOT, "kmbr.io").unwrap();
        assert_eq!(kmbr_link.kind, RootKind::Link);
        assert_ne!(kmbr_link.id, kmbr_dir.id);
        let (_, target) = root.readlink(kmbr_link.id).unwrap();
        assert_eq!(PathBuf::from(String::from_utf8(target).unwrap()), mount_path);

        let family_link = root.lookup(ROOT, "family").unwrap();
        assert_eq!(family_link.kind, RootKind::Link);
        assert_eq!(root.readlink(family_link.id).unwrap().1, mount_path.as_os_str().as_bytes());

        // Stable refresh keeps the same inode IDs and does not emit spurious change notifications.
        root.refresh();
        assert!(!rx.has_changed().unwrap());
        assert_eq!(root.lookup(ROOT, "kmbr.io").unwrap().id, kmbr_link.id);

        // Unmounting pool_a transitions kmbr.io back to a fresh notice dir and removes family.
        reg.clear_mounted(&base.join("pools/family"));
        root.refresh();
        assert!(rx.has_changed().unwrap());
        assert_eq!(root.lookup(ROOT, "family"), Err(NFS3ERR_NOENT));
        let kmbr_again = root.lookup(ROOT, "kmbr.io").unwrap();
        assert_eq!(kmbr_again.kind, RootKind::Dir);
        assert_ne!(kmbr_again.id, kmbr_link.id);

        fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
