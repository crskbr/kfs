// SPDX-License-Identifier: MPL-2.0
//! Pools made in the console: making one as ordered, telling the other devices, and joining.
//!
//! Every step can be cut off and done again. A pool appears under `pools/` in one rename, with
//! everything in it, and what is left to do is a file inside it: `welcome-<order>` while the
//! devices named in an order still have to be told, and `recovery.key` while the recovery code
//! is nowhere else.
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, bail, ensure};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use iroh::{EndpointAddr, EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{AcceptedPool, JoinKey, StoredLink};
use crate::{
    config::{Config, create_home, write_durable},
    KeyStore, crypto, layout,
    members::{Log, Role, View},
    node::now_ms,
    orders::{Action, DeviceSettings, Founding, Hex32, Order, SignedOrder, service_pool_id, verify},
};

/// The service passes on no more, and holds one per device and order.
pub const MAX_WELCOME: usize = 256 * 1024;
const MAX_WELCOME_PEERS: usize = 16;
pub(super) const WELCOME_SIG: &[u8] = b"puddle-welcome-v1";
const WELCOME_SEAL: &[u8] = b"puddle welcome v1";
pub(super) const BACKUP_INFO: &[u8] = b"puddle pool backup v1";
const DUE: &str = "welcome-";
const RECOVERY: &str = "recovery.key";
const BACKUP: &str = "backup.json";
/// How long the owner of a shared pool has to let in a device that accepted it.
const ACCEPTED_FOR_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const MAX_ACCEPTED: usize = 16;

/// One pool is prepared at a time, since they share a folder and the join key.
static PREPARING: Mutex<()> = Mutex::new(());

/// The welcome itself is at fault, so trying again changes nothing.
#[derive(Debug)]
pub struct Unusable;

impl std::fmt::Display for Unusable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("this welcome cannot be used") }
}

/// What a new member needs to find the pool and check that it belongs there.
#[derive(Serialize, Deserialize)]
pub(super) struct Welcome {
    pub version: u8,
    pub order: [u8; 32],
    pub to: EndpointId,
    pub pool: EndpointId,
    pub peers: Vec<EndpointAddr>,
    pub log: Vec<u8>,
}

/// Signed by the device that carried out the order, which is how the owner's approval
/// reaches this pool's ID: the order to make a pool cannot name it yet, and the service has
/// that order too.
#[derive(Serialize, Deserialize)]
pub(super) struct SignedWelcome {
    pub body: Vec<u8>,
    pub sig: Vec<u8>,
}

pub(super) fn welcome_context(order: &[u8; 32], from: &EndpointId, to: &EndpointId) -> Vec<u8> {
    [WELCOME_SEAL, order, from.as_bytes(), to.as_bytes()].concat()
}

/// Run by the pool that carried out the order. One sealed welcome for each device it names.
pub fn welcomes(key: &SecretKey, pool: EndpointId, log: &Log, order: &Hex32, peers: Vec<EndpointAddr>) -> Result<Vec<(EndpointId, String)>> {
    let view = log.view();
    let me = key.public();
    let order = log.admitting().into_iter().find(|o| o.id == *order).context("this pool has no such order")?;
    ensure!(order.executor == me, "another device carries out this order");
    let members = order.action.admits().context("not an order that adds devices")?;
    let log = log.introduction().encode();
    let mut out = Vec::new();
    for m in members.iter().filter(|m| m.device != me && view.role(&m.device).is_some()) {
        let welcome = Welcome { version: 1, order: order.id.0, to: m.device, pool,
            peers: peers.iter().take(MAX_WELCOME_PEERS).cloned().collect(), log: log.clone() };
        let body = postcard::to_stdvec(&welcome)?;
        let sig = key.sign(&[WELCOME_SIG, &body].concat()).to_bytes().to_vec();
        // The sender is not known before it is opened, so it goes first in the clear.
        let sealed = crypto::seal_to(&m.seal_key.0, &welcome_context(&order.id.0, &me, &m.device),
            &postcard::to_stdvec(&SignedWelcome { body, sig })?)?;
        let sealed = [me.as_bytes().as_slice(), &sealed].concat();
        ensure!(sealed.len() <= MAX_WELCOME, "this pool's list of devices is too long to send");
        out.push((m.device, BASE64URL_NOPAD.encode(&sealed)));
    }
    Ok(out)
}

/// Checks a welcome for the device with `join`. Everything in it is untrusted until the owner's
/// pinned passkeys and the signature of the device that they ordered vouch for it.
fn open_welcome(link: &StoredLink, join: &JoinKey, order_id: &Hex32, sealed: &str) -> Result<(Log, View, Vec<EndpointAddr>)> {
    ensure!(sealed.len() <= MAX_WELCOME.div_ceil(3) * 4, "the welcome is too large");
    let sealed = BASE64URL_NOPAD.decode(sealed.as_bytes()).context("the welcome is not base64url")?;
    let (from, sealed) = sealed.split_first_chunk::<32>().context("the welcome is too short")?;
    let from = EndpointId::from_bytes(from).context("the welcome names no device")?;
    let me = join.device().public();
    let plain = join.seal().open(&welcome_context(&order_id.0, &from, &me), sealed)?;
    let signed: SignedWelcome = postcard::from_bytes(&plain).context("damaged welcome")?;
    let sig: [u8; 64] = signed.sig.as_slice().try_into().ok().context("bad welcome signature")?;
    from.verify(&[WELCOME_SIG, &signed.body].concat(), &Signature::from_bytes(&sig)).ok().context("bad welcome signature")?;
    let w: Welcome = postcard::from_bytes(&signed.body).context("damaged welcome")?;
    ensure!(w.version == 1, "the welcome is from a newer puddle; update this one");
    ensure!(w.order == order_id.0 && w.to == me, "the welcome is for another device or order");
    ensure!(w.peers.len() <= MAX_WELCOME_PEERS, "the welcome names too many devices");

    let log = Log::decode(w.pool, &w.log)?;
    let view = log.view();
    let founding = &view.governed.as_ref().context("this pool was not made in the console")?.founding;
    let pinned = link.pinned.as_ref().context("this device knows no passkey of its owner yet")?;
    let shared = founding.create.order.org_id != pinned.org_id;
    ensure!(shared || founding.passkeys.iter().all(|key| pinned.passkeys.contains(key)),
        "the pool trusts a passkey that this device does not know; run `puddle down` and `puddle up`, and approve it again");
    let order = log.admitting().into_iter().find(|o| o.id == *order_id).context("the pool has no such order")?;
    // Without this, whoever has the order could make another pool from it and pass that off as this one.
    ensure!(order.executor == from, "the welcome is not from the device that was to send it");
    let member = view.members.get(&me).context("this device is not in that pool")?;
    ensure!(member.device.seal == join.seal().public(), "the pool has another key for this device");
    ensure!(names(order, me), "the order does not name this device");
    // What the owner approved is what it must be: a backup server gets no key, also not later.
    let backup = matches!(order.action, Action::AddBackups { .. });
    ensure!(member.role == if backup { Role::Storage } else { Role::Admin }, "the pool has another role for this device than the order");
    if shared {
        ensure!(!backup, "a backup server can only join a pool of its own organization");
        // Its passkeys are strangers here. What vouches for them is the pool's ID, which the
        // owner of this device signed for.
        let id = service_pool_id(&w.pool);
        let accepted = link.accepted.iter().find(|a| a.pool_id == id && a.is_kept(now_ms()) && order.issued_ms <= a.until_ms)
            .context("the pool belongs to somebody else, and the owner of this device has not accepted it")?;
        ensure!(view.governed.as_ref().is_some_and(|g| g.settings.get(&me) == Some(&accepted.settings)),
            "the pool has other settings for this device than its owner accepted");
    }
    let peers = w.peers.into_iter().filter(|p| view.members.contains_key(&p.id)).collect();
    Ok((log, view, peers))
}

fn names(order: &Order, device: EndpointId) -> bool {
    order.action.admits().is_some_and(|members| members.iter().any(|m| m.device == device))
}

/// Remembers that the owner lets this device join a pool of another organization. Nothing
/// happens until that pool's owner adds it.
pub(super) fn accept_with(link: &mut StoredLink, signed: &SignedOrder) -> Result<()> {
    let me = link.join_key.as_ref().context("no join key")?.device().public();
    let pinned = link.pinned.as_ref().context("this device knows no passkey of its owner yet")?;
    let (order, now) = (&signed.order, now_ms());
    order.check_accept_scope(&me, now)?;
    let key = pinned.passkeys.iter().find(|k| k.credential_id == signed.assertion.credential_id)
        .context("the order is signed by a passkey this device does not know")?;
    verify(order, &signed.assertion, key)?;
    let Action::AcceptPool { settings } = &order.action else { bail!("not an accept order") };
    link.accepted.retain(|a| a.pool_id != order.pool_id && a.is_kept(now));
    ensure!(link.accepted.len() < MAX_ACCEPTED, "too many shared pools are waiting for their owners");
    link.accepted.push(AcceptedPool { pool_id: order.pool_id.clone(), settings: settings.clone(), until_ms: order.issued_ms.min(now) + ACCEPTED_FOR_MS });
    Ok(())
}

/// Only the owner of this device gives orders to it. Another organization's passkeys can add it to
/// a pool of theirs and remove it there, which is up to the other members, and nothing else.
pub(super) fn check_owner(link: &StoredLink, order: &Order) -> Result<()> {
    ensure!(link.pinned.as_ref().is_none_or(|p| p.org_id == order.org_id), "the order is from another organization");
    Ok(())
}

/// Accepting a pool is good for joining it once. Left or removed later, it needs another.
pub(super) fn forget_joined(base: &Path, link: &mut StoredLink) -> Result<bool> {
    let mut left = Vec::new();
    for pool in &link.accepted {
        if pool.is_kept(now_ms()) && !is_here(base, &pool.pool_id)? { left.push(pool.clone()) }
    }
    let changed = left.len() != link.accepted.len();
    link.accepted = left;
    Ok(changed)
}

#[cfg(feature = "cli")]
pub fn accept(base: &Path, signed: &SignedOrder) -> Result<()> {
    let _one = PREPARING.lock().unwrap();
    ensure!(!is_here(base, &signed.order.pool_id)?, "this device is already in that pool");
    super::change_link(base, |link| accept_with(link, signed))
}

/// Joins the pool a welcome is for. Also fine if that was done before.
pub fn join(base: &Path, order_id: &Hex32, sealed: &str) -> Result<()> {
    let _one = PREPARING.lock().unwrap();
    let link = super::load(base)?.filter(StoredLink::is_active).context("this device is not linked")?;
    join_with(base, &link, order_id, sealed, None)?;
    super::settle_join_key(base)
}

pub(super) fn join_with(base: &Path, link: &StoredLink, order_id: &Hex32, sealed: &str,
    store: Option<Arc<dyn KeyStore>>) -> Result<()>
{
    let join = link.join_key.as_ref().context("no join key")?;
    // Stopped after joining, before the service heard of it.
    if own_pool(base, |_, log| log.admitting().iter().any(|o| o.id == *order_id))?.is_some() { return Ok(()) }
    ensure!(link.pinned.is_some(), "this device knows no passkey of its owner yet");
    let (mut log, view, peers) = open_welcome(link, join, order_id, sealed).context(Unusable)?;
    ensure!(own_pool(base, |cfg, _| cfg.pool == view.pool)?.is_none(), "this device is already in that pool");
    ensure!(store.is_none() || view.role(&join.device().public()) != Some(Role::Storage), Unusable);
    let governed = view.governed.as_ref().expect("checked");
    let settings = governed.settings.get(&join.device().public()).context("the pool has no settings for this device")?;
    let name = founded_name(&governed.founding)?;
    let mut cfg = Config::with_keys(view.pool, name, crate::device_name(link.name.clone())?, &join.device(), &join.seal());
    cfg.peers = peers;
    log.name_self(&cfg.key(), cfg.as_device(), now_ms())?;
    let home = publish(base, link, cfg, &log, settings, store, |_| Ok(()))?;
    tracing::info!(target: "puddle", "joined the pool in {}", home.display());
    Ok(())
}

fn founded_name(founding: &Founding) -> Result<String> {
    let Action::CreatePool { name, .. } = &founding.create.order.action else { bail!("not a create order") };
    layout::validate(name)?;
    Ok(name.clone())
}

/// Makes the pool that was ordered, or finds it if that was done before.
pub fn make(base: &Path, create: SignedOrder) -> Result<PathBuf> {
    let _one = PREPARING.lock().unwrap();
    let link = super::load(base)?.filter(StoredLink::is_active).context("this device is not linked")?;
    let home = make_with(base, &link, create, None)?;
    super::settle_join_key(base)?;
    Ok(home)
}

pub(super) fn make_with(base: &Path, link: &StoredLink, create: SignedOrder, store: Option<Arc<dyn KeyStore>>) -> Result<PathBuf> {
    if let Some(home) = own_pool(base, |_, log| log.view().governed.is_some_and(|g| g.founding.create.order == create.order))? {
        return Ok(home);
    }
    let join = link.join_key.clone().context("no join key")?;
    let pinned = link.pinned.as_ref().context("this device knows no passkey of its owner yet")?;
    let me = join.device().public();
    create.order.check_create_scope(&me, now_ms())?;
    let (order_id, founding) = (create.order.id, Founding { passkeys: pinned.passkeys.clone(), create });
    let name = founded_name(&founding)?;
    let Action::CreatePool { members, .. } = &founding.create.order.action else { bail!("not a create order") };
    let settings = members.iter().find(|m| m.device == me).context("the order does not name this device")?.settings.clone();
    let root = SecretKey::generate();
    let cfg = Config::with_keys(root.public(), name, crate::device_name(link.name.clone())?, &join.device(), &join.seal());
    let (mut log, _) = Log::found(&root, &cfg.as_device(), founding, now_ms())?;
    log.name_self(&cfg.key(), cfg.as_device(), now_ms())?;
    publish(base, link, cfg, &log, &settings, store, |dir| {
        write_durable(&dir.join(RECOVERY), Zeroizing::new(crypto::recovery_encode(&root.to_bytes())).as_bytes())?;
        mark_due(dir, &order_id)
    })
}

fn own_pool(base: &Path, want: impl Fn(&crate::config::Metadata, &Log) -> bool) -> Result<Option<PathBuf>> {
    for home in layout::private_homes(base)? {
        let Ok(cfg) = crate::config::metadata(&home) else { continue };
        let Ok(log) = fs::read(home.join("members.bin")).map_err(Into::into).and_then(|b| Log::decode(cfg.pool, &b)) else { continue };
        if want(&cfg, &log) { return Ok(Some(home)) }
    }
    Ok(None)
}

/// Check stopped pools too, without reading device secrets or contacting the console.
pub fn check_sign_out(base: &Path) -> Result<()> {
    for home in layout::private_homes(base)? {
        let cfg = crate::config::metadata(&home)?;
        let log = Log::decode(cfg.pool, &fs::read(home.join("members.bin"))?)?;
        anyhow::ensure!(!log.view().is_governed(), "Leave all console-managed pools before signing out.");
    }
    Ok(())
}

/// Whether this device has the pool, running or not.
pub fn is_here(base: &Path, pool_id: &str) -> Result<bool> {
    Ok(own_pool(base, |cfg, _| service_pool_id(&cfg.pool) == pool_id)?.is_some())
}

/// Fills a folder nobody looks at, and moves it into place. Cut off before that, the next
/// attempt starts over: nothing in it was used. The pool does not appear if this device was
/// signed out meanwhile.
fn publish(base: &Path, link: &StoredLink, mut cfg: Config, log: &Log, settings: &DeviceSettings, store: Option<Arc<dyn KeyStore>>, more: impl FnOnce(&Path) -> Result<()>) -> Result<PathBuf> {
    let pools = base.join("pools");
    create_home(&std::path::absolute(&pools)?)?;
    let staged = base.join("making-pool");
    if staged.try_exists()? { fs::remove_dir_all(&staged)?; }
    let wanted = cfg.name.clone();
    let taken: Vec<String> = layout::private_homes(base)?.iter()
        .filter_map(|h| Some(layout::nfc(&crate::config::metadata(h).ok()?.name).to_lowercase())).collect();
    let free = |name: &str| Ok::<_, anyhow::Error>(!taken.contains(&layout::nfc(name).to_lowercase()) && !pools.join(name).try_exists()?);
    let mut n = 1;
    while !free(&cfg.name)? {
        n += 1;
        ensure!(n < 100, "too many pools named {wanted:?}");
        let tail = format!(" {n}");
        cfg.name = format!("{}{tail}", wanted[..wanted.floor_char_boundary(64 - tail.len())].trim_end());
    }
    create_home(&std::path::absolute(&staged)?)?;
    let phone = store.is_some();
    // A join key belongs to one pool. Retry with the same Keychain slot even if
    // the app stopped after saving the keys and before publishing config.json.
    let cfg = if let Some(store) = store { cfg.with_console_store(store) } else { cfg };
    crate::settings::apply(&staged, settings, phone)?;
    more(&staged)?;
    cfg.init_locked(&staged, log)?;
    let home = pools.join(&cfg.name);
    // `puddle down` checks for pools and removes the link under this lock. Holding it from
    // here until the pool is in place means one of the two sees what the other did. A phone
    // keeps its link in the Keychain.
    let _signed_in = if phone { None } else {
        let dir = super::lock_home(base)?;
        let now = super::load_unlocked(base)?;
        ensure!(now.is_some_and(|now| now.is_active() && now.url == link.url && now.machine_id == link.machine_id),
            "this device was signed out meanwhile");
        Some(dir)
    };
    fs::rename(&staged, &home)?;
    File::open(&pools)?.sync_all()?;
    File::open(base)?.sync_all()?;
    Ok(home)
}

/// The devices this order names still have to be told.
pub fn mark_due(home: &Path, order: &Hex32) -> Result<()> {
    write_durable(&home.join(format!("{DUE}{}", HEXLOWER.encode(&order.0))), b"")
}

pub fn due(home: &Path) -> Vec<Hex32> {
    let Ok(list) = fs::read_dir(home) else { return vec![] };
    list.flatten().filter_map(|e| {
        let id = HEXLOWER.decode(e.file_name().to_str()?.strip_prefix(DUE)?.as_bytes()).ok()?;
        Some(Hex32(id.try_into().ok()?))
    }).collect()
}

pub fn told(home: &Path, order: &Hex32) -> Result<()> {
    Ok(fs::remove_file(home.join(format!("{DUE}{}", HEXLOWER.encode(&order.0))))?)
}

// ---- the recovery code ----

/// The recovery code of a pool that was made here, while no other place has it.
pub fn unsaved_code(home: &Path) -> Result<Option<Zeroizing<String>>> {
    match fs::read_to_string(home.join(RECOVERY)) {
        Ok(code) => Ok(Some(Zeroizing::new(code))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("reading the recovery code"),
    }
}

/// Once the code is somewhere else. This device then no longer has more power than the others.
pub fn forget_code(home: &Path) -> Result<()> {
    for name in [RECOVERY, BACKUP] {
        match fs::remove_file(home.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    Ok(File::open(home)?.sync_all()?)
}

/// The recovery code sealed for one passkey of the owner. Only a browser that this passkey
/// unlocks can open it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupItem {
    pub credential_id: String,
    pub sealed: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    pub items: Vec<BackupItem>,
}

/// What to upload for this pool, or none if nothing is left to do or no passkey can open a
/// backup. It is saved before it is sent, since sealing again gives something else.
pub fn backup(home: &Path) -> Result<Option<(String, Backup)>> {
    let Some(code) = unsaved_code(home)? else { return Ok(None) };
    let cfg = crate::config::metadata(home)?;
    let pool_id = service_pool_id(&cfg.pool);
    match fs::read(home.join(BACKUP)) {
        Ok(saved) => return Ok(Some((pool_id, serde_json::from_slice(&saved).context("damaged backup")?))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let view = Log::decode(cfg.pool, &fs::read(home.join("members.bin"))?)?.view();
    let founding = &view.governed.as_ref().context("this pool was not made in the console")?.founding;
    let plain = Zeroizing::new(serde_json::to_vec(&serde_json::json!({
        "version": 1, "pool": cfg.pool.to_string(), "name": founded_name(founding)?, "code": code.as_str() }))?);
    let items = founding.passkeys.iter().filter_map(|key| Some((key, key.backup_key.as_ref()?))).map(|(key, to)| {
        Ok(BackupItem { credential_id: key.credential_id.clone(), sealed: seal_backup(to, &pool_id, &key.credential_id, &plain)? })
    }).collect::<Result<Vec<_>>>()?;
    if items.is_empty() { return Ok(None) }
    let backup = Backup { items };
    write_durable(&home.join(BACKUP), &serde_json::to_vec(&backup)?)?;
    Ok(Some((pool_id, backup)))
}

fn seal_backup(to: &str, pool_id: &str, credential_id: &str, plain: &[u8]) -> Result<String> {
    let to = BASE64URL_NOPAD.decode(to.as_bytes()).context("bad backup key")?;
    let sealed = crypto::seal_to_p256(&to, BACKUP_INFO, plain, &[pool_id.as_bytes(), credential_id.as_bytes()].concat())?;
    Ok(BASE64URL_NOPAD.encode(&sealed))
}
