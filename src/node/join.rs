// SPDX-License-Identifier: MPL-2.0
//! Letting devices in. This is the only protocol open to devices that are not members.
//! A device sends its signed request to join, any member checks the invite and answers
//! with the member list. The recovery code lets a device in without an invite.
use std::sync::{OnceLock, Weak};

use iroh::{
    Signature,
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::sync::Semaphore;

use super::*;
use crate::members::Device;
use crate::{
    config::Invite,
    members::SignedOp,
};

/// Requests come from strangers, so they stay small.
const MAX_REQUEST: usize = 1 << 20;
const TIMEOUT: Duration = Duration::from_secs(20);
/// Strangers being answered at once.
const AT_ONCE: usize = 8;

#[derive(Serialize, Deserialize)]
enum Request {
    Join(SignedOp),
    /// Sent twice: first without operations, to get the member list, then with those
    /// that add the device.
    Recover { proof: Vec<u8>, ops: Vec<SignedOp> },
    /// Am I still a member? A removed device is cut off from everything else, so this
    /// is how it finds out.
    Standing,
    /// Ask the issuing admin for the current permission, then sign its exact hash.
    Enroll { user: EndpointId, device: Device, grant: Option<[u8; 32]>, proof: Vec<u8> },
}

/// Not an answer: another member has to give one.
const NOT_A_MEMBER: &str = "this device is not a member itself";
const REMOVED: &str = "this device was removed from the pool";

/// The encoded member list, or why not.
type Reply = Result<Vec<u8>, String>;

fn recovery_message(pool: &EndpointId, device: &EndpointId) -> Vec<u8> {
    [b"kfs-recover-v2".as_slice(), pool.as_bytes(), device.as_bytes()].concat()
}

#[derive(Debug, Clone)]
pub struct Joins {
    core: Arc<OnceLock<Weak<Core>>>,
    slots: Arc<Semaphore>,
}

impl Default for Joins {
    fn default() -> Self {
        Self { core: Default::default(), slots: Arc::new(Semaphore::new(AT_ONCE)) }
    }
}

impl std::fmt::Debug for Core {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Core({:?})", self.name)
    }
}

impl Joins {
    pub fn serve(&self, core: &Arc<Core>) {
        self.core.set(Arc::downgrade(core)).ok();
    }

    async fn answer(&self, conn: &Connection) -> Result<()> {
        let core = self.core.get().and_then(Weak::upgrade).context("not ready")?;
        core.tasks.until_stop(Self::respond(&core, conn)).await.context("stopping")?
    }

    async fn respond(core: &Core, conn: &Connection) -> Result<()> {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let request: Request = postcard::from_bytes(&recv.read_to_end(MAX_REQUEST).await?)?;
        let reply: Reply = core.let_in(conn.remote_id(), request).map_err(|e| format!("{e:#}"));
        send.write_all(&postcard::to_stdvec(&reply)?).await?;
        send.finish()?;
        // Wait until the other side has read the reply and hangs up.
        conn.closed().await;
        Ok(())
    }
}

impl ProtocolHandler for Joins {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let Ok(_slot) = self.slots.try_acquire() else {
            conn.close(1u32.into(), b"busy");
            return Ok(());
        };
        match tokio::time::timeout(TIMEOUT, self.answer(&conn)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!("join request: {e:#}"),
            Err(_) => conn.close(1u32.into(), b"timed out"),
        }
        Ok(())
    }
}

impl Core {
    // A capped log may lose the tail of an author's history, including a disable.
    // Only the issuing admin needs this extra local check. Missing state fails closed.
    pub(super) fn enabled_grants(&self) -> Result<BTreeMap<EndpointId, [u8; 32]>> {
        let path = self.set.home.join("enrollments.bin");
        if !path.try_exists()? { return Ok(BTreeMap::new()) }
        postcard::from_bytes(&std::fs::read(path)?).context("cannot read local enrollment permissions")
    }

    fn let_in(&self, from: EndpointId, request: Request) -> Result<Vec<u8>> {
        ensure!(self.role().is_some() && !self.leaving.load(Ordering::Relaxed), "{NOT_A_MEMBER}");
        // It may have been let in before and not have heard.
        if self.gate.allows(&from) {
            return Ok(self.members.read().unwrap().log.encode());
        }
        ensure!(!self.members.read().unwrap().view.removed.contains(&from), REMOVED);
        match request {
            Request::Enroll { user, device, grant, proof } => {
                let admin = self.ep.id();
                ensure!(from == device.id, "wrong device");
                crate::members::check_device(&device)?;
                check_enrollment(self.pool, admin, user, &device, grant, &proof)?;
                let permission = || self.members.read().unwrap().view.enrollment(admin, user);
                let (current, _) = permission().context("enrollment is not enabled here for this identity")?;
                ensure!(self.enabled_grants()?.get(&user) == Some(&current), "enrollment disabled");
                let Some(grant) = grant else { return Ok(current.to_vec()) };
                ensure!(current == grant, "enrollment permission changed");
                self.change_members(|log, ring| {
                    let view = log.view();
                    let (current, role) = view.enrollment(admin, user).context("enrollment disabled")?;
                    ensure!(current == grant && !view.removed.contains(&from)
                        && self.enabled_grants()?.get(&user) == Some(&grant), "enrollment permission changed");
                    log.add(&self.key, device, role, now_ms())?;
                    log.grant(&self.key, from, ring, now_ms())
                })?;
            }
            Request::Standing => anyhow::bail!("this device is not a member"),
            Request::Join(op) => {
                self.members.read().unwrap().view.check_join(&op, &from, now_ms())?;
                self.change_members(|log, ring| {
                    log.merge(vec![op]);
                    let view = log.view();
                    let role = view.role(&from).context("the request was not accepted")?;
                    let have = view.epoch().is_some_and(|(_, id)| ring.contains_key(&id));
                    if role.trusted() && have && !view.needs_rotation() && !view.withheld(&from, now_ms()) {
                        log.grant(&self.key, from, ring, now_ms())?;
                    }
                    Ok(())
                })?;
                tracing::info!(device = %from.fmt_short(), "let a device join");
            }
            Request::Recover { proof, ops } => {
                let sig: [u8; 64] = proof.as_slice().try_into().ok().context("bad recovery proof")?;
                self.pool
                    .verify(&recovery_message(&self.pool, &from), &Signature::from_bytes(&sig))
                    .ok()
                    .context("that recovery code does not belong to this pool")?;
                if !ops.is_empty() {
                    self.change_members(|log, _| {
                        log.merge(ops);
                        log.view().role(&from).context("the device was not added").map(drop)
                    })?;
                    tracing::info!(device = %from.fmt_short(), "a device joined with the recovery code");
                }
            }
        }
        Ok(self.members.read().unwrap().log.encode())
    }

    /// Nobody can be reached. Find out whether that is because this device was removed.
    pub(super) async fn check_standing(&self, members: &[EndpointId]) {
        for id in members.iter().take(4) {
            if let Ok(Err(reason)) = ask(&self.ep, &self.pool, (*id).into(), &Request::Standing).await
                && reason == REMOVED
            {
                tracing::info!("{reason}");
                // Changes made here would go nowhere. What is here stays readable.
                let _writer = self.member_writer.lock().unwrap();
                self.members.write().unwrap().role = None;
                *self.waiting.write().unwrap() = Some(reason);
                return;
            }
        }
    }

    /// Ask the members named in the invite until one lets this device in.
    pub(super) async fn join_loop(self: Arc<Self>, mut cfg: Config, invite: Invite) {
        let mut wait = Duration::from_secs(1);
        while self.role().is_none() {
            match self.join_once(&cfg, &invite).await {
                Ok(()) => break,
                Err(e) => {
                    tracing::debug!("joining: {e:#}");
                    *self.waiting.write().unwrap() = Some(format!("{e:#}"));
                }
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_secs(15));
        }
        drop(invite);
        tracing::info!("joined {:?}", self.name);
        // Only the config is needed while retrying. The pool task group
        // cancels the sleep on stop, after any synchronous save has finished.
        let home = self.set.home.clone();
        drop(self);
        while let Err(e) = cfg.finish_join(&home) {
            tracing::warn!("saving the pool: {e:#}");
            tokio::time::sleep(Duration::from_secs(15)).await;
        }
    }

    async fn join_once(&self, cfg: &Config, invite: &Invite) -> Result<()> {
        // Always the same request, so that a lost answer does no harm.
        let op = {
            let own = self.members.read().unwrap().log.ops();
            match own.into_iter().next() {
                Some(op) => op,
                None => self.change_members(|log, _| log.join(&self.key, &invite.seed, cfg.as_device(), now_ms()))?,
            }
        };
        let mut refused = None;
        for peer in &cfg.peers {
            match ask(&self.ep, &self.pool, peer.clone(), &Request::Join(op.clone())).await {
                Ok(Ok(bytes)) => {
                    let theirs = Log::decode(self.pool, &bytes)?;
                    let me = self.ep.id();
                    let role = theirs.view().role(&me).context("the member list does not include this device")?;
                    // The invite text is untrusted. Check its signed role as well.
                    ensure!(!cfg.external_keys() || !self.set.transient || role != Role::Storage,
                        "a phone cannot join as storage");
                    return self.change_members(|log, _| {
                        log.merge(theirs.ops());
                        Ok(())
                    });
                }
                Ok(Err(reason)) if reason == NOT_A_MEMBER => tracing::debug!(peer = %peer.id.fmt_short(), "{reason}"),
                Ok(Err(reason)) => refused = Some(reason),
                Err(e) => tracing::debug!(peer = %peer.id.fmt_short(), "asking to join: {e:#}"),
            }
        }
        match refused {
            Some(reason) => anyhow::bail!("could not join: {reason}"),
            None => anyhow::bail!("waiting for another device of the pool to come online"),
        }
    }
}

async fn ask(ep: &Endpoint, pool: &EndpointId, to: EndpointAddr, request: &Request) -> Result<Reply> {
    let talk = async {
        let conn = ep.connect(to, &alpn(pool, "join")).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&postcard::to_stdvec(request)?).await?;
        send.finish()?;
        let reply = postcard::from_bytes(&recv.read_to_end(MAX_BUCKET as usize).await?)?;
        conn.close(0u32.into(), b"done");
        anyhow::Ok(reply)
    };
    tokio::time::timeout(TIMEOUT, talk).await?
}

fn enrollment_message(pool: EndpointId, admin: EndpointId, device: &Device, grant: Option<[u8; 32]>) -> Result<Vec<u8>> {
    Ok(postcard::to_stdvec(&("kfs-device-enrollment-v1", pool, admin, device, grant))?)
}

fn check_enrollment(pool: EndpointId, admin: EndpointId, user: EndpointId, device: &Device,
                    grant: Option<[u8; 32]>, proof: &[u8]) -> Result<()> {
    let bytes: [u8; 64] = proof.try_into().ok().context("bad enrollment signature")?;
    user.verify(&enrollment_message(pool, admin, device, grant)?, &Signature::from_bytes(&bytes))
        .map_err(|_| anyhow::anyhow!("bad enrollment signature"))
}

/// Add this device to a pool with the recovery code. One member must be online.
pub async fn recover(cfg: &Config, home: &std::path::Path, root: &SecretKey, relay: RelayMode, discovery: Discovery) -> Result<()> {
    let pool = root.public();
    ensure!(pool == cfg.pool, "that recovery code belongs to another pool");
    let key = cfg.key();
    let ep = endpoint(&key, &MemoryLookup::new(), relay, discovery)?.bind().await.map_err(|e| anyhow::anyhow!("binding: {e}"))?;
    let result = async {
        let proof = root.sign(&recovery_message(&pool, &key.public())).to_bytes().to_vec();
        let mut last = anyhow::anyhow!("the address names no devices");
        for peer in &cfg.peers {
            let request = |ops| Request::Recover { proof: proof.clone(), ops };
            let first = ask(&ep, &pool, peer.clone(), &request(vec![])).await;
            let bytes = match first.and_then(|r| r.map_err(anyhow::Error::msg)) {
                Ok(b) => b,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let mut log = Log::decode(pool, &bytes)?;
            let ring = root_ring(&log.view(), root);
            let known = log.ops().len();
            let device: Device = cfg.as_device();
            log.add(root, device.clone(), Role::Admin, now_ms())?;
            log.grant(root, device.id, &ring, now_ms())?;
            let ops = log.ops();
            ensure!(ops.len() == known + 2, "could not add this device");
            // The other side has the rest already; send only what is by the root.
            let mine = log.by(&pool);
            ask(&ep, &pool, peer.clone(), &request(mine)).await?.map_err(anyhow::Error::msg)?;
            return cfg.init(home, &log);
        }
        Err(last.context("no device of the pool answered; at least one must be online"))
    }
    .await;
    ep.close().await;
    result
}

/// The pool's keys, opened with the recovery code.
pub(super) fn root_ring(view: &View, root: &SecretKey) -> Ring {
    view.unlock(&root.public(), &crate::members::root_seal(root))
}

fn pending_config(path: &std::path::Path) -> Result<(EndpointId, Config)> {
    let bytes = zeroize::Zeroizing::new(std::fs::read(path).context("no readable pending enrollment here")?);
    serde_json::from_slice(&bytes).context("damaged pending enrollment")
}

/// A lost reply may mean this device was already admitted. Give the caller
/// its exact ID so an admin can check membership before discarding the keys.
#[cfg(feature = "cli")]
pub fn pending_enrollment(home: &std::path::Path, cancel: Option<EndpointId>) -> Result<(String, EndpointId)> {
    let _lock = crate::leave::try_lock(home)?.context("this pool home is already in use")?;
    ensure!(!home.join("config.json").try_exists()? && !crate::leave::is_leaving(home),
        "this pool home is already in use");
    let pending = home.join("pending-enrollment.json");
    let (_, cfg) = pending_config(&pending)?;
    let device = cfg.key().public();
    if let Some(id) = cancel {
        ensure!(id == device, "the pending device ID does not match");
        std::fs::remove_file(pending)?;
        std::fs::File::open(home)?.sync_all()?;
    }
    Ok((cfg.name, device))
}

/// Enroll through the issuer of a public address. Never send the user's public ID
/// and device label to incidental peers listed after that issuer.
#[cfg(feature = "cli")]
pub async fn enroll(home: &std::path::Path, identity: &crate::identity::Identity, cfg: Config,
                    relay: RelayMode, discovery: Discovery) -> Result<Role> {
    enroll_with(home, identity, cfg, relay, discovery, None).await
}

pub(crate) async fn enroll_with(home: &std::path::Path, identity: &crate::identity::Identity, mut cfg: Config,
    relay: RelayMode, discovery: Discovery, store: Option<Arc<dyn crate::KeyStore>>) -> Result<Role> {
    use crate::config::create_home;
    use zeroize::Zeroizing;

    create_home(&std::path::absolute(home)?)?;
    let _lock = crate::leave::try_lock(home)?.context("this pool home is already in use")?;
    ensure!(!home.join("config.json").try_exists()? && !crate::leave::is_leaving(home),
        "this pool home is already in use");
    let peer = cfg.peers.first().context("the address names no devices")?.clone();
    let pending = home.join("pending-enrollment.json");
    let user = identity.id();
    // Keep the same keys across lost replies. The supervisor ignores this file.
    let staging = home.join("enrolling");
    let staged = staging.join("config.json");
    let owner = staging.join("owner");
    ensure!(!staging.is_symlink(), "invalid enrollment directory");
    ensure!(!cfg.external_keys(), "supply the device store separately");
    let previous = if let Some(store) = store.clone() {
        ensure!(!pending.try_exists()?, "unexpected desktop enrollment");
        if staged.try_exists()? {
            let (id, admin): (EndpointId, EndpointId) = serde_json::from_slice(&std::fs::read(&owner)?)?;
            ensure!(admin == peer.id, "retry with the original admin");
            Some((id, Config::load_with(&staging, Some(store))?))
        } else {
            cfg = cfg.with_store(Some(store));
            None
        }
    } else {
        ensure!(!staged.try_exists()?, "pending enrollment needs its device key store");
        pending.try_exists()?.then(|| pending_config(&pending)).transpose()?
    };
    if let Some((id, saved)) = previous {
        ensure!(id == user && saved.pool == cfg.pool && saved.name == cfg.name && saved.joining.is_none(),
            "another enrollment is pending here, retry with its original identity and address");
        let peers = cfg.peers;
        cfg = saved;
        cfg.peers = peers;
    }
    let key = cfg.key();
    let device = cfg.as_device();
    crate::members::check_device(&device)?;
    let ep = endpoint(&key, &MemoryLookup::new(), relay, discovery)?.bind().await.map_err(|e| anyhow::anyhow!("binding: {e}"))?;
    let result = async {
        let request = |grant| -> Result<Request> {
            let message = enrollment_message(cfg.pool, peer.id, &device, grant)?;
            let proof = identity.signing_key().sign(&message).to_bytes().to_vec();
            Ok(Request::Enroll { user, device: device.clone(), grant, proof })
        };
        let first = ask(&ep, &cfg.pool, peer.clone(), &request(None)?).await?.map_err(anyhow::Error::msg)?;
        // An already admitted device gets the log immediately on retry.
        let bytes = if let Ok(grant) = <[u8; 32]>::try_from(first.as_slice()) {
            if store.is_some() {
                // Keep the same Keychain reference when publishing the final config.
                create_home(&staging)?;
                write_durable(&owner, &serde_json::to_vec(&(user, peer.id))?)?;
                cfg.save(&staging)?;
            } else {
                let bytes = Zeroizing::new(serde_json::to_vec(&(user, &cfg))?);
                write_durable(&pending, &bytes)?;
            }
            ask(&ep, &cfg.pool, peer.clone(), &request(Some(grant))?).await?.map_err(anyhow::Error::msg)?
        } else {
            first
        };
        let log = Log::decode(cfg.pool, &bytes)?;
        let view = log.view();
        let me = view.members.get(&device.id).context("device was not admitted")?;
        ensure!(me.device == device && me.role.trusted(), "wrong device or role in enrollment");
        let ring = view.unlock(&device.id, &cfg.seal());
        ensure!(view.epoch().is_some_and(|(_, id)| ring.contains_key(&id)), "current pool key unavailable");
        cfg.init_locked(home, &log)?;
        if store.is_some() {
            std::fs::remove_file(staged)?;
            std::fs::remove_file(owner)?;
            std::fs::File::open(&staging)?.sync_all()?;
            let _ = std::fs::remove_dir(staging);
        } else {
            std::fs::remove_file(&pending).context("enrolled, but could not remove pending enrollment")?;
        }
        Ok(me.role)
    }.await;
    ep.close().await;
    result
}

#[cfg(test)]
mod enrollment_tests {
    use super::*;

    #[test]
    fn proof_is_for_one_pool_admin_permission_and_complete_device() {
        let user = SecretKey::generate();
        let pool = SecretKey::generate().public();
        let admin = SecretKey::generate().public();
        let cfg = Config::new(pool, "family".into(), "phone".into());
        let device = cfg.as_device();
        let grant = Some([1; 32]);
        let proof = user.sign(&enrollment_message(pool, admin, &device, grant).unwrap()).to_bytes();
        let accepts = |pool, admin, device: &Device, grant| {
            check_enrollment(pool, admin, user.public(), device, grant, &proof).is_ok()
        };
        assert!(accepts(pool, admin, &device, grant));
        assert!(!accepts(admin, admin, &device, grant));
        assert!(!accepts(pool, pool, &device, grant));
        assert!(!accepts(pool, admin, &device, None));
        assert!(!accepts(pool, admin, &device, Some([2; 32])));
        assert!(!accepts(pool, admin, &Device { name: "other".into(), ..device.clone() }, grant));
        assert!(!accepts(pool, admin, &Device { id: admin, ..device.clone() }, grant));
        assert!(!accepts(pool, admin, &Device { seal: [0; 32], ..device }, grant));
    }
}
