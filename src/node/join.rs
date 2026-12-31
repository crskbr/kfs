// SPDX-License-Identifier: MPL-2.0
//! Letting devices in. This is the only protocol open to devices that are not members.
//! A device sends its signed request to join, any member checks the invite and answers
//! with the member list. The recovery code lets a device in without an invite.
mod forward;

use std::sync::{OnceLock, Weak};

use iroh::{
    Signature,
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::sync::Semaphore;

use super::*;
use crate::members::{Device, check_enrollment, enrollment_message};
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
    Approval { user: EndpointId, device: Device, withdraw: bool, proof: Vec<u8> },
    StorageEpoch,
    Deposit(forward::Parcel),
    Forward(forward::Parcel),
}

/// Not an answer: another member has to give one.
const NOT_A_MEMBER: &str = "this device is not a member itself";
const REMOVED: &str = "this device was removed from the pool";

/// The encoded member list, or why not.
type Reply = Result<Vec<u8>, String>;

fn recovery_message(pool: &EndpointId, device: &EndpointId) -> Vec<u8> {
    [b"puddle-recover-v2".as_slice(), pool.as_bytes(), device.as_bytes()].concat()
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

const MAX_PENDING: usize = 64;
const REQUEST_LIFETIME: u64 = 24 * 60 * 60 * 1000;
/// A decline outlives a storage copy dated up to this far ahead of the admin.
const DECLINE_MARGIN: u64 = 10 * 60 * 1000;
const ENROLLMENT_NOT_ENABLED: &str = "enrollment is not enabled here for this identity";
const ENROLLMENT_DISABLED: &str = "enrollment disabled";
const ENROLLMENT_CHANGED: &str = "enrollment permission changed";

#[derive(Default)]
pub(super) struct ApprovalRate(std::collections::VecDeque<Instant>);

impl ApprovalRate {
    fn admit(&mut self, now: Instant) -> Result<()> {
        self.0.retain(|at| now.duration_since(*at) < Duration::from_secs(60));
        ensure!(self.0.len() < 16, "too many access requests, try later");
        self.0.push_back(now);
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Pending {
    pub user: EndpointId,
    pub device: Device,
    proof: Vec<u8>,
    epoch: KeyId,
    created: u64,
    declined: bool,
}

impl Pending {
    fn current(&self, view: &View, now: u64) -> bool {
        view.epoch().is_some_and(|(_, key)| key == self.epoch)
            && now.checked_sub(self.created).is_some_and(|age| {
                age < REQUEST_LIFETIME || (self.declined && age < REQUEST_LIFETIME + DECLINE_MARGIN)
            })
            && view.role(&self.device.id).is_none() && !view.removed.contains(&self.device.id)
    }
}

impl Core {
    // Always take approvals before member_writer. No member lock is held while
    // waiting for a human. Only the contacted admin keeps unapproved requests.
    fn inbox(&self) -> Result<Vec<Pending>> {
        let path = self.set.home.join("approvals.bin");
        let mut requests: Vec<Pending> = if path.try_exists()? {
            postcard::from_bytes(&std::fs::read(path)?).context("cannot read access requests")?
        } else { Vec::new() };
        let m = self.members.read().unwrap();
        ensure!(m.view.role(&self.ep.id()) == Some(Role::Admin), "only an admin can manage access requests");
        let now = now_ms();
        requests.retain(|p| p.current(&m.view, now));
        Ok(requests)
    }

    fn save_inbox(&self, requests: &[Pending]) -> Result<()> {
        let mut excess = requests.iter().filter(|p| p.declined).count().saturating_sub(MAX_PENDING);
        let kept: Vec<_> = requests.iter().filter(|p| {
            if p.declined && excess > 0 { excess -= 1; false } else { true }
        }).collect();
        write_durable(&self.set.home.join("approvals.bin"), &postcard::to_stdvec(&kept)?)
    }

    pub(super) fn access_requests(&self) -> Result<Vec<Pending>> {
        let _lock = self.approvals.lock().unwrap();
        Ok(self.inbox()?.into_iter().filter(|p| !p.declined).collect())
    }

    pub(crate) fn decide(&self, id: EndpointId, expected: Option<EndpointId>, role: Option<Role>) -> Result<()> {
        let _lock = self.approvals.lock().unwrap();
        let mut requests = self.inbox()?;
        let i = requests.iter().position(|p| p.device.id == id && !p.declined).context("no pending request for this device")?;
        ensure!(expected == Some(requests[i].user) || (expected.is_none() && role.is_none()), "personal ID changed");
        if let Some(role) = role {
            let p = requests.remove(i);
            self.change_members(|log, ring| {
                let now = now_ms();
                ensure!(p.current(&log.view(), now), "request expired");
                log.approve_device(&self.key, p.user, p.device, p.proof, p.epoch, role, ring, now)
            })?;
            // An admitted device is always filtered on load, even after a crash.
            if let Err(e) = self.save_inbox(&requests) {
                tracing::warn!("cleaning up approved request: {e:#}");
            }
            Ok(())
        } else {
            requests[i].declined = true;
            self.save_inbox(&requests)
        }
    }

    fn ask_approval(&self, from: EndpointId, user: EndpointId, device: Device, withdraw: bool, proof: Vec<u8>) -> Result<Vec<u8>> {
        ensure!(from == device.id, "wrong device");
        let admin = self.ep.id();
        crate::members::check_approval(self.pool, admin, user, &device, withdraw, &proof)?;
        let mut rate = self.approvals.lock().unwrap();
        let epoch = {
            let m = self.members.read().unwrap();
            ensure!(!m.view.removed.contains(&from), REMOVED);
            if let Some(member) = m.view.members.get(&from) {
                ensure!(!withdraw, "already admitted, finish enrollment and leave or ask an admin to remove this device");
                ensure!(member.device == device && m.view.enrolled.get(&from) == Some(&(user, admin)), "different admission");
                return Ok(m.log.encode());
            }
            ensure!(m.view.may_rotate(&admin) && !m.view.needs_rotation(), "only an admin with the current key can take requests");
            m.view.epoch().context("missing key")?.1
        };
        let mut requests = self.inbox()?;
        if let Some(i) = requests.iter().position(|p| p.device.id == from) {
            let p = &requests[i];
            ensure!(p.user == user && p.device == device, "request does not match");
            if withdraw {
                // A delayed storage copy must not recreate a withdrawn request.
                requests[i].declined = true;
                self.save_inbox(&requests)?;
            } else {
                ensure!(!p.declined, "request declined");
            }
        } else if withdraw {
            rate.admit(Instant::now())?;
            requests.push(Pending { user, device, proof, epoch, created: now_ms(), declined: true });
            self.save_inbox(&requests)?;
        } else {
            ensure!(requests.iter().filter(|p| !p.declined).count() < MAX_PENDING, "access request queue full");
            ensure!(requests.iter().filter(|p| p.user == user && !p.declined).count() < 4, "too many pending devices");
            rate.admit(Instant::now())?;
            requests.push(Pending { user, device, proof, epoch, created: now_ms(), declined: false });
            self.save_inbox(&requests)?;
        }
        Ok(Vec::new())
    }
}

impl Core {
    // A capped log may lose the tail of an author's history, including a disable.
    // Only the issuing admin needs this extra local check. Missing state fails closed.
    pub(super) fn enabled_grants(&self) -> Result<BTreeMap<EndpointId, [u8; 32]>> {
        enrollments::load_grants(&self.set.home)
    }

    fn let_in(&self, from: EndpointId, request: Request) -> Result<Vec<u8>> {
        ensure!(self.role().is_some() && !self.leaving.load(Ordering::Relaxed), "{NOT_A_MEMBER}");
        if let Request::Approval { user, device, withdraw, proof } = request {
            return self.ask_approval(from, user, device, withdraw, proof);
        }
        if let Request::Forward(parcel) = request {
            return self.receive_parcel(from, parcel);
        }
        // It may have been let in before and not have heard.
        if self.gate.allows(&from) {
            return Ok(self.members.read().unwrap().log.encode());
        }
        ensure!(!self.members.read().unwrap().view.removed.contains(&from), REMOVED);
        match request {
            Request::Approval { .. } | Request::Forward(_) => unreachable!(),
            Request::StorageEpoch => {
                let m = self.members.read().unwrap();
                ensure!(m.view.role(&self.ep.id()) == Some(Role::Storage), "not a storage device");
                return Ok(m.view.epoch().context("no current key")?.1.to_vec())
            }
            Request::Deposit(parcel) => return self.deposit(from, parcel),
            Request::Enroll { user, device, grant, proof } => {
                let admin = self.ep.id();
                ensure!(from == device.id, "wrong device");
                crate::members::check_device(&device)?;
                check_enrollment(self.pool, admin, user, &device, grant, &proof)?;
                let current = {
                    let m = self.members.read().unwrap();
                    let (current, _) = m.view.enrollment(admin, user).context(ENROLLMENT_NOT_ENABLED)?;
                    ensure!(self.enabled_grants()?.get(&user) == Some(&current), "{ENROLLMENT_DISABLED}");
                    current
                };
                let Some(grant) = grant else { return Ok(current.to_vec()) };
                ensure!(current == grant, "{ENROLLMENT_CHANGED}");
                self.change_members(|log, ring| {
                    let view = log.view();
                    let (current, role) = view.enrollment(admin, user).context(ENROLLMENT_DISABLED)?;
                    ensure!(current == grant && !view.removed.contains(&from)
                        && self.enabled_grants()?.get(&user) == Some(&grant), "{ENROLLMENT_CHANGED}");
                    log.add_enrolled(&self.key, device, role, user, grant, proof, now_ms())?;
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
                    // Refused before the member list is kept: it can hold the pool key sealed for this device.
                    ensure!(role == invite.role,
                        "this invite says {}, but the pool let this device in as {role}. Ask for a new invite", invite.role);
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

fn pending_config(path: &std::path::Path) -> Result<(EndpointId, Config, Option<EndpointId>)> {
    let bytes = zeroize::Zeroizing::new(std::fs::read(path).context("no readable pending enrollment here")?);
    if let Ok((user, cfg, admin)) = serde_json::from_slice::<(EndpointId, Config, EndpointId)>(&bytes) {
        return Ok((user, cfg, Some(admin)))
    }
    let (user, cfg) = serde_json::from_slice(&bytes).context("damaged pending enrollment")?;
    Ok((user, cfg, None))
}

/// Public summary of a locally staged desktop enrollment (`pending-enrollment.json`).
#[cfg(feature = "cli")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PendingSummary {
    pub pool: String,
    pub device: EndpointId,
    pub user: EndpointId,
    pub admin: Option<EndpointId>,
}

/// A lost reply may mean this device was already admitted. Give the caller
/// its exact ID so an admin can check membership before discarding the keys.
#[cfg(feature = "cli")]
pub fn pending_enrollment(home: &std::path::Path, cancel: Option<EndpointId>) -> Result<PendingSummary> {
    let _lock = crate::leave::try_lock(home)?.context("this pool home is already in use")?;
    ensure!(!home.join("config.json").try_exists()? && !crate::leave::is_leaving(home),
        "this pool home is already in use");
    let pending = home.join("pending-enrollment.json");
    let (user, cfg, admin) = pending_config(&pending)?;
    let device = cfg.key().public();
    if let Some(id) = cancel {
        ensure!(id == device, "the pending device ID does not match");
        std::fs::remove_file(pending)?;
        std::fs::File::open(home)?.sync_all()?;
    }
    Ok(PendingSummary { pool: cfg.name, device, user, admin })
}

#[cfg(feature = "cli")]
fn pending_homes(base: &std::path::Path) -> Result<Vec<std::path::PathBuf>> {
    let mut dirs = vec![base.to_owned()];
    match std::fs::read_dir(base.join("pools")) {
        Ok(list) => {
            for entry in list {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    dirs.push(entry.path());
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let mut out = Vec::new();
    for dir in dirs {
        if dir.is_symlink() { continue }
        if dir.join("config.json").try_exists()? || crate::leave::is_leaving(&dir) { continue }
        if dir.join("pending-enrollment.json").is_file() {
            out.push(dir);
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(feature = "cli")]
pub fn all_pending_enrollments(base: &std::path::Path) -> Result<Vec<PendingSummary>> {
    let mut out = Vec::new();
    for dir in pending_homes(base)? {
        out.push(pending_enrollment(&dir, None)?);
    }
    out.sort_by(|a, b| a.pool.cmp(&b.pool).then_with(|| a.device.cmp(&b.device)));
    Ok(out)
}

#[cfg(feature = "cli")]
pub fn cancel_pending_enrollment(base: &std::path::Path, selected: Option<&std::path::Path>, device: EndpointId) -> Result<PendingSummary> {
    if let Some(home) = selected {
        return pending_enrollment(home, Some(device));
    }
    let dirs = pending_homes(base)?;
    ensure!(!dirs.is_empty(), "no readable pending enrollment here");
    if dirs.len() == 1 {
        return pending_enrollment(&dirs[0], Some(device));
    }
    for dir in dirs {
        if pending_enrollment(&dir, None).is_ok_and(|p| p.device == device) {
            return pending_enrollment(&dir, Some(device));
        }
    }
    anyhow::bail!("the pending device ID does not match")
}

pub enum ApprovalResult {
    Pending(EndpointId),
    Withdrawn,
    Enrolled(Role),
}

#[cfg(feature = "cli")]
pub async fn request_approval(home: &std::path::Path, identity: &crate::identity::Identity, cfg: Config,
    relay: RelayMode, discovery: Discovery, withdraw: bool, storage: Option<EndpointAddr>) -> Result<ApprovalResult> {
    approval_with(home, identity, cfg, relay, discovery, withdraw, None, storage).await
}

pub(crate) async fn approval_with(home: &std::path::Path, identity: &crate::identity::Identity, mut cfg: Config,
    relay: RelayMode, discovery: Discovery, withdraw: bool, store: Option<Arc<dyn crate::KeyStore>>, storage: Option<EndpointAddr>) -> Result<ApprovalResult> {
    use crate::members::approval_message;
    use zeroize::Zeroizing;
    crate::config::create_home(&std::path::absolute(home)?)?;
    let _lock = crate::leave::try_lock(home)?.context("this pool home is already in use")?;
    ensure!(!home.join("config.json").try_exists()? && !crate::leave::is_leaving(home)
        && !cfg.external_keys(), "this pool home is already in use");
    let peer = cfg.peers.first().context("the address names no devices")?.clone();
    let pending = home.join("pending-enrollment.json");
    let user = identity.id();
    let stage = home.join("enrolling");
    let owner = stage.join("owner");
    let staged = stage.join("config.json");
    ensure!(!stage.is_symlink(), "invalid enrollment directory");
    let previous = if let Some(keys) = store.clone() {
        ensure!(!pending.try_exists()?, "unexpected desktop enrollment");
        if staged.try_exists()? {
            // The third field keeps automatic retries from using approval keys.
            let (id, admin, approval): (EndpointId, EndpointId, bool) =
                serde_json::from_slice(&std::fs::read(&owner)?).context("automatic enrollment is pending")?;
            ensure!(approval, "wrong enrollment mode");
            Some((id, Config::load_with(&stage, Some(keys))?, Some(admin)))
        } else {
            cfg = cfg.with_store(Some(keys));
            None
        }
    } else {
        ensure!(!staged.try_exists()?, "pending enrollment needs its device key store");
        pending.try_exists()?.then(|| pending_config(&pending)).transpose()?
    };
    if let Some((saved_user, mut saved, admin)) = previous {
        let admin = admin.context("automatic enrollment is already pending here")?;
        ensure!(saved_user == user && saved.pool == cfg.pool && saved.name == cfg.name && admin == peer.id,
            "retry with the original identity, pool and admin");
        saved.peers = cfg.peers;
        cfg = saved;
    } else {
        ensure!(!withdraw, "no pending access request");
        crate::members::check_device(&cfg.as_device())?;
        if store.is_some() {
            crate::config::create_home(&stage)?;
            write_durable(&owner, &serde_json::to_vec(&(user, peer.id, true))?)?;
            cfg.save(&stage)?;
        } else {
            let bytes = Zeroizing::new(serde_json::to_vec(&(user, &cfg, peer.id))?);
            write_durable(&pending, &bytes)?;
        }
    }
    let device = cfg.as_device();
    let message = approval_message(cfg.pool, peer.id, &device, withdraw)?;
    let proof = identity.signing_key().sign(&message).to_bytes().to_vec();
    let ep = endpoint(&cfg.key(), &MemoryLookup::new(), relay, discovery)?.bind().await.map_err(|e| anyhow::anyhow!("binding: {e}"))?;
    let reply = if let Some(storage) = storage {
        ensure!(!withdraw && storage.id != peer.id, "use the issuing admin for withdrawal");
        cfg.peers = vec![peer.clone(), storage.clone()];
        forward::submit(&ep, &cfg, storage, peer.id, user, proof).await
    } else {
        let request = Request::Approval { user, device: device.clone(), withdraw, proof };
        ask(&ep, &cfg.pool, peer.clone(), &request).await
    };
    ep.close().await;
    let bytes = reply?.map_err(anyhow::Error::msg)?;
    let result = if withdraw {
        ensure!(bytes.is_empty(), "unexpected withdrawal reply");
        ApprovalResult::Withdrawn
    } else if bytes.is_empty() {
        return Ok(ApprovalResult::Pending(device.id))
    } else {
        let log = Log::decode(cfg.pool, &bytes)?;
        let view = log.view();
        ensure!(view.enrolled.get(&device.id) == Some(&(user, peer.id)), "wrong approval");
        let me = view.members.get(&device.id).context("device was not admitted")?;
        ensure!(me.device == device && me.role.trusted(), "wrong device or role in approval");
        let ring = view.unlock(&device.id, &cfg.seal());
        ensure!(view.epoch().is_some_and(|(_, id)| ring.contains_key(&id)), "current pool key unavailable");
        cfg.init_locked(home, &log)?;
        ApprovalResult::Enrolled(me.role)
    };
    if let Some(keys) = store {
        if withdraw {
            crate::config::staged_device(&stage, keys, Some(device.id))?;
        } else {
            // The published pool still uses this device-only Keychain record.
            std::fs::remove_file(staged)?;
            std::fs::remove_file(owner)?;
            std::fs::File::open(&stage)?.sync_all()?;
            let _ = std::fs::remove_dir(stage);
        }
    } else {
        std::fs::remove_file(&pending)?;
        std::fs::File::open(home)?.sync_all()?;
    }
    Ok(result)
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
        pending.try_exists()?.then(|| -> Result<_> {
            let (id, saved, admin) = pending_config(&pending)?;
            ensure!(admin.is_none(), "approval pending, use enroll --request to finish or --withdraw to cancel");
            Ok((id, saved))
        }).transpose()?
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
        let (log, role) = verified_enrollment(&cfg, &bytes, None)?;
        cfg.init_locked(home, &log)?;
        if store.is_some() {
            std::fs::remove_file(staged)?;
            std::fs::remove_file(owner)?;
            std::fs::File::open(&staging)?.sync_all()?;
            let _ = std::fs::remove_dir(staging);
        } else {
            std::fs::remove_file(&pending).context("enrolled, but could not remove pending enrollment")?;
        }
        Ok(role)
    }.await;
    ep.close().await;
    result
}

/// The final trust check is shared by ordinary enrollment and code pairing.
fn verified_enrollment(cfg: &Config, bytes: &[u8], issuer: Option<(EndpointId, EndpointId)>) -> Result<(Log, Role)> {
    let log = Log::decode(cfg.pool, bytes)?;
    let view = log.view();
    let device = cfg.as_device();
    let me = view.members.get(&device.id).context("device was not admitted")?;
    ensure!(me.device == device && me.role.trusted(), "wrong device or role in enrollment");
    if let Some((user, admin)) = issuer {
        ensure!(view.enrolled.get(&device.id) == Some(&(user, admin)),
            "the joined device is not attributed to the offered identity and admin");
    }
    let ring = view.unlock(&device.id, &cfg.seal());
    ensure!(view.epoch().is_some_and(|(_, id)| ring.contains_key(&id)), "current pool key unavailable");
    Ok((log, me.role))
}

#[cfg(all(feature = "service", feature = "pairing"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollPairedError {
    PermissionChanged,
}

#[cfg(all(feature = "service", feature = "pairing"))]
impl std::fmt::Display for EnrollPairedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PermissionChanged => f.write_str("enrollment permission changed; ask an admin to allow it again, then use `puddle up --code`"),
        }
    }
}

#[cfg(all(feature = "service", feature = "pairing"))]
impl std::error::Error for EnrollPairedError {}

/// Wire refusal text from a remote admin indicating the offered grant is no longer valid
/// or this device was removed from the pool.
#[cfg(all(feature = "service", feature = "pairing"))]
fn permission_changed_reply(message: &str) -> bool {
    message == REMOVED
        || matches!(message, ENROLLMENT_CHANGED | ENROLLMENT_DISABLED | ENROLLMENT_NOT_ENABLED
            | "permission changed" | "enrollment revoked")
}

#[cfg(all(feature = "service", feature = "pairing"))]
async fn enroll_paired_attempts<F, Fut>(
    cfg: &Config,
    proofs: &[crate::pair::Enrollment],
    mut send: F,
) -> Result<(Log, Role)>
where
    F: FnMut(EndpointAddr, Request) -> Fut,
    Fut: std::future::Future<Output = Result<std::result::Result<Vec<u8>, String>>>,
{
    let mut last = anyhow::anyhow!("no issuing admin is online; retry with `puddle up --retry`");
    let mut changed = 0;
    for proof in proofs {
        let request = Request::Enroll { user: proof.user, device: proof.device.clone(),
            grant: Some(proof.admin.permission), proof: proof.proof.to_vec() };
        match send(proof.admin.addr.clone(), request).await {
            Ok(Ok(bytes)) => match verified_enrollment(cfg, &bytes, Some((proof.user, proof.admin.addr.id))) {
                Ok(admitted) => return Ok(admitted),
                Err(e) => last = e,
            },
            Ok(Err(message)) => {
                if permission_changed_reply(&message) {
                    changed += 1;
                }
                last = anyhow::anyhow!("issuing admin refused the enrollment");
            }
            Err(e) => last = e,
        }
    }
    if changed == proofs.len() {
        return Err(anyhow::Error::new(EnrollPairedError::PermissionChanged));
    }
    Err(last)
}

/// Contact the offered issuing admins for a paired enrollment without creating
/// any pool home on disk. Returns the verified member log and admitted role once
/// an admin admits this device, or `EnrollPairedError::PermissionChanged` only
/// when every offered admin gave a final refusal.
#[cfg(all(feature = "service", feature = "pairing"))]
pub async fn enroll_paired(cfg: &Config, proofs: &[crate::pair::Enrollment],
    relay: RelayMode, discovery: Discovery) -> Result<(Log, Role)> {
    ensure!(!proofs.is_empty() && proofs.len() <= 4, "invalid paired enrollment");
    for proof in proofs {
        ensure!(proof.pool == cfg.pool && proof.device == cfg.as_device()
            && proof.admin.addr.id != cfg.key().public(), "invalid paired enrollment");
        check_enrollment(cfg.pool, proof.admin.addr.id, proof.user, &proof.device,
            Some(proof.admin.permission), &proof.proof)?;
    }
    let ep = endpoint(&cfg.key(), &MemoryLookup::new(), relay, discovery)?.bind().await
        .map_err(|e| anyhow::anyhow!("binding: {e}"))?;
    let result = enroll_paired_attempts(cfg, proofs, |addr, request| {
        let ep = ep.clone();
        let pool = cfg.pool;
        async move { ask(&ep, &pool, addr, &request).await }
    }).await;
    ep.close().await;
    result
}

#[cfg(test)]
mod enrollment_tests {
    use super::*;

    #[cfg(all(feature = "service", feature = "pairing"))]
    #[test]
    fn only_exact_admin_refusals_end_paired_enrollment() {
        for text in [REMOVED, ENROLLMENT_CHANGED, ENROLLMENT_DISABLED,
            ENROLLMENT_NOT_ENABLED, "permission changed", "enrollment revoked"] {
            assert!(permission_changed_reply(text), "{text}");
            assert!(!permission_changed_reply(&format!("remote prefix: {text}")));
        }
    }

    #[cfg(all(feature = "service", feature = "pairing"))]
    fn dummy_enrollment(cfg: &Config) -> crate::pair::Enrollment {
        crate::pair::Enrollment {
            pool: cfg.pool,
            user: SecretKey::generate().public(),
            device: cfg.as_device(),
            admin: crate::pair::Admin {
                addr: EndpointAddr::from(SecretKey::generate().public()),
                permission: [7u8; 32],
            },
            proof: [0u8; 64],
        }
    }

    #[cfg(all(feature = "service", feature = "pairing"))]
    #[tokio::test]
    async fn enroll_paired_treats_removed_and_each_final_refusal_as_final() {
        let cfg = Config::new(SecretKey::generate().public(), "family".into(), "phone".into());
        let proof = dummy_enrollment(&cfg);
        for text in [REMOVED, ENROLLMENT_CHANGED, ENROLLMENT_DISABLED,
            ENROLLMENT_NOT_ENABLED, "permission changed", "enrollment revoked"] {
            let reply = text.to_owned();
            let err = enroll_paired_attempts(&cfg, std::slice::from_ref(&proof), |_, _| {
                let reply = reply.clone();
                async move { Ok(Err(reply)) }
            }).await.err().expect("refusal must error");
            assert_eq!(err.downcast_ref::<EnrollPairedError>(), Some(&EnrollPairedError::PermissionChanged), "{text}: {err:#}");
        }
        let err = enroll_paired_attempts(&cfg, std::slice::from_ref(&proof), |_, _| async {
            Ok(Err("temporarily busy".into()))
        }).await.err().expect("busy must error");
        assert_eq!(err.downcast_ref::<EnrollPairedError>(), None, "{err:#}");
    }

    #[cfg(all(feature = "service", feature = "pairing"))]
    #[tokio::test]
    async fn one_final_refusal_and_one_unreachable_admin_stays_pending() {
        let cfg = Config::new(SecretKey::generate().public(), "family".into(), "phone".into());
        let p1 = dummy_enrollment(&cfg);
        let p2 = dummy_enrollment(&cfg);
        let admin1 = p1.admin.addr.id;
        let err = enroll_paired_attempts(&cfg, &[p1, p2], |addr, _| async move {
            if addr.id == admin1 { Ok(Err(REMOVED.into())) }
            else { Err(anyhow::anyhow!("admin unreachable")) }
        }).await.err().expect("must stay pending with an error");
        assert_eq!(err.downcast_ref::<EnrollPairedError>(), None, "must stay pending: {err:#}");
    }

    #[test]
    fn approval_rate_recovers_after_one_minute() {
        let mut rate = ApprovalRate::default();
        let now = Instant::now();
        for _ in 0..16 { rate.admit(now).unwrap(); }
        assert!(rate.admit(now + Duration::from_secs(59)).is_err());
        rate.admit(now + Duration::from_secs(60)).unwrap();
    }

    #[test]
    fn pending_requests_expire_on_timeout_or_key_change() {
        let root = SecretKey::generate();
        let cfg = Config::new(root.public(), "pool".into(), "admin".into());
        let (mut log, _) = Log::create(&root, cfg.as_device(), 1).unwrap();
        let view = log.view();
        let device = Config::new(root.public(), "pool".into(), "phone".into()).as_device();
        let p = Pending { user: SecretKey::generate().public(), device, proof: vec![],
            epoch: view.epoch().unwrap().1, created: 10, declined: false };
        assert!(p.current(&view, 10));
        assert!(!p.current(&view, 9));
        assert!(!p.current(&view, 10 + REQUEST_LIFETIME));
        let declined = Pending { declined: true, proof: vec![], device: p.device.clone(), ..p };
        assert!(declined.current(&view, 10 + REQUEST_LIFETIME + DECLINE_MARGIN - 1));
        assert!(!declined.current(&view, 10 + REQUEST_LIFETIME + DECLINE_MARGIN));
        let p = declined;
        log.rotate(&root, &root_ring(&view, &root), 11).unwrap();
        assert!(!p.current(&log.view(), 11));
    }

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

    #[cfg(feature = "cli")]
    #[test]
    fn lists_and_cancels_pending_enrollments_across_multiple_pools() {
        let base = std::env::temp_dir().join(format!("puddle-pending-multi-{:016x}", rand::random::<u64>()));
        let first = base.clone();
        let second = base.join("pools/kmbr.io");
        let third = base.join("pools/work.example.org");
        std::fs::create_dir_all(&second).unwrap();
        std::fs::create_dir_all(&third).unwrap();
        // Occupy the first pool home with an active pool so pending pools live under pools/.
        let active_cfg = Config::new(SecretKey::generate().public(), "home".into(), "mac".into());
        active_cfg.save(&first).unwrap();

        let user = SecretKey::generate().public();
        let admin = SecretKey::generate().public();
        let cfg_a = Config::new(SecretKey::generate().public(), "kmbr.io".into(), "mac".into());
        let cfg_b = Config::new(SecretKey::generate().public(), "work.example.org".into(), "mac".into());
        let dev_a = cfg_a.key().public();
        let dev_b = cfg_b.key().public();
        write_durable(&second.join("pending-enrollment.json"), &serde_json::to_vec(&(user, &cfg_a, admin)).unwrap()).unwrap();
        write_durable(&third.join("pending-enrollment.json"), &serde_json::to_vec(&(user, &cfg_b)).unwrap()).unwrap();

        let rows = all_pending_enrollments(&base).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], PendingSummary { pool: "kmbr.io".into(), device: dev_a, user, admin: Some(admin) });
        assert_eq!(rows[1], PendingSummary { pool: "work.example.org".into(), device: dev_b, user, admin: None });

        assert!(cancel_pending_enrollment(&base, None, user).is_err());
        let gone = cancel_pending_enrollment(&base, None, dev_a).unwrap();
        assert_eq!(gone.pool, "kmbr.io");
        assert!(!second.join("pending-enrollment.json").exists());
        assert_eq!(all_pending_enrollments(&base).unwrap().len(), 1);
        cancel_pending_enrollment(&base, None, dev_b).unwrap();
        assert!(all_pending_enrollments(&base).unwrap().is_empty());
        std::fs::remove_dir_all(&base).ok();
    }
}
