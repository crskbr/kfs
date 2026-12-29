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
    fn let_in(&self, from: EndpointId, request: Request) -> Result<Vec<u8>> {
        ensure!(self.role().is_some() && !self.leaving.load(Ordering::Relaxed), "{NOT_A_MEMBER}");
        // It may have been let in before and not have heard.
        if self.gate.allows(&from) {
            return Ok(self.members.read().unwrap().log.encode());
        }
        ensure!(!self.members.read().unwrap().view.removed.contains(&from), REMOVED);
        match request {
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
