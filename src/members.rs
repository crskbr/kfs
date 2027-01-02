// SPDX-License-Identifier: MPL-2.0
//! Pool membership: a grow-only set of signed operations. Every device evaluates
//! the same set to the same view, whatever order the operations arrived in.
//! Operations come from other devices, so nothing here trusts their size or shape.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow, bail, ensure};
use iroh::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};

use crate::crypto::{Key, SealKey, open_bytes, seal_bytes, seal_to};
use crate::index::Keep;
use crate::orders::{Action, DeviceSettings, Founding, KeepMode, SignedOrder, service_pool_id};

/// Identifies a pool key without revealing it.
pub type KeyId = [u8; 16];
pub type Ring = BTreeMap<KeyId, Key>;

const MAX_OPS: usize = if cfg!(test) { 2_000 } else { 20_000 };
/// Half of what others accept, so a full log can still be passed on.
const MAX_LOG_BYTES: usize = 32 << 20;
/// Stop automatic enrollment renewal before the log nears its cap, where a
/// `RevokeEnrollment` could be trimmed while its preceding `Epoch` survived.
const RENEW_MAX_OPS: usize = MAX_OPS - MAX_OPS / 10;
const RENEW_MAX_BYTES: usize = MAX_LOG_BYTES - MAX_LOG_BYTES / 10;
const MAX_OP_BYTES: usize = 64 * 1024;
const MAX_NAME: usize = 64;
/// Older keys that travel with a new one. The current key always does, and opens the ring that
/// came with it, so a key left out is still found through that one.
const MAX_RING: usize = 256;
/// Devices that a new key is sealed to at once. The others are granted it one by one.
const MAX_SEALED: usize = 256;
/// Keys are counted up by one, so an honest pool never gets here. A removed device that did
/// must not stop the next key.
const ABSURD_EPOCH: u32 = 1 << 31;
/// Times are milliseconds since the epoch.
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// A device let in just before its invite expired still gets the key this much later.
const LATE_MS: u64 = 7 * DAY_MS;
const NO_KEY_YET: &str = "this device does not have the pool's key yet; wait until another member has given it";
const USE_CONSOLE: &str = "this pool was made in the console; add and remove devices there";
const SIG_PREFIX: &[u8] = b"puddle-member-v2";
const JOIN_PREFIX: &[u8] = b"puddle-member-join-v2";

pub fn key_id(key: &Key) -> KeyId {
    let h = blake3::hash(&derive_id(key));
    h.as_bytes()[..16].try_into().expect("16 of 32 bytes")
}

fn derive_id(key: &Key) -> Key {
    crate::crypto::derive(key, "id")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Editor,
    Reader,
    /// Holds and serves encrypted files, never sees a key.
    Storage,
}

impl Role {
    pub fn trusted(self) -> bool {
        self != Role::Storage
    }

    pub fn edits(self) -> bool {
        matches!(self, Role::Admin | Role::Editor)
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Role::Admin => "admin",
            Role::Editor => "editor",
            Role::Reader => "reader",
            Role::Storage => "storage",
        })
    }
}

impl FromStr for Role {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Ok(match s {
            "admin" => Role::Admin,
            "editor" => Role::Editor,
            "reader" => Role::Reader,
            "storage" => Role::Storage,
            _ => bail!("unknown role {s:?}"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: EndpointId,
    /// X25519 public key that keys are sealed to.
    pub seal: [u8; 32],
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Body {
    Add { device: Device, role: Role },
    Invite { id: EndpointId, role: Role, expires: u64, uses: u32, epoch: u32 },
    /// Signed by the joining device; `proof` is the invite key's signature.
    Join { invite: EndpointId, device: Device, proof: Vec<u8> },
    /// Only the operations up to and including `last` stay valid. Naming that operation,
    /// and through it all before it, keeps the device from rewriting its past.
    Remove { device: EndpointId, upto: u64, last: OpHash },
    Epoch { number: u32, key: KeyId, sealed: Vec<(EndpointId, Vec<u8>)>, ring: Vec<u8> },
    Grant { key: KeyId, to: EndpointId, sealed: Vec<u8> },
    /// How long the whole pool keeps old versions. The highest number wins.
    KeepHistory { number: u32, keep: Keep },
    /// Only the author can exercise the permission by issuing an ordinary Add.
    Enrollment { user: EndpointId, role: Option<Role>, epoch: KeyId },
    /// Evidence about the immediately preceding Add. Never grants authority.
    EnrolledDevice { device: Device, user: EndpointId, grant: OpHash, proof: Vec<u8> },
    /// Following an Epoch, request removal of late admissions under earlier keys.
    RevokeEnrollment { user: EndpointId },
    /// An encrypted label, or an empty payload to clear it. Never grants access.
    UserName { user: EndpointId, previous: Option<OpHash>, key: KeyId, sealed: Vec<u8> },
    /// One device requested access. The issuing admin approved its preceding Add.
    ApprovedDevice { user: EndpointId, device: Device, epoch: KeyId, proof: Vec<u8> },
    /// Immediately precedes an automatic renewal's `Enrollment` by the same admin.
    /// Names the previous grant hash so every updated peer can trace the permission
    /// back to its human-approved origin epoch.
    RenewEnrollment { user: EndpointId, previous: OpHash },
    /// Desired copies on distinct stable devices. None restores the pool default.
    SetCopies { number: u32, copies: Option<u8> },
    /// By the root, right after it admits itself: from now on only orders signed by one of
    /// these passkeys, and the root, change who is in the pool. See `governed`.
    Founding { #[serde(with = "as_json")] founding: Box<Founding> },
    /// An order signed by such a passkey, written by the member that carries it out.
    Ordered { #[serde(with = "as_json")] signed: Box<SignedOrder> },
    /// Extend: while the named `SetCopies`, which asks for one copy, is the one that applies, no
    /// device makes that copy by itself. An older puddle ignores this and makes it.
    Extend { set: OpHash },
    /// From a newer puddle. It is kept and passed on, and changes nothing here. Always the
    /// last one: the position of the others is their number in the encoding.
    #[serde(skip)]
    Unknown,
}

/// Orders are JSON where they are signed and sent, so the log holds the same JSON as bytes.
/// `read_known` accepts only the one form that this writes.
mod as_json {
    use super::*;

    pub fn serialize<S: serde::Serializer, T: Serialize>(value: &T, s: S) -> std::result::Result<S::Ok, S::Error> {
        serde_json::to_vec(value).map_err(serde::ser::Error::custom)?.serialize(s)
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>, T: serde::de::DeserializeOwned>(d: D) -> std::result::Result<T, D::Error> {
        serde_json::from_slice(&Vec::<u8>::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// How many kinds of operation this version reads.
const KINDS: u32 = 17;
/// How many there were when unknown kinds were first accepted. Never change this.
const FIRST_KINDS: u32 = 7;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    pub author: EndpointId,
    /// Per-author counter, starting at 1.
    pub n: u64,
    /// The author's previous operation; zeros for the first.
    pub prev: OpHash,
    pub time: u64,
    pub body: Body,
}

/// An operation as it travels: the encoded `Op` and a signature over it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOp {
    body: Vec<u8>,
    sig: Vec<u8>,
}

impl SignedOp {
    /// Roughly what it takes up in an encoded log.
    fn size(&self) -> usize {
        self.body.len() + self.sig.len() + 4
    }
}

type OpHash = [u8; 32];

#[derive(Clone)]
struct Stored {
    hash: OpHash,
    signed: SignedOp,
    op: Op,
    /// Whether a passkey of the founding with this hash signed the order in it. Checking takes
    /// far longer than the rest of a view.
    approved: OnceLock<(OpHash, bool)>,
}

impl Stored {
    fn new(hash: OpHash, signed: SignedOp, op: Op) -> Self {
        Self { hash, signed, op, approved: OnceLock::new() }
    }

    /// The order in this operation, if a passkey of this pool signed it.
    fn order(&self, by: &OpHash, founding: &Founding) -> Option<&SignedOrder> {
        let Body::Ordered { signed } = &self.op.body else { return None };
        let check = || founding.approves(signed).is_ok();
        let &(at, ok) = self.approved.get_or_init(|| (*by, check()));
        (if at == *by { ok } else { check() }).then_some(signed)
    }
}

#[derive(Clone)]
pub struct Log {
    pool: EndpointId,
    ops: BTreeMap<OpHash, Stored>,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub device: Device,
    pub role: Role,
    /// Who admitted this device: the admin, or the inviter for a join.
    #[cfg(test)]
    by: EndpointId,
}

#[derive(Debug, Clone, Copy)]
struct EnrollmentRec {
    epoch: KeyId,
    grant: OpHash,
    role: Role,
    /// Key ID of the human-approved epoch that started this permission chain,
    /// or `None` if an invalid/mismatched `RenewEnrollment` marker preceded it.
    origin: Option<KeyId>,
    /// True if written as an automatic renewal (`RenewEnrollment` marker),
    /// false if approved directly by a human.
    renewed: bool,
}

#[derive(Debug, Clone, Copy)]
struct RevocationRec {
    user: EndpointId,
    by: EndpointId,
    number: u32,
    key: KeyId,
}

#[derive(Debug, Clone)]
pub struct View {
    pub pool: EndpointId,
    /// Active devices, including the root.
    pub members: BTreeMap<EndpointId, Member>,
    /// Devices with a valid removal. Never active again.
    pub removed: BTreeSet<EndpointId>,
    /// Members that somebody who still may remove them did remove, but under a number that the
    /// same author used twice, so that the removal is void. With the authors of those removals.
    /// Decides nothing about who is a member: older versions do not know of it. Members only
    /// refuse to hand these devices a key, until the removal is made again.
    pub(crate) undone: BTreeMap<EndpointId, BTreeSet<EndpointId>>,
    nodes: BTreeMap<EndpointId, Node>,
    pub(crate) enrolled: BTreeMap<EndpointId, (EndpointId, EndpointId)>,
    revocations: Vec<RevocationRec>,
    /// Summary of `RevokeEnrollment` ops beyond a keyed admin's cut: per user,
    /// `(max_epoch_number, only_key_at_max)`. Never enters `pending_removals`;
    /// only stops automatic renewal and invalidates already-renewed grants.
    void_revocations: BTreeMap<EndpointId, (u32, Option<KeyId>)>,
    epoch_numbers: BTreeMap<KeyId, u32>,
    pending_removals: BTreeSet<EndpointId>,
    names: BTreeMap<EndpointId, UserName>,
    enrollments: BTreeMap<(EndpointId, EndpointId), EnrollmentRec>,
    invites: BTreeMap<EndpointId, InviteRec>,
    invite_uses: BTreeMap<EndpointId, u32>,
    /// The invite each device used, and when it says it did.
    joined: BTreeMap<EndpointId, (EndpointId, u64)>,
    epochs: Vec<EpochRec>,
    grants: Vec<GrantRec>,
    /// Devices given a key by a member that had one, see `keyed`. Only they can change the
    /// pool's key, history setting or copy target.
    keyed: BTreeSet<EndpointId>,
    /// The number, operation and value of the history setting, if an admin made one.
    keep: Option<(u32, OpHash, Keep)>,
    copies: Option<(u32, OpHash, Option<u8>)>,
    /// Whether that setting is Extend, see `Body::Extend`.
    extend: bool,
    /// Set for a pool made in the console.
    pub(crate) governed: Option<Governed>,
}

/// What only a pool made in the console has. Passkeys decide who is in it, and every member
/// with the key is an equal: `Role::Admin` stands for that, without its power over other members.
/// A backup server is a `Role::Storage` and never gets the key.
#[derive(Debug, Clone)]
pub struct Governed {
    pub founding: Founding,
    /// The settings each device was last given in the console.
    pub settings: BTreeMap<EndpointId, DeviceSettings>,
    /// Keys by devices that were removed since. Nobody may use them for anything new, but
    /// they still open what was encrypted before.
    old_epochs: Vec<EpochRec>,
    /// Devices that orders name both as a member with the key and as a backup server.
    both: BTreeSet<EndpointId>,
}

#[derive(Debug, Clone)]
struct UserName {
    hash: OpHash,
    key: KeyId,
    sealed: Vec<u8>,
}

fn name_context(pool: EndpointId, user: EndpointId) -> Vec<u8> {
    [b"puddle-user-name-v1".as_slice(), pool.as_bytes(), user.as_bytes()].concat()
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME && name.trim() == name
        && !name.chars().any(|c| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

#[derive(Debug, Clone)]
struct Node {
    device: Device,
    role: Role,
    /// Who admitted it. None for the root.
    parent: Option<EndpointId>,
    /// Counter of the join that admitted this device. Its earlier operations never counted.
    floor: u64,
}

#[derive(Debug, Clone)]
struct InviteRec {
    expires: u64,
    uses: u32,
    epoch: u32,
}

#[derive(Debug, Clone)]
struct EpochRec {
    author: EndpointId,
    hash: OpHash,
    number: u32,
    key: KeyId,
    sealed: Vec<(EndpointId, Vec<u8>)>,
    ring: Vec<u8>,
}

#[derive(Debug, Clone)]
struct GrantRec {
    author: EndpointId,
    key: KeyId,
    to: EndpointId,
    sealed: Vec<u8>,
}

fn sig_message(pool: &EndpointId, body: &[u8]) -> Vec<u8> {
    [SIG_PREFIX, pool.as_bytes(), body].concat()
}

fn join_message(pool: &EndpointId, device: &Device) -> Result<Vec<u8>> {
    Ok([JOIN_PREFIX, pool.as_bytes(), &postcard::to_stdvec(device)?].concat())
}

// Each sealed item is bound to the pool and the key it belongs to, so it cannot be moved.
fn envelope_ctx(pool: &EndpointId, key: &KeyId, to: &EndpointId) -> Vec<u8> {
    [b"puddle-member-envelope".as_slice(), pool.as_bytes(), key, to.as_bytes()].concat()
}

fn ring_ctx(pool: &EndpointId, key: &KeyId) -> Vec<u8> {
    [b"puddle-member-ring".as_slice(), pool.as_bytes(), key].concat()
}

fn grant_ctx(pool: &EndpointId, key: &KeyId, to: &EndpointId) -> Vec<u8> {
    [b"puddle-member-grant".as_slice(), pool.as_bytes(), key, to.as_bytes()].concat()
}

pub(crate) fn check_device(device: &Device) -> Result<()> {
    ensure!(
        !device.name.is_empty()
            && device.name.len() <= MAX_NAME
            && !device.name.chars().any(char::is_control),
        "bad device name"
    );
    Ok(())
}

pub(crate) fn approval_message(pool: EndpointId, admin: EndpointId, device: &Device, withdraw: bool) -> Result<Vec<u8>> {
    Ok(postcard::to_stdvec(&("puddle-approval-v1", pool, admin, device, withdraw))?)
}

pub(crate) fn check_approval(pool: EndpointId, admin: EndpointId, user: EndpointId,
                             device: &Device, withdraw: bool, proof: &[u8]) -> Result<()> {
    check_device(device)?;
    let bytes: [u8; 64] = proof.try_into().ok().context("bad approval signature")?;
    user.verify(&approval_message(pool, admin, device, withdraw)?, &Signature::from_bytes(&bytes))
        .map_err(|_| anyhow::anyhow!("bad approval signature"))
}

pub(crate) fn enrollment_message(pool: EndpointId, admin: EndpointId, device: &Device, grant: Option<[u8; 32]>) -> Result<Vec<u8>> {
    Ok(postcard::to_stdvec(&("puddle-device-enrollment-v1", pool, admin, device, grant))?)
}

pub(crate) fn check_enrollment(pool: EndpointId, admin: EndpointId, user: EndpointId, device: &Device,
                    grant: Option<[u8; 32]>, proof: &[u8]) -> Result<()> {
    let bytes: [u8; 64] = proof.try_into().ok().context("bad enrollment signature")?;
    user.verify(&enrollment_message(pool, admin, device, grant)?, &Signature::from_bytes(&bytes))
        .map_err(|_| anyhow::anyhow!("bad enrollment signature"))
}

fn check_body(pool: &EndpointId, op: &Op) -> Result<()> {
    match &op.body {
        Body::ApprovedDevice { user, device, proof, .. } => check_approval(*pool, op.author, *user, device, false, proof)?,
        Body::EnrolledDevice { device, user, grant, proof } => {
            check_device(device)?;
            check_enrollment(*pool, op.author, *user, device, Some(*grant), proof)?;
        }
        Body::Enrollment { role, .. } => ensure!(*role != Some(Role::Storage), "storage joins separately"),
        Body::Add { device, .. } => check_device(device)?,
        Body::Invite { uses, .. } => ensure!(*uses >= 1, "an invite needs at least one use"),
        Body::Join { invite, device, proof } => {
            check_device(device)?;
            ensure!(device.id == op.author, "a join must be signed by the joining device");
            let sig: [u8; 64] = proof.as_slice().try_into().map_err(|_| anyhow!("bad proof length"))?;
            invite
                .verify(&join_message(pool, device)?, &Signature::from_bytes(&sig))
                .map_err(|_| anyhow!("bad invite proof"))?;
        }
        Body::UserName { sealed, .. } => ensure!(sealed.is_empty() || (41..=40 + MAX_NAME).contains(&sealed.len()), "bad label size"),
        Body::Epoch { number, .. } => ensure!(*number >= 1, "epoch numbers start at 1"),
        Body::KeepHistory { keep, .. } => ensure!(keep.valid(), "history is kept for 1 to 3650 days, or forever"),
        Body::SetCopies { copies, .. } => ensure!(copies.is_none_or(|n| (1..=16).contains(&n)), "copies must be 1 to 16, or default"),
        Body::Founding { founding } => {
            ensure!(op.author == *pool && op.n == 2, "only the root founds a pool, once");
            founding.validate()?;
        }
        Body::Ordered { signed } => {
            let order = &signed.order;
            order.validate()?;
            ensure!(order.executor == op.author && order.pool_id == service_pool_id(pool), "order for another device or pool");
            ensure!(matches!(order.action, Action::AddDevices { .. } | Action::AddBackups { .. } | Action::RemoveDevice { .. } | Action::SetDevice { .. }),
                "not an order that is kept");
        }
        Body::Remove { .. }
        | Body::Extend { .. }
        | Body::Grant { .. }
        | Body::RevokeEnrollment { .. }
        | Body::RenewEnrollment { .. }
        | Body::Unknown => {}
    }
    Ok(())
}

/// Checks everything that does not depend on other operations. Returns the body.
///
/// Every version must accept the same operations, or one refuses the log of another. So a
/// kind added after `FIRST_KINDS` is never refused for its contents, which an older puddle
/// cannot check: what cannot be used is `Unknown` here too.
fn verify(pool: &EndpointId, s: &SignedOp) -> Result<Op> {
    ensure!(s.body.len() <= MAX_OP_BYTES, "operation too large");
    let (head, kind) = read_head(&s.body)?;
    let op = match read_known(pool, &s.body, kind) {
        Err(_) if kind >= FIRST_KINDS => head,
        read => read?,
    };
    let sig: [u8; 64] = s.sig.as_slice().try_into().map_err(|_| anyhow!("bad signature length"))?;
    op.author
        .verify(&sig_message(pool, &s.body), &Signature::from_bytes(&sig))
        .map_err(|_| anyhow!("bad signature"))?;
    Ok(op)
}

/// The part that every kind of operation starts with, and the number of its kind.
fn read_head(body: &[u8]) -> Result<(Op, u32)> {
    type Head = (EndpointId, u64, OpHash, u64, u32);
    let (head, _): (Head, _) = postcard::take_from_bytes(body).context("damaged operation")?;
    ensure!(body.starts_with(&postcard::to_stdvec(&head)?), "operation is not in canonical form");
    let (author, n, prev, time, kind) = head;
    Ok((Op { author, n, prev, time, body: Body::Unknown }, kind))
}

fn read_known(pool: &EndpointId, body: &[u8], kind: u32) -> Result<Op> {
    ensure!(kind < KINDS, "an operation from a newer puddle");
    let op: Op = postcard::from_bytes(body).context("damaged operation")?;
    // One byte form per operation, so its hash identifies it.
    ensure!(postcard::to_stdvec(&op)? == body, "operation is not in canonical form");
    check_body(pool, &op)?;
    Ok(op)
}

/// The key that receives pool keys on behalf of the recovery code.
pub fn root_seal(root: &SecretKey) -> SealKey {
    SealKey::from_seed(&crate::crypto::derive(&root.to_bytes(), "seal"))
}

fn hash_of(s: &SignedOp) -> OpHash {
    *blake3::hash(&s.body).as_bytes()
}

impl Log {
    pub fn new(pool: EndpointId) -> Self {
        Self { pool, ops: BTreeMap::new() }
    }

    /// The root's seed is the recovery code. The root admits itself and `creator`,
    /// then seals the first key to both.
    pub fn create(root: &SecretKey, creator: Device, now: u64) -> Result<(Log, Key)> {
        let pool = root.public();
        ensure!(creator.id != pool, "the creator cannot be the root");
        let root_device = Device { id: pool, seal: root_seal(root).public(), name: "Recovery code".into() };
        let mut log = Log::new(pool);
        log.push(root, Body::Add { device: root_device.clone(), role: Role::Admin }, now)?;
        log.push(root, Body::Add { device: creator.clone(), role: Role::Admin }, now)?;
        let key: Key = rand::random();
        let kid = key_id(&key);
        let sealed = vec![
            (pool, seal_to(&root_device.seal, &envelope_ctx(&pool, &kid, &pool), &key)?),
            (creator.id, seal_to(&creator.seal, &envelope_ctx(&pool, &kid, &creator.id), &key)?),
        ];
        let ring = seal_bytes(&key, &ring_ctx(&pool, &kid), &postcard::to_stdvec(&Ring::new())?);
        log.push(root, Body::Epoch { number: 1, key: kid, sealed, ring }, now)?;
        Ok((log, key))
    }

    /// Starts a pool as ordered in the console, on the device that carries out the order. The
    /// caller has checked that the order is for this device and has not expired.
    pub fn found(root: &SecretKey, maker: &Device, founding: Founding, now: u64) -> Result<(Log, Key)> {
        founding.validate()?;
        let Action::CreatePool { members, .. } = &founding.create.order.action else { bail!("not a create order") };
        ensure!(founding.create.order.executor == maker.id && members.iter().any(|m| m.device == maker.id && m.seal_key.0 == maker.seal),
            "the order names another device or key");
        let pool = root.public();
        ensure!(members.iter().all(|m| m.device != pool), "a device cannot be the root");
        let root_device = Device { id: pool, seal: root_seal(root).public(), name: "Recovery code".into() };
        let mut to = vec![(pool, root_device.seal)];
        to.extend(members.iter().map(|m| (m.device, m.seal_key.0)));
        let mut log = Log::new(pool);
        log.push(root, Body::Add { device: root_device, role: Role::Admin }, now)?;
        log.push(root, Body::Founding { founding: Box::new(founding) }, now)?;
        let key: Key = rand::random();
        let kid = key_id(&key);
        let sealed = to.iter()
            .map(|(id, seal)| Ok((*id, seal_to(seal, &envelope_ctx(&pool, &kid, id), &key)?)))
            .collect::<Result<_>>()?;
        let ring = seal_bytes(&key, &ring_ctx(&pool, &kid), &postcard::to_stdvec(&Ring::new())?);
        log.push(root, Body::Epoch { number: 1, key: kid, sealed, ring }, now)?;
        ensure!(log.view().role(&maker.id).is_some(), "could not make the pool");
        Ok((log, key))
    }

    /// Records an order for a pool made in the console, and does what follows from it: new
    /// devices get the key, and a removal changes it. The caller has checked that the order is
    /// fresh, and `me` is its executor. Doing it again changes nothing.
    pub fn carry_out(&mut self, me: &SecretKey, signed: SignedOrder, ring: &Ring, now: u64) -> Result<()> {
        let view = self.view();
        let founding = &view.governed.as_ref().context("this pool was not made in the console")?.founding;
        let by = me.public();
        ensure!(view.role(&by).is_some_and(Role::trusted), "only a member with the pool's key can carry this out");
        ensure!(signed.order.executor == by, "the order is for another device");
        founding.approves(&signed)?;
        ensure!(!matches!(signed.order.action, Action::AddDevices { .. }) || view.epoch().is_some_and(|(_, k)| ring.contains_key(&k)), NO_KEY_YET);
        if let Action::AddDevices { members } | Action::AddBackups { members } = &signed.order.action {
            let role = if matches!(signed.order.action, Action::AddBackups { .. }) { Role::Storage } else { Role::Admin };
            for m in members {
                ensure!(m.device != self.pool && !view.removed.contains(&m.device), "a removed device needs a new key to come back");
                ensure!(view.nodes.get(&m.device).is_none_or(|n| n.device.seal == m.seal_key.0), "this device is already known by another key");
                ensure!(!view.nodes.contains_key(&m.device) || view.role(&m.device) == Some(role),
                    "to change whether a device gets the pool's key, remove it and add it again");
            }
        }
        if let Action::RemoveDevice { device } = &signed.order.action {
            ensure!(*device != by, "another device must carry out the removal of this one");
            ensure!(view.nodes.contains_key(device) && *device != self.pool, "not a device of this pool");
        }
        let action = signed.order.action.clone();
        let known = self.ops.values().any(|s| matches!(&s.op.body, Body::Ordered { signed: s } if s.order == signed.order));
        if !known { self.push(me, Body::Ordered { signed: Box::new(signed) }, now)?; }
        let view = self.view();
        match action {
            Action::AddDevices { members } => {
                ensure!(members.iter().all(|m| view.role(&m.device).is_some()), "the devices were not recorded");
                // A pending rotation gives the new key to everybody.
                if view.needs_rotation() { return self.rotate(me, ring, now).map(drop) }
                let lacking = view.without_key(now);
                for m in members.iter().filter(|m| lacking.contains(&m.device)) {
                    self.grant(me, m.device, ring, now)?;
                }
            }
            // Nothing more: they get no key.
            Action::AddBackups { members } => {
                ensure!(members.iter().all(|m| view.role(&m.device) == Some(Role::Storage)), "the backup servers were not recorded");
            }
            Action::RemoveDevice { device } => {
                ensure!(view.removed.contains(&device), "the removal was not recorded");
                // The removal must stand even if nobody has the current key: a member can announce
                // one that nobody was given, and only its removal ends that. Without the
                // key here, another device changes it.
                // For the same reason it stands if the key cannot be changed now. Every member
                // tries that again while it is due.
                if view.needs_rotation() && view.epoch().is_some_and(|(_, k)| ring.contains_key(&k))
                    && let Err(e) = self.rotate(me, ring, now)
                {
                    tracing::warn!("the device was removed, but the pool key was not changed yet: {e:#}");
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The approved orders that let devices into a pool made in the console.
    pub fn admitting(&self) -> Vec<&crate::orders::Order> {
        let Some((by, founding)) = founding(self.pool, &self.ops) else { return vec![] };
        std::iter::once(&founding.create.order)
            .chain(self.ops.values().filter_map(|s| s.order(&by, founding)).map(|s| &s.order)
                .filter(|o| o.action.admits().is_some()))
            .collect()
    }

    /// The latest signed orders that removed a device here. A device says so to the console, which
    /// then need not take the word of the one that carried it out.
    #[cfg(feature = "service")]
    pub fn removal_orders(&self, view: &View) -> Vec<crate::orders::Hex32> {
        let Some((by, founding)) = founding(self.pool, &self.ops) else { return vec![] };
        let mut orders: Vec<_> = self.ops.values().filter_map(|s| s.order(&by, founding)).map(|s| &s.order)
            .filter(|o| matches!(&o.action, Action::RemoveDevice { device } if view.removed.contains(device)))
            .map(|o| (std::cmp::Reverse(o.issued_ms), o.id.0)).collect();
        orders.sort_unstable();
        orders.dedup();
        orders.into_iter().take(16).map(|(_, id)| crate::orders::Hex32(id)).collect()
    }

    #[cfg(feature = "service")]
    pub fn has_order(&self, order: &crate::orders::Order) -> bool {
        self.ops.values().any(|s| matches!(&s.op.body, Body::Ordered { signed } if signed.order == *order))
    }

    /// In a pool made in the console: every order that a passkey signed, and that a device left,
    /// each once. Only devices that the pool knows count, or anybody could add to this.
    fn deciding(&self, view: &View) -> BTreeSet<OpHash> {
        let Some((by, founding)) = founding(self.pool, &self.ops) else { return BTreeSet::new() };
        let mut out = BTreeMap::new();
        for s in self.ops.values().filter(|s| view.nodes.contains_key(&s.op.author)) {
            let what = match &s.op.body {
                Body::Remove { device, .. } if *device == s.op.author => *device.as_bytes(),
                _ => match s.order(&by, founding).and_then(|o| o.order.challenge().ok()) {
                    Some(challenge) => challenge,
                    None => continue,
                },
            };
            out.entry(what).or_insert(s.hash);
        }
        out.into_values().collect()
    }

    /// What a new device needs to see the same members, and who has the current key. It gets the
    /// rest from them. Without every removal it would take a removed device for a member.
    pub fn introduction(&self) -> Log {
        let view = self.view();
        let deciding = self.deciding(&view);
        let current = view.current().map(|e| (e.hash, e.key));
        let mut granted = BTreeSet::new();
        let mut log = self.clone();
        // A member can write anything into the log, so no more than one short grant for each.
        log.ops.retain(|hash, s| s.op.author == self.pool || current.is_some_and(|c| match &s.op.body {
            Body::Epoch { .. } => c.0 == *hash,
            Body::Grant { key, to, sealed } => c.1 == *key && sealed.len() <= 256 && view.role(to).is_some_and(Role::trusted)
                && view.role(&s.op.author).is_some_and(Role::trusted) && granted.insert(*to),
            _ => false,
        }) || deciding.contains(hash) && !matches!(&s.op.body, Body::Ordered { signed } if matches!(signed.order.action, Action::SetDevice { .. })));
        log
    }

    /// In a pool made in the console, orders name devices by key only. Each device says itself
    /// what it is called.
    pub fn name_self(&mut self, me: &SecretKey, device: Device, now: u64) -> Result<()> {
        let view = self.view();
        let role = view.role(&me.public()).filter(|_| view.governed.is_some()).context("not a member of a pool made in the console")?;
        ensure!(device.id == me.public(), "a device can only name itself");
        check_device(&device)?;
        if view.name(&device.id).as_ref() == Some(&device.name) { return Ok(()) }
        self.push(me, Body::Add { device, role }, now).map(drop)
    }

    /// Adds the operations we do not have yet. Returns true if any were kept.
    /// Bad operations are ignored. Over the cap, `trim` decides what stays.
    pub fn merge(&mut self, ops: Vec<SignedOp>) -> bool {
        let mut fresh = Vec::new();
        for s in ops {
            let hash = hash_of(&s);
            if self.ops.contains_key(&hash) {
                continue;
            }
            let Ok(op) = verify(&self.pool, &s) else { continue };
            self.ops.insert(hash, Stored::new(hash, s, op));
            fresh.push(hash);
        }
        self.trim();
        fresh.iter().any(|h| self.ops.contains_key(h))
    }

    /// Anybody can sign any number of operations and any member can pass them on, so
    /// what is dropped from a log that is too long must never be something the view needs.
    /// The root's operations come first, then those of admins and the joins that admitted
    /// somebody, then other members', and those of strangers last. Within a group every
    /// author gets an equal share of the space, so one can only push out its own. Whoever
    /// has an invite can sign joins under any number of names, so only as many as it has
    /// uses count as members here, first those that were given a key.
    /// What decides who is in a pool made in the console ranks with the root's operations:
    /// without it a removed device would be back.
    /// The choice depends only on the set, never on the order it arrived in.
    fn trim(&mut self) {
        let bytes = |ops: &BTreeMap<OpHash, Stored>| ops.values().map(|s| s.signed.size()).sum::<usize>();
        if self.ops.len() <= MAX_OPS && bytes(&self.ops) <= MAX_LOG_BYTES {
            return;
        }
        let view = self.view();
        let sealed: BTreeSet<EndpointId> = view.epochs.iter().flat_map(|e| e.sealed.iter().map(|s| s.0)).collect();
        let granted: BTreeSet<EndpointId> = view.grants.iter().map(|g| g.to).collect();
        let mut by_invite: BTreeMap<EndpointId, Vec<_>> = BTreeMap::new();
        for (id, (invite, _)) in &view.joined {
            by_invite.entry(*invite).or_default().push((!sealed.contains(id), !granted.contains(id), *id));
        }
        let mut extra = BTreeSet::new();
        for (invite, mut list) in by_invite {
            list.sort();
            let uses = view.invites.get(&invite).map_or(0, |i| i.uses as usize);
            extra.extend(list.into_iter().skip(uses).map(|(.., id)| id));
        }
        let mut by_author: BTreeMap<EndpointId, Vec<&Stored>> = BTreeMap::new();
        for s in self.ops.values() {
            by_author.entry(s.op.author).or_default().push(s);
        }
        let deciding = self.deciding(&view);
        let mut ranked = Vec::with_capacity(self.ops.len());
        for (author, mut list) in by_author {
            let node = view.nodes.get(&author).filter(|_| !extra.contains(&author));
            let group = match node {
                _ if author == self.pool => 0,
                Some(_) if view.governed.is_some() && view.removed.contains(&author) => 2,
                Some(n) if n.role == Role::Admin => 1,
                Some(_) => 2,
                None => 3,
            };
            let admits = |s: &Stored| matches!(&s.op.body, Body::Join { .. }) && node.is_some_and(|n| n.floor == s.op.n);
            // The join that counts takes its space first, wherever its counter puts it.
            list.sort_by_key(|s| (!admits(s), s.op.n, s.hash));
            let mut used = 0;
            for s in list {
                ranked.push((if deciding.contains(&s.hash) { 0 } else if admits(s) { group.min(1) } else { group }, used, s.hash, s.signed.size()));
                used += s.signed.size();
            }
        }
        ranked.sort();
        let (mut count, mut total) = (0, 0);
        let keep: BTreeSet<OpHash> = ranked
            .into_iter()
            .take_while(|(.., size)| {
                (count, total) = (count + 1, total + size);
                count <= MAX_OPS && total <= MAX_LOG_BYTES
            })
            .map(|(_, _, hash, _)| hash)
            .collect();
        self.ops.retain(|hash, _| keep.contains(hash));
    }

    pub fn ops(&self) -> Vec<SignedOp> {
        self.ops.values().map(|s| s.signed.clone()).collect()
    }

    /// Every key that was ever sealed to this device, also by operations that do not count, for
    /// reading what this device itself saved. A removal can void the operation that gave it
    /// its key, and its files must not go with that. Never for anything new: what the pool uses
    /// now is up to `View::unlock`. Each key is checked against its ID, so nobody can add another
    /// one under the ID of a key that was used here. Empty for a storage device, also if its
    /// invite stopped counting.
    pub(crate) fn every_key(&self, me: &EndpointId, seal: &SealKey) -> Ring {
        let mut view = self.view();
        if !view.nodes.get(me).map_or_else(|| self.once_trusted(me), |n| n.role.trusted()) { return Ring::new() }
        let device = Device { id: *me, seal: seal.public(), name: String::new() };
        view.nodes.insert(*me, Node { device, role: Role::Reader, parent: None, floor: 0 });
        (view.epochs, view.grants) = (Vec::new(), Vec::new());
        for s in self.ops.values() {
            let author = s.op.author;
            match &s.op.body {
                Body::Epoch { number, key, sealed, ring } => view.epochs.push(EpochRec {
                    author, hash: s.hash, number: *number, key: *key, sealed: sealed.clone(), ring: ring.clone(),
                }),
                Body::Grant { key, to, sealed } if to == me => view.grants.push(GrantRec { author, key: *key, to: *to, sealed: sealed.clone() }),
                _ => {}
            }
        }
        view.unlock(me, seal)
    }

    /// Whether anybody let this device in with a role that gets keys, also if that does not count.
    /// Whoever did may have been removed since, and so may whoever let that one in.
    fn once_trusted(&self, me: &EndpointId) -> bool {
        let used: BTreeSet<EndpointId> = self.ops.values().filter_map(|s| match &s.op.body {
            Body::Join { invite, device, .. } if device.id == *me => Some(*invite),
            _ => None,
        }).collect();
        self.ops.values().filter(|s| s.op.author != *me).any(|s| match &s.op.body {
            Body::Add { device, role } => device.id == *me && role.trusted(),
            Body::Invite { id, role, .. } => role.trusted() && used.contains(id),
            _ => false,
        })
    }

    pub(crate) fn near_cap(&self) -> bool {
        let bytes: usize = self.ops.values().map(|s| s.signed.size()).sum();
        self.ops.len() >= RENEW_MAX_OPS || bytes >= RENEW_MAX_BYTES
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_stdvec(&self.ops()).expect("member log serializes")
    }

    /// Decodes and verifies every operation. Any bad one is an error.
    pub fn decode(pool: EndpointId, bytes: &[u8]) -> Result<Log> {
        let list: Vec<SignedOp> = postcard::from_bytes(bytes).context("damaged member log")?;
        ensure!(list.len() <= MAX_OPS, "member log has too many operations");
        let mut log = Log::new(pool);
        for s in list {
            let hash = hash_of(&s);
            let op = verify(&pool, &s)?;
            log.ops.insert(hash, Stored::new(hash, s, op));
        }
        Ok(log)
    }

    pub fn view(&self) -> View {
        evaluate(self.pool, &self.ops)
    }

    fn next_n(&self, me: &EndpointId) -> Result<u64> {
        self.last(me).0.checked_add(1).ok_or_else(|| anyhow!("operation counter is full"))
    }

    /// Counter and hash of a device's latest operation.
    fn last(&self, device: &EndpointId) -> (u64, OpHash) {
        let own = self.ops.values().filter(|s| s.op.author == *device);
        own.max_by(|a, b| a.op.n.cmp(&b.op.n).then(b.hash.cmp(&a.hash))).map_or((0, [0; 32]), |s| (s.op.n, s.hash))
    }

    /// Where a removal of `device` by somebody else ends its history: at what was seen of it here,
    /// or where it was cut the first time if it was removed before and that was undone, so that
    /// nothing it did since counts.
    fn cut(&self, view: &View, device: &EndpointId) -> Cut {
        let seen = self.last(device);
        let Some(authors) = view.undone.get(device) else { return seen };
        let first = self.ops.values().filter(|s| authors.contains(&s.op.author)).filter_map(|s| match &s.op.body {
            Body::Remove { device: d, upto, last } if d == device => Some((*upto, *last)),
            _ => None,
        }).min();
        // The device may have signed another operation under that same number since, so there the
        // first one decides.
        first.filter(|c| c.0 <= seen.0).unwrap_or(seen)
    }

    /// The operations by one author.
    pub fn by(&self, author: &EndpointId) -> Vec<SignedOp> {
        self.ops.values().filter(|s| s.op.author == *author).map(|s| s.signed.clone()).collect()
    }

    fn push(&mut self, me: &SecretKey, body: Body, now: u64) -> Result<SignedOp> {
        let n = self.next_n(&me.public())?;
        self.push_at(n, me, body, now)
    }

    pub(crate) fn push_at(&mut self, n: u64, me: &SecretKey, body: Body, now: u64) -> Result<SignedOp> {
        let author = me.public();
        let op = Op { author, n, prev: self.last(&author).1, time: now, body };
        let bytes = postcard::to_stdvec(&op)?;
        ensure!(bytes.len() <= MAX_OP_BYTES, "operation too large");
        let sig = me.sign(&sig_message(&self.pool, &bytes)).to_bytes().to_vec();
        let signed = SignedOp { body: bytes, sig };
        ensure!(self.merge(vec![signed.clone()]), "member log is full");
        Ok(signed)
    }

    /// Writes an order down without a look at the pool, as a device does that missed something.
    #[cfg(all(test, feature = "service"))]
    pub(crate) fn write_down(&mut self, me: &SecretKey, signed: SignedOrder) {
        self.push(me, Body::Ordered { signed: Box::new(signed) }, 1).unwrap();
    }

    /// Admin only. Adds a device directly, as the recovery code does.
    pub fn add(&mut self, me: &SecretKey, device: Device, role: Role, now: u64) -> Result<()> {
        let view = self.view();
        ensure!(view.role(&me.public()) == Some(Role::Admin), "only an admin can add a device");
        ensure!(view.governed.is_none() || me.public() == self.pool, USE_CONSOLE);
        ensure!(!view.nodes.contains_key(&device.id), "this device is already known");
        check_device(&device)?;
        self.push(me, Body::Add { device, role }, now).map(drop)
    }

    pub(crate) fn add_enrolled(&mut self, me: &SecretKey, device: Device, role: Role,
        user: EndpointId, grant: OpHash, proof: Vec<u8>, now: u64) -> Result<()> {
        ensure!(self.view().enrollment(me.public(), user) == Some((grant, role)), "permission changed");
        check_enrollment(self.pool, me.public(), user, &device, Some(grant), &proof)?;
        self.add(me, device.clone(), role, now)?;
        let id = device.id;
        self.push(me, Body::EnrolledDevice { device, user, grant, proof }, now)?;
        ensure!(self.view().enrolled.get(&id) == Some(&(user, me.public())), "could not record enrollment");
        Ok(())
    }

    pub(crate) fn approve_device(&mut self, me: &SecretKey, user: EndpointId, device: Device,
        proof: Vec<u8>, epoch: KeyId, role: Role, ring: &Ring, now: u64) -> Result<()> {
        let view = self.view();
        ensure!(view.may_rotate(&me.public()) && !view.needs_rotation(), "only an admin with the current key can approve");
        ensure!(role.trusted(), "storage devices require an invite");
        ensure!(view.epoch().is_some_and(|(_, id)| id == epoch) && ring.contains_key(&epoch), "request expired");
        check_approval(self.pool, me.public(), user, &device, false, &proof)?;
        let id = device.id;
        self.add(me, device.clone(), role, now)?;
        self.push(me, Body::ApprovedDevice { user, device, epoch, proof }, now)?;
        ensure!(self.view().enrolled.get(&id) == Some(&(user, me.public())), "approval not recorded");
        self.grant(me, id, ring, now)
    }

    pub(crate) fn name_user(&mut self, me: &SecretKey, user: EndpointId, name: Option<&str>, ring: &Ring, now: u64) -> Result<()> {
        let view = self.view();
        ensure!(view.role(&me.public()) == Some(Role::Admin), "only an admin can name users");
        ensure!(view.may_rotate(&me.public()) && !view.needs_rotation(), NO_KEY_YET);
        let (_, key) = view.epoch().context(NO_KEY_YET)?;
        let secret = ring.get(&key).context(NO_KEY_YET)?;
        let previous = view.names.get(&user).map(|n| n.hash);
        let sealed = if let Some(name) = name {
            ensure!(valid_name(name), "use 1 to 64 bytes without surrounding spaces or control characters");
            seal_bytes(secret, &name_context(self.pool, user), name.as_bytes())
        } else {
            ensure!(view.names.get(&user).is_some_and(|n| !n.sealed.is_empty()), "user has no name");
            Vec::new()
        };
        let op = self.push(me, Body::UserName { user, previous, key, sealed }, now)?;
        ensure!(self.view().names.get(&user).is_some_and(|n| n.hash == hash_of(&op)), "name not recorded");
        Ok(())
    }

    pub(crate) fn set_enrollment(&mut self, me: &SecretKey, user: EndpointId, role: Option<Role>, now: u64) -> Result<()> {
        let view = self.view();
        let by = me.public();
        ensure!(view.role(&by) == Some(Role::Admin), "only an admin can allow enrollment");
        ensure!(view.governed.is_none(), USE_CONSOLE);
        ensure!(view.keyed.contains(&by), NO_KEY_YET);
        ensure!(role != Some(Role::Storage), "storage devices require an invite");
        let (_, epoch) = view.epoch().context(NO_KEY_YET)?;
        if role.is_some() {
            ensure!(!view.needs_rotation(), "wait for the pool key to change");
            ensure!(view.enrollment(by, user).is_none(), "disable the existing permission first");
        } else {
            ensure!(view.enrollments.contains_key(&(by, user)), "no permission on this admin");
        }
        self.push(me, Body::Enrollment { user, role, epoch }, now).map(drop)
    }

    pub(crate) fn renew_enrollment(&mut self, me: &SecretKey, user: EndpointId, expected: OpHash, now: u64) -> Result<OpHash> {
        let view = self.view();
        let by = me.public();
        let (_, current) = view.epoch().context(NO_KEY_YET)?;
        ensure!(view.revocation_targets(by).is_empty(), "finish revocations first");
        let (grant, role) = view.renewable_enrollment(by, user).context("permission cannot be renewed")?;
        ensure!(grant == expected, "permission changed");
        self.push(me, Body::RenewEnrollment { user, previous: grant }, now)?;
        let op = self.push(me, Body::Enrollment { user, role: Some(role), epoch: current }, now)?;
        let hash = hash_of(&op);
        ensure!(self.view().enrollment(by, user) == Some((hash, role)), "renewed permission not recorded");
        Ok(hash)
    }

    /// Admin only. Returns the invite's secret seed, which is shown to the invitee.
    pub fn invite(&mut self, me: &SecretKey, role: Role, uses: u32, expires: u64, now: u64) -> Result<[u8; 32]> {
        let view = self.view();
        ensure!(view.role(&me.public()) == Some(Role::Admin), "only an admin can invite");
        ensure!(view.governed.is_none(), USE_CONSOLE);
        ensure!(view.keyed.contains(&me.public()), NO_KEY_YET);
        ensure!(uses >= 1, "an invite needs at least one use");
        ensure!(expires > now, "invite expires before it is made");
        let seed: [u8; 32] = rand::random();
        let id = SecretKey::from_bytes(&seed).public();
        let epoch = view.epoch().map_or(0, |(n, _)| n);
        self.push(me, Body::Invite { id, role, expires, uses, epoch }, now)?;
        Ok(seed)
    }

    /// Run by the joining device. Send the result to a member who calls `check_join`.
    pub fn join(&mut self, me: &SecretKey, invite_seed: &[u8; 32], device: Device, now: u64) -> Result<SignedOp> {
        ensure!(device.id == me.public(), "a device can only join as itself");
        check_device(&device)?;
        let invite = SecretKey::from_bytes(invite_seed);
        let proof = invite.sign(&join_message(&self.pool, &device)?).to_bytes().to_vec();
        self.push(me, Body::Join { invite: invite.public(), device, proof }, now)
    }

    // Called on the private copy in change_members. All targets must be removable
    // before writing any removals. Never seal intermediate keys to the other targets.
    pub(crate) fn revoke_enrollment(&mut self, me: &SecretKey, user: EndpointId, ring: &Ring, now: u64) -> Result<usize> {
        let by = me.public();
        let view = self.view();
        ensure!(view.role(&by) == Some(Role::Admin), "only an admin can revoke enrollment");
        let targets: Vec<_> = view.enrolled.iter().filter_map(|(&id, &(owner, _))| (owner == user).then_some(id)).collect();
        let has_permission = view.enrollments.iter().any(|(&(issuer, id), rec)| {
            id == user && (view.enrollment(issuer, user).is_some()
                || (view.may_rotate(&issuer)
                    && view.origin_usable(user, rec.origin)
                    && !view.origin_void_revoked(user, rec.origin)))
        });
        ensure!(!targets.is_empty() || has_permission, "no active permission or enrolled devices for this identity");
        ensure!(!targets.contains(&by), "cannot revoke this device itself; use another admin");
        ensure!(targets.iter().all(|id| view.may_remove(&by, id)), "not allowed to remove every admin device for this identity");
        self.remove_batch(me, &targets, ring, now)?;
        self.push(me, Body::RevokeEnrollment { user }, now)?;
        Ok(targets.len())
    }

    fn remove_batch(&mut self, me: &SecretKey, targets: &[EndpointId], ring: &Ring, now: u64) -> Result<()> {
        let view = self.view();
        ensure!(view.may_rotate(&me.public()) && view.epoch().is_some_and(|(_, key)| ring.contains_key(&key)), NO_KEY_YET);
        for &device in targets {
            let (upto, last) = self.cut(&view, &device);
            self.push(me, Body::Remove { device, upto, last }, now)?;
        }
        let view = self.view();
        ensure!(targets.iter().all(|id| view.removed.contains(id)), "removal not recorded");
        let key = self.rotate(me, ring, now)?;
        ensure!(self.view().epoch().is_some_and(|(_, id)| id == key_id(&key)), "rotation not recorded");
        Ok(())
    }

    pub(crate) fn finish_revocations(&mut self, me: &SecretKey, ring: &Ring, now: u64) -> Result<()> {
        let targets = self.view().revocation_targets(me.public());
        if !targets.is_empty() { self.remove_batch(me, &targets, ring, now)?; }
        Ok(())
    }

    /// Removing a trusted member rotates the key when an admin does it.
    /// A device that leaves itself does not rotate: no admin is involved.
    pub fn remove(&mut self, me: &SecretKey, device: EndpointId, ring: &Ring, now: u64) -> Result<()> {
        let by = me.public();
        let view = self.view();
        ensure!(view.may_remove(&by, &device), "not allowed to remove this device");
        let was_trusted = view.role(&device).is_some_and(Role::trusted);
        // A leaving device keeps all its own operations; others are cut at what we have seen.
        let (upto, last) = if device == by { (self.next_n(&by)?, self.last(&by).1) } else { self.cut(&view, &device) };
        self.push(me, Body::Remove { device, upto, last }, now)?;
        // The removal stands even if the key cannot be changed now, or a member could prevent its
        // own removal. Admins try again while it is due.
        if was_trusted && device != by && self.view().may_rotate(&by) && let Err(e) = self.rotate(me, ring, now) {
            tracing::warn!("the device was removed, but the pool key was not changed yet: {e:#}");
        }
        Ok(())
    }

    /// Makes the removals again that this device made under a number it used twice, and then
    /// changes the key. A copy restored from a backup can do that: it does not know which numbers
    /// it used since. Returns the devices removed.
    pub(crate) fn redo_removals(&mut self, me: &SecretKey, ring: &Ring, now: u64) -> Result<Vec<EndpointId>> {
        let by = me.public();
        let view = self.view();
        let cuts: BTreeMap<EndpointId, Cut> = view.undone.iter().filter(|(_, authors)| authors.contains(&by))
            .map(|(device, _)| (*device, self.cut(&view, device))).collect();
        if cuts.is_empty() { return Ok(Vec::new()) }
        for (&device, &(upto, last)) in &cuts {
            self.push(me, Body::Remove { device, upto, last }, now)?;
        }
        let view = self.view();
        ensure!(cuts.keys().all(|id| view.removed.contains(id)), "removal not recorded");
        if view.may_rotate(&by) && let Err(e) = self.rotate(me, ring, now) {
            tracing::warn!("removals were made again, but the pool key was not changed yet: {e:#}");
        }
        Ok(cuts.into_keys().collect())
    }

    /// Admin only. Starts a new key for all active trusted members. Returns the new key.
    pub fn rotate(&mut self, me: &SecretKey, ring: &Ring, now: u64) -> Result<Key> {
        let by = me.public();
        let view = self.view();
        ensure!(view.role(&by) == Some(Role::Admin), "only an admin can rotate the key");
        ensure!(view.may_rotate(&by), NO_KEY_YET);
        // Every member of a pool made in the console may, also one that was not given a key yet.
        ensure!(view.governed.is_none() || view.epoch().is_none_or(|(_, k)| ring.contains_key(&k)), NO_KEY_YET);
        let number = view
            .epoch()
            .map_or(0, |(n, _)| n)
            .checked_add(1)
            .ok_or_else(|| anyhow!("too many key rotations"))?;
        let key: Key = rand::random();
        let kid = key_id(&key);
        let mut sealed = Vec::new();
        let mut to: Vec<_> = view.members.values().filter(|m| m.role.trusted() && !view.withheld(&m.device.id, now)).collect();
        to.sort_by_key(|m| (m.device.id != by, !view.keyed.contains(&m.device.id)));
        for m in to.into_iter().take(MAX_SEALED) {
            let env = seal_to(&m.device.seal, &envelope_ctx(&self.pool, &kid, &m.device.id), &key)?;
            sealed.push((m.device.id, env));
        }
        // Older keys travel with the new one, so a new member can read old files.
        let ring_sealed = seal_bytes(&key, &ring_ctx(&self.pool, &kid), &postcard::to_stdvec(&view.older_keys(ring))?);
        self.push(me, Body::Epoch { number, key: kid, sealed, ring: ring_sealed }, now)?;
        Ok(key)
    }

    /// Admin only. Sets how long every device keeps old versions.
    pub fn keep_history(&mut self, me: &SecretKey, keep: Keep, now: u64) -> Result<()> {
        let view = self.view();
        ensure!(view.role(&me.public()) == Some(Role::Admin), "only an admin can change how long history is kept");
        ensure!(view.keyed.contains(&me.public()), NO_KEY_YET);
        if view.keep_set() == Some(keep) {
            return Ok(());
        }
        let number = view.keep.map_or(0, |k| k.0).checked_add(1).ok_or_else(|| anyhow!("too many changes to this setting"))?;
        self.push(me, Body::KeepHistory { number, keep }, now).map(drop)
    }

    /// Admin only. Set the pool's copy target, or restore the default. Zero is Extend.
    pub fn set_copies(&mut self, me: &SecretKey, copies: Option<u8>, now: u64) -> Result<()> {
        ensure!(copies.is_none_or(|n| n <= 16), "copies must be 1 to 16, 0 to extend, or default");
        let view = self.view();
        ensure!(view.role(&me.public()) == Some(Role::Admin), "only an admin can change copies");
        ensure!(view.keyed.contains(&me.public()), NO_KEY_YET);
        if view.copies_set() == copies { return Ok(()) }
        let number = view.copies.map_or(0, |c| c.0).checked_add(1).ok_or_else(|| anyhow!("too many changes to this setting"))?;
        let set = self.push(me, Body::SetCopies { number, copies: copies.map(|n| n.max(1)) }, now)?;
        if copies == Some(0) { self.push(me, Body::Extend { set: hash_of(&set) }, now)?; }
        Ok(())
    }

    /// Lets `to` read the current key, for devices that joined after it was made.
    pub fn grant(&mut self, me: &SecretKey, to: EndpointId, ring: &Ring, now: u64) -> Result<()> {
        let by = me.public();
        let view = self.view();
        ensure!(view.role(&by).is_some_and(Role::trusted), "only a trusted member can grant keys");
        ensure!(!view.pending_removals.contains(&to), "enrollment revoked");
        ensure!(!view.undone.contains_key(&to), "this device was removed, and that removal has to be made again");
        let target = view.members.get(&to).ok_or_else(|| anyhow!("not an active member"))?;
        ensure!(target.role.trusted(), "storage members get no keys");
        let (_, kid) = view.epoch().ok_or_else(|| anyhow!("the pool has no key yet"))?;
        let key = ring.get(&kid).ok_or_else(|| anyhow!("this device does not hold the current key"))?;
        let sealed = seal_to(&target.device.seal, &grant_ctx(&self.pool, &kid, &to), key)?;
        self.push(me, Body::Grant { key: kid, to, sealed }, now)?;
        Ok(())
    }
}

fn is_proper_ancestor(nodes: &BTreeMap<EndpointId, Node>, ancestor: &EndpointId, id: &EndpointId) -> bool {
    // Parents are always admitted before their children, so this terminates.
    let mut cur = nodes.get(id).and_then(|n| n.parent);
    while let Some(p) = cur {
        if p == *ancestor {
            return true;
        }
        cur = nodes.get(&p).and_then(|n| n.parent);
    }
    false
}

/// Where a removal ends a device's history: a counter and the operation that has it.
type Cut = (u64, OpHash);

/// The earliest cut made by ancestors of `id`.
fn cut_from(nodes: &BTreeMap<EndpointId, Node>, cands: Option<&Vec<(EndpointId, Cut)>>, id: &EndpointId) -> Option<Cut> {
    cands?.iter().filter(|(author, _)| is_proper_ancestor(nodes, author, id)).map(|(_, cut)| *cut).min()
}

/// The operations that lead up to the one a removal names, oldest first.
fn history<'a>(ops: &'a BTreeMap<OpHash, Stored>, author: &EndpointId, cut: Cut) -> Vec<&'a Stored> {
    let mut out = Vec::new();
    let (mut n, mut at) = (cut.0, cut.1);
    while let Some(s) = ops.get(&at).filter(|s| s.op.author == *author && s.op.n == n && n > 0) {
        out.push(s);
        (n, at) = (n - 1, s.op.prev);
    }
    out.reverse();
    out
}

fn admit(
    nodes: &mut BTreeMap<EndpointId, Node>,
    queue: &mut VecDeque<EndpointId>,
    device: &Device,
    role: Role,
    parent: EndpointId,
    floor: u64,
) -> bool {
    if nodes.contains_key(&device.id) {
        return false;
    }
    nodes.insert(device.id, Node { device: device.clone(), role, parent: Some(parent), floor });
    if role == Role::Admin {
        queue.push_back(device.id);
    }
    true
}

/// The operation that makes this a pool made in the console, if it is one.
fn founding(pool: EndpointId, ops: &BTreeMap<OpHash, Stored>) -> Option<(OpHash, &Founding)> {
    ops.values().find_map(|s| {
        let Body::Founding { founding } = &s.op.body else { return None };
        ops.get(&s.op.prev).filter(|first| first.op.author == pool && first.op.n == 1 && matches!(
            &first.op.body, Body::Add { device, role: Role::Admin } if device.id == pool))?;
        Some((s.hash, &**founding))
    })
}

/// Evaluates a pool made in the console. As `evaluate`, the result depends only on the set.
///
/// 1. The members are those of the order that made the pool, those of every order that adds
///    devices, and those the root added. An order counts if a passkey of the pool signed it for
///    the member that wrote it down. Removing that member later changes nothing: the person
///    approved the order, not the device.
/// 2. A device is out if an order or the root removes it, or if it left. That is final, in
///    whatever order the operations arrive, so an order used late can bring nobody back.
/// 3. Whatever else would change who is in the pool is void.
/// 4. A key counts only while the device that made it is a member. A removed device would
///    otherwise make the next one.
/// 5. A backup server is added by an order of its own, gets no key and decides nothing: it can say
///    what it is called and that it leaves. What else it writes down does not count, also not an
///    order with a passkey. Older versions do not know these devices, and must see the same
///    members with the key.
/// 6. A device that was named both as a member with the key and as a backup server is neither, for
///    good. It may hold the key, so nobody may take it for one that cannot read the files. The key
///    changes once, see `View::key_due_for`. An older puddle goes on giving it the key until it is removed.
///
/// Counters do not matter for any of it. Whoever uses one twice could otherwise take back an
/// order that it wrote down.
fn governed(pool: EndpointId, ops: &BTreeMap<OpHash, Stored>, by: OpHash, founding: &Founding) -> View {
    let mut list: Vec<&Stored> = ops.values().collect();
    list.sort_by_key(|s| (s.op.author, s.op.n, s.hash));
    let mut nodes = BTreeMap::new();
    let mut settings = BTreeMap::new();
    let admit = |nodes: &mut BTreeMap<EndpointId, Node>, device: Device| {
        let parent = (device.id != pool).then_some(pool);
        nodes.entry(device.id).or_insert(Node { device, role: Role::Admin, parent, floor: 0 });
    };
    if let Some(Body::Add { device, .. }) = ops.get(&ops[&by].op.prev).map(|s| &s.op.body) {
        admit(&mut nodes, device.clone());
    }
    let unnamed = |id: EndpointId, seal: [u8; 32]| Device { id, seal, name: id.to_string()[..12].into() };
    let Action::CreatePool { members, copies, .. } = &founding.create.order.action else { unreachable!("checked in check_body") };
    for m in members {
        admit(&mut nodes, unnamed(m.device, m.seal_key.0));
        settings.insert(m.device, m.settings.clone());
    }
    for s in list.iter().filter(|s| s.op.author == pool) {
        if let Body::Add { device, .. } = &s.op.body { admit(&mut nodes, device.clone()); }
    }
    let orders: Vec<&Stored> = list.iter().copied().filter(|s| matches!(s.op.body, Body::Ordered { .. })).collect();
    // Only for an author that is known, since anybody can sign operations and checking is slow.
    fn action<'a>(s: &'a Stored, by: &OpHash, founding: &Founding) -> Option<&'a Action> { Some(&s.order(by, founding)?.order.action) }
    // A new member can write down the next order, so go on until nobody new appears.
    loop {
        let mut fresh = BTreeMap::new();
        for s in &orders {
            if !nodes.contains_key(&s.op.author) { continue }
            let Some(Action::AddDevices { members }) = action(s, &by, founding) else { continue };
            for m in members.iter().filter(|m| !nodes.contains_key(&m.device)) {
                // Orders that disagree on a key would need two approvals. The smallest wins.
                fresh.entry(m.device).and_modify(|old: &mut &crate::orders::OrderMember| if m.seal_key.0 < old.seal_key.0 { *old = m })
                    .or_insert(m);
            }
        }
        if fresh.is_empty() { break }
        for (id, m) in fresh {
            admit(&mut nodes, unnamed(id, m.seal_key.0));
            settings.insert(id, m.settings.clone());
        }
    }

    // Complete before any backup server is looked at, so these are the devices that an older
    // puddle sees. Only they decide anything below.
    let full: BTreeSet<EndpointId> = nodes.keys().copied().collect();
    let mut backups: BTreeMap<EndpointId, &crate::orders::OrderMember> = BTreeMap::new();
    for s in orders.iter().filter(|s| full.contains(&s.op.author)) {
        let Some(Action::AddBackups { members }) = action(s, &by, founding) else { continue };
        for m in members.iter().filter(|m| m.device != pool) {
            backups.entry(m.device).and_modify(|old| if m.seal_key.0 < old.seal_key.0 { *old = m }).or_insert(m);
        }
    }
    let both: BTreeSet<EndpointId> = backups.keys().copied().filter(|id| full.contains(id)).collect();
    for (id, m) in backups.into_iter().filter(|(id, _)| !full.contains(id)) {
        nodes.insert(id, Node { device: unnamed(id, m.seal_key.0), role: Role::Storage, parent: Some(pool), floor: 0 });
        settings.insert(id, m.settings.clone());
    }

    let mut removed = BTreeSet::new();
    for s in &orders {
        if !full.contains(&s.op.author) { continue }
        match action(s, &by, founding) {
            Some(Action::RemoveDevice { device }) => { removed.insert(*device); }
            // In counter order, so the last one stays.
            Some(Action::SetDevice { device, settings: new }) => { settings.insert(*device, new.clone()); }
            _ => {}
        }
    }
    for s in &list {
        if let Body::Remove { device, .. } = &s.op.body && (s.op.author == pool || s.op.author == *device) {
            removed.insert(*device);
        }
    }
    removed.remove(&pool);
    // A stranger can sign that it leaves. Only what the pool knew is worth remembering, but a
    // removal can arrive before the order that adds the device.
    removed.retain(|id| nodes.contains_key(id));

    // Also one that is both: older versions go on using a key it made until it is removed.
    let member = |id: &EndpointId| full.contains(id) && !removed.contains(id);
    let (mut epochs, mut old_epochs, mut grants) = (Vec::new(), Vec::new(), Vec::new());
    let (mut keeps, mut copies_set, mut extends) = (Vec::new(), vec![(0, by, *copies)], BTreeSet::new());
    let mut names = BTreeMap::new();
    for s in list.iter().filter(|s| nodes.contains_key(&s.op.author)) {
        let author = s.op.author;
        match &s.op.body {
            Body::Epoch { number, key, sealed, ring } => {
                let epoch = EpochRec { author, hash: s.hash, number: *number, key: *key, sealed: sealed.clone(), ring: ring.clone() };
                if member(&author) { epochs.push(epoch) } else if full.contains(&author) { old_epochs.push(epoch) }
            }
            Body::Grant { key, to, sealed } if full.contains(&author) => grants.push(GrantRec { author, key: *key, to: *to, sealed: sealed.clone() }),
            Body::KeepHistory { number, keep } if member(&author) => keeps.push((*number, s.hash, *keep)),
            Body::SetCopies { number, copies } if member(&author) => copies_set.push((*number, s.hash, *copies)),
            Body::Extend { set } if member(&author) => { extends.insert(*set); }
            Body::Add { device, .. } if device.id == author && device.seal == nodes[&author].device.seal => {
                names.insert(author, device.name.clone());
            }
            _ => {}
        }
    }
    for (id, name) in names {
        if let Some(node) = nodes.get_mut(&id) { node.device.name = name; }
    }
    let members: BTreeMap<_, _> = nodes.iter().filter(|(id, _)| !removed.contains(*id) && !both.contains(*id))
        .map(|(id, n)| (*id, Member { device: n.device.clone(), role: n.role, #[cfg(test)] by: n.parent.unwrap_or(pool) }))
        .collect();
    let mut epoch_numbers = BTreeMap::new();
    for e in &epochs {
        epoch_numbers.entry(e.key).and_modify(|n: &mut u32| *n = (*n).min(e.number)).or_insert(e.number);
    }
    // The highest number wins. Among equal numbers, the smallest hash wins.
    let keep = keeps.into_iter().max_by_key(|(number, hash, _)| (*number, Reverse(*hash)));
    let copies = copies_set.into_iter().max_by_key(|(number, hash, _)| (*number, Reverse(*hash)));
    View {
        pool,
        keyed: members.iter().filter(|(_, m)| m.role.trusted()).map(|(id, _)| *id).collect(),
        members,
        removed,
        undone: BTreeMap::new(),
        nodes,
        enrolled: BTreeMap::new(),
        revocations: Vec::new(),
        void_revocations: BTreeMap::new(),
        epoch_numbers,
        pending_removals: BTreeSet::new(),
        names: BTreeMap::new(),
        enrollments: BTreeMap::new(),
        invites: BTreeMap::new(),
        invite_uses: BTreeMap::new(),
        joined: BTreeMap::new(),
        epochs,
        grants,
        keep,
        copies,
        extend: copies.is_some_and(|c| extends.contains(&c.1)),
        governed: Some(Governed { founding: founding.clone(), settings, old_epochs, both }),
    }
}

/// Evaluates the set. The result depends only on the set, never on arrival order. A pool made
/// in the console has its own rules, see `governed`. For the others:
///
/// 1. Each author's operations are used in counter order. A counter used twice is
///    dropped entirely, so a removed device cannot rewrite its history with a new
///    operation under an old counter.
/// 2. Admins are walked breadth-first from the root. Their operations and the
///    devices they admit are read in that order, so a removal is known before the
///    device it cuts is read.
/// 3. Devices that are not admins only grant keys and leave.
fn evaluate(pool: EndpointId, ops: &BTreeMap<OpHash, Stored>) -> View {
    if let Some((by, founding)) = founding(pool, ops) {
        return governed(pool, ops, by, founding);
    }
    let mut by_author: BTreeMap<EndpointId, Vec<&Stored>> = BTreeMap::new();
    for s in ops.values() {
        by_author.entry(s.op.author).or_default().push(s);
    }
    let mut valid: BTreeMap<EndpointId, Vec<&Stored>> = BTreeMap::new();
    let mut void_removals = BTreeSet::new();
    for (author, mut list) in by_author {
        list.sort_by_key(|s| (s.op.n, s.hash));
        let mut kept = Vec::with_capacity(list.len());
        let mut i = 0;
        while i < list.len() {
            let mut j = i + 1;
            while j < list.len() && list[j].op.n == list[i].op.n {
                j += 1;
            }
            if j == i + 1 {
                kept.push(list[i]);
            } else {
                void_removals.extend(list[i..j].iter().filter_map(|s| match &s.op.body {
                    Body::Remove { device, .. } if *device != author => Some((author, *device)),
                    _ => None,
                }));
            }
            i = j;
        }
        valid.insert(author, kept);
    }
    let none: Vec<&Stored> = Vec::new();

    // All of them, even under a counter used twice: otherwise a removed admin could take
    // back its own join, and with it everybody it ever let in.
    let mut joins: BTreeMap<EndpointId, Vec<&Stored>> = BTreeMap::new();
    for s in ops.values() {
        if let Body::Join { invite, .. } = &s.op.body {
            joins.entry(*invite).or_default().push(s);
        }
    }

    // The root is only in the pool once it has admitted itself. Without that, the view is empty.
    let root_device = valid.get(&pool).unwrap_or(&none).iter().find_map(|s| match &s.op.body {
        Body::Add { device, role: Role::Admin } if device.id == pool => Some(device.clone()),
        _ => None,
    });
    let mut nodes = BTreeMap::new();
    let mut queue = VecDeque::new();
    if let Some(device) = root_device {
        nodes.insert(pool, Node { device, role: Role::Admin, parent: None, floor: 0 });
        queue.push_back(pool);
    }
    // target -> (author, cut), from admins already read
    let mut candidates: BTreeMap<EndpointId, Vec<(EndpointId, Cut)>> = BTreeMap::new();
    let mut removed = BTreeSet::new();
    let mut enrollments: BTreeMap<(EndpointId, EndpointId), EnrollmentRec> = BTreeMap::new();
    let mut enrolled = BTreeMap::new();
    let mut admission_origins: BTreeMap<EndpointId, Option<KeyId>> = BTreeMap::new();
    let mut revocations = Vec::new();
    let mut admin_cuts: BTreeMap<EndpointId, (u64, Option<(OpHash, u64, u32, KeyId)>)> = BTreeMap::new();
    let mut labels = BTreeMap::new();
    let mut invites: BTreeMap<EndpointId, InviteRec> = BTreeMap::new();
    let mut invite_uses: BTreeMap<EndpointId, u32> = BTreeMap::new();
    let mut joined: BTreeMap<EndpointId, (EndpointId, u64)> = BTreeMap::new();
    let mut epochs = Vec::new();
    let mut grants = Vec::new();
    let mut keeps = Vec::new();
    let mut copies_ops = Vec::new();
    let mut extend_ops = Vec::new();

    while let Some(x) = queue.pop_front() {
        let floor = nodes[&x].floor;
        let limit = cut_from(&nodes, candidates.get(&x), &x);
        let mut list = limit.map_or_else(|| valid.get(&x).unwrap_or(&none).clone(), |c| history(ops, &x, c));
        list.retain(|s| s.op.n > floor);
        let mut cut = limit.map_or(u64::MAX, |c| c.0);
        // Self-leave sets this device's own cutoff. Applied in counter order, and a
        // leave beyond the cutoff it sets is itself ignored.
        if x != pool {
            for s in &list {
                if let Body::Remove { device, upto, .. } = &s.op.body
                    && *device == x && s.op.n <= cut && s.op.n <= *upto
                {
                    cut = cut.min(*upto);
                    removed.insert(x);
                }
            }
        }
        let mut admission = None;
        let mut last_epoch: Option<(OpHash, u64, u32, KeyId)> = None;
        let mut last_renewal: Option<(OpHash, EndpointId, OpHash)> = None;
        for s in &list {
            if s.op.n > cut {
                break;
            }
            match &s.op.body {
                Body::Add { device, role } => {
                    if admit(&mut nodes, &mut queue, device, *role, x, 0) {
                        admission = Some((s.hash, device, *role));
                    }
                }
                Body::ApprovedDevice { device, user, epoch, .. } => {
                    if let Some((hash, added, role)) = admission
                        && hash == s.op.prev && added == device && role.trusted()
                    {
                        enrolled.insert(device.id, (*user, x));
                        admission_origins.insert(device.id, Some(*epoch));
                    }
                }
                Body::EnrolledDevice { device, user, grant, .. } => {
                    // Only attribute the winning admission in this author's chain.
                    // Later disables and key rotations leave its provenance intact.
                    if let Some((hash, added, role)) = admission
                        && hash == s.op.prev && added == device
                        && let Some(rec) = enrollments.get(&(x, *user))
                        && rec.grant == *grant && rec.role == role
                    {
                        enrolled.insert(device.id, (*user, x));
                        admission_origins.insert(device.id, rec.origin);
                    }
                }
                Body::UserName { user, previous, key, sealed } => {
                    labels.entry(*previous).or_insert_with(Vec::new).push((x, *user, UserName {
                        hash: s.hash, key: *key, sealed: sealed.clone(),
                    }));
                }
                Body::RevokeEnrollment { user } => {
                    if let Some((ehash, _, number, key)) = last_epoch
                        && ehash == s.op.prev
                    {
                        revocations.push(RevocationRec { user: *user, by: x, number, key });
                    }
                }
                Body::RenewEnrollment { user, previous } => {
                    last_renewal = Some((s.hash, *user, *previous));
                }
                Body::Invite { id, role, expires, uses, epoch } => {
                    // A reused invite id is ambiguous, so only the first one counts.
                    if invites.contains_key(id) {
                        continue;
                    }
                    invites.insert(*id, InviteRec { expires: *expires, uses: *uses, epoch: *epoch });
                    for j in joins.get(id).map_or(&[][..], Vec::as_slice) {
                        let Body::Join { device, .. } = &j.op.body else { continue };
                        if admit(&mut nodes, &mut queue, device, *role, x, j.op.n) {
                            *invite_uses.entry(*id).or_insert(0) += 1;
                            joined.insert(device.id, (*id, j.op.time));
                        }
                    }
                }
                Body::Remove { device, upto, last } => {
                    if *device != x && *device != pool {
                        candidates.entry(*device).or_default().push((x, (*upto, *last)));
                    }
                }
                Body::Epoch { number, key, sealed, ring } => {
                    last_epoch = Some((s.hash, s.op.n, *number, *key));
                    epochs.push(EpochRec {
                        author: x,
                        hash: s.hash,
                        number: *number,
                        key: *key,
                        sealed: sealed.clone(),
                        ring: ring.clone(),
                    });
                }
                Body::Grant { key, to, sealed } => {
                    grants.push(GrantRec { author: x, key: *key, to: *to, sealed: sealed.clone() })
                }
                Body::KeepHistory { number, keep } => keeps.push((x, (*number, s.hash, *keep))),
                Body::SetCopies { number, copies } => copies_ops.push((x, (*number, s.hash, *copies))),
                Body::Extend { set } => extend_ops.push((x, *set)),
                Body::Enrollment { user, role, epoch } => {
                    match role {
                        Some(role) => {
                            let (origin, renewed) = if let Some((marker, m_user, m_prev)) = last_renewal
                                && marker == s.op.prev
                            {
                                let orig = if m_user == *user
                                    && let Some(prev) = enrollments.get(&(x, *user))
                                    && prev.grant == m_prev
                                {
                                    prev.origin
                                } else {
                                    None
                                };
                                (orig, true)
                            } else {
                                (Some(*epoch), false)
                            };
                            enrollments.insert(
                                (x, *user),
                                EnrollmentRec { epoch: *epoch, grant: s.hash, role: *role, origin, renewed },
                            );
                        }
                        None => { enrollments.remove(&(x, *user)); }
                    }
                }
                // Only in a pool made in the console, or void.
                Body::Founding { .. } | Body::Ordered { .. } => {}
                Body::Join { .. } | Body::Unknown => {}
            }
        }
        if cut < u64::MAX {
            admin_cuts.insert(x, (cut, last_epoch));
        }
    }

    // Non-admins act only by granting keys and by leaving.
    let plain: Vec<EndpointId> =
        nodes.iter().filter(|(id, n)| **id != pool && n.role != Role::Admin).map(|(id, _)| *id).collect();
    for d in plain {
        let (floor, role) = (nodes[&d].floor, nodes[&d].role);
        // Any admin may remove a non-admin, so every removal of it counts.
        let limit = candidates.get(&d).and_then(|c| c.iter().map(|(_, cut)| *cut).min());
        let mut list = limit.map_or_else(|| valid.get(&d).unwrap_or(&none).clone(), |c| history(ops, &d, c));
        list.retain(|s| s.op.n > floor);
        let mut cut = limit.map_or(u64::MAX, |c| c.0);
        for s in &list {
            if let Body::Remove { device, upto, .. } = &s.op.body
                && *device == d && s.op.n <= cut && s.op.n <= *upto
            {
                cut = cut.min(*upto);
                removed.insert(d);
            }
        }
        for s in &list {
            if s.op.n > cut {
                break;
            }
            if let Body::Grant { key, to, sealed } = &s.op.body
                && role.trusted()
            {
                grants.push(GrantRec { author: d, key: *key, to: *to, sealed: sealed.clone() });
            }
        }
    }

    // Checked against the final tree: a removal of an admin counts only from its ancestor,
    // and a removal of anyone else counts whether or not the device was admitted yet.
    for (target, cands) in &candidates {
        if *target == pool {
            continue;
        }
        let admin_target = nodes.get(target).is_some_and(|n| n.role == Role::Admin);
        if cands.iter().any(|(author, _)| !admin_target || is_proper_ancestor(&nodes, author, target)) {
            removed.insert(*target);
        }
    }

    enrolled.retain(|id, _| !removed.contains(id));
    let members = nodes
        .iter()
        .filter(|(id, _)| !removed.contains(*id))
        .map(|(id, n)| {
            (*id, Member { device: n.device.clone(), role: n.role, #[cfg(test)] by: n.parent.unwrap_or(pool) })
        })
        .collect();

    // An invite used too often still lets a device into the list, but honest members give it
    // no key. It must not get around that by setting a key of its own, or shorten the history.
    let keyed = keyed(pool, &epochs, &grants);
    epochs.retain(|e| keyed.contains(&e.author) && (e.number < ABSURD_EPOCH || !removed.contains(&e.author)));
    grants.retain(|g| keyed.contains(&g.author));
    revocations.retain(|r| keyed.contains(&r.by));

    // Collect `RevokeEnrollment` operations that lie beyond a keyed admin's cut (or by an
    // admin whose admission/key grant was cut when its parent admin was removed). These stay
    // void for membership and `pending_removals`, and only stop automatic renewal.
    let mut void_revocations: BTreeMap<EndpointId, (u32, Option<KeyId>)> = BTreeMap::new();
    let cut_keyed_admins: Vec<EndpointId> = admin_cuts.keys().copied().filter(|id| keyed.contains(id)).collect();
    if !cut_keyed_admins.is_empty() {
        let mut admin_floors: BTreeMap<EndpointId, u64> = nodes
            .iter()
            .filter(|(_, n)| n.role == Role::Admin)
            .map(|(&id, n)| (id, n.floor))
            .collect();
        let mut void_keyed: BTreeSet<EndpointId> = keyed.clone();
        let mut void_queue: VecDeque<EndpointId> = cut_keyed_admins.into_iter().collect();
        let mut visited: BTreeSet<EndpointId> = void_queue.iter().copied().collect();
        // One look at an invite's joins is enough. A removed admin could repeat it thousands of times.
        let mut seen_invites: BTreeSet<EndpointId> = BTreeSet::new();
        while let Some(x) = void_queue.pop_front() {
            let floor = admin_floors[&x];
            let (cut_of_x, mut last_ep) = admin_cuts
                .get(&x)
                .filter(|_| keyed.contains(&x))
                .copied()
                .unwrap_or((floor, None));
            for s in valid.get(&x).unwrap_or(&none) {
                if s.op.n <= cut_of_x {
                    continue;
                }
                match &s.op.body {
                    Body::Add { device, role: Role::Admin } if device.id != pool => {
                        admin_floors.entry(device.id).or_insert(0);
                        if void_keyed.contains(&device.id) && visited.insert(device.id) {
                            void_queue.push_back(device.id);
                        }
                    }
                    Body::Invite { id, role: Role::Admin, .. } if seen_invites.insert(*id) => {
                        for j in joins.get(id).map_or(&[][..], Vec::as_slice) {
                            let Body::Join { device, .. } = &j.op.body else { continue };
                            if device.id != pool {
                                admin_floors
                                    .entry(device.id)
                                    .and_modify(|f| *f = (*f).min(j.op.n))
                                    .or_insert(j.op.n);
                                if void_keyed.contains(&device.id) && visited.insert(device.id) {
                                    void_queue.push_back(device.id);
                                }
                            }
                        }
                    }
                    Body::Epoch { number, key, sealed, .. } => {
                        last_ep = Some((s.hash, s.op.n, *number, *key));
                        for (to, _) in sealed {
                            if void_keyed.insert(*to) && admin_floors.contains_key(to) && visited.insert(*to) {
                                void_queue.push_back(*to);
                            }
                        }
                    }
                    Body::Grant { to, .. } => {
                        if void_keyed.insert(*to) && admin_floors.contains_key(to) && visited.insert(*to) {
                            void_queue.push_back(*to);
                        }
                    }
                    Body::RevokeEnrollment { user } => {
                        if let Some((ehash, en, number, key)) = last_ep
                            && ehash == s.op.prev
                            && en.checked_add(1) == Some(s.op.n)
                        {
                            void_revocations
                                .entry(*user)
                                .and_modify(|(max_n, only_key)| {
                                    if number > *max_n {
                                        *max_n = number;
                                        *only_key = Some(key);
                                    } else if number == *max_n && *only_key != Some(key) {
                                        *only_key = None;
                                    }
                                })
                                .or_insert((number, Some(key)));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    // The highest number wins. Among equal numbers, the smallest hash wins.
    let keep = keeps
        .into_iter()
        .filter(|(author, _)| keyed.contains(author))
        .map(|(_, k)| k)
        .max_by_key(|(number, hash, _)| (*number, Reverse(*hash)));
    let copies = copies_ops.into_iter()
        .filter(|(author, _)| keyed.contains(author))
        .map(|(_, c)| c)
        .max_by_key(|(number, hash, _)| (*number, Reverse(*hash)));
    let extend = copies.is_some_and(|c| extend_ops.iter().any(|(author, set)| *set == c.1 && keyed.contains(author)));

    // An offline issuer can race the rotation. Only honor a keyed admin's
    // cutoff, within that admin's normal removal authority. Compare each
    // admission's origin epoch against both lower epoch numbers and competing
    // equal-number epochs under a different key. Never use wall time.
    let mut epoch_numbers: BTreeMap<KeyId, u32> = BTreeMap::new();
    for e in &epochs {
        epoch_numbers.entry(e.key).and_modify(|n| *n = (*n).min(e.number)).or_insert(e.number);
    }
    let mut pending_removals = BTreeSet::new();
    for (&id, &(user, _)) in &enrolled {
        let origin = admission_origins[&id];
        if revocations.iter().any(|r| {
            r.user == user && r.by != id
                && (nodes[&id].role != Role::Admin || is_proper_ancestor(&nodes, &r.by, &id))
                && match origin {
                    None => true,
                    Some(orig_key) => epoch_numbers
                        .get(&orig_key)
                        .is_none_or(|&n| n < r.number || (n == r.number && orig_key != r.key)),
                }
        }) {
            pending_removals.insert(id);
        }
    }
    // Breadth-first traversal visits longer edit chains last. Break ties at
    // each depth by hash, independent of clocks and delivery order. A missing
    // predecessor or one for another ID cannot advance a label.
    let mut names = BTreeMap::new();
    let mut level = labels.remove(&None).unwrap_or_default();
    while !level.is_empty() {
        level.sort_by_key(|(_, _, label)| Reverse(label.hash));
        let mut next = Vec::new();
        for (author, user, label) in level {
            if !keyed.contains(&author) { continue }
            if let Some(children) = labels.remove(&Some(label.hash)) {
                next.extend(children.into_iter().filter(|(_, id, _)| *id == user));
            }
            names.insert(user, label);
        }
        level = next;
    }
    let mut view = View { pool, members, removed, undone: BTreeMap::new(), nodes, enrolled, revocations, void_revocations, epoch_numbers, pending_removals, names, enrollments, invites, invite_uses, joined, epochs, grants, keyed, keep, copies, extend, governed: None };
    // Only from who could remove the device right now. So this gives nobody a power it lacks, and
    // a removed device cannot use it to keep the key from others.
    for (by, device) in void_removals {
        if view.may_remove(&by, &device) { view.undone.entry(device).or_default().insert(by); }
    }
    view
}

/// The devices that were given a key by the root, or by a device that was itself given one
/// that way. Giving a key to a device is how members show that they accept it.
fn keyed(pool: EndpointId, epochs: &[EpochRec], grants: &[GrantRec]) -> BTreeSet<EndpointId> {
    let mut given: BTreeMap<EndpointId, Vec<EndpointId>> = BTreeMap::new();
    for e in epochs {
        given.entry(e.author).or_default().extend(e.sealed.iter().map(|(to, _)| *to));
    }
    for g in grants {
        given.entry(g.author).or_default().push(g.to);
    }
    let mut out = BTreeSet::from([pool]);
    let mut todo = vec![pool];
    while let Some(id) = todo.pop() {
        for to in given.remove(&id).unwrap_or_default() {
            if out.insert(to) {
                todo.push(to);
            }
        }
    }
    out
}

impl View {
    pub fn role(&self, id: &EndpointId) -> Option<Role> {
        self.members.get(id).map(|m| m.role)
    }

    pub(crate) fn user_names(&self, ring: &Ring) -> BTreeMap<EndpointId, String> {
        self.names.iter().filter_map(|(&user, label)| {
            let key = ring.get(&label.key)?;
            let bytes = open_bytes(key, &name_context(self.pool, user), &label.sealed).ok()?;
            let name = String::from_utf8(bytes).ok()?;
            valid_name(&name).then_some((user, name))
        }).collect()
    }

    fn origin_usable(&self, user: EndpointId, origin: Option<KeyId>) -> bool {
        let Some(orig_key) = origin else { return false };
        let Some(&n) = self.epoch_numbers.get(&orig_key) else { return false };
        !self.revocations.iter().any(|r| {
            r.user == user && (n < r.number || (n == r.number && orig_key != r.key))
        })
    }

    fn origin_void_revoked(&self, user: EndpointId, origin: Option<KeyId>) -> bool {
        let Some(orig_key) = origin else { return true };
        let Some(&n) = self.epoch_numbers.get(&orig_key) else { return true };
        self.void_revocations.get(&user).is_some_and(|&(max_n, only_key)| {
            n < max_n || (n == max_n && only_key != Some(orig_key))
        })
    }

    fn grant_usable(&self, user: EndpointId, rec: &EnrollmentRec) -> bool {
        self.origin_usable(user, rec.origin)
            && (!rec.renewed || !self.origin_void_revoked(user, rec.origin))
    }

    /// Only the issuing admin knows if its local permission guard is intact.
    pub(crate) fn issuer_counts(&self) -> BTreeMap<EndpointId, usize> {
        let mut counts = BTreeMap::new();
        let Some((_, current)) = self.epoch() else { return counts };
        if !self.needs_rotation() {
            for (&(by, user), rec) in &self.enrollments {
                if rec.epoch == current && self.may_rotate(&by) && self.grant_usable(user, rec) {
                    *counts.entry(user).or_default() += 1;
                }
            }
        }
        counts
    }

    pub(crate) fn has_competing_revocation(&self, user: EndpointId) -> bool {
        let Some((cur_num, cur_key)) = self.epoch() else { return false };
        self.revocations.iter().any(|r| r.user == user && (cur_num < r.number || (cur_num == r.number && cur_key != r.key)))
    }

    pub(crate) fn renewable_enrollment(&self, admin: EndpointId, user: EndpointId) -> Option<(OpHash, Role)> {
        let rec = self.enrollments.get(&(admin, user))?;
        let (_, current) = self.epoch()?;
        (self.may_rotate(&admin)
            && !self.needs_rotation()
            && rec.epoch != current
            && self.origin_usable(user, rec.origin)
            && !self.origin_void_revoked(user, rec.origin))
        .then_some((rec.grant, rec.role))
    }

    pub(crate) fn has_renewable_enrollment(&self, admin: EndpointId) -> bool {
        let Some((_, current)) = self.epoch() else { return false };
        if !self.may_rotate(&admin) || self.needs_rotation() {
            return false;
        }
        self.enrollments.iter().any(|(&(by, user), rec)| {
            by == admin
                && rec.epoch != current
                && self.origin_usable(user, rec.origin)
                && !self.origin_void_revoked(user, rec.origin)
        })
    }

    pub(crate) fn enrollment(&self, admin: EndpointId, user: EndpointId) -> Option<(OpHash, Role)> {
        let rec = self.enrollments.get(&(admin, user))?;
        (self.role(&admin) == Some(Role::Admin) && self.keyed.contains(&admin)
            && self.epoch()?.1 == rec.epoch && !self.needs_rotation()
            && self.grant_usable(user, rec)).then_some((rec.grant, rec.role))
    }

    pub(crate) fn enrollment_list(&self, admin: EndpointId, enabled: &BTreeMap<EndpointId, OpHash>) -> BTreeMap<EndpointId, Role> {
        let Some((_, current)) = self.epoch() else { return BTreeMap::new() };
        if self.role(&admin) != Some(Role::Admin) || !self.keyed.contains(&admin) || self.needs_rotation() {
            return BTreeMap::new();
        }
        self.enrollments.iter().filter_map(|(&(by, user), rec)| {
            (by == admin
                && rec.epoch == current
                && enabled.get(&user) == Some(&rec.grant)
                && self.grant_usable(user, rec))
            .then_some((user, rec.role))
        }).collect()
    }

    /// Whether this pool was made in the console, where all devices with the key are equal.
    pub fn is_governed(&self) -> bool {
        self.governed.is_some()
    }

    /// Whether this device was let in to hold copies that it cannot read. Also if an order says
    /// that it gets the key, as whoever let it in as a backup server does not trust it.
    pub fn is_blind(&self, id: &EndpointId) -> bool {
        self.role(id) == Some(Role::Storage) || self.governed.as_ref().is_some_and(|g| g.both.contains(id))
    }

    /// Whether this device was let in to read the files, also if it has left or was removed since.
    /// None if it was never let in.
    pub fn was_trusted(&self, id: &EndpointId) -> Option<bool> {
        self.nodes.get(id).map(|n| n.role.trusted() && !self.is_blind(id))
    }

    /// Whether this device is there to hold copies for the others: a storage device, or a
    /// member that the console told to keep everything.
    pub fn keeps_copies(&self, id: &EndpointId) -> bool {
        self.role(id).is_some_and(|role| role == Role::Storage
            || self.governed.as_ref().and_then(|g| g.settings.get(id)).is_some_and(|s| s.keep == KeepMode::All))
    }

    /// How long old versions are kept, if an admin has set it.
    pub fn keep_set(&self) -> Option<Keep> {
        self.keep.map(|k| k.2)
    }

    pub fn copies(&self) -> Option<u8> {
        self.copies.and_then(|c| c.2)
    }

    /// As `Log::set_copies` takes it: zero is Extend.
    pub fn copies_set(&self) -> Option<u8> {
        if self.extends() { Some(0) } else { self.copies() }
    }

    /// Whether files stay on the devices where they were added, and no device makes copies by
    /// itself. A device still drops a copy only if `replicas` others have it.
    pub fn extends(&self) -> bool {
        self.extend && self.copies() == Some(1)
    }

    /// What the console and the apps show: `replicas`, or zero for Extend.
    pub fn copy_choice(&self) -> u8 {
        if self.extends() { 0 } else { self.replicas() }
    }

    /// How many stable devices must have a copy.
    /// Keep the signed setting optional so older logs and resets need no migration.
    pub fn replicas(&self) -> u8 {
        self.copies().unwrap_or(2)
    }

    pub fn keep(&self) -> Keep {
        self.keep_set().unwrap_or_default()
    }

    fn current(&self) -> Option<&EpochRec> {
        // Highest number wins. Among equal numbers, the smallest hash wins.
        self.epochs.iter().max_by(|a, b| a.number.cmp(&b.number).then_with(|| b.hash.cmp(&a.hash)))
    }

    pub fn epoch(&self) -> Option<(u32, KeyId)> {
        self.current().map(|e| (e.number, e.key))
    }

    /// The keys to pass on with a new one: the current key, and then those that members made,
    /// taking turns between the members. A member can make up any number of keys, and may not
    /// crowd out the others with them, or make the operation too large to record.
    fn older_keys(&self, ring: &Ring) -> Ring {
        let mut by_author: BTreeMap<EndpointId, Vec<&EpochRec>> = BTreeMap::new();
        for e in self.all_epochs() { by_author.entry(e.author).or_default().push(e) }
        let mut turns = Vec::new();
        for (author, mut list) in by_author {
            list.sort_by_key(|e| (e.number, e.hash));
            turns.extend(list.into_iter().enumerate().map(|(turn, e)| (turn, !self.members.contains_key(&author), e.number, e.hash, e.key)));
        }
        turns.sort();
        let mut out = Ring::new();
        for id in self.current().map(|e| e.key).into_iter().chain(turns.into_iter().map(|t| t.4)) {
            if out.len() == MAX_RING { break }
            if let Some(key) = ring.get(&id) { out.insert(id, *key); }
        }
        out
    }

    /// The current key was sealed or granted to a device that has since been removed, or that
    /// turned out to be named as a backup server too.
    pub fn needs_rotation(&self) -> bool {
        let Some(e) = self.current() else { return false };
        let sealed_to = e.sealed.iter().map(|(id, _)| id);
        let granted_to = self.grants.iter().filter(|g| g.key == e.key).map(|g| &g.to);
        sealed_to.chain(granted_to).any(|id| self.removed.contains(id))
            || self.governed.iter().flat_map(|g| &g.both).any(|id| self.key_due_for(e, id))
    }

    /// Whether the key has to change because of a device that orders name both ways. An older
    /// puddle takes it for a member and grants it each new key, so a grant alone cannot ask for the
    /// next one: the two would go on for ever. One that left it out, after it had an earlier key,
    /// was the change.
    fn key_due_for(&self, e: &EpochRec, id: &EndpointId) -> bool {
        if self.removed.contains(id) { return false }
        let sealed = |e: &EpochRec| e.sealed.iter().any(|(to, _)| to == id);
        // It can write anything about itself.
        let granted = |key: &KeyId| self.grants.iter().any(|g| g.to == *id && g.author != *id && g.key == *key);
        sealed(e) || granted(&e.key) && !self.all_epochs().any(|old| old.number < e.number && old.author != *id && (sealed(old) || granted(&old.key)))
    }

    pub(crate) fn revocation_targets(&self, by: EndpointId) -> Vec<EndpointId> {
        if !self.may_rotate(&by) { return Vec::new() }
        self.pending_removals.iter().copied().filter(|id| *id != by && self.may_remove(&by, id)).collect()
    }

    /// Whether a device must not be handed the pool's key, because it was let in against
    /// the limits of its invite. Each member checks those when it lets a device in, but a
    /// member that does not play by the rules can add a join later, for instance a storage
    /// device that got hold of a used invite. Which of several joins was the extra one
    /// cannot be told, so none is handed the key unless it already had one. Nor is a device
    /// let in by an admin that has no key itself, which may be such an extra one, or a device
    /// whose removal has to be made again, see `undone`.
    pub fn withheld(&self, id: &EndpointId, now: u64) -> bool {
        if self.pending_removals.contains(id) || self.undone.contains_key(id) { return true }
        if self.keyed.contains(id) || !self.role(id).is_some_and(Role::trusted) {
            return false;
        }
        if self.nodes.get(id).and_then(|n| n.parent).is_some_and(|by| !self.keyed.contains(&by)) {
            return true;
        }
        let Some((invite, at)) = self.joined.get(id) else { return false };
        let Some(inv) = self.invites.get(invite) else { return false };
        let used = self.invite_uses.get(invite).copied().unwrap_or(0);
        used > inv.uses
            || inv.epoch != self.epoch().map_or(0, |(n, _)| n)
            || *at >= inv.expires
            || now > inv.expires.saturating_add(LATE_MS)
    }

    /// Whether this device may start a new key. Others ignore one from an admin without a key.
    pub fn may_rotate(&self, id: &EndpointId) -> bool {
        self.role(id) == Some(Role::Admin) && self.keyed.contains(id)
    }

    /// In a pool made in the console, a removed device can still claim to have given a key.
    fn counts(&self, author: &EndpointId) -> bool {
        self.governed.is_none() || self.role(author).is_some_and(Role::trusted)
    }

    /// Active trusted devices with no way to read the current key, except withheld ones.
    pub fn without_key(&self, now: u64) -> Vec<EndpointId> {
        let current = self.current();
        self.members
            .values()
            .filter(|m| m.role.trusted())
            .map(|m| m.device.id)
            .filter(|id| !self.withheld(id, now))
            .filter(|id| {
                let Some(e) = current else { return true };
                !e.sealed.iter().any(|(s, _)| s == id)
                    && !self.grants.iter().any(|g| g.key == e.key && g.to == *id && self.counts(&g.author))
            })
            .collect()
    }

    /// Whether `by` may remove `device` in this view. Mirrors the rules in `evaluate`.
    pub fn may_remove(&self, by: &EndpointId, device: &EndpointId) -> bool {
        if *device == self.pool || !self.members.contains_key(device) {
            return false;
        }
        if by == device {
            return self.members.contains_key(by);
        }
        if self.role(by) != Some(Role::Admin) || self.governed.is_some() && *by != self.pool {
            return false;
        }
        match self.role(device) {
            Some(Role::Admin) => is_proper_ancestor(&self.nodes, by, device),
            _ => true,
        }
    }

    /// Whether `by` has removals to make again.
    pub(crate) fn must_redo(&self, by: &EndpointId) -> bool {
        self.undone.values().any(|authors| authors.contains(by))
    }

    /// What a device is called, also after it was removed.
    pub fn name(&self, id: &EndpointId) -> Option<String> {
        self.nodes.get(id).map(|n| n.device.name.clone())
    }

    fn all_epochs(&self) -> impl Iterator<Item = &EpochRec> {
        self.epochs.iter().chain(self.governed.iter().flat_map(|g| &g.old_epochs))
    }

    /// Returns the keys this device can open, following rings back to older keys. A
    /// removed device still opens what it was given before, so it can save its files.
    pub fn unlock(&self, me: &EndpointId, seal: &SealKey) -> Ring {
        let mut ring = Ring::new();
        let Some(m) = self.nodes.get(me) else { return ring };
        if !m.role.trusted() || m.device.seal != seal.public() {
            return ring;
        }
        let mut todo = Vec::new();
        for e in self.all_epochs() {
            for (id, env) in &e.sealed {
                if id != me {
                    continue;
                }
                if let Some(key) = open_key(seal, &envelope_ctx(&self.pool, &e.key, me), env)
                    && learn(&mut ring, e.key, key)
                {
                    todo.push(e.key);
                }
            }
        }
        for g in self.grants.iter().filter(|g| g.to == *me) {
            if let Some(key) = open_key(seal, &grant_ctx(&self.pool, &g.key, me), &g.sealed)
                && learn(&mut ring, g.key, key)
            {
                todo.push(g.key);
            }
        }
        let mut by_key: BTreeMap<KeyId, Vec<&EpochRec>> = BTreeMap::new();
        for e in self.all_epochs() {
            by_key.entry(e.key).or_default().push(e);
        }
        while let Some(kid) = todo.pop() {
            let Some(key) = ring.get(&kid).copied() else { continue };
            for e in by_key.get(&kid).map_or(&[][..], Vec::as_slice) {
                let Ok(plain) = open_bytes(&key, &ring_ctx(&self.pool, &kid), &e.ring) else { continue };
                let Ok(older) = postcard::from_bytes::<Ring>(&plain) else { continue };
                for (oid, okey) in older {
                    if learn(&mut ring, oid, okey) {
                        todo.push(oid);
                    }
                }
            }
        }
        ring
    }

    /// Checks a join that a member is accepting in person. The evaluation cannot check
    /// expiry and use count, which depend on when; see `withheld`.
    pub fn check_join(&self, op: &SignedOp, from: &EndpointId, now: u64) -> Result<()> {
        let decoded = verify(&self.pool, op)?;
        ensure!(decoded.author == *from, "the join is not from the device that sent it");
        let Body::Join { invite, device, .. } = &decoded.body else { bail!("not a join") };
        ensure!(device.id == *from, "the join is for another device");
        ensure!(decoded.time <= now.saturating_add(DAY_MS), "the join is dated in the future");
        ensure!(
            !self.members.contains_key(from) && !self.removed.contains(from),
            "this device is already a member or was removed"
        );
        let inv = self.invites.get(invite).ok_or_else(|| anyhow!("no device online knows this invite yet; keep the device that made it online"))?;
        ensure!(now < inv.expires, "this invite has expired");
        let used = self.invite_uses.get(invite).copied().unwrap_or(0);
        ensure!(used < inv.uses, "this invite has already been used");
        let current = self.epoch().map_or(0, |(n, _)| n);
        ensure!(inv.epoch == current, "this invite was cancelled because a member was removed since");
        Ok(())
    }
}

fn open_key(seal: &SealKey, context: &[u8], sealed: &[u8]) -> Option<Key> {
    seal.open(context, sealed).ok()?.try_into().ok()
}

/// Adds a key only if it really has the id it is filed under.
fn learn(ring: &mut Ring, id: KeyId, key: Key) -> bool {
    if key_id(&key) != id || ring.contains_key(&id) {
        return false;
    }
    ring.insert(id, key);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000_000;

    struct Who {
        key: SecretKey,
        seal: SealKey,
        device: Device,
    }

    fn who(name: &str) -> Who {
        let key = SecretKey::generate();
        let seal = SealKey::generate();
        let device = Device { id: key.public(), seal: seal.public(), name: name.into() };
        Who { key, seal, device }
    }

    fn root_seal(root: &SecretKey) -> SealKey {
        SealKey::from_seed(&crate::crypto::derive(&root.to_bytes(), "seal"))
    }

    /// Root, creator (admin) and the first key.
    fn pool() -> (SecretKey, Who, Log, Key) {
        let root = SecretKey::generate();
        let creator = who("creator");
        let (log, key) = Log::create(&root, creator.device.clone(), NOW).unwrap();
        (root, creator, log, key)
    }

    /// Invites `role` with one use, joins from a fresh copy of the log, and admits it.
    fn join(log: &mut Log, admin: &SecretKey, role: Role, name: &str) -> Who {
        let seed = log.invite(admin, role, 1, NOW + DAY_MS, NOW).unwrap();
        let joiner = who(name);
        let mut jl = Log::new(log.pool);
        jl.merge(log.ops());
        let op = jl.join(&joiner.key, &seed, joiner.device.clone(), NOW).unwrap();
        log.view().check_join(&op, &joiner.device.id, NOW).unwrap();
        assert!(log.merge(vec![op]));
        joiner
    }

    fn give_key(log: &mut Log, from: &Who, to: &Who) {
        let ring = ring_of(log, from);
        log.grant(&from.key, to.device.id, &ring, NOW).unwrap();
    }

    fn ring_of(log: &Log, w: &Who) -> Ring {
        log.view().unlock(&w.device.id, &w.seal)
    }

    /// Pushes an operation as if the device had written it, bypassing local checks.
    fn raw(log: &mut Log, key: &SecretKey, body: Body) -> SignedOp {
        log.push(key, body, NOW).unwrap()
    }

    struct Prng(u64);

    impl Prng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn shuffle<T>(&mut self, v: &mut [T]) {
            for i in (1..v.len()).rev() {
                let j = (self.next() % (i as u64 + 1)) as usize;
                v.swap(i, j);
            }
        }
    }

    type Summary = (Vec<(EndpointId, Role)>, Vec<EndpointId>, Option<(u32, KeyId)>);

    fn summary(v: &View) -> Summary {
        (
            v.members.iter().map(|(id, m)| (*id, m.role)).collect(),
            v.removed.iter().copied().collect(),
            v.epoch(),
        )
    }

    #[test]
    fn key_id_is_stable_and_distinct() {
        assert_eq!(key_id(&[1; 32]), key_id(&[1; 32]));
        assert_ne!(key_id(&[1; 32]), key_id(&[2; 32]));
    }

    #[test]
    fn role_text_roundtrip() {
        for r in [Role::Admin, Role::Editor, Role::Reader, Role::Storage] {
            assert_eq!(r.to_string().parse::<Role>().unwrap(), r);
        }
        assert!("root".parse::<Role>().is_err());
        assert!(!Role::Storage.trusted());
        assert!(Role::Reader.trusted() && !Role::Reader.edits());
    }

    #[test]
    fn lifecycle_invite_grant_remove_rotate() {
        let (root, creator, mut log, k1) = pool();
        let v = log.view();
        assert_eq!(v.role(&root.public()), Some(Role::Admin));
        assert_eq!(v.role(&creator.device.id), Some(Role::Admin));
        assert_eq!(v.epoch(), Some((1, key_id(&k1))));
        assert!(!v.needs_rotation());

        let ed = join(&mut log, &creator.key, Role::Editor, "laptop");
        assert_eq!(log.view().role(&ed.device.id), Some(Role::Editor));
        // The creator (already holding the key) grants it to the new editor.
        let creator_ring = ring_of(&log, &creator);
        assert!(creator_ring.contains_key(&key_id(&k1)));
        log.grant(&creator.key, ed.device.id, &creator_ring, NOW).unwrap();
        assert!(ring_of(&log, &ed).contains_key(&key_id(&k1)));

        // Removing rotates the key: the editor loses the new one.
        log.remove(&creator.key, ed.device.id, &creator_ring, NOW).unwrap();
        let v = log.view();
        assert_eq!(v.role(&ed.device.id), None);
        assert!(v.removed.contains(&ed.device.id));
        assert!(!v.needs_rotation());
        assert_eq!(v.epoch().unwrap().0, 2);
        assert!(v.without_key(NOW).is_empty());
        // It keeps what it could read before, and gets nothing new.
        assert_eq!(ring_of(&log, &ed).into_keys().collect::<Vec<_>>(), [key_id(&k1)]);
        // The admin's ring has both keys: the new one sealed for it, and the old one in the ring.
        let r = ring_of(&log, &creator);
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn leaving_removes_without_rotating() {
        let (_root, creator, mut log, _k1) = pool();
        let ed = join(&mut log, &creator.key, Role::Editor, "tablet");
        let ring = ring_of(&log, &creator);
        log.grant(&creator.key, ed.device.id, &ring, NOW).unwrap();
        let ed_ring = ring_of(&log, &ed);
        log.remove(&ed.key, ed.device.id, &ed_ring, NOW).unwrap();
        let v = log.view();
        assert!(v.role(&ed.device.id).is_none());
        assert_eq!(v.epoch().unwrap().0, 1, "a leaving device does not rotate");
        assert!(v.needs_rotation(), "its grant is now to a removed device");
    }

    #[test]
    fn new_joiner_reads_old_keys_through_the_ring() {
        let (_root, creator, mut log, k1) = pool();
        let ring = ring_of(&log, &creator);
        let k2 = log.rotate(&creator.key, &ring, NOW).unwrap();
        assert_ne!(k1, k2);
        let ring = ring_of(&log, &creator);
        assert_eq!(ring.len(), 2);
        let newbie = join(&mut log, &creator.key, Role::Reader, "newbie");
        log.grant(&creator.key, newbie.device.id, &ring, NOW).unwrap();
        let got = ring_of(&log, &newbie);
        assert!(got.contains_key(&key_id(&k1)) && got.contains_key(&key_id(&k2)));
    }

    #[test]
    fn storage_member_never_gets_a_key() {
        let (_root, creator, mut log, _k1) = pool();
        let st = join(&mut log, &creator.key, Role::Storage, "server");
        let ring = ring_of(&log, &creator);
        assert!(log.grant(&creator.key, st.device.id, &ring, NOW).is_err());
        // Even a forged grant to storage is not unlocked.
        let kid = log.view().epoch().unwrap().1;
        let sealed = seal_to(&st.device.seal, &grant_ctx(&log.pool, &kid, &st.device.id), &ring[&kid]).unwrap();
        raw(&mut log, &creator.key, Body::Grant { key: kid, to: st.device.id, sealed });
        assert!(ring_of(&log, &st).is_empty());
        // And the rotation seals to trusted members only.
        log.rotate(&creator.key, &ring, NOW).unwrap();
        let v = log.view();
        assert!(v.without_key(NOW).is_empty());
        assert!(v.current().unwrap().sealed.iter().all(|(id, _)| *id != st.device.id));
    }

    #[test]
    fn removed_member_cannot_unlock_new_key() {
        let (_root, creator, mut log, _k1) = pool();
        let ed = join(&mut log, &creator.key, Role::Editor, "old phone");
        let ring = ring_of(&log, &creator);
        log.grant(&creator.key, ed.device.id, &ring, NOW).unwrap();
        log.remove(&creator.key, ed.device.id, &ring, NOW).unwrap();
        let k2 = log.view().epoch().unwrap().1;
        assert!(!log.view().current().unwrap().sealed.iter().any(|(id, _)| *id == ed.device.id));
        assert!(!ring_of(&log, &ed).contains_key(&k2));
    }

    #[test]
    fn recovery_seed_unlocks_the_pool() {
        let (root, creator, mut log, k1) = pool();
        let ring = ring_of(&log, &creator);
        log.rotate(&creator.key, &ring, NOW).unwrap();
        let recovery = Who {
            device: Device { id: root.public(), seal: root_seal(&root).public(), name: "Recovery code".into() },
            key: root.clone(),
            seal: root_seal(&root),
        };
        let r = ring_of(&log, &recovery);
        assert!(r.contains_key(&key_id(&k1)));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn merging_in_random_orders_gives_identical_views() {
        let (root, creator, mut log, _k1) = pool();
        let ed = join(&mut log, &creator.key, Role::Editor, "ed");
        let rd = join(&mut log, &creator.key, Role::Reader, "rd");
        let ring = ring_of(&log, &creator);
        log.grant(&creator.key, ed.device.id, &ring, NOW).unwrap();
        log.remove(&creator.key, rd.device.id, &ring, NOW).unwrap();
        let ring = ring_of(&log, &creator);
        log.rotate(&root, &ring, NOW).unwrap();
        let ops = log.ops();
        let want = Log::decode(log.pool, &log.encode()).unwrap().encode();
        let mut prng = Prng(7);
        for _ in 0..5 {
            let mut shuffled = ops.clone();
            prng.shuffle(&mut shuffled);
            let mut other = Log::new(log.pool);
            for chunk in shuffled.chunks(3) {
                other.merge(chunk.to_vec());
            }
            assert_eq!(other.encode(), want);
            assert_eq!(summary(&other.view()), summary(&log.view()));
        }
    }

    fn join_op(log: &Log, seed: &[u8; 32], name: &str) -> (SignedOp, EndpointId) {
        let joiner = who(name);
        let mut jl = Log::new(log.pool);
        jl.merge(log.ops());
        let op = jl.join(&joiner.key, seed, joiner.device.clone(), NOW).unwrap();
        (op, joiner.device.id)
    }

    #[test]
    fn leave_that_cuts_its_own_counter_is_ignored() {
        let (_root, creator, mut log, _k1) = pool();
        let ed = join(&mut log, &creator.key, Role::Editor, "ed");
        raw(&mut log, &ed.key, Body::Remove { device: ed.device.id, upto: 0, last: [0; 32] });
        assert!(log.view().role(&ed.device.id).is_some(), "upto is below the leave's own counter");
    }

    #[test]
    fn operations_before_a_join_do_not_count() {
        let (_root, creator, mut log, _k1) = pool();
        let seed = log.invite(&creator.key, Role::Reader, 1, NOW + DAY_MS, NOW).unwrap();
        let joiner = who("pre");
        // The joiner signs a grant (n=1) before its join (n=2), offline.
        let mut jl = Log::new(log.pool);
        jl.merge(log.ops());
        let junk = vec![0u8; 80];
        raw(&mut jl, &joiner.key, Body::Grant { key: [0; 16], to: creator.device.id, sealed: junk });
        let join_op = jl.join(&joiner.key, &seed, joiner.device.clone(), NOW).unwrap();
        log.merge(jl.ops());
        log.merge(vec![join_op]);
        let v = log.view();
        assert_eq!(v.role(&joiner.device.id), Some(Role::Reader));
        assert!(v.grants.is_empty(), "the grant predates the join");
    }

    #[test]
    fn mutual_removal_keeps_the_ancestor() {
        let (root, creator, mut log, _k1) = pool();
        // creator is the root's child; c is creator's child.
        let c = join(&mut log, &creator.key, Role::Admin, "c");
        assert_eq!(log.view().members[&c.device.id].by, creator.device.id);
        // c tries to remove its parent: not allowed.
        assert!(!log.view().may_remove(&c.device.id, &creator.device.id));
        raw(&mut log, &c.key, Body::Remove { device: creator.device.id, upto: 100, last: [0; 32] });
        assert!(log.view().role(&creator.device.id).is_some());
        // The parent removes the child: allowed.
        let ring = ring_of(&log, &creator);
        log.remove(&creator.key, c.device.id, &ring, NOW).unwrap();
        assert!(log.view().role(&c.device.id).is_none());
        assert!(log.view().role(&root.public()).is_some());
    }

    #[test]
    fn sibling_admins_cannot_remove_each_other() {
        // Both were added by the root, so neither is the other's ancestor.
        let (root, _creator, mut log, _k1) = pool();
        let a = who("a");
        let b = who("b");
        raw(&mut log, &root, Body::Add { device: a.device.clone(), role: Role::Admin });
        raw(&mut log, &root, Body::Add { device: b.device.clone(), role: Role::Admin });
        raw(&mut log, &a.key, Body::Remove { device: b.device.id, upto: 10, last: [0; 32] });
        assert!(log.view().role(&b.device.id).is_some());
    }

    #[test]
    fn junior_cannot_remove_senior() {
        let (root, creator, mut log, _k1) = pool();
        let senior = join(&mut log, &creator.key, Role::Admin, "senior");
        give_key(&mut log, &creator, &senior);
        let junior = join(&mut log, &senior.key, Role::Admin, "junior");
        assert!(!log.view().may_remove(&junior.device.id, &senior.device.id));
        raw(&mut log, &junior.key, Body::Remove { device: senior.device.id, upto: 100, last: [0; 32] });
        assert!(log.view().role(&senior.device.id).is_some());
        // The root can remove anyone, including its own grandchildren.
        let ring = ring_of(&log, &creator);
        log.remove(&root, junior.device.id, &ring, NOW).unwrap();
        assert!(log.view().role(&junior.device.id).is_none());
    }

    #[test]
    fn root_cannot_be_removed() {
        let (root, creator, mut log, _k1) = pool();
        assert!(!log.view().may_remove(&creator.device.id, &root.public()));
        assert!(!log.view().may_remove(&root.public(), &root.public()));
        raw(&mut log, &creator.key, Body::Remove { device: root.public(), upto: 100, last: [0; 32] });
        raw(&mut log, &root, Body::Remove { device: root.public(), upto: 100, last: [0; 32] });
        assert!(log.view().role(&root.public()).is_some());
    }

    #[test]
    fn removed_admin_later_invites_are_ignored() {
        let (root, creator, mut log, _k1) = pool();
        let c = join(&mut log, &creator.key, Role::Admin, "c");
        give_key(&mut log, &creator, &c);
        let early_seed = log.invite(&c.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        // Written after the removal point: the root's cutoff is the last counter it saw.
        let late_seed = log.invite(&c.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        let (n, tip) = log.last(&c.device.id);
        let last = log.ops[&tip].op.prev;
        raw(&mut log, &root, Body::Remove { device: c.device.id, upto: n - 1, last });
        let (early, early_dev) = join_op(&log, &early_seed, "early joiner");
        let (late, late_dev) = join_op(&log, &late_seed, "late joiner");
        log.merge(vec![early, late]);
        let v = log.view();
        assert!(v.members.contains_key(&early_dev));
        assert!(!v.members.contains_key(&late_dev));
    }

    #[test]
    fn two_admins_removing_different_devices_needs_rotation_until_rotated() {
        let (root, creator, mut log, _k1) = pool();
        let a = join(&mut log, &creator.key, Role::Admin, "a");
        let b = join(&mut log, &creator.key, Role::Admin, "b");
        let d1 = join(&mut log, &creator.key, Role::Editor, "d1");
        let d2 = join(&mut log, &creator.key, Role::Editor, "d2");
        let ring = ring_of(&log, &creator);
        for w in [&a, &b, &d1, &d2] {
            log.grant(&creator.key, w.device.id, &ring, NOW).unwrap();
        }
        let base = log.ops();

        let mut la = Log::new(log.pool);
        la.merge(base.clone());
        let ring_a = ring_of(&la, &a);
        la.remove(&a.key, d1.device.id, &ring_a, NOW).unwrap();

        let mut lb = Log::new(log.pool);
        lb.merge(base.clone());
        let ring_b = ring_of(&lb, &b);
        lb.remove(&b.key, d2.device.id, &ring_b, NOW).unwrap();

        la.merge(lb.ops());
        let v = la.view();
        assert!(v.removed.contains(&d1.device.id) && v.removed.contains(&d2.device.id));
        assert!(v.needs_rotation(), "one of the two competing keys is sealed to a removed device");

        let ring_r = ring_of(&la, &a);
        la.rotate(&a.key, &ring_r, NOW).unwrap();
        assert!(!la.view().needs_rotation());
        let _ = root;
    }

    #[test]
    fn epoch_from_non_admin_is_ignored() {
        let (_root, creator, mut log, _k1) = pool();
        let ed = join(&mut log, &creator.key, Role::Editor, "ed");
        let before = log.view().epoch();
        let kid = [9u8; 16];
        raw(&mut log, &ed.key, Body::Epoch { number: 50, key: kid, sealed: vec![], ring: vec![] });
        assert_eq!(log.view().epoch(), before);
    }

    #[test]
    fn editor_cannot_remove_another_device() {
        let (_root, creator, mut log, _k1) = pool();
        let ed = join(&mut log, &creator.key, Role::Editor, "ed");
        let rd = join(&mut log, &creator.key, Role::Reader, "rd");
        assert!(!log.view().may_remove(&ed.device.id, &rd.device.id));
        raw(&mut log, &ed.key, Body::Remove { device: rd.device.id, upto: 100, last: [0; 32] });
        assert!(log.view().role(&rd.device.id).is_some());
    }

    #[test]
    fn check_join_rules() {
        let (_root, creator, mut log, _k1) = pool();
        let view_now = |log: &Log| log.view();
        let seed = log.invite(&creator.key, Role::Editor, 1, NOW + 10, NOW).unwrap();
        let (op, dev) = join_op(&log, &seed, "x");
        // Expired.
        assert!(view_now(&log).check_join(&op, &dev, NOW + 10).is_err());
        // Dated more than a day in the future.
        assert!(view_now(&log).check_join(&op, &dev, NOW - 2 * DAY_MS).is_err());
        // Wrong sender.
        assert!(view_now(&log).check_join(&op, &creator.device.id, NOW).is_err());
        // Valid.
        view_now(&log).check_join(&op, &dev, NOW).unwrap();
        log.merge(vec![op.clone()]);
        // Already a member.
        assert!(view_now(&log).check_join(&op, &dev, NOW).is_err());

        // Single-use invite is used up by another device.
        let (op2, dev2) = join_op(&log, &seed, "y");
        assert!(view_now(&log).check_join(&op2, &dev2, NOW).is_err());
    }

    #[test]
    fn check_join_fails_after_a_removal_changes_the_epoch() {
        let (_root, creator, mut log, _k1) = pool();
        let other = join(&mut log, &creator.key, Role::Editor, "other");
        let seed = log.invite(&creator.key, Role::Reader, 3, NOW + DAY_MS, NOW).unwrap();
        let ring = ring_of(&log, &creator);
        log.remove(&creator.key, other.device.id, &ring, NOW).unwrap();
        let (op, dev) = join_op(&log, &seed, "late");
        let err = log.view().check_join(&op, &dev, NOW).unwrap_err().to_string();
        assert!(err.contains("cancelled"), "{err}");
    }

    #[test]
    fn join_rejects_a_device_that_is_not_the_signer() {
        let (_root, creator, mut log, _k1) = pool();
        let seed = log.invite(&creator.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        let joiner = who("x");
        let other = who("other");
        assert!(log.join(&other.key, &seed, joiner.device.clone(), NOW).is_err());
    }

    #[test]
    fn bad_names_are_refused() {
        let (_root, creator, mut log, _k1) = pool();
        let seed = log.invite(&creator.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        let mut bad = who("ok");
        bad.device.name = "line\nbreak".into();
        assert!(log.join(&bad.key, &seed, bad.device.clone(), NOW).is_err());
        bad.device.name = "x".repeat(65);
        assert!(log.join(&bad.key, &seed, bad.device.clone(), NOW).is_err());
    }

    #[test]
    fn forged_signature_proof_and_pool_are_rejected() {
        let (_root, creator, mut log, _k1) = pool();
        // Signature from another key.
        let op = log.push(&creator.key, Body::Remove { device: creator.device.id, upto: 0, last: [0; 32] }, NOW).unwrap();
        let mut log2 = Log::new(log.pool);
        let mut bad = op.clone();
        let last = bad.sig.last_mut().unwrap();
        *last ^= 1;
        assert!(!log2.merge(vec![bad]));
        // Body changed after signing.
        let mut tampered = op.clone();
        let idx = tampered.body.len() / 2;
        tampered.body[idx] ^= 0x40;
        assert!(!log2.merge(vec![tampered]));
        // A join whose proof is not the invite key's signature.
        let seed = log.invite(&creator.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        let invite_id = SecretKey::from_bytes(&seed).public();
        let joiner = who("forger");
        let fake = SecretKey::generate().sign(&join_message(&log.pool, &joiner.device).unwrap()).to_bytes().to_vec();
        let body = Body::Join { invite: invite_id, device: joiner.device.clone(), proof: fake };
        let op = Op { author: joiner.device.id, n: 1, prev: [0; 32], time: NOW, body };
        let bytes = postcard::to_stdvec(&op).unwrap();
        let sig = joiner.key.sign(&sig_message(&log.pool, &bytes)).to_bytes().to_vec();
        assert!(!log.merge(vec![SignedOp { body: bytes, sig }]));
        // Operations of another pool.
        let other_root = SecretKey::generate();
        let (other_log, _) = Log::create(&other_root, who("x").device, NOW).unwrap();
        assert!(!log.merge(other_log.ops()));
        assert!(!log2.merge(other_log.ops()));
        assert!(log2.ops().is_empty(), "nothing forged was accepted");
    }

    #[test]
    fn garbage_and_non_canonical_bytes_are_rejected() {
        let (_root, creator, log, _k1) = pool();
        let pool_id = log.pool;
        let mut l = Log::new(pool_id);
        let garbage = SignedOp { body: vec![0xff; 40], sig: vec![0; 64] };
        assert!(!l.merge(vec![garbage]));
        let too_big = SignedOp { body: vec![0; MAX_OP_BYTES + 1], sig: vec![0; 64] };
        assert!(!l.merge(vec![too_big]));
        // Valid signature over a body with trailing junk: accepted by postcard, refused as non-canonical.
        let op = Op { author: creator.device.id, n: 99, prev: [0; 32], time: NOW, body: Body::Remove { device: creator.device.id, upto: 0, last: [0; 32] } };
        let mut bytes = postcard::to_stdvec(&op).unwrap();
        bytes.push(0);
        let sig = creator.key.sign(&sig_message(&pool_id, &bytes)).to_bytes().to_vec();
        assert!(!l.merge(vec![SignedOp { body: bytes, sig }]));
        assert!(l.ops().is_empty());
        assert!(Log::decode(pool_id, &[0xff; 10]).is_err());
        assert!(Log::decode(pool_id, &[]).is_err());
        assert!(Log::decode(pool_id, &log.encode()).is_ok());
    }

    #[test]
    fn decode_refuses_a_log_with_a_bad_operation() {
        let (_root, _creator, log, _k1) = pool();
        let mut ops = log.ops();
        ops[0].sig[0] ^= 1;
        let bytes = postcard::to_stdvec(&ops).unwrap();
        assert!(Log::decode(log.pool, &bytes).is_err());
    }

    /// An operation of a kind this version does not know, the author's next one.
    fn newer(log: &Log, key: &SecretKey, kind: u32, rest: &[u8]) -> SignedOp {
        let (n, prev) = log.last(&key.public());
        let mut body = postcard::to_stdvec(&(key.public(), n + 1, prev, NOW, kind)).unwrap();
        body.extend(rest);
        let sig = key.sign(&sig_message(&log.pool, &body)).to_bytes().to_vec();
        SignedOp { body, sig }
    }

    #[test]
    fn user_labels_are_encrypted_and_converge_after_offline_edits() {
        let (_, a, mut log, _) = pool();
        let b = join(&mut log, &a.key, Role::Admin, "other");
        give_key(&mut log, &a, &b);
        let u = who("person").device.id;
        let v = who("second").device.id;
        let ring = ring_of(&log, &a);
        let label = "Private display name";
        for id in [u, v] {
            log.name_user(&a.key, id, Some(label), &ring, NOW).unwrap();
        }
        assert!(!log.encode().windows(label.len()).any(|w| w == label.as_bytes()));
        assert!(log.view().user_names(&Ring::new()).is_empty());
        assert_eq!(log.view().user_names(&ring).len(), 2);
        assert!(log.view().issuer_counts().is_empty());
        let mut other = log.clone();
        log.name_user(&a.key, u, Some("Alice"), &ring, NOW + 200).unwrap();
        other.name_user(&b.key, u, Some("Bob"), &ring, NOW - 100).unwrap();
        let edits = log.ops();
        log.merge(other.ops());
        other.merge(edits);
        assert_eq!(log.view().user_names(&ring), other.view().user_names(&ring));
        assert!(matches!(log.view().user_names(&ring)[&u].as_str(), "Alice" | "Bob"));
        other.name_user(&b.key, u, None, &ring, NOW - 200).unwrap();
        other.rotate(&b.key, &ring, NOW).unwrap();
        let mut replay = Log::new(log.pool);
        for op in other.ops().into_iter().rev() { replay.merge(vec![op]); }
        let names = replay.view().user_names(&ring_of(&replay, &a));
        assert_eq!(names, BTreeMap::from([(v, label.to_owned())]));
        assert_eq!(Log::decode(log.pool, &replay.encode()).unwrap().view().user_names(&ring), names);
    }

    #[test]
    fn names_require_a_keyed_admin_and_are_bound_to_one_id() {
        let (_, a, mut log, _) = pool();
        let reader = join(&mut log, &a.key, Role::Reader, "reader");
        give_key(&mut log, &a, &reader);
        let b = join(&mut log, &a.key, Role::Admin, "waiting");
        let ring = ring_of(&log, &a);
        let id = who("person").device.id;
        for bad in ["", " leading", "trailing ", "a\nb", "a\u{202e}b", &"é".repeat(33)] {
            assert!(log.name_user(&a.key, id, Some(bad), &ring, NOW).is_err());
        }
        let key = log.view().epoch().unwrap().1;
        let sealed = seal_bytes(&ring[&key], &name_context(log.pool, id), b"Private");
        for author in [&reader, &b] {
            assert!(log.name_user(&author.key, id, Some("Private"), &ring, NOW).is_err());
            raw(&mut log, &author.key, Body::UserName { user: id, previous: None, key, sealed: sealed.clone() });
        }
        raw(&mut log, &a.key, Body::UserName { user: reader.device.id, previous: None, key, sealed });
        assert!(log.view().user_names(&ring).is_empty());
    }

    #[test]
    fn approval_is_bound_to_one_device_issuer_and_action_and_expires_on_rotation() {
        let (_, a, mut log, _) = pool();
        let u = who("person");
        let phone = who("phone");
        let admin = a.device.id;
        let user = u.device.id;
        let epoch = log.view().epoch().unwrap().1;
        let ring = ring_of(&log, &a);
        let msg = approval_message(log.pool, admin, &phone.device, false).unwrap();
        let proof = u.key.sign(&msg).to_bytes().to_vec();
        assert!(check_approval(log.pool, admin, user, &phone.device, true, &proof).is_err());
        assert!(check_approval(admin, admin, user, &phone.device, false, &proof).is_err());
        assert!(check_approval(log.pool, user, user, &phone.device, false, &proof).is_err());
        assert!(check_enrollment(log.pool, admin, user, &phone.device, None, &proof).is_err());
        let mut changed = phone.device.clone();
        changed.seal = a.device.seal;
        assert!(log.approve_device(&a.key, user, changed, proof.clone(), epoch, Role::Reader, &ring, NOW).is_err());
        let mut old = log.clone();
        old.rotate(&a.key, &ring, NOW).unwrap();
        assert!(old.approve_device(&a.key, user, phone.device.clone(), proof.clone(), epoch, Role::Reader, &ring, NOW).is_err());
        log.approve_device(&a.key, user, phone.device.clone(), proof, epoch, Role::Reader, &ring, NOW).unwrap();
        let mut replay = Log::new(log.pool);
        for op in log.ops().into_iter().rev() { replay.merge(vec![op]); }
        assert_eq!(replay.view().enrolled.get(&phone.device.id), Some(&(user, admin)));
        assert!(replay.view().enrollment(admin, user).is_none());
        assert!(ring_of(&replay, &phone).contains_key(&epoch));
    }

    fn enroll_person(log: &mut Log, admin: &Who, user: &Who, name: &str) -> Who {
        let d = who(name);
        let issuer = admin.device.id;
        let (grant, role) = log.view().enrollment(issuer, user.device.id).unwrap();
        let msg = enrollment_message(log.pool, issuer, &d.device, Some(grant)).unwrap();
        let proof = user.key.sign(&msg).to_bytes().to_vec();
        log.add_enrolled(&admin.key, d.device.clone(), role, user.device.id, grant, proof, NOW).unwrap();
        give_key(log, admin, &d);
        d
    }

    #[test]
    fn revoke_across_issuers_rotates_once_and_checks_the_whole_group() {
        let (_, a, mut log, _) = pool();
        let b = join(&mut log, &a.key, Role::Admin, "issuer");
        give_key(&mut log, &a, &b);
        let u = who("person");
        let id = u.device.id;
        log.set_enrollment(&a.key, id, Some(Role::Admin), NOW).unwrap();
        log.set_enrollment(&b.key, id, Some(Role::Reader), NOW).unwrap();
        let phone = enroll_person(&mut log, &a, &u, "phone");
        let laptop = enroll_person(&mut log, &b, &u, "laptop");
        let original = log.encode();
        for caller in [&b, &phone, &laptop] {
            let ring = ring_of(&log, caller);
            assert!(log.revoke_enrollment(&caller.key, id, &ring, NOW).is_err());
            assert_eq!(log.encode(), original);
        }
        let ring = ring_of(&log, &a);
        let before = log.view().epoch().unwrap().0;
        assert_eq!(log.revoke_enrollment(&a.key, id, &ring, NOW).unwrap(), 2);
        let (after, key) = log.view().epoch().unwrap();
        assert_eq!(after, before + 1);
        for d in [&phone, &laptop] {
            assert!(log.view().removed.contains(&d.device.id));
            assert!(!ring_of(&log, d).contains_key(&key));
        }
        assert!(ring_of(&log, &b).contains_key(&key));
        assert!(log.view().enrollment(b.device.id, id).is_none());
    }

    #[test]
    fn revocation_marker_cannot_remove_an_admin_outside_the_issuers_subtree() {
        let (_, owner, mut log, _) = pool();
        let issuer = join(&mut log, &owner.key, Role::Admin, "issuer");
        give_key(&mut log, &owner, &issuer);
        let u = who("person");
        log.set_enrollment(&owner.key, u.device.id, Some(Role::Admin), NOW).unwrap();
        let mut offline = log.clone();
        let sibling = enroll_person(&mut offline, &owner, &u, "sibling");
        let ring = ring_of(&log, &issuer);
        log.revoke_enrollment(&issuer.key, u.device.id, &ring, NOW).unwrap();
        log.merge(offline.ops());
        let view = log.view();
        assert!(!view.may_remove(&issuer.device.id, &sibling.device.id));
        assert!(view.revocation_targets(owner.device.id).is_empty());
        assert!(!view.withheld(&sibling.device.id, NOW));
    }

    #[test]
    fn late_enrollment_is_withheld_then_removed_but_new_permission_works() {
        let (_, a, mut log, _) = pool();
        let b = join(&mut log, &a.key, Role::Admin, "issuer");
        give_key(&mut log, &a, &b);
        let u = who("person");
        let id = u.device.id;
        log.set_enrollment(&b.key, id, Some(Role::Editor), NOW).unwrap();
        let mut offline = log.clone();
        let late = enroll_person(&mut offline, &b, &u, "late");
        let ring = ring_of(&log, &a);
        assert_eq!(log.revoke_enrollment(&a.key, id, &ring, NOW - 1).unwrap(), 0);
        let revocation = log.ops();
        log.merge(offline.ops());
        offline.merge(revocation);
        for branch in [&log, &offline] {
            assert_eq!(branch.view().revocation_targets(a.device.id), vec![late.device.id]);
            assert!(branch.view().withheld(&late.device.id, NOW));
        }
        let ring = ring_of(&log, &a);
        assert!(log.grant(&a.key, late.device.id, &ring, NOW).is_err());
        log.finish_revocations(&a.key, &ring, NOW).unwrap();
        assert!(log.view().removed.contains(&late.device.id));
        log.set_enrollment(&b.key, id, Some(Role::Reader), NOW - 2).unwrap();
        let fresh = enroll_person(&mut log, &b, &u, "fresh");
        assert!(log.view().pending_removals.is_empty());
        assert!(ring_of(&log, &fresh).contains_key(&log.view().epoch().unwrap().1));
        offline.merge(log.ops());
        assert_eq!(summary(&offline.view()), summary(&log.view()));
    }

    #[test]
    fn personal_devices_follow_the_admission_through_replay_disable_and_removal() {
        let (_, admin, mut log, _) = pool();
        let user = who("person");
        let phone = who("phone");
        let issuer = admin.device.id;
        let id = user.device.id;
        let invited = join(&mut log, &admin.key, Role::Reader, "phone");
        log.set_enrollment(&admin.key, id, Some(Role::Reader), NOW).unwrap();
        let (grant, role) = log.view().enrollment(issuer, id).unwrap();
        let message = enrollment_message(log.pool, issuer, &phone.device, Some(grant)).unwrap();
        let proof = user.key.sign(&message).to_bytes().to_vec();
        log.add_enrolled(&admin.key, phone.device.clone(), role, id, grant, proof, NOW).unwrap();
        give_key(&mut log, &admin, &phone);
        log.set_enrollment(&admin.key, id, None, NOW - 1).unwrap();
        let mut replay = Log::new(log.pool);
        for op in log.ops().into_iter().rev() { replay.merge(vec![op]); }
        let expected = BTreeMap::from([(phone.device.id, (id, issuer))]);
        assert_eq!(replay.view().enrolled, expected);
        assert_eq!(Log::decode(log.pool, &log.encode()).unwrap().view().enrolled, expected);
        assert!(!replay.view().enrolled.contains_key(&invited.device.id));
        let ring = ring_of(&log, &admin);
        log.remove(&admin.key, phone.device.id, &ring, NOW).unwrap();
        replay.merge(log.ops());
        assert!(replay.view().enrolled.is_empty());
    }

    #[test]
    fn personal_proof_cannot_label_an_unrelated_or_duplicate_add() {
        let (_, admin, mut log, _) = pool();
        let person = who("user");
        let user = person.device.id;
        let device = who("phone").device;
        log.set_enrollment(&admin.key, user, Some(Role::Editor), NOW).unwrap();
        let (grant, _) = log.view().enrollment(admin.device.id, user).unwrap();
        let message = enrollment_message(log.pool, admin.device.id, &device, Some(grant)).unwrap();
        let proof = person.key.sign(&message).to_bytes().to_vec();
        let evidence = Body::EnrolledDevice { device: device.clone(), user, grant, proof };
        log.add(&admin.key, device.clone(), Role::Editor, NOW).unwrap();
        raw(&mut log, &admin.key, Body::EnrolledDevice { device: device.clone(), user, grant, proof: vec![0; 64] });
        assert!(log.view().enrolled.is_empty());
        log.add(&admin.key, who("phone").device, Role::Editor, NOW).unwrap();
        raw(&mut log, &admin.key, evidence.clone());
        raw(&mut log, &admin.key, Body::Add { device, role: Role::Editor });
        raw(&mut log, &admin.key, evidence);
        assert!(log.view().enrolled.is_empty());
    }

    #[test]
    fn enrollment_is_scoped_to_the_issuer_and_key_epoch() {
        let (_, creator, mut log, _) = pool();
        let admin = creator.device.id;
        let user = who("personal").device.id;
        let other = join(&mut log, &creator.key, Role::Admin, "other");
        assert!(log.set_enrollment(&other.key, user, Some(Role::Editor), NOW).is_err());
        give_key(&mut log, &creator, &other);
        assert!(log.set_enrollment(&creator.key, user, Some(Role::Storage), NOW).is_err());
        log.set_enrollment(&creator.key, user, Some(Role::Editor), NOW).unwrap();
        let old = log.view().enrollment(admin, user).unwrap();
        assert_eq!(old.1, Role::Editor);
        assert_eq!(log.view().enrollment(other.device.id, user), None);
        assert!(log.set_enrollment(&creator.key, user, Some(Role::Admin), NOW).is_err());
        log.set_enrollment(&creator.key, user, None, NOW + 4).unwrap();
        assert_eq!(log.view().enrollment(admin, user), None);
        log.set_enrollment(&creator.key, user, Some(Role::Editor), NOW - 1).unwrap();
        let new = log.view().enrollment(admin, user).unwrap();
        assert_ne!(old.0, new.0);
        let mut replay = Log::new(log.pool);
        for op in log.ops().into_iter().rev() {
            replay.merge(vec![op]);
        }
        assert_eq!(replay.view().enrollment(admin, user), Some(new));
        let enabled = BTreeMap::from([(user, new.0)]);
        assert_eq!(replay.view().enrollment_list(admin, &enabled).get(&user), Some(&Role::Editor));
        assert!(replay.view().enrollment_list(admin, &BTreeMap::from([(user, old.0)])).is_empty());
        let ring = ring_of(&log, &creator);
        log.rotate(&creator.key, &ring, NOW).unwrap();
        replay.merge(log.ops());
        assert_eq!(replay.view().enrollment(admin, user), None);
        assert!(replay.view().enrollment_list(admin, &enabled).is_empty());
    }

    #[test]
    fn operations_from_a_newer_puddle_are_passed_on_and_change_nothing() {
        // `KINDS` is one more than the number of the last kind.
        let x = who("x");
        let last = Op { author: x.device.id, n: 1, prev: [0; 32], time: NOW, body: Body::Extend { set: [0; 32] } };
        assert_eq!(read_head(&postcard::to_stdvec(&last).unwrap()).unwrap().1, KINDS - 1);

        let (root, creator, mut log, _k1) = pool();
        let editor = join(&mut log, &creator.key, Role::Editor, "editor");
        let before = summary(&log.view());
        let ops = [newer(&log, &creator.key, KINDS, b"anything"), newer(&log, &editor.key, u32::MAX, b"")];
        assert!(log.merge(ops.to_vec()));
        assert_eq!(summary(&log.view()), before);

        // The device that wrote one goes on, and can still be cut off after it.
        let helper = join(&mut log, &creator.key, Role::Editor, "helper");
        assert!(log.view().members.contains_key(&helper.device.id));
        let (upto, last) = log.last(&creator.device.id);
        raw(&mut log, &root, Body::Remove { device: creator.device.id, upto, last });
        let view = log.view();
        assert!(view.removed.contains(&creator.device.id) && view.members.contains_key(&helper.device.id));

        // Others take the log with them in it, in any order.
        let copy = Log::decode(log.pool, &log.encode()).unwrap();
        assert!(ops.iter().all(|op| copy.ops().contains(op)));
        let mut shuffled = log.ops();
        shuffled.reverse();
        let mut other = Log::new(log.pool);
        other.merge(shuffled);
        assert_eq!(other.encode(), log.encode());
        assert_eq!(summary(&other.view()), summary(&log.view()));
    }

    #[test]
    fn only_the_kind_of_an_operation_may_be_unknown() {
        let (_root, creator, mut log, _k1) = pool();
        let mut forged = newer(&log, &creator.key, KINDS, b"x");
        forged.body.push(0);
        // 7 written in two bytes instead of one.
        let mut long = newer(&log, &creator.key, KINDS, b"");
        long.body.pop();
        long.body.extend([0x87, 0]);
        long.sig = creator.key.sign(&sig_message(&log.pool, &long.body)).to_bytes().to_vec();
        // A kind that is known, with contents that are not.
        let damaged = newer(&log, &creator.key, FIRST_KINDS - 1, &[0xff; 3]);
        for bad in [forged, long, damaged] {
            assert!(verify(&log.pool, &bad).is_err());
            assert!(!log.merge(vec![bad]));
        }
    }

    #[test]
    fn equivocating_counter_drops_both_operations() {
        let (_root, creator, mut log, _k1) = pool();
        let seed = log.invite(&creator.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        assert_eq!(log.view().invites_len(), 1);
        // A second operation with the same counter as the first invite.
        let fork = Op {
            author: creator.device.id,
            n: log.last(&creator.device.id).0,
            prev: [0; 32],
            time: NOW,
            body: Body::Invite { id: SecretKey::from_bytes(&seed).public(), role: Role::Admin, expires: NOW + DAY_MS, uses: 9, epoch: 0 },
        };
        let bytes = postcard::to_stdvec(&fork).unwrap();
        let sig = creator.key.sign(&sig_message(&log.pool, &bytes)).to_bytes().to_vec();
        log.merge(vec![SignedOp { body: bytes, sig }]);
        assert_eq!(log.view().invites_len(), 0, "both counter-n invites are dropped");
    }

    #[test]
    fn a_removed_admin_cannot_rewrite_its_past() {
        let (root, creator, mut log, _k1) = pool();
        let c = join(&mut log, &creator.key, Role::Admin, "c");
        give_key(&mut log, &creator, &c);
        let thief = join(&mut log, &creator.key, Role::Editor, "thief");
        let friend = join(&mut log, &c.key, Role::Editor, "friend");
        let ring = ring_of(&log, &c);
        log.remove(&c.key, thief.device.id, &ring, NOW).unwrap();
        let ring = ring_of(&log, &creator);
        log.remove(&root, c.device.id, &ring, NOW).unwrap();
        let before = log.view();
        assert!(before.role(&thief.device.id).is_none() && before.role(&friend.device.id).is_some());
        // It signs something else under every counter it ever used.
        for n in 1..=log.last(&c.device.id).0 {
            let body = Body::Invite { id: who("x").device.id, role: Role::Admin, expires: NOW + DAY_MS, uses: 9, epoch: 0 };
            let bytes = postcard::to_stdvec(&Op { author: c.device.id, n, prev: [0; 32], time: NOW, body }).unwrap();
            let sig = c.key.sign(&sig_message(&log.pool, &bytes)).to_bytes().to_vec();
            assert!(log.merge(vec![SignedOp { body: bytes, sig }]));
        }
        let after = log.view();
        assert_eq!(after.members.keys().collect::<Vec<_>>(), before.members.keys().collect::<Vec<_>>());
        assert_eq!(after.removed, before.removed);
        assert_eq!(after.invites_len(), before.invites_len());
    }

    #[test]
    fn admin_only_actions() {
        let (_root, creator, mut log, _k1) = pool();
        let ed = join(&mut log, &creator.key, Role::Editor, "ed");
        assert!(log.invite(&ed.key, Role::Reader, 1, NOW + DAY_MS, NOW).is_err());
        let ring = ring_of(&log, &ed);
        assert!(log.rotate(&ed.key, &ring, NOW).is_err());
        assert!(log.invite(&creator.key, Role::Reader, 0, NOW + DAY_MS, NOW).is_err());
        assert!(log.invite(&creator.key, Role::Reader, 1, NOW, NOW).is_err());
    }

    #[test]
    fn extend_lasts_until_the_copies_are_set_again_and_an_older_puddle_makes_one_copy() {
        let (_root, creator, mut log, _k1) = pool();
        let other = join(&mut log, &creator.key, Role::Admin, "other");
        let editor = join(&mut log, &creator.key, Role::Editor, "editor");
        give_key(&mut log, &creator, &other);
        log.set_copies(&creator.key, Some(1), NOW).unwrap();
        assert_eq!((log.view().extends(), log.view().copy_choice()), (false, 1));
        // Nobody else can turn it into Extend.
        let set = log.view().copies.unwrap().1;
        raw(&mut log, &editor.key, Body::Extend { set });
        assert!(!log.view().extends());

        log.set_copies(&creator.key, Some(0), NOW).unwrap();
        let v = log.view();
        assert_eq!((v.extends(), v.copy_choice(), v.copies_set(), v.replicas()), (true, 0, Some(0), 1));
        let n = log.ops().len();
        log.set_copies(&creator.key, Some(0), NOW).unwrap();
        assert_eq!(log.ops().len(), n, "nothing to change");
        // It knows the number, but not the operation after it.
        let mut old = log.clone();
        for s in old.ops.values_mut() {
            if matches!(s.op.body, Body::Extend { .. }) { s.op.body = Body::Unknown }
        }
        let v = old.view();
        assert_eq!((v.extends(), v.replicas()), (false, 1));

        // Two changes made apart: one wins on every device, whatever arrives first.
        let (mut a, mut b) = (log.clone(), log.clone());
        a.set_copies(&creator.key, Some(1), NOW).unwrap();
        b.set_copies(&other.key, Some(3), NOW).unwrap();
        b.set_copies(&other.key, Some(0), NOW).unwrap();
        let (from_a, from_b) = (a.ops(), b.ops());
        a.merge(from_b);
        b.merge(from_a);
        assert_eq!((a.view().copy_choice(), b.view().copy_choice()), (0, 0));
        for n in [1, 2] {
            a.set_copies(&creator.key, Some(n), NOW).unwrap();
            assert_eq!((a.view().extends(), a.view().copy_choice()), (false, n));
            a.set_copies(&creator.key, Some(0), NOW).unwrap();
        }
        a.set_copies(&creator.key, None, NOW).unwrap();
        assert_eq!((a.view().extends(), a.view().copy_choice()), (false, 2));
    }

    #[test]
    fn only_admins_set_how_long_history_is_kept() {
        let (_root, creator, mut log, _k1) = pool();
        let ed = join(&mut log, &creator.key, Role::Editor, "ed");
        let other = join(&mut log, &creator.key, Role::Admin, "other");
        // Not before it has been given the key.
        assert!(log.keep_history(&other.key, Keep::Forever, NOW).is_err());
        give_key(&mut log, &creator, &other);
        assert_eq!((log.view().keep_set(), log.view().keep()), (None, Keep::Days(90)));
        assert!(log.keep_history(&ed.key, Keep::Days(1), NOW).is_err());
        raw(&mut log, &ed.key, Body::KeepHistory { number: 9, keep: Keep::Days(1) });
        assert_eq!(log.view().keep_set(), None);
        assert!(log.keep_history(&creator.key, Keep::Days(0), NOW).is_err());

        // The later change wins, even from a device whose clock is behind.
        log.keep_history(&creator.key, Keep::Days(30), NOW).unwrap();
        log.keep_history(&other.key, Keep::Forever, NOW - 500).unwrap();
        assert_eq!(log.view().keep(), Keep::Forever);
        let count = log.ops().len();
        log.keep_history(&creator.key, Keep::Forever, NOW).unwrap();
        assert_eq!(log.ops().len(), count, "the same value again adds nothing");

        // Changes made apart: every device settles on the same one.
        let (mut a, mut b) = (log.clone(), log.clone());
        a.keep_history(&creator.key, Keep::Days(10), NOW).unwrap();
        b.keep_history(&other.key, Keep::Days(20), NOW).unwrap();
        let (from_a, from_b) = (a.ops(), b.ops());
        a.merge(from_b);
        b.merge(from_a);
        assert_eq!(a.view().keep(), b.view().keep());
        assert_eq!(Log::decode(a.pool, &a.encode()).unwrap().view().keep(), a.view().keep());
    }

    #[test]
    fn pool_replication_defaults_to_two_and_survives_replay() {
        let (_root, creator, mut log, _) = pool();
        let editor = join(&mut log, &creator.key, Role::Editor, "editor");
        let admin = join(&mut log, &creator.key, Role::Admin, "admin");
        assert_eq!(log.view().replicas(), 2);
        assert!(log.set_copies(&admin.key, Some(1), NOW).is_err());
        raw(&mut log, &editor.key, Body::SetCopies { number: 99, copies: Some(1) });
        assert_eq!(log.view().replicas(), 2);
        for (setting, expected) in [(Some(1), 1), (Some(3), 3), (None, 2)] {
            log.set_copies(&creator.key, setting, NOW).unwrap();
            log = Log::decode(log.pool, &log.encode()).unwrap();
            assert_eq!(log.view().replicas(), expected);
        }
    }

    #[test]
    fn copies_setting_is_bounded_admin_only_and_order_independent() {
        let (_root, creator, mut log, _) = pool();
        let editor = join(&mut log, &creator.key, Role::Editor, "editor");
        let other = join(&mut log, &creator.key, Role::Admin, "other");
        give_key(&mut log, &creator, &other);
        assert_eq!(log.view().copies(), None);
        assert!(log.set_copies(&editor.key, Some(2), NOW).is_err());
        assert!(log.set_copies(&creator.key, Some(17), NOW).is_err());
        log.set_copies(&creator.key, Some(2), NOW).unwrap();
        let (mut a, mut b) = (log.clone(), log.clone());
        a.set_copies(&creator.key, None, NOW + 1000).unwrap();
        b.set_copies(&other.key, Some(3), NOW - 1000).unwrap();
        a.merge(b.ops());
        b.merge(a.ops());
        assert_eq!(a.view().copies(), b.view().copies());
        let mut reversed = Log::new(log.pool);
        let mut ops = a.ops();
        ops.reverse();
        reversed.merge(ops);
        assert_eq!(reversed.view().copies(), a.view().copies());
        assert_eq!(Log::decode(log.pool, &a.encode()).unwrap().view().copies(), a.view().copies());
    }

    #[test]
    fn decode_of_an_empty_log_is_valid_and_empty() {
        let pool = SecretKey::generate().public();
        let log = Log::decode(pool, &Log::new(pool).encode()).unwrap();
        assert!(log.ops().is_empty());
        assert!(log.view().members.is_empty());
    }

    impl View {
        fn invites_len(&self) -> usize {
            self.invites.len()
        }
    }


    /// A device that has made up this many operations, ground so that their hashes sort
    /// before most others.
    fn flood(log: &Log, author: &SecretKey, count: usize) -> Vec<SignedOp> {
        let mut ops = Vec::new();
        for n in 1.. {
            let body = Body::Grant { key: [0; 16], to: author.public(), sealed: vec![] };
            let op = Op { author: author.public(), n, prev: [0; 32], time: 0, body };
            let body = postcard::to_stdvec(&op).unwrap();
            if blake3::hash(&body).as_bytes()[0] < 16 {
                let sig = author.sign(&sig_message(&log.pool, &body)).to_bytes().to_vec();
                ops.push(SignedOp { body, sig });
                if ops.len() == count {
                    break;
                }
            }
        }
        ops
    }

    #[test]
    fn a_flooded_log_keeps_its_members() {
        let (_root, creator, mut log, _) = pool();
        let server = join(&mut log, &creator.key, Role::Storage, "server");
        let reader = join(&mut log, &creator.key, Role::Reader, "reader");
        let ring = ring_of(&log, &creator);
        log.grant(&creator.key, reader.device.id, &ring, NOW).unwrap();
        let seed = log.invite(&creator.key, Role::Reader, 1, NOW + DAY_MS, NOW).unwrap();
        let before = summary(&log.view());

        // By a stranger, by a member, and by many devices that share one invite.
        let stranger = SecretKey::generate();
        let own = |log: &Log| log.by(&reader.device.id);
        let mut floods = vec![flood(&log, &stranger, MAX_OPS), flood(&log, &server.key, MAX_OPS)];
        floods.push((0..MAX_OPS).map(|_| join_op(&log, &seed, "eve").0).collect());
        for (i, ops) in floods.into_iter().enumerate() {
            let mut flooded = log.clone();
            flooded.merge(ops.clone());
            assert_eq!(flooded.ops.len(), MAX_OPS);
            // The other way round it comes to the same.
            let mut other = Log::new(log.pool);
            other.merge(ops);
            other.merge(log.ops());
            let view = flooded.view();
            for (id, member) in &before.0 {
                assert_eq!(view.members.get(id).map(|m| m.role), Some(*member), "flood {i}");
                assert_eq!(other.view().members.get(id).map(|m| m.role), Some(*member), "flood {i}");
            }
            assert_eq!((own(&flooded), own(&other)), (own(&log), own(&log)));
            assert_eq!(ring_of(&flooded, &creator), ring);
            assert_eq!(ring_of(&flooded, &reader), ring);
            // It still takes changes, and passes them on.
            flooded.keep_history(&creator.key, Keep::Forever, NOW).unwrap();
            assert_eq!(Log::decode(log.pool, &flooded.encode()).unwrap().view().keep(), Keep::Forever);
        }
    }

    #[test]
    fn large_operations_do_not_push_out_the_members() {
        let (_root, creator, mut log, _) = pool();
        let server = join(&mut log, &creator.key, Role::Storage, "server");
        let before = summary(&log.view());
        for _ in 0..MAX_LOG_BYTES / 60_000 + 10 {
            let body = Body::Grant { key: [0; 16], to: server.device.id, sealed: vec![0; 60_000] };
            let (n, prev) = (log.next_n(&server.device.id).unwrap(), log.last(&server.device.id).1);
            let body = postcard::to_stdvec(&Op { author: server.device.id, n, prev, time: 0, body }).unwrap();
            let sig = server.key.sign(&sig_message(&log.pool, &body)).to_bytes().to_vec();
            log.merge(vec![SignedOp { body, sig }]);
        }
        assert!(log.encode().len() <= MAX_LOG_BYTES + 1024);
        assert_eq!(summary(&log.view()), before);
    }

    #[test]
    fn a_join_against_the_limits_of_its_invite_gets_no_key() {
        let (_root, creator, mut log, _) = pool();
        let ring = ring_of(&log, &creator);
        let seed = log.invite(&creator.key, Role::Editor, 1, NOW + 10, NOW).unwrap();
        let late = log.invite(&creator.key, Role::Editor, 1, NOW + 10, NOW).unwrap();
        let (op, bob) = join_op(&log, &seed, "bob");
        log.merge(vec![op]);
        assert_eq!(log.view().without_key(NOW), vec![bob]);
        log.grant(&creator.key, bob, &ring, NOW).unwrap();
        // A member adds a second join for the same invite to its log.
        let (op, eve) = join_op(&log, &seed, "eve");
        log.merge(vec![op]);
        assert!(log.view().withheld(&eve, NOW) && !log.view().withheld(&bob, NOW));
        assert!(log.view().without_key(NOW).is_empty());
        // One that was let in in time, but could not be given the key until much later.
        let (op, carol) = join_op(&log, &late, "carol");
        log.merge(vec![op]);
        assert_eq!(log.view().without_key(NOW + LATE_MS), vec![carol]);
        assert!(log.view().without_key(NOW + LATE_MS + 11).is_empty());
        // A new key goes to the members only.
        log.rotate(&creator.key, &ring, NOW).unwrap();
        let sealed = |id: &EndpointId| log.view().current().unwrap().sealed.iter().any(|(to, _)| to == id);
        assert!(sealed(&bob) && sealed(&carol) && !sealed(&eve));
        // And a cancelled invite is no use either.
        let mut log = log.clone();
        let (op, dan) = join_op(&log, &late, "dan");
        log.merge(vec![op]);
        assert!(log.view().without_key(NOW).is_empty() && log.view().withheld(&dan, NOW));
    }

    /// Lets a device in against the limits of the invite, as a dishonest member can.
    fn sneak_in(log: &mut Log, seed: &[u8; 32], name: &str) -> Who {
        let w = who(name);
        let mut jl = Log::new(log.pool);
        jl.merge(log.ops());
        let op = jl.join(&w.key, seed, w.device.clone(), NOW).unwrap();
        assert!(log.merge(vec![op]));
        w
    }

    #[test]
    fn an_extra_admin_cannot_replace_the_key() {
        let (_root, creator, mut log, _) = pool();
        let seed = log.invite(&creator.key, Role::Admin, 1, NOW + DAY_MS, NOW).unwrap();
        let good = sneak_in(&mut log, &seed, "good");
        give_key(&mut log, &creator, &good);
        let before = log.view();
        // The spent invite works once more, with the help of a dishonest member.
        let evil = sneak_in(&mut log, &seed, "evil");

        // A key of its own, sealed to everybody, and one for itself in a grant.
        let mine: Key = [7; 32];
        let kid = key_id(&mine);
        let v = log.view();
        let sealed = v.members.values().filter(|m| m.role.trusted()).map(|m| {
            (m.device.id, seal_to(&m.device.seal, &envelope_ctx(&log.pool, &kid, &m.device.id), &mine).unwrap())
        }).collect();
        let ring = seal_bytes(&mine, &ring_ctx(&log.pool, &kid), &postcard::to_stdvec(&Ring::new()).unwrap());
        raw(&mut log, &evil.key, Body::Epoch { number: 99, key: kid, sealed, ring });
        let sealed = seal_to(&evil.device.seal, &grant_ctx(&log.pool, &kid, &evil.device.id), &mine).unwrap();
        raw(&mut log, &evil.key, Body::Grant { key: kid, to: evil.device.id, sealed });
        raw(&mut log, &evil.key, Body::KeepHistory { number: 99, keep: Keep::Days(1) });

        // Accomplices that break no limit themselves: one it adds, one it invites.
        let helper = who("helper");
        raw(&mut log, &evil.key, Body::Add { device: helper.device.clone(), role: Role::Editor });
        let own = [9; 32];
        let id = SecretKey::from_bytes(&own).public();
        raw(&mut log, &evil.key, Body::Invite { id, role: Role::Editor, expires: NOW + DAY_MS, uses: 9, epoch: 1 });
        let guest = sneak_in(&mut log, &own, "guest");

        let mut ops = log.ops();
        ops.reverse();
        let mut other = Log::new(log.pool);
        for op in ops {
            other.merge(vec![op]);
        }
        for log in [&log, &other] {
            let v = log.view();
            assert_eq!(v.epoch(), before.epoch());
            assert_eq!(v.keep_set(), None);
            assert!(!ring_of(log, &creator).contains_key(&kid));
            for w in [&evil, &helper, &guest] {
                assert!(v.withheld(&w.device.id, NOW), "{}", w.device.name);
                assert!(ring_of(log, w).keys().all(|k| *k == kid || Some(*k) != before.epoch().map(|e| e.1)));
            }
            assert!(v.without_key(NOW).is_empty());
            assert!(!v.may_rotate(&evil.device.id) && v.may_rotate(&good.device.id));
        }

        // An admin's new key does not go to any of them.
        let ring = ring_of(&log, &good);
        let fresh = log.rotate(&good.key, &ring, NOW).unwrap();
        assert_eq!(log.view().epoch(), Some((2, key_id(&fresh))));
        assert!(ring_of(&log, &creator).contains_key(&key_id(&fresh)));
        for w in [&evil, &helper, &guest] {
            assert!(!ring_of(&log, w).contains_key(&key_id(&fresh)));
        }
    }

    #[test]
    fn competing_equal_number_epochs_cover_late_admissions_in_both_winning_orders() {
        let mut saw_rev_wins = false;
        let mut saw_other_wins = false;
        for _ in 0..64 {
            if saw_rev_wins && saw_other_wins {
                break;
            }
            let (_, admin_a, mut log, _) = pool();
            let admin_b = join(&mut log, &admin_a.key, Role::Admin, "admin_b");
            let admin_c = join(&mut log, &admin_a.key, Role::Admin, "admin_c");
            give_key(&mut log, &admin_a, &admin_b);
            give_key(&mut log, &admin_a, &admin_c);
            let alice = who("alice");
            log.set_enrollment(&admin_a.key, alice.device.id, Some(Role::Editor), NOW).unwrap();
            let base = log.ops();

            // Admin B revokes Alice -> creates epoch 2 under k_rev + RevokeEnrollment(alice).
            let mut lb = Log::new(log.pool);
            lb.merge(base.clone());
            let ring_b = ring_of(&lb, &admin_b);
            assert_eq!(lb.revoke_enrollment(&admin_b.key, alice.device.id, &ring_b, NOW).unwrap(), 0);
            let (rev_num, rev_key) = lb.view().epoch().unwrap();
            assert_eq!(rev_num, 2);

            // Admin C (not having heard) creates competing epoch 2 under k_other.
            let mut lc = Log::new(log.pool);
            lc.merge(base.clone());
            let ring_c = ring_of(&lc, &admin_c);
            let k_other = lc.rotate(&admin_c.key, &ring_c, NOW).unwrap();
            let other_key = key_id(&k_other);
            assert_eq!(lc.view().epoch(), Some((2, other_key)));

            // Admin A syncs with C (not B), renews Alice under k_other, and admits a device.
            let mut la = lc.clone();
            la.set_enrollment(&admin_a.key, alice.device.id, Some(Role::Editor), NOW).unwrap();
            let late = enroll_person(&mut la, &admin_a, &alice, "late");
            assert!(ring_of(&la, &late).contains_key(&other_key));

            // Merge both sides.
            let mut merged = la.clone();
            merged.merge(lb.ops());
            let winner = merged.view().epoch().unwrap().1;
            if winner == rev_key {
                saw_rev_wins = true;
            } else if winner == other_key {
                saw_other_wins = true;
            } else {
                panic!("unexpected winning epoch");
            }

            // Regardless of which equal-number epoch won, `late` must be covered by pending_removals.
            let view = merged.view();
            assert!(view.pending_removals.contains(&late.device.id), "winner == rev_key: {}", winner == rev_key);
            assert!(view.withheld(&late.device.id, NOW));
            assert_eq!(view.revocation_targets(admin_b.device.id), vec![late.device.id]);
            assert_eq!(view.revocation_targets(admin_a.device.id), vec![late.device.id]);
            let ring_m = ring_of(&merged, &admin_b);
            assert!(merged.grant(&admin_b.key, late.device.id, &ring_m, NOW).is_err());

            // finish_revocations removes `late` and rotates so `late` cannot unlock the new key.
            merged.finish_revocations(&admin_b.key, &ring_m, NOW).unwrap();
            let after = merged.view();
            assert!(after.removed.contains(&late.device.id));
            let (ep_n, ep_k) = after.epoch().unwrap();
            assert_eq!(ep_n, 3);
            assert!(!ring_of(&merged, &late).contains_key(&ep_k));

            // Shuffled merge order yields identical view.
            let mut ops = merged.ops();
            ops.reverse();
            let mut replay = Log::new(log.pool);
            replay.merge(ops);
            assert_eq!(summary(&replay.view()), summary(&after));
            assert_eq!(replay.view().pending_removals, after.pending_removals);
        }
        assert!(saw_rev_wins && saw_other_wins, "must test both winning orders: rev={saw_rev_wins} other={saw_other_wins}");
    }

    #[test]
    fn forged_and_dangling_renewal_markers_fail_closed_without_affecting_others() {
        let (_, admin_a, mut log, _) = pool();
        let admin_b = join(&mut log, &admin_a.key, Role::Admin, "admin_b");
        give_key(&mut log, &admin_a, &admin_b);
        let alice = who("alice");
        let bob = who("bob");
        let ring = ring_of(&log, &admin_a);

        log.set_enrollment(&admin_a.key, alice.device.id, Some(Role::Editor), NOW).unwrap();
        log.set_enrollment(&admin_a.key, bob.device.id, Some(Role::Reader), NOW).unwrap();
        let (g_alice1, _) = log.view().enrollment(admin_a.device.id, alice.device.id).unwrap();
        let (g_bob1, _) = log.view().enrollment(admin_a.device.id, bob.device.id).unwrap();

        // 1. Forged marker from another author (admin_b) naming admin_a's grant cannot affect admin_a,
        // and admin_b's own following Enrollment fails closed (origin = None).
        log.rotate(&admin_a.key, &ring, NOW).unwrap();
        let k2 = log.view().epoch().unwrap().1;
        raw(&mut log, &admin_b.key, Body::RenewEnrollment { user: alice.device.id, previous: g_alice1 });
        raw(&mut log, &admin_b.key, Body::Enrollment { user: alice.device.id, role: Some(Role::Editor), epoch: k2 });
        assert!(log.view().enrollment(admin_b.device.id, alice.device.id).is_none());
        // Admin A's legitimate renewal of Alice still succeeds!
        let g_alice2 = log.renew_enrollment(&admin_a.key, alice.device.id, g_alice1, NOW).unwrap();
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id), Some((g_alice2, Role::Editor)));

        // 2. Dangling marker followed by unrelated ops (Add, Epoch, RevokeEnrollment) does not affect them.
        let carol = who("carol");
        log.set_enrollment(&admin_a.key, carol.device.id, Some(Role::Reader), NOW).unwrap();
        let (g_carol, _) = log.view().enrollment(admin_a.device.id, carol.device.id).unwrap();
        raw(&mut log, &admin_a.key, Body::RenewEnrollment { user: carol.device.id, previous: g_carol });
        let extra = who("extra");
        log.add(&admin_a.key, extra.device.clone(), Role::Reader, NOW).unwrap();
        assert_eq!(log.view().role(&extra.device.id), Some(Role::Reader));
        let ring = ring_of(&log, &admin_a);
        assert_eq!(log.revoke_enrollment(&admin_a.key, carol.device.id, &ring, NOW).unwrap(), 0);
        assert!(log.view().enrollment(admin_a.device.id, carol.device.id).is_none());

        // 3. Forged marker for ANOTHER user (Bob) right before Enrollment for Alice fails closed on Alice
        // without harming Bob!
        let k3 = log.view().epoch().unwrap().1;
        raw(&mut log, &admin_a.key, Body::RenewEnrollment { user: bob.device.id, previous: g_bob1 });
        raw(&mut log, &admin_a.key, Body::Enrollment { user: alice.device.id, role: Some(Role::Editor), epoch: k3 });
        assert!(log.view().enrollment(admin_a.device.id, alice.device.id).is_none(), "mismatched user marker must fail closed");
        // Bob's legitimate renewal still works!
        let g_bob2 = log.renew_enrollment(&admin_a.key, bob.device.id, g_bob1, NOW).unwrap();
        assert_eq!(log.view().enrollment(admin_a.device.id, bob.device.id), Some((g_bob2, Role::Reader)));

        // 4. Forged marker naming an OLD grant (g_bob1 instead of current head g_bob2) fails closed,
        // and any device forcibly attributed under that tainted grant is caught on revocation.
        let ring = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ring, NOW).unwrap();
        let k4 = log.view().epoch().unwrap().1;
        raw(&mut log, &admin_a.key, Body::RenewEnrollment { user: bob.device.id, previous: g_bob1 });
        let bad_op = raw(&mut log, &admin_a.key, Body::Enrollment { user: bob.device.id, role: Some(Role::Reader), epoch: k4 });
        let bad_grant = hash_of(&bad_op);
        assert!(log.view().enrollment(admin_a.device.id, bob.device.id).is_none(), "stale grant marker must fail closed");
        let bad_dev = who("bad_dev");
        let msg = enrollment_message(log.pool, admin_a.device.id, &bad_dev.device, Some(bad_grant)).unwrap();
        let proof = bob.key.sign(&msg).to_bytes().to_vec();
        raw(&mut log, &admin_a.key, Body::Add { device: bad_dev.device.clone(), role: Role::Reader });
        raw(&mut log, &admin_a.key, Body::EnrolledDevice { device: bad_dev.device.clone(), user: bob.device.id, grant: bad_grant, proof });
        assert_eq!(log.view().enrolled.get(&bad_dev.device.id), Some(&(bob.device.id, admin_a.device.id)));
        // Even if a revocation happens on an earlier/competing branch, a tainted origin fails closed to pending_removals.
        let mut offline_rev = log.clone();
        let rb = ring_of(&offline_rev, &admin_b);
        offline_rev.revoke_enrollment(&admin_b.key, bob.device.id, &rb, NOW).unwrap();
        assert!(offline_rev.view().removed.contains(&bad_dev.device.id));

        // 5. Forged marker after disable fails closed.
        log.set_enrollment(&admin_a.key, bob.device.id, None, NOW).unwrap();
        raw(&mut log, &admin_a.key, Body::RenewEnrollment { user: bob.device.id, previous: bad_grant });
        raw(&mut log, &admin_a.key, Body::Enrollment { user: bob.device.id, role: Some(Role::Reader), epoch: k4 });
        assert!(log.view().enrollment(admin_a.device.id, bob.device.id).is_none());
    }

    #[test]
    fn older_puddle_keeps_and_forwards_renew_enrollment_without_breaking_prev_chains() {
        // Simulate 7322265 (KINDS = 12): verify decodes kind 12 (RenewEnrollment) as Unknown,
        // preserves its bytes and hash in the log, keeps prev-chain rules intact, and forwards it.
        const OLD_KINDS: u32 = 12;
        let (root, admin_a, mut log, _) = pool();
        let alice = who("alice");
        let bob = who("bob");
        log.set_enrollment(&admin_a.key, alice.device.id, Some(Role::Editor), NOW).unwrap();
        log.set_enrollment(&admin_a.key, bob.device.id, Some(Role::Reader), NOW).unwrap();
        let (g_alice, _) = log.view().enrollment(admin_a.device.id, alice.device.id).unwrap();
        let ring = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ring, NOW).unwrap();
        let g_alice2 = log.renew_enrollment(&admin_a.key, alice.device.id, g_alice, NOW).unwrap();
        let dev = enroll_person(&mut log, &admin_a, &alice, "phone");
        let ring = ring_of(&log, &admin_a);
        assert_eq!(log.revoke_enrollment(&admin_a.key, bob.device.id, &ring, NOW).unwrap(), 0);
        // Cut admin_a after all of the above so history() must walk backwards through RenewEnrollment!
        let (upto, last) = log.last(&admin_a.device.id);
        raw(&mut log, &root, Body::Remove { device: admin_a.device.id, upto, last });

        // Decode every op as an older puddle (OLD_KINDS = 12) would: kind >= OLD_KINDS becomes Body::Unknown.
        let mut old_ops = BTreeMap::new();
        let mut saw_unknown_renewal = false;
        for signed in log.ops() {
            let (head, kind) = read_head(&signed.body).unwrap();
            let op = if kind < OLD_KINDS {
                read_known(&log.pool, &signed.body, kind).unwrap()
            } else {
                saw_unknown_renewal = true;
                assert_eq!(kind, OLD_KINDS);
                head
            };
            let sig: [u8; 64] = signed.sig.as_slice().try_into().unwrap();
            op.author.verify(&sig_message(&log.pool, &signed.body), &Signature::from_bytes(&sig)).unwrap();
            let hash = hash_of(&signed);
            old_ops.insert(hash, Stored::new(hash, signed, op));
        }
        assert!(saw_unknown_renewal);

        // Older puddle evaluates the same membership, enrolled device, and RevokeEnrollment directly after Epoch,
        // even across an admin removal cut that walks prev-pointers through RenewEnrollment!
        let old_view = evaluate(log.pool, &old_ops);
        let new_view = log.view();
        assert_eq!(summary(&old_view), summary(&new_view));
        assert_eq!(old_view.enrolled, new_view.enrolled);
        assert!(old_view.enrolled.contains_key(&dev.device.id));
        assert!(old_view.revocations.iter().any(|r| r.user == bob.device.id));

        // Forwarding the older puddle's preserved SignedOps back to a newer puddle restores full RenewEnrollment lineage!
        let mut forwarded = Log::new(log.pool);
        forwarded.merge(old_ops.into_values().map(|s| s.signed).collect());
        assert_eq!(forwarded.encode(), log.encode());
        assert_eq!(forwarded.view().enrollments.get(&(admin_a.device.id, alice.device.id)).map(|r| r.grant), Some(g_alice2));
    }

    #[test]
    fn cut_admin_revocation_stops_renewal_and_invalidates_renewed_grants_without_withholding() {
        // 1. Exact reproducer: owner enables user; revoker revokes user on one branch;
        // owner removes revoker on another branch without seeing the revocation.
        let (_, owner, mut base, _) = pool();
        let revoker = join(&mut base, &owner.key, Role::Admin, "revoker");
        give_key(&mut base, &owner, &revoker);
        let user = who("person");
        base.set_enrollment(&owner.key, user.device.id, Some(Role::Reader), NOW).unwrap();
        let grant = base.view().enrollment(owner.device.id, user.device.id).unwrap().0;

        let mut revoked = base.clone();
        let ring = ring_of(&revoked, &revoker);
        revoked.revoke_enrollment(&revoker.key, user.device.id, &ring, NOW).unwrap();

        let mut cut = base.clone();
        let ring = ring_of(&cut, &owner);
        cut.remove(&owner.key, revoker.device.id, &ring, NOW).unwrap();
        cut.merge(revoked.ops());
        assert!(!cut.view().has_renewable_enrollment(owner.device.id));
        assert!(cut.renew_enrollment(&owner.key, user.device.id, grant, NOW).is_err());

        // 2. Renewal done BEFORE the void revocation arrives: renewed grant stops being usable,
        // while a device already admitted through that renewal stays a member (not withheld/removed).
        let mut renewed_first = base.clone();
        let ring = ring_of(&renewed_first, &owner);
        renewed_first.remove(&owner.key, revoker.device.id, &ring, NOW).unwrap();
        let renewed_grant = renewed_first.renew_enrollment(&owner.key, user.device.id, grant, NOW).unwrap();
        assert_eq!(renewed_first.view().enrollment(owner.device.id, user.device.id), Some((renewed_grant, Role::Reader)));
        let already_admitted = enroll_person(&mut renewed_first, &owner, &user, "already");

        renewed_first.merge(revoked.ops());
        let view = renewed_first.view();
        assert!(view.enrollment(owner.device.id, user.device.id).is_none(), "renewed grant must stop being usable");
        assert!(view.enrollment_list(owner.device.id, &BTreeMap::from([(user.device.id, renewed_grant)])).is_empty());
        assert!(!view.withheld(&already_admitted.device.id, NOW), "removed admin cannot withhold anyone");
        assert!(view.revocation_targets(owner.device.id).is_empty(), "removed admin cannot remove anyone");

        // 3. Removed admin cannot block a direct human approval under the current key,
        // even with a forged huge epoch number!
        let mut huge = renewed_first.clone();
        raw(&mut huge, &revoker.key, Body::Epoch { number: u32::MAX, key: [9; 16], sealed: vec![], ring: vec![] });
        raw(&mut huge, &revoker.key, Body::RevokeEnrollment { user: user.device.id });
        huge.set_enrollment(&owner.key, user.device.id, Some(Role::Editor), NOW).unwrap();
        assert_eq!(huge.view().enrollment(owner.device.id, user.device.id).map(|(_, r)| r), Some(Role::Editor));
        assert!(!huge.view().withheld(&already_admitted.device.id, NOW));
        assert!(huge.view().revocation_targets(owner.device.id).is_empty());

        // 4. Shuffled merges produce identical views (including void revocations).
        let ops = renewed_first.ops();
        let want_enrollment = renewed_first.view().enrollment(owner.device.id, user.device.id);
        let want_renewable = renewed_first.view().has_renewable_enrollment(owner.device.id);
        let mut prng = Prng(99);
        for _ in 0..8 {
            let mut shuffled = ops.clone();
            prng.shuffle(&mut shuffled);
            let mut replay = Log::new(renewed_first.pool);
            for chunk in shuffled.chunks(2) {
                replay.merge(chunk.to_vec());
            }
            assert_eq!(summary(&replay.view()), summary(&renewed_first.view()));
            assert_eq!(replay.view().enrollment(owner.device.id, user.device.id), want_enrollment);
            assert_eq!(replay.view().has_renewable_enrollment(owner.device.id), want_renewable);
            assert!(replay.view().revocation_targets(owner.device.id).is_empty());
        }
    }

    #[test]
    fn revoker_cut_via_removed_parent_stops_renewal_and_never_keyed_device_is_ignored() {
        // Parent `mid` brings in `revoker` on one branch while `owner` removes `mid` on another.
        let (_, owner, mut base, _) = pool();
        let mid = join(&mut base, &owner.key, Role::Admin, "mid");
        give_key(&mut base, &owner, &mid);
        let user = who("person");
        base.set_enrollment(&owner.key, user.device.id, Some(Role::Reader), NOW).unwrap();
        let grant = base.view().enrollment(owner.device.id, user.device.id).unwrap().0;

        let mut revoked = base.clone();
        let revoker = join(&mut revoked, &mid.key, Role::Admin, "revoker");
        give_key(&mut revoked, &mid, &revoker);
        let ring = ring_of(&revoked, &revoker);
        revoked.revoke_enrollment(&revoker.key, user.device.id, &ring, NOW).unwrap();

        let mut cut = base.clone();
        let ring = ring_of(&cut, &owner);
        cut.remove(&owner.key, mid.device.id, &ring, NOW).unwrap();
        cut.merge(revoked.ops());
        assert!(!cut.view().has_renewable_enrollment(owner.device.id));
        assert!(cut.renew_enrollment(&owner.key, user.device.id, grant, NOW).is_err());
        assert!(cut.view().revocation_targets(owner.device.id).is_empty());

        // A never-keyed device (extra admin, unkeyed admin, or stranger) cannot stop renewal!
        let (_, owner2, mut log2, _) = pool();
        let unkeyed_admin = join(&mut log2, &owner2.key, Role::Admin, "unkeyed");
        let editor = join(&mut log2, &owner2.key, Role::Editor, "editor");
        give_key(&mut log2, &owner2, &editor);
        let stranger = who("stranger");
        let alice = who("alice");
        log2.set_enrollment(&owner2.key, alice.device.id, Some(Role::Reader), NOW).unwrap();
        let g = log2.view().enrollment(owner2.device.id, alice.device.id).unwrap().0;
        let ring = ring_of(&log2, &owner2);
        log2.remove(&owner2.key, unkeyed_admin.device.id, &ring, NOW).unwrap();
        for actor in [&unkeyed_admin, &editor, &stranger] {
            raw(&mut log2, &actor.key, Body::Epoch { number: 99, key: [5; 16], sealed: vec![], ring: vec![] });
            raw(&mut log2, &actor.key, Body::RevokeEnrollment { user: alice.device.id });
        }
        assert!(log2.view().has_renewable_enrollment(owner2.device.id));
        let renewed = log2.renew_enrollment(&owner2.key, alice.device.id, g, NOW).unwrap();
        assert_eq!(log2.view().enrollment(owner2.device.id, alice.device.id), Some((renewed, Role::Reader)));

        // A removed admin's chain with a gap between Epoch and RevokeEnrollment is ignored,
        // and a disconnected post-cut chain never panics, withholds, or blocks direct human approval.
        let bob = who("bob");
        log2.set_enrollment(&owner2.key, bob.device.id, Some(Role::Reader), NOW).unwrap();
        let g_bob = log2.view().enrollment(owner2.device.id, bob.device.id).unwrap().0;
        let removed_keyed = join(&mut log2, &owner2.key, Role::Admin, "removed_keyed");
        give_key(&mut log2, &owner2, &removed_keyed);
        let ring = ring_of(&log2, &owner2);
        log2.remove(&owner2.key, removed_keyed.device.id, &ring, NOW).unwrap();
        // Gap between Epoch (n=500) and RevokeEnrollment (n=502): ignored.
        let ep_body = postcard::to_stdvec(&Op {
            author: removed_keyed.device.id, n: 500, prev: [0; 32], time: NOW,
            body: Body::Epoch { number: 99, key: [6; 16], sealed: vec![], ring: vec![] },
        }).unwrap();
        let ep_sig = removed_keyed.key.sign(&sig_message(&log2.pool, &ep_body)).to_bytes().to_vec();
        let ep_op = SignedOp { body: ep_body, sig: ep_sig };
        let ep_hash = hash_of(&ep_op);
        let rev_body = postcard::to_stdvec(&Op {
            author: removed_keyed.device.id, n: 502, prev: ep_hash, time: NOW,
            body: Body::RevokeEnrollment { user: bob.device.id },
        }).unwrap();
        let rev_sig = removed_keyed.key.sign(&sig_message(&log2.pool, &rev_body)).to_bytes().to_vec();
        assert!(log2.merge(vec![ep_op, SignedOp { body: rev_body, sig: rev_sig }]));
        assert!(log2.view().has_renewable_enrollment(owner2.device.id));
        let renewed_bob = log2.renew_enrollment(&owner2.key, bob.device.id, g_bob, NOW).unwrap();
        assert_eq!(log2.view().enrollment(owner2.device.id, bob.device.id), Some((renewed_bob, Role::Reader)));
    }

    #[test]
    fn a_removed_admin_repeating_an_invite_does_not_slow_evaluation() {
        let evaluation = |repeat: bool| {
            let (_, owner, mut log, _) = pool();
            let bad = join(&mut log, &owner.key, Role::Admin, "bad");
            give_key(&mut log, &owner, &bad);
            let ring = ring_of(&log, &owner);
            log.remove(&owner.key, bad.device.id, &ring, NOW).unwrap();
            let seed = SecretKey::generate();
            let invite = |id| Body::Invite { id, role: Role::Admin, expires: NOW + DAY_MS, uses: 1, epoch: 1 };
            for _ in 0..800 {
                let id = if repeat { seed.public() } else { SecretKey::generate().public() };
                raw(&mut log, &bad.key, invite(id));
            }
            for _ in 0..800 {
                let guest = who("guest");
                log.join(&guest.key, &seed.to_bytes(), guest.device, NOW).unwrap();
            }
            let view = log.view();
            assert!(view.removed.contains(&bad.device.id));
            (0..3).map(|_| {
                let begun = std::time::Instant::now();
                std::hint::black_box(log.view());
                begun.elapsed()
            }).min().unwrap()
        };
        let (plain, repeated) = (evaluation(false), evaluation(true));
        assert!(repeated < plain * 10, "one evaluation took {repeated:?}, against {plain:?} without the repeats");
    }

    #[test]
    fn a_new_admin_counts_once_it_has_the_key() {
        let (_root, creator, mut log, _) = pool();
        let admin = join(&mut log, &creator.key, Role::Admin, "admin");
        assert!(log.invite(&admin.key, Role::Editor, 1, NOW + DAY_MS, NOW).is_err());
        // An older puddle lets it invite already. The guest gets the key after the admin has.
        let seed = [9; 32];
        let id = SecretKey::from_bytes(&seed).public();
        raw(&mut log, &admin.key, Body::Invite { id, role: Role::Editor, expires: NOW + DAY_MS, uses: 1, epoch: 1 });
        let guest = sneak_in(&mut log, &seed, "guest");
        assert_eq!(log.view().without_key(NOW), vec![admin.device.id]);
        give_key(&mut log, &creator, &admin);
        assert_eq!(log.view().without_key(NOW), vec![guest.device.id]);
        give_key(&mut log, &admin, &guest);
        // Removing a device that had the key: this admin may now replace it.
        let ring = ring_of(&log, &admin);
        log.remove(&admin.key, guest.device.id, &ring, NOW).unwrap();
        assert_eq!(log.view().epoch().unwrap().0, 2);
    }

    // ---- pools made in the console ----

    use crate::orders::{Hex32, Order, OrderMember, testing::{assertion, passkey}};

    fn settings(keep: KeepMode) -> DeviceSettings {
        DeviceSettings { keep, limit: None, mount: true }
    }

    fn named(devices: &[&Who]) -> Vec<OrderMember> {
        let mut out: Vec<_> = devices.iter().map(|w| OrderMember {
            device: w.device.id, seal_key: Hex32(w.device.seal), settings: settings(KeepMode::Used) }).collect();
        out.sort_by_key(|m| *m.device.as_bytes());
        out
    }

    /// An order signed by the passkey with this seed. Pools here trust only the one with 7.
    fn ordered(pool: Option<EndpointId>, executor: &Who, action: Action, seed: u8) -> SignedOrder {
        let (key, signing) = passkey(seed);
        let order = Order { version: 1, org_id: key.org_id.clone(),
            pool_id: pool.map_or("00".repeat(32), |p| service_pool_id(&p)),
            executor: executor.device.id, action, id: Hex32(rand::random()), issued_ms: NOW, expires_ms: NOW + 60_000 };
        let assertion = assertion(&order, &key, &signing);
        SignedOrder { order, assertion }
    }

    fn found(root: &SecretKey, devices: &[&Who]) -> Log {
        let create = Action::CreatePool { name: "family".into(), copies: Some(2), members: named(devices) };
        let founding = Founding { passkeys: vec![passkey(7).0], create: ordered(None, devices[0], create, 7) };
        Log::found(root, &devices[0].device, founding, NOW).unwrap().0
    }

    fn order(log: &mut Log, by: &Who, action: Action) -> Result<()> {
        let ring = ring_of(log, by);
        let signed = ordered(Some(log.pool), by, action, 7);
        log.carry_out(&by.key, signed, &ring, NOW)
    }

    fn holds_current(log: &Log, w: &Who) -> bool {
        ring_of(log, w).contains_key(&log.view().epoch().unwrap().1)
    }

    #[test]
    fn a_console_pool_gives_equal_members_the_key_and_takes_it_away() {
        let root = SecretKey::generate();
        let (a, b, c) = (who("a"), who("b"), who("c"));
        let mut log = found(&root, &[&a, &b]);
        for w in [&a, &b] {
            assert_eq!(log.view().role(&w.device.id), Some(Role::Admin));
            assert!(holds_current(&log, w));
        }
        assert_eq!(log.view().copies(), Some(2));
        // The one that did not make the pool is as good as the other.
        order(&mut log, &b, Action::AddDevices { members: named(&[&c]) }).unwrap();
        assert!(holds_current(&log, &c));
        log.name_self(&c.key, c.device.clone(), NOW).unwrap();
        assert_eq!(log.view().name(&c.device.id).as_deref(), Some("c"));
        order(&mut log, &c, Action::RemoveDevice { device: a.device.id }).unwrap();
        let v = log.view();
        assert!(v.role(&a.device.id).is_none() && !v.needs_rotation());
        assert!(!holds_current(&log, &a) && holds_current(&log, &b) && holds_current(&log, &c));
        // It still opens what was encrypted before.
        assert_eq!(ring_of(&log, &a).len(), 1);
        assert_eq!(ring_of(&log, &b).len(), 2);
        assert!(order(&mut log, &b, Action::AddDevices { members: named(&[&a]) }).is_err());
        let all = Action::SetDevice { device: b.device.id, settings: settings(KeepMode::All) };
        order(&mut log, &b, all).unwrap();
        assert_eq!(log.view().governed.unwrap().settings[&b.device.id].keep, KeepMode::All);
        // The log is saved and sent as bytes.
        assert_eq!(format!("{:?}", Log::decode(log.pool, &log.encode()).unwrap().view()), format!("{:?}", log.view()));
    }

    fn announce(log: &mut Log, by: &Who, to: &[&Who], number: u32, older: &Ring) {
        let key: Key = rand::random();
        let kid = key_id(&key);
        let sealed = to.iter().map(|w| (w.device.id, seal_to(&w.device.seal, &envelope_ctx(&log.pool, &kid, &w.device.id), &key).unwrap())).collect();
        let ring = seal_bytes(&key, &ring_ctx(&log.pool, &kid), &postcard::to_stdvec(older).unwrap());
        raw(log, &by.key, Body::Epoch { number, key: kid, sealed, ring });
    }

    fn made_up_keys() -> Ring {
        (0..900).map(|_| { let k: Key = rand::random(); (key_id(&k), k) }).collect()
    }

    #[test]
    fn a_member_cannot_make_its_own_removal_fail() {
        // Many made-up older keys, too many for one operation.
        let root = SecretKey::generate();
        let (a, b, evil) = (who("a"), who("b"), who("evil"));
        let mut log = found(&root, &[&a, &b, &evil]);
        let first = log.view().epoch().unwrap().1;
        for number in [2, 3] { announce(&mut log, &evil, &[&a, &b, &evil], number, &made_up_keys()) }
        for _ in 0..300 { announce(&mut log, &evil, &[&a, &b, &evil], 4, &Ring::new()) }
        assert!(ring_of(&log, &a).len() > 2_000);
        order(&mut log, &a, Action::RemoveDevice { device: evil.device.id }).unwrap();
        let v = log.view();
        assert!(v.removed.contains(&evil.device.id) && !v.needs_rotation());
        assert!(holds_current(&log, &a) && holds_current(&log, &b) && !holds_current(&log, &evil));
        // A device that only has the newest key finds the keys of the others in it.
        let c = who("c");
        order(&mut log, &b, Action::AddDevices { members: named(&[&c]) }).unwrap();
        assert!(ring_of(&log, &c).contains_key(&first));

        // The highest number, by two of them. Each removal stands, and the second one frees the key.
        let (a, b, evil, twin) = (who("a"), who("b"), who("evil"), who("twin"));
        let mut log = found(&root, &[&a, &b, &evil, &twin]);
        for w in [&evil, &twin] { announce(&mut log, w, &[&a, &b, &evil, &twin], u32::MAX, &Ring::new()) }
        order(&mut log, &a, Action::RemoveDevice { device: evil.device.id }).unwrap();
        assert!(log.view().removed.contains(&evil.device.id));
        order(&mut log, &b, Action::RemoveDevice { device: twin.device.id }).unwrap();
        let v = log.view();
        assert!(v.removed.contains(&twin.device.id) && !v.needs_rotation());
        assert!(holds_current(&log, &a) && holds_current(&log, &b) && !holds_current(&log, &evil) && !holds_current(&log, &twin));
    }

    #[test]
    fn a_removed_admin_cannot_stop_the_next_key() {
        let (root, creator, mut log, _) = pool();
        let evil = join(&mut log, &creator.key, Role::Admin, "evil");
        give_key(&mut log, &creator, &evil);
        for number in [2, 3] { announce(&mut log, &evil, &[&creator, &evil], number, &made_up_keys()) }
        announce(&mut log, &evil, &[&creator, &evil], u32::MAX, &made_up_keys());
        let ring = ring_of(&log, &creator);
        log.remove(&creator.key, evil.device.id, &ring, NOW).unwrap();
        let v = log.view();
        assert!(v.removed.contains(&evil.device.id) && !v.needs_rotation());
        assert!(holds_current(&log, &creator) && !holds_current(&log, &evil));
        assert!(log.rotate(&creator.key, &ring_of(&log, &creator), NOW).is_ok());
        // Every order of arrival leads to the same.
        let mut ops = log.ops();
        ops.reverse();
        let mut other = Log::new(log.pool);
        for op in ops { other.merge(vec![op]); }
        assert_eq!(other.view().epoch(), log.view().epoch());
        drop(root);
    }

    #[test]
    fn a_new_key_reaches_more_devices_than_one_operation_holds() {
        let (_root, creator, mut log, _) = pool();
        let many: Vec<_> = (0..MAX_SEALED + 300).map(|n| who(&format!("d{n}"))).collect();
        for w in &many { log.add(&creator.key, w.device.clone(), Role::Reader, NOW).unwrap(); }
        let ring = ring_of(&log, &creator);
        log.rotate(&creator.key, &ring, NOW).unwrap();
        assert!(holds_current(&log, &creator));
        assert_eq!(log.view().without_key(NOW).len(), many.len() + 2 - MAX_SEALED);
    }

    #[test]
    fn carrying_out_an_order_again_changes_nothing() {
        let root = SecretKey::generate();
        let (a, b, c) = (who("a"), who("b"), who("c"));
        let mut log = found(&root, &[&a, &b]);
        for action in [Action::AddDevices { members: named(&[&c]) }, Action::RemoveDevice { device: b.device.id }] {
            let signed = ordered(Some(log.pool), &a, action, 7);
            // Stopped right after the order was written down.
            let mut half = log.clone();
            raw(&mut half, &a.key, Body::Ordered { signed: Box::new(signed.clone()) });
            for log in [&mut log, &mut half] {
                for _ in 0..2 {
                    let ring = ring_of(log, &a);
                    log.carry_out(&a.key, signed.clone(), &ring, NOW).unwrap();
                }
                assert_eq!(log.ops.values().filter(|s| matches!(s.op.body, Body::Ordered { .. }) && s.order(&founding(log.pool, &log.ops).unwrap().0,
                    &log.view().governed.unwrap().founding).unwrap() == &signed).count(), 1);
                assert!(holds_current(log, &c) && !log.view().needs_rotation() && log.view().without_key(NOW).is_empty());
            }
            assert_eq!(log.ops.len(), half.ops.len());
        }
    }

    #[test]
    fn no_member_changes_a_console_pool_without_the_passkey() {
        let root = SecretKey::generate();
        let (a, b, c, d) = (who("a"), who("b"), who("c"), who("d"));
        let log = found(&root, &[&a, &b]);
        let before = format!("{:?}", log.view());
        let pool = log.pool;
        let add = Action::AddDevices { members: named(&[&c]) };
        let invite = SecretKey::generate();
        let proof = invite.sign(&join_message(&pool, &c.device).unwrap()).to_bytes().to_vec();
        let kid = log.view().epoch().unwrap().1;
        let mut swapped = ordered(Some(pool), &a, Action::AddDevices { members: named(&[&d]) }, 7);
        swapped.order.action = add.clone();
        let real = log.view().governed.unwrap().founding;
        let (other, _) = passkey(8);
        let own = Founding { passkeys: vec![other], create: ordered(None, &a, real.create.order.action.clone(), 8) };
        own.validate().unwrap();
        let bad: Vec<(&str, &Who, Vec<Body>)> = vec![
            ("add", &a, vec![Body::Add { device: c.device.clone(), role: Role::Admin }]),
            ("rename another", &a, vec![Body::Add { device: Device { name: "x".into(), ..b.device.clone() }, role: Role::Admin }]),
            ("change its own key", &a, vec![Body::Add { device: Device { seal: [9; 32], ..a.device.clone() }, role: Role::Admin }]),
            ("remove", &a, vec![Body::Remove { device: b.device.id, upto: 0, last: [0; 32] }]),
            ("invite", &a, vec![Body::Invite { id: invite.public(), role: Role::Admin, expires: NOW + DAY_MS, uses: 9, epoch: 1 }]),
            ("enroll", &a, vec![Body::Enrollment { user: d.device.id, role: Some(Role::Admin), epoch: kid }]),
            ("revoke", &a, vec![Body::RevokeEnrollment { user: b.device.id }]),
            ("another passkey", &a, vec![Body::Ordered { signed: Box::new(ordered(Some(pool), &a, add.clone(), 8)) }]),
            ("another pool", &a, vec![Body::Ordered { signed: Box::new(ordered(Some(d.device.id), &a, add.clone(), 7)) }]),
            ("an order for another device", &a, vec![Body::Ordered { signed: Box::new(ordered(Some(pool), &b, add.clone(), 7)) }]),
            ("a changed order", &a, vec![Body::Ordered { signed: Box::new(swapped) }]),
            ("an order for a stranger", &c, vec![Body::Ordered { signed: Box::new(ordered(Some(pool), &c, Action::AddDevices { members: named(&[&d]) }, 7)) }]),
            ("new passkeys", &a, vec![Body::Unknown, Body::Founding { founding: Box::new(own.clone()) }]),
            ("leave for the root", &a, vec![Body::Remove { device: pool, upto: 0, last: [0; 32] }]),
        ];
        for (what, by, bodies) in bad {
            let mut log = log.clone();
            for body in bodies {
                // `push` checks what it writes. Here it must arrive like from another device.
                let (n, prev) = log.last(&by.device.id);
                let body = if body == Body::Unknown { Body::RevokeEnrollment { user: b.device.id } } else { body };
                let op = Op { author: by.device.id, n: n + 1, prev, time: NOW, body };
                let body = postcard::to_stdvec(&op).unwrap();
                let sig = by.key.sign(&sig_message(&pool, &body)).to_bytes().to_vec();
                assert!(log.merge(vec![SignedOp { body, sig }]), "{what}: other versions must keep it too");
            }
            if what == "invite" {
                raw(&mut log, &c.key, Body::Join { invite: invite.public(), device: c.device.clone(), proof: proof.clone() });
            }
            assert_eq!(format!("{:?}", log.view()), before, "{what}");
        }
        let mut log = log;
        assert!(log.add(&a.key, c.device.clone(), Role::Admin, NOW).is_err());
        assert!(log.invite(&a.key, Role::Admin, 1, NOW + DAY_MS, NOW).is_err());
        let ring = ring_of(&log, &a);
        assert!(log.remove(&a.key, b.device.id, &ring, NOW).is_err());
        assert!(!log.view().may_remove(&a.device.id, &b.device.id));
        assert_eq!(format!("{:?}", log.view()), before);
        // The recovery code still does both.
        log.add(&root, c.device.clone(), Role::Admin, NOW).unwrap();
        let ring = log.view().unlock(&pool, &root_seal(&root));
        log.remove(&root, a.device.id, &ring, NOW).unwrap();
        assert!(log.view().role(&c.device.id).is_some() && log.view().removed.contains(&a.device.id));
        assert!(holds_current(&log, &b) && holds_current(&log, &c) && !holds_current(&log, &a));
        // And a device added by the recovery code is a member like any other.
        let e = who("e");
        order(&mut log, &c, Action::AddDevices { members: named(&[&e]) }).unwrap();
        assert!(holds_current(&log, &e));
    }

    #[test]
    fn a_removed_device_cannot_undo_it_or_make_the_next_key() {
        let root = SecretKey::generate();
        let (a, b, c) = (who("a"), who("b"), who("c"));
        let mut log = found(&root, &[&a, &b, &c]);
        // `a` removes `c`, so its operation is what keeps `c` out.
        order(&mut log, &a, Action::RemoveDevice { device: c.device.id }).unwrap();
        let at = log.ops.values().find(|s| matches!(s.op.body, Body::Ordered { .. })).unwrap().op.clone();
        order(&mut log, &b, Action::RemoveDevice { device: a.device.id }).unwrap();
        let (number, key) = log.view().epoch().unwrap();
        // Using its counters again would void its operations in other pools.
        let body = postcard::to_stdvec(&Op { body: Body::RevokeEnrollment { user: c.device.id }, ..at }).unwrap();
        let sig = a.key.sign(&sig_message(&log.pool, &body)).to_bytes().to_vec();
        assert!(log.merge(vec![SignedOp { body, sig }]));
        // Nor does the order it once had to add `c`, or a key that it made.
        let again = ordered(Some(log.pool), &a, Action::AddDevices { members: named(&[&c]) }, 7);
        raw(&mut log, &a.key, Body::Ordered { signed: Box::new(again) });
        let own: Key = [5; 32];
        let sealed = [&a, &b].iter().map(|w| (w.device.id, seal_to(&w.device.seal, &envelope_ctx(&log.pool, &key_id(&own), &w.device.id), &own).unwrap())).collect();
        raw(&mut log, &a.key, Body::Epoch { number: 99, key: key_id(&own), sealed, ring: vec![] });
        raw(&mut log, &a.key, Body::KeepHistory { number: 9, keep: Keep::default() });
        // A claim to have given `d` the key must not stop others from giving it.
        let d = who("d");
        let add = ordered(Some(log.pool), &b, Action::AddDevices { members: named(&[&d]) }, 7);
        raw(&mut log, &b.key, Body::Ordered { signed: Box::new(add) });
        raw(&mut log, &a.key, Body::Grant { key, to: d.device.id, sealed: vec![1] });
        assert_eq!(log.view().without_key(NOW), [d.device.id]);
        let v = log.view();
        assert_eq!(v.epoch(), Some((number, key)));
        assert!(v.keep_set().is_none());
        assert_eq!(v.removed, BTreeSet::from([a.device.id, c.device.id]));
        assert!(holds_current(&log, &b) && !holds_current(&log, &a) && !holds_current(&log, &c));
    }

    #[test]
    fn a_member_cannot_block_its_removal_with_a_key_that_nobody_has() {
        let root = SecretKey::generate();
        let (a, b, m, z) = (who("a"), who("b"), who("m"), who("z"));
        let mut log = found(&root, &[&a, &b, &m, &z]);
        for (w, number) in [(&m, 2), (&z, 3)] {
            raw(&mut log, &w.key, Body::Epoch { number, key: [number as u8; 16], sealed: vec![], ring: vec![] });
        }
        assert!(!holds_current(&log, &a));
        order(&mut log, &a, Action::RemoveDevice { device: m.device.id }).unwrap();
        assert!(log.view().removed.contains(&m.device.id));
        order(&mut log, &b, Action::RemoveDevice { device: z.device.id }).unwrap();
        assert!(!log.view().needs_rotation());
        for (w, has) in [(&a, true), (&b, true), (&m, false), (&z, false)] { assert_eq!(holds_current(&log, w), has); }
    }

    #[test]
    fn a_new_device_is_sent_only_what_decides_who_is_in() {
        let root = SecretKey::generate();
        let (a, b, m) = (who("a"), who("b"), who("m"));
        let mut log = found(&root, &[&a, &b, &m]);
        let ring = ring_of(&log, &b);
        log.remove(&b.key, b.device.id, &ring, NOW).unwrap();
        let add = ordered(Some(log.pool), &m, Action::AddDevices { members: named(&[&who("c")]) }, 7);
        raw(&mut log, &m.key, Body::Ordered { signed: Box::new(add.clone()) });
        let size = log.introduction().ops.len();
        // Strangers that leave, the same order over and over, orders that nobody approved.
        for _ in 0..50 {
            let x = who("x");
            raw(&mut log, &x.key, Body::Remove { device: x.device.id, upto: 0, last: [0; 32] });
            raw(&mut log, &m.key, Body::Remove { device: m.device.id, upto: 0, last: [0; 32] });
            raw(&mut log, &m.key, Body::Ordered { signed: Box::new(add.clone()) });
            let other = ordered(Some(log.pool), &m, add.order.action.clone(), 8);
            raw(&mut log, &m.key, Body::Ordered { signed: Box::new(other) });
            raw(&mut log, &m.key, Body::Grant { key: [1; 16], to: a.device.id, sealed: vec![0; 5000] });
        }
        let intro = log.introduction();
        assert_eq!(intro.ops.len(), size + 1, "one more: `m` left too");
        assert_eq!(intro.view().members.keys().collect::<Vec<_>>(), log.view().members.keys().collect::<Vec<_>>());
    }

    #[test]
    fn nobody_can_push_an_order_out_of_a_full_log() {
        let root = SecretKey::generate();
        let (a, b, z) = (who("a"), who("b"), who("z"));
        let mut log = found(&root, &[&a, &b, &z]);
        let fill = |log: &Log, w: &Who, count: usize| {
            let mut own = Vec::new();
            for n in 1..=count as u64 {
                let op = Op { author: w.device.id, n, prev: [0; 32], time: 0, body: Body::RevokeEnrollment { user: w.device.id } };
                let body = postcard::to_stdvec(&op).unwrap();
                let sig = w.key.sign(&sig_message(&log.pool, &body)).to_bytes().to_vec();
                own.push(SignedOp { body, sig });
            }
            own
        };
        // It has written so much that its last operations are the first of its own to go.
        log.merge(fill(&log, &a, MAX_OPS * 3 / 4));
        order(&mut log, &a, Action::RemoveDevice { device: b.device.id }).unwrap();
        let spam = [&b, &z, &who("x")].map(|w| fill(&log, w, MAX_OPS)).concat();
        log.merge(spam);
        assert_eq!(log.ops.len(), MAX_OPS);
        let v = log.view();
        assert!(v.removed.contains(&b.device.id) && v.role(&a.device.id).is_some());

        // Nor that a device left.
        let mut log = found(&root, &[&a, &b, &z]);
        let ring = ring_of(&log, &b);
        log.merge(fill(&log, &b, 5));
        log.remove(&b.key, b.device.id, &ring, NOW).unwrap();
        let before = log.ops();
        log.merge(fill(&log, &z, MAX_OPS));
        assert!(log.view().removed.contains(&b.device.id));
        log.merge(before);
        assert!(log.view().removed.contains(&b.device.id));
    }

    fn backup(devices: &[&Who]) -> Action {
        let mut members = named(devices);
        for m in &mut members { m.settings = DeviceSettings { keep: KeepMode::All, limit: Some(1 << 30), mount: false }; }
        Action::AddBackups { members }
    }

    /// The same log as a puddle sees it that does not know `AddBackups`. See `verify`.
    fn older(log: &Log) -> Log {
        let mut log = log.clone();
        for s in log.ops.values_mut() {
            if matches!(&s.op.body, Body::Ordered { signed } if matches!(signed.order.action, Action::AddBackups { .. })) { s.op.body = Body::Unknown }
        }
        log
    }

    /// Whether anybody sealed any key to this device, whatever the view makes of it.
    fn was_given_a_key(log: &Log, w: &Who) -> bool {
        log.ops.values().any(|s| match &s.op.body {
            Body::Epoch { sealed, .. } => sealed.iter().any(|(to, _)| *to == w.device.id),
            Body::Grant { to, .. } => *to == w.device.id,
            _ => false,
        })
    }

    /// Named both as a member with the key and as a backup server.
    fn is_both(v: &View, id: &EndpointId) -> bool {
        v.nodes.contains_key(id) && !v.members.contains_key(id) && !v.removed.contains(id)
    }

    #[test]
    fn a_backup_server_never_gets_a_key() {
        let root = SecretKey::generate();
        let (a, b, c, s, t) = (who("a"), who("b"), who("c"), who("s"), who("t"));
        let mut log = found(&root, &[&a, &b]);
        let before = log.view().epoch();
        order(&mut log, &a, backup(&[&s, &t])).unwrap();
        let v = log.view();
        assert_eq!((v.role(&s.device.id), v.epoch()), (Some(Role::Storage), before));
        assert!(v.keeps_copies(&s.device.id) && !v.keyed.contains(&s.device.id) && !v.may_rotate(&s.device.id));
        assert!(v.without_key(NOW).is_empty() && !v.needs_rotation());
        assert_eq!(v.governed.as_ref().unwrap().settings[&s.device.id].limit, Some(1 << 30));
        log.name_self(&s.key, s.device.clone(), NOW).unwrap();
        assert_eq!(log.view().name(&s.device.id).as_deref(), Some("s"));

        // Every way in which members hand the key on, by any of them.
        order(&mut log, &b, Action::AddDevices { members: named(&[&c]) }).unwrap();
        for w in [&a, &b, &c] {
            let ring = ring_of(&log, w);
            assert!(log.grant(&w.key, s.device.id, &ring, NOW).is_err());
            log.rotate(&w.key, &ring, NOW).unwrap();
        }
        order(&mut log, &b, Action::RemoveDevice { device: c.device.id }).unwrap();
        // And those of the recovery code.
        let ring = log.view().unlock(&log.pool, &root_seal(&root));
        log.rotate(&root, &ring, NOW).unwrap();
        for w in [&s, &t] {
            assert!(!was_given_a_key(&log, w) && ring_of(&log, w).is_empty());
            assert!(log.every_key(&w.device.id, &w.seal).is_empty());
            assert!(log.introduction().every_key(&w.device.id, &w.seal).is_empty());
        }
        assert_eq!(log.introduction().view().role(&s.device.id), Some(Role::Storage));

        // Removing one needs no new key, and is final.
        let epoch = log.view().epoch();
        order(&mut log, &b, Action::RemoveDevice { device: s.device.id }).unwrap();
        let v = log.view();
        assert!(v.removed.contains(&s.device.id) && v.role(&s.device.id).is_none() && !v.needs_rotation() && v.epoch() == epoch);
        // It was never meant to read the files, unlike one that had the key.
        assert_eq!((v.was_trusted(&s.device.id), v.was_trusted(&who("nobody").device.id)), (Some(false), None));
        assert!(v.removed.contains(&c.device.id) && v.was_trusted(&c.device.id) == Some(true) && v.was_trusted(&a.device.id) == Some(true));
        assert!(order(&mut log, &a, backup(&[&s])).is_err());
        assert!(order(&mut log, &a, Action::AddDevices { members: named(&[&s]) }).is_err());
        // The other leaves.
        log.remove(&t.key, t.device.id, &Ring::new(), NOW).unwrap();
        assert!(log.view().removed.contains(&t.device.id) && !log.view().needs_rotation());

        // A member that hands it over anyway is at fault, and this device does not take it.
        let u = who("u");
        order(&mut log, &a, backup(&[&u])).unwrap();
        let (_, kid) = log.view().epoch().unwrap();
        let sealed = seal_to(&u.device.seal, &grant_ctx(&log.pool, &kid, &u.device.id), &ring_of(&log, &a)[&kid]).unwrap();
        raw(&mut log, &a.key, Body::Grant { key: kid, to: u.device.id, sealed });
        assert!(ring_of(&log, &u).is_empty() && log.every_key(&u.device.id, &u.seal).is_empty());
        order(&mut log, &b, Action::RemoveDevice { device: u.device.id }).unwrap();
        assert!(!log.view().needs_rotation() && log.view().epoch().unwrap().1 != kid);
    }

    #[test]
    fn a_backup_server_decides_nothing() {
        let root = SecretKey::generate();
        let (a, b, s, x) = (who("a"), who("b"), who("s"), who("x"));
        let mut log = found(&root, &[&a, &b]);
        order(&mut log, &a, backup(&[&s])).unwrap();
        for action in [Action::AddDevices { members: named(&[&x]) }, backup(&[&x]), Action::RemoveDevice { device: a.device.id }] {
            assert!(order(&mut log, &s, action).is_err());
        }
        let key: Key = [5; 32];
        for ring in [Ring::new(), Ring::from([(key_id(&key), key)])] {
            assert!(log.rotate(&s.key, &ring, NOW).is_err());
            assert!(log.grant(&s.key, b.device.id, &ring, NOW).is_err());
        }
        assert!(log.keep_history(&s.key, Keep::Days(1), NOW).is_err() && log.set_copies(&s.key, Some(1), NOW).is_err());
        assert!(log.add(&s.key, x.device.clone(), Role::Admin, NOW).is_err());
        let before = format!("{:?}", log.view());
        // The same written down by a device that does not play by the rules, also with a passkey.
        let signed = |action| Body::Ordered { signed: Box::new(ordered(Some(log.pool), &s, action, 7)) };
        let kid = log.view().epoch().unwrap().1;
        for body in [
            signed(Action::AddDevices { members: named(&[&x]) }), signed(backup(&[&x])),
            signed(Action::RemoveDevice { device: a.device.id }),
            signed(Action::SetDevice { device: s.device.id, settings: settings(KeepMode::Recent) }),
            Body::Epoch { number: 9, key: key_id(&key), sealed: vec![(a.device.id, vec![1]), (b.device.id, vec![1])], ring: vec![] },
            Body::Grant { key: kid, to: b.device.id, sealed: vec![1] },
            Body::KeepHistory { number: 9, keep: Keep::Days(1) },
            Body::SetCopies { number: 9, copies: Some(1) },
            Body::Add { device: x.device.clone(), role: Role::Admin },
            Body::Remove { device: a.device.id, upto: 0, last: [0; 32] },
        ] {
            raw(&mut log, &s.key, body);
            assert_eq!(format!("{:?}", log.view()), before);
        }
    }

    #[test]
    fn a_device_cannot_be_a_member_with_the_key_and_a_backup_server() {
        let root = SecretKey::generate();
        let (a, b, c, s) = (who("a"), who("b"), who("c"), who("s"));
        let mut log = found(&root, &[&a, &b, &c]);
        order(&mut log, &a, backup(&[&s])).unwrap();
        // The console and this device both see it, and refuse.
        assert!(order(&mut log, &a, backup(&[&b])).is_err());
        assert!(order(&mut log, &a, Action::AddDevices { members: named(&[&s]) }).is_err());
        assert!(order(&mut log, &a, backup(&[&Who { seal: SealKey::generate(), key: s.key.clone(), device: Device { seal: [7; 32], ..s.device.clone() } }])).is_err());
        assert_eq!(log.view().role(&s.device.id), Some(Role::Storage));

        // Two members that did not hear of each other write both down.
        let x = who("x");
        let (mut one, mut two) = (log.clone(), log.clone());
        order(&mut one, &a, backup(&[&x])).unwrap();
        order(&mut two, &b, Action::AddDevices { members: named(&[&x]) }).unwrap();
        one.merge(two.ops());
        two.merge(one.ops());
        assert_eq!(format!("{:?}", one.view()), format!("{:?}", two.view()));
        let v = one.view();
        assert!(is_both(&v, &x.device.id) && !v.keeps_copies(&x.device.id) && v.is_blind(&x.device.id) && v.was_trusted(&x.device.id) == Some(false) && v.was_trusted(&b.device.id) == Some(true));
        assert!(v.needs_rotation(), "it has the current key");
        // It opens what it was given, and gets nothing new.
        assert!(holds_current(&one, &x));
        let ring = ring_of(&one, &a);
        assert!(one.grant(&a.key, x.device.id, &ring, NOW).is_err());
        one.rotate(&a.key, &ring, NOW).unwrap();
        assert!(!holds_current(&one, &x) && holds_current(&one, &b) && !one.view().needs_rotation());
        // A member on an older puddle sees an ordinary member without a key, and gives it one. That
        // must not start another change, or the two would never stop.
        let mut old = older(&one);
        assert_eq!(old.view().without_key(NOW), [x.device.id]);
        let ring = ring_of(&old, &b);
        old.grant(&b.key, x.device.id, &ring, NOW).unwrap();
        one.merge(old.ops());
        assert!(holds_current(&one, &x) && !one.view().needs_rotation());
        // It only does when somebody makes a key for it again, as an older puddle does in a removal.
        let mut old = older(&one);
        old.rotate(&b.key, &ring, NOW).unwrap();
        one.merge(old.ops());
        assert!(one.view().needs_rotation());
        let ring = ring_of(&one, &a);
        one.rotate(&a.key, &ring, NOW).unwrap();
        assert!(!holds_current(&one, &x) && !one.view().needs_rotation());
        for action in [backup(&[&x]), Action::AddDevices { members: named(&[&x]) }] { assert!(order(&mut one, &c, action).is_err()); }
        order(&mut one, &c, Action::RemoveDevice { device: x.device.id }).unwrap();
        let v = one.view();
        assert!(v.removed.contains(&x.device.id) && !v.needs_rotation());
        // The recovery code itself cannot be made one.
        let pool = one.pool;
        let own = Action::AddBackups { members: vec![OrderMember { device: pool, seal_key: Hex32([1; 32]),
            settings: DeviceSettings { keep: KeepMode::All, limit: None, mount: false } }] };
        raw(&mut one, &a.key, Body::Ordered { signed: Box::new(ordered(Some(pool), &a, own, 7)) });
        assert_eq!(one.view().role(&pool), Some(Role::Admin));
    }

    /// An older puddle keeps the order as one from a newer puddle, see `verify`. It must agree on
    /// who has the key and on which key, or it could hand the key to somebody that others removed.
    #[test]
    fn an_older_puddle_agrees_on_the_key_and_takes_a_backup_server_for_a_stranger() {
        // It cannot read the action, whatever it does know about orders.
        let root = SecretKey::generate();
        let (a, b, c, s) = (who("a"), who("b"), who("c"), who("s"));
        let mut log = found(&root, &[&a, &b, &c]);
        order(&mut log, &a, backup(&[&s])).unwrap();
        log.name_self(&s.key, s.device.clone(), NOW).unwrap();
        // The bytes of an action that this puddle does not know, in the place of that one.
        let at = log.ops.values().find(|s| matches!(&s.op.body, Body::Ordered { .. })).unwrap().signed.body.clone();
        let (from, to) = (b"add_backups".as_slice(), b"add_bbckups".as_slice());
        let mut newer = at.clone();
        if let Some(n) = at.windows(from.len()).position(|w| w == from) { newer[n..n + to.len()].copy_from_slice(to); }
        else { panic!("the action is not written by its name") }
        let sig = a.key.sign(&sig_message(&log.pool, &newer)).to_bytes().to_vec();
        assert_eq!(verify(&log.pool, &SignedOp { body: newer, sig }).unwrap().body, Body::Unknown);

        let old = older(&log);
        let v = old.view();
        assert!(v.role(&s.device.id).is_none() && !v.keeps_copies(&s.device.id) && v.name(&s.device.id).is_none());
        assert_eq!(v.epoch(), log.view().epoch());
        // It makes the next key without it, and passes the order on as it came.
        let mut next = old.clone();
        order(&mut next, &b, Action::RemoveDevice { device: c.device.id }).unwrap();
        assert!(!was_given_a_key(&next, &s));
        assert!(order(&mut next, &b, Action::RemoveDevice { device: s.device.id }).is_err(), "so the console must not ask it to");
        let mut back = Log::decode(log.pool, &next.encode()).unwrap();
        assert_eq!(back.view().role(&s.device.id), Some(Role::Storage));
        assert!(back.view().removed.contains(&c.device.id) && !back.view().needs_rotation());
        order(&mut back, &a, Action::RemoveDevice { device: s.device.id }).unwrap();
        let v = older(&back).view();
        assert_eq!(v.removed, BTreeSet::from([c.device.id]));
        assert!(!v.needs_rotation());
    }

    /// Several devices change a console pool apart, some of them removed or hostile. Every
    /// device that hears everything agrees, in whatever order it heard it, and nothing it
    /// hears later brings a removed device back.
    #[test]
    fn console_pools_merge_the_same_in_any_order() {
        let (mut backups, mut both) = (0, 0);
        for seed in 1..=if cfg!(debug_assertions) { 12 } else { 100 } {
            let mut rng = Prng(seed);
            let root = SecretKey::generate();
            let all: Vec<Who> = (0..7).map(|n| who(&format!("d{n}"))).collect();
            let mut logs = vec![found(&root, &[&all[0], &all[1], &all[2]]); 3];
            let pool = logs[0].pool;
            for _ in 0..40 {
                let at = rng.next() as usize % logs.len();
                let (w, x) = (&all[rng.next() as usize % all.len()], &all[rng.next() as usize % all.len()]);
                let log = &mut logs[at];
                let ring = ring_of(log, w);
                match rng.next() % 15 {
                    12 if w.device.id != x.device.id => { let _ = order(log, w, backup(&[x])); }
                    13 if w.device.id != x.device.id => { raw(log, &w.key, Body::Ordered { signed: Box::new(ordered(Some(pool), w, backup(&[x]), 7)) }); }
                    0..=2 if w.device.id != x.device.id => { let _ = order(log, w, Action::AddDevices { members: named(&[x]) }); }
                    3 => { let _ = order(log, w, Action::RemoveDevice { device: x.device.id }); }
                    4 => { let _ = order(log, w, Action::SetDevice { device: w.device.id, settings: settings(if at == 0 { KeepMode::All } else { KeepMode::Recent }) }); }
                    5 => { let _ = log.rotate(&w.key, &ring, NOW); }
                    6 => { let _ = log.name_self(&w.key, Device { name: format!("n{}", rng.next() % 9), ..w.device.clone() }, NOW); }
                    7 => { raw(log, &w.key, Body::Epoch { number: 1 + (rng.next() % 9) as u32, key: [at as u8; 16], sealed: vec![], ring: vec![] }); }
                    8 if w.device.id != x.device.id => { raw(log, &w.key, Body::Ordered { signed: Box::new(ordered(Some(pool), w, Action::AddDevices { members: named(&[x]) }, 8)) }); }
                    9 if w.device.id != x.device.id => {
                        // An order that waited, written down by whoever holds it, member or not.
                        raw(log, &w.key, Body::Ordered { signed: Box::new(ordered(Some(pool), w, Action::AddDevices { members: named(&[x]) }, 7)) });
                    }
                    10 if rng.next() % 4 == 0 => { raw(log, &w.key, Body::Remove { device: w.device.id, upto: 1, last: [0; 32] }); }
                    _ => {
                        let ops = logs[rng.next() as usize % 3].ops();
                        logs[at].merge(ops);
                    }
                }
            }
            let mut ops: Vec<SignedOp> = logs.iter().flat_map(Log::ops).collect();
            let mut whole = Log::new(pool);
            whole.merge(ops.clone());
            let want = format!("{:?}", whole.view());
            // No member gave a key to a device that is a backup server, and a puddle that does not
            // know of those agrees on everything else.
            let (v, old) = (whole.view(), older(&whole).view());
            for w in &all {
                let role = v.nodes.get(&w.device.id).map(|n| n.role);
                backups += usize::from(role == Some(Role::Storage));
                both += usize::from(is_both(&v, &w.device.id));
                if role == Some(Role::Storage) { assert!(!was_given_a_key(&whole, w) && ring_of(&whole, w).is_empty(), "seed {seed}"); }
                let known = role == Some(Role::Admin);
                assert_eq!(old.nodes.contains_key(&w.device.id), known, "seed {seed}");
                assert_eq!(old.removed.contains(&w.device.id), known && v.removed.contains(&w.device.id), "seed {seed}");
            }
            assert_eq!((old.epoch(), old.keep(), old.copies()), (v.epoch(), v.keep(), v.copies()), "seed {seed}");
            for _ in 0..4 {
                rng.shuffle(&mut ops);
                let mut log = Log::new(pool);
                let (mut gone, mut seen) = (BTreeSet::new(), BTreeSet::new());
                for part in ops.chunks(1 + rng.next() as usize % 9) {
                    log.merge(part.to_vec());
                    let v = log.view();
                    if v.governed.is_none() { continue }
                    assert!(v.removed.is_superset(&gone), "seed {seed}: a removed device came back");
                    assert!(seen.iter().all(|id| v.members.contains_key(id) || v.removed.contains(id) || is_both(&v, id)), "seed {seed}");
                    gone = v.removed.clone();
                    seen = v.members.keys().copied().collect();
                }
                assert_eq!(format!("{:?}", log.view()), want, "seed {seed}");
            }
            // What the members do next puts the key back in order.
            for _ in 0..4 {
                let v = whole.view();
                let Some(w) = all.iter().find(|w| v.role(&w.device.id).is_some() && holds_current(&whole, w)) else { break };
                let ring = ring_of(&whole, w);
                if v.needs_rotation() { whole.rotate(&w.key, &ring, NOW).unwrap(); continue }
                for id in v.without_key(NOW) { whole.grant(&w.key, id, &ring, NOW).unwrap(); }
            }
            let v = whole.view();
            if all.iter().any(|w| v.role(&w.device.id).is_some() && holds_current(&whole, w)) {
                for w in all.iter().filter(|w| !is_both(&v, &w.device.id)) {
                    assert_eq!(holds_current(&whole, w), v.role(&w.device.id).is_some_and(Role::trusted), "seed {seed} {}", w.device.name);
                }
            }
        }
        assert!(backups > 0 && both > 0, "the seeds cover neither");
    }

    #[test]
    fn a_removal_leaves_the_keys_that_the_removed_device_handed_over() {
        let (_root, e, mut log, _) = pool();
        let l = join(&mut log, &e.key, Role::Editor, "laptop");
        give_key(&mut log, &e, &l);
        // The admin makes an invite and goes out of reach. Another device lets somebody in with it.
        let seed = log.invite(&e.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        let mut far = log.clone();
        let f = who("f");
        let op = log.join(&f.key, &seed, f.device.clone(), NOW).unwrap();
        log.merge(vec![op]);
        give_key(&mut log, &l, &f);
        let had = ring_of(&log, &f);
        assert_eq!(had.len(), 1);
        // It removes that device before it has heard of the new one.
        let ring = ring_of(&far, &e);
        far.remove(&e.key, l.device.id, &ring, NOW).unwrap();
        log.merge(far.ops());
        let v = log.view();
        assert_eq!(v.role(&f.device.id), Some(Role::Editor));
        assert!(ring_of(&log, &f).is_empty() && v.withheld(&f.device.id, NOW), "older versions decide the same");
        // So nothing new is encrypted for it, but what it saved still opens.
        assert_eq!(log.every_key(&f.device.id, &f.seal), had);
        // Nobody else gets anything out of that, nor does a storage device that was sent a key.
        assert!(log.every_key(&f.device.id, &SealKey::generate()).is_empty());
        let st = join(&mut log, &e.key, Role::Storage, "box");
        let (&kid, key) = had.first_key_value().unwrap();
        let sealed = seal_to(&st.device.seal, &grant_ctx(&log.pool, &kid, &st.device.id), key).unwrap();
        raw(&mut log, &e.key, Body::Grant { key: kid, to: st.device.id, sealed });
        assert!(log.every_key(&st.device.id, &st.seal).is_empty());
    }

    #[test]
    fn a_removal_undone_by_a_restored_admin_is_made_again_and_the_key_held_back() {
        let (_root, a, mut log, _) = pool();
        let b = join(&mut log, &a.key, Role::Admin, "b");
        give_key(&mut log, &a, &b);
        let t = join(&mut log, &a.key, Role::Admin, "thief");
        give_key(&mut log, &a, &t);
        let mut backup = log.clone();
        let ring = ring_of(&log, &a);
        log.remove(&a.key, t.device.id, &ring, NOW).unwrap();
        // What the removed device signs later must not count after the repair either.
        raw(&mut log, &t.key, Body::Invite { id: SecretKey::generate().public(), role: Role::Admin, expires: NOW + DAY_MS, uses: 1, epoch: 2 });
        let invites = log.view().invites.len();
        backup.invite(&a.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        log.merge(backup.ops());

        let v = log.view();
        assert!(v.role(&t.device.id).is_some(), "the replay rules stay as they are");
        assert_eq!(v.undone, BTreeMap::from([(t.device.id, BTreeSet::from([a.device.id]))]));
        assert!(v.must_redo(&a.device.id) && !v.must_redo(&b.device.id));
        // No member hands it the key made after its removal: not by itself, not with a new key.
        assert!(v.without_key(NOW).is_empty());
        let ring = ring_of(&log, &b);
        assert!(log.grant(&b.key, t.device.id, &ring, NOW).is_err());
        let mut rotated = log.clone();
        rotated.rotate(&b.key, &ring, NOW).unwrap();
        assert!(!holds_current(&rotated, &t) && holds_current(&rotated, &a) && holds_current(&rotated, &b));

        // An older version does hand it over. The repair changes the key after that as well.
        let sealed = seal_to(&t.device.seal, &grant_ctx(&log.pool, &v.epoch().unwrap().1, &t.device.id), &ring[&v.epoch().unwrap().1]).unwrap();
        raw(&mut log, &b.key, Body::Grant { key: v.epoch().unwrap().1, to: t.device.id, sealed });
        assert!(holds_current(&log, &t));
        let ring = ring_of(&log, &b);
        assert!(log.redo_removals(&b.key, &ring, NOW).unwrap().is_empty(), "only its author");
        let ring = ring_of(&log, &a);
        assert_eq!(log.redo_removals(&a.key, &ring, NOW).unwrap(), [t.device.id]);
        let v = log.view();
        assert!(v.removed.contains(&t.device.id) && v.undone.is_empty() && !v.needs_rotation());
        assert!(!holds_current(&log, &t) && holds_current(&log, &b));
        assert!(v.invites.len() <= invites, "cut where the first removal cut");
        let len = log.ops.len();
        assert!(log.redo_removals(&a.key, &ring, NOW).unwrap().is_empty());
        assert_eq!(log.ops.len(), len, "once is enough");
    }

    #[test]
    fn a_recovery_code_used_twice_apart_names_the_devices_that_are_back() {
        let (root, a, mut log, _) = pool();
        let thieves = ["one", "two"].map(|n| { let t = join(&mut log, &a.key, Role::Editor, n); give_key(&mut log, &a, &t); t });
        let mut logs = [log.clone(), log];
        for (l, t) in logs.iter_mut().zip(&thieves) {
            let ring = l.view().unlock(&root.public(), &root_seal(&root));
            l.remove(&root, t.device.id, &ring, NOW).unwrap();
        }
        let [mut log, other] = logs;
        log.merge(other.ops());
        let v = log.view();
        assert!(thieves.iter().all(|t| v.role(&t.device.id).is_some()));
        assert_eq!(v.undone.keys().copied().collect::<BTreeSet<_>>(), thieves.iter().map(|t| t.device.id).collect());
        assert!(v.undone.values().all(|by| *by == BTreeSet::from([root.public()])));
        // A key made meanwhile, for whatever reason, is not for them.
        let ring = ring_of(&log, &a);
        log.rotate(&a.key, &ring, NOW).unwrap();
        assert!(log.view().without_key(NOW).is_empty() && thieves.iter().all(|t| !holds_current(&log, t)));
        // Any admin that may remove them settles it, one by one.
        for t in &thieves {
            let ring = ring_of(&log, &a);
            log.remove(&a.key, t.device.id, &ring, NOW).unwrap();
            assert!(!log.view().undone.contains_key(&t.device.id));
        }
        assert!(log.view().undone.is_empty());
    }

    /// Nobody makes a removal with the recovery code again by itself. Until somebody does it by
    /// hand the device is a member, and as an admin it can let others in and remove them.
    #[test]
    fn a_device_removed_again_by_hand_keeps_nothing_it_did_while_it_was_back() {
        let (root, a, mut log, _) = pool();
        let t = join(&mut log, &a.key, Role::Admin, "thief");
        give_key(&mut log, &a, &t);
        let e = join(&mut log, &a.key, Role::Editor, "e");
        give_key(&mut log, &a, &e);
        let before = log.clone();
        log.invite(&t.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        let mut other = log.clone();
        let ring = log.view().unlock(&root.public(), &root_seal(&root));
        log.remove(&root, t.device.id, &ring, NOW).unwrap();
        other.invite(&root, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
        log.merge(other.ops());
        assert!(log.view().undone.contains_key(&t.device.id));

        // It also signs another operation under the number where it was cut. One that sorts first.
        let cut = log.last(&t.device.id);
        let mut rewritten = (0..).map(|_| {
            let mut l = before.clone();
            let seed = l.invite(&t.key, Role::Editor, 1, NOW + DAY_MS, NOW).unwrap();
            (l, seed)
        }).find(|(l, _)| l.last(&t.device.id).0 == cut.0 && l.last(&t.device.id).1 < cut.1).unwrap();
        let sly = who("sly");
        let op = rewritten.0.join(&sly.key, &rewritten.1, sly.device.clone(), NOW).unwrap();
        log.merge(rewritten.0.ops());
        log.merge(vec![op]);
        let only_rewritten = log.clone();
        let friend = join(&mut log, &t.key, Role::Editor, "friend");
        let ring = ring_of(&log, &t);
        log.remove(&t.key, e.device.id, &ring, NOW).unwrap();
        assert!(log.view().role(&friend.device.id).is_some() && log.view().role(&e.device.id).is_none());

        // One device, or all devices of a person, which takes another path.
        for before in [only_rewritten, log] {
            for batch in [false, true] {
                let mut log = before.clone();
                let ring = ring_of(&log, &a);
                if batch { log.remove_batch(&a.key, &[t.device.id], &ring, NOW).unwrap() }
                else { log.remove(&a.key, t.device.id, &ring, NOW).unwrap() }
                let v = log.view();
                assert!(v.removed.contains(&t.device.id) && v.undone.is_empty());
                assert!(v.role(&friend.device.id).is_none() && v.role(&sly.device.id).is_none(), "batch: {batch}");
                assert_eq!(v.role(&e.device.id), Some(Role::Editor), "its removals do not count either");
            }
        }
    }

    #[test]
    fn a_storage_device_gets_no_key_when_its_invite_stopped_counting() {
        let (_root, a, mut log, _) = pool();
        let b = join(&mut log, &a.key, Role::Admin, "b");
        give_key(&mut log, &a, &b);
        // Both are let in by an admin that is removed by one that had not heard of it.
        let mut far = log.clone();
        let (st, ed) = (join(&mut log, &b.key, Role::Storage, "box"), join(&mut log, &b.key, Role::Editor, "ed"));
        let added = who("added");
        log.add(&b.key, added.device.clone(), Role::Reader, NOW).unwrap();
        let (kid, key) = ring_of(&log, &a).pop_first().unwrap();
        for w in [&st, &ed, &added] {
            let sealed = seal_to(&w.device.seal, &grant_ctx(&log.pool, &kid, &w.device.id), &key).unwrap();
            raw(&mut log, &b.key, Body::Grant { key: kid, to: w.device.id, sealed });
        }
        let ring = ring_of(&far, &a);
        far.remove(&a.key, b.device.id, &ring, NOW).unwrap();
        log.merge(far.ops());
        let v = log.view();
        assert!([&st, &ed, &added].iter().all(|w| !v.nodes.contains_key(&w.device.id)));
        for w in [&ed, &added] { assert_eq!(log.every_key(&w.device.id, &w.seal), Ring::from([(kid, key)])); }
        assert!(log.every_key(&st.device.id, &st.seal).is_empty());
        // It cannot give itself another role.
        raw(&mut log, &st.key, Body::Add { device: st.device.clone(), role: Role::Reader });
        assert!(log.every_key(&st.device.id, &st.seal).is_empty());
    }

    /// Otherwise whoever is not an admin, or no longer, could keep the key from any member.
    #[test]
    fn only_who_could_remove_a_device_can_hold_back_its_key() {
        let (_root, a, mut log, _) = pool();
        let b = join(&mut log, &a.key, Role::Admin, "b");
        give_key(&mut log, &a, &b);
        let e = join(&mut log, &a.key, Role::Editor, "e");
        give_key(&mut log, &a, &e);
        let twice = |log: &mut Log, by: &Who, device: EndpointId| {
            let mut other = log.clone();
            raw(log, &by.key, Body::Remove { device, upto: 1, last: [0; 32] });
            raw(&mut other, &by.key, Body::Remove { device, upto: 2, last: [0; 32] });
            log.merge(other.ops());
        };
        twice(&mut log, &who("stranger"), e.device.id);
        twice(&mut log, &e, b.device.id);
        twice(&mut log, &b, a.device.id);
        assert!(log.view().undone.is_empty());
        let ring = ring_of(&log, &a);
        log.remove(&a.key, b.device.id, &ring, NOW).unwrap();
        twice(&mut log, &b, e.device.id);
        assert!(log.view().undone.is_empty() && holds_current(&log, &e));
        // Nor does leaving, which is up to the device itself.
        twice(&mut log, &e, e.device.id);
        assert!(log.view().undone.is_empty());
    }

    /// Admins and the recovery code act on copies of the log that are out of contact, and copies
    /// are put back from backups, so numbers are used again and again. Whoever hears everything
    /// agrees in whatever order it heard it, and no removal is lost unseen: the device is out, or
    /// it is known that it has to be removed again and gets no key.
    #[test]
    fn removals_are_final_or_reported_when_numbers_are_used_twice() {
        let (mut undone_once, mut lost) = (0, 0);
        for seed in 1..=if cfg!(debug_assertions) { 25 } else { 200 } {
            let mut rng = Prng(seed);
            let (root, a, mut log, _) = pool();
            let b = join(&mut log, &a.key, Role::Admin, "b");
            give_key(&mut log, &a, &b);
            let targets: Vec<Who> = (0..5).map(|n| {
                let t = join(&mut log, &a.key, Role::Editor, &format!("t{n}"));
                give_key(&mut log, &a, &t);
                t
            }).collect();
            let root = Who { seal: root_seal(&root), device: a.device.clone(), key: root };
            let mut logs = vec![log.clone(); 3];
            let mut backups = vec![log.clone(); 3];
            let (mut sent, mut removed) = (log.ops(), BTreeSet::new());
            for _ in 0..30 {
                let at = rng.next() as usize % logs.len();
                let w = [&a, &b, &root][rng.next() as usize % 3];
                let t = &targets[rng.next() as usize % targets.len()];
                let log = &mut logs[at];
                let ring = log.view().unlock(&w.key.public(), &w.seal);
                match rng.next() % 9 {
                    0..=1 => if log.remove(&w.key, t.device.id, &ring, NOW).is_ok() { removed.insert(t.device.id); },
                    2 => { let _ = log.invite(&w.key, Role::Editor, 1, NOW + DAY_MS, NOW); }
                    3 => { let _ = log.rotate(&w.key, &ring, NOW); }
                    4 => { let _ = log.redo_removals(&w.key, &ring, NOW); }
                    5 => backups[at] = log.clone(),
                    6 => *log = backups[at].clone(),
                    _ => {
                        let ops = logs[rng.next() as usize % 3].ops();
                        logs[at].merge(ops);
                    }
                }
                sent.extend(logs[at].ops());
            }
            let mut whole = Log::new(log.pool);
            whole.merge(sent.clone());
            let want = format!("{:?}", whole.view());
            for _ in 0..3 {
                rng.shuffle(&mut sent);
                let mut log = Log::new(whole.pool);
                for part in sent.chunks(1 + rng.next() as usize % 9) { log.merge(part.to_vec()); }
                assert_eq!(format!("{:?}", log.view()), want, "seed {seed}");
            }
            let v = whole.view();
            for id in &removed {
                assert!(v.removed.contains(id) || v.undone.contains_key(id), "seed {seed}: a removal was lost without a word");
            }
            assert!(v.undone.keys().all(|id| removed.contains(id)), "seed {seed}: nobody removed that device");
            lost += v.undone.len();
            undone_once += usize::from(!v.undone.is_empty());
            // What the members do next by themselves gives none of those a new key.
            let ring = ring_of(&whole, &b);
            whole.rotate(&b.key, &ring, NOW).unwrap();
            for id in whole.view().without_key(NOW) { whole.grant(&b.key, id, &ring_of(&whole, &b), NOW).unwrap(); }
            for t in &targets {
                assert_eq!(holds_current(&whole, t), !removed.contains(&t.device.id), "seed {seed} {}", t.device.name);
            }
            // The devices make their own removals again. Those with the code take a person.
            for w in [&a, &b, &root] {
                let ring = whole.view().unlock(&w.key.public(), &w.seal);
                whole.redo_removals(&w.key, &ring, NOW).unwrap();
                let v = whole.view();
                assert!(!v.must_redo(&w.key.public()), "seed {seed}");
            }
            let v = whole.view();
            assert!(v.undone.is_empty() && removed.is_subset(&v.removed), "seed {seed}");
            let mut ops = whole.ops();
            rng.shuffle(&mut ops);
            let mut log = Log::new(whole.pool);
            log.merge(ops);
            assert_eq!(format!("{:?}", log.view()), format!("{v:?}"), "seed {seed}");
        }
        assert!(undone_once > 2 && lost > 2, "the test never used a number twice: {undone_once} {lost}");
    }
}
