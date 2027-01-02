// SPDX-License-Identifier: MPL-2.0
//! Passkey-authorized console orders. The service carries these bytes but is never
//! an authority. A pool's admin device holds its own passkey allowlist and replay log.
use std::{fs::{self, File, OpenOptions}, io::Write, path::Path};
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{Context, Result, anyhow, ensure};
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use iroh::EndpointId;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::{config::write_durable, index::Keep};

/// Fixed BLAKE3 derive_key context for `pools[].id`. Members of a pool derive the
/// same opaque ID without sending the raw pool public key.
pub const POOL_ID_CONTEXT: &str = "puddle service pool id v1";
pub const CHALLENGE_CONTEXT: &str = "puddle console order challenge v1";
const CHECK_CONTEXT: &str = "puddle console passkey check v1";
const DEVICE_CODE_CONTEXT: &str = "puddle 2026-12 pinned passkey code v1";

fn short_code(context: &str, parts: &[&str]) -> String {
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u16).to_be_bytes());
        bytes.extend_from_slice(part.as_bytes());
    }
    // 80 bits. The server may choose the key it offers and knows the code it has to match, so
    // it could search for a match to a short one.
    let code = data_encoding::BASE32_NOPAD.encode(&blake3::derive_key(context, &bytes)[..10]);
    format!("{}-{}-{}-{}", &code[..4], &code[4..8], &code[8..12], &code[12..])
}
const DOMAIN: &[u8] = b"puddle-console-order\0";
const MAX_ORDER_AGE: u64 = 60 * 60 * 1000;
const MAX_FUTURE: u64 = 5 * 60 * 1000;
const MAX_JOURNAL: usize = 32 * 1024 * 1024;
const RECORD_LEN: usize = 73;

/// Derive the opaque pool ID sent in reports from the pool's public key.
pub fn service_pool_id(pool: &EndpointId) -> String {
    HEXLOWER.encode(&blake3::derive_key(POOL_ID_CONTEXT, pool.as_bytes()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hex32(pub [u8; 32]);

impl Serialize for Hex32 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&HEXLOWER.encode(&self.0))
    }
}
impl<'de> Deserialize<'de> for Hex32 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let bytes = HEXLOWER.decode(s.as_bytes()).map_err(serde::de::Error::custom)?;
        if bytes.len() != 32 || HEXLOWER.encode(&bytes) != s {
            return Err(serde::de::Error::custom("expected 32 lowercase hex bytes"));
        }
        Ok(Self(bytes.try_into().expect("checked length")))
    }
}

/// Every action has one exact target. The executor is separately bound by `Order`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    SetStorageLimit { device: EndpointId, bytes: u64 },
    SetOffload { device: EndpointId, mode: OffloadMode },
    SetCacheDays { device: EndpointId, days: u32 },
    /// Download every file to this device, as `puddle keep .` does. It does not make it count as a copy.
    SetOffline { device: EndpointId, on: bool },
    /// Hold copies for the pool only when servers cannot: a computer rather than a server.
    SetFallback { device: EndpointId, on: bool },
    RemoveDevice { device: EndpointId },
    RemovePerson { person: EndpointId },
    CreatePool { name: String, copies: Option<u8>, members: Vec<OrderMember> },
    AddDevices { members: Vec<OrderMember> },
    /// As `AddDevices`, for devices that hold encrypted copies and never get the pool's key. An
    /// action of its own, because an older puddle would give the key to whatever `AddDevices` names.
    AddBackups { members: Vec<OrderMember> },
    SetDevice { device: EndpointId, settings: DeviceSettings },
    SetCopies { previous: u8, copies: u8 },
    /// How many days old versions are kept, 0 for ever.
    SetHistory { previous: u32, days: u32 },
    /// For a pool of another organization, named in `Order::pool_id`: this device may join it.
    AcceptPool { settings: DeviceSettings },
}

impl Action {
    /// The devices that this lets into a pool, with or without its key.
    pub fn admits(&self) -> Option<&[OrderMember]> {
        match self {
            Action::CreatePool { members, .. } | Action::AddDevices { members } | Action::AddBackups { members } => Some(members),
            _ => None,
        }
    }
}

/// Orders and reports write the time old versions are kept as days, with 0 for ever.
pub fn keep_of(days: u32) -> Keep {
    if days == 0 { Keep::Forever } else { Keep::Days(days) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepMode { All, Used, Recent }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSettings {
    pub keep: KeepMode,
    pub limit: Option<u64>,
    pub mount: bool,
}

impl DeviceSettings {
    /// A backup server holds every file and cannot read one, so only its limit can be chosen.
    pub fn is_backup(&self) -> bool {
        self.keep == KeepMode::All && !self.mount
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.limit.is_none_or(|n| (1..=9_007_199_254_740_991).contains(&n)),
            "device space limit is invalid");
        Ok(())
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(match self.keep { KeepMode::All => 1, KeepMode::Used => 2, KeepMode::Recent => 3 });
        out.extend_from_slice(&self.limit.unwrap_or(0).to_be_bytes());
        out.push(u8::from(self.mount));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderMember {
    pub device: EndpointId,
    pub seal_key: Hex32,
    pub settings: DeviceSettings,
}

fn check_members(members: &[OrderMember]) -> Result<()> {
    ensure!((1..=64).contains(&members.len()), "order must name 1 to 64 devices");
    let mut previous: Option<EndpointId> = None;
    for member in members {
        member.settings.validate()?;
        ensure!(previous.is_none_or(|p| p.as_bytes() < member.device.as_bytes()),
            "order devices must be unique and sorted by key");
        previous = Some(member.device);
    }
    Ok(())
}

fn encode_members(out: &mut Vec<u8>, members: &[OrderMember]) {
    out.extend_from_slice(&(members.len() as u16).to_be_bytes());
    for member in members {
        out.extend_from_slice(member.device.as_bytes());
        out.extend_from_slice(&member.seal_key.0);
        member.settings.encode(out);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OffloadMode { Off, On, Recent }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub version: u16,
    /// 16-byte service organization identifier, represented as lowercase hex.
    pub org_id: String,
    /// The locally derived service pool ID, never the raw pool public key.
    pub pool_id: String,
    /// Exactly one admin is allowed to execute this order.
    pub executor: EndpointId,
    pub action: Action,
    pub id: Hex32,
    pub issued_ms: u64,
    pub expires_ms: u64,
}

fn lower_hex(s: &str, bytes: usize) -> Result<Vec<u8>> {
    ensure!(s.len() == bytes * 2, "invalid identifier length");
    let decoded = HEXLOWER.decode(s.as_bytes()).context("identifier is not hex")?;
    ensure!(HEXLOWER.encode(&decoded) == s, "identifier must be lowercase hex");
    Ok(decoded)
}

impl Order {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported order version");
        lower_hex(&self.org_id, 16)?;
        lower_hex(&self.pool_id, 32)?;
        ensure!(self.id.0 != [0; 32], "order id is empty");
        ensure!(self.issued_ms < self.expires_ms && self.expires_ms - self.issued_ms <= MAX_ORDER_AGE,
            "order lifetime is invalid");
        if let Action::SetCacheDays { device, days } = &self.action {
            ensure!(*device == self.executor, "cache time is for another device");
            ensure!(crate::settings::valid_cache_days(*days), "invalid cache time");
        }
        if let Action::SetOffline { device, .. } = &self.action {
            ensure!(*device == self.executor, "offline setting is for another device");
        }
        if let Action::SetFallback { device, .. } = &self.action {
            ensure!(*device == self.executor, "computer setting is for another device");
        }
        match &self.action {
            Action::CreatePool { name, copies, members } => {
                ensure!(self.pool_id == "00".repeat(32), "create order must not name an existing pool");
                ensure!(!name.is_empty() && name.len() <= 64 && name.nfc().eq(name.chars())
                    && name.trim() == name && name != "." && name != ".."
                    && !name.contains('/') && !name.chars().any(char::is_control), "invalid pool name");
                // A local pool home also disallows these path characters and hidden names.
                crate::layout::validate(name)?;
                ensure!(copies.is_none_or(|n| n <= 8), "invalid copy count");
                check_members(members)?;
                ensure!(members.iter().any(|member| member.device == self.executor),
                    "maker is not a named member");
            }
            Action::AddDevices { members } => {
                check_members(members)?;
                ensure!(!members.iter().any(|member| member.device == self.executor),
                    "executor is already a member");
            }
            Action::AddBackups { members } => {
                check_members(members)?;
                ensure!(!members.iter().any(|member| member.device == self.executor),
                    "executor is already a member");
                ensure!(members.iter().all(|member| member.settings.is_backup()),
                    "a backup server keeps every file and has no folder");
            }
            Action::SetCopies { previous, copies } => {
                ensure!(*previous <= 16 && *copies <= 16 && previous != copies, "invalid copy targets");
            }
            Action::SetHistory { previous, days } => {
                ensure!(keep_of(*previous).valid() && keep_of(*days).valid() && previous != days, "invalid history times");
            }
            Action::SetDevice { device, settings } => {
                settings.validate()?;
                ensure!(*device == self.executor, "device setting must be executed by its target");
            }
            Action::AcceptPool { settings } => {
                settings.validate()?;
                ensure!(self.pool_id != "00".repeat(32), "accept order names no pool");
            }
            _ => {}
        }
        Ok(())
    }

    /// Canonical encoding: domain followed by eight u16-BE length-prefixed
    /// fields: version, org, derived pool, executor, action, id, issue, expiry.
    /// Integers are BE; the action begins with a one-byte tag.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DOMAIN);
        fn field(out: &mut Vec<u8>, data: &[u8]) {
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        field(&mut out, &self.version.to_be_bytes());
        field(&mut out, &lower_hex(&self.org_id, 16)?);
        field(&mut out, &lower_hex(&self.pool_id, 32)?);
        field(&mut out, self.executor.as_bytes());
        let mut action = Vec::with_capacity(66);
        match &self.action {
            Action::SetStorageLimit { device, bytes } => {
                action.push(1); action.extend_from_slice(device.as_bytes()); action.extend_from_slice(&bytes.to_be_bytes());
            }
            Action::SetOffload { device, mode } => {
                action.push(2); action.extend_from_slice(device.as_bytes());
                action.push(match mode { OffloadMode::Off => 0, OffloadMode::On => 1, OffloadMode::Recent => 2 });
            }
            Action::SetCacheDays { device, days } => {
                action.push(3); action.extend_from_slice(device.as_bytes()); action.extend_from_slice(&days.to_be_bytes());
            }
            Action::SetOffline { device, on } => {
                action.push(13); action.extend_from_slice(device.as_bytes()); action.push(u8::from(*on));
            }
            Action::SetFallback { device, on } => {
                action.push(15); action.extend_from_slice(device.as_bytes()); action.push(u8::from(*on));
            }
            Action::RemoveDevice { device } => { action.push(5); action.extend_from_slice(device.as_bytes()); }
            Action::RemovePerson { person } => { action.push(6); action.extend_from_slice(person.as_bytes()); }
            Action::CreatePool { name, copies, members } => {
                action.push(7);
                action.extend_from_slice(&(name.len() as u16).to_be_bytes());
                action.extend_from_slice(name.as_bytes());
                // Zero stands for no choice here, so Extend, which is 0 copies, needs another value.
                action.push(match copies { None => 0, Some(0) => 255, Some(n) => *n });
                encode_members(&mut action, members);
            }
            Action::SetCopies { previous, copies } => action.extend_from_slice(&[10, *previous, *copies]),
            Action::SetHistory { previous, days } => {
                action.push(12); action.extend_from_slice(&previous.to_be_bytes()); action.extend_from_slice(&days.to_be_bytes());
            }
            Action::AddDevices { members } => { action.push(8); encode_members(&mut action, members); }
            Action::AddBackups { members } => { action.push(14); encode_members(&mut action, members); }
            Action::SetDevice { device, settings } => {
                action.push(9); action.extend_from_slice(device.as_bytes()); settings.encode(&mut action);
            }
            Action::AcceptPool { settings } => { action.push(11); settings.encode(&mut action); }
        }
        field(&mut out, &action);
        field(&mut out, &self.id.0);
        field(&mut out, &self.issued_ms.to_be_bytes());
        field(&mut out, &self.expires_ms.to_be_bytes());
        Ok(out)
    }

    pub fn challenge(&self) -> Result<[u8; 32]> {
        Ok(blake3::derive_key(CHALLENGE_CONTEXT, &self.encode()?))
    }

    pub fn check_scope(&self, pool: &EndpointId, me: &EndpointId, now: u64) -> Result<()> {
        self.validate()?;
        ensure!(!matches!(&self.action, Action::CreatePool { .. }), "create order has no pool yet");
        ensure!(!matches!(&self.action, Action::AcceptPool { .. }), "accept order is for the device, not a pool");
        ensure!(self.pool_id == service_pool_id(pool), "order is for another pool");
        ensure!(self.executor == *me, "order is for another admin device");
        ensure!(self.issued_ms <= now.saturating_add(MAX_FUTURE), "order was issued too far in the future");
        ensure!(self.expires_ms > now, "order has expired");
        Ok(())
    }

    pub fn check_create_scope(&self, me: &EndpointId, now: u64) -> Result<()> {
        self.validate()?;
        ensure!(matches!(&self.action, Action::CreatePool { .. }), "not a create order");
        ensure!(self.executor == *me, "create order is for another device");
        ensure!(self.issued_ms <= now.saturating_add(MAX_FUTURE), "order was issued too far in the future");
        ensure!(self.expires_ms > now, "order has expired");
        Ok(())
    }

    pub fn check_accept_scope(&self, me: &EndpointId, now: u64) -> Result<()> {
        self.validate()?;
        ensure!(matches!(&self.action, Action::AcceptPool { .. }), "not an accept order");
        ensure!(self.executor == *me, "accept order is for another device");
        ensure!(self.issued_ms <= now.saturating_add(MAX_FUTURE), "order was issued too far in the future");
        ensure!(self.expires_ms > now, "order has expired");
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Passkey {
    pub org_id: String,
    pub credential_id: String,
    /// Uncompressed SEC1 P-256 point, base64url without padding.
    pub public_key: String,
    pub rp_id: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_key: Option<String>,
}

/// An order with the passkey's signature, as a pool's member log keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOrder {
    pub order: Order,
    pub assertion: Assertion,
}

/// What a pool made in the console starts from: the passkeys that decide who is in it, and
/// the order one of them signed to make it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Founding {
    pub passkeys: Vec<Passkey>,
    pub create: SignedOrder,
}

impl Founding {
    pub fn validate(&self) -> Result<()> {
        self.create.order.validate()?;
        ensure!(matches!(self.create.order.action, Action::CreatePool { .. }), "not a create order");
        ensure!((1..=16).contains(&self.passkeys.len()), "a pool needs 1 to 16 passkeys");
        for (i, key) in self.passkeys.iter().enumerate() {
            key.validate()?;
            ensure!(key.org_id == self.create.order.org_id, "passkey belongs to another organization");
            ensure!(!self.passkeys[..i].iter().any(|p| p.credential_id == key.credential_id), "passkey listed twice");
        }
        self.approves(&self.create)
    }

    /// Whether one of this pool's passkeys signed the order.
    pub fn approves(&self, signed: &SignedOrder) -> Result<()> {
        let key = self.passkeys.iter().find(|p| p.credential_id == signed.assertion.credential_id)
            .context("the order is signed by a passkey this pool does not know")?;
        verify(&signed.order, &signed.assertion, key)
    }
}

fn base64(field: &str, value: &str, max: usize) -> Result<Vec<u8>> {
    ensure!(value.len() <= max * 2, "{field} is too long");
    let decoded = BASE64URL_NOPAD.decode(value.as_bytes()).with_context(|| format!("invalid {field}"))?;
    ensure!(!decoded.is_empty() && decoded.len() <= max && BASE64URL_NOPAD.encode(&decoded) == value,
        "invalid {field} encoding or length");
    Ok(decoded)
}

impl Passkey {
    pub fn validate(&self) -> Result<()> {
        lower_hex(&self.org_id, 16)?;
        base64("credential id", &self.credential_id, 1024)?;
        let key = base64("public key", &self.public_key, 65)?;
        ensure!(key.len() == 65 && key[0] == 4, "public key must be uncompressed P-256");
        VerifyingKey::from_sec1_bytes(&key).map_err(|_| anyhow!("invalid P-256 public key"))?;
        ensure!(!self.rp_id.is_empty() && self.rp_id.len() <= 253 && self.rp_id.is_ascii()
            && self.rp_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-'),
            "invalid RP ID");
        ensure!(self.origin.len() <= 512, "origin is too long");
        let origin = url::Url::parse(&self.origin).context("invalid origin")?;
        ensure!(origin.origin().ascii_serialization() == self.origin, "origin must be exact scheme, host and port");
        let host = origin.host_str().context("origin has no host")?;
        ensure!(host == self.rp_id || host.ends_with(&format!(".{}", self.rp_id)), "RP ID does not match origin");
        ensure!(origin.scheme() == "https" || (host == "localhost" && origin.scheme() == "http"),
            "origin must use HTTPS");
        if let Some(backup) = &self.backup_key {
            let key = base64("backup key", backup, 65)?;
            ensure!(key.len() == 65 && key[0] == 4, "backup key must be uncompressed P-256");
            VerifyingKey::from_sec1_bytes(&key).map_err(|_| anyhow!("invalid P-256 backup key"))?;
        }
        Ok(())
    }

    pub fn check_code(&self, pool: &EndpointId) -> Result<String> {
        self.validate()?;
        // The derived ID, so the console can show the same code without learning the real one.
        let pool = service_pool_id(pool);
        Ok(short_code(CHECK_CONTEXT, &[&self.org_id, &pool, &self.credential_id, &self.public_key, &self.rp_id, &self.origin]))
    }

    /// The same on every device that knows this passkey, to compare what the service told each.
    pub fn device_code(&self) -> String {
        short_code(DEVICE_CODE_CONTEXT, &[&self.org_id, &self.credential_id, &self.public_key, &self.rp_id, &self.origin,
            self.backup_key.as_deref().unwrap_or_default()])
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry { pub passkeys: Vec<Passkey> }

fn registry_path(home: &Path) -> std::path::PathBuf { home.join("orders-passkeys.json") }

impl Registry {
    pub fn load(home: &Path) -> Result<Self> {
        let bytes = match fs::read(registry_path(home)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).context("reading passkey registry"),
        };
        ensure!(bytes.len() <= 32 * 1024, "passkey registry is too large");
        let registry: Self = serde_json::from_slice(&bytes).context("damaged passkey registry")?;
        ensure!(registry.passkeys.len() <= 16, "too many passkeys");
        for key in &registry.passkeys { key.validate()?; }
        Ok(registry)
    }

    pub fn add(home: &Path, passkey: Passkey) -> Result<()> {
        passkey.validate()?;
        let dir = File::open(home)?;
        dir.lock()?;
        let mut registry = Self::load(home)?;
        ensure!(registry.passkeys.len() < 16, "too many passkeys");
        ensure!(!registry.passkeys.iter().any(|p| p.credential_id == passkey.credential_id), "passkey already added");
        registry.passkeys.push(passkey);
        write_durable(&registry_path(home), &serde_json::to_vec(&registry)?)
    }

    pub fn remove(home: &Path, credential_id: &str) -> Result<()> {
        let dir = File::open(home)?;
        dir.lock()?;
        let mut registry = Self::load(home)?;
        let before = registry.passkeys.len();
        registry.passkeys.retain(|p| p.credential_id != credential_id);
        ensure!(registry.passkeys.len() != before, "passkey not found");
        write_durable(&registry_path(home), &serde_json::to_vec(&registry)?)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: Option<bool>,
}

pub fn verify(order: &Order, assertion: &Assertion, key: &Passkey) -> Result<()> {
    key.validate()?;
    ensure!(order.org_id == key.org_id, "order is for another organization");
    let credential = base64("credential id", &assertion.credential_id, 1024)?;
    ensure!(credential == base64("credential id", &key.credential_id, 1024)?, "passkey is not registered");
    let client = base64("client data", &assertion.client_data_json, 4096)?;
    let client_data: ClientData = serde_json::from_slice(&client).context("invalid clientDataJSON")?;
    ensure!(client_data.kind == "webauthn.get", "wrong WebAuthn type");
    ensure!(client_data.challenge == BASE64URL_NOPAD.encode(&order.challenge()?), "wrong WebAuthn challenge");
    ensure!(client_data.origin == key.origin, "wrong WebAuthn origin");
    ensure!(client_data.cross_origin != Some(true), "cross-origin assertion refused");
    let auth = base64("authenticator data", &assertion.authenticator_data, 1024)?;
    ensure!(auth.len() == 37, "unsupported or trailing authenticator data");
    let hash = ring::digest::digest(&ring::digest::SHA256, key.rp_id.as_bytes());
    ensure!(auth[..32] == hash.as_ref()[..], "wrong RP ID hash");
    ensure!(auth[32] & 0x05 == 0x05, "user presence and verification required");
    ensure!(auth[32] & 0xe2 == 0, "unsupported authenticator flags");
    let sig = base64("signature", &assertion.signature, 128)?;
    let signature = Signature::from_der(&sig).map_err(|_| anyhow!("invalid ES256 DER signature"))?;
    ensure!(signature.to_der().as_bytes() == sig, "non-canonical ES256 signature");
    // About half of genuine WebAuthn signatures have a high S, so both forms are accepted. The
    // order ID stops a replay, whichever form the signature has.
    let public = base64("public key", &key.public_key, 65)?;
    let verifier = VerifyingKey::from_sec1_bytes(&public).map_err(|_| anyhow!("invalid P-256 key"))?;
    let mut message = auth;
    message.extend_from_slice(ring::digest::digest(&ring::digest::SHA256, &client).as_ref());
    verifier.verify(&message, &signature).map_err(|_| anyhow!("invalid WebAuthn signature"))
}

fn target(action: &Action, id: &Hex32) -> (u8, [u8; 32]) {
    match action {
        Action::SetStorageLimit { device, .. } => (1, *device.as_bytes()),
        Action::SetOffload { device, .. } => (2, *device.as_bytes()),
        Action::SetCacheDays { device, .. } => (3, *device.as_bytes()),
        Action::SetOffline { device, .. } => (13, *device.as_bytes()),
        Action::SetFallback { device, .. } => (15, *device.as_bytes()),
        Action::RemoveDevice { device } => (5, *device.as_bytes()),
        Action::RemovePerson { person } => (6, *person.as_bytes()),
        Action::CreatePool { .. } => (7, id.0),
        Action::AddDevices { .. } => (8, id.0),
        Action::AddBackups { .. } => (14, id.0),
        Action::SetCopies { .. } => (10, [0; 32]),
        Action::SetHistory { .. } => (12, [0; 32]),
        Action::SetDevice { device, .. } => (9, *device.as_bytes()),
        Action::AcceptPool { .. } => (11, id.0),
    }
}

/// The used orders, whole records only, and how long the file really is. A record is flushed to
/// disk before its order is acted on, so one that was cut off belongs to an order that did not
/// run, or that may be repeated. It is filled up with zeros, and any order that its ID could
/// have named stays refused: a new approval has another ID. Older versions read it too.
fn read_used(home: &Path) -> Result<(Vec<u8>, u64)> {
    let mut used = match fs::read(home.join("orders-used.bin")) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).context("reading used order IDs"),
    };
    ensure!(used.len() <= MAX_JOURNAL, "damaged or full order ID journal");
    let len = used.len() as u64;
    used.resize(used.len().next_multiple_of(RECORD_LEN), 0);
    Ok((used, len))
}

/// The caller holds the directory lock. Fails if the order, or a newer one for the same
/// target, was used here before.
fn check_used(home: &Path, order: &Order) -> Result<(Vec<u8>, u64)> {
    let (old, len) = read_used(home)?;
    let (tag, target) = target(&order.action, &order.id);
    for record in old.chunks_exact(RECORD_LEN) {
        // No action has tag 0, so that record was cut off, maybe within its ID.
        let known = if record[40] == 0 { &record[..record[..32].iter().rposition(|b| *b != 0).map_or(0, |i| i + 1)] } else { &record[..32] };
        ensure!(known.is_empty() || !order.id.0.starts_with(known), "order already used");
        if record[40] == tag && record[41..] == target[..] {
            let prior_time = u64::from_be_bytes(record[32..40].try_into().unwrap());
            ensure!((prior_time, &record[..32]) < (order.issued_ms, &order.id.0[..]),
                "older order refused after a newer order for this setting or target");
        }
    }
    ensure!(old.len() <= MAX_JOURNAL - RECORD_LEN, "order ID journal is full");
    Ok((old, len))
}

/// Whether exactly this order was used up here. A service delivers one again if it did not hear
/// the result.
pub fn was_used(home: &Path, order: &Order) -> Result<bool> {
    let dir = File::open(home)?;
    dir.lock()?;
    let record = record_of(order);
    Ok(read_used(home)?.0.chunks_exact(RECORD_LEN).any(|used| used == record))
}

fn record_of(order: &Order) -> [u8; RECORD_LEN] {
    let (tag, target) = target(&order.action, &order.id);
    let mut record = [0; RECORD_LEN];
    record[..32].copy_from_slice(&order.id.0);
    record[32..40].copy_from_slice(&order.issued_ms.to_be_bytes());
    record[40] = tag;
    record[41..].copy_from_slice(&target);
    record
}

/// For an order that can be repeated without harm: look first, and use it up once it is done.
pub fn check_unused(home: &Path, order: &Order) -> Result<()> {
    let dir = File::open(home)?;
    dir.lock()?;
    check_used(home, order).map(drop)
}

/// The ID is fsynced before the caller can act. A crash after this point may
/// lose the action, but it can never make it run again on this executor.
pub fn consume_order(home: &Path, order: &Order) -> Result<()> {
    order.validate()?;
    let dir = File::open(home)?;
    dir.lock()?;
    let (old, len) = check_used(home, order)?;
    let path = home.join("orders-used.bin");
    let new_file = len == 0 && !path.exists();
    // The rest of a record that was cut off, and this one, in a single write.
    let mut record = vec![0; old.len() - len as usize];
    record.extend_from_slice(&record_of(order));
    let mut file = OpenOptions::new().create(true).append(true).mode(0o600).open(&path)?;
    append(&mut file, len, &record, |file, record| file.write_all(record))?;
    if new_file { dir.sync_all()?; }
    Ok(())
}

/// Adds to the end of the journal, or leaves it as it was, `len` bytes long.
fn append(file: &mut File, len: u64, record: &[u8], write: impl FnOnce(&mut File, &[u8]) -> std::io::Result<()>) -> Result<()> {
    if let Err(e) = write(file, record).and_then(|()| file.sync_all()) {
        // The order has not run. If this fails too, the next one puts up with what is left.
        if let Err(e) = file.set_len(len).and_then(|()| file.sync_all()) {
            tracing::warn!("removing part of a used order ID: {e}");
        }
        return Err(e).context("recording the order as used; it was not carried out");
    }
    Ok(())
}

pub fn authorized_key<'a>(registry: &'a Registry, assertion: &Assertion) -> Result<&'a Passkey> {
    registry.passkeys.iter().find(|p| p.credential_id == assertion.credential_id)
        .context("passkey is not registered on this admin device")
}

/// A passkey in software, for tests.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};

    pub fn passkey(seed: u8) -> (Passkey, SigningKey) {
        let signing = SigningKey::from_slice(&[seed; 32]).unwrap();
        (Passkey { org_id: "01".repeat(16), credential_id: BASE64URL_NOPAD.encode(&[seed; 16]),
            public_key: BASE64URL_NOPAD.encode(signing.verifying_key().to_encoded_point(false).as_bytes()),
            rp_id: "console.example".into(), origin: "https://console.example".into(), backup_key: None }, signing)
    }

    pub fn assertion(order: &Order, key: &Passkey, signing: &SigningKey) -> Assertion {
        let client = serde_json::json!({"type":"webauthn.get",
            "challenge":BASE64URL_NOPAD.encode(&order.challenge().unwrap()),
            "origin":key.origin,"crossOrigin":false});
        let client = serde_json::to_vec(&client).unwrap();
        let mut auth = Vec::from(ring::digest::digest(&ring::digest::SHA256, key.rp_id.as_bytes()).as_ref());
        auth.extend_from_slice(&[0x05, 0, 0, 0, 0]); // synced passkeys may report counter zero
        let mut message = auth.clone();
        message.extend_from_slice(ring::digest::digest(&ring::digest::SHA256, &client).as_ref());
        let signature: Signature = signing.sign(&message);
        Assertion { credential_id: key.credential_id.clone(),
            client_data_json: BASE64URL_NOPAD.encode(&client),
            authenticator_data: BASE64URL_NOPAD.encode(&auth),
            signature: BASE64URL_NOPAD.encode(signature.to_der().as_bytes()) }
    }
}

#[cfg(test)]
mod tests {
    use super::{*, testing::assertion};
    use p256::ecdsa::SigningKey;

    fn sample() -> (Order, Passkey, SigningKey) {
        let pool = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let me = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let signing = SigningKey::from_slice(&[7; 32]).unwrap();
        let key = Passkey { org_id: "01".repeat(16), credential_id: BASE64URL_NOPAD.encode(&[3; 16]),
            public_key: BASE64URL_NOPAD.encode(signing.verifying_key().to_encoded_point(false).as_bytes()),
            rp_id: "console.example".into(), origin: "https://console.example".into(), backup_key: None };
        let order = Order { version: 1, org_id: key.org_id.clone(), pool_id: service_pool_id(&pool),
            executor: me, action: Action::SetStorageLimit { device: me, bytes: 500_000_000 },
            id: Hex32([9; 32]), issued_ms: 1_700_000_000_000, expires_ms: 1_700_000_060_000 };
        (order, key, signing)
    }

    fn replace_client(a: &mut Assertion, f: impl FnOnce(&mut serde_json::Value)) {
        let bytes = BASE64URL_NOPAD.decode(a.client_data_json.as_bytes()).unwrap();
        let mut data: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        f(&mut data);
        a.client_data_json = BASE64URL_NOPAD.encode(&serde_json::to_vec(&data).unwrap());
    }

    fn scratch() -> std::path::PathBuf {
        let home = std::env::temp_dir().join(format!("puddle-orders-{:032x}", rand::random::<u128>()));
        fs::create_dir(&home).unwrap();
        home
    }

    #[test]
    fn real_shaped_assertion_and_independent_failures() {
        let (order, key, signing) = sample();
        let good = assertion(&order, &key, &signing);
        verify(&order, &good, &key).unwrap();
        let mut a = good.clone(); replace_client(&mut a, |v| v["type"] = "webauthn.create".into());
        assert!(verify(&order, &a, &key).is_err());
        let mut a = good.clone(); replace_client(&mut a, |v| v["challenge"] = "other".into());
        assert!(verify(&order, &a, &key).is_err());
        let mut a = good.clone(); replace_client(&mut a, |v| v["origin"] = "https://other.example".into());
        assert!(verify(&order, &a, &key).is_err());
        let mut a = good.clone(); replace_client(&mut a, |v| v["crossOrigin"] = true.into());
        assert!(verify(&order, &a, &key).is_err());
        let mut a = good.clone(); a.credential_id = BASE64URL_NOPAD.encode(&[4; 16]);
        assert!(verify(&order, &a, &key).is_err());
        let mut a = good.clone();
        let mut auth = BASE64URL_NOPAD.decode(a.authenticator_data.as_bytes()).unwrap();
        auth[0] ^= 1; a.authenticator_data = BASE64URL_NOPAD.encode(&auth);
        assert!(verify(&order, &a, &key).is_err());
        for flags in [0x00, 0x01, 0x04, 0x25, 0x45, 0x85] {
            let mut a = good.clone();
            let mut auth = BASE64URL_NOPAD.decode(a.authenticator_data.as_bytes()).unwrap();
            auth[32] = flags; a.authenticator_data = BASE64URL_NOPAD.encode(&auth);
            assert!(verify(&order, &a, &key).is_err(), "flags {flags:#x}");
        }
        let mut a = good.clone();
        let mut auth = BASE64URL_NOPAD.decode(a.authenticator_data.as_bytes()).unwrap();
        auth.push(0); a.authenticator_data = BASE64URL_NOPAD.encode(&auth);
        assert!(verify(&order, &a, &key).is_err());
        let mut a = good.clone();
        let mut sig = BASE64URL_NOPAD.decode(a.signature.as_bytes()).unwrap();
        sig.push(0); a.signature = BASE64URL_NOPAD.encode(&sig);
        assert!(verify(&order, &a, &key).is_err());
        let mut a = good.clone();
        let mut sig = BASE64URL_NOPAD.decode(a.signature.as_bytes()).unwrap();
        sig[10] ^= 1; a.signature = BASE64URL_NOPAD.encode(&sig);
        assert!(verify(&order, &a, &key).is_err());
    }

    #[test]
    fn both_forms_of_a_genuine_signature_are_accepted() {
        let (mut order, key, signing) = sample();
        let (mut low, mut high) = (0, 0);
        for n in 1..=32 {
            order.id = Hex32([n; 32]);
            let a = assertion(&order, &key, &signing);
            let sig = Signature::from_der(&BASE64URL_NOPAD.decode(a.signature.as_bytes()).unwrap()).unwrap();
            if sig.normalize_s().is_some() { high += 1 } else { low += 1 }
            verify(&order, &a, &key).unwrap();
        }
        assert!(low > 0 && high > 0, "{low} low, {high} high");
    }

    #[test]
    fn device_code_covers_every_field() {
        let (key, _) = testing::passkey(7);
        let mut codes = vec![key.device_code()];
        let changes: [fn(&mut Passkey); 6] = [|k| k.org_id.push('x'), |k| k.credential_id.push('x'), |k| k.public_key.push('x'),
            |k| k.rp_id.push('x'), |k| k.origin.push('x'), |k| k.backup_key = Some("x".into())];
        for change in changes {
            let mut k = key.clone();
            change(&mut k);
            codes.push(k.device_code());
        }
        let all = codes.len();
        codes.sort();
        codes.dedup();
        assert_eq!(codes.len(), all);
    }

    #[test]
    fn check_code_is_long_and_covers_every_field() {
        let (_, key, _) = sample();
        let pool = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let code = key.check_code(&pool).unwrap();
        // The console's tests expect the same value.
        assert_eq!(code, "EAJT-667G-OIVW-HR32");
        let mut other = key.clone(); other.credential_id = BASE64URL_NOPAD.encode(&[4; 16]);
        assert_ne!(other.check_code(&pool).unwrap(), code);
        let mut other = key.clone(); other.org_id = "02".repeat(16);
        assert_ne!(other.check_code(&pool).unwrap(), code);
        assert_ne!(key.check_code(&iroh::SecretKey::from_bytes(&[5; 32]).public()).unwrap(), code);
    }

    #[test]
    fn signed_fields_scope_and_clock_cannot_be_changed() {
        let (order, key, signing) = sample();
        let a = assertion(&order, &key, &signing);
        let pool = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let me = order.executor;
        order.check_scope(&pool, &me, order.issued_ms).unwrap();
        assert!(order.check_scope(&pool, &me, order.expires_ms).is_err());
        assert!(order.check_scope(&pool, &me, order.issued_ms - MAX_FUTURE - 1).is_err());
        assert!(order.check_scope(&iroh::SecretKey::from_bytes(&[4; 32]).public(), &me, order.issued_ms).is_err());
        assert!(order.check_scope(&pool, &iroh::SecretKey::from_bytes(&[5; 32]).public(), order.issued_ms).is_err());
        let mut altered = order.clone(); altered.org_id = "02".repeat(16);
        assert!(verify(&altered, &a, &key).is_err());
        let mut altered = order.clone(); altered.action = Action::SetStorageLimit { device: me, bytes: 1 };
        assert!(verify(&altered, &a, &key).is_err());
        let mut altered = order.clone(); altered.issued_ms += 1;
        assert!(verify(&altered, &a, &key).is_err());
    }

    #[test]
    fn revoked_key_replay_restart_crash_and_reordering() {
        let (order, key, signing) = sample();
        let a = assertion(&order, &key, &signing);
        let home = scratch();
        Registry::add(&home, key.clone()).unwrap();
        assert!(authorized_key(&Registry::load(&home).unwrap(), &a).is_ok());
        Registry::remove(&home, &key.credential_id).unwrap();
        assert!(authorized_key(&Registry::load(&home).unwrap(), &a).is_err());
        assert!(!home.join("orders-used.bin").exists()); // crash before consumption
        consume_order(&home, &order).unwrap();
        assert!(consume_order(&home, &order).is_err()); // restarted executor
        let mut older = order.clone(); older.id = Hex32([8; 32]); older.issued_ms -= 1;
        assert!(consume_order(&home, &older).is_err());
        let mut newer = order.clone(); newer.id = Hex32([10; 32]); newer.issued_ms += 1;
        consume_order(&home, &newer).unwrap();
        let other = scratch();
        consume_order(&other, &older).unwrap();
        consume_order(&other, &order).unwrap();
        fs::remove_dir_all(home).unwrap(); fs::remove_dir_all(other).unwrap();
    }

    fn numbered(n: u8, pool: u8) -> Order {
        let (mut order, _, _) = sample();
        (order.id, order.issued_ms) = (Hex32([n; 32]), order.issued_ms + u64::from(n));
        order.action = Action::SetStorageLimit { device: iroh::SecretKey::from_bytes(&[pool; 32]).public(), bytes: 1_000_000_000 };
        order
    }

    /// Wherever the last record was cut off, as a power cut or a full disk can do.
    #[test]
    fn a_record_that_was_cut_off_blocks_only_its_own_order() {
        let (first, torn, next, after) = (numbered(20, 2), numbered(21, 3), numbered(22, 4), numbered(23, 5));
        for kept in 1..RECORD_LEN {
            let home = scratch();
            let path = home.join("orders-used.bin");
            consume_order(&home, &first).unwrap();
            consume_order(&home, &torn).unwrap();
            let whole = fs::read(&path).unwrap();
            fs::write(&path, &whole[..RECORD_LEN + kept]).unwrap();
            check_unused(&home, &next).unwrap();
            assert_eq!(fs::read(&path).unwrap().len(), RECORD_LEN + kept, "only looking changes nothing");
            for _ in 0..2 {
                assert!(consume_order(&home, &first).is_err() && consume_order(&home, &torn).is_err(), "{kept}");
                // The second time round the record is whole again.
                let _ = consume_order(&home, &next);
            }
            assert!(consume_order(&home, &next).is_err());
            consume_order(&home, &after).unwrap();
            let bytes = fs::read(&path).unwrap();
            assert_eq!(bytes.len(), 4 * RECORD_LEN, "an older version reads whole records only");
            assert_eq!(bytes[..RECORD_LEN], whole[..RECORD_LEN]);
            assert_eq!(bytes[2 * RECORD_LEN..][..32], next.id.0);
            fs::remove_dir_all(home).unwrap();
        }
    }

    #[test]
    fn a_full_disk_does_not_stop_later_orders() {
        let home = scratch();
        let path = home.join("orders-used.bin");
        consume_order(&home, &numbered(20, 2)).unwrap();
        let before = fs::read(&path).unwrap();
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        let full = append(&mut file, before.len() as u64, &[1; RECORD_LEN], |file, record| {
            file.write_all(&record[..40])?;
            Err(std::io::ErrorKind::StorageFull.into())
        });
        assert!(full.is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        consume_order(&home, &numbered(21, 3)).unwrap();
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn vectors() {
        let (base, _, _) = sample();
        let settings = DeviceSettings { keep: KeepMode::All, limit: Some(1_000_000_000), mount: false };
        let mut members: Vec<_> = (2..=4).map(|n| OrderMember {
            device: iroh::SecretKey::from_bytes(&[n; 32]).public(),
            seal_key: Hex32([n + 10; 32]), settings: settings.clone(),
        }).collect();
        members.sort_by(|a, b| a.device.as_bytes().cmp(b.device.as_bytes()));
        let mut create = base.clone();
        create.id = Hex32([10; 32]);
        create.pool_id = "00".repeat(32);
        create.action = Action::CreatePool { name: "family".into(), copies: Some(2), members: members.clone() };
        let mut extend = create.clone();
        extend.id = Hex32([17; 32]);
        extend.action = Action::CreatePool { name: "family".into(), copies: Some(0), members: members.clone() };
        let mut add = base.clone();
        add.id = Hex32([11; 32]);
        let others: Vec<_> = members.into_iter().filter(|m| m.device != base.executor).collect();
        let mut backups = base.clone();
        backups.id = Hex32([15; 32]);
        backups.action = Action::AddBackups { members: others.clone() };
        add.action = Action::AddDevices { members: others };
        let mut set = base.clone();
        set.id = Hex32([12; 32]);
        set.action = Action::SetDevice { device: base.executor, settings: settings.clone() };
        let mut accept = base.clone();
        accept.id = Hex32([13; 32]);
        accept.action = Action::AcceptPool { settings };
        let mut offline = base.clone();
        offline.id = Hex32([14; 32]);
        offline.action = Action::SetOffline { device: base.executor, on: true };
        let mut fallback = base.clone();
        fallback.id = Hex32([16; 32]);
        fallback.action = Action::SetFallback { device: base.executor, on: true };
        let mut extended = serde_json::to_value(&set).unwrap();
        extended["action"]["settings"]["cache_days"] = 7.into();
        assert!(serde_json::from_value::<Order>(extended).is_err());
        let vector: Vec<_> = [("set_storage_limit", base), ("create_pool", create),
            ("add_devices", add), ("set_device", set), ("accept_pool", accept), ("set_offline", offline), ("add_backups", backups), ("set_fallback", fallback), ("create_pool_extend", extend)].into_iter().map(|(name, order)| {
            serde_json::json!({"name":name, "order":order,
                "encoding_hex":HEXLOWER.encode(&order.encode().unwrap()),
                "challenge_base64url":BASE64URL_NOPAD.encode(&order.challenge().unwrap())})
        }).collect();
        let expected: serde_json::Value = serde_json::from_str(include_str!("../tests/order_vectors.json")).unwrap();
        assert_eq!(serde_json::json!(vector), expected, "generated vector: {}", serde_json::to_string_pretty(&vector).unwrap());
    }

    #[test]
    fn new_actions_check_names_counts_settings_and_targets() {
        let (base, _, _) = sample();
        let good = DeviceSettings { keep: KeepMode::Used, limit: None, mount: true };
        let member = OrderMember { device: base.executor, seal_key: Hex32([4; 32]), settings: good.clone() };
        let mut order = base.clone();
        order.pool_id = "00".repeat(32);
        order.action = Action::CreatePool { name: "pool".into(), copies: None, members: vec![member.clone()] };
        order.validate().unwrap();
        order.check_create_scope(&base.executor, order.issued_ms).unwrap();
        for bad in ["", ".", "..", "bad/name", "bad\\name", " bad", "e\u{301}", ".hidden"] {
            let mut altered = order.clone();
            altered.action = Action::CreatePool { name: bad.into(), copies: None, members: vec![member.clone()] };
            assert!(altered.validate().is_err(), "accepted {bad:?}");
        }
        for invalid in [9, 255] {
            let mut altered = order.clone();
            altered.action = Action::CreatePool { name: "pool".into(), copies: Some(invalid), members: vec![member.clone()] };
            assert!(altered.validate().is_err());
        }
        let mut altered = order.clone();
        altered.action = Action::CreatePool { name: "pool".into(), copies: None, members: vec![member.clone(), member.clone()] };
        assert!(altered.validate().is_err());
        altered.action = Action::SetDevice { device: base.executor, settings: DeviceSettings { limit: Some(0), ..good.clone() } };
        altered.pool_id = base.pool_id.clone();
        assert!(altered.validate().is_err());
        // A backup server has one way to be set up, besides its limit.
        let other = iroh::SecretKey::from_bytes(&[3; 32]).public();
        let backup = DeviceSettings { keep: KeepMode::All, limit: Some(5), mount: false };
        let add = |device, settings| Order { action: Action::AddBackups { members: vec![OrderMember { device, seal_key: Hex32([4; 32]), settings }] }, ..base.clone() };
        add(other, backup.clone()).validate().unwrap();
        add(other, DeviceSettings { limit: None, ..backup.clone() }).validate().unwrap();
        for bad in [DeviceSettings { mount: true, ..backup.clone() }, DeviceSettings { keep: KeepMode::Used, ..backup.clone() },
            DeviceSettings { keep: KeepMode::Recent, ..backup.clone() }, DeviceSettings { limit: Some(0), ..backup.clone() }] {
            assert!(add(other, bad).validate().is_err());
        }
        assert!(add(base.executor, backup).validate().is_err(), "a device cannot make itself one");
        // Accepting names a pool, and is never carried out by one.
        let pool = iroh::SecretKey::from_bytes(&[1; 32]).public();
        altered.action = Action::AcceptPool { settings: good.clone() };
        altered.check_accept_scope(&base.executor, base.issued_ms).unwrap();
        assert!(altered.check_accept_scope(&pool, base.issued_ms).is_err());
        assert!(altered.check_accept_scope(&base.executor, base.expires_ms).is_err());
        assert!(altered.check_scope(&pool, &base.executor, base.issued_ms).is_err());
        altered.pool_id = "00".repeat(32);
        assert!(altered.validate().is_err());
        altered.pool_id = base.pool_id.clone();
        altered.action = Action::AcceptPool { settings: DeviceSettings { limit: Some(0), ..good } };
        assert!(altered.validate().is_err());
    }

    #[test]
    fn history_orders_check_the_times_and_sign_both() {
        let (mut order, key, signing) = sample();
        for (previous, days) in [(90, 90), (0, 0), (90, 3651), (3651, 90)] {
            order.action = Action::SetHistory { previous, days };
            assert!(order.validate().is_err(), "accepted {previous} to {days}");
        }
        order.action = Action::SetHistory { previous: 90, days: 30 };
        let signed = assertion(&order, &key, &signing);
        verify(&order, &signed, &key).unwrap();
        // The console's page tests have the same bytes.
        assert!(HEXLOWER.encode(&order.encode().unwrap()).contains("00090c0000005a0000001e"));
        for (previous, days) in [(0, 30), (90, 0), (90, 1), (90, 3650)] {
            order.action = Action::SetHistory { previous, days };
            order.validate().unwrap();
            assert!(verify(&order, &signed, &key).is_err());
        }
    }

    #[test]
    fn create_assertion_binds_name_member_keys_settings_copies_and_executor() {
        let (mut order, key, signing) = sample();
        let settings = DeviceSettings { keep: KeepMode::Used, limit: None, mount: true };
        let member = OrderMember { device: order.executor, seal_key: Hex32([4; 32]), settings };
        order.pool_id = "00".repeat(32);
        order.action = Action::CreatePool { name: "family".into(), copies: Some(2), members: vec![member] };
        let signed = assertion(&order, &key, &signing);
        verify(&order, &signed, &key).unwrap();
        order.check_create_scope(&order.executor, order.issued_ms).unwrap();
        assert!(order.check_create_scope(&order.executor, order.expires_ms).is_err());
        let mut changed = order.clone();
        if let Action::CreatePool { name, .. } = &mut changed.action { *name = "other".into(); }
        assert!(verify(&changed, &signed, &key).is_err());
        let mut changed = order.clone();
        if let Action::CreatePool { copies, .. } = &mut changed.action { *copies = Some(3); }
        assert!(verify(&changed, &signed, &key).is_err());
        let mut changed = order.clone();
        if let Action::CreatePool { members, .. } = &mut changed.action { members[0].seal_key = Hex32([5; 32]); }
        assert!(verify(&changed, &signed, &key).is_err());
        let mut changed = order.clone();
        if let Action::CreatePool { members, .. } = &mut changed.action { members[0].settings.keep = KeepMode::All; }
        assert!(verify(&changed, &signed, &key).is_err());
        let mut changed = order.clone();
        if let Action::CreatePool { members, .. } = &mut changed.action {
            members[0].device = iroh::SecretKey::from_bytes(&[5; 32]).public();
        }
        assert!(verify(&changed, &signed, &key).is_err());
        let mut changed = order.clone();
        changed.executor = iroh::SecretKey::from_bytes(&[5; 32]).public();
        assert!(verify(&changed, &signed, &key).is_err());
    }
}
