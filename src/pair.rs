// SPDX-License-Identifier: MPL-2.0
//! Unreviewed short-code pairing prototype. This feature must stay out of releases
//! until reviewed. The caller owns the mailbox, durable storage and all timing.
//! Use one live new device per request, and save each counter
//! update atomically before returning success from the persistence callback.
//! Pass monotonic milliseconds within a process. Use local input times for Begin
//! and local receipt times for mailbox messages, and honor each outgoing deadline.

mod approver;
mod new_device;
mod wire;

use std::{collections::BTreeSet, io};
use iroh::{EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{config::Ticket, layout, members::{self, Role}};
pub use crate::members::Device;
pub use approver::Approver;
pub use new_device::{CounterState, NewDevice, Status};

pub type RequestId = [u8; 16];
type AttemptId = [u8; 16];
pub type Result<T> = std::result::Result<T, Error>;
pub const MAX_MESSAGE: usize = 16 * 1024;
const MAX_POOLS: usize = 8;
const MAX_ADMINS: usize = 4;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[derive(Debug)]
pub enum Error {
    Rejected,
    Persistence(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected => f.write_str("pairing rejected"),
            Self::Persistence(_) => f.write_str("could not save pairing state"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rejected => None,
            Self::Persistence(error) => Some(error),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Flow { Personal = 1, Storage }

/// The canonical code. Display only on the new device or in the approver's input.
pub struct Code(Zeroizing<[u8; 6]>);

impl Code {
    fn generate() -> Self {
        let mut code = Self(Zeroizing::new(rand::random()));
        // Each byte has eight preimages for every alphabet entry.
        for byte in code.0.iter_mut() { *byte = ALPHABET[usize::from(*byte & 31)]; }
        code
    }

    pub fn parse(input: &str) -> Result<Self> {
        let mut code = Self(Zeroizing::new([0; 6]));
        let mut out = code.0.iter_mut();
        for byte in input.bytes() {
            if byte == b' ' || byte == b'-' { continue; }
            let letter = match byte.to_ascii_uppercase() {
                b'I' | b'L' => b'1',
                b'O' => b'0',
                byte => byte,
            };
            require(ALPHABET.contains(&letter))?;
            *out.next().ok_or(Error::Rejected)? = letter;
        }
        require(out.next().is_none())?;
        Ok(code)
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&*self.0).expect("Crockford alphabet is ASCII")
    }
}

#[must_use = "publish the pairing message after its deadline"]
pub struct Outgoing {
    bytes: Vec<u8>,
    not_before: u64,
}

impl Outgoing {
    /// Deadline in monotonic milliseconds on the caller's clock.
    pub fn not_before(&self) -> u64 { self.not_before }

    /// Take the bytes once the deadline is reached. An early call leaves them available.
    pub fn take_bytes(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        if now_ms < self.not_before || self.bytes.is_empty() { return None; }
        Some(std::mem::take(&mut self.bytes))
    }
}

fn delayed(arrival_ms: u64) -> Result<u64> {
    arrival_ms.checked_add(250).ok_or(Error::Rejected)
}

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Rejected) }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub name: String,
    pub platform: String,
    pub version: String,
}

impl Hello {
    fn check(&self) -> Result<()> {
        for field in [&self.name, &self.platform, &self.version] {
            require(members::valid_name(field)
                && !field.contains(['\u{061c}', '\u{200e}', '\u{200f}']))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admin {
    pub addr: EndpointAddr,
    pub permission: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pool {
    pub id: EndpointId,
    pub name: String,
    pub admins: Vec<Admin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalOffer {
    pub user: EndpointId,
    pub pools: Vec<Pool>,
}

impl PersonalOffer {
    fn check(&self) -> Result<()> {
        require((1..=MAX_POOLS).contains(&self.pools.len()))?;
        let mut pools = BTreeSet::new();
        for pool in &self.pools {
            layout::validate(&pool.name).map_err(|_| Error::Rejected)?;
            require(pools.insert(pool.id) && (1..=MAX_ADMINS).contains(&pool.admins.len()))?;
            let mut admins = BTreeSet::new();
            for admin in &pool.admins {
                require(admins.insert(admin.addr.id))?;
            }
        }
        Ok(())
    }
}

pub struct StoragePool {
    pub id: EndpointId,
    pub name: String,
    pub ticket: Zeroizing<String>,
}

fn storage_pools(tickets: &[&str]) -> Result<Vec<Ticket>> {
    require((1..=MAX_POOLS).contains(&tickets.len()))?;
    let mut pools = BTreeSet::new();
    tickets.iter().map(|&raw| {
        require(raw.len() <= MAX_MESSAGE && raw.trim() == raw)?;
        let ticket = Ticket::decode_exact(raw).map_err(|_| Error::Rejected)?;
        require(ticket.invite.as_ref().is_some_and(|invite| invite.role == Role::Storage)
            && pools.insert(ticket.pool))?;
        layout::validate(&ticket.name).map_err(|_| Error::Rejected)?;
        Ok(ticket)
    }).collect()
}

pub enum Offer {
    Personal(PersonalOffer),
    Storage(Vec<StoragePool>),
}

/// The caller also owns each device's matching private sealing key.
pub struct LocalDevice<'a> {
    pub pool: EndpointId,
    pub device: Device,
    pub signing_key: &'a SecretKey,
}

fn check_pairing_device(device: &Device, approved_name: &str) -> Result<()> {
    members::check_device(device).map_err(|_| Error::Rejected)?;
    require(device.name == approved_name)?;
    crate::crypto::check_seal_public(&device.seal).map_err(|_| Error::Rejected)
}

/// Verified against the identity in the authenticated offer.
#[derive(Clone, Serialize, Deserialize)]
pub struct Enrollment {
    pub pool: EndpointId,
    pub admin: Admin,
    pub user: EndpointId,
    pub device: Device,
    #[serde(with = "proof_serde")]
    pub proof: [u8; 64],
}

mod proof_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
    pub fn serialize<S: Serializer>(value: &[u8; 64], serializer: S) -> std::result::Result<S::Ok, S::Error> {
        value.as_slice().serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<[u8; 64], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes.try_into().map_err(|_| D::Error::custom("invalid enrollment proof"))
    }
}

#[cfg(test)]
mod tests;
