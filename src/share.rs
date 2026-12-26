// SPDX-License-Identifier: MPL-2.0
//! Links that let somebody outside the pool download one version of one file. A link holds
//! that file's key and a grant, signed by the member that made it, which any member can
//! check without being able to read the file.
#[cfg(any(feature = "cli", test))]
use anyhow::{Context, ensure};
use anyhow::Result;
use iroh::{EndpointAddr, EndpointId, SecretKey, Signature};
use iroh_blobs::Hash;
use serde::{Deserialize, Serialize};

use crate::{crypto::Key, members::Role};

pub const DAY: u64 = 24 * 3600 * 1000;
pub const MAX_DAYS: u32 = 30;
/// Links one device may have at a time, so that its cancelled ones fit in an announcement.
pub const MAX_LINKS: usize = 500;
/// Devices named in a link, and addresses for each.
pub const MAX_PEERS: usize = 4;
pub const MAX_ADDRS: usize = 8;
const PREFIX: &str = "kfs://share/";
const VERSION: u8 = 1;
/// Far beyond any real file, and small enough for sums with it not to overflow.
#[cfg(any(feature = "cli", test))]
const MAX_SIZE: u64 = 1 << 50;

pub type LinkId = [u8; 8];

/// Permission to fetch one encrypted file. It says nothing about what the file is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub hash: Hash,
    pub by: EndpointId,
    pub id: LinkId,
    pub expires: u64,
    sig: Vec<u8>,
}

impl Grant {
    fn message(pool: &EndpointId, hash: &Hash, id: &LinkId, expires: u64) -> Vec<u8> {
        [b"kfs-share-v1".as_slice(), pool.as_bytes(), hash.as_bytes(), id, &expires.to_le_bytes()].concat()
    }

    pub fn new(key: &SecretKey, pool: &EndpointId, hash: Hash, expires: u64) -> Self {
        let id = rand::random();
        let sig = key.sign(&Self::message(pool, &hash, &id, expires)).to_bytes().to_vec();
        Self { hash, by: key.public(), id, expires, sig }
    }

    /// Whether to serve the file. `role` is that of the device that made the link, and
    /// `cancelled` whether it has cancelled it, or None if that is not known.
    pub fn check(&self, pool: &EndpointId, role: Option<Role>, cancelled: Option<bool>, now: u64) -> Result<(), Refusal> {
        let sig = self.sig.as_slice().try_into().map_err(|_| Refusal::Invalid)?;
        self.by
            .verify(&Self::message(pool, &self.hash, &self.id, self.expires), &Signature::from_bytes(sig))
            .map_err(|_| Refusal::Invalid)?;
        // One day more, for clocks that differ.
        let latest = now.saturating_add(u64::from(MAX_DAYS + 1) * DAY);
        if !role.is_some_and(Role::edits) || self.expires > latest {
            return Err(Refusal::Invalid);
        }
        if self.expires <= now {
            return Err(Refusal::Expired);
        }
        match cancelled {
            Some(false) => Ok(()),
            Some(true) => Err(Refusal::Cancelled),
            None => Err(Refusal::Unsure),
        }
    }
}

/// Why a device does not serve a link. Sent as one byte, so that nothing it says has to be
/// trusted by whoever prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Invalid = 1,
    Expired,
    Cancelled,
    /// It has not heard from the device that made the link.
    Unsure,
    /// It has no full copy.
    NoCopy,
}

impl Refusal {
    #[cfg(any(feature = "cli", test))]
    pub fn from_byte(b: u8) -> Self {
        [Self::Expired, Self::Cancelled, Self::Unsure, Self::NoCopy].into_iter().find(|r| *r as u8 == b).unwrap_or(Self::Invalid)
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::Invalid => "this link is not valid any more; ask for a new one",
            Self::Expired => "this link has expired; ask for a new one",
            Self::Cancelled => "this link was cancelled",
            Self::Unsure => "the device that answered cannot confirm the link yet; try again later",
            Self::NoCopy => {
                "no device that is online has this version of the file; try again later, or ask for a new link if the file has changed"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub pool: EndpointId,
    pub grant: Grant,
    pub key: Key,
    /// Of the readable file.
    pub size: u64,
    pub name: String,
    pub peers: Vec<EndpointAddr>,
}

impl Link {
    pub fn encode(&self) -> String {
        let bytes = postcard::to_stdvec(&(VERSION, self)).expect("link serializes");
        format!("{PREFIX}{}", data_encoding::BASE64URL_NOPAD.encode(&bytes))
    }

    /// Whoever made the link may be anybody, so what it says is checked here.
    #[cfg(any(feature = "cli", test))]
    pub fn decode(s: &str) -> Result<Self> {
        let body = s.trim().strip_prefix(PREFIX).context("not a link to a file (it should start with \"kfs://share/\")")?;
        let bytes = data_encoding::BASE64URL_NOPAD.decode(body.as_bytes()).ok().context("the link is damaged or incomplete")?;
        ensure!(bytes.first() == Some(&VERSION), "this link needs a newer kfs");
        let link: Self = postcard::from_bytes(&bytes[1..]).ok().context("the link is damaged or incomplete")?;
        let name = &link.name;
        ensure!(
            !name.is_empty() && name.len() <= 255 && !name.starts_with('.') && !name.contains('/') && !name.chars().any(char::is_control),
            "the link has a file name that cannot be used"
        );
        ensure!(link.size <= MAX_SIZE && link.peers.len() <= MAX_PEERS, "the link is damaged");
        Ok(link)
    }
}

/// A link this device made, as kept in shares.json.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Made {
    pub id: LinkId,
    pub path: String,
    pub expires: u64,
    pub cancelled: bool,
}

impl Made {
    /// Forgetting a cancelled link would bring it back, so allow for clocks that differ.
    pub fn over(&self, now: u64) -> bool {
        self.expires.saturating_add(7 * DAY) < now
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1000 * DAY;

    #[test]
    fn a_grant_covers_one_file_in_one_pool_for_its_time() {
        let (alice, mallory) = (SecretKey::generate(), SecretKey::generate());
        let (pool, other) = (SecretKey::generate().public(), SecretKey::generate().public());
        let g = Grant::new(&alice, &pool, Hash::new("file"), NOW + DAY);
        let check = |g: &Grant| g.check(&pool, Some(Role::Editor), Some(false), NOW);
        assert_eq!(check(&g), Ok(()));
        assert_eq!(check(&Grant { hash: Hash::new("another file"), ..g.clone() }), Err(Refusal::Invalid));
        assert_eq!(check(&Grant { expires: NOW + 2 * DAY, ..g.clone() }), Err(Refusal::Invalid));
        assert_eq!(check(&Grant { id: [0; 8], ..g.clone() }), Err(Refusal::Invalid), "a cancelled link under a new id");
        assert_eq!(check(&Grant { by: mallory.public(), ..g.clone() }), Err(Refusal::Invalid));
        assert_eq!(check(&Grant { sig: vec![], ..g.clone() }), Err(Refusal::Invalid));
        assert_eq!(g.check(&other, Some(Role::Editor), Some(false), NOW), Err(Refusal::Invalid));
        assert_eq!(g.check(&pool, Some(Role::Editor), Some(false), NOW + DAY), Err(Refusal::Expired));
        let long = Grant::new(&alice, &pool, Hash::new("file"), NOW + 40 * DAY);
        assert_eq!(check(&long), Err(Refusal::Invalid), "longer than kfs allows");
    }

    #[test]
    fn only_members_that_edit_can_share_and_doubt_means_no() {
        let (alice, pool) = (SecretKey::generate(), SecretKey::generate().public());
        let g = Grant::new(&alice, &pool, Hash::new("file"), NOW + DAY);
        for role in [None, Some(Role::Reader), Some(Role::Storage)] {
            assert_eq!(g.check(&pool, role, Some(false), NOW), Err(Refusal::Invalid));
        }
        assert_eq!(g.check(&pool, Some(Role::Admin), Some(true), NOW), Err(Refusal::Cancelled));
        assert_eq!(g.check(&pool, Some(Role::Admin), None, NOW), Err(Refusal::Unsure));
    }

    #[test]
    fn links_survive_a_round_trip_and_bad_ones_are_refused() {
        let key = SecretKey::generate();
        let link = Link {
            pool: key.public(),
            grant: Grant::new(&key, &key.public(), Hash::new("file"), NOW),
            key: [7; 32],
            size: 5,
            name: "café.txt".into(),
            peers: vec![EndpointAddr::new(key.public())],
        };
        let text = link.encode();
        assert_eq!(Link::decode(&format!(" {text}\n")).unwrap(), link);
        assert!(Link::decode(&text[..text.len() - 8]).is_err());
        assert!(Link::decode("kfs2abc").is_err());
        for name in ["", ".", "..", "../x", "/etc/passwd", "a/b", ".zshrc", "a\nb", &"x".repeat(256)] {
            assert!(Link::decode(&Link { name: name.into(), ..link.clone() }.encode()).is_err(), "{name:?}");
        }
        assert!(Link::decode(&Link { size: u64::MAX, ..link }.encode()).is_err());
    }

    #[test]
    fn refusals_keep_their_meaning() {
        for r in [Refusal::Invalid, Refusal::Expired, Refusal::Cancelled, Refusal::Unsure, Refusal::NoCopy] {
            assert_eq!(Refusal::from_byte(r as u8), r);
        }
    }
}
