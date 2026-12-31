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
const PREFIX: &str = "puddle://share/";
const VERSION: u8 = 1;
const VERSION_CHUNKED: u8 = 2;
/// Far beyond any real file, and small enough for sums with it not to overflow.
#[cfg(any(feature = "cli", test))]
const MAX_SIZE: u64 = 1 << 50;

pub type LinkId = [u8; 8];

/// BLAKE3 commitment over the chunk count and ordered chunk hashes (repeats included),
/// signed as the hash in a chunked link's second grant.
pub fn chunk_commitment(hashes: &[Hash]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("puddle 2026 v2 share chunks");
    h.update(&(hashes.len() as u64).to_le_bytes());
    for hash in hashes {
        h.update(hash.as_bytes());
    }
    Hash::from_bytes(*h.finalize().as_bytes())
}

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
        [b"puddle-share-v1".as_slice(), pool.as_bytes(), hash.as_bytes(), id, &expires.to_le_bytes()].concat()
    }

    pub fn with_id(key: &SecretKey, pool: &EndpointId, hash: Hash, id: LinkId, expires: u64) -> Self {
        let sig = key.sign(&Self::message(pool, &hash, &id, expires)).to_bytes().to_vec();
        Self { hash, by: key.public(), id, expires, sig }
    }

    pub fn new(key: &SecretKey, pool: &EndpointId, hash: Hash, expires: u64) -> Self {
        Self::with_id(key, pool, hash, rand::random(), expires)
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

/// Extra fields carried by a version 2 link for a chunked file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChunkedLink {
    /// Real plaintext size of the file.
    pub size: u64,
    /// BLAKE3 hash of the readable file.
    pub plain: [u8; 32],
    /// Second grant with the same id, maker and expiry, whose hash commits to the chunks.
    pub grant: Grant,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub pool: EndpointId,
    pub grant: Grant,
    pub key: Key,
    /// Plaintext size of the blob named by `grant` (the file itself, or its chunk list).
    pub size: u64,
    pub name: String,
    pub peers: Vec<EndpointAddr>,
    pub chunked: Option<ChunkedLink>,
}

#[derive(Serialize)]
struct LinkV1Ref<'a> {
    pool: &'a EndpointId,
    grant: &'a Grant,
    key: &'a Key,
    size: u64,
    name: &'a str,
    peers: &'a [EndpointAddr],
}

#[cfg(any(feature = "cli", test))]
#[derive(Deserialize)]
struct LinkV1 {
    pool: EndpointId,
    grant: Grant,
    key: Key,
    size: u64,
    name: String,
    peers: Vec<EndpointAddr>,
}

#[derive(Serialize)]
struct LinkV2Ref<'a> {
    pool: &'a EndpointId,
    grant: &'a Grant,
    key: &'a Key,
    size: u64,
    name: &'a str,
    peers: &'a [EndpointAddr],
    file_size: u64,
    plain: &'a [u8; 32],
    chunks_grant: &'a Grant,
}

#[cfg(any(feature = "cli", test))]
#[derive(Deserialize)]
struct LinkV2 {
    pool: EndpointId,
    grant: Grant,
    key: Key,
    size: u64,
    name: String,
    peers: Vec<EndpointAddr>,
    file_size: u64,
    plain: [u8; 32],
    chunks_grant: Grant,
}

impl Link {
    /// Real plaintext size of the file this link downloads.
    #[cfg(any(feature = "cli", test))]
    pub fn file_size(&self) -> u64 {
        self.chunked.as_ref().map_or(self.size, |c| c.size)
    }

    pub fn encode(&self) -> String {
        let bytes = match &self.chunked {
            None => {
                let v1 = LinkV1Ref {
                    pool: &self.pool,
                    grant: &self.grant,
                    key: &self.key,
                    size: self.size,
                    name: &self.name,
                    peers: &self.peers,
                };
                postcard::to_stdvec(&(VERSION, v1)).expect("link serializes")
            }
            Some(c) => {
                let v2 = LinkV2Ref {
                    pool: &self.pool,
                    grant: &self.grant,
                    key: &self.key,
                    size: self.size,
                    name: &self.name,
                    peers: &self.peers,
                    file_size: c.size,
                    plain: &c.plain,
                    chunks_grant: &c.grant,
                };
                postcard::to_stdvec(&(VERSION_CHUNKED, v2)).expect("link serializes")
            }
        };
        format!("{PREFIX}{}", data_encoding::BASE64URL_NOPAD.encode(&bytes))
    }

    /// Whoever made the link may be anybody, so what it says is checked here.
    #[cfg(any(feature = "cli", test))]
    pub fn decode(s: &str) -> Result<Self> {
        let body = s.trim().strip_prefix(PREFIX).context("not a link to a file (it should start with \"puddle://share/\")")?;
        let bytes = data_encoding::BASE64URL_NOPAD.decode(body.as_bytes()).ok().context("the link is damaged or incomplete")?;
        let version = *bytes.first().context("the link is damaged or incomplete")?;
        let link = match version {
            VERSION => {
                let (v1, rest) = postcard::take_from_bytes::<LinkV1>(&bytes[1..]).ok().context("the link is damaged or incomplete")?;
                ensure!(rest.is_empty(), "the link is damaged or incomplete");
                Self {
                    pool: v1.pool,
                    grant: v1.grant,
                    key: v1.key,
                    size: v1.size,
                    name: v1.name,
                    peers: v1.peers,
                    chunked: None,
                }
            }
            VERSION_CHUNKED => {
                let (v2, rest) = postcard::take_from_bytes::<LinkV2>(&bytes[1..]).ok().context("the link is damaged or incomplete")?;
                ensure!(rest.is_empty(), "the link is damaged or incomplete");
                ensure!(
                    v2.size <= crate::chunks::LIST_MAX
                        && v2.file_size > crate::chunks::THRESHOLD
                        && v2.file_size <= MAX_SIZE,
                    "the link is damaged"
                );
                ensure!(
                    v2.chunks_grant.id == v2.grant.id
                        && v2.chunks_grant.by == v2.grant.by
                        && v2.chunks_grant.expires == v2.grant.expires,
                    "the link is damaged"
                );
                Self {
                    pool: v2.pool,
                    grant: v2.grant,
                    key: v2.key,
                    size: v2.size,
                    name: v2.name,
                    peers: v2.peers,
                    chunked: Some(ChunkedLink { size: v2.file_size, plain: v2.plain, grant: v2.chunks_grant }),
                }
            }
            v if v > VERSION_CHUNKED => anyhow::bail!("this link needs a newer puddle"),
            _ => anyhow::bail!("the link is damaged or incomplete"),
        };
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
        assert_eq!(check(&long), Err(Refusal::Invalid), "longer than puddle allows");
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
        let grant = Grant::new(&key, &key.public(), Hash::new("file"), NOW);
        let peers = vec![EndpointAddr::new(key.public())];
        let link = Link {
            pool: key.public(),
            grant: grant.clone(),
            key: [7; 32],
            size: 5,
            name: "café.txt".into(),
            peers: peers.clone(),
            chunked: None,
        };
        let text = link.encode();
        // Version 1 link encoding must stay byte for byte identical to the original layout.
        let legacy_bytes = postcard::to_stdvec(&(1u8, &link.pool, &link.grant, &link.key, link.size, &link.name, &link.peers)).unwrap();
        let legacy_text = format!("{PREFIX}{}", data_encoding::BASE64URL_NOPAD.encode(&legacy_bytes));
        assert_eq!(text, legacy_text);
        assert_eq!(Link::decode(&format!(" {text}\n")).unwrap(), link);
        assert_eq!(link.file_size(), 5);
        assert!(Link::decode(&text[..text.len() - 8]).is_err());
        assert!(Link::decode("puddle2abc").is_err());
        for name in ["", ".", "..", "../x", "/etc/passwd", "a/b", ".zshrc", "a\nb", &"x".repeat(256)] {
            assert!(Link::decode(&Link { name: name.into(), ..link.clone() }.encode()).is_err(), "{name:?}");
        }
        assert!(Link::decode(&Link { size: u64::MAX, ..link.clone() }.encode()).is_err());

        // Version 2 link for a chunked file: starts with version byte 2, so older `puddle get`
        // refuses it with "this link needs a newer puddle".
        let commitment = chunk_commitment(&[Hash::new("c1"), Hash::new("c2")]);
        let chunks_grant = Grant::with_id(&key, &key.public(), commitment, grant.id, NOW);
        let chunked = Link {
            size: 256,
            chunked: Some(ChunkedLink { size: crate::chunks::THRESHOLD + 100, plain: [9; 32], grant: chunks_grant.clone() }),
            ..link.clone()
        };
        let text2 = chunked.encode();
        let raw2 = data_encoding::BASE64URL_NOPAD.decode(text2.strip_prefix(PREFIX).unwrap().as_bytes()).unwrap();
        assert_eq!(raw2[0], VERSION_CHUNKED);
        assert_eq!(Link::decode(&text2).unwrap(), chunked);
        assert_eq!(chunked.file_size(), crate::chunks::THRESHOLD + 100);

        // Mismatched second grant (id, maker or expiry) or bad sizes are refused.
        let bad_id = Link {
            chunked: Some(ChunkedLink {
                grant: Grant::new(&key, &key.public(), commitment, NOW),
                ..chunked.chunked.clone().unwrap()
            }),
            ..chunked.clone()
        };
        assert!(Link::decode(&bad_id.encode()).is_err());
        let bad_exp = Link {
            chunked: Some(ChunkedLink {
                grant: Grant::with_id(&key, &key.public(), commitment, grant.id, NOW + 1),
                ..chunked.chunked.clone().unwrap()
            }),
            ..chunked.clone()
        };
        assert!(Link::decode(&bad_exp.encode()).is_err());
        let too_small = Link {
            chunked: Some(ChunkedLink { size: crate::chunks::THRESHOLD, ..chunked.chunked.clone().unwrap() }),
            ..chunked.clone()
        };
        assert!(Link::decode(&too_small.encode()).is_err());
        let huge_list = Link { size: crate::chunks::LIST_MAX + 1, ..chunked };
        assert!(Link::decode(&huge_list.encode()).is_err());

        // Future version produces the upgrade message.
        let future = format!("{PREFIX}{}", data_encoding::BASE64URL_NOPAD.encode(&[VERSION_CHUNKED + 1, 0]));
        assert!(Link::decode(&future).unwrap_err().to_string().contains("newer puddle"));
    }

    #[test]
    fn commitment_depends_on_count_order_and_repeats() {
        let (a, b) = (Hash::new("a"), Hash::new("b"));
        let ab = chunk_commitment(&[a, b]);
        assert_ne!(ab, chunk_commitment(&[b, a]));
        assert_ne!(ab, chunk_commitment(&[a]));
        assert_ne!(ab, chunk_commitment(&[a, b, b]));
        assert_ne!(ab, chunk_commitment(&[a, b, a]));
        assert_eq!(ab, chunk_commitment(&[a, b]));
    }

    #[test]
    fn refusals_keep_their_meaning() {
        for r in [Refusal::Invalid, Refusal::Expired, Refusal::Cancelled, Refusal::Unsure, Refusal::NoCopy] {
            assert_eq!(Refusal::from_byte(r as u8), r);
        }
    }
}
