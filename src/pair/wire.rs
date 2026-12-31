// SPDX-License-Identifier: MPL-2.0
//! Pairing envelopes, PAKE adapter and sealed payloads.
use iroh::Signature;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::crypto::{self, Key};
use super::{AttemptId, Error, Flow, MAX_MESSAGE, Outgoing, RequestId, Result};

const LABEL: &str = "puddle-code-join-v2";
const ID_A: &[u8] = b"puddle-code-join-v2 approver";
const ID_N: &[u8] = b"puddle-code-join-v2 new device";
const HEADER: usize = 34;
const OVERHEAD: usize = 40; // seal_bytes nonce and authentication tag
const BUCKETS: [usize; 5] = [256, 1024, 4096, 8192, 16240];
pub(super) type Share = [u8; 33];

pub(super) struct Pake(spake2::Spake2<spake2::Ed25519Group>);

impl Pake {
    pub(super) fn start(approver: bool, code: &[u8; 6]) -> Result<(Self, Share)> {
        let password = spake2::Password::new(code);
        let a = spake2::Identity::new(ID_A);
        let n = spake2::Identity::new(ID_N);
        let (state, share) = if approver {
            spake2::Spake2::start_a(&password, &a, &n)
        } else {
            spake2::Spake2::start_b(&password, &a, &n)
        };
        Ok((Self(state), share.try_into().map_err(|_| Error::Rejected)?))
    }

    pub(super) fn finish(self, peer: &Share) -> Result<Zeroizing<Vec<u8>>> {
        self.0.finish(peer).map(Zeroizing::new).map_err(|_| Error::Rejected)
    }
}

#[repr(u8)]
#[derive(Clone, Copy)]
pub(super) enum Kind { Begin = 1, Reply, Offer, Devices, Proofs }

#[derive(Clone, Copy)]
pub(super) struct Exchange {
    pub flow: Flow,
    pub request: RequestId,
    pub attempt: AttemptId,
}

impl Exchange {
    pub(super) fn encode(self, kind: Kind, not_before: u64, parts: &[&[u8]]) -> Result<Outgoing> {
        let size = HEADER + parts.iter().map(|p| p.len()).sum::<usize>();
        if size > MAX_MESSAGE { return Err(Error::Rejected); }
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(&[kind as u8, self.flow as u8]);
        bytes.extend_from_slice(&self.request);
        bytes.extend_from_slice(&self.attempt);
        for part in parts { bytes.extend_from_slice(part); }
        Ok(Outgoing { bytes, not_before })
    }

    pub(super) fn decode(bytes: &[u8], kind: Kind, flow: Flow, request: RequestId)
                         -> Result<(Self, &[u8])> {
        if !(HEADER..=MAX_MESSAGE).contains(&bytes.len()) || bytes[0] != kind as u8
            || bytes[1] != flow as u8 || bytes[2..18] != request {
            return Err(Error::Rejected);
        }
        let attempt = bytes[18..HEADER].try_into().map_err(|_| Error::Rejected)?;
        Ok((Self { flow, request, attempt }, &bytes[HEADER..]))
    }

    pub(super) fn body(self, bytes: &[u8], kind: Kind) -> Result<&[u8]> {
        let (other, body) = Self::decode(bytes, kind, self.flow, self.request)?;
        if other.attempt != self.attempt { return Err(Error::Rejected); }
        Ok(body)
    }

    fn transcript(self, x: &Share, y: &Share) -> Key {
        let mut hash = blake3::Hasher::new();
        for field in [LABEL.as_bytes(), &[self.flow as u8], &self.request, &self.attempt, x, y] {
            hash.update(&(field.len() as u64).to_le_bytes());
            hash.update(field);
        }
        *hash.finalize().as_bytes()
    }
}

pub(super) struct Channel {
    pub exchange: Exchange,
    pub transcript: Key,
    tag_n: Zeroizing<Key>,
    tag_a: Zeroizing<Key>,
    n_to_a: Zeroizing<Key>,
    a_to_n: Zeroizing<Key>,
}

impl Channel {
    pub(super) fn new(exchange: Exchange, x: &Share, y: &Share, pake_key: Zeroizing<Vec<u8>>) -> Result<Self> {
        let key: &Key = pake_key.as_slice().try_into().map_err(|_| Error::Rejected)?;
        let transcript = exchange.transcript(x, y);
        let root = Zeroizing::new(*blake3::keyed_hash(key, &transcript).as_bytes());
        Ok(Self {
            exchange, transcript,
            tag_n: Zeroizing::new(crypto::derive(&root, "code join tag N")),
            tag_a: Zeroizing::new(crypto::derive(&root, "code join tag A")),
            n_to_a: Zeroizing::new(crypto::derive(&root, "code join N to A")),
            a_to_n: Zeroizing::new(crypto::derive(&root, "code join A to N")),
        })
    }

    pub(super) fn tag_n(&self) -> &Key { &self.tag_n }
    pub(super) fn tag_a(&self) -> &Key { &self.tag_a }

    pub(super) fn confirm(expected: &Key, received: &Key) -> Result<()> {
        if bool::from(expected.ct_eq(received)) { Ok(()) } else { Err(Error::Rejected) }
    }

    fn key(&self, kind: Kind) -> Result<&Key> {
        match kind {
            Kind::Reply | Kind::Devices => Ok(&self.n_to_a),
            Kind::Offer | Kind::Proofs => Ok(&self.a_to_n),
            Kind::Begin => Err(Error::Rejected),
        }
    }

    fn context(&self, kind: Kind) -> [u8; 33] {
        let mut context = [0; 33];
        context[0] = kind as u8;
        context[1..].copy_from_slice(&self.transcript);
        context
    }

    pub(super) fn seal(&self, kind: Kind, data: &impl Serialize) -> Result<Vec<u8>> {
        let mut plain = Zeroizing::new(vec![0; BUCKETS[BUCKETS.len() - 1]]);
        let size = postcard::to_slice(data, &mut plain[2..]).map_err(|_| Error::Rejected)?.len();
        plain[..2].copy_from_slice(&(size as u16).to_le_bytes());
        let size = bucket(size + 2)?;
        Ok(crypto::seal_bytes(self.key(kind)?, &self.context(kind), &plain[..size]))
    }

    pub(super) fn open(&self, kind: Kind, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check_sealed(sealed)?;
        crypto::open_bytes(self.key(kind)?, &self.context(kind), sealed)
            .map(Zeroizing::new).map_err(|_| Error::Rejected)
    }
}

fn bucket(size: usize) -> Result<usize> {
    BUCKETS.iter().copied().find(|&b| size <= b).ok_or(Error::Rejected)
}

pub(super) fn check_sealed(sealed: &[u8]) -> Result<()> {
    if BUCKETS.iter().any(|&size| sealed.len() == size + OVERHEAD) { Ok(()) } else { Err(Error::Rejected) }
}

pub(super) fn payload<'a, T: Deserialize<'a>>(plain: &'a [u8]) -> Result<T> {
    let (len, body) = plain.split_first_chunk::<2>().ok_or(Error::Rejected)?;
    let len = u16::from_le_bytes(*len) as usize;
    if len > body.len() || bucket(len + 2)? != plain.len() || body[len..].iter().any(|&b| b != 0) {
        return Err(Error::Rejected);
    }
    let (value, trailing) = postcard::take_from_bytes(&body[..len]).map_err(|_| Error::Rejected)?;
    if !trailing.is_empty() { return Err(Error::Rejected); }
    Ok(value)
}

#[derive(Serialize, Deserialize)]
pub(super) struct SignedDevice {
    pub device: super::Device,
    pub signature: Signature,
}

pub(super) fn device_message(transcript: &Key, pool: iroh::EndpointId, device: &super::Device) -> Result<Vec<u8>> {
    postcard::to_stdvec(&("puddle-code-join-v2 device", transcript, pool, device)).map_err(|_| Error::Rejected)
}
