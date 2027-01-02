// SPDX-License-Identifier: MPL-2.0
//! What devices send each other. Listings are split into buckets, each a blob of its
//! own, so a change only resends the buckets it touches. Messages carry a version and
//! readers ignore trailing bytes, so fields can be added at the end.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{LazyLock, Mutex, atomic::{AtomicU64, Ordering}},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Result, ensure};
use iroh::{EndpointAddr, EndpointId, SecretKey, Signature};
use iroh_blobs::Hash;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{members::KeyId, share::LinkId};

/// Oldest announcement version accepted.
const MIN_VERSION: u8 = 2;
/// Announcement version sent by builds that understand chunked files.
pub const CHUNKS_VERSION: u8 = 3;
pub const OFFLINE_AFTER: Duration = Duration::from_secs(35);
/// A sleep this long is noticed, and no peer counts as online until it is heard again.
const SLEPT: Duration = Duration::from_secs(10);
/// Members silent for longer than this no longer count as holding copies.
const KNOWN_FOR: Duration = Duration::from_secs(30 * 24 * 3600);
pub const MAX_ROOT: u64 = 1 << 20;
pub const MAX_BUCKET: u64 = 64 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Announcement {
    pub version: u8,
    pub addr: EndpointAddr,
    /// Wall clock milliseconds; the newest one per device wins.
    pub seq: u64,
    /// The member list.
    pub log: Hash,
    /// Blobs held here (`Holds`).
    pub holds: Hash,
    /// The encrypted file index (`Root`), and the pool key it is encrypted with.
    pub index: Option<(KeyId, Hash)>,
    /// Hashes and sizes of every blob the index needs (`Root`), for storage members.
    pub wanted: Option<Hash>,
    /// Bytes this device still offers for copies.
    pub free: u64,
    /// Ids of links the author has cancelled. It follows the other fields and is missing
    /// (None) in what an older puddle sends, which cannot serve links either.
    #[serde(skip)]
    pub cancelled: Option<Vec<LinkId>>,
    #[serde(skip)]
    pub puddle: Option<Puddle>,
    /// May supply blobs, but its copies do not count towards replication.
    #[serde(skip)]
    pub transient: bool,
    /// On a stable device: whether it only holds copies when servers cannot. None from an older
    /// build, which keeps to the fixed order alone. It shares the byte of `transient`.
    #[serde(skip)]
    pub fallback: Option<bool>,
    /// Replaced versions that `index` leaves out (`Root`), encrypted with the same key.
    /// An older puddle ignores it and keeps to the newest versions, which `index` has.
    #[serde(skip)]
    pub older: Option<Hash>,
    /// Stable limit for weighted placement, signed but absent from older announcements.
    #[serde(skip)]
    pub capacity: Option<u64>,
    /// Participates in pool-wide placement and the ordered eviction protocol.
    #[serde(skip)]
    pub stable: bool,
    /// Complete current files on a transient device, for display only. Its `holds`
    /// list can omit cached copies, and is still the only list used by the engine.
    #[serde(skip)]
    pub held_files: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Puddle {
    pub version: String,
    pub build: u64,
}

impl Puddle {
    pub fn local() -> Self {
        Self { version: env!("CARGO_PKG_VERSION").into(), build: env!("PUDDLE_BUILD").parse().unwrap() }
    }

    fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
        // Borrow until the length and characters have been checked.
        let ((version, build), rest) = postcard::take_from_bytes::<(&str, u64)>(bytes).ok()?;
        if !(1..=32).contains(&version.len())
            || !version.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
        {
            return None;
        }
        Some((Self { version: version.into(), build }, rest))
    }
}

impl Announcement {
    pub fn new(addr: EndpointAddr, seq: u64, log: Hash, holds: Hash) -> Self {
        Self { version: CHUNKS_VERSION, addr, seq, log, holds, index: None, wanted: None, free: 0, cancelled: None, puddle: Some(Puddle::local()), transient: false, fallback: None, older: None, capacity: None, stable: false, held_files: None }
    }

    /// Whether the sender's build knows chunked files and includes their chunks in `wanted`.
    pub fn knows_chunks(&self) -> bool {
        self.version >= CHUNKS_VERSION
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signed {
    body: Vec<u8>,
    sig: Vec<u8>,
}

impl Signed {
    fn message(pool: &EndpointId, body: &[u8]) -> Vec<u8> {
        [b"puddle-announce-v2".as_slice(), pool.as_bytes(), body].concat()
    }

    pub fn new(a: &Announcement, key: &SecretKey, pool: &EndpointId) -> Self {
        let mut body = postcard::to_stdvec(a).expect("announcement serializes");
        if let Some(cancelled) = &a.cancelled {
            body.extend(postcard::to_stdvec(cancelled).expect("announcement serializes"));
            if let Some(puddle) = &a.puddle {
                body.extend(postcard::to_stdvec(puddle).expect("puddle version serializes"));
                // Older builds read only 1 as transient. A byte of its own would cost them the
                // capacity, which has to end the announcement.
                body.push(match a.fallback {
                    _ if a.transient => 1,
                    Some(false) => 2,
                    Some(true) => 3,
                    None => 0,
                });
                if let Some(older) = &a.older {
                    body.extend(postcard::to_stdvec(older).expect("hash serializes"));
                }
                if let Some(capacity) = a.capacity {
                    body.push(if a.stable { 0xfd } else { 0xff });
                    body.extend(postcard::to_stdvec(&capacity).expect("capacity serializes"));
                } else if a.transient && let Some(files) = a.held_files {
                    // Distinct short suffix. Older readers ignore it with or without an
                    // older-history hash. Capacity keeps its existing exact-length encoding.
                    body.push(0xfe);
                    body.extend(postcard::to_stdvec(&files).expect("file count serializes"));
                }
            }
        }
        let sig = key.sign(&Self::message(pool, &body)).to_bytes().to_vec();
        Self { body, sig }
    }

    /// Returns the announcement only if its claimed author signed it for this pool.
    pub fn open(&self, pool: &EndpointId) -> Result<Announcement> {
        let (mut a, rest): (Announcement, _) = postcard::take_from_bytes(&self.body)?;
        let sig: [u8; 64] = self.sig.as_slice().try_into()?;
        ensure!(a.version >= MIN_VERSION && a.addr.addrs.len() <= 32, "unacceptable announcement");
        a.addr
            .id
            .verify(&Self::message(pool, &self.body), &Signature::from_bytes(&sig))
            .map_err(|_| anyhow::anyhow!("bad signature"))?;
        if !rest.is_empty() {
            let (cancelled, tail) = postcard::take_from_bytes(rest)?;
            a.cancelled = Some(cancelled);
            if let Some((puddle, rest)) = Puddle::decode(tail) {
                a.puddle = Some(puddle);
                a.transient = rest.first() == Some(&1);
                a.fallback = match rest.first() { Some(2) => Some(false), Some(3) => Some(true), _ => None };
                let tail = rest.get(1..).unwrap_or_default();
                let tail = if tail.len() >= 32 {
                    if let Ok((older, rest)) = postcard::take_from_bytes::<Hash>(tail) {
                        a.older = Some(older);
                        rest
                    } else { &[] }
                } else { tail };
                if let Some((&tag @ (0xfd | 0xff), bytes)) = tail.split_first() {
                    a.capacity = postcard::take_from_bytes::<u64>(bytes).ok()
                        .filter(|(n, rest)| (1..=1 << 60).contains(n) && rest.is_empty())
                        .map(|(n, _)| n);
                    a.stable = tag == 0xfd && !a.transient && a.capacity.is_some();
                } else if a.transient && let Some(bytes) = tail.strip_prefix(&[0xfe]) {
                    a.held_files = postcard::take_from_bytes::<u32>(bytes).ok()
                        .filter(|(_, rest)| rest.is_empty()).map(|(n, _)| n);
                }
            }
        }
        Ok(a)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum GossipMsg {
    /// Sent by the author: proves it is online right now.
    Live(Signed),
    /// Relayed on behalf of a device that may be offline.
    Stored(Signed),
}

/// Names the blobs that make up one listing. Empty buckets have no blob.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Root {
    pub buckets: Vec<Option<Hash>>,
}

impl Root {
    pub fn valid(&self) -> bool {
        [16, 256, 4096].contains(&self.buckets.len())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holds {
    pub complete: Root,
    /// Few at a time, so they are listed here.
    pub partial: Vec<Hash>,
}

/// Split sorted hashes into buckets by their first bytes.
pub fn split<T: Serialize>(items: &BTreeMap<Hash, T>) -> Vec<Option<Vec<u8>>> {
    let count = if items.len() < 2_000 { 16 } else if items.len() < 200_000 { 256 } else { 4096 };
    let mut buckets: Vec<Vec<(&Hash, &T)>> = (0..count).map(|_| vec![]).collect();
    for (h, v) in items {
        let b = h.as_bytes();
        buckets[usize::from(u16::from_le_bytes([b[0], b[1]])) % count].push((h, v));
    }
    buckets
        .into_iter()
        .map(|b| (!b.is_empty()).then(|| postcard::to_stdvec(&b).expect("bucket serializes")))
        .collect()
}

/// The buckets of a `wanted` listing. After its blobs each has one bit for every blob, set if
/// only old versions need it, unless `past` is None because that is not known. An older puddle
/// does not read the bits.
pub fn split_wanted(items: &BTreeMap<Hash, u64>, past: Option<&HashSet<Hash>>) -> Vec<Option<Vec<u8>>> {
    let mut parts = split(items);
    let Some(past) = past else { return parts };
    for part in parts.iter_mut().flatten() {
        let blobs = read::<Vec<(Hash, u64)>>(part).expect("just written");
        let mut bits = vec![0u8; blobs.len().div_ceil(8)];
        for (i, _) in blobs.iter().enumerate().filter(|(_, (h, _))| past.contains(h)) {
            bits[i / 8] |= 1 << (i % 8);
        }
        part.extend(postcard::to_stdvec(&bits).expect("bits serialize"));
    }
    parts
}

/// Reads one bucket made by `split_wanted`.
#[allow(clippy::type_complexity)]
pub fn read_wanted(bytes: &[u8]) -> Result<(Vec<(Hash, u64)>, Option<Vec<Hash>>)> {
    let (blobs, rest): (Vec<(Hash, u64)>, _) = postcard::take_from_bytes(bytes)?;
    let bits = read::<Vec<u8>>(rest).ok().filter(|b| b.len() == blobs.len().div_ceil(8));
    let past = bits.map(|bits| {
        blobs.iter().enumerate().filter(|(i, _)| bits[i / 8] & (1 << (i % 8)) != 0).map(|(_, (h, _))| *h).collect()
    });
    Ok((blobs, past))
}

pub fn read<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(postcard::take_from_bytes(bytes)?.0)
}

/// `Instant` stands still while the machine sleeps, so what was heard before a sleep would
/// still look fresh after it. The wall clock goes on, which shows that there was one.
struct Clocks {
    mono: Instant,
    wall: SystemTime,
    woke: Option<Instant>,
}

impl Clocks {
    /// When the machine was last seen to wake up, if it did.
    fn woke(&mut self, mono: Instant, wall: SystemTime) -> Option<Instant> {
        let passed = wall.duration_since(self.wall).unwrap_or_default();
        // A clock that is set forward looks the same, which only makes peers wait for a heartbeat.
        if passed.saturating_sub(mono.duration_since(self.mono)) >= SLEPT {
            self.woke = Some(mono);
        }
        (self.mono, self.wall) = (mono, wall);
        self.woke
    }
}

static CLOCKS: LazyLock<Mutex<Clocks>> =
    LazyLock::new(|| Mutex::new(Clocks { mono: Instant::now(), wall: SystemTime::now(), woke: None }));
static STARTED: LazyLock<Instant> = LazyLock::new(Instant::now);
/// When the machine last woke up, in nanoseconds after `STARTED`, or 0 if it did not. Kept
/// apart so that `Peer::online`, which is asked about every blob, only reads a number.
static WOKE: AtomicU64 = AtomicU64::new(0);

/// Compare the clocks. Called every second, and before anything is dropped because of what
/// an online peer lists, since a sleep may have ended just now.
pub fn tick() {
    let started = *STARTED;
    // Read under the lock, so that the times stay in order.
    let mut clocks = CLOCKS.lock().unwrap();
    if let Some(woke) = clocks.woke(Instant::now(), SystemTime::now()) {
        let after = woke.saturating_duration_since(started).as_nanos();
        WOKE.store(u64::try_from(after).unwrap_or(u64::MAX).max(1), Ordering::SeqCst);
    }
}

/// Another member, as last heard.
pub struct Peer {
    pub ann: Announcement,
    pub signed: Signed,
    pub complete: HashSet<Hash>,
    pub partial: HashSet<Hash>,
    /// Filled in only on storage members, which cannot read the index.
    pub wanted: HashMap<Hash, u64>,
    /// Those that only old versions need. None if this peer did not say.
    pub past: Option<HashSet<Hash>>,
    pub last_seen: Option<Instant>,
}

impl Peer {
    /// A storage device with little room left, or none for one more blob of this size.
    pub fn crowded(&self, size: u64) -> bool {
        self.ann.capacity.is_some_and(|c| self.ann.free < size.max(c / 10))
    }

    pub fn online(&self) -> bool {
        let woke = WOKE.load(Ordering::SeqCst);
        self.last_seen.is_some_and(|t| {
            t.elapsed() < OFFLINE_AFTER && (woke == 0 || t >= *STARTED + Duration::from_nanos(woke))
        })
    }

    /// Online now, or heard from within `KNOWN_FOR`: its copies count.
    pub fn remembered(&self, now: u64) -> bool {
        self.online() || now.saturating_sub(self.ann.seq) < KNOWN_FOR.as_millis() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sleep_is_noticed() {
        let (mono, wall) = (Instant::now(), SystemTime::now());
        let mut clocks = Clocks { mono, wall, woke: None };
        let after = |m: u64, w: u64| (mono + Duration::from_secs(m), wall + Duration::from_secs(w));
        let (m, w) = after(100, 100);
        assert_eq!(clocks.woke(m, w), None, "a long time awake");
        // Twenty seconds awake, and a minute asleep.
        let (m, w) = after(120, 180);
        assert_eq!(clocks.woke(m, w), Some(m));
        let (later, w) = after(121, 181);
        assert_eq!(clocks.woke(later, w), Some(m), "what was heard before stays old");
        assert!(clocks.woke(later, wall).is_some(), "a clock set back changes nothing");
    }

    #[test]
    fn a_wanted_listing_says_which_blobs_are_old() {
        for n in [0u32, 1, 7, 8, 9, 500, 3000] {
            let items: BTreeMap<Hash, u64> = (0..n).map(|i| (Hash::new(i.to_le_bytes()), u64::from(i))).collect();
            let old: HashSet<Hash> = items.iter().filter(|(_, i)| **i % 3 == 0).map(|(h, _)| *h).collect();
            let (mut blobs, mut past) = (BTreeMap::new(), HashSet::new());
            for part in split_wanted(&items, Some(&old)).into_iter().flatten() {
                // What an older puddle reads.
                let before: Vec<(Hash, u64)> = read(&part).unwrap();
                let (all, bits) = read_wanted(&part).unwrap();
                assert_eq!(before, all);
                blobs.extend(all);
                past.extend(bits.unwrap());
            }
            assert_eq!((blobs, past), (items.clone(), old));
            // What an older puddle sends, and bits of the wrong length, mean that it is not known.
            for mut part in split(&items).into_iter().flatten() {
                assert!(read_wanted(&part).unwrap().1.is_none());
                part.extend(postcard::to_stdvec(&vec![255u8; 4000]).unwrap());
                assert!(read_wanted(&part).unwrap().1.is_none());
            }
        }
    }

    #[test]
    fn forged_announcements_are_rejected() {
        let (alice, mallory) = (SecretKey::generate(), SecretKey::generate());
        let (pool, other) = (SecretKey::generate().public(), SecretKey::generate().public());
        let ann = Announcement::new(EndpointAddr::new(alice.public()), 1, Hash::new("l"), Hash::new("h"));
        assert!(Signed::new(&ann, &alice, &pool).open(&pool).is_ok());
        assert!(Signed::new(&ann, &mallory, &pool).open(&pool).is_err());
        assert!(Signed::new(&ann, &alice, &pool).open(&other).is_err(), "replay in another pool");
    }

    #[test]
    fn announcements_work_with_and_without_cancelled_links() {
        let (alice, pool) = (SecretKey::generate(), SecretKey::generate().public());
        let mut ann = Announcement::new(EndpointAddr::new(alice.public()), 1, Hash::new("l"), Hash::new("h"));
        assert_eq!(Signed::new(&ann, &alice, &pool).open(&pool).unwrap().cancelled, None, "from an older puddle");
        ann.cancelled = Some(vec![]);
        assert_eq!(Signed::new(&ann, &alice, &pool).open(&pool).unwrap().cancelled, Some(vec![]));
        ann.free = 7;
        ann.cancelled = Some(vec![[9; 8]; crate::share::MAX_LINKS]);
        let signed = Signed::new(&ann, &alice, &pool);
        assert_eq!(signed.open(&pool).unwrap().cancelled, ann.cancelled);
        assert_eq!(read::<Announcement>(&signed.body).unwrap().free, 7, "an older puddle reads the rest");
        assert!(signed.body.len() < 6000, "gossip messages are limited to 8192 bytes");
    }

    #[test]
    fn older_history_follows_the_transient_flag() {
        let (alice, pool) = (SecretKey::generate(), SecretKey::generate().public());
        let mut ann = Announcement::new(EndpointAddr::new(alice.public()), 1, Hash::new("l"), Hash::new("h"));
        ann.cancelled = Some(vec![[9; 8]; crate::share::MAX_LINKS]);
        for transient in [false, true] {
            ann.transient = transient;
            ann.older = None;
            let without = Signed::new(&ann, &alice, &pool);
            assert_eq!(without.open(&pool).unwrap().older, None);
            ann.older = Some(Hash::new("older"));
            let with = Signed::new(&ann, &alice, &pool);
            let opened = with.open(&pool).unwrap();
            assert_eq!((opened.older, opened.transient), (ann.older, transient));
            assert!(with.body.starts_with(&without.body), "an older puddle reads what it did before");
            assert_eq!(old_open(&with, &pool).unwrap().cancelled, ann.cancelled);
            assert!(with.body.len() < 6000, "gossip messages are limited to 8192 bytes");
        }
    }

    #[test]
    fn capacity_is_signed_and_old_readers_ignore_it() {
        let (box_key, pool) = (SecretKey::generate(), SecretKey::generate().public());
        let mut ann = Announcement::new(EndpointAddr::new(box_key.public()), 1, Hash::new("l"), Hash::new("h"));
        ann.cancelled = Some(vec![]);
        ann.capacity = Some(7 << 30);
        let signed = Signed::new(&ann, &box_key, &pool);
        assert_eq!(signed.open(&pool).unwrap().capacity, ann.capacity);
        assert_eq!(old_open(&signed, &pool).unwrap().older, None);
        assert_eq!(read::<Announcement>(&signed.body).unwrap().free, ann.free);
        ann.older = Some(Hash::from_bytes([0xff; 32]));
        let with_history = Signed::new(&ann, &box_key, &pool).open(&pool).unwrap();
        assert_eq!((with_history.older, with_history.capacity), (ann.older, ann.capacity));
        ann.older = None;
        assert!(!with_history.stable);
        ann.stable = true;
        let updated = Signed::new(&ann, &box_key, &pool).open(&pool).unwrap();
        assert!(updated.stable);
        assert_eq!((updated.older, updated.capacity), (ann.older, ann.capacity));
        ann.capacity = Some(1 << 61);
        assert_eq!(Signed::new(&ann, &box_key, &pool).open(&pool).unwrap().capacity, None);
        ann.capacity = Some(0);
        assert_eq!(Signed::new(&ann, &box_key, &pool).open(&pool).unwrap().capacity, None);
    }

    #[test]
    fn the_tier_shares_a_byte_that_older_builds_read_as_not_transient() {
        let (key, pool) = (SecretKey::generate(), SecretKey::generate().public());
        /// How 0.4.2 reads what follows the version of the build: transient, older history, capacity.
        fn old(s: &Signed) -> (bool, Option<Hash>, Option<u64>, bool) {
            let (_, rest) = postcard::take_from_bytes::<Announcement>(&s.body).unwrap();
            let (_, tail) = postcard::take_from_bytes::<Vec<LinkId>>(rest).unwrap();
            let (_, rest) = Puddle::decode(tail).unwrap();
            let transient = rest.first() == Some(&1);
            let (mut tail, mut older) = (rest.get(1..).unwrap_or_default(), None);
            if tail.len() >= 32 {
                let (hash, rest) = postcard::take_from_bytes::<Hash>(tail).unwrap();
                (older, tail) = (Some(hash), rest);
            }
            let (mut capacity, mut stable) = (None, false);
            if let Some((&tag @ (0xfd | 0xff), bytes)) = tail.split_first() {
                capacity = postcard::take_from_bytes::<u64>(bytes).ok().filter(|(_, rest)| rest.is_empty()).map(|(n, _)| n);
                stable = tag == 0xfd && !transient && capacity.is_some();
            }
            (transient, older, capacity, stable)
        }
        let mut ann = Announcement::new(EndpointAddr::new(key.public()), 1, Hash::new("l"), Hash::new("h"));
        ann.cancelled = Some(vec![]);
        (ann.stable, ann.capacity) = (true, Some(7 << 30));
        for older in [None, Some(Hash::new("older"))] {
            for tier in [None, Some(false), Some(true)] {
                (ann.older, ann.fallback) = (older, tier);
                let signed = Signed::new(&ann, &key, &pool);
                let new = signed.open(&pool).unwrap();
                assert_eq!((new.fallback, new.transient, new.stable, new.capacity, new.older), (tier, false, true, ann.capacity, older));
                assert_eq!(old(&signed), (false, older, ann.capacity, true));
            }
        }
        // A transient device says nothing about tiers, and stays transient to everyone.
        (ann.transient, ann.stable, ann.capacity, ann.fallback) = (true, false, None, Some(true));
        let signed = Signed::new(&ann, &key, &pool);
        let new = signed.open(&pool).unwrap();
        assert_eq!((new.fallback, new.transient), (None, true));
        assert!(old(&signed).0);
    }

    #[test]
    fn transient_file_count_is_optional_and_preserves_older_fields() {
        let (device, pool) = (SecretKey::generate(), SecretKey::generate().public());
        let mut ann = Announcement::new(EndpointAddr::new(device.public()), 1, Hash::new("log"), Hash::new("holds"));
        ann.cancelled = Some(vec![]);
        ann.transient = true;
        for older in [None, Some(Hash::new("older"))] {
            ann.older = older;
            for count in [None, Some(0), Some(300_000)] {
                ann.held_files = count;
                let signed = Signed::new(&ann, &device, &pool);
                let latest = signed.open(&pool).unwrap();
                assert_eq!((latest.holds, latest.transient, latest.older, latest.capacity, latest.held_files),
                    (ann.holds, true, older, None, count));
                let legacy = old_open(&signed, &pool).unwrap();
                assert_eq!((legacy.holds, legacy.puddle), (ann.holds, ann.puddle.clone()));
            }
        }
    }

    // The previous reader, including how it discarded bytes after the build.
    fn decode(bytes: &[u8]) -> Option<Puddle> {
        // Borrow until the length and characters have been checked.
        let ((version, build), _) = postcard::take_from_bytes::<(&str, u64)>(bytes).ok()?;
        if !(1..=32).contains(&version.len())
            || !version.bytes().all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
        {
            return None;
        }
        Some(Puddle { version: version.into(), build })
    }

    fn old_open(s: &Signed, pool: &EndpointId) -> Result<Announcement> {
        let (mut a, rest): (Announcement, _) = postcard::take_from_bytes(&s.body)?;
        let sig: [u8; 64] = s.sig.as_slice().try_into()?;
        ensure!(a.version >= MIN_VERSION && a.addr.addrs.len() <= 32, "unacceptable announcement");
        a.addr
            .id
            .verify(&Signed::message(pool, &s.body), &Signature::from_bytes(&sig))
            .map_err(|_| anyhow::anyhow!("bad signature"))?;
        if !rest.is_empty() {
            let (cancelled, tail) = postcard::take_from_bytes(rest)?;
            a.cancelled = Some(cancelled);
            a.puddle = decode(tail);
        }
        Ok(a)
    }

    #[test]
    fn announcement_layouts_interoperate() {
        let (alice, pool) = (SecretKey::generate(), SecretKey::generate().public());
        let mut ann = Announcement::new(EndpointAddr::new(alice.public()), 1, Hash::new("l"), Hash::new("h"));
        ann.free = 42;
        let links = vec![[3u8; 8]];
        ann.cancelled = Some(links.clone());
        type Original = (u8, EndpointAddr, u64, Hash, Hash, Option<(KeyId, Hash)>, Option<Hash>, u64);
        let original: Original = (MIN_VERSION, ann.addr.clone(), 1, ann.log, ann.holds, None, None, 42);
        let prefix = postcard::to_stdvec(&original).unwrap();
        let mut with_links = prefix.clone();
        with_links.extend(postcard::to_stdvec(&links).unwrap());
        let sign = |body: Vec<u8>| {
            let sig = alice.sign(&Signed::message(&pool, &body)).to_bytes().to_vec();
            Signed { body, sig }
        };
        let mut version = with_links.clone();
        version.extend(postcard::to_stdvec(&Puddle::local()).unwrap());
        ann.version = MIN_VERSION;
        ann.transient = true;
        let latest_v2 = Signed::new(&ann, &alice, &pool);
        assert_eq!(latest_v2.body, [&version[..], &[1]].concat());
        // Current builds send CHUNKS_VERSION; older readers accept it and read the same fields.
        ann.version = CHUNKS_VERSION;
        let latest_v3 = Signed::new(&ann, &alice, &pool);
        assert!(latest_v3.open(&pool).unwrap().knows_chunks());
        assert!(!latest_v2.open(&pool).unwrap().knows_chunks());
        assert_eq!(old_open(&latest_v3, &pool).unwrap().cancelled, Some(links.clone()));
        assert_eq!(old_open(&latest_v3, &pool).unwrap().free, 42);
        let latest = latest_v2;
        for end in 0..latest.body.len() {
            // Truncating a required field or the link list can reject the message.
            let truncated = sign(latest.body[..end].to_vec());
            assert!(!truncated.open(&pool).is_ok_and(|a| a.transient));
            if end >= with_links.len() {
                assert_eq!(truncated.open(&pool).unwrap().puddle.is_some(), end == version.len());
            }
        }
        for flag in [0, 2, 255] {
            assert!(!sign([&version[..], &[flag]].concat()).open(&pool).unwrap().transient);
        }
        for (i, signed) in [sign(prefix), sign(with_links.clone()), sign(version), latest].iter().enumerate() {
            // Before links, read ignored all trailing bytes. With links it did
            // the same after the list, if present.
            assert_eq!(read::<Original>(&signed.body).unwrap().7, 42);
            let (_, rest) = postcard::take_from_bytes::<Original>(&signed.body).unwrap();
            let old_links = (!rest.is_empty()).then(|| read::<Vec<LinkId>>(rest).unwrap());
            assert_eq!(old_links, (i > 0).then(|| links.clone()));
            let opened = signed.open(&pool).unwrap();
            assert_eq!(opened.cancelled, old_links);
            assert_eq!(opened.puddle, (i >= 2).then(Puddle::local));
            assert_eq!(opened.transient, i == 3);
            let old = old_open(signed, &pool).unwrap();
            assert_eq!(postcard::to_stdvec(&old).unwrap(), postcard::to_stdvec(&opened).unwrap());
            assert_eq!((old.cancelled, old.puddle), (opened.cancelled, opened.puddle));
            assert!(!old.transient);
        }
        for bad in ["", "0.1.0\x1b[2J", "line\nbreak", "ü", &"1".repeat(33)] {
            let mut body = with_links.clone();
            body.extend(postcard::to_stdvec(&(bad, 99u64)).unwrap());
            body.push(1);
            let opened = sign(body).open(&pool).unwrap();
            assert!(!opened.transient);
            assert_eq!(opened.cancelled.as_ref(), Some(&links));
            assert_eq!(opened.puddle, None);
        }
        with_links.push(0xff);
        assert_eq!(sign(with_links).open(&pool).unwrap().puddle, None);
    }

    #[test]
    fn splits_every_hash_once() {
        let items: BTreeMap<Hash, u64> = (0..5000u64).map(|i| (Hash::new(i.to_le_bytes()), i)).collect();
        let buckets = split(&items);
        assert_eq!(buckets.len(), 256);
        let mut back = BTreeMap::new();
        for b in buckets.into_iter().flatten() {
            back.extend(read::<Vec<(Hash, u64)>>(&b).unwrap());
        }
        assert_eq!(back, items);
    }
}
