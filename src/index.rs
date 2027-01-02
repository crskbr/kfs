// SPDX-License-Identifier: MPL-2.0
//! The shared index, format v2. Each path has a record: its concurrent versions
//! ("heads") and a history of replaced ones ("past"). Records merge as a
//! join (union, then drop what is covered), so every device ends up with the
//! same bytes whatever order it heard things in.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::str::FromStr;

use anyhow::{Result, ensure};
use iroh::EndpointId;
use iroh_blobs::Hash;
use serde::{Deserialize, Serialize};

use crate::crypto::{self, Key};

/// Snapshot names live in the same index under this prefix. Paths never contain NUL.
pub const TAG_PREFIX: &str = "\0tag/";

/// Limits on what a peer may send. Encoders never exceed them.
/// Versions of puddle from before long histories reject a bucket with more replaced versions
/// of one file than this. The older ones go in a listing of their own (`encode_older`).
const PAST_MAX: usize = 30;
const HEADS_MAX: usize = 1024;
const VV_MAX: usize = 4096;
/// Comparing versions takes time for each pair of them and each entry. Of those with more than
/// `VV_LONG` entries, a record may have only this many entries in all.
const VV_LONG: usize = 16;
const VV_TOTAL: usize = 2 * VV_MAX;
/// Largest plaintext of a bucket that, once sealed, other devices still accept.
const PART_MAX: usize = crate::wire::MAX_BUCKET as usize - 1024;
pub(crate) const SIZE_MAX: u64 = 1 << 50;

pub(crate) const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// How long a pool keeps replaced and deleted versions. Current versions always stay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Keep {
    Days(u32),
    Forever,
}

impl Default for Keep {
    fn default() -> Self {
        Keep::Days(90)
    }
}

impl Keep {
    pub fn valid(self) -> bool {
        match self {
            Keep::Days(n) => (1..=3650).contains(&n),
            Keep::Forever => true,
        }
    }

    /// None means forever.
    pub fn days(self) -> Option<u32> {
        match self {
            Keep::Days(n) => Some(n),
            Keep::Forever => None,
        }
    }
}

impl fmt::Display for Keep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Keep::Days(1) => f.write_str("for 1 day"),
            Keep::Days(n) => write!(f, "for {n} days"),
            Keep::Forever => f.write_str("forever"),
        }
    }
}

impl FromStr for Keep {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let keep = if s.eq_ignore_ascii_case("forever") { Some(Keep::Forever) } else { s.parse().ok().map(Keep::Days) };
        keep.filter(|k| k.valid()).ok_or_else(|| "give a number of days from 1 to 3650, or \"forever\"".into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileBody {
    /// Hash of the encrypted bytes.
    pub hash: Hash,
    /// Plaintext size of the blob (for a chunked file, the chunk list's plaintext size).
    #[serde(rename = "size")]
    blob_size: u64,
    pub key: Key,
    /// Hash of the plaintext: identifies the content regardless of encryption.
    pub plain: [u8; 32],
    pub exec: bool,
}

/// The longest target of a symbolic link. macOS takes no longer ones.
pub const LINK_MAX: u64 = 1023;

impl FileBody {
    pub fn new(hash: Hash, blob_size: u64, key: Key, plain: [u8; 32], exec: bool) -> Self {
        Self { hash, blob_size, key, plain, exec }
    }

    /// Plaintext size of the blob named by `hash` (the file itself, or its chunk list).
    pub fn blob_size(&self) -> u64 {
        self.blob_size
    }

    /// Whether it is a symbolic link, with its target as contents.
    pub fn is_link(&self) -> bool {
        (1..=LINK_MAX).contains(&self.blob_size) && crypto::is_link_key(&self.key, &self.plain)
    }

    /// Real plaintext length when this is a valid chunked file.
    /// `is_link` and `is_chunked` can never both be true: both marks live in `key[24..32]`
    /// under distinct BLAKE3 derive contexts, and we also exclude links here so even a
    /// crafted 64-bit collision when `size <= LINK_MAX` cannot satisfy both (matching older
    /// puddle builds, which only recognise links).
    fn chunked_len(&self) -> Option<u64> {
        if self.blob_size > crate::chunks::LIST_MAX {
            return None;
        }
        let len = crypto::chunk_list_size(&self.key, &self.plain)?;
        if len <= crate::chunks::THRESHOLD || len > SIZE_MAX || self.is_link() {
            return None;
        }
        Some(len)
    }

    /// Whether this file is stored as a list of content-defined chunks.
    pub fn is_chunked(&self) -> bool {
        self.chunked_len().is_some()
    }

    /// Real plaintext length of the file's contents.
    pub fn len(&self) -> u64 {
        self.chunked_len().unwrap_or(self.blob_size)
    }

    /// Whether the file has zero plaintext bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Encrypted size of the blob named by `hash` (the file itself, or its chunk list).
    pub fn sealed(&self) -> u64 {
        crypto::sealed_size(self.blob_size)
    }
}

/// Whether a link at `path` can only lead to something in the pool, whichever other links are
/// on the way. The system follows a link on this computer, and somebody else may have made it.
/// So "..", which takes it up, may only come first: after a name that is a link itself, it
/// would go up from somewhere else.
pub fn link_stays(path: &str, target: &str) -> bool {
    let mut parts = target.split('/').filter(|p| !p.is_empty() && *p != ".").peekable();
    let mut up = 0;
    while parts.next_if_eq(&"..").is_some() {
        up += 1;
    }
    (1..=LINK_MAX as usize).contains(&target.len())
        && !target.starts_with('/')
        && !target.contains('\0')
        && up <= path.matches('/').count()
        && parts.all(|p| p != "..")
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Body {
    File(FileBody),
    Dir,
    Deleted,
}

/// Device counter by `short` id: which writes the author had seen.
/// Stored as a sorted, deduplicated vector to avoid the per-node overhead of a `BTreeMap`
/// when most files have only one or two entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Vv(Vec<(u64, u64)>);

impl Vv {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, k: &u64) -> Option<&u64> {
        self.0.binary_search_by_key(k, |&(ek, _)| ek).ok().map(|i| &self.0[i].1)
    }

    pub fn insert(&mut self, k: u64, v: u64) -> Option<u64> {
        match self.0.binary_search_by_key(&k, |&(ek, _)| ek) {
            Ok(i) => Some(std::mem::replace(&mut self.0[i].1, v)),
            Err(i) => {
                self.0.insert(i, (k, v));
                None
            }
        }
    }

    fn bump(&mut self, k: u64, v: u64) {
        match self.0.binary_search_by_key(&k, |&(ek, _)| ek) {
            Ok(i) => self.0[i].1 = self.0[i].1.max(v),
            Err(i) => self.0.insert(i, (k, v)),
        }
    }

    pub fn retain(&mut self, mut f: impl FnMut(&u64, &mut u64) -> bool) {
        self.0.retain_mut(|(k, v)| f(k, v));
    }

    pub fn shrink_to_fit(&mut self) {
        self.0.shrink_to_fit();
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u64, &u64)> {
        self.0.iter().map(|(k, v)| (k, v))
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl<'a> IntoIterator for &'a Vv {
    type Item = (&'a u64, &'a u64);
    type IntoIter = std::iter::Map<std::slice::Iter<'a, (u64, u64)>, fn(&'a (u64, u64)) -> (&'a u64, &'a u64)>;

    fn into_iter(self) -> Self::IntoIter {
        fn split(p: &(u64, u64)) -> (&u64, &u64) {
            (&p.0, &p.1)
        }
        self.0.iter().map(split)
    }
}

impl<const N: usize> From<[(u64, u64); N]> for Vv {
    fn from(items: [(u64, u64); N]) -> Self {
        items.into_iter().collect()
    }
}

impl FromIterator<(u64, u64)> for Vv {
    fn from_iter<T: IntoIterator<Item = (u64, u64)>>(iter: T) -> Self {
        let mut vv = Self::new();
        for (k, v) in iter {
            vv.insert(k, v);
        }
        vv.shrink_to_fit();
        vv
    }
}

impl Serialize for Vv {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Vv {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct VvVisitor;
        impl<'de> serde::de::Visitor<'de> for VvVisitor {
            type Value = Vv;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a version vector map")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut access: A) -> std::result::Result<Vv, A::Error> {
                // `fits` checks the length, so that a long one costs only its own record.
                let cap = access.size_hint().unwrap_or(0).min(64);
                let mut entries: Vec<(u64, u64)> = Vec::with_capacity(cap);
                let mut unordered: Option<BTreeMap<u64, u64>> = None;
                while let Some((k, v)) = access.next_entry::<u64, u64>()? {
                    if let Some(map) = &mut unordered {
                        map.insert(k, v);
                    } else if entries.last().is_none_or(|&(prev, _)| k > prev) {
                        entries.push((k, v));
                    } else {
                        let mut map: BTreeMap<u64, u64> = entries.drain(..).collect();
                        map.insert(k, v);
                        unordered = Some(map);
                    }
                }
                if let Some(map) = unordered {
                    entries = map.into_iter().collect();
                }
                entries.shrink_to_fit();
                Ok(Vv(entries))
            }
        }
        deserializer.deserialize_map(VvVisitor)
    }
}

/// Stable 64-bit id of a device: its key in version vectors when it has no other.
pub fn short(id: &EndpointId) -> u64 {
    u64::from_le_bytes(
        blake3::hash(id.as_bytes()).as_bytes()[..8]
            .try_into()
            .expect("8 bytes"),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Head {
    pub vv: Vv,
    /// Milliseconds since the epoch, as the writer saw the file.
    pub mtime: u64,
    /// When this head was published.
    pub time: u64,
    pub author: EndpointId,
    pub body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Past {
    pub body: FileBody,
    pub mtime: u64,
    pub author: EndpointId,
    /// When it was replaced.
    pub replaced: u64,
    pub by: EndpointId,
}

impl Past {
    /// Whether it is recent enough to be kept and offered for restoring.
    pub fn kept(&self, keep: Keep, now: u64) -> bool {
        keep.days().is_none_or(|d| now.saturating_sub(self.replaced) <= u64::from(d) * DAY_MS)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub heads: Vec<Head>,
    pub past: Vec<Past>,
}

impl Record {
    /// The current versions that are files.
    pub fn files(&self) -> impl Iterator<Item = &FileBody> {
        self.heads.iter().filter_map(|h| match &h.body {
            Body::File(f) => Some(f),
            _ => None,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Index {
    pub records: BTreeMap<String, Record>,
    /// The version vector entry that counts writes made here. A device restored from a
    /// backup needs a new one: it would count again from an old number, and others
    /// would take its new writes for ones they have already replaced.
    pub slot: Option<u64>,
}

/// Paths arrive from strangers: accept only plain relative paths.
pub fn path_ok(p: &str) -> bool {
    p.len() <= 1024
        && !p.is_empty()
        && p.split('/').all(|c| {
            !c.is_empty()
                && c != "."
                && c != ".."
                && c.len() <= 255
                && !c.chars().any(char::is_control)
        })
}

/// Keys a record may have: a path, or a snapshot name.
fn valid_name(name: &str) -> bool {
    match name.strip_prefix(TAG_PREFIX) {
        Some(tag) => {
            !tag.is_empty()
                && tag.len() <= 255
                && !tag.contains('/')
                && !tag.chars().any(char::is_control)
        }
        None => path_ok(name),
    }
}

/// `a` strictly covers `b`: it has seen everything `b` has, and more.
pub(crate) fn covers(a: &Vv, b: &Vv) -> bool {
    a != b && b.iter().all(|(k, v)| a.get(k).copied().unwrap_or(0) >= *v)
}

/// The highest count under each name in `vvs`: everything that their authors had seen.
fn union<'a>(vvs: impl IntoIterator<Item = &'a Vv>) -> Vv {
    let mut all: Vec<_> = vvs.into_iter().flat_map(|vv| vv.0.iter().copied()).collect();
    all.sort_unstable_by_key(|&(k, v)| (k, std::cmp::Reverse(v)));
    all.dedup_by_key(|e| e.0);
    Vv(all)
}

/// Counts changes made here to the file at `path`. A count says that its author had seen all
/// lower ones. So where a version that stays was counted under the same name and not seen, a
/// change is counted under the next of a few names that only this copy of the pool uses for
/// this file. Otherwise a later change could cover that version.
struct Counter<'a> {
    path: &'a str,
    /// The name that this copy of the pool counts under.
    mine: u64,
    /// The highest counts in all versions that stay, and in what the change replaces.
    top: Vv,
    /// How many of the other names were tried. None is tried twice in one change, since
    /// others can send versions that have taken very many.
    tried: u64,
}

impl Counter<'_> {
    fn apart(&self, n: u64) -> u64 {
        let mut h = blake3::Hasher::new();
        h.update(b"apart").update(&self.mine.to_le_bytes()).update(&n.to_le_bytes()).update(self.path.as_bytes());
        u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8 bytes"))
    }

    /// Adds a change to `vv`, which has what it replaces.
    fn count(&mut self, vv: &mut Vv) {
        let at = |vv: &Vv, name| vv.get(&name).copied().unwrap_or(0);
        let mut name = self.mine;
        while at(vv, name) == u64::MAX || at(&self.top, name) > at(vv, name) {
            name = self.apart(self.tried);
            self.tried += 1;
        }
        let n = at(vv, name) + 1;
        vv.insert(name, n);
        self.top.bump(name, n);
    }
}

/// Brings a record to canonical form, so equal sets always give equal bytes.
/// Zero counters are dropped (they mean nothing) so `covers` compares exactly.
fn canon(rec: &mut Record) {
    for h in &mut rec.heads {
        h.vv.retain(|_, v| *v != 0);
        h.vv.shrink_to_fit();
    }
    rec.heads.sort();
    rec.heads.dedup();
    let all = std::mem::take(&mut rec.heads);
    rec.heads = all
        .iter()
        .filter(|b| !all.iter().any(|a| covers(&a.vv, &b.vv)))
        .cloned()
        .collect();
    canon_past(&mut rec.past);
    rec.heads.shrink_to_fit();
}

/// Newest replacement first. The derived order breaks ties, so the split in `encode` is total.
fn canon_past(past: &mut Vec<Past>) {
    past.sort_by(|a, b| b.replaced.cmp(&a.replaced).then_with(|| a.cmp(b)));
    past.dedup();
    past.shrink_to_fit();
}

/// When a change to `rec` was made, by a clock that may be wrong. Never before what it
/// replaces: a clock that is behind would date replaced versions so far back that every
/// device drops them at once, and after a clock that was ahead, newer ones would be
/// listed behind older ones.
fn stamp(rec: &Record, now: u64) -> u64 {
    let replaced = rec.past.iter().map(|p| p.replaced.saturating_add(1));
    rec.heads.iter().map(|h| h.time).chain(replaced).fold(now, u64::max)
}

/// Whether other devices accept a record like this.
fn fits(rec: &Record) -> Result<()> {
    ensure!(rec.heads.len() <= HEADS_MAX, "too many versions at once");
    ensure!(rec.heads.iter().all(|h| h.vv.len() <= VV_MAX), "version vector too long");
    let long: usize = rec.heads.iter().map(|h| h.vv.len()).filter(|n| *n > VV_LONG).sum();
    ensure!(long <= VV_TOTAL, "version vectors too long");
    Ok(())
}

/// A name for the version vector entry of one single change.
fn own_name(me: &EndpointId, now: u64, path: &str) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(me.as_bytes()).update(&now.to_le_bytes()).update(path.as_bytes());
    u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8 bytes"))
}

/// Brings a record that this device saved within the limits. No file is lost: versions for which
/// there is no room go into the history. The one that was just written, with the vector
/// `written`, always has room: nothing else would say that a file was deleted.
fn tame(path: &str, rec: &mut Record, written: Option<&Vv>, now: u64) {
    canon(rec);
    if fits(rec).is_ok() {
        return;
    }
    for h in rec.heads.iter_mut().filter(|h| h.vv.len() > VV_MAX) {
        // No other device has taken it over, so it can be counted anew.
        h.vv = Vv::from([(own_name(&h.author, h.time, path), 1)]);
    }
    let mut all = std::mem::take(&mut rec.heads);
    all.sort_by_key(|h| (Some(&h.vv) != written, !matches!(h.body, Body::File(_)), Reverse(h.time)));
    for h in all {
        let (author, mtime) = (h.author, h.mtime);
        rec.heads.push(h);
        if fits(rec).is_err()
            && let Some(Head { body: Body::File(body), .. }) = rec.heads.pop()
        {
            rec.past.push(Past { body, mtime, author, replaced: now, by: author });
        }
    }
    canon(rec);
}

fn absorb(into: &mut Record, from: Record) {
    into.heads.extend(from.heads);
    into.past.extend(from.past);
    canon(into);
}

fn same_body(a: &Body, b: &Body) -> bool {
    match (a, b) {
        (Body::File(x), Body::File(y)) => x.plain == y.plain && x.exec == y.exec && x.is_link() == y.is_link(),
        (Body::Dir, Body::Dir) | (Body::Deleted, Body::Deleted) => true,
        _ => false,
    }
}

fn check_body(body: &Body) -> Result<()> {
    if let Body::File(f) = body {
        ensure!(f.blob_size <= SIZE_MAX, "file larger than the limit");
    }
    Ok(())
}

pub(crate) fn bucket(path: &str, count: usize) -> usize {
    let h = u64::from_le_bytes(
        blake3::hash(path.as_bytes()).as_bytes()[..8]
            .try_into()
            .expect("8 bytes"),
    );
    (h % count as u64) as usize
}

/// A record as `encode` writes it: the same bytes as a `Record` with a shorter `past`.
#[derive(Serialize)]
struct Listed<'a> {
    heads: &'a [Head],
    past: &'a [Past],
}

fn pack<T: Serialize>(groups: &[Vec<T>]) -> Vec<Option<Vec<u8>>> {
    groups
        .iter()
        .map(|g| (!g.is_empty()).then(|| postcard::to_stdvec(g).expect("index bucket serializes")))
        .collect()
}

impl Index {
    /// The record at `path` with `other` joined into it. None if that changes nothing. Fails
    /// if other devices would not accept the result. There is no rule that drops some of the
    /// versions, loses nothing, and gives the same result in any order.
    pub fn joined(&self, path: &str, other: &Record) -> Result<Option<Record>> {
        if !valid_name(path) {
            return Ok(None);
        }
        let mut merged = self.records.get(path).cloned().unwrap_or_default();
        absorb(&mut merged, other.clone());
        if merged.heads.is_empty() || self.records.get(path) == Some(&merged) {
            return Ok(None);
        }
        fits(&merged)?;
        Ok(Some(merged))
    }

    /// Joins `other` into the record at `path`. Returns true if anything changed.
    pub fn merge(&mut self, path: &str, other: &Record) -> bool {
        let Ok(Some(merged)) = self.joined(path, other) else { return false };
        self.records.insert(path.to_string(), merged);
        true
    }

    /// Whether this list has all of `other`. What would not fit in it is not there.
    pub fn knows(&self, path: &str, other: &Record) -> bool {
        matches!(self.joined(path, other), Ok(None))
    }

    fn counter<'a>(&self, path: &'a str, me: EndpointId, top: Vv) -> Counter<'a> {
        Counter { path, mine: self.slot.unwrap_or_else(|| short(&me)), top, tried: 0 }
    }

    /// Publishes a new version of `path` from `me`. It covers every head seen so far, so
    /// it replaces them all. Replaced files go to history unless the content is the same.
    pub fn write(&mut self, path: &str, me: EndpointId, body: Body, mtime: u64, now: u64) {
        if !valid_name(path) {
            return;
        }
        let old = self.records.get(path);
        // Touching a file with identical content must not create a new version.
        if old.is_some_and(|r| matches!(r.heads.as_slice(), [only] if same_body(&only.body, &body))) {
            return;
        }
        let gone = old.map_or(vec![], |r| r.heads.clone());
        self.put(path, gone, vec![], me, body, mtime, now);
    }

    /// Publishes a new version that replaces only what the user saw: the version whose
    /// plaintext is `over`, if any. Versions made elsewhere meanwhile stay, as conflicts.
    pub fn write_over(&mut self, path: &str, over: Option<Key>, me: EndpointId, body: Body, mtime: u64, now: u64) -> bool {
        if !valid_name(path) {
            return false;
        }
        let old = self.records.get(path).map_or(&[][..], |r| &r.heads);
        let replaces = |h: &Head| match &h.body {
            Body::File(f) => over == Some(f.plain) || matches!(&body, Body::File(new) if new.plain == f.plain),
            Body::Dir | Body::Deleted => true,
        };
        let (gone, stay): (Vec<Head>, Vec<Head>) = old.iter().cloned().partition(replaces);
        let same = !gone.is_empty() && gone.iter().all(|h| same_body(&h.body, &body));
        if same || (gone.is_empty() && body == Body::Deleted) {
            return false;
        }
        self.put(path, gone, stay, me, body, mtime, now);
        true
    }

    /// Writes `body` in place of the versions in `gone`, next to those in `stay`. Together they
    /// are the current ones.
    #[allow(clippy::too_many_arguments)]
    fn put(&mut self, path: &str, mut gone: Vec<Head>, mut stay: Vec<Head>, me: EndpointId, body: Body, mtime: u64, now: u64) {
        if stay.len() >= HEADS_MAX {
            // There is no room for one more, so the others go into the history.
            gone.append(&mut stay);
        }
        // What would make the vector too long for other devices stays, as a conflict.
        gone.sort_by_key(|h| h.vv.len());
        let mut next = Vv::new();
        gone.retain(|h| {
            let new = h.vv.iter().filter(|(k, _)| next.get(k).is_none()).count();
            let room = next.len() + new < VV_MAX;
            if room {
                h.vv.iter().for_each(|(k, v)| next.bump(*k, *v));
            } else {
                stay.push(h.clone());
            }
            room
        });
        let mut counter = self.counter(path, me, union(stay.iter().map(|h| &h.vv).chain([&next])));
        // A version to keep that `gone` claims to have seen is counted anew, or this change would
        // cover it. Older puddle builds write such claims, and so does a disk that was rolled back.
        for h in &mut stay {
            if h.vv == next || covers(&next, &h.vv) {
                counter.count(&mut h.vv);
            }
        }
        let now = self.records.get(path).map_or(now, |r| stamp(r, now));
        counter.count(&mut next);
        let kept = match &body {
            Body::File(f) => Some(f.plain),
            _ => None,
        };
        let rec = self.records.entry(path.to_string()).or_default();
        rec.heads = stay;
        for h in gone {
            if let Body::File(f) = h.body
                && kept != Some(f.plain)
            {
                rec.past.push(Past { body: f, mtime: h.mtime, author: h.author, replaced: now, by: me });
            }
        }
        rec.heads.push(Head { vv: next.clone(), mtime, time: now, author: me, body });
        // Each version that was counted anew has one more name.
        tame(path, rec, Some(&next), now);
    }

    /// Like `write_over`, where the version `over` was only written here to share a file
    /// still being written. It does not go into the history, or a file that is busy for
    /// days would fill it with copies of itself.
    pub fn write_over_interim(&mut self, path: &str, over: Key, me: EndpointId, body: Body, mtime: u64, now: u64) {
        let before = self.records.get(path).map_or(vec![], |r| r.past.clone());
        self.write_over(path, Some(over), me, body, mtime, now);
        if let Some(rec) = self.records.get_mut(path) {
            // What somebody else wrote stays, even with the same contents.
            rec.past.retain(|p| p.body.plain != over || p.author != me || before.contains(p));
            rec.past.shrink_to_fit();
        }
    }

    /// Makes an old version current again in place of `over`, the one that is shown. Other
    /// versions stay as conflicts. The newest has the plain name, which this one has to get.
    pub fn restore(&mut self, path: &str, over: Option<Key>, me: EndpointId, f: FileBody, mtime: u64, now: u64) {
        let others = self.records.get(path).into_iter().flat_map(|r| &r.heads)
            .filter(|h| matches!(&h.body, Body::File(g) if Some(g.plain) != over && g.plain != f.plain));
        let mtime = others.map(|h| h.mtime.saturating_add(1)).fold(mtime, u64::max);
        self.write_over(path, over, me, Body::File(f), mtime, now);
    }

    /// Number of buckets to split the index into when saving or sending it.
    pub fn buckets(&self) -> usize {
        let n = self.records.len();
        if n < 2_000 {
            16
        } else if n < 200_000 {
            256
        } else {
            4096
        }
    }

    /// One postcard `Vec<(path, record)>` per bucket, `None` for empty ones. Of each file's
    /// history it has the newest `PAST_MAX` versions; `encode_older` has the others.
    pub fn encode(&self, count: usize) -> Vec<Option<Vec<u8>>> {
        let count = count.max(1);
        let mut groups: Vec<Vec<(&String, Listed)>> = (0..count).map(|_| Vec::new()).collect();
        for (path, rec) in &self.records {
            let past = &rec.past[..rec.past.len().min(PAST_MAX)];
            groups[bucket(path, count)].push((path, Listed { heads: &rec.heads, past }));
        }
        pack(&groups)
    }

    /// `encode`, with as many buckets as it takes for other devices to accept each.
    pub fn parts(&self) -> Vec<Option<Vec<u8>>> {
        self.parts_within(PART_MAX)
    }

    fn parts_within(&self, max: usize) -> Vec<Option<Vec<u8>>> {
        let mut count = self.buckets();
        loop {
            let parts = self.encode(count);
            if count >= 4096 || parts.iter().flatten().all(|p| p.len() <= max) {
                return parts;
            }
            count *= 16;
        }
    }

    /// The replaced versions that `encode` leaves out, as one postcard `Vec<(path, versions)>`
    /// per bucket. None if there are none. A file's versions are spread by the day they were
    /// replaced, so a file that is saved often resends one day and not its whole history.
    pub fn encode_older(&self) -> Option<Vec<Option<Vec<u8>>>> {
        let long = || self.records.iter().filter(|(_, r)| r.past.len() > PAST_MAX);
        let total: usize = long().map(|(_, r)| r.past.len() - PAST_MAX).sum();
        if total == 0 {
            return None;
        }
        let count = if total < 2_000 { 16 } else if total < 200_000 { 256 } else { 4096 };
        let mut groups: Vec<Vec<(&String, &[Past])>> = vec![Vec::new(); count];
        for (path, rec) in long() {
            for day in rec.past[PAST_MAX..].chunk_by(|a, b| a.replaced / DAY_MS == b.replaced / DAY_MS) {
                let name = format!("{path}\0{}", day[0].replaced / DAY_MS);
                groups[bucket(&name, count)].push((path, day));
            }
        }
        Some(pack(&groups))
    }

    /// Parses one bucket of `encode_older` from a peer.
    pub fn decode_older(bytes: &[u8]) -> Result<Vec<(String, Vec<Past>)>> {
        let (items, rest) = postcard::take_from_bytes::<Vec<(String, Vec<Past>)>>(bytes)?;
        ensure!(rest.is_empty(), "trailing bytes after history bucket");
        for (path, past) in &items {
            ensure!(valid_name(path), "bad path in history bucket");
            ensure!(past.iter().all(|p| p.body.blob_size <= SIZE_MAX), "file larger than the limit");
        }
        Ok(items)
    }

    /// Adds replaced versions of a file already in the index. Returns true if any was new.
    pub fn merge_past(&mut self, path: &str, past: Vec<Past>) -> bool {
        let Some(rec) = self.records.get_mut(path) else { return false };
        let before = rec.past.len();
        rec.past.extend(past);
        canon_past(&mut rec.past);
        rec.past.len() != before
    }

    fn parse(bytes: &[u8]) -> Result<Vec<(String, Record)>> {
        let (items, rest) = postcard::take_from_bytes::<Vec<(String, Record)>>(bytes)?;
        ensure!(rest.is_empty(), "trailing bytes after index bucket");
        for (path, rec) in &items {
            ensure!(valid_name(path), "bad path in index bucket");
            ensure!(!rec.heads.is_empty(), "no version in index bucket");
            ensure!(rec.past.len() <= PAST_MAX, "history too long");
            rec.heads.iter().try_for_each(|h| check_body(&h.body))?;
            ensure!(rec.past.iter().all(|p| p.body.blob_size <= SIZE_MAX), "file larger than the limit");
        }
        let paths: HashSet<&String> = items.iter().map(|(path, _)| path).collect();
        ensure!(paths.len() == items.len(), "a path is twice in an index bucket");
        Ok(items)
    }

    /// Parses one bucket from a peer. Rejects what no device writes, and leaves out records that
    /// are over the limits, as an older puddle may send them next to good ones. The result is
    /// canonical and sorted by path.
    pub fn decode(bytes: &[u8]) -> Result<Vec<(String, Record)>> {
        let mut items = Self::parse(bytes)?;
        items.retain(|(path, rec)| {
            fits(rec).inspect_err(|e| tracing::warn!("ignoring what another member says about {path:?}: {e:#}")).is_ok()
        });
        items.iter_mut().for_each(|(_, rec)| canon(rec));
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(items)
    }

    /// Parses one bucket that this device saved itself. An earlier version could save records
    /// over the limits. They must not stop it from starting.
    pub fn decode_own(bytes: &[u8], now: u64) -> Result<Vec<(String, Record)>> {
        let mut items = Self::parse(bytes)?;
        items.iter_mut().for_each(|(path, rec)| tame(path, rec, None, now));
        Ok(items)
    }

    /// Encrypted hash and size of every file this index refers to, current or history. If they
    /// give several sizes for one hash, at most one is right. The smallest is used: with one
    /// that is too large, no device would seem to have room for it.
    pub fn wanted(&self) -> BTreeMap<Hash, u64> {
        let mut out = BTreeMap::new();
        for rec in self.records.values() {
            let heads = rec.heads.iter().filter_map(|h| match &h.body {
                Body::File(f) => Some(f),
                _ => None,
            });
            for f in heads.chain(rec.past.iter().map(|p| &p.body)) {
                out.entry(f.hash).and_modify(|n: &mut u64| *n = (*n).min(f.sealed())).or_insert(f.sealed());
            }
        }
        out
    }

    /// Drops history older than the pool keeps. Returns true if anything went.
    pub fn prune(&mut self, keep: Keep, now: u64) -> bool {
        let mut changed = false;
        for rec in self.records.values_mut() {
            let before = rec.past.len();
            rec.past.retain(|p| p.kept(keep, now));
            if rec.past.len() != before {
                rec.past.shrink_to_fit();
                changed = true;
            }
        }
        changed
    }
}

pub const ROOT: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub ino: u64,
    pub parent: u64,
    /// The path shown to the user, which for a conflict copy is its conflict name.
    pub path: String,
    pub mtime: u64,
    pub kind: Kind,
}

impl Node {
    /// The last component of `path`, or `""` for the root.
    pub fn name(&self) -> &str {
        self.path.rsplit_once('/').map_or(self.path.as_str(), |(_, name)| name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Dir(BTreeMap<String, u64>),
    File(FileBody),
}

/// The merged directory tree everybody sees.
#[derive(Debug, Clone)]
pub struct Tree {
    pub nodes: HashMap<u64, Node>,
    /// Shown files whose contents no online member can serve right now.
    pub unavailable: usize,
    /// Conflict copies by shown path: the record path and the plaintext hash.
    pub conflicts: HashMap<String, (String, [u8; 32])>,
}

/// Inode number. Depends only on the shown path, so an open file keeps its id when
/// its content changes.
pub fn ino(kind: &str, path: &str) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(kind.as_bytes());
    h.update(path.as_bytes());
    // Avoid the reserved low ids (0 starts a listing, 1 is the root).
    u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8 bytes")).max(16)
}

/// One candidate for a path: a file body and the mtime it was written with.
#[derive(Clone, Copy)]
struct Version<'a> {
    body: &'a FileBody,
    mtime: u64,
}

/// Preference order: available first, then newest, then by content so the choice is total.
fn version_key<'a>(v: &Version<'a>, missing: &HashSet<Hash>) -> (bool, Reverse<u64>, &'a FileBody) {
    (missing.contains(&v.body.hash), Reverse(v.mtime), v.body)
}

/// `name (conflict 1a2b3c4d).ext`, using the first 8 hex digits of the plaintext hash.
/// Where that would be longer than names may be, the name is cut short and the digits
/// also depend on the full path, as they do on `attempt` when a name is taken.
pub fn conflict_name(path: &str, plain: &[u8; 32], attempt: u32) -> String {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    let (stem, ext) = match name.rsplit_once('.') {
        // What follows the last dot of a very long name need not be an extension.
        Some((s, x)) if !s.is_empty() && x.len() <= 32 => (s, format!(".{x}")),
        Some((s, x)) if !s.is_empty() && name.len() + 20 <= 255 => (s, format!(".{x}")),
        _ => (name, String::new()),
    };
    let mark = |id: &[u8]| format!(" (conflict {}){ext}", data_encoding::HEXLOWER.encode(&id[..4]));
    let under = |dir: &str, file: String| if dir.is_empty() { file } else { format!("{dir}/{file}") };
    let full = under(dir, format!("{stem}{}", mark(plain)));
    if attempt == 0 && path_ok(&full) {
        return full;
    }
    let mut h = blake3::Hasher::new();
    h.update(plain).update(&attempt.to_le_bytes()).update(path.as_bytes());
    let mark = mark(h.finalize().as_bytes());
    // Leave out folders only where not even a few letters of the name would fit.
    let dir = if dir.len() + 1 + 16 + mark.len() > 1024 { "" } else { dir };
    let room = (255 - mark.len()).min(1024 - dir.len() - 1 - mark.len());
    under(dir, format!("{}{mark}", &stem[..stem.floor_char_boundary(room)]))
}

impl Tree {
    pub fn empty() -> Self {
        let root = Node {
            ino: ROOT,
            parent: ROOT,
            path: String::new(),
            mtime: 1,
            kind: Kind::Dir(BTreeMap::new()),
        };
        Self {
            nodes: HashMap::from([(ROOT, root)]),
            unavailable: 0,
            conflicts: HashMap::new(),
        }
    }

    /// Builds the tree from the records. The result depends only on the records and
    /// `missing`, not on the order they come in.
    pub fn build<'a>(
        records: impl IntoIterator<Item = (&'a String, &'a Record)>,
        missing: &HashSet<Hash>,
        prev: &Tree,
        now: u64,
    ) -> Self {
        let mut files: BTreeMap<&'a str, Vec<Version<'a>>> = BTreeMap::new();
        let mut folders: BTreeSet<&'a str> = BTreeSet::new();
        // Live paths have a file or folder head. Every ancestor of one is a folder.
        let mut live: HashSet<&'a str> = HashSet::new();
        for (path, rec) in records {
            let path: &'a str = path.as_str();
            if !path_ok(path) {
                continue;
            }
            for h in &rec.heads {
                match &h.body {
                    Body::File(f) => {
                        files.entry(path).or_default().push(Version {
                            body: f,
                            mtime: h.mtime,
                        });
                        live.insert(path);
                    }
                    Body::Dir => {
                        folders.insert(path);
                        live.insert(path);
                    }
                    Body::Deleted => {}
                }
            }
        }
        let mut below: HashSet<&'a str> = HashSet::new();
        for p in live.iter().copied() {
            for (i, _) in p.match_indices('/') {
                below.insert(&p[..i]);
            }
        }

        let mut tree = Self::empty();
        let mut conflicts: Vec<(&'a str, Version<'a>)> = Vec::new();
        // Plain names first, so a conflict name can never displace a real file.
        for (path, mut versions) in files {
            versions.sort_by(|a, b| version_key(a, missing).cmp(&version_key(b, missing)));
            // Versions with the same content count as one.
            let mut seen = HashSet::new();
            versions.retain(|v| seen.insert(v.body.plain));
            let mut versions = versions.into_iter();
            // A file gives way to a folder with something live below it.
            if !below.contains(path)
                && let Some(v) = versions.next()
            {
                tree.place(path, Some((v.body, v.mtime)));
            }
            conflicts.extend(versions.map(|v| (path, v)));
        }
        let dirs: BTreeSet<&'a str> = below.into_iter().chain(folders).collect();
        for dir in dirs {
            // Refused where a file already holds the name.
            tree.place(dir, None);
        }
        for (path, v) in conflicts {
            // A file of that name may exist. This version must still be shown somewhere.
            for attempt in 0..100 {
                let name = conflict_name(path, &v.body.plain, attempt);
                if tree.place(&name, Some((v.body, v.mtime))) {
                    tree.conflicts
                        .insert(name, (path.to_string(), v.body.plain));
                    break;
                }
            }
        }

        // A directory's mtime moves exactly when its children change: whoever
        // caches a listing can tell by it when to drop it.
        for (id, node) in tree.nodes.iter_mut() {
            if let Kind::Dir(children) = &node.kind {
                node.mtime = match prev.nodes.get(id) {
                    Some(Node {
                        mtime,
                        kind: Kind::Dir(old),
                        ..
                    }) if old == children => *mtime,
                    Some(p) => now.max(p.mtime.saturating_add(1)),
                    None => now,
                };
            }
        }
        tree.unavailable = tree
            .nodes
            .values()
            .filter(|n| matches!(&n.kind, Kind::File(f) if missing.contains(&f.hash)))
            .count();
        tree
    }

    /// Puts a file (`Some`) or a folder (`None`) at `path`, creating folders on the way.
    /// Returns false if a name is taken by something of the other kind.
    fn place(&mut self, path: &str, leaf: Option<(&FileBody, u64)>) -> bool {
        if !path_ok(path) {
            return false;
        }
        let mut parent = ROOT;
        let cuts: Vec<usize> = path
            .match_indices('/')
            .map(|(i, _)| i)
            .chain([path.len()])
            .collect();
        let mut start = 0;
        for (k, &end) in cuts.iter().enumerate() {
            let last = k + 1 == cuts.len();
            let name = &path[start..end];
            let existing = match self.nodes.get(&parent) {
                Some(Node {
                    kind: Kind::Dir(children),
                    ..
                }) => children.get(name).copied(),
                _ => return false,
            };
            match existing {
                Some(child) => {
                    let is_dir = matches!(
                        self.nodes.get(&child),
                        Some(Node {
                            kind: Kind::Dir(_),
                            ..
                        })
                    );
                    if !is_dir || (last && leaf.is_some()) {
                        return false;
                    }
                    parent = child;
                }
                None => {
                    let (id, kind, mtime) = match (last, leaf) {
                        (true, Some((f, mtime))) => (ino("f", path), Kind::File(f.clone()), mtime),
                        _ => (ino("d", &path[..end]), Kind::Dir(BTreeMap::new()), 0),
                    };
                    if let Some(Node {
                        kind: Kind::Dir(children),
                        ..
                    }) = self.nodes.get_mut(&parent)
                    {
                        children.insert(name.to_string(), id);
                    }
                    self.nodes.entry(id).or_insert(Node {
                        ino: id,
                        parent,
                        path: path[..end].to_string(),
                        mtime,
                        kind,
                    });
                    parent = id;
                }
            }
            start = end + 1;
        }
        true
    }

    /// Finds a node by path. `""` is the root.
    pub fn find(&self, path: &str) -> Option<&Node> {
        let mut cur = self.nodes.get(&ROOT)?;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let Kind::Dir(children) = &cur.kind else {
                return None;
            };
            cur = self.nodes.get(children.get(part)?)?;
        }
        Some(cur)
    }

    // The next three patch the tree right after a change made here. The next rebuild
    // comes to the same result from the index.

    pub fn put_dir(&mut self, path: &str, now: u64) {
        if self.find(path).is_none() {
            self.place(path, None);
            // The new folder itself too, or it would be from 1970.
            self.touch_above(&format!("{path}/"), now);
        }
    }

    pub fn put_file(&mut self, path: &str, body: FileBody, mtime: u64, now: u64) {
        let id = self.find(path).filter(|n| matches!(n.kind, Kind::File(_))).map(|n| n.ino);
        if let Some(node) = id.and_then(|id| self.nodes.get_mut(&id)) {
            (node.mtime, node.kind) = (mtime, Kind::File(body));
        } else {
            self.place(path, Some((&body, mtime)));
            self.touch_above(path, now);
        }
    }

    pub fn remove(&mut self, path: &str, now: u64) {
        let Some((id, parent, name)) = self.find(path).filter(|n| n.ino != ROOT).map(|n| (n.ino, n.parent, n.name().to_string()))
        else {
            return;
        };
        let mut todo = vec![id];
        while let Some(node) = todo.pop().and_then(|id| self.nodes.remove(&id)) {
            if let Kind::Dir(children) = node.kind {
                todo.extend(children.into_values());
            }
            self.conflicts.remove(&node.path);
        }
        if let Some(Node { kind: Kind::Dir(children), .. }) = self.nodes.get_mut(&parent) {
            children.remove(&name);
        }
        self.touch_above(path, now);
    }

    fn touch_above(&mut self, path: &str, now: u64) {
        let mut path = path;
        loop {
            path = path.rsplit_once('/').map_or("", |(dir, _)| dir);
            let id = self.find(path).map(|n| n.ino);
            if let Some(n) = id.and_then(|id| self.nodes.get_mut(&id)) {
                n.mtime = now.max(n.mtime.saturating_add(1));
            }
            if path.is_empty() {
                return;
            }
        }
    }

    /// Everything at or below `path`.
    pub(crate) fn under(&self, path: &str) -> Vec<&Node> {
        let mut out = Vec::new();
        let mut todo: Vec<&Node> = self.find(path).into_iter().collect();
        while let Some(node) = todo.pop() {
            if let Kind::Dir(children) = &node.kind {
                todo.extend(children.values().filter_map(|id| self.nodes.get(id)));
            }
            out.push(node);
        }
        out
    }

    /// Files at or below `path`: shown path, contents and time.
    pub fn files_under(&self, path: &str) -> Vec<(String, &FileBody, u64)> {
        self.under(path)
            .into_iter()
            .filter_map(|n| match &n.kind {
                Kind::File(f) => Some((n.path.clone(), f, n.mtime)),
                Kind::Dir(_) => None,
            })
            .collect()
    }

    /// Folders at or below `path`, parents first, without the root.
    pub fn dirs_under(&self, path: &str) -> Vec<String> {
        let dirs = self.under(path).into_iter().filter(|n| n.ino != ROOT && matches!(n.kind, Kind::Dir(_)));
        let mut out: Vec<String> = dirs.map(|n| n.path.clone()).collect();
        out.sort();
        out
    }

    pub fn file_count(&self) -> usize {
        self.nodes
            .values()
            .filter(|n| matches!(n.kind, Kind::File(_)))
            .count()
    }
}

#[cfg(test)]
mod model;

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    use std::time::{Duration, Instant};

    fn id(n: u8) -> EndpointId {
        SecretKey::from_bytes(&[n; 32]).public()
    }

    fn plain(s: &str) -> [u8; 32] {
        *blake3::hash(s.as_bytes()).as_bytes()
    }

    fn hex8(s: &str) -> String {
        plain(s)[..4].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A file whose content is `s`.
    fn fbody(s: &str) -> Body {
        Body::File(FileBody {
            hash: Hash::new(s),
            blob_size: s.len() as u64,
            key: [9; 32],
            plain: plain(s),
            exec: false,
        })
    }

    fn fbody_exec(s: &str, exec: bool) -> Body {
        match fbody(s) {
            Body::File(f) => Body::File(FileBody { exec, ..f }),
            other => other,
        }
    }

    fn build(index: &Index, missing: &HashSet<Hash>, prev: &Tree, now: u64) -> Tree {
        Tree::build(index.records.iter(), missing, prev, now)
    }

    fn none() -> HashSet<Hash> {
        HashSet::new()
    }

    fn offline(files: &[&str]) -> HashSet<Hash> {
        files.iter().copied().map(Hash::new).collect()
    }

    fn paths(t: &Tree) -> Vec<String> {
        let mut v: Vec<String> = t
            .nodes
            .values()
            .filter(|n| matches!(n.kind, Kind::File(_)))
            .map(|n| n.path.clone())
            .collect();
        v.sort();
        v
    }

    fn merge_all(dst: &mut Index, src: &Index) {
        for (p, r) in &src.records {
            dst.merge(p, r);
        }
    }

    fn join(a: &Record, b: &Record) -> Record {
        let mut r = a.clone();
        absorb(&mut r, b.clone());
        r
    }

    fn assert_antichain(rec: &Record) {
        for x in &rec.heads {
            for y in &rec.heads {
                assert!(!covers(&x.vv, &y.vv), "a head is covered by another");
            }
        }
    }

    /// Merges and checks that no head is dropped unless another head covers it.
    fn checked_merge(dst: &mut Index, src: &Index) -> bool {
        let mut changed = false;
        for (path, rec) in &src.records {
            let before = dst.records.get(path).cloned().unwrap_or_default();
            changed |= dst.merge(path, rec);
            let after = dst.records.get(path).cloned().unwrap_or_default();
            assert_antichain(&after);
            for h in before.heads.iter().chain(&rec.heads) {
                assert!(
                    after.heads.iter().any(|a| a == h || covers(&a.vv, &h.vv)),
                    "head lost without a covering head: {path}"
                );
            }
        }
        changed
    }

    /// Writes and checks that every file head the write replaced is kept in history.
    fn checked_write(
        idx: &mut Index,
        me: EndpointId,
        path: &str,
        body: Body,
        mtime: u64,
        now: u64,
    ) {
        let before = idx
            .records
            .get(path)
            .map(|r| r.heads.clone())
            .unwrap_or_default();
        idx.write(path, me, body.clone(), mtime, now);
        let rec = &idx.records[path];
        let new_plain = match &body {
            Body::File(f) => Some(f.plain),
            _ => None,
        };
        for h in &before {
            if let Body::File(f) = &h.body
                && new_plain != Some(f.plain)
            {
                assert!(
                    rec.past
                        .iter()
                        .any(|p| p.body.plain == f.plain && p.replaced == now),
                    "replaced file not in history"
                );
            }
        }
    }

    fn random_record(rng: &mut StdRng) -> Record {
        let mut rec = Record::default();
        for _ in 0..rng.random_range(0..4) {
            let mut vv = Vv::new();
            for k in 0..3u64 {
                if rng.random_bool(0.6) {
                    vv.insert(k, rng.random_range(1..4));
                }
            }
            let body = match rng.random_range(0..3) {
                0 => fbody_exec(
                    ["x", "y", "z"][rng.random_range(0..3)],
                    rng.random_bool(0.5),
                ),
                1 => Body::Dir,
                _ => Body::Deleted,
            };
            rec.heads.push(Head {
                vv,
                mtime: rng.random_range(0..5),
                time: rng.random_range(0..5),
                author: id(rng.random_range(1..4)),
                body,
            });
        }
        for _ in 0..rng.random_range(0..4) {
            if let Body::File(body) = fbody(["x", "y", "z", "w"][rng.random_range(0..4)]) {
                rec.past.push(Past {
                    body,
                    mtime: rng.random_range(0..5),
                    author: id(rng.random_range(1..4)),
                    replaced: rng.random_range(0..6),
                    by: id(rng.random_range(1..4)),
                });
            }
        }
        canon(&mut rec);
        rec
    }

    #[test]
    fn links_cannot_lead_out_of_the_pool() {
        for (path, target) in [("a", "b"), ("a", "b/c"), ("a", "./b"), ("a", "."), ("d/a", "../b"), ("d/e/a", "../../b/"), ("d/a", ".."), ("a", "..b")] {
            assert!(link_stays(path, target), "{path} -> {target}");
        }
        let long = "x".repeat(LINK_MAX as usize + 1);
        for (path, target) in [("a", ""), ("a", "/etc/passwd"), ("a", ".."), ("d/a", "../../b"), ("d/a", ".././../b"),
            // `link` may lead to the top, and then this leads above it.
            ("a", "d/link/../../b"), ("d/a", "../e/../b"), ("a", "b\0c"), ("a", &long)] {
            assert!(!link_stays(path, target), "{path} -> {target}");
        }
    }

    #[test]
    fn merges_dedups_and_keeps_conflicts() {
        let (mut x, mut y) = (Index::default(), Index::default());
        x.write("a/x.txt", id(1), fbody("old"), 1, 1);
        y.write("a/x.txt", id(2), fbody("new"), 2, 2);
        x.write("b", id(1), fbody("b"), 1, 1);
        let mut a = x.clone();
        merge_all(&mut a, &y);
        let t = build(&a, &none(), &Tree::empty(), 10);
        let old = format!("a/x (conflict {}).txt", hex8("old"));
        assert_eq!(paths(&t), vec![old.clone(), "a/x.txt".into(), "b".into()]);
        assert_eq!(t.conflicts[&old], ("a/x.txt".to_string(), plain("old")));
        // Order of arrival is irrelevant.
        let mut b = y.clone();
        merge_all(&mut b, &x);
        assert_eq!(a.encode(16), b.encode(16));
        assert_eq!(t.nodes, build(&b, &none(), &Tree::empty(), 10).nodes);
    }

    #[test]
    fn file_vs_directory_loses_nothing() {
        let mut idx = Index::default();
        idx.write("a", id(1), fbody("file"), 9, 1);
        idx.write("a/b", id(1), fbody("child"), 1, 1);
        let t = build(&idx, &none(), &Tree::empty(), 1);
        let shown = format!("a (conflict {})", hex8("file"));
        assert_eq!(paths(&t), vec![shown, "a/b".to_string()]);
        assert!(matches!(t.find("a").unwrap().kind, Kind::Dir(_)));
    }

    #[test]
    fn unavailable_file_stays_listed() {
        let mut idx = Index::default();
        idx.write("a/x.txt", id(1), fbody("kept"), 1, 1);
        idx.write("b.txt", id(1), fbody("gone"), 1, 1);
        let t = build(&idx, &offline(&["gone"]), &Tree::empty(), 10);
        assert_eq!(paths(&t), vec!["a/x.txt".to_string(), "b.txt".to_string()]);
        assert_eq!(t.unavailable, 1);
        assert_eq!(build(&idx, &none(), &Tree::empty(), 10).unavailable, 0);
    }

    #[test]
    fn available_older_beats_unavailable_newer() {
        let (mut x, mut y) = (Index::default(), Index::default());
        x.write("x.txt", id(1), fbody("readable"), 1, 1);
        y.write("x.txt", id(2), fbody("offline"), 9, 1);
        merge_all(&mut x, &y);
        let t = build(&x, &offline(&["offline"]), &Tree::empty(), 10);
        let conflict = format!("x (conflict {}).txt", hex8("offline"));
        assert_eq!(paths(&t), vec![conflict, "x.txt".to_string()]);
        let plain_node = t.find("x.txt").unwrap();
        assert!(matches!(&plain_node.kind, Kind::File(f) if f.hash == Hash::new("readable")));
        assert_eq!(t.unavailable, 1);
    }

    #[test]
    fn availability_flip_keeps_inode_numbers() {
        let mut idx = Index::default();
        idx.write("a/x.txt", id(1), fbody("kept"), 1, 1);
        idx.write("b.txt", id(1), fbody("flaky"), 1, 1);
        let up = build(&idx, &none(), &Tree::empty(), 10);
        let down = build(&idx, &offline(&["flaky"]), &Tree::empty(), 10);
        let ids = |t: &Tree| t.nodes.keys().copied().collect::<HashSet<_>>();
        assert_eq!(ids(&up), ids(&down));
        assert_eq!((up.unavailable, down.unavailable), (0, 1));
    }

    #[test]
    fn availability_does_not_move_dir_mtime() {
        let mut idx = Index::default();
        idx.write("d/a", id(1), fbody("a"), 1, 1);
        let t1 = build(&idx, &none(), &Tree::empty(), 100);
        let t2 = build(&idx, &offline(&["a"]), &t1, 200);
        assert_eq!(
            t1.nodes[&ino("d", "d")].mtime,
            t2.nodes[&ino("d", "d")].mtime
        );
    }

    #[test]
    fn dir_mtime_changes_only_with_children() {
        let mut idx = Index::default();
        idx.write("d/a", id(1), fbody("a"), 1, 1);
        let t1 = build(&idx, &none(), &Tree::empty(), 100);
        let t2 = build(&idx, &none(), &t1, 200);
        assert_eq!(
            t1.nodes[&ino("d", "d")].mtime,
            t2.nodes[&ino("d", "d")].mtime
        );
        idx.write("d/b", id(1), fbody("b"), 1, 1);
        let t3 = build(&idx, &none(), &t2, 200);
        assert_eq!(t3.nodes[&ino("d", "d")].mtime, 200);
    }

    #[test]
    fn dir_mtime_saturates_instead_of_overflowing() {
        let mut idx = Index::default();
        idx.write("d/a", id(1), fbody("a"), 1, 1);
        let mut prev = build(&idx, &none(), &Tree::empty(), 1);
        prev.nodes.get_mut(&ino("d", "d")).unwrap().mtime = u64::MAX;
        // Children changed, so the mtime must move, but must not wrap around.
        idx.write("d/b", id(1), fbody("b"), 1, 2);
        let t = build(&idx, &none(), &prev, 5);
        assert_eq!(t.nodes[&ino("d", "d")].mtime, u64::MAX);
    }

    #[test]
    fn hostile_paths_are_dropped() {
        for p in ["", "/etc/x", "../x", "a/../b", "a//b", "a/", "x\0y", "."] {
            assert!(!path_ok(p), "{p:?}");
            let mut idx = Index::default();
            idx.write(p, id(1), fbody("x"), 1, 1);
            assert!(idx.records.is_empty(), "{p:?}");
        }
        assert!(path_ok("ünï/côdé file.txt"));
    }

    #[test]
    fn counting_versions_anew_stays_within_the_limits() {
        // Two deletions that together claim to have seen all of 480 other versions.
        let seen = |names: std::ops::Range<u64>| Head { vv: names.map(|n| (n, 2000)).collect(), mtime: 1, time: 1, author: id(1), body: Body::Deleted };
        let mut heads = vec![seen(1..9), seen(9..18)];
        for i in 0..480u64 {
            let vv = (1..18).map(|n| (n, match n { 1 => i + 1, 2 => 1000 - i, _ => 1 })).collect();
            heads.push(Head { vv, mtime: 1, time: 1, author: id(1), body: fbody(&i.to_string()) });
        }
        let mut i = Index::default();
        assert!(i.joined("f", &Record { heads: heads.clone(), past: vec![] }).unwrap().is_some());
        i.merge("f", &Record { heads: heads.clone(), past: vec![] });
        i.write_over("f", None, id(2), fbody("new"), 1, 2);
        let rec = &i.records["f"];
        fits(rec).unwrap();
        for body in heads.iter().map(|h| &h.body).filter(|b| **b != Body::Deleted).chain([&fbody("new")]) {
            assert!(rec.heads.iter().any(|h| h.body == *body) || rec.past.iter().any(|p| Body::File(p.body.clone()) == *body));
        }
        // A full list does not have what it cannot take.
        let head = |n: u64| Head { vv: Vv::from([(n, 1)]), mtime: 1, time: 1, author: id(1), body: fbody(&n.to_string()) };
        let mut full = Index::default();
        full.merge("f", &Record { heads: (1..=HEADS_MAX as u64).map(head).collect(), past: vec![] });
        assert!(full.knows("f", &Record { heads: vec![head(1)], past: vec![] }));
        assert!(!full.knows("f", &Record { heads: vec![head(9999)], past: vec![] }));
    }

    #[test]
    fn write_replaces_heads_and_keeps_history() {
        let mut idx = Index::default();
        idx.write("f", id(1), fbody("one"), 1, 5);
        idx.write("f", id(1), fbody("two"), 2, 6);
        let rec = &idx.records["f"];
        assert_eq!(rec.heads.len(), 1);
        assert_eq!(rec.heads[0].vv, Vv::from([(short(&id(1)), 2)]));
        assert_eq!(rec.past.len(), 1);
        assert_eq!(rec.past[0].body.plain, plain("one"));
        assert_eq!((rec.past[0].replaced, rec.past[0].by), (6, id(1)));
    }

    #[test]
    fn identical_writes_are_noops() {
        let mut idx = Index::default();
        idx.write("f", id(1), fbody("same"), 1, 1);
        let before = idx.clone();
        idx.write("f", id(2), fbody("same"), 99, 2);
        assert_eq!(idx, before, "same content, other mtime and author");
        idx.write("d", id(1), Body::Dir, 1, 1);
        let dirs = idx.clone();
        idx.write("d", id(2), Body::Dir, 2, 2);
        assert_eq!(idx, dirs);
        idx.write("gone", id(1), Body::Deleted, 1, 1);
        let deleted = idx.clone();
        idx.write("gone", id(2), Body::Deleted, 2, 2);
        assert_eq!(idx, deleted);
    }

    #[test]
    fn same_content_with_new_flags_is_not_history() {
        let mut idx = Index::default();
        idx.write("f", id(1), fbody_exec("same", false), 1, 1);
        idx.write("f", id(1), fbody_exec("same", true), 1, 2);
        let rec = &idx.records["f"];
        assert_eq!(rec.heads.len(), 1);
        assert!(rec.past.is_empty());
    }

    #[test]
    fn delete_vs_edit_edit_wins_when_unseen() {
        let mut base = Index::default();
        base.write("f", id(1), fbody("v0"), 1, 1);
        let (mut edit, mut delete) = (base.clone(), base.clone());
        edit.write("f", id(1), fbody("v1"), 2, 2);
        delete.write("f", id(2), Body::Deleted, 3, 3);
        let mut both = edit.clone();
        merge_all(&mut both, &delete);
        assert_eq!(both.records["f"].heads.len(), 2);
        let t = build(&both, &none(), &Tree::empty(), 9);
        assert_eq!(paths(&t), vec!["f".to_string()]);
        // Once the delete has seen the edit, it covers it.
        let mut seen = delete.clone();
        merge_all(&mut seen, &edit);
        seen.write("f", id(2), Body::Deleted, 4, 4);
        merge_all(&mut both, &seen);
        assert!(paths(&build(&both, &none(), &Tree::empty(), 9)).is_empty());
    }

    #[test]
    fn conflicting_deletes_converge() {
        let mut base = Index::default();
        base.write("f", id(1), fbody("v0"), 1, 1);
        let (mut a, mut b) = (base.clone(), base.clone());
        a.write("f", id(1), Body::Deleted, 2, 2);
        b.write("f", id(2), Body::Deleted, 3, 3);
        let mut ab = a.clone();
        merge_all(&mut ab, &b);
        let mut ba = b.clone();
        merge_all(&mut ba, &a);
        assert_eq!(ab.records["f"].heads.len(), 2);
        assert_eq!(ab.encode(16), ba.encode(16));
        assert!(paths(&build(&ab, &none(), &Tree::empty(), 9)).is_empty());
        let again = ab.clone();
        merge_all(&mut ab, &a);
        assert_eq!(ab, again, "idempotent");
    }



    /// What another device makes of an index it is sent. An older puddle reads only the first part.
    fn received(from: &Index, older: bool) -> Index {
        let mut out = Index::default();
        for part in from.encode(from.buckets()).into_iter().flatten() {
            for (path, rec) in Index::decode(&part).unwrap() {
                out.merge(&path, &rec);
            }
        }
        if older {
            for part in from.encode_older().into_iter().flatten().flatten() {
                for (path, past) in Index::decode_older(&part).unwrap() {
                    out.merge_past(&path, past);
                }
            }
        }
        out
    }

    #[test]
    fn long_history_is_complete_and_order_free() {
        let (mut x, mut y) = (Index::default(), Index::default());
        // Some are replaced at the same moment, and they span several days.
        for i in 0..400u64 {
            x.write("p", id(1), fbody(&format!("x{i}")), i, i / 3 * DAY_MS / 20);
            y.write("p", id(2), fbody(&format!("y{i}")), i, i / 3 * DAY_MS / 20);
        }
        y.write("short", id(2), fbody("one"), 1, 1);
        assert_eq!(x.records["p"].past.len(), 399);
        let (mut xy, mut yx) = (x.clone(), y.clone());
        merge_all(&mut xy, &received(&y, true));
        merge_all(&mut yx, &received(&x, true));
        assert_eq!(xy, yx);
        assert_eq!(xy.records["p"].past.len(), 798);
        assert_eq!((xy.encode(16), xy.encode_older()), (yx.encode(16), yx.encode_older()));
        assert_eq!(received(&xy, true), xy);
        // Again, or in another order, changes nothing.
        for part in x.encode_older().unwrap().into_iter().rev().flatten() {
            for (path, past) in Index::decode_older(&part).unwrap() {
                assert!(!xy.merge_past(&path, past));
            }
        }
        assert!(!xy.merge_past("unknown", x.records["p"].past.clone()));
        assert!(Index::default().encode_older().is_none());
    }

    #[test]
    fn an_older_puddle_gets_the_newest_versions_and_takes_none_away() {
        let mut new = Index::default();
        for i in 0..100u64 {
            new.write("p", id(1), fbody(&format!("v{i}")), i, i + 1);
        }
        let mut old = received(&new, false);
        assert_eq!(old.records["p"].past, new.records["p"].past[..PAST_MAX]);
        // It edits the file, forgets what is over its limit and sends that back.
        old.write("p", id(2), fbody("theirs"), 200, 200);
        old.records.get_mut("p").unwrap().past.truncate(PAST_MAX);
        merge_all(&mut new, &received(&old, false));
        assert_eq!(new.records["p"].heads, old.records["p"].heads);
        assert_eq!(new.records["p"].past.len(), 100);
        assert_eq!(new.records["p"].past[..PAST_MAX], old.records["p"].past);
    }

    #[test]
    fn a_save_resends_little_of_a_long_history() {
        let mut idx = Index::default();
        for i in 0..5_000u64 {
            idx.write("p", id(1), fbody(&format!("v{i}")), i, i * DAY_MS / 100);
        }
        let before = idx.encode_older().unwrap();
        idx.write("p", id(1), fbody("last"), 1, 50 * DAY_MS);
        let after = idx.encode_older().unwrap();
        assert_eq!(before.iter().zip(&after).filter(|(a, b)| a != b).count(), 1);
    }

    #[test]
    fn hostile_history_is_rejected() {
        let mut idx = Index::default();
        idx.write("p", id(1), fbody("a"), 1, 1);
        idx.write("p", id(1), fbody("b"), 2, 2);
        let past = idx.records["p"].past.clone();
        let encode = |path: &str, past: &[Past]| postcard::to_stdvec(&[(path, past)][..]).unwrap();
        assert!(Index::decode_older(&encode("p", &past)).is_ok());
        for bad in ["", "../x", "/x", "a//b", "\0tag/"] {
            assert!(Index::decode_older(&encode(bad, &past)).is_err(), "{bad:?}");
        }
        let mut huge = past.clone();
        huge[0].body.blob_size = SIZE_MAX + 1;
        assert!(Index::decode_older(&encode("p", &huge)).is_err());
        let good = encode("p", &past);
        assert!(Index::decode_older(&[&good[..], &[0]].concat()).is_err());
        for end in 0..good.len() {
            assert!(Index::decode_older(&good[..end]).is_err());
        }
    }

    #[test]
    fn versions_of_a_file_still_being_written_replace_each_other() {
        let plain = |s: &str| match fbody(s) {
            Body::File(f) => f.plain,
            _ => unreachable!(),
        };
        let names = |i: &Index| i.records["f"].past.iter().map(|p| p.body.plain).collect::<Vec<_>>();
        let mut a = Index::default();
        a.write_over("f", None, id(1), fbody("good"), 1, 1);
        a.write_over("f", Some(plain("good")), id(1), fbody("part 1"), 2, 2);
        let mut b = a.clone();
        a.write_over_interim("f", plain("part 1"), id(1), fbody("part 2"), 3, 3);
        a.write_over_interim("f", plain("part 2"), id(1), fbody("done"), 4, 4);
        assert_eq!(names(&a), [plain("good")]);
        // A device that had the first part only ends up with the same.
        merge_all(&mut b, &a);
        assert_eq!(a, b);
        // An edit made on top of a part keeps that part, on both.
        let mut c = Index::default();
        c.write_over("f", None, id(1), fbody("part"), 1, 1);
        let mut d = c.clone();
        d.write_over("f", Some(plain("part")), id(2), fbody("theirs"), 2, 2);
        c.write_over_interim("f", plain("part"), id(1), fbody("mine"), 2, 2);
        merge_all(&mut c, &d);
        merge_all(&mut d, &c);
        assert_eq!(c, d);
        assert_eq!(c.records["f"].heads.len(), 2);
        assert_eq!(names(&c), [plain("part")]);
        // The same contents from somebody else are a version of their own.
        let mut e = Index::default();
        e.write_over("f", None, id(2), fbody("same"), 1, 1);
        e.write_over_interim("f", plain("same"), id(1), fbody("next"), 2, 2);
        assert_eq!(names(&e), [plain("same")]);
    }

    #[test]
    fn record_merge_is_commutative_associative_idempotent() {
        let mut rng = StdRng::seed_from_u64(7);
        for _ in 0..500 {
            let (a, b, c) = (
                random_record(&mut rng),
                random_record(&mut rng),
                random_record(&mut rng),
            );
            assert_eq!(join(&a, &b), join(&b, &a));
            assert_eq!(join(&join(&a, &b), &c), join(&a, &join(&b, &c)));
            assert_eq!(join(&a, &a), a);
            assert_eq!(join(&Record::default(), &a), a);
            assert_antichain(&join(&join(&a, &b), &c));
        }
    }

    #[test]
    fn decode_rejects_hostile_buckets() {
        let encode = |items: &[(String, Record)]| postcard::to_stdvec(items).unwrap();
        let head = |n: u64| Head {
            vv: Vv::from([(n, 1)]),
            mtime: 1,
            time: 1,
            author: id(1),
            body: fbody("x"),
        };
        let one = |rec: Record| encode(&[("p".to_string(), rec)]);
        let good = Record {
            heads: vec![head(1)],
            past: vec![],
        };
        assert!(Index::decode(&one(good.clone())).is_ok());

        let too_many_heads = Record {
            heads: (0..HEADS_MAX as u64 + 1).map(head).collect(),
            past: vec![],
        };
        // A record over the limits does not take the others in its bucket with it.
        let only_good = |bad: Record| {
            let items = [("bad".to_string(), bad), ("good".to_string(), good.clone())];
            assert_eq!(Index::decode(&encode(&items)).unwrap(), items[1..]);
        };
        only_good(too_many_heads);
        let no_heads = Record {
            heads: vec![],
            past: vec![],
        };
        assert!(Index::decode(&one(no_heads)).is_err());
        let wide_vv = Record {
            heads: vec![Head {
                vv: (0..VV_MAX as u64 + 1).map(|k| (k, 1)).collect(),
                ..head(1)
            }],
            past: vec![],
        };
        only_good(wide_vv);
        let slow = Record {
            heads: (0..3).map(|n| Head { vv: (0..VV_MAX as u64).map(|k| (k, 1 + (k + n) % 3)).collect(), ..head(1) }).collect(),
            past: vec![],
        };
        only_good(slow);
        assert!(Index::decode(&encode(&[("p".into(), good.clone()), ("p".into(), good.clone())])).is_err(), "twice");
        let huge = Record {
            heads: vec![Head {
                body: match fbody("x") {
                    Body::File(f) => Body::File(FileBody {
                        blob_size: SIZE_MAX + 1,
                        ..f
                    }),
                    other => other,
                },
                ..head(1)
            }],
            past: vec![],
        };
        assert!(Index::decode(&one(huge)).is_err());
        let past_of = |n: usize| {
            let Body::File(body) = fbody("old") else {
                unreachable!()
            };
            Record {
                heads: vec![head(1)],
                past: vec![
                    Past {
                        body,
                        mtime: 1,
                        author: id(1),
                        replaced: 1,
                        by: id(1)
                    };
                    n
                ],
            }
        };
        assert!(Index::decode(&one(past_of(PAST_MAX + 1))).is_err());
        assert!(Index::decode(&one(past_of(PAST_MAX))).is_ok());
        for bad in ["../x", "", "a//b"] {
            assert!(
                Index::decode(&encode(&[(bad.to_string(), good.clone())])).is_err(),
                "{bad:?}"
            );
        }
        let mut trailing = one(good.clone());
        trailing.push(0);
        assert!(Index::decode(&trailing).is_err());
    }

    fn heads(vvs: impl IntoIterator<Item = Vv>, body: Body) -> Record {
        let head = |vv| Head { vv, mtime: 1, time: 1, author: id(2), body: body.clone() };
        Record { heads: vvs.into_iter().map(head).collect(), past: vec![] }
    }

    fn long(from: u64) -> Vv {
        (from..from + VV_MAX as u64).map(|k| (k, 1)).collect()
    }

    /// Everything an index lists gets through to another device.
    fn all_accepted(i: &Index) {
        let sent: usize = i.parts().iter().flatten().map(|b| Index::decode(b).unwrap().len()).sum();
        assert_eq!(sent, i.records.len());
    }

    #[test]
    fn a_wrong_size_does_not_hide_the_right_one() {
        let Body::File(good) = fbody("good") else { unreachable!() };
        for path in ["a", "z"] {
            let mut i = Index::default();
            i.write("m", id(1), Body::File(good.clone()), 1, 1);
            i.merge(path, &heads([Vv::from([(7, 1)])], Body::File(FileBody { blob_size: 1 << 40, ..good.clone() })));
            assert_eq!(i.wanted()[&good.hash], good.sealed());
        }
    }

    #[test]
    fn a_merge_never_makes_a_record_that_others_refuse() {
        let many = |from: u64| heads((from..from + HEADS_MAX as u64).map(|k| Vv::from([(k, 1)])), fbody("x"));
        for (a, b) in [(many(1), many(5000)), (heads([long(1), long(9_000)], fbody("x")), heads([long(20_000)], fbody("y")))] {
            let mut i = Index::default();
            assert!(i.merge("p", &a));
            assert!(i.joined("p", &b).is_err());
            assert!(!i.merge("p", &b));
            assert_eq!(i.records["p"].heads.len(), a.heads.len(), "what was here stays");
            all_accepted(&i);
            // Another device had the other part first. An edit that replaces one part lets
            // the other in again.
            i.write("p", id(1), fbody("edit"), 2, 2);
            all_accepted(&i);
            let mut j = Index::default();
            j.merge("p", &b);
            if a.heads.len() == HEADS_MAX {
                j.write("p", id(3), fbody("other edit"), 2, 2);
                merge_all(&mut i, &j);
                merge_all(&mut j, &i);
                assert_eq!(i, j);
                assert_eq!(i.records["p"].heads.len(), 2);
            }
        }
    }

    #[test]
    fn an_edit_that_cannot_cover_every_version_keeps_the_rest_as_conflicts() {
        for all in [true, false] {
            let mut i = Index::default();
            i.merge("p", &heads([long(1)], fbody("one")));
            i.merge("p", &heads([long(9_000)], fbody("two")));
            i.merge("p", &heads([Vv::from([(7, 2)])], fbody("short")));
            if all {
                i.write("p", id(1), fbody("edit"), 3, 3);
            } else {
                let Body::File(short) = fbody("short") else { unreachable!() };
                i.write_over("p", Some(short.plain), id(1), fbody("edit"), 3, 3);
            }
            all_accepted(&i);
            let rec = &i.records["p"];
            let has = |s: &str| rec.heads.iter().any(|h| h.body == fbody(s));
            assert!(has("edit") && !has("short") && rec.past.len() == 1, "{all}");
            assert!(has("one") && has("two"), "{all}");
            // A second edit replaces the first one.
            i.write("p", id(1), fbody("again"), 4, 4);
            assert_eq!(i.records["p"].heads.len(), 3);
        }
        // With every place taken, an edit that would leave them all replaces them instead.
        let mut i = Index::default();
        i.merge("p", &heads((1..=HEADS_MAX as u64).map(|k| Vv::from([(k, 1)])), fbody("x")));
        i.write_over("p", None, id(1), fbody("new"), 3, 3);
        all_accepted(&i);
        assert_eq!((i.records["p"].heads.len(), i.records["p"].past.len()), (1, 1));
    }

    #[test]
    fn a_change_at_the_largest_counter_replaces_the_old_version() {
        let me = id(1);
        for over in [false, true] {
            let Body::File(old) = fbody("old") else { unreachable!() };
            let mut mine = Index::default();
            mine.merge("p", &heads([Vv::from([(short(&me), u64::MAX)])], fbody("old")));
            let mut other = mine.clone();
            if over {
                mine.write_over("p", Some(old.plain), me, Body::Deleted, 1, 1);
            } else {
                mine.write("p", me, Body::Deleted, 1, 1);
            }
            merge_all(&mut other, &mine);
            assert_eq!(other.records["p"].heads.len(), 1, "deleted and not deleted at once");
            assert_eq!(other, mine);
        }
    }

    #[test]
    fn an_own_list_over_the_limits_is_read_and_loses_no_file() {
        // As earlier versions could save it: after merging, and after an edit over long vectors.
        let mut i = Index::default();
        let many = (0..HEADS_MAX as u64 + 500).map(|k| Head { vv: Vv::from([(k, 1)]), mtime: 1, time: k, author: id(2), body: fbody(&k.to_string()) });
        i.records.insert("many".into(), Record { heads: many.collect(), past: vec![] });
        i.records.insert("long".into(), heads([(0..VV_MAX as u64 + 5).map(|k| (k, 1)).collect()], fbody("edit")));
        i.write("good", id(1), fbody("good"), 1, 1);
        let bucket = i.encode(1).remove(0).unwrap();
        let mut own = Index::default();
        for (path, rec) in Index::decode_own(&bucket, 77).unwrap() {
            assert!(own.merge(&path, &rec), "{path}");
        }
        all_accepted(&own);
        assert_eq!(own.wanted(), i.wanted());
        assert_eq!(own.records["good"], i.records["good"]);
        let many = &own.records["many"];
        assert_eq!((many.heads.len(), many.past.len()), (HEADS_MAX, 500));
        assert!(many.heads.iter().all(|h| h.time >= 500) && many.past.iter().all(|p| p.replaced == 77), "the newest stay current");
    }

    #[test]
    fn a_deletion_has_room_among_long_vectors() {
        let mut i = Index::default();
        let vv = |from: u64, n: usize| (from..from + n as u64).map(|k| (k, 1)).collect::<Vv>();
        let head = |vv, name: &str| Head { vv, mtime: 1, time: 9, author: id(2), body: fbody(name) };
        let (most, some) = (VV_MAX - 30, VV_TOTAL - 2 * (VV_MAX - 30));
        let full = vec![head(vv(0, most), "a"), head(vv(10_000, most), "b"), head(vv(20_000, some), "c")];
        assert!(i.merge("f", &Record { heads: full, past: vec![] }));
        let Body::File(c) = fbody("c") else { unreachable!() };
        i.write_over("f", Some(c.plain), id(1), Body::Deleted, 1, 1);
        let rec = &i.records["f"];
        assert!(rec.heads.iter().any(|h| h.body == Body::Deleted && h.author == id(1)), "nothing says that it was deleted");
        assert!(!rec.files().any(|f| *f == c));
        assert_eq!(rec.files().count() + rec.past.len(), 3);
        all_accepted(&i);
    }

    #[test]
    fn a_list_takes_more_buckets_when_one_would_be_too_large() {
        let mut i = Index::default();
        for n in 0..300 {
            i.write(&format!("f{n}"), id(1), fbody("x"), 1, 1);
        }
        assert_eq!(i.parts(), i.encode(16));
        let most = i.encode(16).iter().flatten().map(Vec::len).max().unwrap();
        assert_eq!(i.parts_within(most - 1), i.encode(256));
    }

    #[test]
    fn decode_survives_garbage_and_mutations() {
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..2_000 {
            let junk: Vec<u8> = (0..rng.random_range(0..200))
                .map(|_| rng.random())
                .collect();
            let _ = Index::decode(&junk);
        }
        let mut idx = Index::default();
        for i in 0..20 {
            idx.write(&format!("d/f{i}"), id(1), fbody(&format!("c{i}")), i, 1);
        }
        for bucket in idx.encode(4).into_iter().flatten() {
            assert!(Index::decode(&bucket).is_ok());
            for n in 0..bucket.len() {
                let _ = Index::decode(&bucket[..n]);
            }
            for i in 0..bucket.len() {
                let mut b = bucket.clone();
                b[i] ^= 0xff;
                let _ = Index::decode(&b);
            }
        }
    }

    #[test]
    fn buckets_roundtrip() {
        let mut idx = Index::default();
        for i in 0..300u64 {
            let dev = id((i % 3) as u8 + 1);
            idx.write(
                &format!("d{}/f{i}", i % 7),
                dev,
                fbody(&format!("c{i}")),
                i,
                i + 1,
            );
        }
        assert_eq!(idx.buckets(), 16);
        let encoded = idx.encode(16);
        assert_eq!(encoded, idx.encode(16), "deterministic");
        let mut back = Index::default();
        for bytes in encoded.iter().flatten() {
            for (path, rec) in Index::decode(bytes).unwrap() {
                back.merge(&path, &rec);
            }
        }
        assert_eq!(back, idx);
    }

    #[test]
    fn wanted_lists_sealed_sizes_of_heads_and_history() {
        let mut idx = Index::default();
        idx.write("f", id(1), fbody("hello"), 1, 1);
        idx.write("f", id(1), fbody("hi"), 1, 2);
        let w = idx.wanted();
        assert_eq!(w[&Hash::new("hello")], crypto::sealed_size(5));
        assert_eq!(w[&Hash::new("hi")], crypto::sealed_size(2));
        assert_eq!(w.len(), 2);
    }

    #[test]
    fn prune_drops_old_history() {
        let mut idx = Index::default();
        idx.write("f", id(1), fbody("a"), 1, 1);
        idx.write("f", id(1), fbody("b"), 1, 1);
        let (keep, days) = (Keep::default(), 90 * DAY_MS);
        assert!(!idx.prune(Keep::Forever, u64::MAX));
        assert!(!idx.prune(keep, 1 + days));
        assert!(idx.prune(keep, 1 + days + 1));
        assert!(idx.records["f"].past.is_empty());
        assert_eq!(idx.records["f"].heads.len(), 1);
        assert!(!idx.prune(keep, 1 + days + 2));
    }

    #[test]
    fn keep_is_parsed_and_limited() {
        assert_eq!("90".parse(), Ok(Keep::default()));
        assert_eq!("Forever".parse(), Ok(Keep::Forever));
        for bad in ["0", "3651", "-1", "", "90d"] {
            assert!(bad.parse::<Keep>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn snapshots_are_stored_but_not_shown() {
        let mut idx = Index::default();
        idx.write("\0tag/v1", id(1), fbody("manifest"), 1, 1);
        assert!(idx.records.contains_key("\0tag/v1"));
        assert!(paths(&build(&idx, &none(), &Tree::empty(), 2)).is_empty());
        let mut back = Index::default();
        for bytes in idx.encode(16).iter().flatten() {
            for (p, r) in Index::decode(bytes).unwrap() {
                back.merge(&p, &r);
            }
        }
        assert!(back.records.contains_key("\0tag/v1"));
        assert!(!path_ok("\0tag/v1"));
        let empty_tag = vec![("\0tag/".to_string(), Record::default())];
        assert!(Index::decode(&postcard::to_stdvec(&empty_tag).unwrap()).is_err());
    }

    #[test]
    fn folder_head_and_file_below_it_gives_way() {
        let mut idx = Index::default();
        idx.write("a", id(1), Body::Deleted, 1, 1);
        idx.write("a/b", id(1), fbody("x"), 1, 1);
        let t = build(&idx, &none(), &Tree::empty(), 2);
        assert_eq!(paths(&t), vec!["a/b".to_string()]);
        assert!(t.conflicts.is_empty());
    }

    #[test]
    fn file_and_folder_head_at_one_path_prefer_the_file() {
        let (mut x, mut y) = (Index::default(), Index::default());
        x.write("a", id(1), fbody("file"), 1, 1);
        y.write("a", id(2), Body::Dir, 1, 1);
        merge_all(&mut x, &y);
        let t = build(&x, &none(), &Tree::empty(), 2);
        assert!(matches!(t.find("a").unwrap().kind, Kind::File(_)));
        assert_eq!(paths(&t), vec!["a".to_string()]);
    }

    #[test]
    fn find_and_file_count() {
        let mut idx = Index::default();
        idx.write("a/b/c.txt", id(1), fbody("c"), 1, 1);
        idx.write("a/d.txt", id(1), fbody("d"), 1, 1);
        let t = build(&idx, &none(), &Tree::empty(), 2);
        assert_eq!(t.file_count(), 2);
        assert_eq!(t.find("").unwrap().ino, ROOT);
        assert_eq!(t.find("").unwrap().name(), "");
        assert_eq!(t.find("a").unwrap().name(), "a");
        assert_eq!(t.find("a/b/c.txt").unwrap().name(), "c.txt");
        assert!(t.find("a/x").is_none());
        assert!(t.find("a/d.txt/z").is_none());
    }

    #[test]
    fn random_devices_converge() {
        let devs: Vec<SecretKey> = (1..=4u8).map(|i| SecretKey::from_bytes(&[i; 32])).collect();
        let names = ["a", "a/b", "a/c", "b", "c/d/e", "f.txt"];
        let contents = ["one", "two", "three", "four"];
        for seed in 0..40u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut states: Vec<Index> = vec![Index::default(); devs.len()];
            let mut now = 1u64;
            for _ in 0..300 {
                now += 1;
                let d = rng.random_range(0..devs.len());
                if rng.random_bool(0.6) {
                    let path = names[rng.random_range(0..names.len())];
                    let body = match rng.random_range(0..6) {
                        0 => Body::Deleted,
                        1 => Body::Dir,
                        _ => fbody_exec(
                            contents[rng.random_range(0..contents.len())],
                            rng.random_bool(0.3),
                        ),
                    };
                    let mtime = rng.random_range(0..1000);
                    checked_write(&mut states[d], devs[d].public(), path, body, mtime, now);
                } else {
                    let s = rng.random_range(0..devs.len());
                    if s != d {
                        let src = states[s].clone();
                        checked_merge(&mut states[d], &src);
                    }
                }
            }
            // Full exchange until nothing changes.
            loop {
                let mut changed = false;
                for a in 0..devs.len() {
                    for b in 0..devs.len() {
                        if a != b {
                            let src = states[b].clone();
                            changed |= checked_merge(&mut states[a], &src);
                        }
                    }
                }
                if !changed {
                    break;
                }
            }
            let reference = states[0].encode(16);
            let tree = build(&states[0], &none(), &Tree::empty(), now);
            for s in &states {
                assert_eq!(s.encode(16), reference, "seed {seed}");
                let t = build(s, &none(), &Tree::empty(), now);
                assert_eq!(t.nodes, tree.nodes, "seed {seed}");
                assert_eq!(t.conflicts, tree.conflicts, "seed {seed}");
            }
            // Joining from scratch in reverse order gives the same bytes.
            let mut fresh = Index::default();
            for s in states.iter().rev() {
                merge_all(&mut fresh, s);
            }
            assert_eq!(fresh.encode(16), reference, "seed {seed}");
        }
    }

    #[test]
    fn tree_is_the_same_whatever_order_records_arrive_in() {
        let mut rng = StdRng::seed_from_u64(11);
        let mut idx = Index::default();
        for i in 0..200u64 {
            let names = ["a", "a/b", "a/c/d", "b", "a/c", "e"];
            let path = names[rng.random_range(0..names.len())];
            let body = if rng.random_bool(0.2) {
                Body::Deleted
            } else {
                fbody(&format!("v{}", i % 9))
            };
            idx.write(path, id(rng.random_range(1..4)), body, i, i + 1);
        }
        let all: Vec<(&String, &Record)> = idx.records.iter().collect();
        let forward = Tree::build(all.iter().copied(), &none(), &Tree::empty(), 500);
        let backward = Tree::build(all.iter().rev().copied(), &none(), &Tree::empty(), 500);
        assert_eq!(forward.nodes, backward.nodes);
        assert_eq!(forward.conflicts, backward.conflicts);
    }

    #[test]
    fn hundred_thousand_records_merge_and_encode() {
        let (mut a, mut b) = (Index::default(), Index::default());
        for i in 0..100_000u64 {
            let path = format!("d{}/f{i}", i % 100);
            a.write(&path, id(1), fbody(&format!("a{i}")), i, 1);
            if i % 2 == 0 {
                b.write(&path, id(2), fbody(&format!("b{i}")), i, 1);
            }
        }
        let start = Instant::now();
        let mut merged = a.clone();
        for (p, r) in &b.records {
            merged.merge(p, r);
        }
        let encoded = merged.encode(merged.buckets());
        let elapsed: Duration = start.elapsed();
        eprintln!("100,000 records: merge + encode took {elapsed:?} (debug build)");
        assert_eq!(merged.records.len(), 100_000);
        let decoded: usize = encoded
            .iter()
            .flatten()
            .map(|bytes| Index::decode(bytes).unwrap().len())
            .sum();
        assert_eq!(decoded, 100_000);
    }

    #[test]
    fn write_over_replaces_only_what_was_seen() {
        let (a, b) = (id(1), id(2));
        // Two devices added different files under one name.
        let (mut ia, mut ib) = (Index::default(), Index::default());
        ia.write("f", a, fbody("mine"), 1, 1);
        ib.write("f", b, fbody("theirs"), 2, 2);
        merge_all(&mut ia, &ib);
        let shown = |i: &Index| {
            let mut v: Vec<_> = i.records["f"].heads.iter().map(|h| h.body.clone()).collect();
            v.sort();
            v
        };
        let sorted = |mut v: Vec<Body>| {
            v.sort();
            v
        };
        // Device a edits the other one's version. Its own must survive, here and there.
        ia.write_over("f", Some(plain("theirs")), a, fbody("edited"), 3, 3);
        assert_eq!(shown(&ia), sorted(vec![fbody("mine"), fbody("edited")]));
        merge_all(&mut ib, &ia);
        assert_eq!(shown(&ib), sorted(vec![fbody("mine"), fbody("edited")]));
        // A new file on top of versions that were not seen adds a third.
        ia.write_over("f", None, a, fbody("third"), 4, 4);
        assert_eq!(ia.records["f"].heads.len(), 3);
        // Deleting one leaves the others, and it can be restored.
        ia.write_over("f", Some(plain("third")), a, Body::Deleted, 5, 5);
        merge_all(&mut ib, &ia);
        let files = |i: &Index| i.records["f"].heads.iter().filter(|h| matches!(h.body, Body::File(_))).count();
        assert_eq!((files(&ia), files(&ib)), (2, 2));
        assert!(ib.records["f"].past.iter().any(|p| p.body.plain == plain("third")));
        // The same contents again change nothing, whatever they are said to replace.
        ia.write_over("f", None, a, fbody("mine"), 9, 9);
        assert_eq!(files(&ia), 2);
    }

    #[test]
    fn deleting_a_conflict_copy_keeps_the_other_version() {
        let [mut a, mut b, mut c] = [1, 2, 3].map(|n| Index { slot: Some(n), ..Index::default() });
        b.write_over("f", None, id(2), fbody("bob 1"), 2, 2);
        c.write_over("f", None, id(3), fbody("carol"), 1, 1);
        merge_all(&mut a, &b);
        merge_all(&mut a, &c);
        // Alice edits one and deletes the other. Bob, still apart, saves his again.
        a.write_over("f", Some(plain("bob 1")), id(1), fbody("alice"), 3, 3);
        a.write_over("f", Some(plain("carol")), id(1), Body::Deleted, 4, 4);
        b.write_over("f", Some(plain("bob 1")), id(2), fbody("bob 2"), 3, 3);
        merge_all(&mut a, &b);
        a.write_over("f", Some(plain("bob 2")), id(1), Body::Deleted, 5, 5);
        assert!(a.records["f"].heads.iter().any(|h| h.body == fbody("alice")), "it was neither replaced nor deleted");
    }

    #[test]
    fn a_version_that_an_older_puddle_claims_to_have_seen_stays() {
        let (a, b, c, o) = (1, 2, 3, 4);
        let head = |vv: &[(u64, u64)], body, n: u8| Head { vv: vv.iter().copied().collect(), mtime: 1, time: 1, author: id(n), body };
        // As 0.4.1 leaves them: the deletion of carol's version is counted as if it came after
        // alice's. In the second case this device has made changes there as well.
        for seen in [&[(c, 1), (o, 2)][..], &[(a, 3), (c, 1), (o, 2)]] {
            let mut rec = Record {
                heads: vec![head(&[(b, 1), (o, 1)], fbody("alice"), 4), head(seen, Body::Deleted, 4), head(&[(b, 2)], fbody("bob 2"), 2)],
                past: vec![],
            };
            canon(&mut rec);
            assert_eq!(rec.heads.len(), 3);
            let mut index = Index { slot: Some(a), records: BTreeMap::from([("f".into(), rec)]) };
            index.write_over("f", Some(plain("bob 2")), id(1), Body::Deleted, 2, 2);
            assert!(index.records["f"].heads.iter().any(|h| h.body == fbody("alice")), "it was neither replaced nor deleted");
        }
    }

    #[test]
    fn versions_that_take_many_names_cost_little() {
        // As many as a record may have.
        const TAKEN: u64 = 128 * 60;
        let (x, y) = (1, 2);
        let mut index = Index { slot: Some(3), ..Index::default() };
        let mut counter = index.counter("f", id(1), Vv::new());
        let head = |vv: Vv, body| Head { vv, mtime: 1, time: 1, author: id(2), body };
        // Both are replaced, and together they claim to have seen the next 128 versions.
        let mut heads = vec![head(Vv::from([(x, 1000)]), Body::Deleted), head(Vv::from([(y, 1000)]), fbody("shown"))];
        heads.extend((0..128).map(|i| head(Vv::from([(x, i + 1), (y, 128 - i)]), fbody(&format!("seen {i}")))));
        // The others have taken the first names, also the one that this device counts under.
        heads.extend((0..128).map(|i| {
            let names = (0..60).map(|n| counter.apart(i * 60 + n)).chain([3]);
            head(names.map(|name| (name, 1)).collect(), fbody(&format!("taken {i}")))
        }));
        let start = Instant::now();
        index.records.insert("f".into(), Record { heads: heads.clone(), past: vec![] });
        index.write_over("f", Some(plain("shown")), id(1), fbody("new"), 2, 2);
        assert!(start.elapsed() < Duration::from_secs(20), "it took {:?}", start.elapsed());
        assert_eq!(index.records["f"].heads.len(), 257);

        counter.top = union(heads[2..].iter().map(|h| &h.vv));
        for h in &mut heads[2..130] {
            counter.count(&mut h.vv);
        }
        assert_eq!(counter.tried, TAKEN + 128, "a name is tried only once");
    }

    #[test]
    fn restoring_a_version_leaves_conflict_copies() {
        let [mut a, mut b] = [1, 2].map(|n| Index { slot: Some(n), ..Index::default() });
        a.write_over("f", None, id(1), fbody("first"), 1, 1);
        merge_all(&mut b, &a);
        a.write_over("f", Some(plain("first")), id(1), fbody("mine"), 5, 5);
        b.write_over("f", Some(plain("first")), id(2), fbody("theirs"), 4, 4);
        merge_all(&mut a, &b);
        let Body::File(first) = fbody("first") else { unreachable!() };
        a.restore("f", Some(plain("mine")), id(1), first, 1, 6);
        let tree = build(&a, &none(), &Tree::empty(), 1);
        assert_eq!(paths(&tree), ["f".to_string(), format!("f (conflict {})", hex8("theirs"))]);
        assert!(matches!(&tree.find("f").unwrap().kind, Kind::File(f) if f.plain == plain("first")));
    }

    #[test]
    fn many_saves_beside_a_conflict_stay_readable() {
        let [mut a, mut b] = [1, 2].map(|n| Index { slot: Some(n), ..Index::default() });
        a.write_over("f", None, id(1), fbody("mine"), 1, 1);
        b.write_over("f", None, id(2), fbody("theirs"), 2, 2);
        merge_all(&mut a, &b);
        let mut over = "theirs".to_string();
        for i in 0..VV_MAX as u64 + 10 {
            let text = i.to_string();
            a.write_over("f", Some(plain(&over)), id(1), fbody(&text), i, i);
            over = text;
        }
        assert!(a.records["f"].heads.iter().all(|h| h.vv.len() <= 2));
        assert_eq!(received(&a, true), Index { slot: None, ..a });
    }

    #[test]
    fn a_new_folder_is_dated_when_it_is_made() {
        let mut tree = Tree::empty();
        tree.put_dir("a/b", 5000);
        assert_eq!(tree.find("a/b").unwrap().mtime, 5000);
        assert_eq!(tree.find("a").unwrap().mtime, 5000);
    }

    #[test]
    fn patches_match_a_rebuild() {
        let me = id(1);
        let mut index = Index::default();
        let mut tree = Tree::empty();
        for d in ["a", "a/b"] {
            index.write_over(d, None, me, Body::Dir, 1, 1);
            tree.put_dir(d, 1);
        }
        for f in ["a/b/x", "a/y"] {
            index.write_over(f, None, me, fbody(f), 5, 5);
            let Body::File(body) = fbody(f) else { unreachable!() };
            tree.put_file(f, body, 5, 5);
        }
        let same = |tree: &Tree, index: &Index| {
            let built = build(index, &none(), tree, 9);
            assert_eq!(built.nodes, tree.nodes);
        };
        same(&tree, &index);
        assert_eq!(tree.dirs_under(""), ["a", "a/b"]);
        assert_eq!(tree.files_under("a/b").len(), 1);
        index.write_over("a/y", Some(plain("a/y")), me, Body::Deleted, 7, 7);
        tree.remove("a/y", 7);
        same(&tree, &index);
    }

    #[test]
    fn a_wrong_clock_does_not_cost_history() {
        let now = 1_790_000_000_000;
        let mut a = Index::default();
        a.write("f", id(1), fbody("photo"), now, now);
        // Its clock says 1970, as on a board without a battery.
        a.write_over("f", Some(plain("photo")), id(2), Body::Deleted, 5_000, 5_000);
        a.prune(Keep::default(), now + 1000);
        assert_eq!(a.records["f"].past.len(), 1, "deleted a second ago and already gone for good");

        // Versions replaced by a clock that is years ahead do not push out newer ones.
        let ahead = now * 2;
        for i in 0..40 {
            a.write("g", id(2), fbody(&format!("early {i}")), now, ahead + i);
        }
        a.write("g", id(1), fbody("late"), now, now);
        a.write("g", id(1), fbody("latest"), now, now + 1);
        assert_eq!(a.records["g"].past[0].body.plain, plain("late"));
    }

    #[test]
    fn conflict_copies_are_always_shown() {
        let show = |names: &[&str], taken: Option<&str>| {
            let (mut a, mut b) = (Index::default(), Index::default());
            for name in names {
                a.write(name, id(1), fbody("one"), 1, 1);
                b.write(name, id(2), fbody("two"), 2, 2);
            }
            merge_all(&mut a, &b);
            if let Some(taken) = taken {
                a.write(taken, id(1), fbody("in the way"), 1, 1);
            }
            let tree = build(&a, &none(), &Tree::empty(), 1);
            assert_eq!(tree.file_count(), names.len() * 2 + usize::from(taken.is_some()), "{names:?}");
            assert_eq!(tree.conflicts.len(), names.len());
            assert!(tree.conflicts.keys().all(|n| path_ok(n)));
            tree
        };
        // They differ only at the end, which is what gets cut off.
        let long = |c: char| format!("{}{c}.txt", "x".repeat(240));
        show(&[&long('1'), &long('2')], None);
        show(&[&"é".repeat(127), &format!("a.{}", "b".repeat(250))], None);
        show(&[&format!("{}/f.txt", vec!["d".repeat(200); 5].join("/"))], None);
        show(&[&format!("{}/{}", vec!["d".repeat(203); 5].join("/"), "abc")], None);
        let tree = show(&["f.txt"], None);
        let name = tree.conflicts.keys().next().unwrap().clone();
        show(&["f.txt"], Some(&name));
    }

    #[test]
    fn an_edit_after_restoring_a_backup_survives() {
        let (me, mut a) = (id(1), Index { slot: Some(1), ..Default::default() });
        a.write("f", me, fbody("v1"), 1, 1);
        let backup = a.records.clone();
        a.write_over("f", Some(plain("v1")), me, fbody("v2"), 2, 2);
        a.write_over("f", Some(plain("v2")), me, fbody("v3"), 3, 3);
        let others = a.clone();
        // Restored from the backup, edited before hearing from anybody.
        let mut a = Index { records: backup, slot: Some(2) };
        a.write_over("f", Some(plain("v1")), me, fbody("precious"), 4, 4);
        merge_all(&mut a, &others);
        let shown: Vec<_> = a.records["f"].heads.iter().map(|h| h.body.clone()).collect();
        assert!(shown.len() == 2 && shown.contains(&fbody("precious")) && shown.contains(&fbody("v3")), "{shown:?}");
    }

    #[test]
    fn vv_matches_btreemap_bytes_order_covers_and_decoding() {
        struct RawMap<'a>(&'a [(u64, u64)]);
        impl Serialize for RawMap<'_> {
            fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(self.0.len()))?;
                for (k, v) in self.0 {
                    m.serialize_entry(k, v)?;
                }
                m.end()
            }
        }
        let btree_covers = |a: &BTreeMap<u64, u64>, b: &BTreeMap<u64, u64>| {
            a != b && b.iter().all(|(k, v)| a.get(k).copied().unwrap_or(0) >= *v)
        };
        let mut rng = StdRng::seed_from_u64(42);
        let mut samples: Vec<(Vv, BTreeMap<u64, u64>)> = Vec::new();
        for _ in 0..200 {
            let n = rng.random_range(0..=16usize);
            let mut pairs = Vec::with_capacity(n);
            for _ in 0..n {
                let k = match rng.random_range(0..10u8) {
                    0 => 0,
                    1 => u64::MAX,
                    2..=7 => rng.random_range(0..8u64),
                    _ => rng.random(),
                };
                let v = match rng.random_range(0..10u8) {
                    0 => 0,
                    1 => u64::MAX,
                    _ => rng.random_range(1..6u64),
                };
                pairs.push((k, v));
            }
            let map: BTreeMap<u64, u64> = pairs.iter().copied().collect();
            let vv: Vv = pairs.iter().copied().collect();
            assert_eq!(vv.capacity(), vv.len());

            // Exact same postcard bytes as BTreeMap.
            let map_bytes = postcard::to_stdvec(&map).unwrap();
            let vv_bytes = postcard::to_stdvec(&vv).unwrap();
            assert_eq!(vv_bytes, map_bytes);
            let decoded: Vv = postcard::from_bytes(&map_bytes).unwrap();
            assert_eq!(decoded, vv);
            assert_eq!(decoded.capacity(), decoded.len());
            let back_map: BTreeMap<u64, u64> = postcard::from_bytes(&vv_bytes).unwrap();
            assert_eq!(back_map, map);

            // Unsorted and repeated keys on the wire decode to the same result as BTreeMap.
            let raw = postcard::to_stdvec(&RawMap(&pairs)).unwrap();
            let from_raw_map: BTreeMap<u64, u64> = postcard::from_bytes(&raw).unwrap();
            let from_raw_vv: Vv = postcard::from_bytes(&raw).unwrap();
            assert_eq!(from_raw_vv.iter().map(|(&k, &v)| (k, v)).collect::<BTreeMap<_, _>>(), from_raw_map);
            assert_eq!(from_raw_vv.capacity(), from_raw_vv.len());
            samples.push((vv, map));
        }

        // Pairwise Eq, Ord, and covers() match BTreeMap.
        for i in 0..samples.len() {
            for j in 0..samples.len() {
                let ((va, ma), (vb, mb)) = (&samples[i], &samples[j]);
                assert_eq!(va == vb, ma == mb);
                assert_eq!(va.cmp(vb), ma.cmp(mb));
                assert_eq!(covers(va, vb), btree_covers(ma, mb));
            }
        }

        // Repeated keys at the VV_MAX boundary stay within limits; VV_MAX + 1 unique keys do not.
        let mut at_limit: Vec<(u64, u64)> = (0..VV_MAX as u64).rev().map(|k| (k, 1)).collect();
        at_limit.push((0, 99));
        at_limit.push((42, 77));
        let raw_ok = postcard::to_stdvec(&RawMap(&at_limit)).unwrap();
        let decoded: Vv = postcard::from_bytes(&raw_ok).unwrap();
        assert_eq!(decoded.len(), VV_MAX);
        assert_eq!(decoded.capacity(), VV_MAX);
        assert_eq!(decoded.get(&0), Some(&99));
        assert_eq!(decoded.get(&42), Some(&77));

        at_limit.push((VV_MAX as u64, 1));
        let raw_too_big = postcard::to_stdvec(&RawMap(&at_limit)).unwrap();
        assert!(fits(&heads([postcard::from_bytes::<Vv>(&raw_too_big).unwrap()], fbody("x"))).is_err());
    }

    #[test]
    fn record_and_vv_allocations_are_exact() {
        let check = |idx: &Index| {
            for (path, rec) in &idx.records {
                assert_eq!(rec.heads.capacity(), rec.heads.len(), "heads cap for {path}");
                assert_eq!(rec.past.capacity(), rec.past.len(), "past cap for {path}");
                for h in &rec.heads {
                    assert_eq!(h.vv.capacity(), h.vv.len(), "vv cap for {path}");
                }
            }
        };
        let (a, b) = (id(1), id(2));
        let mut idx = Index::default();
        for i in 0..40u64 {
            idx.write("f", a, fbody(&format!("v{i}")), i, i + 1);
        }
        check(&idx);
        idx.write_over("f", None, b, fbody("conflict"), 50, 50);
        check(&idx);
        let Body::File(conflict) = fbody("conflict") else { unreachable!() };
        idx.write_over_interim("f", conflict.plain, b, fbody("interim-done"), 51, 51);
        check(&idx);

        // Decode + merge + merge_past.
        let mut other = Index::default();
        for part in idx.encode(16).into_iter().flatten() {
            for (path, rec) in Index::decode(&part).unwrap() {
                assert_eq!(rec.heads.capacity(), rec.heads.len());
                assert_eq!(rec.past.capacity(), rec.past.len());
                for h in &rec.heads {
                    assert_eq!(h.vv.capacity(), h.vv.len());
                }
                other.merge(&path, &rec);
            }
        }
        check(&other);
        for part in idx.encode_older().into_iter().flatten().flatten() {
            for (path, past) in Index::decode_older(&part).unwrap() {
                other.merge_past(&path, past);
            }
        }
        check(&other);

        // Prune drops history and shrinks capacity.
        assert!(idx.prune(Keep::Days(1), 10 * DAY_MS));
        assert!(idx.records["f"].past.is_empty());
        check(&idx);
    }

    #[test]
    fn chunked_file_body_mark_limits_and_wire_bytes() {
        let secret = [4; 32];
        let file_plain = plain("a large file");
        let list_plain = plain("its chunk list");
        let real_len = (10 << 20) + 7;
        let list_len = 512;

        // Ordinary file: postcard bytes match the five fields in order, and is_chunked is false.
        let ordinary = FileBody {
            hash: Hash::new("blob"),
            blob_size: 1234,
            key: [9; 32],
            plain: file_plain,
            exec: true,
        };
        assert!(!ordinary.is_chunked());
        assert!(!ordinary.is_link());
        assert_eq!(ordinary.len(), 1234);
        assert_eq!(ordinary.sealed(), crypto::sealed_size(1234));
        let wire = postcard::to_stdvec(&ordinary).unwrap();
        let expected_wire = postcard::to_stdvec(&(
            ordinary.hash,
            ordinary.blob_size,
            ordinary.key,
            ordinary.plain,
            ordinary.exec,
        ))
        .unwrap();
        assert_eq!(wire, expected_wire);
        // JSON keeps the `"size"` field name for checkout.json compatibility.
        let json = serde_json::to_value(&ordinary).unwrap();
        assert_eq!(json["size"], 1234);
        assert_eq!(serde_json::from_value::<FileBody>(json).unwrap(), ordinary);

        // Symbolic link: is_link is true and is_chunked is false.
        let dir = std::env::temp_dir().join(format!("puddle-idx-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (src, dst) = (dir.join("src"), dir.join("dst"));
        std::fs::write(&src, "target.txt").unwrap();
        let sealed_link = crypto::seal_link(&src, &dst, &secret, || false).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let link = FileBody {
            hash: Hash::new("link"),
            blob_size: sealed_link.size,
            key: sealed_link.key,
            plain: sealed_link.plain,
            exec: false,
        };
        assert!(link.is_link());
        assert!(!link.is_chunked());
        assert_eq!(link.len(), sealed_link.size);

        // Valid chunked file: is_chunked is true, len() is the real size, sealed() is the list blob size.
        let key = crypto::chunk_list_key(&secret, &list_plain, list_len, &file_plain, real_len);
        let chunked = FileBody {
            hash: Hash::new("list"),
            blob_size: list_len,
            key,
            plain: file_plain,
            exec: false,
        };
        assert!(chunked.is_chunked());
        assert!(!chunked.is_link());
        assert_eq!(chunked.len(), real_len);
        assert_eq!(chunked.sealed(), crypto::sealed_size(list_len));

        // Boundary sizes that invalidate the chunked mark fall back to an ordinary file.
        for (bad_list_len, bad_file_len) in [
            (list_len, 0),
            (list_len, crate::chunks::THRESHOLD),
            (list_len, SIZE_MAX + 1),
            (crate::chunks::LIST_MAX + 1, real_len),
        ] {
            let k = crypto::chunk_list_key(&secret, &list_plain, bad_list_len, &file_plain, bad_file_len);
            let f = FileBody { hash: Hash::new("bad"), blob_size: bad_list_len, key: k, plain: file_plain, exec: false };
            assert!(!f.is_chunked(), "list={bad_list_len} file={bad_file_len}");
            assert_eq!(f.len(), bad_list_len);
        }
        // Boundary sizes that are valid: just over 4 MiB, SIZE_MAX, and LIST_MAX.
        for (ok_list_len, ok_file_len) in [
            (list_len, crate::chunks::THRESHOLD + 1),
            (list_len, SIZE_MAX),
            (crate::chunks::LIST_MAX, real_len),
        ] {
            let k = crypto::chunk_list_key(&secret, &list_plain, ok_list_len, &file_plain, ok_file_len);
            let f = FileBody { hash: Hash::new("ok"), blob_size: ok_list_len, key: k, plain: file_plain, exec: false };
            assert!(f.is_chunked(), "list={ok_list_len} file={ok_file_len}");
            assert_eq!(f.len(), ok_file_len);
        }
    }

    #[test]
    fn whole_and_chunked_versions_of_the_same_file_merge_without_conflict() {
        let secret = [5; 32];
        let file_plain = plain("same 10 MiB contents");
        let real_len = 10 << 20;
        let list_plain = plain("chunk list bytes");
        let list_len = 720;

        let whole = FileBody {
            hash: Hash::new("whole-blob"),
            blob_size: real_len,
            key: [1; 32],
            plain: file_plain,
            exec: false,
        };
        let chunked = FileBody {
            hash: Hash::new("chunk-list-blob"),
            blob_size: list_len,
            key: crypto::chunk_list_key(&secret, &list_plain, list_len, &file_plain, real_len),
            plain: file_plain,
            exec: false,
        };
        assert!(!whole.is_chunked() && chunked.is_chunked());
        assert_eq!(whole.len(), chunked.len());
        assert_ne!(whole.hash, chunked.hash);

        // Two devices concurrently add the exact same file: one older (whole), one newer (chunked).
        let (mut a, mut b) = (Index::default(), Index::default());
        a.write("video.mkv", id(1), Body::File(whole.clone()), 100, 100);
        b.write("video.mkv", id(2), Body::File(chunked.clone()), 200, 200);

        // Merging in either order produces the exact same index and tree.
        let (mut ab, mut ba) = (a.clone(), b.clone());
        merge_all(&mut ab, &b);
        merge_all(&mut ba, &a);
        assert_eq!(ab, ba);
        assert_eq!(ab.encode(16), ba.encode(16));

        let tab = build(&ab, &none(), &Tree::empty(), 300);
        let tba = build(&ba, &none(), &Tree::empty(), 300);
        assert_eq!(tab.nodes, tba.nodes);
        assert_eq!(tab.conflicts, tba.conflicts);
        // Same `plain`, so no conflict copy is shown.
        assert_eq!(paths(&tab), vec!["video.mkv".to_string()]);
        assert!(tab.conflicts.is_empty());

        // Writing the other representation onto an existing single head is a no-op.
        let before = a.clone();
        a.write("video.mkv", id(2), Body::File(chunked.clone()), 250, 250);
        assert_eq!(a, before);
        a.write_over("video.mkv", Some(file_plain), id(2), Body::File(chunked.clone()), 250, 250);
        assert_eq!(a, before);

        // Replacing or deleting the merged record replaces both concurrent heads cleanly.
        ab.write_over("video.mkv", Some(file_plain), id(1), Body::Deleted, 400, 400);
        assert_eq!(ab.records["video.mkv"].heads.len(), 1);
        assert!(matches!(ab.records["video.mkv"].heads[0].body, Body::Deleted));
        assert!(paths(&build(&ab, &none(), &Tree::empty(), 500)).is_empty());
    }

    #[test]
    fn older_puddle_editing_a_chunked_file_produces_an_ordinary_file_and_keeps_chunked_history() {
        let secret = [7; 32];
        let file_plain = plain("10 MiB real video contents");
        let real_len = 10 << 20;
        let list_plain = plain("This is a large file saved by a newer version of puddle...");
        let list_len = 512;

        let chunked = FileBody::new(
            Hash::new("chunk-list-blob"),
            list_len,
            crypto::chunk_list_key(&secret, &list_plain, list_len, &file_plain, real_len),
            file_plain,
            false,
        );
        assert!(chunked.is_chunked());

        // Newer device writes the chunked file; older device merges it.
        let mut newer = Index::default();
        newer.write("movie.mkv", id(1), Body::File(chunked.clone()), 100, 100);
        let mut older = Index::default();
        merge_all(&mut older, &newer);

        // Older device opens the list blob as a small file, edits it (or even just re-saves
        // the notice bytes), and commits with `over = Some(chunked.plain)`.
        let edited_bytes = b"edited on older puddle";
        let ordinary = FileBody::new(
            Hash::new("edited-blob"),
            edited_bytes.len() as u64,
            [3; 32],
            *blake3::hash(edited_bytes).as_bytes(),
            false,
        );
        assert!(!ordinary.is_chunked());
        assert!(!same_body(&Body::File(chunked.clone()), &Body::File(ordinary.clone())));
        older.write_over("movie.mkv", Some(chunked.plain), id(2), Body::File(ordinary.clone()), 200, 200);

        // Merging in either order converges: ordinary file is current, chunked version is in past.
        let (mut a, mut b) = (newer.clone(), older.clone());
        merge_all(&mut a, &older);
        merge_all(&mut b, &newer);
        assert_eq!(a, b);
        let rec = &a.records["movie.mkv"];
        assert_eq!(rec.heads.len(), 1);
        assert_eq!(rec.heads[0].body, Body::File(ordinary.clone()));
        assert_eq!(rec.past.len(), 1);
        assert_eq!(rec.past[0].body, chunked);
        assert!(rec.past[0].body.is_chunked());

        // Even re-saving the unmodified notice bytes (e.g. chmod on older puddle) has a different
        // plaintext hash from the real file, so it also becomes an ordinary file with history.
        let notice_only = FileBody::new(Hash::new("re-sealed-notice"), list_len, [4; 32], list_plain, true);
        assert!(!same_body(&Body::File(chunked.clone()), &Body::File(notice_only.clone())));
        let mut older2 = newer.clone();
        older2.write_over("movie.mkv", Some(chunked.plain), id(2), Body::File(notice_only.clone()), 200, 200);
        assert_eq!(older2.records["movie.mkv"].heads[0].body, Body::File(notice_only));
        assert_eq!(older2.records["movie.mkv"].past[0].body, chunked);
    }
}
