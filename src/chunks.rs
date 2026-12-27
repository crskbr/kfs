// SPDX-License-Identifier: MPL-2.0
//! Content-defined chunking for large files.
//!
//! Files over 4 MiB are cut into content-defined chunks with a FastCDC-style gear rolling
//! hash. Each chunk is its own sealed blob using the segment format, and the file's index
//! blob holds a sealed list of chunks prefixed with a readable notice for older builds.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::ops::Range;
use std::path::Path;
use std::sync::LazyLock;

use anyhow::{Context, Result, anyhow, bail, ensure};
use iroh_blobs::Hash;
use serde::{Deserialize, Serialize};

use crate::crypto::{self, Key};
use crate::index::{FileBody, SIZE_MAX};

/// Files up to this size are stored as a single blob; larger files are chunked.
pub const THRESHOLD: u64 = 4 << 20;
/// Maximum plaintext size of a chunk list.
pub const LIST_MAX: u64 = 64 << 20;
/// Maximum plaintext size of a single chunk (4x the largest average tier).
#[allow(dead_code)] // Stage B decodes chunk lists from peers.
pub const CHUNK_MAX: u64 = 256 << 20;
/// Maximum number of chunks in one list (bounded by `LIST_MAX`, ~65 bytes per entry).
#[allow(dead_code)] // Stage B decodes chunk lists from peers.
pub const COUNT_MAX: usize = 1_000_000;

/// Readable notice prefixed to every chunk list's plaintext so an older kfs sees a message.
#[allow(dead_code)] // Stage B encodes and decodes chunk lists.
pub const NOTICE: &str = "This is a large file saved by a newer version of kfs. Update kfs on this device to open it.\n";

/// Target average chunk size for a file of `size` bytes, or `None` if it is not chunked.
#[allow(dead_code)] // Stage B chooses between whole and chunked sealing.
pub fn average(size: u64) -> Option<u64> {
    if size <= THRESHOLD {
        None
    } else if size <= 1 << 30 {
        Some(1 << 20)
    } else if size <= 64 << 30 {
        Some(4 << 20)
    } else if size <= 1 << 40 {
        Some(16 << 20)
    } else {
        Some(64 << 20)
    }
}

/// Fixed 256-entry gear table derived from BLAKE3 so every device cuts identically for ever.
#[allow(dead_code)] // Stage B seals chunked files.
static GEAR: LazyLock<[u64; 256]> = LazyLock::new(|| {
    let mut table = [0u64; 256];
    for (i, entry) in table.iter_mut().enumerate() {
        let mut h = blake3::Hasher::new_derive_key("kfs 2026 v2 chunk gear table");
        h.update(&[i as u8]);
        *entry = u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().expect("8 bytes"));
    }
    table
});

/// FastCDC normalized masks (level 2): stricter before `avg`, looser from `avg` to `max`.
/// Mask bits sit at the top of the 64-bit fingerprint so every cut depends on the full
/// 64-byte sliding window once warmed up.
#[allow(dead_code)] // Stage B seals chunked files.
fn masks(avg: u64) -> (u64, u64) {
    let bits = avg.trailing_zeros();
    debug_assert!(avg.is_power_of_two() && (4..=60).contains(&bits));
    (!0u64 << (64 - (bits + 2)), !0u64 << (64 - (bits - 2)))
}

/// Streaming FastCDC gear-hash cutter.
#[allow(dead_code)] // Stage B seals chunked files.
pub struct Cutter {
    min: usize,
    avg: usize,
    max: usize,
    mask_s: u64,
    mask_l: u64,
    pos: usize,
    fp: u64,
    table: &'static [u64; 256],
}

#[allow(dead_code)] // Stage B seals chunked files.
impl Cutter {
    pub fn new(avg: u64) -> Self {
        let (mask_s, mask_l) = masks(avg);
        let avg = avg as usize;
        Self {
            min: avg / 4,
            avg,
            max: avg * 4,
            mask_s,
            mask_l,
            pos: 0,
            fp: 0,
            table: &GEAR,
        }
    }

    pub fn min(&self) -> usize {
        self.min
    }

    pub fn max(&self) -> usize {
        self.max
    }

    pub fn reset(&mut self) {
        self.pos = 0;
        self.fp = 0;
    }

    /// Feeds the next plaintext bytes of the current chunk. Returns `Some(consumed)` when
    /// a cut point is reached after `consumed` bytes of `bytes` (at least 1).
    pub fn feed(&mut self, bytes: &[u8]) -> Option<usize> {
        let mut idx = 0;
        let len = bytes.len();
        let warmup = self.min.saturating_sub(64);
        if self.pos < warmup {
            let skip = (warmup - self.pos).min(len);
            self.pos += skip;
            idx += skip;
        }
        let table = self.table;
        let mut fp = self.fp;
        // Warm up the 64-byte gear window just before `min` so the first eligible cut sees
        // the exact same fingerprint as hashing from byte 0.
        if idx < len && self.pos < self.min - 1 {
            let n = (self.min - 1 - self.pos).min(len - idx);
            for &b in &bytes[idx..idx + n] {
                fp = (fp << 1).wrapping_add(table[b as usize]);
            }
            self.pos += n;
            idx += n;
        }
        if idx < len && self.pos < self.avg - 1 {
            let n = (self.avg - 1 - self.pos).min(len - idx);
            let mask = self.mask_s;
            for (k, &b) in bytes[idx..idx + n].iter().enumerate() {
                fp = (fp << 1).wrapping_add(table[b as usize]);
                if (fp & mask) == 0 {
                    self.fp = fp;
                    self.pos += k + 1;
                    return Some(idx + k + 1);
                }
            }
            self.pos += n;
            idx += n;
        }
        if idx < len {
            let force = self.max.saturating_sub(self.pos);
            let n = force.min(len - idx);
            let mask = self.mask_l;
            for (k, &b) in bytes[idx..idx + n].iter().enumerate() {
                fp = (fp << 1).wrapping_add(table[b as usize]);
                if (fp & mask) == 0 || k + 1 == force {
                    self.fp = fp;
                    self.pos += k + 1;
                    return Some(idx + k + 1);
                }
            }
            self.pos += n;
        }
        self.fp = fp;
        None
    }

    /// Finds the next chunk length within `bytes` (assumed to be a whole chunk buffer or tail).
    pub fn cut(&self, bytes: &[u8]) -> usize {
        let mut c = Self::new(self.avg as u64);
        c.feed(bytes).unwrap_or(bytes.len())
    }
}

/// One entry in a chunk list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    /// BLAKE3 hash of the sealed chunk blob.
    pub hash: Hash,
    /// Plaintext size of this chunk.
    pub size: u64,
    pub key: Key,
}

/// A validated chunk list with prefix offsets for O(log N) range lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Stage B reads and caches decoded chunk lists.
pub struct ChunkList {
    chunks: Vec<Chunk>,
    /// Cumulative end offset of each chunk in the file's plaintext.
    ends: Vec<u64>,
}

/// One chunk's contribution to a plaintext range read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Stage B fetches each span when reading chunked files.
pub struct Span {
    /// Index into `ChunkList::chunks()`.
    pub index: usize,
    /// Plaintext byte range within that chunk.
    pub range: Range<u64>,
}

#[allow(dead_code)] // Stage B uses ChunkList for random reads and replication.
impl ChunkList {
    pub fn new(chunks: Vec<Chunk>) -> Result<Self> {
        ensure!(!chunks.is_empty() && chunks.len() <= COUNT_MAX, "bad chunk count");
        let mut ends = Vec::with_capacity(chunks.len());
        let mut total = 0u64;
        for c in &chunks {
            ensure!((1..=CHUNK_MAX).contains(&c.size), "chunk size out of range");
            total = total.checked_add(c.size).ok_or_else(|| anyhow!("chunk sizes overflow"))?;
            ends.push(total);
        }
        Ok(Self { chunks, ends })
    }

    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    pub fn len(&self) -> u64 {
        self.ends.last().copied().unwrap_or(0)
    }

    /// Which chunks, and which plaintext range in each, cover `range`.
    pub fn locate(&self, range: Range<u64>) -> Result<Vec<Span>> {
        let total = self.len();
        ensure!(range.start <= range.end && range.end <= total, "range is outside the file");
        if range.is_empty() {
            return Ok(Vec::new());
        }
        let mut i = self.ends.partition_point(|&end| end <= range.start);
        let mut out = Vec::new();
        while i < self.chunks.len() {
            let chunk_start = if i == 0 { 0 } else { self.ends[i - 1] };
            if chunk_start >= range.end {
                break;
            }
            let chunk_end = self.ends[i];
            let lo = range.start.max(chunk_start) - chunk_start;
            let hi = range.end.min(chunk_end) - chunk_start;
            out.push(Span { index: i, range: lo..hi });
            if chunk_end >= range.end {
                break;
            }
            i += 1;
        }
        Ok(out)
    }
}

/// Convenience wrapper for `entries.locate(range)`.
#[allow(dead_code)] // Stage B calls locate when serving range reads.
pub fn locate(entries: &ChunkList, range: Range<u64>) -> Result<Vec<Span>> {
    entries.locate(range)
}

/// Encodes a chunk list's plaintext: the notice sentence followed by postcard `Vec<Chunk>`.
#[allow(dead_code)] // Stage B seals chunked files.
pub fn encode(chunks: &[Chunk]) -> Result<Vec<u8>> {
    ensure!(!chunks.is_empty() && chunks.len() <= COUNT_MAX, "bad chunk count");
    let mut out = Vec::with_capacity(NOTICE.len() + chunks.len().saturating_mul(68));
    out.extend_from_slice(NOTICE.as_bytes());
    let out = postcard::to_extend(chunks, out)?;
    ensure!(out.len() as u64 <= LIST_MAX, "chunk list is too large");
    Ok(out)
}

/// Bounded deserializer for `Vec<Chunk>` that never pre-allocates from an untrusted length.
struct BoundedChunks(Vec<Chunk>, Vec<u64>, u64);

impl<'de> Deserialize<'de> for BoundedChunks {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = BoundedChunks;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of chunk entries")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<BoundedChunks, A::Error> {
                if seq.size_hint().is_some_and(|n| n > COUNT_MAX) {
                    return Err(serde::de::Error::custom("chunk list has too many entries"));
                }
                let cap = seq.size_hint().unwrap_or(0).min(1024);
                let mut chunks = Vec::with_capacity(cap);
                let mut ends = Vec::with_capacity(cap);
                let mut total = 0u64;
                while let Some(c) = seq.next_element::<Chunk>()? {
                    if chunks.len() >= COUNT_MAX {
                        return Err(serde::de::Error::custom("chunk list has too many entries"));
                    }
                    if !(1..=CHUNK_MAX).contains(&c.size) {
                        return Err(serde::de::Error::custom("chunk size out of range"));
                    }
                    total = total
                        .checked_add(c.size)
                        .ok_or_else(|| serde::de::Error::custom("chunk sizes overflow"))?;
                    chunks.push(c);
                    ends.push(total);
                }
                chunks.shrink_to_fit();
                ends.shrink_to_fit();
                Ok(BoundedChunks(chunks, ends, total))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

/// Decodes and validates an untrusted chunk list plaintext against `expected_len`.
#[allow(dead_code)] // Stage B decodes chunk lists fetched from peers or disk.
pub fn decode(bytes: &[u8], expected_len: u64) -> Result<ChunkList> {
    ensure!(bytes.len() as u64 <= LIST_MAX, "chunk list is too large");
    let Some(body) = bytes.strip_prefix(NOTICE.as_bytes()) else {
        bail!("chunk list has wrong header");
    };
    let (BoundedChunks(chunks, ends, total), rest) = postcard::take_from_bytes::<BoundedChunks>(body)?;
    ensure!(rest.is_empty(), "trailing bytes after chunk list");
    ensure!(!chunks.is_empty(), "chunk list is empty");
    ensure!(total == expected_len, "chunk sizes do not match file size");
    Ok(ChunkList { chunks, ends })
}

/// The sealed list and index fields returned by `seal_chunked`.
#[allow(dead_code)] // Stage B stores the list blob and publishes the FileBody.
pub struct SealedChunked {
    /// Hash of the sealed chunk list blob (`FileBody.hash`).
    pub hash: Hash,
    /// Plaintext size of the chunk list (`FileBody.size`).
    pub size: u64,
    /// Marked key of the chunk list (`FileBody.key`).
    pub key: Key,
    /// BLAKE3 of the whole file's plaintext (`FileBody.plain`).
    pub plain: [u8; 32],
    /// Plaintext size of the whole file (`FileBody::len()`).
    pub file_size: u64,
    /// Sealed chunk list bytes, matching `hash` and `crypto::sealed_size(size)`.
    pub list: Vec<u8>,
}

#[allow(dead_code)] // Stage B builds FileBody from SealedChunked.
impl SealedChunked {
    pub fn body(&self, exec: bool) -> FileBody {
        FileBody {
            hash: self.hash,
            size: self.size,
            key: self.key,
            plain: self.plain,
            exec,
        }
    }
}

/// Streams `src` in two passes: first hashes the whole file, then cuts it into chunks,
/// seals each chunk from its in-memory buffer and passes `(entry, sealed_bytes)` to `sink`
/// (which may skip chunks it already has), and finally returns the sealed chunk list.
/// Fails with the same errors as `crypto::seal_file` if the file changes between passes
/// or `stop` turns true.
#[allow(dead_code)] // Stage B calls seal_chunked for files over THRESHOLD.
pub fn seal_chunked(
    src: &Path,
    secret: &Key,
    stop: impl Fn() -> bool,
    sink: impl FnMut(&Chunk, &[u8]) -> Result<()>,
) -> Result<SealedChunked> {
    seal_chunked_with(src, secret, || {}, stop, sink)
}

/// `between` runs after the first pass; tests use it to change the file mid-seal.
#[allow(dead_code)] // Called by seal_chunked and unit tests.
fn seal_chunked_with(
    src: &Path,
    secret: &Key,
    between: impl FnOnce(),
    stop: impl Fn() -> bool,
    mut sink: impl FnMut(&Chunk, &[u8]) -> Result<()>,
) -> Result<SealedChunked> {
    let open = || {
        anyhow::Ok(crypto::Until(
            File::open(src).with_context(|| format!("open {}", src.display()))?,
            &stop,
        ))
    };
    let (file_plain, file_size) =
        crypto::hash(&mut open()?).with_context(|| format!("read {}", src.display()))?;
    let Some(avg) = average(file_size) else {
        bail!("file is too small to chunk");
    };
    ensure!(file_size <= SIZE_MAX, "file larger than the limit");
    between();

    let mut input = open()?;
    let mut cutter = Cutter::new(avg);
    let max = cutter.max();
    // One chunk-sized buffer holds plaintext and is encrypted in place, keeping peak memory
    // near a single maximum chunk. Leftover bytes past a cut fit in one read step (64 KiB).
    let mut buf = Vec::with_capacity(crypto::sealed_size(max as u64) as usize);
    let mut tail = Vec::with_capacity(crypto::SEGMENT as usize);
    let mut entries = Vec::new();
    let mut file_hasher = blake3::Hasher::new();
    let mut seen = 0u64;
    let mut eof = false;

    loop {
        let cut = if let Some(consumed) = cutter.feed(&buf) {
            consumed
        } else {
            let mut found = None;
            while !eof {
                let start = buf.len();
                let want = (crypto::SEGMENT as usize).min(max - start);
                buf.resize(start + want, 0);
                let n = match input.read(&mut buf[start..start + want]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                        buf.truncate(start);
                        continue;
                    }
                    Err(e) => return Err(e).with_context(|| format!("read {}", src.display())),
                };
                buf.truncate(start + n);
                if n == 0 {
                    ensure!(
                        seen == file_size,
                        "file is shorter than expected, or changed while it was read"
                    );
                    eof = true;
                    break;
                }
                seen = seen.saturating_add(n as u64);
                ensure!(seen <= file_size, "file grew while it was being sealed");
                file_hasher.update(&buf[start..start + n]);
                if let Some(consumed) = cutter.feed(&buf[start..start + n]) {
                    found = Some(start + consumed);
                    break;
                }
            }
            match found {
                Some(c) => c,
                None if buf.is_empty() => break,
                None => buf.len(),
            }
        };

        tail.clear();
        tail.extend_from_slice(&buf[cut..]);
        buf.truncate(cut);

        // Hash the exact in-memory buffer, derive its key, then encrypt that same buffer.
        let chunk_plain = *blake3::hash(&buf).as_bytes();
        let key = crypto::chunk_key(secret, &chunk_plain, cut as u64);
        crypto::seal_segments_in_place(&key, &mut buf)?;
        let hash = Hash::new(&buf);
        let entry = Chunk { hash, size: cut as u64, key };
        sink(&entry, &buf)?;
        entries.push(entry);
        ensure!(entries.len() <= COUNT_MAX, "chunk list has too many entries");

        buf.clear();
        buf.extend_from_slice(&tail);
        tail.clear();
        cutter.reset();
    }

    ensure!(
        seen == file_size,
        "file is shorter than expected, or changed while it was read"
    );
    ensure!(
        file_hasher.finalize().as_bytes() == &file_plain,
        "file changed while it was being sealed"
    );

    let mut list = encode(&entries)?;
    let list_size = list.len() as u64;
    let list_plain = *blake3::hash(&list).as_bytes();
    let key = crypto::chunk_list_key(secret, &list_plain, list_size, &file_plain, file_size);
    crypto::seal_segments_in_place(&key, &mut list)?;
    let hash = Hash::new(&list);
    Ok(SealedChunked {
        hash,
        size: list_size,
        key,
        plain: file_plain,
        file_size,
        list,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::{HashMap, HashSet};
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::PathBuf;
    use std::time::Instant;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("kfs-chunks-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self, file: &str) -> PathBuf {
            self.0.join(file)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed | 1;
        let mut out = vec![0u8; len];
        let mut i = 0;
        while i + 8 <= len {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            out[i..i + 8].copy_from_slice(&s.to_le_bytes());
            i += 8;
        }
        while i < len {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            out[i] = s as u8;
            i += 1;
        }
        out
    }

    #[test]
    fn average_tiers_match_specification() {
        assert_eq!(average(0), None);
        assert_eq!(average(THRESHOLD - 1), None);
        assert_eq!(average(THRESHOLD), None);
        assert_eq!(average(THRESHOLD + 1), Some(1 << 20));
        assert_eq!(average(1 << 30), Some(1 << 20));
        assert_eq!(average((1 << 30) + 1), Some(4 << 20));
        assert_eq!(average(64 << 30), Some(4 << 20));
        assert_eq!(average((64 << 30) + 1), Some(16 << 20));
        assert_eq!(average(1 << 40), Some(16 << 20));
        assert_eq!(average((1 << 40) + 1), Some(64 << 20));
        assert_eq!(average(SIZE_MAX), Some(64 << 20));
    }

    /// Pins the gear table, masks and cuts so any accidental change breaks this test.
    #[test]
    fn golden_table_masks_and_cuts() {
        let mut h = blake3::Hasher::new();
        for v in GEAR.iter() {
            h.update(&v.to_le_bytes());
        }
        let table_hash = h.finalize().to_hex().to_string();
        let data = noise(5 << 20, 42);
        let cutter = Cutter::new(1 << 20);
        let mut cuts = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            let n = cutter.cut(&data[pos..]);
            cuts.push(n);
            pos += n;
        }
        assert_eq!(pos, data.len());

        // Check streaming feed gives the exact same cuts as single-slice cut.
        let mut stream_cuts = Vec::new();
        let mut sc = Cutter::new(1 << 20);
        for step in [1usize, 17, 4096, 65536] {
            stream_cuts.clear();
            sc.reset();
            let mut cur = 0;
            let mut offset = 0;
            while offset < data.len() {
                let end = (offset + step).min(data.len());
                let mut slice = &data[offset..end];
                while !slice.is_empty() {
                    if let Some(consumed) = sc.feed(slice) {
                        cur += consumed;
                        stream_cuts.push(cur);
                        cur = 0;
                        sc.reset();
                        slice = &slice[consumed..];
                    } else {
                        cur += slice.len();
                        break;
                    }
                }
                offset = end;
            }
            if cur > 0 {
                stream_cuts.push(cur);
            }
            assert_eq!(stream_cuts, cuts, "step {step}");
        }

        // Masks for all four tiers.
        assert_eq!(masks(1 << 20), (0xffff_fc00_0000_0000, 0xffff_c000_0000_0000));
        assert_eq!(masks(4 << 20), (0xffff_ff00_0000_0000, 0xffff_f000_0000_0000));
        assert_eq!(masks(16 << 20), (0xffff_ffc0_0000_0000, 0xffff_fc00_0000_0000));
        assert_eq!(masks(64 << 20), (0xffff_fff0_0000_0000, 0xffff_ff00_0000_0000));

        // Fixed expected values: any change to the table, masks or cutting rules fails here.
        assert_eq!(table_hash, "c291b5cbec4af42c15429f7815585df4d5e422613ba5da804db70e57a9601f0a");
        assert_eq!(GEAR[0], 0x6edd_21cf_731b_9e3a);
        assert_eq!(GEAR[255], 0x86e1_e338_f3ec_ded0);
        assert_eq!(cuts, vec![1_413_659, 1_526_679, 1_214_030, 1_088_512]);
    }

    #[test]
    fn roundtrip_around_threshold_and_older_reader_view() {
        let dir = Scratch::new("roundtrip");
        let secret = [3; 32];

        // At the threshold (4 MiB), seal_chunked refuses to chunk.
        let at_thresh = dir.path("4m");
        fs::write(&at_thresh, noise(THRESHOLD as usize, 1)).unwrap();
        assert!(seal_chunked(&at_thresh, &secret, || false, |_, _| Ok(())).is_err());

        for (k, size) in [THRESHOLD + 1, THRESHOLD + 100, 5 << 20, (8 << 20) + 7].into_iter().enumerate() {
            let data = noise(size as usize, 100 + k as u64);
            let src = dir.path(&format!("src-{k}"));
            fs::write(&src, &data).unwrap();

            let mut blobs: HashMap<Hash, Vec<u8>> = HashMap::new();
            let sealed = seal_chunked(&src, &secret, || false, |entry, bytes| {
                assert_eq!(bytes.len() as u64, crypto::sealed_size(entry.size));
                assert_eq!(Hash::new(bytes), entry.hash);
                blobs.entry(entry.hash).or_insert_with(|| bytes.to_vec());
                Ok(())
            })
            .unwrap();

            let body = sealed.body(false);
            assert!(body.is_chunked(), "size {size}");
            assert!(!body.is_link(), "size {size}");
            assert_eq!(body.len(), size);
            assert_eq!(body.sealed(), sealed.list.len() as u64);
            assert_eq!(body.plain, *blake3::hash(&data).as_bytes());
            assert_eq!(Hash::new(&sealed.list), body.hash);

            // Older reader's view: open_file with key and size gives the readable notice.
            let list_sealed = dir.path(&format!("list-sealed-{k}"));
            let list_plain_path = dir.path(&format!("list-plain-{k}"));
            fs::write(&list_sealed, &sealed.list).unwrap();
            crypto::open_file(&body.key, body.size, &list_sealed, &list_plain_path, || false).unwrap();
            let list_plain = fs::read(&list_plain_path).unwrap();
            assert!(list_plain.starts_with(NOTICE.as_bytes()));
            assert_eq!(list_plain.len() as u64, body.size);

            // Decode and verify chunk bounds: none over max, only the last under min.
            let avg = average(size).unwrap();
            let (min, max) = (avg / 4, avg * 4);
            let list = decode(&list_plain, body.len()).unwrap();
            let chunks = list.chunks();
            assert!(!chunks.is_empty());
            for (i, c) in chunks.iter().enumerate() {
                assert!(c.size <= max, "chunk {i} exceeds max");
                if i + 1 < chunks.len() {
                    assert!(c.size >= min, "non-final chunk {i} below min");
                }
            }

            // Reassemble whole file via open_range on each chunk.
            let mut rebuilt = Vec::with_capacity(size as usize);
            for c in chunks {
                let raw = &blobs[&c.hash];
                let plain = crypto::open_range(&c.key, c.size, 0..c.size, raw).unwrap();
                rebuilt.extend_from_slice(&plain);
            }
            assert_eq!(rebuilt, data, "size {size}");

            // Random sub-range reads via locate + open_range, including boundary-straddling ranges.
            let mut ranges = vec![0..0, size..size, 0..1, size - 1..size];
            let mut off = 0u64;
            for c in chunks {
                off += c.size;
                if off < size {
                    ranges.push(off.saturating_sub(17)..(off + 19).min(size));
                }
            }
            for r in ranges {
                let spans = locate(&list, r.clone()).unwrap();
                let mut got = Vec::new();
                for s in spans {
                    let c = &chunks[s.index];
                    let sr = crypto::sealed_range(s.range.clone(), c.size);
                    let raw = &blobs[&c.hash][sr.start as usize..sr.end as usize];
                    got.extend_from_slice(&crypto::open_range(&c.key, c.size, s.range, raw).unwrap());
                }
                assert_eq!(got, &data[r.start as usize..r.end as usize], "range {r:?}");
            }
        }
    }

    #[test]
    fn determinism_secret_binding_and_dedup_skip() {
        let dir = Scratch::new("det");
        let src = dir.path("src");
        fs::write(&src, noise(5 << 20, 7)).unwrap();

        let mut store: HashMap<Hash, Vec<u8>> = HashMap::new();
        let mut entries_a = Vec::new();
        let a = seal_chunked(&src, &[1; 32], || false, |e, b| {
            entries_a.push(e.clone());
            store.insert(e.hash, b.to_vec());
            Ok(())
        })
        .unwrap();

        // Second seal with the same secret produces identical chunks and FileBody, and the
        // caller can skip storing every chunk it already has.
        let mut entries_b = Vec::new();
        let mut written = 0usize;
        let b = seal_chunked(&src, &[1; 32], || false, |e, b| {
            entries_b.push(e.clone());
            if !store.contains_key(&e.hash) {
                store.insert(e.hash, b.to_vec());
                written += 1;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(written, 0);
        assert_eq!(entries_a, entries_b);
        assert_eq!(a.body(false), b.body(false));
        assert_eq!(a.list, b.list);

        // Different secret: same chunk plaintext boundaries and file plain hash, different keys/hashes.
        let mut entries_c = Vec::new();
        let c = seal_chunked(&src, &[2; 32], || false, |e, _| {
            entries_c.push(e.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(a.plain, c.plain);
        assert_eq!(
            entries_a.iter().map(|e| e.size).collect::<Vec<_>>(),
            entries_c.iter().map(|e| e.size).collect::<Vec<_>>()
        );
        assert_ne!(a.key, c.key);
        assert_ne!(a.hash, c.hash);
        assert_ne!(a.list, c.list);
        for (ea, ec) in entries_a.iter().zip(&entries_c) {
            assert_ne!(ea.key, ec.key);
            assert_ne!(ea.hash, ec.hash);
        }
    }

    #[test]
    fn inserting_bytes_near_start_keeps_most_chunks_unchanged() {
        let dir = Scratch::new("shift");
        let orig = noise(20 << 20, 99);
        let mut shifted = Vec::with_capacity(orig.len() + 10);
        shifted.extend_from_slice(&orig[..100]);
        shifted.extend_from_slice(b"0123456789");
        shifted.extend_from_slice(&orig[100..]);

        let (p1, p2) = (dir.path("orig"), dir.path("shifted"));
        fs::write(&p1, &orig).unwrap();
        fs::write(&p2, &shifted).unwrap();

        let secret = [6; 32];
        let mut first = HashSet::new();
        seal_chunked(&p1, &secret, || false, |e, _| {
            first.insert((e.hash, e.size, e.key));
            Ok(())
        })
        .unwrap();

        let mut total = 0usize;
        let mut same = 0usize;
        seal_chunked(&p2, &secret, || false, |e, _| {
            total += 1;
            if first.contains(&(e.hash, e.size, e.key)) {
                same += 1;
            }
            Ok(())
        })
        .unwrap();

        assert!(total >= 10, "expected many chunks, got {total}");
        assert!(
            same * 100 >= total * 80,
            "only {same}/{total} chunks matched after a 10-byte insert"
        );
    }

    #[test]
    fn constant_data_repeats_chunk_hashes() {
        let dir = Scratch::new("zeros");
        let size = 10 << 20;
        let src = dir.path("zeros");
        fs::write(&src, vec![0u8; size]).unwrap();

        let mut chunks = Vec::new();
        let mut blobs = HashMap::new();
        let sealed = seal_chunked(&src, &[8; 32], || false, |e, b| {
            chunks.push(e.clone());
            blobs.entry(e.hash).or_insert_with(|| b.to_vec());
            Ok(())
        })
        .unwrap();

        assert!(chunks.len() >= 3);
        // Every non-final chunk of all zeros is identical and shares one hash.
        let first = &chunks[0];
        for c in &chunks[..chunks.len() - 1] {
            assert_eq!(c, first);
        }
        assert!(blobs.len() <= 2, "expected at most 2 unique blobs, got {}", blobs.len());

        // Roundtrip back to all zeros.
        let list_plain = crypto::open_range(&sealed.key, sealed.size, 0..sealed.size, &sealed.list).unwrap();
        let list = decode(&list_plain, sealed.file_size).unwrap();
        let mut total = 0usize;
        for c in list.chunks() {
            let plain = crypto::open_range(&c.key, c.size, 0..c.size, &blobs[&c.hash]).unwrap();
            assert!(plain.iter().all(|&b| b == 0));
            total += plain.len();
        }
        assert_eq!(total, size);
    }

    #[test]
    fn file_changing_between_passes_fails() {
        let dir = Scratch::new("changed");
        let src = dir.path("src");
        let size = (5 << 20) as usize;
        let data = noise(size, 55);
        fs::write(&src, &data).unwrap();

        // Same length, different byte.
        let mut altered = data.clone();
        altered[size / 2] ^= 1;
        let err = seal_chunked_with(&src, &[1; 32], || fs::write(&src, &altered).unwrap(), || false, |_, _| Ok(()))
            .err()
            .expect("must fail on change");
        assert!(err.to_string().contains("file changed while it was being sealed"), "{err:#}");

        // Grown between passes.
        fs::write(&src, &data).unwrap();
        let err = seal_chunked_with(
            &src,
            &[1; 32],
            || OpenOptions::new().append(true).open(&src).unwrap().write_all(b"x").unwrap(),
            || false,
            |_, _| Ok(()),
        )
        .err()
        .expect("must fail on growth");
        assert!(err.to_string().contains("file grew while it was being sealed"), "{err:#}");

        // Shrunk between passes.
        fs::write(&src, &data).unwrap();
        let err = seal_chunked_with(&src, &[1; 32], || fs::write(&src, &data[..size - 10]).unwrap(), || false, |_, _| Ok(()))
            .err()
            .expect("must fail on shrink");
        assert!(
            err.to_string().contains("file is shorter than expected, or changed while it was read"),
            "{err:#}"
        );
    }

    #[test]
    fn stop_halts_either_pass() {
        let dir = Scratch::new("stop");
        let src = dir.path("src");
        fs::write(&src, noise(5 << 20, 12)).unwrap();

        // Stop during pass 1.
        let reads = Cell::new(0usize);
        let res = seal_chunked(&src, &[1; 32], || {
            reads.set(reads.get() + 1);
            reads.get() > 3
        }, |_, _| Ok(()));
        assert!(res.is_err());

        // Stop during pass 2 (after ~80 reads of 64 KiB in pass 1).
        let reads = Cell::new(0usize);
        let saw_pass2 = Cell::new(false);
        let res = seal_chunked_with(
            &src,
            &[1; 32],
            || saw_pass2.set(true),
            || {
                reads.set(reads.get() + 1);
                saw_pass2.get() && reads.get() > 90
            },
            |_, _| Ok(()),
        );
        assert!(saw_pass2.get());
        assert!(res.is_err());
    }

    #[test]
    fn malformed_lists_are_refused() {
        let entry = |size: u64| Chunk { hash: Hash::new("c"), size, key: [1; 32] };
        let good_chunks = vec![entry(1 << 20), entry(2 << 20), entry(3 << 20)];
        let good = encode(&good_chunks).unwrap();
        assert_eq!(decode(&good, 6 << 20).unwrap().chunks(), &good_chunks);

        // Truncated at every position.
        for end in 0..good.len() {
            assert!(decode(&good[..end], 6 << 20).is_err(), "truncated at {end}");
        }
        // Wrong header.
        let mut bad_hdr = good.clone();
        bad_hdr[0] ^= 1;
        assert!(decode(&bad_hdr, 6 << 20).is_err());
        // Trailing byte.
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(decode(&trailing, 6 << 20).is_err());
        // Wrong sum.
        assert!(decode(&good, (6 << 20) + 1).is_err());
        assert!(decode(&good, (6 << 20) - 1).is_err());

        // Helper to build raw list bytes bypassing `encode`'s checks.
        let raw = |chunks: &[Chunk]| {
            let mut v = NOTICE.as_bytes().to_vec();
            v.extend_from_slice(&postcard::to_stdvec(chunks).unwrap());
            v
        };
        // Empty list.
        assert!(decode(&raw(&[]), 0).is_err());
        // Zero-sized chunk.
        assert!(decode(&raw(&[entry(0), entry(5 << 20)]), 5 << 20).is_err());
        // Over CHUNK_MAX (256 MiB).
        assert!(decode(&raw(&[entry(CHUNK_MAX + 1)]), CHUNK_MAX + 1).is_err());
        // Overflow in checked sum.
        assert!(decode(&raw(&[entry(u64::MAX), entry(1)]), 0).is_err());
        assert!(decode(&raw(&[entry(u64::MAX / 2 + 1), entry(u64::MAX / 2 + 1)]), 0).is_err());

        // Huge count varints must fail immediately without allocating.
        for count in [COUNT_MAX + 1, usize::MAX] {
            let mut v = NOTICE.as_bytes().to_vec();
            let mut n = count as u64;
            loop {
                let mut byte = (n & 0x7f) as u8;
                n >>= 7;
                if n != 0 {
                    byte |= 0x80;
                }
                v.push(byte);
                if n == 0 {
                    break;
                }
            }
            assert!(decode(&v, 5 << 20).is_err(), "count {count}");
        }

        // Over LIST_MAX (64 MiB).
        let mut too_big = vec![b'x'; LIST_MAX as usize + 1];
        too_big[..NOTICE.len()].copy_from_slice(NOTICE.as_bytes());
        assert!(decode(&too_big, 5 << 20).is_err());
    }

    #[test]
    fn locate_is_fast_and_exact_for_500k_entries() {
        let n = 500_000usize;
        let size = 1 << 20; // 1 MiB each -> 500,000 MiB total
        let chunks: Vec<Chunk> = (0..n)
            .map(|i| Chunk {
                hash: Hash::from_bytes([0u8; 32]),
                size: size + (i as u64 % 97),
                key: [0u8; 32],
            })
            .collect();
        let list = ChunkList::new(chunks).unwrap();
        let total = list.len();

        let start = Instant::now();
        // Exact boundary checks and spread queries across all 500k chunks.
        assert!(locate(&list, 0..0).unwrap().is_empty());
        assert!(locate(&list, total..total).unwrap().is_empty());
        assert!(locate(&list, total..total + 1).is_err());
        assert!(locate(&list, 10..5).is_err());

        let first_end = list.chunks()[0].size;
        assert_eq!(
            locate(&list, 0..first_end).unwrap(),
            vec![Span { index: 0, range: 0..first_end }]
        );
        assert_eq!(
            locate(&list, first_end - 1..first_end + 1).unwrap(),
            vec![
                Span { index: 0, range: first_end - 1..first_end },
                Span { index: 1, range: 0..1 },
            ]
        );
        let last_len = list.chunks()[n - 1].size;
        assert_eq!(
            locate(&list, total - 1..total).unwrap(),
            vec![Span { index: n - 1, range: last_len - 1..last_len }]
        );

        let mut pos = 0u64;
        for step in 0..10_000u64 {
            pos = (pos.wrapping_add(step * 104_729 + 13)) % (total - 4096);
            let spans = locate(&list, pos..pos + 4096).unwrap();
            let covered: u64 = spans.iter().map(|s| s.range.end - s.range.start).sum();
            assert_eq!(covered, 4096);
        }
        let elapsed = start.elapsed();
        assert!(elapsed.as_secs() < 2, "10k locates on 500k entries took {elapsed:?}");
    }

    #[test]
    #[ignore = "measures"]
    fn bench_seal_chunked_200mb() {
        let dir = Scratch::new("bench");
        let src = dir.path("200m");
        let data = noise(200 << 20, 2026);
        fs::write(&src, &data).unwrap();
        let start = Instant::now();
        let mut chunks = 0usize;
        let sealed = seal_chunked(&src, &[9; 32], || false, |_, _| {
            chunks += 1;
            Ok(())
        })
        .unwrap();
        let elapsed = start.elapsed();
        let mib_s = 200.0 / elapsed.as_secs_f64();
        eprintln!(
            "seal_chunked 200 MiB: {elapsed:?} ({mib_s:.1} MiB/s), {chunks} chunks, list={} bytes",
            sealed.size
        );
    }
}
