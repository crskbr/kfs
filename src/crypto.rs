// SPDX-License-Identifier: MPL-2.0
//! Encryption for pool data: file segments, small blobs, recovery codes and
//! HPKE for sending a secret to one device. A thin layer over ring, RustCrypto
//! and hpke; BLAKE3 only derives keys. Nothing here is hand-rolled.
//!
//! File segments use ring because RustCrypto's Poly1305 has no NEON code, which
//! makes it half as fast on ARM. Both write the same bytes. Small blobs need
//! XChaCha20, which ring does not have.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Range;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail, ensure};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use data_encoding::BASE32_NOPAD;
use hpke::aead::ChaCha20Poly1305 as HpkeAead;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, single_shot_open, single_shot_seal,
};
use rand::Rng;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroize;

use crate::embedded::Problem;

pub type Key = [u8; 32];

/// Plaintext bytes per segment: small enough that a range read is cheap.
pub const SEGMENT: u64 = 64 * 1024;
/// Poly1305 tag appended to every segment.
pub const TAG: u64 = 16;
const SEALED_SEGMENT: u64 = SEGMENT + TAG;
/// Length of the X25519 ephemeral key that prefixes an HPKE message.
const ENC_LEN: usize = 32;
/// A recovery code is a 32-byte seed plus a 3-byte checksum: 56 base32 letters.
const RECOVERY_LETTERS: usize = 56;

pub fn derive(key: &Key, purpose: &str) -> Key {
    blake3::derive_key(&format!("puddle 2026 v2 {purpose}"), key)
}

/// Number of segments: an empty file still has one (empty, final) segment.
fn segments(plain: u64) -> u64 {
    plain.div_ceil(SEGMENT).max(1)
}

/// Plaintext length of segment `i`. Callers keep `i < segments(plain)`, so
/// only the final segment can be short.
fn seg_len(i: u64, plain: u64) -> u64 {
    plain.saturating_sub(i.saturating_mul(SEGMENT)).min(SEGMENT)
}

pub fn sealed_size(plain: u64) -> u64 {
    plain.saturating_add(TAG.saturating_mul(segments(plain)))
}

/// Encrypted bytes of every segment that touches `range`. The range is
/// clamped to the file; an empty range maps to an empty range.
pub fn sealed_range(range: Range<u64>, plain: u64) -> Range<u64> {
    let end = range.end.min(plain);
    let start = range.start.min(end);
    if start >= end {
        return 0..0;
    }
    let first = start / SEGMENT;
    let last = (end - 1) / SEGMENT;
    let from = first.saturating_mul(SEALED_SEGMENT);
    let to = last
        .saturating_mul(SEALED_SEGMENT)
        .saturating_add(seg_len(last, plain) + TAG);
    from..to
}

/// Nonce = segment index (u64 LE) || 3 zero bytes || 1 if this is the final
/// segment. The final flag stops a file being cut at a segment boundary.
fn chunk_nonce(index: u64, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&index.to_le_bytes());
    n[11] = u8::from(last);
    Nonce::assume_unique_for_key(n)
}

fn segment_cipher(key: &Key) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("the key is 32 bytes"))
}

/// Per-file key: bound to the content and its size, so the same content under
/// the same secret always gets the same key, and different content never does.
fn file_key(secret: &Key, plain: &[u8; 32], size: u64) -> Key {
    let mut h = blake3::Hasher::new_keyed(&derive(secret, "file key"));
    h.update(plain);
    h.update(&size.to_le_bytes());
    *h.finalize().as_bytes()
}

/// The key of a symbolic link, whose contents are its target. Its last bytes mark it as one,
/// so that whoever has the file list can tell without fetching anything. An older puddle uses
/// the key like any other and shows a file with the target in it.
fn link_key(secret: &Key, plain: &[u8; 32], size: u64) -> Key {
    let mut key = file_key(&derive(secret, "links"), plain, size);
    let mark = link_mark(&key, plain);
    key[24..].copy_from_slice(&mark);
    key
}

fn link_mark(key: &Key, plain: &[u8; 32]) -> [u8; 8] {
    let mut h = blake3::Hasher::new_derive_key("puddle 2026 v2 symbolic link");
    h.update(&key[..24]).update(plain);
    h.finalize().as_bytes()[..8].try_into().expect("8 bytes")
}

pub fn is_link_key(key: &Key, plain: &[u8; 32]) -> bool {
    key[24..] == link_mark(key, plain)
}

/// Key for one chunk of a chunked file, separated from ordinary file keys.
pub fn chunk_key(secret: &Key, plain: &[u8; 32], size: u64) -> Key {
    file_key(&derive(secret, "chunks"), plain, size)
}

/// The key of a chunk list, which also carries the chunked mark and the real file size
/// so a reader can tell from the index without fetching the list. An older puddle uses it
/// like any other key and opens the list's readable notice.
pub fn chunk_list_key(
    secret: &Key,
    list_plain: &[u8; 32],
    list_size: u64,
    file_plain: &[u8; 32],
    file_size: u64,
) -> Key {
    let mut h = blake3::Hasher::new_keyed(&derive(secret, "chunk lists"));
    h.update(list_plain);
    h.update(&list_size.to_le_bytes());
    h.update(file_plain);
    h.update(&file_size.to_le_bytes());
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&h.finalize().as_bytes()[..16]);
    let mask = u64::from_le_bytes(chunk_size_mask(&key, file_plain));
    key[16..24].copy_from_slice(&(file_size ^ mask).to_le_bytes());
    let mark = chunk_list_mark(&key, file_plain);
    key[24..].copy_from_slice(&mark);
    key
}

fn chunk_size_mask(key: &Key, plain: &[u8; 32]) -> [u8; 8] {
    let mut h = blake3::Hasher::new_derive_key("puddle 2026 v2 chunked size");
    h.update(&key[..16]).update(plain);
    h.finalize().as_bytes()[..8].try_into().expect("8 bytes")
}

fn chunk_list_mark(key: &Key, plain: &[u8; 32]) -> [u8; 8] {
    let mut h = blake3::Hasher::new_derive_key("puddle 2026 v2 chunk list");
    h.update(&key[..24]).update(plain);
    h.finalize().as_bytes()[..8].try_into().expect("8 bytes")
}

/// If `key` carries a valid chunk-list mark for `plain`, returns the real file size.
pub fn chunk_list_size(key: &Key, plain: &[u8; 32]) -> Option<u64> {
    if key[24..] != chunk_list_mark(key, plain) {
        return None;
    }
    let masked = u64::from_le_bytes(key[16..24].try_into().expect("8 bytes"));
    let mask = u64::from_le_bytes(chunk_size_mask(key, plain));
    Some(masked ^ mask)
}

pub struct SealedFile {
    pub key: Key,
    /// BLAKE3 of the plaintext.
    pub plain: [u8; 32],
    pub size: u64,
}

/// Fails soon after `stop` turns true, leaving nothing at `dst`.
pub fn seal_file(src: &Path, dst: &Path, secret: &Key, stop: impl Fn() -> bool) -> Result<SealedFile> {
    seal_file_with(src, dst, file_key, secret, || {}, stop)
}

/// Like `seal_file`, for a symbolic link. `src` holds its target.
pub fn seal_link(src: &Path, dst: &Path, secret: &Key, stop: impl Fn() -> bool) -> Result<SealedFile> {
    seal_file_with(src, dst, link_key, secret, || {}, stop)
}

/// A large file takes minutes to read. This lets a pool stop without waiting for it.
pub(crate) struct Until<R, F>(pub R, pub F);

impl<R: Read, F: Fn() -> bool> Read for Until<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1() {
            return Err(io::Error::other("stopping"));
        }
        self.0.read(buf)
    }
}

/// `between` runs after the first pass; tests use it to change the file mid-seal.
fn seal_file_with(
    src: &Path,
    dst: &Path,
    key_of: fn(&Key, &[u8; 32], u64) -> Key,
    secret: &Key,
    between: impl FnOnce(),
    stop: impl Fn() -> bool,
) -> Result<SealedFile> {
    let open = || Ok(Until(File::open(src).with_context(|| format!("open {}", src.display()))?, &stop));
    let (plain, size) = hash(&mut open()?).with_context(|| format!("read {}", src.display()))?;
    let key = key_of(secret, &plain, size);
    between();
    let mut out = create_private(dst)?;
    let result = open().and_then(|mut input| seal_pass(&mut input, &mut out, &key, size, &plain));
    finish(dst, result)?;
    Ok(SealedFile { key, plain, size })
}

/// Decrypts a whole sealed file. `plain_size` comes from the index, so it is
/// checked against the file length before anything is written.
pub fn open_file(key: &Key, plain_size: u64, src: &Path, dst: &Path, stop: impl Fn() -> bool) -> Result<()> {
    let expected = sealed_size(plain_size);
    let found = fs::metadata(src)
        .with_context(|| format!("stat {}", src.display()))?
        .len();
    if found != expected {
        return Err(anyhow!(Problem::Damaged).context(format!("{} is {found} bytes, expected {expected}", src.display())));
    }
    let mut input = Until(File::open(src).with_context(|| format!("open {}", src.display()))?, stop);
    let mut out = create_private(dst)?;
    let result = open_pass(&mut input, &mut out, key, plain_size);
    finish(dst, result)
}

/// Pass one of `seal_file`: hash the plaintext. Pass two encrypts and hashes
/// again; a mismatch means the file changed, and the two must not share a key.
fn seal_pass(
    input: &mut impl Read,
    out: &mut impl Write,
    key: &Key,
    size: u64,
    expect: &[u8; 32],
) -> Result<()> {
    let cipher = segment_cipher(key);
    let n = segments(size);
    let mut hasher = blake3::Hasher::new();
    let mut buf = Vec::with_capacity(SEALED_SEGMENT as usize);
    for i in 0..n {
        buf.clear();
        buf.resize(seg_len(i, size) as usize, 0);
        input.read_exact(&mut buf).map_err(read_err)?;
        hasher.update(&buf);
        cipher
            .seal_in_place_append_tag(chunk_nonce(i, i + 1 == n), Aad::empty(), &mut buf)
            .map_err(|_| anyhow!("encryption failed"))?;
        out.write_all(&buf)?;
    }
    let mut probe = [0u8; 1];
    ensure!(
        input.read(&mut probe)? == 0,
        "file grew while it was being sealed"
    );
    ensure!(
        hasher.finalize().as_bytes() == expect,
        "file changed while it was being sealed"
    );
    Ok(())
}

/// Encrypts a plaintext buffer in place using the segment format, growing `buf`
/// by one 16-byte tag per segment. Sealing from the last segment down lets every
/// segment shift into place without a second buffer of the same size.
pub(crate) fn seal_segments_in_place(key: &Key, buf: &mut Vec<u8>) -> Result<()> {
    let size = buf.len() as u64;
    let cipher = segment_cipher(key);
    let n = segments(size);
    let total = sealed_size(size) as usize;
    buf.resize(total, 0);
    for i in (0..n).rev() {
        let len = seg_len(i, size) as usize;
        let src = (i * SEGMENT) as usize;
        let dst = (i * SEALED_SEGMENT) as usize;
        if dst != src && len > 0 {
            buf.copy_within(src..src + len, dst);
        }
        let tag = cipher
            .seal_in_place_separate_tag(chunk_nonce(i, i + 1 == n), Aad::empty(), &mut buf[dst..dst + len])
            .map_err(|_| anyhow!("encryption failed"))?;
        buf[dst + len..dst + len + TAG as usize].copy_from_slice(tag.as_ref());
    }
    Ok(())
}

fn open_pass(input: &mut impl Read, out: &mut impl Write, key: &Key, plain: u64) -> Result<()> {
    let cipher = segment_cipher(key);
    let n = segments(plain);
    let mut buf = Vec::with_capacity(SEALED_SEGMENT as usize);
    for i in 0..n {
        buf.clear();
        buf.resize((seg_len(i, plain) + TAG) as usize, 0);
        input.read_exact(&mut buf).map_err(read_err)?;
        let plain = cipher
            .open_in_place(chunk_nonce(i, i + 1 == n), Aad::empty(), &mut buf)
            .map_err(|_| anyhow!(Problem::Damaged).context(format!("segment {i} failed to authenticate")))?;
        out.write_all(plain)?;
    }
    Ok(())
}

/// Decrypts exactly `range` of the plaintext. `sealed` must be exactly the
/// bytes `sealed_range(range, plain)` names.
pub fn open_range(key: &Key, plain: u64, range: Range<u64>, sealed: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        range.start <= range.end && range.end <= plain,
        "range is outside the file"
    );
    let needed = sealed_range(range.clone(), plain);
    ensure!(
        sealed.len() as u64 == needed.end - needed.start,
        "sealed bytes do not match the range"
    );
    if range.is_empty() {
        return Ok(Vec::new());
    }
    // Length is checked above, so the output is never larger than the input.
    let cipher = segment_cipher(key);
    let n = segments(plain);
    let mut out = Vec::with_capacity((range.end - range.start) as usize);
    let mut buf = Vec::with_capacity(sealed.len().min(SEALED_SEGMENT as usize));
    let mut pos = 0usize;
    for i in range.start / SEGMENT..=(range.end - 1) / SEGMENT {
        let len = seg_len(i, plain) as usize + TAG as usize;
        let chunk = sealed
            .get(pos..pos + len)
            .ok_or_else(|| anyhow!("sealed bytes are too short"))?;
        buf.clear();
        buf.extend_from_slice(chunk);
        let plain = cipher
            .open_in_place(chunk_nonce(i, i + 1 == n), Aad::empty(), &mut buf)
            .map_err(|_| anyhow!("segment {i} failed to authenticate"))?;
        let start = i * SEGMENT;
        let lo = range.start.max(start) - start;
        let hi = range.end.min(start + plain.len() as u64) - start;
        out.extend_from_slice(&plain[lo as usize..hi as usize]);
        pos += len;
    }
    Ok(out)
}

/// Hashes a file in one streaming pass.
pub fn hash_file(path: &Path) -> Result<([u8; 32], u64)> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    hash(&mut file).with_context(|| format!("read {}", path.display()))
}

pub(crate) fn hash(file: &mut impl Read) -> io::Result<([u8; 32], u64)> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; SEGMENT as usize];
    let mut size = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                size += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok((*hasher.finalize().as_bytes(), size))
}

/// Creates a new file readable only by its owner. Never overwrites: an
/// existing file is an error, and is not removed.
fn create_private(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create {}", path.display()))
}

/// Removes an output we created if the operation failed.
fn finish<T>(dst: &Path, result: Result<T>) -> Result<T> {
    if result.is_err() {
        let _ = fs::remove_file(dst);
    }
    result
}

fn read_err(e: io::Error) -> anyhow::Error {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        anyhow!("file is shorter than expected, or changed while it was read")
    } else {
        e.into()
    }
}

/// Encrypts a small blob. Deterministic: the nonce is a keyed hash of the
/// input, so equal inputs give equal output.
pub fn seal_bytes(key: &Key, context: &[u8], data: &[u8]) -> Vec<u8> {
    let mut h = blake3::Hasher::new_keyed(&derive(key, "nonce"));
    h.update(&(context.len() as u64).to_le_bytes());
    h.update(context);
    h.update(data);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&h.finalize().as_bytes()[..24]);
    let cipher = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(derive(key, "bytes")));
    let mut ct = data.to_vec();
    // Fails only past 256 GiB, far beyond any blob sealed here.
    cipher
        .encrypt_in_place(&XNonce::from(nonce), context, &mut ct)
        .expect("blob too large to seal");
    let mut out = Vec::with_capacity(nonce.len() + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open_bytes(key: &Key, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let Some((nonce, body)) = sealed.split_first_chunk::<24>() else {
        bail!("sealed data is too short");
    };
    let mut buf = body.to_vec();
    XChaCha20Poly1305::new(&chacha20poly1305::Key::from(derive(key, "bytes")))
        .decrypt_in_place(&XNonce::from(*nonce), context, &mut buf)
        .map_err(|_| anyhow!("wrong key or context, or the data was changed"))?;
    Ok(buf)
}

/// A device's X25519 key, used to receive secrets sealed to it.
#[derive(Clone)]
pub struct SealKey {
    secret: [u8; 32],
}

impl Drop for SealKey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl SealKey {
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Self { secret }
    }

    /// Deterministic: the same seed gives the same key (RFC 9180 DeriveKeyPair).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (sk, _) = X25519HkdfSha256::derive_keypair(seed);
        Self {
            secret: to_array(&sk.to_bytes()),
        }
    }

    pub fn to_bytes(&self) -> Key {
        self.secret
    }

    pub fn from_bytes(bytes: &Key) -> Self {
        Self { secret: *bytes }
    }

    pub fn public(&self) -> [u8; 32] {
        let pk = X25519HkdfSha256::sk_to_pk(&self.private());
        to_array(&pk.to_bytes())
    }

    fn private(&self) -> <X25519HkdfSha256 as Kem>::PrivateKey {
        // Any 32 bytes are accepted (they are clamped), so this cannot fail.
        <<X25519HkdfSha256 as Kem>::PrivateKey as Deserializable>::from_bytes(&self.secret)
            .expect("32 bytes is always a valid X25519 key")
    }

    /// Opens what `seal_to` produced for this key's public half.
    pub fn open(&self, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        ensure!(sealed.len() >= ENC_LEN, "sealed key is too short");
        let (enc, body) = sealed.split_at(ENC_LEN);
        let enc = <<X25519HkdfSha256 as Kem>::EncappedKey as Deserializable>::from_bytes(enc)
            .map_err(|_| anyhow!("bad key encapsulation"))?;
        single_shot_open::<HpkeAead, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &self.private(),
            &enc,
            context,
            body,
            &[],
        )
        .map_err(|_| anyhow!("cannot open: wrong key or context, or the data was changed"))
    }
}

/// HPKE base mode (X25519, HKDF-SHA256, ChaCha20-Poly1305). Output is the
/// ephemeral key followed by the ciphertext.
pub fn seal_to(public: &[u8; 32], context: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let pk = <<X25519HkdfSha256 as Kem>::PublicKey as Deserializable>::from_bytes(public)
        .map_err(|_| anyhow!("bad public key"))?;
    let (enc, ct) = single_shot_seal::<HpkeAead, HkdfSha256, X25519HkdfSha256>(
        &OpModeS::Base,
        &pk,
        context,
        data,
        &[],
    )
    .map_err(|_| anyhow!("seal failed"))?;
    let mut out = Vec::with_capacity(ENC_LEN + ct.len());
    out.extend_from_slice(enc.to_bytes().as_slice());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// For tests, what the browser does with it.
#[cfg(all(test, feature = "service"))]
pub fn open_p256(secret: &[u8], context: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    use hpke::{aead::AesGcm256, kem::DhP256HkdfSha256};
    let sk = <<DhP256HkdfSha256 as Kem>::PrivateKey as Deserializable>::from_bytes(secret).map_err(|_| anyhow!("bad key"))?;
    let (enc, body) = sealed.split_at_checked(65).context("too short")?;
    let enc = <<DhP256HkdfSha256 as Kem>::EncappedKey as Deserializable>::from_bytes(enc).map_err(|_| anyhow!("bad enc"))?;
    single_shot_open::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(&OpModeR::Base, &sk, &enc, context, body, aad)
        .map_err(|_| anyhow!("cannot open"))
}

/// The same for a browser, which has P-256 and AES-256-GCM but not the above.
#[cfg(feature = "service")]
pub fn seal_to_p256(public: &[u8], context: &[u8], data: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    use hpke::{aead::AesGcm256, kem::DhP256HkdfSha256};
    let pk = <<DhP256HkdfSha256 as Kem>::PublicKey as Deserializable>::from_bytes(public)
        .map_err(|_| anyhow!("bad public key"))?;
    let (enc, ct) = single_shot_seal::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(&OpModeS::Base, &pk, context, data, aad)
        .map_err(|_| anyhow!("seal failed"))?;
    Ok([enc.to_bytes().as_slice(), &ct].concat())
}

fn to_array(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes); // always 32 bytes: X25519 keys
    out
}

fn recovery_checksum(seed: &[u8; 32]) -> [u8; 3] {
    let d = derive(seed, "recovery code");
    [d[0], d[1], d[2]]
}

/// Base32 (A-Z, 2-7), groups of four joined by '-'.
pub fn recovery_encode(seed: &[u8; 32]) -> String {
    let mut bytes = [0u8; 35];
    bytes[..32].copy_from_slice(seed);
    bytes[32..].copy_from_slice(&recovery_checksum(seed));
    let letters = BASE32_NOPAD.encode(&bytes);
    bytes.zeroize();
    let mut out = String::with_capacity(RECOVERY_LETTERS + RECOVERY_LETTERS / 4);
    for (i, c) in letters.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// Accepts any case, spaces and dashes. A typo is reported as an error.
pub fn recovery_decode(code: &str) -> Result<[u8; 32]> {
    let letters: Vec<u8> = code
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    ensure!(
        letters.len() == RECOVERY_LETTERS,
        "recovery code has {} letters, expected {RECOVERY_LETTERS}",
        letters.len()
    );
    let mut bytes = BASE32_NOPAD
        .decode(&letters)
        .map_err(|_| anyhow!("recovery code has a character that is not A-Z or 2-7"))?;
    let result = match bytes.split_first_chunk::<32>() {
        Some((seed, check)) if check == &recovery_checksum(seed)[..] => Ok(*seed),
        _ => Err(anyhow!("recovery code does not match: check it for a typo")),
    };
    bytes.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const SIZES: [u64; 6] = [0, 1, SEGMENT - 1, SEGMENT, SEGMENT + 1, 3 * SEGMENT + 7];

    /// Scratch directory under the system temp dir, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("puddle-crypto-{}-{name}", std::process::id()));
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

    /// Xorshift, so every failure reproduces.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed | 1;
        (0..len).map(|_| next(&mut s) as u8).collect()
    }

    #[test]
    fn sizes_follow_the_layout() {
        assert_eq!(sealed_size(0), 16);
        assert_eq!(sealed_size(1), 17);
        assert_eq!(sealed_size(SEGMENT), SEGMENT + 16);
        assert_eq!(sealed_size(SEGMENT + 1), SEGMENT + 1 + 32);
        assert_eq!(sealed_size(3 * SEGMENT + 7), 3 * SEGMENT + 7 + 64);
        let plain = 3 * SEGMENT + 7;
        assert_eq!(sealed_range(0..plain, plain), 0..sealed_size(plain));
        assert_eq!(
            sealed_range(SEGMENT + 5..SEGMENT + 6, plain),
            SEALED_SEGMENT..2 * SEALED_SEGMENT
        );
        assert_eq!(sealed_range(5..5, 100), 0..0);
        assert_eq!(sealed_range(0..0, 0), 0..0);
    }

    #[test]
    fn file_roundtrip_for_each_size() {
        let dir = Scratch::new("roundtrip");
        for size in SIZES {
            let data = noise(size as usize, size + 1);
            let src = dir.path("src");
            let dst = dir.path(&format!("sealed-{size}"));
            let back = dir.path(&format!("back-{size}"));
            fs::write(&src, &data).unwrap();
            let sealed = seal_file(&src, &dst, &[1; 32], || false).unwrap();
            assert_eq!(sealed.size, size);
            assert_eq!(sealed.plain, *blake3::hash(&data).as_bytes());
            let meta = fs::metadata(&dst).unwrap();
            assert_eq!(meta.len(), sealed_size(size));
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            open_file(&sealed.key, size, &dst, &back, || false).unwrap();
            assert_eq!(fs::read(&back).unwrap(), data, "size {size}");
        }
    }

    #[test]
    fn ranges_match_the_plaintext() {
        let dir = Scratch::new("ranges");
        for size in SIZES {
            let data = noise(size as usize, 7 + size);
            let src = dir.path("src");
            let dst = dir.path(&format!("ranges-{size}"));
            fs::write(&src, &data).unwrap();
            let sealed = seal_file(&src, &dst, &[2; 32], || false).unwrap();
            let bytes = fs::read(&dst).unwrap();

            let edge = SEGMENT.min(size);
            let mut ranges: Vec<Range<u64>> = vec![0..size, 0..0, size..size];
            ranges.push(edge.saturating_sub(3)..(edge + 3).min(size));
            let mut state = size + 99;
            if size > 0 {
                for _ in 0..50 {
                    let a = next(&mut state) % (size + 1);
                    let len = next(&mut state) % (size - a + 1);
                    ranges.push(a..a + len);
                }
            }
            for r in ranges {
                let want = &data[r.start as usize..r.end as usize];
                let sr = sealed_range(r.clone(), size);
                let got = open_range(
                    &sealed.key,
                    size,
                    r.clone(),
                    &bytes[sr.start as usize..sr.end as usize],
                )
                .unwrap();
                assert_eq!(got, want, "size {size} range {r:?}");
            }
        }
    }

    #[test]
    fn tampering_reordering_and_truncation_fail() {
        let dir = Scratch::new("tamper");
        let size = 3 * SEGMENT + 7;
        let data = noise(size as usize, 3);
        let src = dir.path("src");
        let dst = dir.path("sealed");
        let tampered = dir.path("tampered");
        let back = dir.path("back");
        fs::write(&src, &data).unwrap();
        let key = seal_file(&src, &dst, &[3; 32], || false).unwrap().key;
        let bytes = fs::read(&dst).unwrap();
        let seg = SEALED_SEGMENT as usize;

        // Every byte of a tiny file; a spread plus each segment's edges for a big one.
        let mut positions: std::collections::BTreeSet<usize> =
            (0..bytes.len()).step_by(bytes.len() / 40 + 1).collect();
        for k in 0..4 {
            positions.insert(k * seg);
            positions.insert(k * seg + seg - 1);
        }
        positions.retain(|&p| p < bytes.len());
        for pos in &positions {
            let mut t = bytes.clone();
            t[*pos] ^= 0x01;
            fs::write(&tampered, &t).unwrap();
            assert!(
                open_file(&key, size, &tampered, &back, || false).is_err(),
                "byte {pos}"
            );
        }
        for size in [0u64, 1] {
            let src = dir.path(&format!("tiny-{size}"));
            let dst = dir.path(&format!("tiny-sealed-{size}"));
            fs::write(&src, noise(size as usize, 5)).unwrap();
            let k = seal_file(&src, &dst, &[3; 32], || false).unwrap().key;
            let b = fs::read(&dst).unwrap();
            for pos in 0..b.len() {
                let mut t = b.clone();
                t[pos] ^= 0x80;
                fs::write(&tampered, &t).unwrap();
                assert!(open_file(&k, size, &tampered, &back, || false).is_err());
            }
        }

        // Swapping two full segments: each is authenticated by its index.
        let mut swapped = bytes.clone();
        let (a, b) = swapped.split_at_mut(seg);
        a[..seg].swap_with_slice(&mut b[..seg]);
        fs::write(&tampered, &swapped).unwrap();
        assert!(open_file(&key, size, &tampered, &back, || false).is_err());

        // Cutting after segment 1 and claiming 2 segments: segment 1 was not
        // sealed as the final one, so its flag does not verify.
        fs::write(&tampered, &bytes[..2 * seg]).unwrap();
        assert!(open_file(&key, 2 * SEGMENT, &tampered, &back, || false).is_err());
        // Claiming the true size of a truncated file fails on length.
        assert!(open_file(&key, size, &tampered, &back, || false).is_err());

        // Wrong key, on both paths.
        assert!(open_file(&[9; 32], size, &dst, &back, || false).is_err());
        assert!(open_range(&[9; 32], size, 0..size, &bytes).is_err());
        assert!(!back.exists());
    }

    #[test]
    fn sealing_is_deterministic_and_bound_to_the_secret() {
        let dir = Scratch::new("determinism");
        let src = dir.path("src");
        fs::write(&src, noise(SEGMENT as usize + 5, 11)).unwrap();
        let a = seal_file(&src, &dir.path("a"), &[4; 32], || false).unwrap();
        let b = seal_file(&src, &dir.path("b"), &[4; 32], || false).unwrap();
        assert_eq!(a.key, b.key);
        assert_eq!(
            fs::read(dir.path("a")).unwrap(),
            fs::read(dir.path("b")).unwrap()
        );
        let c = seal_file(&src, &dir.path("c"), &[5; 32], || false).unwrap();
        assert_ne!(a.key, c.key);
        assert_ne!(
            fs::read(dir.path("a")).unwrap(),
            fs::read(dir.path("c")).unwrap()
        );
    }

    #[test]
    fn links_are_marked_and_open_like_files() {
        let dir = Scratch::new("links");
        let (src, a, b, out) = (dir.path("src"), dir.path("a"), dir.path("b"), dir.path("out"));
        fs::write(&src, "../docs/plan.txt").unwrap();
        let link = seal_link(&src, &a, &[5; 32], || false).unwrap();
        let file = seal_file(&src, &b, &[5; 32], || false).unwrap();
        assert!(is_link_key(&link.key, &link.plain) && !is_link_key(&file.key, &file.plain));
        assert_eq!(link.plain, file.plain);
        assert_ne!(fs::read(&a).unwrap(), fs::read(&b).unwrap());
        // As an older puddle does.
        open_file(&link.key, link.size, &a, &out, || false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"../docs/plan.txt");
        // The mark is of no use with other contents.
        assert!(!is_link_key(&link.key, &[1; 32]));
    }

    #[test]
    fn seal_file_detects_a_change_between_passes() {
        let dir = Scratch::new("changed");
        let src = dir.path("src");
        let dst = dir.path("dst");
        fs::write(&src, noise(1000, 2)).unwrap();

        // Same length, different content.
        let r = seal_file_with(&src, &dst, file_key, &[6; 32], || {
            fs::write(&src, noise(1000, 4)).unwrap()
        }, || false);
        assert!(r.is_err());
        assert!(!dst.exists());

        // Grown between the passes.
        let r = seal_file_with(&src, &dst, file_key, &[6; 32], || {
            OpenOptions::new()
                .append(true)
                .open(&src)
                .unwrap()
                .write_all(b"more")
                .unwrap()
        }, || false);
        assert!(r.is_err());
        assert!(!dst.exists());

        // Shrunk between the passes.
        let r = seal_file_with(&src, &dst, file_key, &[6; 32], || fs::write(&src, b"short").unwrap(), || false);
        assert!(r.is_err());
        assert!(!dst.exists());

        // An unchanged file seals fine.
        fs::write(&src, noise(1000, 6)).unwrap();
        seal_file(&src, &dst, &[6; 32], || false).unwrap();
    }

    /// Pools mix puddle versions, and older ones seal segments with RustCrypto.
    #[test]
    fn segments_match_rustcrypto() {
        use chacha20poly1305::ChaCha20Poly1305;
        let dir = Scratch::new("rustcrypto");
        for (k, size) in SIZES.into_iter().enumerate() {
            let data = noise(size as usize, 21 + k as u64);
            let (src, dst) = (dir.path(&format!("src{k}")), dir.path(&format!("dst{k}")));
            fs::write(&src, &data).unwrap();
            let key = seal_file(&src, &dst, &[6; 32], || false).unwrap().key;

            let cipher = ChaCha20Poly1305::new(&chacha20poly1305::Key::from(key));
            let n = segments(size);
            let mut expected = Vec::new();
            for i in 0..n {
                let start = (i * SEGMENT) as usize;
                let mut buf = data[start..start + seg_len(i, size) as usize].to_vec();
                let mut nonce = [0u8; 12];
                nonce[..8].copy_from_slice(&i.to_le_bytes());
                nonce[11] = u8::from(i + 1 == n);
                cipher
                    .encrypt_in_place(&chacha20poly1305::Nonce::from(nonce), b"", &mut buf)
                    .unwrap();
                expected.extend_from_slice(&buf);
            }
            assert!(fs::read(&dst).unwrap() == expected, "size {size}");
            let back = dir.path(&format!("back{k}"));
            open_file(&key, size, &dst, &back, || false).unwrap();
            assert!(fs::read(&back).unwrap() == data);
        }
    }

    #[test]
    fn existing_destination_is_never_overwritten() {
        let dir = Scratch::new("existing");
        let src = dir.path("src");
        let dst = dir.path("dst");
        fs::write(&src, b"new data").unwrap();
        fs::write(&dst, b"keep me").unwrap();
        assert!(seal_file(&src, &dst, &[1; 32], || false).is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"keep me");
    }

    #[test]
    fn a_stop_in_either_pass_leaves_no_output() {
        use std::cell::Cell;
        let dir = Scratch::new("stop");
        let (src, dst) = (dir.path("src"), dir.path("dst"));
        fs::write(&src, noise(3 * SEGMENT as usize, 1)).unwrap();
        for after in [1, 6] {
            let (reads, sealing) = (Cell::new(0), Cell::new(false));
            let stop = || {
                reads.set(reads.get() + 1);
                sealing.set(dst.exists());
                reads.get() > after
            };
            assert!(seal_file(&src, &dst, &[1; 32], stop).is_err());
            assert_eq!(sealing.get(), after == 6);
            assert!(!dst.exists());
        }
        let sealed = seal_file(&src, &dst, &[1; 32], || false).unwrap();
        let back = dir.path("back");
        assert!(open_file(&sealed.key, sealed.size, &dst, &back, || true).is_err());
        assert!(!back.exists());
    }

    #[test]
    fn recovery_code_roundtrip_and_typos() {
        let seed: [u8; 32] = noise(32, 11).try_into().unwrap();
        let code = recovery_encode(&seed);
        assert_eq!(code.len(), RECOVERY_LETTERS + 13);
        assert!(code.split('-').all(|g| g.len() == 4));
        assert!(
            code.chars()
                .all(|c| c == '-' || c.is_ascii_uppercase() || ('2'..='7').contains(&c))
        );
        assert_eq!(recovery_decode(&code).unwrap(), seed);
        assert_eq!(
            recovery_decode(&code.to_lowercase().replace('-', " ")).unwrap(),
            seed
        );
        assert_eq!(recovery_decode(&code.replace('-', "")).unwrap(), seed);

        // Every single-letter typo is caught.
        let letters: Vec<char> = code.chars().filter(|c| *c != '-').collect();
        let alphabet: Vec<char> = ('A'..='Z').chain('2'..='7').collect();
        for i in 0..letters.len() {
            for &c in &alphabet {
                if c == letters[i] {
                    continue;
                }
                let mut typo = letters.clone();
                typo[i] = c;
                let typo: String = typo.into_iter().collect();
                assert!(
                    recovery_decode(&typo).is_err(),
                    "typo at {i} to {c} accepted"
                );
            }
        }
        assert!(recovery_decode("ABCD").is_err());
        assert!(recovery_decode(&"0".repeat(RECOVERY_LETTERS)).is_err());
    }

    #[test]
    fn seal_to_roundtrip_and_rejects_wrong_key_or_context() {
        let device = SealKey::from_seed(&[3; 32]);
        let pk = device.public();
        assert_eq!(SealKey::from_seed(&[3; 32]).public(), pk);
        assert_ne!(SealKey::generate().public(), pk);
        assert_eq!(SealKey::from_bytes(&device.to_bytes()).public(), pk);

        let sealed = seal_to(&pk, b"ctx", b"the pool key").unwrap();
        assert_eq!(device.open(b"ctx", &sealed).unwrap(), b"the pool key");
        assert!(device.open(b"other", &sealed).is_err());
        assert!(SealKey::generate().open(b"ctx", &sealed).is_err());
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(device.open(b"ctx", &bad).is_err());
        assert!(device.open(b"ctx", &sealed[..10]).is_err());
        assert_ne!(
            seal_to(&pk, b"ctx", b"x").unwrap(),
            seal_to(&pk, b"ctx", b"x").unwrap()
        );
    }

    #[test]
    fn seal_bytes_is_deterministic_and_authenticated() {
        let key = [9; 32];
        let a = seal_bytes(&key, b"ctx", b"hello");
        assert_eq!(a, seal_bytes(&key, b"ctx", b"hello"));
        assert_ne!(a, seal_bytes(&key, b"ctx", b"hellp"));
        assert_eq!(open_bytes(&key, b"ctx", &a).unwrap(), b"hello");
        assert!(open_bytes(&[8; 32], b"ctx", &a).is_err());
        assert!(open_bytes(&key, b"cty", &a).is_err());
        let mut bad = a.clone();
        bad[30] ^= 1;
        assert!(open_bytes(&key, b"ctx", &bad).is_err());
        assert!(open_bytes(&key, b"ctx", &a[..39]).is_err());

        let empty = seal_bytes(&key, b"", b"");
        assert_eq!(empty.len(), 24 + 16);
        assert!(open_bytes(&key, b"", &empty).unwrap().is_empty());
    }

    #[test]
    fn hostile_sizes_and_bytes_never_panic() {
        let key = [1; 32];
        assert_eq!(sealed_size(u64::MAX), u64::MAX);
        let _ = sealed_range(0..u64::MAX, u64::MAX);
        let _ = sealed_range(u64::MAX - 1..u64::MAX, u64::MAX);
        assert!(open_range(&key, u64::MAX, 0..u64::MAX, &[]).is_err());
        assert!(open_range(&key, 10, std::ops::Range { start: 5, end: 3 }, &[]).is_err());
        assert!(open_range(&key, 10, 0..11, &[]).is_err());
        assert!(open_range(&key, 1 << 50, (1 << 49)..(1 << 49) + 10, &[0; 100]).is_err());

        let dir = Scratch::new("hostile");
        let src = dir.path("src");
        fs::write(&src, b"abc").unwrap();
        assert!(open_file(&key, u64::MAX, &src, &dir.path("out"), || false).is_err());
        assert!(open_file(&key, 3, &src, &dir.path("out2"), || false).is_err());
        assert!(!dir.path("out").exists());

        assert!(recovery_decode("").is_err());
        assert!(recovery_decode(&"A".repeat(100_000)).is_err());
        assert!(recovery_decode("\u{e9}\u{1f600}").is_err());
        assert!(open_bytes(&key, b"", &[0xff; 5]).is_err());
        assert!(open_bytes(&key, b"", &vec![0xff; 100_000]).is_err());
        assert!(SealKey::from_bytes(&key).open(b"", &[0xff; 3]).is_err());
        assert!(SealKey::from_bytes(&key).open(b"", &[0; 100]).is_err());
    }

    #[test]
    fn derived_keys_are_separated() {
        assert_ne!(derive(&[1; 32], "file key"), derive(&[1; 32], "nonce"));
        assert_ne!(derive(&[1; 32], "a"), derive(&[2; 32], "a"));
    }

    #[test]
    fn chunk_list_keys_carry_mark_and_real_size() {
        let secret = [7; 32];
        let list_plain = *blake3::hash(b"chunk list plaintext").as_bytes();
        let file_plain = *blake3::hash(b"whole file plaintext").as_bytes();
        let file_size = 10 << 20;
        let list_size = 512;

        let key = chunk_list_key(&secret, &list_plain, list_size, &file_plain, file_size);
        assert_eq!(chunk_list_size(&key, &file_plain), Some(file_size));
        assert!(!is_link_key(&key, &file_plain));
        // Wrong file hash, tampered key byte, ordinary key and link key all fail the mark.
        assert_eq!(chunk_list_size(&key, &[1; 32]), None);
        for pos in 0..32 {
            let mut bad = key;
            bad[pos] ^= 1;
            assert_eq!(chunk_list_size(&bad, &file_plain), None, "byte {pos}");
        }
        let plain_key = file_key(&secret, &file_plain, file_size);
        assert_eq!(chunk_list_size(&plain_key, &file_plain), None);
        let lkey = link_key(&secret, &file_plain, 32);
        assert_eq!(chunk_list_size(&lkey, &file_plain), None);
        // Bound to secret, list contents, list size, file hash and file size.
        assert_ne!(key, chunk_list_key(&[8; 32], &list_plain, list_size, &file_plain, file_size));
        assert_ne!(key, chunk_list_key(&secret, &[2; 32], list_size, &file_plain, file_size));
        assert_ne!(key, chunk_list_key(&secret, &list_plain, list_size + 1, &file_plain, file_size));
        assert_ne!(key, chunk_list_key(&secret, &list_plain, list_size, &[3; 32], file_size));
        assert_ne!(key, chunk_list_key(&secret, &list_plain, list_size, &file_plain, file_size + 1));
        // Chunk keys are domain-separated from ordinary file keys.
        assert_ne!(chunk_key(&secret, &file_plain, 4096), file_key(&secret, &file_plain, 4096));
    }

    #[test]
    fn seal_segments_in_place_matches_seal_file() {
        let dir = Scratch::new("inplace");
        for size in SIZES {
            let data = noise(size as usize, 31 + size);
            let src = dir.path(&format!("src-{size}"));
            let dst = dir.path(&format!("dst-{size}"));
            fs::write(&src, &data).unwrap();
            let sealed = seal_file(&src, &dst, &[9; 32], || false).unwrap();
            let mut buf = data.clone();
            seal_segments_in_place(&sealed.key, &mut buf).unwrap();
            assert_eq!(buf, fs::read(&dst).unwrap(), "size {size}");
        }
    }
}
