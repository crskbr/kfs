// SPDX-License-Identifier: MPL-2.0
//! A person's credential, independent of any pool or device. Native apps can keep
//! the opaque record in a synchronizable store. The CLI keeps one per puddle home.
use std::{
    fs::{self, File},
    io::{BufRead, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use data_encoding::BASE32_NOPAD;
use iroh::{EndpointId, SecretKey};
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, open, openat, renameat_with, unlinkat};
use zeroize::Zeroizing;

use crate::layout;

const FILE: &str = "identity.bin";
const MAGIC: &[u8; 4] = b"PDU1";
const MAX_RECORD: usize = 4 + 32 + 64 + 32;
const PREFIX: &[u8] = b"puddle-user-1-";
const INVALID: &str = "the personal identity is damaged or has an unknown format";
const BAD_BACKUP: &str = "expected a personal recovery code from puddle identity backup";

/// Never serialize this as JSON. Only the name and public ID may be displayed.
pub struct Identity {
    key: SecretKey,
    name: String,
}

fn check_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty() && name.len() <= 64 && name.trim() == name
        && !name.chars().any(char::is_control),
        "choose a name of 1–64 bytes without control characters or surrounding spaces");
    Ok(())
}

impl Identity {
    pub fn generate(name: &str) -> Result<Self> {
        let name = layout::nfc(name);
        check_name(&name)?;
        Ok(Self { name, key: SecretKey::generate() })
    }

    pub fn name(&self) -> &str { &self.name }

    pub fn id(&self) -> EndpointId { self.signing_key().public() }

    pub(crate) fn signing_key(&self) -> &SecretKey { &self.key }

    /// Version, Ed25519 seed, NFC display name, checksum. The checksum catches
    /// damaged records. Trust comes from the public ID in a membership grant.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut record = Zeroizing::new(Vec::with_capacity(MAX_RECORD));
        record.extend_from_slice(MAGIC);
        record.extend_from_slice(&*Zeroizing::new(self.key.to_bytes()));
        record.extend_from_slice(self.name.as_bytes());
        let checksum = blake3::hash(&record);
        record.extend_from_slice(checksum.as_bytes());
        record
    }

    pub fn decode(record: &[u8]) -> Result<Self> {
        ensure!((69..=MAX_RECORD).contains(&record.len()) && record.starts_with(MAGIC), INVALID);
        let (body, checksum) = record.split_at(record.len() - 32);
        ensure!(blake3::hash(body).as_bytes() == checksum, INVALID);
        let (seed, label) = body[4..].split_first_chunk::<32>().context(INVALID)?;
        let name = std::str::from_utf8(label).context(INVALID)?;
        check_name(name)?;
        ensure!(layout::nfc(name) == name, INVALID);
        Ok(Self { key: SecretKey::from_bytes(seed), name: name.to_owned() })
    }

    /// Never replace an existing credential, even an unreadable or damaged one.
    pub fn save(&self, base: &Path) -> Result<()> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
        publish(&base.join(FILE), &self.encode())
            .context("could not create a personal identity, check for an existing one with puddle identity")
    }

    pub fn load(base: &Path) -> Result<Self> {
        Self::load_optional(base)?.context("no local personal identity, use puddle identity create or recover to set one up")
    }

    /// Only a missing record means no identity. Never offer to replace a damaged one.
    pub fn load_optional(base: &Path) -> Result<Option<Self>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let file = match open(base.join(FILE), flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e).context("cannot open the local personal identity"),
        };
        let meta = file.metadata()?;
        ensure!(meta.is_file() && meta.mode() & 0o077 == 0, "identity.bin must be a private file (mode 600)");
        let mut record = Zeroizing::new(Vec::with_capacity(MAX_RECORD + 1));
        file.take((MAX_RECORD + 1) as u64).read_to_end(&mut record)?;
        Self::decode(&record).map(Some)
    }

    pub fn forget(base: &Path, expected: &str) -> Result<()> {
        // Serialize removals so a second forget cannot delete a replacement
        // created between the ID check and unlink.
        let dir = File::open(base)?;
        dir.lock()?;
        ensure!(Self::load(base)?.id().to_string() == expected, "the full public ID must match puddle identity");
        fs::remove_file(base.join(FILE))?;
        dir.sync_all()?;
        Ok(())
    }

    /// Keep the personal backup distinct from pool recovery codes and invites.
    pub fn backup(&self, path: &Path) -> Result<()> {
        let record = self.encode();
        let mut code = Zeroizing::new(vec![b'\n'; PREFIX.len() + BASE32_NOPAD.encode_len(record.len()) + 1]);
        code[..PREFIX.len()].copy_from_slice(PREFIX);
        let end = code.len() - 1;
        BASE32_NOPAD.encode_mut(&record, &mut code[PREFIX.len()..end]);
        publish(path, &code).context("could not write the personal recovery file, choose a new file")
    }

    pub fn recover(input: impl BufRead) -> Result<Self> {
        let mut code = Zeroizing::new(Vec::with_capacity(256));
        input.take(256).read_until(b'\n', &mut code)?;
        let letters = code.trim_ascii().strip_prefix(PREFIX).context(BAD_BACKUP)?;
        let size = BASE32_NOPAD.decode_len(letters.len()).map_err(|_| anyhow::anyhow!(BAD_BACKUP))?;
        let mut record = Zeroizing::new(vec![0; size]);
        BASE32_NOPAD.decode_mut(letters, &mut record).map_err(|_| anyhow::anyhow!(BAD_BACKUP))?;
        Self::decode(&record)
    }
}

/// Write and flush privately, then make the complete file visible in one step.
/// Checking for existence before a regular rename would let two creators race.
fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    let path = std::path::absolute(path)?;
    let parent = path.parent().context("missing parent directory")?;
    let dir = File::open(parent)?;
    let tmp = format!(".puddle-{:032x}.tmp", rand::random::<u128>());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    let mut file = File::from(openat(&dir, &tmp, flags, Mode::RUSR | Mode::WUSR)?);
    let result = (|| {
        ensure!(file.metadata()?.mode() & 0o077 == 0, "the destination must support private files");
        file.write_all(bytes)?;
        file.sync_all()?;
        renameat_with(&dir, &tmp, &dir, path.file_name().context("missing file name")?, RenameFlags::NOREPLACE)?;
        dir.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(&dir, &tmp, AtFlags::empty());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::{PermissionsExt, symlink}, thread};

    fn home() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("puddle-identity-{:032x}", rand::random::<u128>()))
    }

    #[test]
    fn private_record_round_trip_and_damage() {
        let person = Identity::generate("Rene\u{301}e").unwrap();
        assert_eq!(person.name(), "Renée");
        let mut record = person.encode();
        let copy = Identity::decode(&record).unwrap();
        assert_eq!(copy.name(), person.name());
        assert_eq!(copy.id(), person.id());
        for i in 0..record.len() {
            assert!(Identity::decode(&record[..i]).is_err());
            record[i] ^= 1;
            assert!(Identity::decode(&record).is_err());
            record[i] ^= 1;
        }
        for name in ["", " space", "space ", "a\nb", &"x".repeat(65)] {
            assert!(Identity::generate(name).is_err());
        }
    }

    #[test]
    fn private_backup_restores_name_and_key_and_never_replaces_a_file() {
        let base = home();
        let person = Identity::generate(&"a".repeat(64)).unwrap();
        person.save(&base).unwrap();
        let copy = base.join("copy");
        person.backup(&copy).unwrap();
        let other = Identity::generate("other").unwrap();
        assert!(other.backup(&copy).is_err());
        assert!(other.save(&base).is_err());
        for path in [&copy, &base.join(FILE)] {
            assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        }
        assert!(Identity::forget(&base, &other.id().to_string()).is_err());
        assert_eq!(Identity::load(&base).unwrap().id(), person.id());
        Identity::forget(&base, &person.id().to_string()).unwrap();
        assert!(Identity::load(&base).is_err());

        let mut bytes = fs::read(copy).unwrap();
        let restored = Identity::recover(&bytes[..]).unwrap();
        assert_eq!(restored.name(), person.name());
        restored.save(&base).unwrap();
        assert_eq!(Identity::load(&base).unwrap().id(), person.id());
        bytes[32] ^= 1;
        assert!(Identity::recover(&bytes[..]).is_err());
        let pool = crate::crypto::recovery_encode(&[42; 32]);
        assert!(Identity::recover(pool.as_bytes()).is_err());
        assert!(Identity::recover(&[b'a'; 10_000][..]).is_err());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn concurrent_creators_cannot_replace_each_other() {
        let base = home();
        thread::scope(|s| {
            let handles: Vec<_> = (0..8).map(|_| s.spawn(|| {
                let person = Identity::generate("same name").unwrap();
                person.save(&base).ok().map(|()| person.id())
            })).collect();
            let winners: Vec<_> = handles.into_iter().filter_map(|h| h.join().unwrap()).collect();
            assert_eq!(winners, [Identity::load(&base).unwrap().id()]);
        });
        assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn refuse_damaged_public_or_linked_files() {
        let base = home();
        assert!(Identity::load_optional(&base).unwrap().is_none());
        let person = Identity::generate("Chris").unwrap();
        person.save(&base).unwrap();
        assert_eq!(Identity::load_optional(&base).unwrap().unwrap().id(), person.id());
        let file = base.join(FILE);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Identity::load(&base).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&file, b"broken").unwrap();
        assert!(Identity::load_optional(&base).is_err());
        assert!(Identity::load(&base).is_err());
        assert!(person.save(&base).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"broken");
        fs::remove_file(&file).unwrap();
        symlink("missing", &file).unwrap();
        assert!(person.save(&base).is_err());
        assert!(Identity::load(&base).is_err());
        fs::remove_dir_all(base).unwrap();
    }
}
