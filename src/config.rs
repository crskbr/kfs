// SPDX-License-Identifier: MPL-2.0
//! On-disk identity and pool membership, plus the invite ticket format.
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail};
use iroh::{EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    crypto::SealKey,
    members::{Device, Log, Role},
};

/// An invite. It lets one device (or as many as the admin chose) ask to join.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ticket {
    pub pool: EndpointId,
    pub name: String,
    /// None in an address, which only says where to find the pool.
    pub invite: Option<Invite>,
    pub peers: Vec<EndpointAddr>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Invite {
    pub seed: [u8; 32],
    pub role: Role,
    pub expires: u64,
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite").field("role", &self.role).field("expires", &self.expires).finish_non_exhaustive()
    }
}

impl Drop for Invite {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// Durable storage for one device's private keys per pool copy. Implementations must
/// atomically replace a record on save. Deleting an absent record must succeed.
/// The id is a random, public string. Record bytes are opaque to the implementation.
pub trait KeyStore: Send + Sync {
    fn load(&self, id: &str) -> Result<Option<Vec<u8>>>;
    fn save(&self, id: &str, record: &[u8]) -> Result<()>;
    fn delete(&self, id: &str) -> Result<()>;
}

#[derive(Clone)]
struct ExternalKeys {
    id: String,
    store: Arc<dyn KeyStore>,
}

#[derive(Serialize, Deserialize)]
struct PendingInvite {
    id: EndpointId,
    role: Role,
    expires: u64,
}

#[derive(Serialize, Deserialize)]
struct ExternalConfig {
    pool: EndpointId,
    name: String,
    device: String,
    peers: Vec<EndpointAddr>,
    joining: Option<PendingInvite>,
    key_store_id: String,
    node_id: EndpointId,
    seal_public: [u8; 32],
}

#[derive(Deserialize)]
pub(crate) struct Metadata {
    pub pool: EndpointId,
    pub name: String,
    // Detect even null or malformed markers, rather than falling back to inline keys.
    #[serde(default, deserialize_with = "store_id")]
    key_store_id: Option<String>,
}

fn store_id<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    let id = String::deserialize(d)?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(serde::de::Error::custom("invalid key store id"));
    }
    Ok(Some(id))
}

impl Metadata {
    fn check_store(&self, store: Option<&dyn KeyStore>) -> Result<()> {
        match (&self.key_store_id, store) {
            (None, Some(_)) => bail!("this pool keeps its keys in config.json; open it with the default key store"),
            (Some(_), None) => bail!("this pool uses an external key store; open it with that key store"),
            _ => Ok(()),
        }
    }
}

const BAD_KEYS: &str = "this copy of the pool cannot be used on this device because its keys are missing or damaged; join again";

#[derive(Debug)]
pub struct MissingKeys;

impl std::fmt::Display for MissingKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(BAD_KEYS) }
}
impl std::error::Error for MissingKeys {}

fn config_json<T: serde::de::DeserializeOwned>(home: &Path, raw: &[u8]) -> Result<T> {
    // Without the cause, which may include the offending value.
    serde_json::from_slice(raw).map_err(|_| anyhow::anyhow!("{} is damaged", path(home).display()))
}

impl Ticket {
    const PREFIX: &'static str = "puddle2";

    pub fn encode(&self) -> String {
        let bytes = Zeroizing::new(postcard::to_stdvec(self).expect("ticket serializes"));
        format!("{}{}", Self::PREFIX, data_encoding::BASE32_NOPAD.encode(&bytes).to_lowercase())
    }

    pub fn decode(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.starts_with("pool") {
            bail!("this invite is from an older puddle; ask for a new one from puddle 2");
        }
        let Some(body) = s.strip_prefix(Self::PREFIX) else {
            bail!("not a puddle invite (it should start with \"puddle2\")");
        };
        let upper = Zeroizing::new(body.to_ascii_uppercase());
        let bytes = Zeroizing::new(data_encoding::BASE32_NOPAD
            .decode(upper.as_bytes())
            .context("the invite is damaged or incomplete")?);
        postcard::from_bytes(&bytes).context("the invite is damaged or incomplete")
    }

}

/// Protocol name for one pool. The pool's id is public, so this reveals nothing secret.
pub fn alpn(pool: &EndpointId, proto: &str) -> Vec<u8> {
    let id = blake3::derive_key("puddle 2026 v2 protocol", pool.as_bytes());
    format!("puddle/2/{proto}/{}", data_encoding::HEXLOWER.encode(&id[..16])).into_bytes()
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct KeyBytes([u8; 32]);

impl std::ops::Deref for KeyBytes {
    type Target = [u8; 32];
    fn deref(&self) -> &[u8; 32] { &self.0 }
}

impl PartialEq<[u8; 32]> for KeyBytes {
    fn eq(&self, other: &[u8; 32]) -> bool { self.0 == *other }
}

impl Drop for KeyBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    pub pool: EndpointId,
    pub name: String,
    /// What this device is called in the member list.
    pub device: String,
    node_key: KeyBytes,
    seal_key: KeyBytes,
    /// Members to look for at first.
    pub peers: Vec<EndpointAddr>,
    /// Present until this device has been let in.
    pub joining: Option<Invite>,
    #[serde(skip)]
    external: Option<ExternalKeys>,
}

fn path(home: &Path) -> PathBuf {
    home.join("config.json")
}

impl Config {
    pub fn new(pool: EndpointId, name: String, device: String) -> Self {
        Self {
            pool,
            name,
            device,
            node_key: KeyBytes(SecretKey::generate().to_bytes()),
            seal_key: KeyBytes(SealKey::generate().to_bytes()),
            peers: vec![],
            joining: None,
            external: None,
        }
    }

    /// For a device whose keys were announced before the pool existed.
    #[cfg(feature = "service")]
    pub(crate) fn with_keys(pool: EndpointId, name: String, device: String, key: &SecretKey, seal: &SealKey) -> Self {
        Self { node_key: KeyBytes(key.to_bytes()), seal_key: KeyBytes(seal.to_bytes()), ..Self::new(pool, name, device) }
    }

    pub(crate) fn with_store(mut self, store: Option<Arc<dyn KeyStore>>) -> Self {
        self.external = store.map(|store| ExternalKeys {
            id: format!("{:032x}", rand::random::<u128>()),
            store,
        });
        self
    }

    #[cfg(feature = "service")]
    pub(crate) fn with_console_store(mut self, store: Arc<dyn KeyStore>) -> Self {
        let digest = blake3::derive_key("puddle console pool key store id v1", self.key().public().as_bytes());
        self.external = Some(ExternalKeys { id: data_encoding::HEXLOWER.encode(&digest[..16]), store });
        self
    }

    #[cfg(any(test, feature = "phone-service"))]
    pub(crate) fn external_device(home: &Path) -> Result<EndpointId> {
        let raw = read_config(home)?;
        Ok(config_json::<ExternalConfig>(home, &raw)?.node_id)
    }

    pub(crate) fn external_keys(&self) -> bool { self.external.is_some() }

    pub fn key(&self) -> SecretKey {
        SecretKey::from_bytes(&self.node_key.0)
    }

    pub fn seal(&self) -> SealKey {
        SealKey::from_bytes(&self.seal_key.0)
    }

    pub fn as_device(&self) -> Device {
        Device { id: self.key().public(), seal: self.seal().public(), name: self.device.clone() }
    }

    /// Write a new pool home. The member list goes first: a config marks a usable home.
    pub fn init(&self, home: &Path, log: &Log) -> Result<()> {
        let _lock = self.lock_unused(home)?;
        self.init_locked(home, log)
    }

    /// Lock `home` for a new pool, if nothing is in the way of creating one there. Whoever
    /// tells other devices about this one first calls this before that.
    pub(crate) fn lock_unused(&self, home: &Path) -> Result<File> {
        create_home(&std::path::absolute(home)?)?;
        let Some(lock) = crate::leave::try_lock(home)? else {
            bail!("this pool home is already in use");
        };
        anyhow::ensure!(!home.join("pending-enrollment.json").try_exists()?
            && !home.join("enrolling/config.json").try_exists()?,
            "a device enrollment is pending here, retry it or see puddle enrollment pending");
        self.check_unused(home)?;
        Ok(lock)
    }

    fn check_unused(&self, home: &Path) -> Result<()> {
        if path(home).try_exists()? || crate::leave::is_leaving(home) {
            bail!("you already have a pool named {:?}", self.name);
        }
        Ok(())
    }

    pub(crate) fn init_locked(&self, home: &Path, log: &Log) -> Result<()> {
        self.check_unused(home)?;
        write_durable(&home.join("members.bin"), &log.encode())?;
        self.save(home)
    }

    fn record(&self) -> Zeroizing<Vec<u8>> {
        let mut record = Zeroizing::new(Vec::with_capacity(if self.joining.is_some() { 96 } else { 64 }));
        record.extend_from_slice(&self.node_key.0);
        record.extend_from_slice(&self.seal_key.0);
        if let Some(invite) = &self.joining {
            record.extend_from_slice(&invite.seed);
        }
        record
    }

    pub fn save(&self, home: &Path) -> Result<()> {
        let Some(keys) = &self.external else {
            return write_durable(&path(home), &Zeroizing::new(serde_json::to_vec_pretty(self)?));
        };
        let config = ExternalConfig {
            pool: self.pool,
            name: self.name.clone(),
            device: self.device.clone(),
            peers: self.peers.clone(),
            joining: self.joining.as_ref().map(|i| PendingInvite {
                id: SecretKey::from_bytes(&i.seed).public(), role: i.role, expires: i.expires,
            }),
            key_store_id: keys.id.clone(),
            node_id: self.key().public(),
            seal_public: self.seal().public(),
        };
        keys.store.save(&keys.id, &self.record()).map_err(|_| anyhow::anyhow!("could not save this pool's keys"))?;
        write_durable(&path(home), &serde_json::to_vec_pretty(&config)?)
    }

    /// The member log is already durable. Clear the pending flag before erasing the
    /// seed so that a power cut cannot leave a pending config without its seed.
    pub(crate) fn finish_join(&mut self, home: &Path) -> Result<()> {
        let Some(keys) = &self.external else {
            self.joining = None;
            return self.save(home);
        };
        let mut config: ExternalConfig = config_json(home, &read_config(home)?)?;
        config.joining = None;
        write_durable(&path(home), &serde_json::to_vec_pretty(&config)?)?;
        self.joining = None;
        keys.store.save(&keys.id, &self.record()).map_err(|_| anyhow::anyhow!("could not erase the used invite seed"))
    }

    #[cfg(feature = "cli")]
    pub fn load(home: &Path) -> Result<Self> {
        Self::load_with(home, None)
    }

    /// Call with the pool lock held when opening an external store, since this can
    /// finish erasing a seed after an interrupted join.
    pub(crate) fn load_with(home: &Path, store: Option<Arc<dyn KeyStore>>) -> Result<Self> {
        let raw = read_config(home)?;
        let meta: Metadata = config_json(home, &raw)?;
        meta.check_store(store.as_deref())?;
        let Some(store) = store else { return config_json(home, &raw) };
        let ExternalConfig { name, device, peers, joining, key_store_id: id, node_id, seal_public, .. } = config_json(home, &raw)?;
        let record = store.load(&id).map_err(|_| anyhow::anyhow!("could not read this pool's keys from its key store"))?;
        let record = Zeroizing::new(record.ok_or_else(|| anyhow::anyhow!(MissingKeys))?);
        let valid_length = match joining {
            Some(_) => record.len() == 96,
            // A completed config may still have its seed if the process stopped after
            // publishing config.json and before replacing the record.
            None => matches!(record.len(), 64 | 96),
        };
        anyhow::ensure!(valid_length, MissingKeys);
        let node_key = Zeroizing::new(record[..32].try_into()?);
        let seal_key = Zeroizing::new(record[32..64].try_into()?);
        anyhow::ensure!(SecretKey::from_bytes(&node_key).public() == node_id, MissingKeys);
        anyhow::ensure!(SealKey::from_bytes(&seal_key).public() == seal_public, MissingKeys);
        let joining = if let Some(invite) = joining {
            let seed = Zeroizing::new(record[64..].try_into()?);
            anyhow::ensure!(SecretKey::from_bytes(&seed).public() == invite.id, MissingKeys);
            Some(Invite { seed: *seed, role: invite.role, expires: invite.expires })
        } else {
            None
        };
        if joining.is_none() && record.len() == 96 {
            // Sync the config directory first in case the last writer's sync failed.
            File::open(home)?.sync_all()?;
            store.save(&id, &record[..64]).map_err(|_| anyhow::anyhow!("could not erase the used invite seed"))?;
        }
        Ok(Self {
            pool: meta.pool, name, device, peers,
            node_key: KeyBytes(*node_key),
            seal_key: KeyBytes(*seal_key),
            joining,
            external: Some(ExternalKeys { id, store }),
        })
    }
}

/// The caller holds the pool lock and has ruled out a published or retiring pool.
/// Verify the device key reference before deleting it. A crash after deletion
/// can leave only the metadata, which can still be cleared by exact device ID.
pub(crate) fn staged_device(dir: &Path, store: Arc<dyn KeyStore>, cancel: Option<EndpointId>) -> Result<EndpointId> {
    let cfg: ExternalConfig = config_json(dir, &read_config(dir)?)?;
    if let Some(expected) = cancel {
        anyhow::ensure!(expected == cfg.node_id, "pending device changed");
        match Config::load_with(dir, Some(store.clone())) {
            Ok(loaded) => {
                anyhow::ensure!(loaded.key().public() == expected, "pending device changed");
                store.delete(&cfg.key_store_id)?;
            }
            Err(e) if e.is::<MissingKeys>() => {}
            Err(e) => return Err(e),
        }
        fs::remove_file(path(dir))?;
        File::open(dir)?.sync_all()?;
        let _ = fs::remove_file(dir.join("owner"));
        let _ = fs::remove_dir(dir);
    }
    Ok(cfg.node_id)
}

fn read_config(home: &Path) -> Result<Zeroizing<Vec<u8>>> {
    fs::read(path(home)).map(Zeroizing::new).with_context(|| {
        format!("no pool in {}; run `puddle create` or `puddle join` first", home.display())
    })
}

pub(crate) fn metadata(home: &Path) -> Result<Metadata> {
    config_json(home, &read_config(home)?)
}

pub(crate) fn retired_path(home: &Path) -> PathBuf {
    home.join("leaving-config.json")
}

pub(crate) fn leaving_metadata(home: &Path, store: Option<&dyn KeyStore>) -> Result<Metadata> {
    let backup = retired_path(home);
    let meta: Metadata = if backup.try_exists()? {
        anyhow::ensure!(!path(home).try_exists()?, "this pool has both an active and a retired config");
        config_json(home, &fs::read(backup)?)?
    } else {
        metadata(home)?
    };
    meta.check_store(store)?;
    Ok(meta)
}

/// The caller holds the pool lock and has saved the local files. The retired
/// config contains only public metadata and keeps the id available for retries.
pub(crate) fn delete_external_config(home: &Path, store: Option<&dyn KeyStore>) -> Result<()> {
    let Some(store) = store else { return Ok(()) };
    let meta = leaving_metadata(home, Some(store))?;
    let retired = retired_path(home);
    if !retired.try_exists()? {
        fs::rename(path(home), retired)?;
    }
    File::open(home)?.sync_all()?;
    let id = meta.key_store_id.context("missing key store id")?;
    // A crash just after admission may leave the same reference staged.
    // Remove only our metadata, never a whole directory or an unrelated key.
    let stage = home.join("enrolling");
    if !stage.is_symlink() && path(&stage).try_exists()?
        && metadata(&stage)?.key_store_id.as_ref() == Some(&id)
    {
        fs::remove_file(path(&stage))?;
        let _ = fs::remove_file(stage.join("owner"));
        File::open(&stage)?.sync_all()?;
        let _ = fs::remove_dir(stage);
    }
    store.delete(&id).map_err(|_| anyhow::anyhow!("could not delete this pool's keys"))
}

// A sync inside a new directory does not persist its name in its parent.
pub(crate) fn create_home(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if !dir.try_exists()? {
        let parent = dir.parent().context("no parent for the pool home")?;
        create_home(parent)?;
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        exclude_from_backup(dir);
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Leave a folder, with all that is in it, out of Time Machine: what `tmutil addexclusion` does.
/// The puddle home holds keys beside the encrypted files, and file names, so a backup of it
/// would open its pools. Nothing to do if the folder is missing or on anything but a Mac, and
/// failing only warns: a pool must still start on a disk without extended attributes.
pub fn exclude_from_backup(_dir: &Path) {
    #[cfg(target_os = "macos")]
    {
        use rustix::{fs::{XattrFlags, getxattr, setxattr}, io::Errno};
        let mut value = [0; 64];
        if getxattr(_dir, NO_BACKUP, &mut value[..]).is_ok_and(|n| &value[..n] == NO_BACKUP_VALUE) {
            return;
        }
        match setxattr(_dir, NO_BACKUP, NO_BACKUP_VALUE, XattrFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => {
                static TOLD: std::sync::Once = std::sync::Once::new();
                TOLD.call_once(|| tracing::warn!("could not leave {} out of Time Machine: {e}", _dir.display()));
            }
        }
    }
}

#[cfg(target_os = "macos")]
const NO_BACKUP: &str = "com.apple.metadata:com_apple_backup_excludeItem";
/// A binary property list of the string "com.apple.backupd".
#[cfg(target_os = "macos")]
const NO_BACKUP_VALUE: &[u8] = b"bplist00\x5f\x10\x11com.apple.backupd\x08\
    \0\0\0\0\0\0\x01\x01\
    \0\0\0\0\0\0\0\x01\
    \0\0\0\0\0\0\0\0\
    \0\0\0\0\0\0\0\x1c";

/// Atomic replacement for scratch files and caches, including work.json. A missing
/// work list just makes the scanner check the files again.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    write_private_with(path, |file| file.write_all(data), None)
}

/// For the keys, member log and saved index. Callers serialize updates to each file.
pub fn write_durable(path: &Path, data: &[u8]) -> Result<()> {
    write_private_with(path, |file| file.write_all(data), Some(File::sync_all))
}

fn write_private_with(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
    sync_dir: Option<fn(&File) -> io::Result<()>>,
) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    // A concurrent writer must never unlink or publish our partially written file.
    let tmp = path.with_file_name(format!(".puddle-{:032x}.tmp", rand::random::<u128>()));
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    let result = (|| {
        write(&mut f)?;
        let Some(sync_dir) = sync_dir else { return Ok(fs::rename(&tmp, path)?) };
        // Unlike an individual mount write, this commit must flush the drive cache on macOS.
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        // If this fails, either version may be found after a power cut. Both are complete,
        // so report the failure and let the caller write again.
        Ok(sync_dir(&File::open(path.parent().context("no parent directory")?)?)?)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY_CONFIG: &[u8] = br#"{
  "pool": "5866666666666666666666666666666666666666666666666666666666666666",
  "name": "family",
  "device": "old Mac",
  "node_key": [
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17,
    17
  ],
  "seal_key": [
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34,
    34
  ],
  "peers": [],
  "joining": {
    "seed": [
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51,
      51
    ],
    "role": "editor",
    "expires": 17
  }
}"#;

    #[derive(Default)]
    struct MemoryStore {
        entries: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
        fail_save: std::sync::atomic::AtomicBool,
        fail_delete: std::sync::atomic::AtomicBool,
    }

    impl KeyStore for MemoryStore {
        fn load(&self, id: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.entries.lock().unwrap().get(id).cloned())
        }

        fn save(&self, id: &str, record: &[u8]) -> Result<()> {
            anyhow::ensure!(!self.fail_save.load(std::sync::atomic::Ordering::Relaxed), "injected save failure");
            self.entries.lock().unwrap().insert(id.to_owned(), record.to_vec());
            Ok(())
        }

        fn delete(&self, id: &str) -> Result<()> {
            anyhow::ensure!(!self.fail_delete.load(std::sync::atomic::Ordering::Relaxed), "injected delete failure");
            self.entries.lock().unwrap().remove(id);
            Ok(())
        }
    }

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("puddle-keys-{:032x}", rand::random::<u128>()));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn legacy_config_roundtrips_byte_for_byte() -> Result<()> {
        let home = TestDir::new();
        fs::write(path(&home.0), LEGACY_CONFIG)?;
        let cfg = Config::load_with(&home.0, None)?;
        assert_eq!(cfg.name, "family");
        assert!(cfg.node_key == [17; 32] && cfg.seal_key == [34; 32]);
        assert!(cfg.joining.as_ref().is_some_and(|invite| invite.seed == [51; 32]));
        cfg.save(&home.0)?;
        assert!(fs::read(path(&home.0))? == LEGACY_CONFIG);
        let bad = String::from_utf8(LEGACY_CONFIG.to_vec())?.replace("    17,", "    \"private value\",");
        fs::write(path(&home.0), &bad)?;
        let error = Config::load_with(&home.0, None).err().unwrap();
        assert_eq!(format!("{error:#}"), format!("{} is damaged", path(&home.0).display()));
        assert!(fs::read(path(&home.0))? == bad.as_bytes());
        Ok(())
    }

    fn contains_secret(home: &Path, secret: &[u8]) -> Result<bool> {
        use data_encoding::{BASE32, BASE32_NOPAD, BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD, HEXLOWER, HEXUPPER};

        let mut forms = vec![secret.to_vec(), serde_json::to_vec(secret)?, serde_json::to_vec_pretty(secret)?];
        for encoding in [HEXLOWER, HEXUPPER, BASE32, BASE32_NOPAD, BASE64, BASE64_NOPAD, BASE64URL, BASE64URL_NOPAD] {
            let encoded = encoding.encode(secret);
            if encoding == BASE32 || encoding == BASE32_NOPAD {
                forms.push(encoded.to_ascii_lowercase().into_bytes());
            }
            forms.push(encoded.into_bytes());
        }
        let mut dirs = vec![home.to_owned()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let kind = entry.file_type()?;
                if kind.is_dir() {
                    dirs.push(entry.path());
                } else if kind.is_file() {
                    let bytes = fs::read(entry.path())?;
                    // Normalize JSON whitespace for arrays nested at any depth.
                    let compact: Vec<_> = bytes.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
                    if forms.iter().any(|form| bytes.windows(form.len()).any(|w| w == form)
                        || compact.windows(form.len()).any(|w| w == form))
                    {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    #[test]
    fn retiring_published_device_clears_leftover_pending_reference() -> Result<()> {
        let dirs = TestDir::new();
        let store = Arc::new(MemoryStore::default());
        let home = dirs.0.join("pools/docs.example.org");
        let stage = home.join("enrolling");
        create_home(&stage)?;
        let cfg = Config::new(SecretKey::generate().public(), "docs.example.org".into(), "phone".into()).with_store(Some(store.clone()));
        cfg.save(&stage)?;
        cfg.save(&home)?;
        fs::write(stage.join("unrelated"), b"keep")?;
        delete_external_config(&home, Some(store.as_ref()))?;
        assert!(!path(&stage).exists());
        assert_eq!(fs::read(stage.join("unrelated"))?, b"keep");
        assert!(crate::embedded::pending_devices(&dirs.0, store)?.is_empty());
        Ok(())
    }

    #[test]
    fn staged_device_requires_exact_cancellation_and_cannot_replace_a_pool() -> Result<()> {
        use crate::embedded::{pending_devices, cancel_enrollment};
        let dirs = TestDir::new();
        let store = Arc::new(MemoryStore::default());
        let name = "docs.example.org";
        let home = dirs.0.join("pools").join(name);
        let stage = home.join("enrolling");
        create_home(&stage)?;
        let cfg = Config::new(SecretKey::generate().public(), name.into(), "phone".into()).with_store(Some(store.clone()));
        cfg.save(&stage)?;
        let device = cfg.key().public().to_string();
        assert_eq!(pending_devices(&dirs.0, store.clone())?[name], device);
        assert!(crate::embedded::create(&dirs.0, name, "other".into(), store.clone()).is_err());
        assert!(cancel_enrollment(&dirs.0, name, &cfg.pool.to_string(), store.clone()).is_err());
        cfg.save(&home)?;
        assert!(cancel_enrollment(&dirs.0, name, &device, store.clone()).is_err());
        assert!(pending_devices(&dirs.0, store.clone())?.is_empty());
        fs::remove_file(path(&home))?;
        cancel_enrollment(&dirs.0, name, &device, store.clone())?;
        assert!(pending_devices(&dirs.0, store.clone())?.is_empty());
        assert!(store.entries.lock().unwrap().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn approval_preserves_device_only_keys_across_retries() -> Result<()> {
        use crate::{identity::Identity, node::{self, Discovery, Settings}, Saved};
        let dirs = TestDir::new();
        let admin_home = dirs.0.join("admin");
        let home = dirs.0.join("phone");
        let store = Arc::new(MemoryStore::default());
        crate::create_pool(&admin_home, None, "family", Some("admin".into()), None)?;
        let admin = Config::load_with(&admin_home, None)?;
        let person = Identity::generate("Chris")?;
        let settings = Settings::new(admin_home.clone(), crate::layout::work(&admin_home)?,
            iroh::RelayMode::Disabled, Discovery::default(), Saved::default());
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        let server = node::start(admin.clone(), settings, &mut stop).await?.unwrap();
        let config = || {
            let mut cfg = Config::new(admin.pool, "docs.example.org".into(), "phone".into());
            cfg.peers = vec![server.addr()];
            cfg
        };
        let attempt = |withdraw| node::approval_with(&home, &person, config(), iroh::RelayMode::Disabled,
            Discovery::default(), withdraw, Some(store.clone()), None);
        use node::ApprovalResult::*;
        assert!(attempt(true).await.is_err());
        let Pending(first) = attempt(false).await? else { panic!() };
        assert!(matches!(attempt(false).await?, Pending(id) if id == first));
        assert!(node::enroll_with(&home, &person, config(), iroh::RelayMode::Disabled,
            Discovery::default(), Some(store.clone())).await.is_err());
        assert!(matches!(attempt(true).await?, Withdrawn));
        assert!(store.entries.lock().unwrap().is_empty());
        let Pending(id) = attempt(false).await? else { panic!() };
        assert_ne!(first, id);
        let staged = Config::load_with(&home.join("enrolling"), Some(store.clone()))?;
        for key in [&staged.node_key, &staged.seal_key, &person.signing_key().to_bytes()] {
            assert!(!contains_secret(&home, key)?);
        }
        assert!(!path(&home).exists() && !home.join("pending-enrollment.json").exists());
        server.decide(id, Some(person.id()), Some(Role::Reader))?;
        assert!(attempt(true).await.is_err());
        fs::create_dir_all(home.join("members.bin"))?;
        assert!(attempt(false).await.is_err());
        fs::remove_dir(home.join("members.bin"))?;
        assert!(matches!(attempt(false).await?, Enrolled(Role::Reader)));
        let saved = Config::load_with(&home, Some(store.clone()))?;
        assert_eq!(saved.key().public(), id);
        assert!(!home.join("enrolling").exists());
        assert_eq!(store.entries.lock().unwrap().len(), 1);
        assert!(!contains_secret(&home, &*saved.node_key)?);
        server.stop(std::time::Instant::now()).await;
        Ok(())
    }

    #[tokio::test]
    async fn approval_via_storage_preserves_device_only_keys() -> Result<()> {
        use crate::{identity::Identity, node::{self, Discovery, Settings}, Saved};
        let dirs = TestDir::new();
        let admin_home = dirs.0.join("admin");
        let box_home = dirs.0.join("box");
        let home = dirs.0.join("phone");
        let store = Arc::new(MemoryStore::default());
        crate::create_pool(&admin_home, None, "family", Some("admin".into()), None)?;
        let admin = Config::load_with(&admin_home, None)?;
        let person = Identity::generate("Chris")?;
        let start = |dir: &Path, cfg: Config| {
            let dir = dir.to_path_buf();
            async move {
                let settings = Settings::new(dir.clone(), crate::layout::work(&dir)?,
                    iroh::RelayMode::Disabled, Discovery::default(), Saved::default());
                let (_tx, mut stop) = tokio::sync::watch::channel(false);
                Ok::<_, anyhow::Error>(node::start(cfg, settings, &mut stop).await?.unwrap())
            }
        };
        let server = start(&admin_home, admin.clone()).await?;
        let admin_addr = server.addr();
        let invite = server.invite(Role::Storage, 1, 1)?;
        let (ticket, invited) = crate::enroll::open(&invite)?;
        crate::enroll::create(&box_home, None, ticket, invited, Some("box".into()), None)?;
        let box_cfg = Config::load_with(&box_home, None)?;
        let storage = start(&box_home, box_cfg).await?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while storage.role() != Some(Role::Storage) || server.status().peers.iter().all(|p| !p.online) {
            assert!(std::time::Instant::now() < deadline, "storage did not join");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let storage_addr = storage.addr();
        server.stop(std::time::Instant::now()).await;

        let config = || {
            let mut cfg = Config::new(admin.pool, "docs.example.org".into(), "phone".into());
            cfg.peers = vec![admin_addr.clone()];
            cfg
        };
        let attempt = |via: Option<EndpointAddr>, withdraw| node::approval_with(
            &home, &person, config(), iroh::RelayMode::Disabled,
            Discovery::default(), withdraw, Some(store.clone()), via,
        );
        use node::ApprovalResult::*;
        assert!(attempt(Some(storage_addr.clone()), true).await.is_err());
        let Pending(id) = attempt(Some(storage_addr.clone()), false).await? else { panic!() };
        assert!(matches!(attempt(Some(storage_addr.clone()), false).await?, Pending(same) if same == id));
        let staged = Config::load_with(&home.join("enrolling"), Some(store.clone()))?;
        for key in [&staged.node_key, &staged.seal_key, &person.signing_key().to_bytes()] {
            assert!(!contains_secret(&home, key)?);
        }
        assert!(!path(&home).exists() && !home.join("pending-enrollment.json").exists());

        // Restart admin, wait for storage to deliver the parcel, approve, and sync membership back.
        let mut admin_back = Config::load_with(&admin_home, None)?;
        admin_back.peers.push(storage_addr.clone());
        let server = start(&admin_home, admin_back).await?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while server.status().peers.iter().all(|p| !p.online) {
            assert!(std::time::Instant::now() < deadline, "admin did not reconnect to storage");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while server.decide(id, Some(person.id()), Some(Role::Reader)).is_err() {
            assert!(std::time::Instant::now() < deadline, "storage did not deliver request");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !storage.status().peers.iter().any(|p| p.name == "phone") {
            assert!(std::time::Instant::now() < deadline, "storage did not learn of approved phone");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        server.stop(std::time::Instant::now()).await;

        // Finish via storage while the admin is offline again; keys stay in KeyStore only.
        assert!(matches!(attempt(Some(storage_addr), false).await?, Enrolled(Role::Reader)));
        let saved = Config::load_with(&home, Some(store.clone()))?;
        assert_eq!(saved.key().public(), id);
        assert!(!home.join("enrolling").exists());
        assert_eq!(store.entries.lock().unwrap().len(), 1);
        assert!(!contains_secret(&home, &*saved.node_key)?);
        storage.stop(std::time::Instant::now()).await;
        Ok(())
    }

    #[tokio::test]
    async fn enrollment_retries_with_device_only_keys() -> Result<()> {
        use crate::{identity::Identity, node::{self, Discovery, Settings}, Saved};
        let dirs = TestDir::new();
        let admin_home = dirs.0.join("admin");
        let home = dirs.0.join("phone");
        let store = Arc::new(MemoryStore::default());
        crate::create_pool(&admin_home, None, "family", Some("admin".into()), None)?;
        let admin = Config::load_with(&admin_home, None)?;
        let person = Identity::generate("Chris")?;
        let members = admin_home.join("members.bin");
        let mut log = Log::decode(admin.pool, &fs::read(&members)?)?;
        log.set_enrollment(&admin.key(), person.id(), Some(Role::Reader), node::now_ms())?;
        let (grant, _) = log.view().enrollment(admin.key().public(), person.id()).unwrap();
        let enabled = std::collections::BTreeMap::from([(person.id(), grant)]);
        write_durable(&admin_home.join("enrollments.bin"), &postcard::to_stdvec(&enabled)?)?;
        write_durable(&members, &log.encode())?;
        let settings = Settings::new(admin_home.clone(), crate::layout::work(&admin_home)?,
            iroh::RelayMode::Disabled, Discovery::default(), Saved::default());
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        let server = node::start(admin.clone(), settings, &mut stop).await?.unwrap();
        let attempt = || {
            let mut cfg = Config::new(admin.pool, "docs.example.org".into(), "phone".into());
            cfg.peers = vec![server.addr()];
            node::enroll_with(&home, &person, cfg, iroh::RelayMode::Disabled, Discovery::default(), Some(store.clone()))
        };
        // Fail after admission, before publishing config.json.
        fs::create_dir_all(home.join("members.bin"))?;
        assert!(attempt().await.is_err());
        let staged = Config::load_with(&home.join("enrolling"), Some(store.clone()))?;
        assert!(!home.join("config.json").exists());
        for key in [&staged.node_key, &staged.seal_key, &person.signing_key().to_bytes()] {
            assert!(!contains_secret(&home, key)?);
        }
        fs::remove_dir(home.join("members.bin"))?;
        assert_eq!(attempt().await?, Role::Reader);
        let saved = Config::load_with(&home, Some(store.clone()))?;
        assert!(saved.node_key == staged.node_key);
        assert_eq!(store.entries.lock().unwrap().len(), 1);
        assert!(!home.join("enrolling").exists());
        assert!(!contains_secret(&home, &*saved.node_key)?);
        server.stop(std::time::Instant::now()).await;
        Ok(())
    }

    #[tokio::test]
    async fn external_store_keeps_secrets_off_disk_and_finishes_a_restarted_join() -> Result<()> {
        use crate::{node::{self, Settings}, Saved};
        let dirs = TestDir::new();
        let admin_home = dirs.0.join("admin");
        let join_home = dirs.0.join("join");
        let legacy_home = dirs.0.join("legacy");
        let store = Arc::new(MemoryStore::default());
        let device = Some("test device".into());
        crate::create_pool(&admin_home, None, "family", device.clone(), Some(store.clone()))?;
        let _admin_lock = crate::leave::try_lock(&admin_home)?.unwrap();
        let admin = Config::load_with(&admin_home, Some(store.clone()))?;
        let admin_keys = admin.external.as_ref().unwrap();
        let now = node::now_ms();
        let expires = now + 60_000;
        let members = admin_home.join("members.bin");
        let mut log = Log::decode(admin.pool, &fs::read(&members)?)?;
        let seed = log.invite(&admin.key(), Role::Editor, 1, expires, now)?;
        write_durable(&members, &log.encode())?;
        for secret in [&admin.node_key, &admin.seal_key, &seed] {
            assert!(!contains_secret(&admin_home, secret)?);
        }

        let settings = |home: &Path| -> Result<Settings> {
            Ok(Settings::new(home.to_owned(), crate::layout::work(home)?, iroh::RelayMode::Disabled,
                node::Discovery::default(), Saved::default()))
        };
        let pool = admin.pool;
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        let server = node::start(admin.clone(), settings(&admin_home)?, &mut stop).await?.unwrap();
        let ticket = Ticket {
            pool, name: admin.name.clone(),
            invite: Some(Invite { seed, role: Role::Editor, expires }),
            peers: vec![server.addr()],
        }.encode();
        crate::join(&legacy_home, None, &ticket, device.clone(), None)?;
        let _legacy_lock = crate::leave::try_lock(&legacy_home)?.unwrap();
        let legacy = Config::load_with(&legacy_home, None)?;
        for secret in [&legacy.node_key, &legacy.seal_key, &seed] {
            assert!(contains_secret(&legacy_home, secret)?, "leak detector missed an inline key");
        }
        assert!(Config::load_with(&legacy_home, Some(store.clone())).is_err());

        crate::join(&join_home, None, &ticket, device, Some(store.clone()))?;
        assert_eq!(crate::pool_name(&join_home)?, "family");
        let _join_lock = crate::leave::try_lock(&join_home)?.unwrap();
        assert!(Config::load_with(&join_home, None).is_err());
        let pending = Config::load_with(&join_home, Some(store.clone()))?;
        let id = pending.external.as_ref().unwrap().id.clone();
        assert_ne!(id, admin_keys.id);
        assert!(pending.joining.as_ref().is_some_and(|invite| invite.seed == seed));
        for secret in [&pending.node_key, &pending.seal_key, &seed] {
            assert!(!contains_secret(&join_home, secret)?);
        }
        let moved = dirs.0.join("moved");
        fs::rename(join_home, &moved)?;
        let restarted = Config::load_with(&moved, Some(store.clone()))?;
        assert_eq!(restarted.key().public(), pending.key().public());

        let client = node::start(restarted, settings(&moved)?, &mut stop).await?.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while store.load(&id)?.is_none_or(|keys| keys.len() != 64) {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            anyhow::Ok(())
        }).await??;
        client.stop(std::time::Instant::now()).await;
        server.stop(std::time::Instant::now()).await;
        assert!(Config::load_with(&moved, Some(store))?.joining.is_none());
        for secret in [&pending.node_key, &pending.seal_key, &seed] {
            assert!(!contains_secret(&moved, secret)?);
        }
        Ok(())
    }

    #[tokio::test]
    async fn stop_during_invite_cleanup_retry() -> Result<()> {
        use std::{sync::atomic::Ordering::Relaxed, time::{Duration, Instant}};
        use crate::node::{self, Discovery, Settings};

        // Already a member, but killed before the pending invite was cleared.
        let home = TestDir::new();
        let store = Arc::new(MemoryStore::default());
        let root = SecretKey::generate();
        let mut cfg = Config::new(root.public(), "test".into(), "one".into()).with_store(Some(store.clone()));
        let (log, _) = Log::create(&root, cfg.as_device(), node::now_ms())?;
        cfg.joining = Some(Invite { seed: [1; 32], role: Role::Editor, expires: 1 });
        cfg.init(&home.0, &log)?;
        let _lock = crate::leave::try_lock(&home.0)?.unwrap();
        let id = cfg.external.as_ref().unwrap().id.clone();
        let settings = Settings::new(home.0.clone(), crate::layout::work(&home.0)?, iroh::RelayMode::Disabled,
            Discovery::default(), Default::default());
        store.fail_save.store(true, Relaxed);
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        let core = node::start(cfg, settings, &mut stop).await?.unwrap();
        let weak = Arc::downgrade(&core);
        tokio::time::timeout(Duration::from_secs(5), async {
            while config_json::<ExternalConfig>(&home.0, &read_config(&home.0)?)?.joining.is_some() {
                tokio::task::yield_now().await;
            }
            anyhow::Ok(())
        }).await??;
        assert!(store.load(&id)?.unwrap().len() == 96);
        tokio::time::timeout(Duration::from_secs(5), core.stop(Instant::now())).await?;
        drop(core);
        assert!(weak.upgrade().is_none());
        store.fail_save.store(false, Relaxed);
        assert!(Config::load_with(&home.0, Some(store.clone()))?.joining.is_none());
        assert!(store.load(&id)?.unwrap().len() == 64);
        Ok(())
    }

    #[test]
    fn external_store_failures_preserve_the_config_and_never_regenerate_keys() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let dirs = TestDir::new();
        let home = dirs.0.join("pool");
        let store = Arc::new(MemoryStore::default());
        let pool = SecretKey::generate().public();
        let mut cfg = Config::new(pool, "test".into(), "device".into()).with_store(Some(store.clone()));
        cfg.joining = Some(Invite { seed: [42; 32], role: Role::Editor, expires: 100 });
        let id = cfg.external.as_ref().unwrap().id.clone();
        store.fail_save.store(true, Relaxed);
        assert!(cfg.init(&home, &Log::new(pool)).is_err());
        assert!(!path(&home).exists() && store.load(&id)?.is_none());

        store.fail_save.store(false, Relaxed);
        fs::create_dir(path(&home))?;
        assert!(cfg.save(&home).is_err());
        assert!(path(&home).is_dir() && store.load(&id)?.unwrap().len() == 96);
        fs::remove_dir(path(&home))?;
        cfg.init(&home, &Log::new(pool))?;
        let original = fs::read(path(&home))?;
        store.delete(&id)?;
        assert_eq!(Config::load_with(&home, Some(store.clone())).err().unwrap().to_string(), BAD_KEYS);
        store.save(&id, &[0; 95])?;
        assert_eq!(Config::load_with(&home, Some(store.clone())).err().unwrap().to_string(), BAD_KEYS);
        assert!(fs::read(path(&home))? == original);
        assert!(store.load(&id)?.unwrap().len() == 95);
        store.save(&id, &[0; 96])?;
        assert_eq!(Config::load_with(&home, Some(store.clone())).err().unwrap().to_string(), BAD_KEYS);
        store.save(&id, &cfg.record())?;

        // The config reached disk, but removing the seed failed. Reopening repairs it.
        store.fail_save.store(true, Relaxed);
        assert!(cfg.finish_join(&home).is_err());
        assert!(store.load(&id)?.unwrap().len() == 96);
        store.fail_save.store(false, Relaxed);
        assert!(Config::load_with(&home, Some(store.clone()))?.joining.is_none());
        assert!(store.load(&id)?.unwrap().len() == 64);
        Ok(())
    }

    #[cfg(feature = "cli")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn external_leave_retires_the_config_before_deleting_keys_and_can_resume() -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let dirs = TestDir::new();
        let home = dirs.0.join("pool");
        let store = Arc::new(MemoryStore::default());
        crate::create_pool(&home, None, "family", Some("test device".into()), Some(store.clone()))?;
        let id = metadata(&home)?.key_store_id.unwrap();

        store.fail_delete.store(true, Relaxed);
        let leave = || crate::leave(&dirs.0, &home, &dirs.0, true, false, None, Some(store.clone()));
        assert_eq!(leave().unwrap_err().to_string(), "could not delete this pool's keys");
        assert!(!path(&home).exists() && retired_path(&home).is_file());
        assert!(store.load(&id)?.is_some());
        assert!(crate::pool_homes(&home)?.is_empty());
        assert!(crate::leave::is_leaving(&home));

        store.fail_delete.store(false, Relaxed);
        leave()?;
        assert!(store.load(&id)?.is_none());
        assert!(!home.exists());
        Ok(())
    }

    // Accept a short first write, fail the next call, then behave normally.
    struct Fault<'a> {
        file: &'a mut std::fs::File,
        error: io::ErrorKind,
        calls: usize,
    }

    impl Write for Fault<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            match self.calls {
                1 => self.file.write(&buf[..buf.len().min(3)]),
                2 => Err(self.error.into()),
                _ => self.file.write(buf),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    fn inject(path: &Path, error: io::ErrorKind) -> Result<()> {
        let write = |file: &mut File| Fault { file, error, calls: 0 }.write_all(b"complete payload");
        write_private_with(path, write, Some(File::sync_all))
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_puddle_home_is_left_out_of_time_machine() {
        // As `tmutil addexclusion` left it on a test folder.
        let expected = data_encoding::HEXLOWER.decode(b"62706c69737430305f1011636f6d2e6170706c652e6261636b757064\
            08000000000000010100000000000000010000000000000000000000000000001c").unwrap();
        let excluded = |path: &Path| {
            let mut value = [0; 128];
            match rustix::fs::getxattr(path, NO_BACKUP, &mut value[..]) {
                Ok(n) => { assert_eq!(value[..n], expected[..]); true }
                Err(rustix::io::Errno::NOATTR) => false,
                Err(e) => panic!("{e}"),
            }
        };
        let outer = std::env::temp_dir().join(format!("puddle-backup-{:032x}", rand::random::<u128>()));
        fs::create_dir(&outer).unwrap();
        // A home that an older version made is marked when puddle next runs, once or twice.
        let old = outer.join("old");
        fs::create_dir(&old).unwrap();
        assert!(!excluded(&old));
        exclude_from_backup(&old);
        exclude_from_backup(&old);
        assert!(excluded(&old));
        // A new one as it is made, and not the folder it is in.
        let new = outer.join("new/pools/photos");
        create_home(&new).unwrap();
        assert!(excluded(&outer.join("new")) && !excluded(&outer));
        exclude_from_backup(&outer.join("missing"));
        fs::remove_dir_all(outer).unwrap();
    }

    #[test]
    fn disk_full_after_short_write_preserves_the_previous_index() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("puddle-full-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("index.json");
        fs::write(&path, b"old contents").unwrap();
        let err = inject(&path, io::ErrorKind::StorageFull).unwrap_err();
        assert_eq!(err.downcast_ref::<io::Error>().unwrap().kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::read(&path).unwrap(), b"old contents");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        write_durable(&path, b"retry").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"retry");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_directory_sync_is_reported_and_can_be_retried() {
        let dir = std::env::temp_dir().join(format!("puddle-sync-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("index.json");
        write_durable(&path, b"first").unwrap();
        let fail = |_: &File| Err(io::ErrorKind::StorageFull.into());
        let err = write_private_with(&path, |f| f.write_all(b"second"), Some(fail)).unwrap_err();
        assert_eq!(err.downcast_ref::<io::Error>().unwrap().kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::read(&path).unwrap(), b"second");
        write_durable(&path, b"third").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"third");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn interrupted_write_resumes_after_the_written_prefix() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("puddle-interrupt-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("work.json");
        inject(&path, io::ErrorKind::Interrupted).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"complete payload");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_private_writes_publish_whole_files() {
        use std::{fs, os::unix::fs::PermissionsExt, sync::Barrier, thread};

        let dir = std::env::temp_dir().join(format!("puddle-race-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("work.json");
        let start = Barrier::new(4);
        thread::scope(|scope| {
            for byte in 1..=4 {
                let (path, start) = (&path, &start);
                scope.spawn(move || {
                    let contents = vec![byte; 64 * 1024];
                    start.wait();
                    for _ in 0..8 {
                        write_private(path, &contents).unwrap();
                        // Any writer may have won the race, but readers must see
                        // exactly one writer's complete payload.
                        let seen = fs::read(path).unwrap();
                        assert_eq!(seen.len(), contents.len());
                        assert!((1..=4).contains(&seen[0]));
                        assert!(seen.iter().all(|b| *b == seen[0]));
                    }
                });
            }
        });
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn private_writes_leave_other_files_alone() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("puddle-write-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("work.json");
        let sibling = dir.join("work.tmp");
        fs::write(&sibling, b"unrelated").unwrap();
        write_private(&path, b"old contents").unwrap();
        write_private(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::read(&sibling).unwrap(), b"unrelated");
        fs::create_dir(dir.join("blocked")).unwrap();
        assert!(write_private(&dir.join("blocked"), b"cannot replace a directory").is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ticket_roundtrip_and_rejects_garbage() {
        let t = Ticket {
            pool: SecretKey::generate().public(),
            name: "x".into(),
            invite: Some(Invite { seed: [7; 32], role: Role::Editor, expires: 5 }),
            peers: vec![EndpointAddr::new(SecretKey::generate().public())],
        };
        let d = Ticket::decode(&t.encode()).unwrap();
        assert_eq!((d.pool, d.name, d.peers), (t.pool, t.name, t.peers));
        assert_eq!(d.invite.unwrap().seed, [7; 32]);
        assert!(Ticket::decode("puddle2123!").is_err());
        assert!(Ticket::decode("nope").is_err());
        assert!(Ticket::decode("poolabc").unwrap_err().to_string().contains("older puddle"));
    }
}
