//! On-disk identity and pool membership, plus the invite ticket format.
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use iroh::{EndpointAddr, EndpointId, SecretKey};
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invite {
    pub seed: [u8; 32],
    pub role: Role,
    pub expires: u64,
}

impl Ticket {
    const PREFIX: &'static str = "kfs2";

    pub fn encode(&self) -> String {
        let bytes = postcard::to_stdvec(self).expect("ticket serializes");
        format!("{}{}", Self::PREFIX, data_encoding::BASE32_NOPAD.encode(&bytes).to_lowercase())
    }

    pub fn decode(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.starts_with("pool") {
            bail!("this invite is from an older kfs; ask for a new one from kfs 2");
        }
        let Some(body) = s.strip_prefix(Self::PREFIX) else {
            bail!("not a kfs invite (it should start with \"kfs2\")");
        };
        let bytes = data_encoding::BASE32_NOPAD
            .decode(body.to_uppercase().as_bytes())
            .context("the invite is damaged or incomplete")?;
        postcard::from_bytes(&bytes).context("the invite is damaged or incomplete")
    }
}

/// Protocol name for one pool. The pool's id is public, so this reveals nothing secret.
pub fn alpn(pool: &EndpointId, proto: &str) -> Vec<u8> {
    let id = blake3::derive_key("kfs 2026 v2 protocol", pool.as_bytes());
    format!("kfs/2/{proto}/{}", data_encoding::HEXLOWER.encode(&id[..16])).into_bytes()
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    pub pool: EndpointId,
    pub name: String,
    /// What this device is called in the member list.
    pub device: String,
    node_key: [u8; 32],
    seal_key: [u8; 32],
    /// Members to look for at first.
    pub peers: Vec<EndpointAddr>,
    /// Present until this device has been let in.
    pub joining: Option<Invite>,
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
            node_key: SecretKey::generate().to_bytes(),
            seal_key: SealKey::generate().to_bytes(),
            peers: vec![],
            joining: None,
        }
    }

    pub fn key(&self) -> SecretKey {
        SecretKey::from_bytes(&self.node_key)
    }

    pub fn seal(&self) -> SealKey {
        SealKey::from_bytes(&self.seal_key)
    }

    pub fn as_device(&self) -> Device {
        Device { id: self.key().public(), seal: self.seal().public(), name: self.device.clone() }
    }

    /// Write a new pool home. The member list goes first: a config marks a usable home.
    pub fn init(&self, home: &Path, log: &Log) -> Result<()> {
        if path(home).exists() {
            bail!("you already have a pool named {:?}", self.name);
        }
        create_home(&std::path::absolute(home)?)?;
        write_durable(&home.join("members.bin"), &log.encode())?;
        self.save(home)
    }

    pub fn save(&self, home: &Path) -> Result<()> {
        write_durable(&path(home), &serde_json::to_vec_pretty(self)?)
    }

    pub fn load(home: &Path) -> Result<Self> {
        let raw = std::fs::read(path(home)).with_context(|| {
            format!("no pool in {}; run `kfs create` or `kfs join` first", home.display())
        })?;
        serde_json::from_slice(&raw).with_context(|| format!("{} is damaged", path(home).display()))
    }
}

// A sync inside a new directory does not persist its name in its parent.
fn create_home(dir: &Path) -> Result<()> {
    if !dir.try_exists()? {
        let parent = dir.parent().context("no parent for the pool home")?;
        create_home(parent)?;
        fs::create_dir(dir)?;
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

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
    let tmp = path.with_file_name(format!(".kfs-{:032x}.tmp", rand::random::<u128>()));
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    let result = (|| {
        write(&mut f)?;
        let Some(sync_dir) = sync_dir else { return Ok(fs::rename(&tmp, path)?) };
        // Unlike an individual mount write, this commit must flush the drive cache on macOS.
        f.sync_all()?;
        let parent = path.parent().context("no parent directory")?;
        let dir = File::open(parent)?;
        // Keep the old inode for rollback without allocating new data blocks. Put
        // the link in the private scratch directory so a crash cannot leave a
        // second copy of the keys behind after the next start or leave.
        let had_old = path.try_exists()?;
        let scratch = parent.join("tmp");
        let old = scratch.join(tmp.file_name().unwrap());
        if had_old {
            use std::os::unix::fs::DirBuilderExt;
            if scratch.is_symlink() {
                bail!("the temporary folder cannot be a symbolic link");
            }
            fs::DirBuilder::new().recursive(true).mode(0o700).create(&scratch)?;
            fs::hard_link(path, &old)?;
        }
        let renamed = fs::rename(&tmp, path);
        if renamed.is_ok() && let Err(e) = sync_dir(&dir) {
            let restore = if had_old { fs::rename(&old, path) } else { fs::remove_file(path) };
            restore.and_then(|_| dir.sync_all())
                .with_context(|| format!("directory sync failed ({e}) and could not roll back {}", path.display()))?;
            return Err(e.into());
        }
        if had_old {
            let _ = fs::remove_file(old);
        }
        Ok(renamed?)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn disk_full_after_short_write_preserves_the_previous_index() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("kfs-full-{}", rand::random::<u64>()));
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
    fn failed_directory_sync_rolls_back_publication() {
        let dir = std::env::temp_dir().join(format!("kfs-sync-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("index.json");
        for previous in [None, Some(b"first".to_vec())] {
            let err = write_private_with(&path, |f| f.write_all(b"second"), Some(|_| {
                Err(io::ErrorKind::StorageFull.into())
            })).unwrap_err();
            assert_eq!(err.downcast_ref::<io::Error>().unwrap().kind(), io::ErrorKind::StorageFull);
            assert_eq!(fs::read(&path).ok(), previous);
            if previous.is_some() {
                assert_eq!(fs::read_dir(dir.join("tmp")).unwrap().count(), 0);
            }
            write_durable(&path, b"first").unwrap();
        }
        write_durable(&path, b"second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn interrupted_write_resumes_after_the_written_prefix() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("kfs-interrupt-{}", rand::random::<u64>()));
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

        let dir = std::env::temp_dir().join(format!("kfs-race-{}", rand::random::<u64>()));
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
        let dir = std::env::temp_dir().join(format!("kfs-write-{}", rand::random::<u64>()));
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
        assert!(Ticket::decode("kfs2123!").is_err());
        assert!(Ticket::decode("nope").is_err());
        assert!(Ticket::decode("poolabc").unwrap_err().to_string().contains("older kfs"));
    }
}
