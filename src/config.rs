//! On-disk identity and pool membership, plus the invite ticket format.
use std::path::{Path, PathBuf};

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
        std::fs::create_dir_all(home)?;
        write_private(&home.join("members.bin"), &log.encode())?;
        self.save(home)
    }

    pub fn save(&self, home: &Path) -> Result<()> {
        write_private(&path(home), &serde_json::to_vec_pretty(self)?)
    }

    pub fn load(home: &Path) -> Result<Self> {
        let raw = std::fs::read(path(home)).with_context(|| {
            format!("no pool in {}; run `kfs create` or `kfs join` first", home.display())
        })?;
        serde_json::from_slice(&raw).with_context(|| format!("{} is damaged", path(home).display()))
    }
}

/// Atomically write a file only the current user can read.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
