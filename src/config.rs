//! On-disk identity and pool membership, plus the invite ticket format.
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use iroh::{EndpointAddr, SecretKey};
use serde::{Deserialize, Serialize};

/// Everything needed to join a pool. Whoever holds this is a member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ticket {
    pub name: String,
    pub secret: [u8; 32],
    pub peers: Vec<EndpointAddr>,
}

impl Ticket {
    const PREFIX: &'static str = "pool";

    // Public namespace only. Each participant still generates their own node key.
    pub fn global() -> Self {
        Self {
            name: "public".into(),
            secret: *blake3::hash(b"kfs public global pool v1").as_bytes(),
            peers: vec![],
        }
    }

    pub fn is_global(&self) -> bool {
        self.secret == Self::global().secret
    }

    pub fn encode(&self) -> String {
        let bytes = postcard::to_stdvec(self).expect("ticket serializes");
        let body = data_encoding::BASE32_NOPAD.encode(&bytes).to_lowercase();
        format!("{}{body}", Self::PREFIX)
    }

    pub fn decode(s: &str) -> Result<Self> {
        let Some(body) = s.trim().strip_prefix(Self::PREFIX) else {
            bail!("not a kfs ticket (it should start with \"pool\")");
        };
        let bytes = data_encoding::BASE32_NOPAD
            .decode(body.to_uppercase().as_bytes())
            .context("ticket is damaged or incomplete")?;
        postcard::from_bytes(&bytes).context("ticket is damaged or incomplete")
    }

    /// Derive an independent value from the pool secret for each use, so that
    /// revealing one (ALPNs are visible on the wire) does not reveal the secret.
    pub fn derive(&self, purpose: &str) -> [u8; 32] {
        // Keep the original protocol identifiers for compatibility with existing peers.
        blake3::derive_key(&format!("poolfs 2026 v1 {purpose}"), &self.secret)
    }

    pub fn alpn(&self, proto: &str) -> Vec<u8> {
        let id = data_encoding::HEXLOWER.encode(&self.derive(proto)[..16]);
        format!("poolfs/{proto}/1/{id}").into_bytes()
    }
}

#[derive(Serialize, Deserialize)]
struct ConfigFile {
    node_key: [u8; 32],
    ticket: Ticket,
}

pub struct Config {
    pub key: SecretKey,
    pub ticket: Ticket,
}

fn path(home: &Path) -> PathBuf {
    home.join("config.json")
}

impl Config {
    pub fn init(home: &Path, ticket: Ticket) -> Result<Self> {
        if path(home).exists() {
            bail!(
                "{} already belongs to a pool; use a different --home for another one",
                home.display()
            );
        }
        std::fs::create_dir_all(home)?;
        let key = SecretKey::generate();
        let file = ConfigFile { node_key: key.to_bytes(), ticket: ticket.clone() };
        write_private(&path(home), &serde_json::to_vec_pretty(&file)?)?;
        Ok(Self { key, ticket })
    }

    pub fn load(home: &Path) -> Result<Self> {
        let raw = std::fs::read(path(home)).with_context(|| {
            format!("no pool in {}; run `kfs create` or `kfs join` first", home.display())
        })?;
        let file: ConfigFile = serde_json::from_slice(&raw)?;
        Ok(Self { key: SecretKey::from_bytes(&file.node_key), ticket: file.ticket })
    }
}

/// Atomically write a file only the current user can read.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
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
            name: "x".into(),
            secret: [7; 32],
            peers: vec![EndpointAddr::new(SecretKey::generate().public())],
        };
        let d = Ticket::decode(&t.encode()).unwrap();
        assert_eq!((d.name, d.secret, d.peers), (t.name, t.secret, t.peers));
        assert!(Ticket::decode("pool123!").is_err());
        assert!(Ticket::decode("nope").is_err());
    }
}
