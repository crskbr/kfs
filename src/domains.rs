// SPDX-License-Identifier: MPL-2.0
//! Local bindings supplied by a person. No network response writes this file.
use std::{collections::BTreeMap, fs::{self, File}, os::unix::fs::DirBuilderExt, path::Path};

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use iroh::EndpointId;
use serde::{Deserialize, Serialize};

#[derive(Subcommand)]
pub enum Action {
    /// Save a domain and both public IDs received directly from the admin
    Trust { domain: String, pool_id: EndpointId, admin_id: EndpointId },
    /// Show saved bindings without making a DNS lookup
    List { #[arg(long)] json: bool },
    /// Remove exactly this binding. Existing memberships are unchanged.
    Forget { domain: String, pool_id: EndpointId, admin_id: EndpointId },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    pub pool: EndpointId,
    pub admin: EndpointId,
}

const FILE: &str = "domains.json";
const MAX: usize = 256;
type Domains = BTreeMap<String, Binding>;

pub fn canonical(domain: &str) -> Result<String> {
    crate::discovery::owner(domain)?;
    let name = domain.trim_end_matches('.').to_ascii_lowercase();
    puddle::cli::layout::validate(&name)?;
    Ok(name)
}

fn read(base: &Path) -> Result<Domains> {
    let path = base.join(FILE);
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Domains::new()),
        result => {
            let info = result?;
            ensure!(info.is_file() && info.len() <= 128 * 1024, "invalid domain file");
        }
    }
    let bytes = fs::read(path)?;
    let map: Domains = serde_json::from_slice(&bytes).context("damaged domain file")?;
    ensure!(map.len() <= MAX && serde_json::to_vec(&map)? == bytes, "invalid domain file");
    for (name, ids) in &map {
        ensure!(canonical(name)? == *name && ids.admin != ids.pool, "invalid domain binding");
    }
    Ok(map)
}

pub fn binding(base: &Path, domain: &str, pool: Option<EndpointId>, admin: Option<EndpointId>) -> Result<Option<Binding>> {
    let Some(saved) = read(base)?.get(&canonical(domain)?).copied() else { return Ok(None) };
    ensure!(pool.is_none_or(|id| id == saved.pool) && admin.is_none_or(|id| id == saved.admin),
        "the supplied IDs conflict with the saved domain, check puddle domain list");
    Ok(Some(saved))
}

/// A local pool name must not shadow a saved alias for a different pool or admin.
pub fn check_local_name(base: &Path, name: &str, pool: EndpointId, admin: Option<EndpointId>) -> Result<()> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(saved) = read(base)?.get(&name) {
        ensure!(saved.pool == pool && admin.is_none_or(|id| id == saved.admin),
            "local name conflicts with a saved domain, check puddle domain list");
    }
    Ok(())
}

pub fn run(base: &Path, action: Action) -> Result<()> {
    let (domain, ids, remove) = match action {
        Action::List { json } => {
            let map = read(base)?;
            if json {
                println!("{}", serde_json::to_string(&map)?);
            } else {
                for (domain, ids) in map { println!("{domain} {} {}", ids.pool, ids.admin) }
            }
            return Ok(());
        }
        Action::Trust { domain, pool_id, admin_id } => (domain, Binding { pool: pool_id, admin: admin_id }, false),
        Action::Forget { domain, pool_id, admin_id } => (domain, Binding { pool: pool_id, admin: admin_id }, true),
    };
    let name = canonical(&domain)?;
    ensure!(ids.admin != ids.pool, "pool and admin IDs must differ");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
    let dir = File::open(base)?;
    dir.lock()?;
    let mut map = read(base)?;
    if remove {
        ensure!(map.get(&name) == Some(&ids), "the saved domain and both IDs must match");
        map.remove(&name);
    } else {
        ensure!(!map.contains_key(&name), "domain already saved, check puddle domain list");
        ensure!(map.len() < MAX, "too many saved domains");
        map.insert(name.clone(), ids);
    }
    puddle::cli::config::write_durable(&base.join(FILE), &serde_json::to_vec(&map)?)?;
    println!("{} {name}", if remove { "Forgot" } else { "Saved" });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn trust_is_explicit_and_never_replaced() -> Result<()> {
        let path = std::env::temp_dir().join(format!("puddle-bindings-{:032x}", rand::random::<u128>()));
        let pool_id = SecretKey::generate().public();
        let admin_id = SecretKey::generate().public();
        let domain = "Work.Example.org.";
        let trust = |admin_id| run(&path, Action::Trust { domain: domain.into(), pool_id, admin_id });
        assert_eq!(binding(&path, domain, None, None)?, None);
        assert!(!path.exists());
        assert!(trust(pool_id).is_err());
        trust(admin_id)?;
        let other = SecretKey::generate().public();
        assert!(trust(other).is_err());
        assert!(binding(&path, domain, Some(other), None).is_err());
        assert!(binding(&path, domain, None, Some(other)).is_err());
        assert!(check_local_name(&path, domain, pool_id, Some(admin_id)).is_ok());
        assert!(check_local_name(&path, domain, other, None).is_err());
        assert!(check_local_name(&path, domain, pool_id, Some(other)).is_err());
        assert!(check_local_name(&path, "local folder", other, None).is_ok());
        let forget = |admin_id| run(&path, Action::Forget { domain: domain.into(), pool_id, admin_id });
        assert!(forget(other).is_err());
        assert_eq!(binding(&path, "work.example.org", None, None)?, Some(Binding { pool: pool_id, admin: admin_id }));
        forget(admin_id)?;
        assert_eq!(binding(&path, domain, None, None)?, None);
        fs::write(path.join(FILE), b"broken")?;
        assert!(trust(other).is_err());
        assert_eq!(fs::read(path.join(FILE))?, b"broken");
        fs::remove_dir_all(path)?;
        Ok(())
    }
}
