// SPDX-License-Identifier: MPL-2.0
//! Per-pool settings in `settings.json`. `kfs set` changes them, and a running pool
//! re-reads them every second. A value given to `kfs start` as a flag wins over them.
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::write_private;

pub const DEFAULT_CACHE: u64 = 5 << 30;
pub const DEFAULT_REPLICAS: usize = 2;

/// Settings that may be set. Absent fields mean "not set"; unknown fields are ignored.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<usize>,
    /// Remove copies from this device once an ordinary member has them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offload: Option<bool>,
}

fn path(home: &Path) -> PathBuf {
    home.join("settings.json")
}

/// A missing file means nothing is saved. A damaged one is an error.
pub fn load(home: &Path) -> Result<Saved> {
    match std::fs::read(path(home)) {
        Ok(raw) => serde_json::from_slice(&raw).context("settings.json is damaged; delete it to reset this pool's settings"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Saved::default()),
        Err(e) => Err(e).context("reading settings.json"),
    }
}

/// Update only the given fields. Anything else already in the file is kept.
pub fn save(home: &Path, changes: Saved) -> Result<()> {
    let mut map: Map<String, Value> = match std::fs::read(path(home)) {
        Ok(raw) => match serde_json::from_slice(&raw) {
            Ok(Value::Object(map)) => map,
            _ => bail!("settings.json is damaged; delete it to reset this pool's settings"),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Map::new(),
        Err(e) => return Err(e).context("reading settings.json"),
    };
    if let Some(c) = changes.cache {
        map.insert("cache".into(), c.into());
    }
    if let Some(r) = changes.replicas {
        map.insert("replicas".into(), r.into());
    }
    if let Some(o) = changes.offload {
        map.insert("offload".into(), o.into());
    }
    write_private(&path(home), &serde_json::to_vec_pretty(&map)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kfs-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn set_updates_only_given_fields_and_keeps_unknown_ones() {
        let home = scratch("settings-merge");
        assert_eq!(load(&home).unwrap(), Saved::default());
        std::fs::write(home.join("settings.json"), br#"{"cache": 10, "future": [1, 2]}"#).unwrap();
        save(&home, Saved { replicas: Some(0), ..Default::default() }).unwrap();
        save(&home, Saved { offload: Some(true), ..Default::default() }).unwrap();
        assert_eq!(load(&home).unwrap(), Saved { cache: Some(10), replicas: Some(0), offload: Some(true) });
        let raw: Value = serde_json::from_slice(&std::fs::read(home.join("settings.json")).unwrap()).unwrap();
        assert_eq!(raw["future"], serde_json::json!([1, 2]));
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn damaged_settings_are_reported_not_overwritten() {
        let home = scratch("settings-damaged");
        std::fs::write(home.join("settings.json"), b"{ not json").unwrap();
        assert!(load(&home).is_err());
        assert!(save(&home, Saved { cache: Some(1), ..Default::default() }).is_err());
        assert_eq!(std::fs::read(home.join("settings.json")).unwrap(), b"{ not json");
        std::fs::remove_dir_all(&home).ok();
    }
}
