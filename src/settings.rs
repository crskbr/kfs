// SPDX-License-Identifier: MPL-2.0
//! Per-pool settings in `settings.json`. `puddle set` changes them, and a running pool
//! re-reads them every second. A value given to `puddle start` as a flag wins over them.
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::write_durable;

pub const DEFAULT_CACHE: u64 = 5 << 30;


/// Settings that may be set. Absent fields mean "not set"; unknown fields are ignored.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<u64>,
    /// Zero leaves unused copies here until space is needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_days: Option<u32>,
    /// Remove copies from this device once a storage device has them. It stays a bool, since
    /// older puddle versions reject the file otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offload: Option<bool>,
    /// With `offload`, keep recently used files and remove the least recently used ones only
    /// when space is needed. Without `offload` it means nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent: Option<bool>,
    /// Whether the pool is mounted at its usual place on this device. Older puddle versions
    /// ignore it and mount the pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<bool>,
    /// This device holds copies for the pool only when servers cannot, as the console set it.
    /// Older puddle versions ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<bool>,
    /// A change of `fallback` that other members may not all have heard. Kept, so that a restart
    /// does not forget that nothing may be dropped yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_pending: Option<bool>,
}

pub fn valid_cache_days(days: u32) -> bool {
    matches!(days, 0 | 1 | 7 | 30 | 90)
}

/// What `puddle set --offload` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offload {
    Off,
    On,
    /// Keep recently used files. The least recently used go only when space is needed.
    Recent,
}

impl Offload {
    /// The settings that store this mode.
    pub fn saved(self) -> Saved {
        let (offload, recent) = match self {
            Self::Off => (false, false),
            Self::On => (true, false),
            Self::Recent => (true, true),
        };
        Saved { offload: Some(offload), recent: Some(recent), ..Default::default() }
    }
}

impl FromStr for Offload {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        // The values that `puddle set --offload` took before, then the new one.
        match s.to_ascii_lowercase().as_str() {
            "on" | "yes" | "y" | "true" | "t" | "1" => Ok(Self::On),
            "off" | "no" | "n" | "false" | "f" | "0" => Ok(Self::Off),
            "recent" => Ok(Self::Recent),
            _ => Err(format!("{s:?} is not on, off or recent")),
        }
    }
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

/// Everything in the file, so that unknown fields are kept.
fn read_map(home: &Path) -> Result<Map<String, Value>> {
    match std::fs::read(path(home)) {
        Ok(raw) => match serde_json::from_slice(&raw) {
            Ok(Value::Object(map)) => Ok(map),
            _ => bail!("settings.json is damaged; delete it to reset this pool's settings"),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) => Err(e).context("reading settings.json"),
    }
}

/// Update only the given fields. Anything else already in the file is kept.
pub fn save(home: &Path, changes: Saved) -> Result<()> {
    update(home, changes, false)
}

/// Take over what the console says for this device. That it keeps everything is in the member
/// log, where others can see it.
#[cfg(feature = "service")]
pub fn apply(home: &Path, new: &crate::orders::DeviceSettings, phone: bool) -> Result<()> {
    let new = if phone { for_phone(new) } else { new.clone() };
    let mode = if new.keep == crate::orders::KeepMode::Recent { Offload::Recent } else { Offload::Off };
    update(home, Saved { cache: new.limit, mount: Some(new.mount), ..mode.saved() }, new.limit.is_none())
}

/// A phone only downloads what it uses, even if asked to keep everything.
#[cfg(feature = "service")]
pub(crate) fn for_phone(new: &crate::orders::DeviceSettings) -> crate::orders::DeviceSettings {
    use crate::orders::KeepMode;
    let mut settings = new.clone();
    if settings.keep == KeepMode::All { settings.keep = KeepMode::Used; }
    settings.limit = settings.limit.or(Some(DEFAULT_CACHE));
    settings
}

/// Apply a whole `puddle set` command in one rename, including a cache reset.
pub fn update(home: &Path, changes: Saved, reset_cache: bool) -> Result<()> {
    // Lock the directory because write_durable replaces the settings file.
    let dir = std::fs::File::open(home)?;
    dir.lock()?;
    let mut map = read_map(home)?;
    // Saved omits unset fields, so this also preserves settings from newer versions.
    let Value::Object(fields) = serde_json::to_value(changes)? else {
        bail!("expected a settings object");
    };
    map.extend(fields);
    if reset_cache {
        map.remove("cache");
    }
    // A power cut must not leave it empty, which would lose the cache limit and the mount setting.
    write_durable(&path(home), &serde_json::to_vec_pretty(&map)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("puddle-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn concurrent_updates_keep_both_changes() {
        let home = scratch("settings-concurrent");
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for changes in [
                Saved { cache: Some(10), ..Default::default() },
                Saved { mount: Some(false), ..Default::default() },
            ] {
                let (home, start) = (&home, &start);
                scope.spawn(move || {
                    start.wait();
                    save(home, changes).unwrap();
                });
            }
        });
        assert_eq!(load(&home).unwrap(), Saved { cache: Some(10), mount: Some(false), ..Default::default() });
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn set_updates_only_given_fields_and_keeps_unknown_ones() {
        let home = scratch("settings-merge");
        assert_eq!(load(&home).unwrap(), Saved::default());
        std::fs::write(home.join("settings.json"), br#"{"cache": 10, "future": [1, 2]}"#).unwrap();
        save(&home, Saved { offload: Some(true), ..Default::default() }).unwrap();
        save(&home, Saved { mount: Some(false), ..Default::default() }).unwrap();
        assert_eq!(load(&home).unwrap(), Saved { cache: Some(10), offload: Some(true), mount: Some(false), ..Default::default() });
        let raw: Value = serde_json::from_slice(&std::fs::read(home.join("settings.json")).unwrap()).unwrap();
        assert_eq!(raw["future"], serde_json::json!([1, 2]));
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn offload_modes_are_saved_so_older_puddle_can_read_them() {
        let home = scratch("settings-modes");
        for mode in [Offload::On, Offload::Recent, Offload::Off] {
            save(&home, mode.saved()).unwrap();
            let raw: Value = serde_json::from_slice(&std::fs::read(home.join("settings.json")).unwrap()).unwrap();
            assert!(raw["offload"].is_boolean(), "{mode:?}: {raw}");
            assert_eq!(load(&home).unwrap(), mode.saved());
            let text = serde_json::to_string(&mode.saved()).unwrap();
            assert_eq!(serde_json::from_str::<Saved>(&text).unwrap(), mode.saved());
        }
        assert_eq!(Offload::On.saved(), Saved { offload: Some(true), recent: Some(false), ..Default::default() });
        // A file that has only `offload`, as older puddle wrote it.
        std::fs::write(home.join("settings.json"), br#"{"offload": true}"#).unwrap();
        assert_eq!(load(&home).unwrap(), Saved { offload: Some(true), ..Default::default() });
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn offload_values_are_the_old_ones_and_recent() {
        for yes in ["on", "ON", "yes", "true", "1", "y", "t"] {
            assert_eq!(yes.parse::<Offload>(), Ok(Offload::On), "{yes}");
        }
        for no in ["off", "no", "false", "0", "n", "f"] {
            assert_eq!(no.parse::<Offload>(), Ok(Offload::Off), "{no}");
        }
        assert_eq!("recent".parse::<Offload>(), Ok(Offload::Recent));
        assert!("sometimes".parse::<Offload>().is_err());
    }

    #[test]
    fn cache_reset_preserves_unknown_fields_and_applies_other_changes() {
        let home = scratch("settings-forget");
        std::fs::write(home.join("settings.json"), br#"{"cache": 10, "replicas": 1, "future": true}"#).unwrap();
        update(&home, Saved { mount: Some(true), ..Default::default() }, true).unwrap();
        assert_eq!(load(&home).unwrap(), Saved { mount: Some(true), ..Default::default() });
        let raw: Value = serde_json::from_slice(&std::fs::read(home.join("settings.json")).unwrap()).unwrap();
        assert_eq!(raw["future"], true);
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn damaged_settings_are_reported_not_overwritten() {
        let home = scratch("settings-damaged");
        std::fs::write(home.join("settings.json"), b"{ not json").unwrap();
        assert!(load(&home).is_err());
        assert!(save(&home, Saved { cache: Some(1), ..Default::default() }).is_err());
        assert!(update(&home, Saved::default(), true).is_err());
        assert_eq!(std::fs::read(home.join("settings.json")).unwrap(), b"{ not json");
        std::fs::remove_dir_all(&home).ok();
    }
}
