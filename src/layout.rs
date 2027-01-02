// SPDX-License-Identifier: MPL-2.0
//! Pool names from tickets are untrusted filesystem components.
use crate::pool_name;
use anyhow::{Result, bail};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// One spelling for names that look the same. An accented letter can be one character or a
/// letter and an accent, and macOS programs often pass on the other one than they were given.
pub fn nfc(name: &str) -> String {
    name.nfc().collect()
}

pub fn validate(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name.trim() != name
        || name.starts_with('.')
        || name.contains(['/', ':', '\\'])
        || name.chars().any(char::is_control)
    {
        bail!("choose a single visible folder name of 1–64 bytes");
    }
    Ok(())
}

// Keep the original private pool in place. Additional pools have independent identities.
pub fn private_home(base: &Path, name: &str) -> Result<PathBuf> {
    if base.join("config.json").try_exists()? && nfc(&pool_name(base)?) == nfc(name) {
        return Ok(base.to_owned());
    }
    // Being left, and without its config already.
    if crate::leave::unfinished_name(base).is_some_and(|n| nfc(&n) == nfc(name)) {
        return Ok(base.to_owned());
    }
    Ok(base.join("pools").join(name))
}

/// Homes of every private pool created or joined under this base.
pub fn private_homes(base: &Path) -> Result<Vec<PathBuf>> {
    let mut homes = vec![base.to_owned()];
    match std::fs::read_dir(base.join("pools")) {
        Ok(list) => {
            for entry in list {
                homes.push(entry?.path());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    homes.retain(|h| h.join("config.json").is_file());
    homes.sort();
    Ok(homes)
}

pub fn new_home(base: &Path, name: &str, selected: Option<&str>) -> Result<PathBuf> {
    if let Some(selected) = selected {
        if name != selected {
            bail!("--pool must match the new pool name");
        }
        return Ok(base.to_owned());
    }
    if base.join("config.json").try_exists()? || base.join("pools").join(name).try_exists()? {
        private_home(base, name)
    } else {
        Ok(base.to_owned())
    }
}

/// Files being written or edited. The only readable copies puddle keeps.
pub fn work(home: &Path) -> Result<PathBuf> {
    let dir = home.join("work");
    if dir.is_symlink() {
        bail!("the work folder cannot be a symbolic link");
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    // Unfinished copies from a run that was cut short.
    let tmp = home.join("tmp");
    if tmp.is_dir() && !tmp.is_symlink() {
        std::fs::remove_dir_all(&tmp)?;
    }
    std::fs::DirBuilder::new().mode(0o700).create(&tmp)?;
    Ok(dir.canonicalize()?)
}

/// Where pools are mounted. macOS shows each one as a volume, wherever it is, so there the
/// folder is out of the way. Linux file managers do not, so there it is in plain sight.
#[cfg(any(target_os = "macos", target_os = "linux", feature = "cli", test))]
pub fn mount_root(user: &Path) -> PathBuf {
    if cfg!(target_os = "macos") { user.join("Library/Puddle") } else { old_mount_root(user) }
}

/// Where every puddle mounted pools before macOS got its own place.
#[cfg(any(target_os = "macos", target_os = "linux", feature = "cli", test))]
pub fn old_mount_root(user: &Path) -> PathBuf {
    user.join("puddle")
}

/// Default mount point of the shared root volume that lists mounted pools
/// in one place. Kept outside `mount_root` so it never collides with a pool's
/// own name.
#[cfg(any(target_os = "macos", target_os = "linux", feature = "cli", test))]
pub fn shared_root(user: &Path) -> PathBuf {
    if cfg!(target_os = "macos") { user.join("Library/Puddle-Root/Puddle") } else { user.join("puddle-root") }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mounts_under_home() {
        let root = if cfg!(target_os = "macos") { "/home/me/Library/Puddle" } else { "/home/me/puddle" };
        assert_eq!(mount_root(Path::new("/home/me")), Path::new(root));
        let shared = if cfg!(target_os = "macos") { "/home/me/Library/Puddle-Root/Puddle" } else { "/home/me/puddle-root" };
        assert_eq!(shared_root(Path::new("/home/me")), Path::new(shared));
    }

    #[test]
    fn safe_mount_names() {
        for name in [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            ".hidden",
            "x\n",
        ] {
            assert!(validate(name).is_err());
        }
        assert!(validate("family photos").is_ok());
    }
}
