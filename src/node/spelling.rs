// SPDX-License-Identifier: MPL-2.0
//! Names in the work folder of a Mac. Its disk takes `README.md` and `Readme.md` for one
//! name, and so the two ways of writing an accented letter. The pool tells them apart, so
//! of such files only one can be in the work folder at a time, and the other must never be
//! written through it.
use std::{io, path::Path};

use super::{Core, storage::hidden};

fn busy() -> io::Error {
    io::ErrorKind::ResourceBusy.into()
}

/// Remove a folder if there are only empty folders in it.
fn clear(dir: &Path) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            clear(&entry.path());
        }
    }
    std::fs::remove_dir(dir).ok();
}

impl Core {
    /// Clear the way for a file or folder at `path`: nothing may be there, or lead there,
    /// under another spelling. A copy that is shared gives way. One that is still being
    /// changed cannot, and the caller gets `ResourceBusy`: it can try again once that is
    /// shared. `moving` is what is about to be renamed to this path, and so not in the way.
    /// With `folder` a folder is to be there, which takes over one of another spelling.
    /// The caller holds the mount gate.
    pub(crate) fn make_room(&self, path: &str, moving: Option<&str>, folder: bool) -> io::Result<()> {
        if !cfg!(any(target_os = "macos", target_os = "ios")) {
            return Ok(());
        }
        // Mostly its folder is there as spelled and the name is free, under any spelling.
        let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
        if matches!(std::fs::symlink_metadata(self.set.work.join(path)), Err(e) if e.kind() == io::ErrorKind::NotFound)
            && (dir.is_empty() || self.set.work.join(dir).canonicalize().is_ok_and(|real| real.ends_with(dir)))
        {
            return Ok(());
        }
        let root = self.set.work.canonicalize()?;
        for (end, _) in path.match_indices('/').chain([(path.len(), "")]) {
            let wanted = &path[..end];
            let full = self.set.work.join(wanted);
            let meta = match std::fs::symlink_metadata(&full) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e),
            };
            // A link is only ever under a private name. Asking for its real path would follow it.
            if meta.is_symlink() {
                let mut names = std::fs::read_dir(full.parent().unwrap_or(&root))?.flatten().map(|e| e.file_name());
                return match names.any(|n| Some(n.as_os_str()) == full.file_name()) {
                    true if end == path.len() => Ok(()),
                    _ => Err(io::ErrorKind::AlreadyExists.into()),
                };
            }
            let real = full.canonicalize()?;
            let Some(there) = real.strip_prefix(&root).ok().and_then(Path::to_str) else {
                return Err(io::ErrorKind::AlreadyExists.into());
            };
            if Some(there) == moving && end < path.len() {
                // It would have to be in itself: its name is the folder's on this disk.
                return Err(io::ErrorKind::NotADirectory.into());
            }
            if there == wanted || Some(there) == moving {
                continue;
            }
            if hidden(there) {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            if !meta.is_dir() {
                self.drop_staged(there).map_err(|_| busy())?;
                return Ok(());
            }
            self.empty(there)?;
            if end == path.len() && !folder {
                // A file cannot take a folder's name, unless nothing was in it but shared
                // files. Else whoever asked is refused, and must find the folder as it was.
                clear(&root.join(there));
                return match std::fs::symlink_metadata(root.join(there)) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                    Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
                };
            }
            // What is left is only on this device, such as a `.DS_Store`. It goes along.
            match std::fs::rename(root.join(there), &full) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether something is in the work folder under exactly this name.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn in_work(&self, path: &str) -> io::Result<bool> {
        let full = self.set.work.join(path);
        if !cfg!(target_os = "macos") {
            return full.try_exists();
        }
        match full.canonicalize() {
            Ok(real) => Ok(real.ends_with(path)),
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Take the shared copies out of a folder in the work folder.
    fn empty(&self, dir: &str) -> io::Result<()> {
        let mut todo = vec![dir.to_string()];
        while let Some(dir) = todo.pop() {
            let entries = match std::fs::read_dir(self.set.work.join(&dir)) {
                Ok(entries) => entries,
                // Cleared away with the last file in it.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name().into_string().map_err(|_| busy())?;
                let path = format!("{dir}/{name}");
                if entry.file_type()?.is_dir() {
                    todo.push(path);
                } else if !hidden(&path) {
                    self.drop_staged(&path).map_err(|_| busy())?;
                }
            }
        }
        Ok(())
    }
}
