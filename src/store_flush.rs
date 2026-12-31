// SPDX-License-Identifier: MPL-2.0
//! Opens the blob store on iOS without losing its protection against power loss.
//!
//! In that mode iroh-blobs flushes the whole volume on open, because an earlier run
//! may have left writes that never reached the disk. iOS refuses that call to apps with
//! EPERM (the simulator does not), so no pool would open. Here the call is answered by
//! puddle instead, which syncs every file in the folder it is asked about. That covers the
//! same files: everything the store relies on besides its database, which syncs itself.
//!
//! The linker takes this function before the system's. If it ever stopped doing so,
//! pools would fail to open; they would not lose the protection silently.
use rustix::fs::{self, Dir, FileType, Mode, OFlags};
use std::os::fd::BorrowedFd;

#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
extern "C" fn fsync_volume_np(fd: std::ffi::c_int, _flags: std::ffi::c_int) -> std::ffi::c_int {
    // SAFETY: the caller keeps the descriptor open during the call.
    let dir = unsafe { BorrowedFd::borrow_raw(fd) };
    // Like the system's, it returns the error instead of setting errno.
    flush(dir).map_or_else(|e| e.raw_os_error(), |()| 0)
}

/// Any failure fails the whole flush. The store keeps its files directly in `dir`.
fn flush(dir: BorrowedFd<'_>) -> rustix::io::Result<()> {
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        if entry.file_type() != FileType::RegularFile { continue }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = fs::openat(dir, entry.file_name(), flags, Mode::empty())?;
        // Hands the file to the drive. Fast if there is nothing left to write.
        fs::fsync(file)?;
    }
    // Makes the drive write out everything it was handed, once for all files.
    fs::fsync(dir)?;
    fs::fcntl_fullfsync(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::{File, Permissions}, os::{fd::AsFd, unix::fs::{PermissionsExt, symlink}}};

    #[test]
    fn reaches_every_file_and_reports_failure() {
        let dir = std::env::temp_dir().join(format!("puddle-flush-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let sync = || flush(File::open(&dir).unwrap().as_fd());
        sync().unwrap();
        for n in 0..300 { std::fs::write(dir.join(n.to_string()), b"data").unwrap() }
        std::fs::create_dir(dir.join("folder")).unwrap();
        symlink("missing", dir.join("link")).unwrap();
        sync().unwrap();
        // One file that cannot be synced, wherever it is in the listing.
        std::fs::set_permissions(dir.join("150"), Permissions::from_mode(0)).unwrap();
        assert_eq!(sync(), Err(rustix::io::Errno::ACCESS));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
