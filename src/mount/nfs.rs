// SPDX-License-Identifier: MPL-2.0
//! macOS: an NFSv3 server on a private socket, mounted by the client built into the
//! system, so nothing has to be installed.
use std::{
    fs::Permissions,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use nfs3_server::test_reexports::{RPCContext, TransactionTracker, process_socket};
use tokio::{net::UnixListener, process::Command, task::JoinHandle};

use super::{Kfs, space::Space};

pub struct Mounted {
    dir: PathBuf,
    server: JoinHandle<()>,
}

/// Connections that are open stay until the system closes them.
impl Drop for Mounted {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Mounted {
    pub async fn unmount(self) -> Result<()> {
        unmount(&self.dir).await
    }

    /// Whether the system still has it. It lets go when the user ejects the pool in Finder,
    /// and when kfs has not answered for a minute.
    pub async fn is_live(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        let device = async |p: &Path| tokio::fs::symlink_metadata(p).await.map(|m| m.dev());
        let Some(parent) = self.dir.parent() else { return true };
        match (device(&self.dir).await, device(parent).await) {
            (Ok(own), Ok(outer)) => own != outer,
            (Err(e), _) => e.kind() != std::io::ErrorKind::NotFound,
            _ => true,
        }
    }
}

/// Where the server listens. The path becomes a mount option, so it cannot hold a comma,
/// and macOS limits its length. A home it does not suit gets one in the user's own
/// temporary folder.
fn socket_path(home: &Path) -> Result<PathBuf> {
    let home = home.canonicalize()?;
    let private = home.join("nfs.sock");
    let suits = |p: &Path| p.to_str().is_some_and(|p| p.len() <= 103 && !p.contains([',', '<', '>']));
    if suits(&private) {
        return Ok(private);
    }
    let id = blake3::hash(home.as_os_str().as_encoded_bytes());
    let path = std::env::temp_dir().canonicalize()?.join(format!("kfs2-{}-nfs.sock", &id.to_hex()[..24]));
    ensure!(suits(&path), "no usable place for a socket: {}", path.display());
    Ok(path)
}

/// NFS lets a caller claim to be anybody, and a TCP port on this Mac is open to every
/// user and program that runs here. So the server takes only connections made by this
/// user, or by the system on their behalf.
async fn serve(fs: Kfs, socket: &Path) -> Result<JoinHandle<()>> {
    let disk = fs.core.set.work.clone();
    if socket.symlink_metadata().is_ok() {
        std::fs::remove_file(socket)?;
    }
    let listener = UnixListener::bind(socket).context("starting the local NFS server")?;
    std::fs::set_permissions(socket, Permissions::from_mode(0o600))?;
    let context = RPCContext::test_ctx("/", Arc::new(fs)).await?;
    let me = rustix::process::geteuid().as_raw();
    Ok(tokio::spawn(async move {
        let mut count = 0u64;
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    tracing::warn!("NFS server: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            match stream.peer_cred().map(|c| c.uid()) {
                Ok(uid) if uid == me || uid == 0 => {}
                other => {
                    tracing::warn!("refused an NFS connection from {other:?}");
                    continue;
                }
            }
            count += 1;
            let mut context = context.clone();
            // Repeated calls are recognised within one connection only.
            context.client_addr = format!("local {count}");
            context.transaction_tracker = Arc::new(TransactionTracker::new(Duration::from_secs(60), 256, 1024));
            tokio::spawn(process_socket(Space::new(stream, disk.clone()), context));
        }
    }))
}

pub(super) async fn attach(fs: Kfs, dir: &Path) -> Result<Mounted> {
    let socket = socket_path(&fs.core.set.home)?;
    let server = serve(fs, &socket).await?;
    let socket = socket.display();
    let opts = format!(
        "rw,nosuid,nodev,noexec,vers=3,proto=ticotsord,port={socket},mountport={socket},soft,intr,locallocks,\
         timeo=100,retrans=3,deadtimeout=60,rsize=1048576,readahead=8,rdirplus,actimeo=2,nonegnamecache"
    );
    let out = Command::new("/sbin/mount_nfs")
        .args(["-o", &opts, &format!("<{socket}>:/")])
        .arg(dir)
        .output()
        .await?;
    let mounted = Mounted { dir: dir.to_owned(), server };
    if !out.status.success() {
        bail!("mount_nfs failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(mounted)
}

pub(super) async fn is_mounted(dir: &Path) -> Result<bool> {
    let out = Command::new("/sbin/mount").args(["-t", "nfs"]).output().await?;
    let resolved = dir.parent().and_then(|p| p.canonicalize().ok())
        .and_then(|p| dir.file_name().map(|name| p.join(name)));
    let needle = format!(":/ on {} (", resolved.as_deref().unwrap_or(dir).display());
    // An older kfs that was killed leaves a mount from 127.0.0.1 behind.
    let ours = |l: &str| l.split_once(&needle).is_some_and(|(from, _)| from == "127.0.0.1" || from.ends_with("nfs.sock>"));
    Ok(String::from_utf8_lossy(&out.stdout).lines().any(ours))
}

pub(super) async fn unmount(dir: &Path) -> Result<()> {
    for args in [&[][..], &["-f"][..]] {
        let out = Command::new("/sbin/umount").args(args).arg(dir).output().await?;
        if out.status.success() {
            return Ok(());
        }
    }
    bail!("could not unmount {}", dir.display())
}
