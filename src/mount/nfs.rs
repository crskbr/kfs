//! macOS: an NFSv3 server on localhost, mounted by the client built into the
//! system, so nothing has to be installed.
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use nfs3_server::tcp::{Builder, NFSTcp};
use tokio::process::Command;

use super::Kfs;

pub struct Mounted(PathBuf);

impl Mounted {
    pub async fn unmount(self) -> Result<()> {
        unmount(&self.0).await
    }
}

pub(super) async fn attach(fs: Kfs, dir: &Path) -> Result<Mounted> {
    let server = Builder::new()
        .filesystem(fs)
        .bind("127.0.0.1:0".parse()?)
        .await
        .context("starting the local NFS server")?;
    let port = server.get_listen_port();
    tokio::spawn(async move { server.handle_forever().await });
    let opts = format!(
        "rw,nosuid,nodev,noexec,vers=3,tcp,port={port},mountport={port},soft,intr,locallocks,\
         timeo=100,retrans=3,deadtimeout=60,rsize=1048576,readahead=8,rdirplus,actimeo=2,nonegnamecache"
    );
    let out = Command::new("/sbin/mount_nfs")
        .args(["-o", &opts, "127.0.0.1:/"])
        .arg(dir)
        .output()
        .await?;
    if !out.status.success() {
        bail!("mount_nfs failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(Mounted(dir.to_owned()))
}

pub(super) async fn is_mounted(dir: &Path) -> Result<bool> {
    let out = Command::new("/sbin/mount").args(["-t", "nfs"]).output().await?;
    let resolved = dir.parent().and_then(|p| p.canonicalize().ok())
        .and_then(|p| dir.file_name().map(|name| p.join(name)));
    let needle = format!("127.0.0.1:/ on {} (", resolved.as_deref().unwrap_or(dir).display());
    Ok(String::from_utf8_lossy(&out.stdout).lines().any(|l| l.starts_with(&needle)))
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
