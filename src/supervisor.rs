//! Runs every known pool in one process and picks up new ones as they appear.
//! `kfs join` and `kfs create` write a pool's config atomically, so watching for
//! config files is all the coordination needed.
use std::{
    collections::BTreeMap,
    fs::{File, TryLockError},
    path::{Path, PathBuf},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use tokio::sync::watch;

use crate::{StartArgs, layout, start_pool};

const SCAN: Duration = Duration::from_secs(1);
const RETRY: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Pool {
    task: Option<JoinHandle<Result<()>>>,
    /// Last failure, so that retries do not repeat the same message.
    error: String,
    retry: Option<Instant>,
}

impl Pool {
    fn reap(&mut self, home: &Path) {
        let Some(task) = self.task.take() else { return };
        if let Err(e) = task.join().unwrap_or_else(|_| Err(anyhow!("the pool crashed"))) {
            let error = format!("{e:#}");
            if error != self.error {
                eprintln!("Pool in {} failed: {error}", home.display());
                self.error = error;
            }
        }
        self.retry = Some(Instant::now() + RETRY);
    }
}

fn lock_path(base: &Path) -> PathBuf {
    base.join("start.lock")
}

/// Whether a `kfs start` covering all pools is running. The kernel drops the
/// lock with its process, so a crash cannot leave a stale answer.
pub fn running(base: &Path) -> bool {
    File::open(lock_path(base)).is_ok_and(|f| matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

pub async fn run(base: PathBuf, user: PathBuf, args: StartArgs, mut stop: watch::Receiver<bool>) -> Result<()> {
    std::fs::create_dir_all(&base)?;
    let lock = File::create(lock_path(&base))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => bail!("kfs is already running; new pools are picked up automatically"),
        Err(TryLockError::Error(e)) => return Err(e).context("locking the kfs home"),
    }
    if args.no_discovery {
        eprintln!("Leaving out the public pool, which requires discovery.");
    }
    let global = layout::global_home(&base);
    let mut pools = BTreeMap::<PathBuf, Pool>::new();
    loop {
        let mut homes = layout::private_homes(&base).unwrap_or_else(|e| {
            tracing::warn!("looking for pools: {e:#}");
            vec![]
        });
        if !args.no_discovery {
            homes.push(global.clone());
        }
        for (home, pool) in &mut pools {
            if pool.task.as_ref().is_some_and(|t| t.is_finished()) {
                pool.reap(home);
            }
        }
        for home in homes {
            let is_global = home == global;
            let pool = pools.entry(home.clone()).or_default();
            if pool.task.is_none() && pool.retry.is_none_or(|t| t <= Instant::now()) {
                pool.task = Some(spawn(home, user.clone(), is_global, args.clone(), stop.clone())?);
            }
        }
        tokio::select! {
            _ = stop.wait_for(|s| *s) => break,
            _ = tokio::time::sleep(SCAN) => {}
        }
    }
    tokio::task::spawn_blocking(move || pools.iter_mut().for_each(|(home, pool)| pool.reap(home))).await?;
    Ok(())
}

/// Each pool gets its own runtime: dropping it ends all of the pool's background
/// tasks, so a failed pool leaves nothing behind and can be started again.
fn spawn(
    home: PathBuf,
    user: PathBuf,
    global: bool,
    mut args: StartArgs,
    stop: watch::Receiver<bool>,
) -> Result<JoinHandle<Result<()>>> {
    if global {
        // Options meant for private pools must not reveal a name to strangers or
        // store their files. `kfs start --global` can still set both.
        args.name = None;
        args.replicas = None;
    }
    Ok(std::thread::Builder::new().name("pool".into()).spawn(move || {
        let runtime = tokio::runtime::Runtime::new()?;
        let result = runtime.block_on(start_pool(&home, &user, global, args, stop));
        runtime.shutdown_timeout(Duration::from_secs(5));
        result
    })?)
}
