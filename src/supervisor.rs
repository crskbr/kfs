// SPDX-License-Identifier: MPL-2.0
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

use crate::{Event, StartOptions, enroll, layout, leave, start_pool};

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
    fn reap(&mut self, home: &Path, report: impl Fn(Event<'_>)) {
        let Some(task) = self.task.take() else { return };
        match task.join().unwrap_or_else(|_| Err(anyhow!("the pool crashed"))) {
            // A clean stop was asked for (`kfs leave`), so it can start again at once.
            Ok(()) => {}
            Err(e) => {
                // Stopping a pool that is being left is not a failure.
                if !leave::is_leaving(home) {
                    let error = format!("{e:#}");
                    if error != self.error {
                        report(Event::PoolError { home, error: &error });
                        std::fs::write(error_path(home), &error).ok();
                        self.error = error;
                    }
                }
                self.retry = Some(Instant::now() + RETRY);
            }
        }
    }
}

fn lock_path(base: &Path) -> PathBuf {
    base.join("start.lock")
}

fn error_path(home: &Path) -> PathBuf {
    home.join("last-error")
}

/// Why the pool last failed to run under the current supervisor.
pub fn last_error(home: &Path) -> Option<String> {
    std::fs::read_to_string(error_path(home)).ok()
}

/// Whether a `kfs start` covering all pools is running. The kernel drops the
/// lock with its process, so a crash cannot leave a stale answer.
pub fn running(base: &Path) -> bool {
    File::open(lock_path(base)).is_ok_and(|f| matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

/// The lock is only held while a supervisor can pick up new pools. Older
/// supervisors leave it empty, so they cannot trigger automatic enrollment.
pub fn mounting(base: &Path) -> bool {
    running(base) && std::fs::read(lock_path(base)).is_ok_and(|mode| mode == b"mount")
}

pub async fn run(
    base: PathBuf, options: StartOptions, tickets: Option<&str>, mut stop: watch::Receiver<bool>,
    report: fn(Event<'_>),
) -> Result<()> {
    std::fs::create_dir_all(&base)?;
    // Do not truncate the running supervisor's mode when a second start fails.
    let mut lock = File::options().write(true).create(true).truncate(false).open(lock_path(&base))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => bail!("kfs is already running; new pools are picked up automatically"),
        Err(TryLockError::Error(e)) => return Err(e).context("locking the kfs home"),
    }
    lock.set_len(0)?;
    if options.mount.is_some() && options.control {
        use std::io::Write;
        lock.write_all(b"mount")?;
    }
    // Only now that no other kfs can be running these pools.
    if let Some(tickets) = tickets {
        enroll::join_all(&base, None, tickets, report);
    }
    let mut pools = BTreeMap::<PathBuf, Pool>::new();
    let mut idle = false;
    loop {
        let homes = layout::private_homes(&base).unwrap_or_else(|e| {
            tracing::warn!("looking for pools: {e:#}");
            vec![]
        });
        if homes.is_empty() && !idle {
            tracing::info!("no pools on this device yet; add one with `kfs join <ticket>`, or start kfs with an invite in KFS_JOIN");
        }
        idle = homes.is_empty();
        for (home, pool) in &mut pools {
            if pool.task.as_ref().is_some_and(|t| t.is_finished()) {
                pool.reap(home, report);
            }
        }
        // Forget pools whose home is gone (left), so joining them again starts at once.
        pools.retain(|home, pool| pool.task.is_some() || homes.contains(home));
        for home in &homes {
            // A pool being left is never started again, and its marker is not ours to remove.
            if leave::is_leaving(home) {
                continue;
            }
            let pool = pools.entry(home.clone()).or_insert_with(|| {
                std::fs::remove_file(error_path(home)).ok(); // from an earlier run
                Pool::default()
            });
            if pool.task.is_none() && pool.retry.is_none_or(|t| t <= Instant::now()) {
                pool.task = Some(spawn(home.clone(), options.clone(), stop.clone(), report)?);
            }
        }
        tokio::select! {
            _ = stop.wait_for(|s| *s) => break,
            _ = tokio::time::sleep(SCAN) => {}
        }
    }
    tokio::task::spawn_blocking(move || pools.iter_mut().for_each(|(home, pool)| pool.reap(home, report))).await?;
    Ok(())
}

/// Each pool gets its own runtime: dropping it ends all of the pool's background
/// tasks, so a failed pool leaves nothing behind and can be started again.
fn spawn(
    home: PathBuf, options: StartOptions, stop: watch::Receiver<bool>, report: fn(Event<'_>),
) -> Result<JoinHandle<Result<()>>> {
    Ok(std::thread::Builder::new().name("pool".into()).spawn(move || {
        let runtime = tokio::runtime::Runtime::new()?;
        let result = runtime.block_on(start_pool(&home, options, stop, report, None));
        runtime.shutdown_timeout(Duration::from_secs(5));
        result
    })?)
}
