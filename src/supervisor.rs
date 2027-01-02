// SPDX-License-Identifier: MPL-2.0
//! Runs every known pool in one process and picks up new ones as they appear.
//! `puddle join` and `puddle create` write a pool's config atomically, so watching for
//! config files is all the coordination needed.
use std::{
    collections::BTreeMap,
    fs::{File, TryLockError},
    path::{Path, PathBuf},
    sync::Arc,
    thread::JoinHandle,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use tokio::sync::watch;

use crate::{Event, StartOptions, enroll, layout, leave, start_pool};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use crate::mount::{
    self,
    root::{self, MountedPool, RootFs, RootRegistry, RootRuntime},
};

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
            // A clean stop was asked for (`puddle leave`), so it can start again at once.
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

/// Whether a `puddle start` covering all pools is running. The kernel drops the
/// lock with its process, so a crash cannot leave a stale answer.
pub fn running(base: &Path) -> bool {
    File::open(lock_path(base)).is_ok_and(|f| matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
struct ActiveRoot {
    dir: PathBuf,
    mounted: mount::Mounted,
    fs: Arc<RootFs>,
    stop: watch::Sender<bool>,
    last_entries: Vec<root::RootEntryInfo>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn remove_empty_root(dir: &Path, user: &Path) {
    std::fs::remove_dir(dir).ok();
    if cfg!(target_os = "macos")
        && let Some(parent) = dir.parent()
        && let Some(default_parent) = layout::shared_root(user).parent()
        && root::canonicalize_prefix(parent) == root::canonicalize_prefix(default_parent)
    {
        std::fs::remove_dir(parent).ok();
    }
}

pub async fn run(
    base: PathBuf,
    options: StartOptions,
    tickets: Option<&str>,
    #[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(unused_variables))]
    root_override: Option<Option<PathBuf>>,
    mut stop: watch::Receiver<bool>,
    report: fn(Event<'_>),
) -> Result<()> {
    std::fs::create_dir_all(&base)?;
    crate::config::exclude_from_backup(&base);
    // Do not truncate the running supervisor's mode when a second start fails.
    let lock = File::options().write(true).create(true).truncate(false).open(lock_path(&base))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => bail!("puddle is already running; new pools are picked up automatically"),
        Err(TryLockError::Error(e)) => return Err(e).context("locking the puddle home"),
    }
    lock.set_len(0)?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    root::clear_runtime(&base);
    // Only now that no other puddle can be running these pools.
    if let Some(tickets) = tickets {
        enroll::join_all(&base, None, tickets, report);
    }
    let mut pools = BTreeMap::<PathBuf, Pool>::new();
    let mut idle = false;
    #[cfg(feature = "service")]
    let service_registry = crate::service::PoolRegistry::new();
    #[cfg(feature = "service")]
    let service_task = tokio::spawn(crate::service::run_reporter(
        base.clone(),
        service_registry.clone(),
        stop.clone(),
    ));
    #[cfg(all(feature = "service", feature = "cli"))]
    let orders_task = tokio::spawn(crate::service::run_orders(
        base.clone(),
        service_registry.clone(),
        stop.clone(),
    ));
    #[cfg(all(feature = "service", feature = "cli"))]
    let welcomes_task = tokio::spawn(crate::service::run_welcomes(base.clone(), stop.clone()));
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let registry = RootRegistry::new();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut active_root: Option<ActiveRoot> = None;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut root_retry = Instant::now();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut root_error = String::new();
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let mut root_release_retry = Instant::now();

    loop {
        let homes = layout::private_homes(&base).unwrap_or_else(|e| {
            tracing::warn!("looking for pools: {e:#}");
            vec![]
        });
        if homes.is_empty() && !idle {
            tracing::info!("no pools on this device yet; add one with `puddle join <ticket>`, or start puddle with an invite in PUDDLE_JOIN");
        }
        idle = homes.is_empty();
        for (home, pool) in &mut pools {
            if pool.task.as_ref().is_some_and(|t| t.is_finished()) {
                pool.reap(home, report);
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                registry.clear_mounted(home);
                #[cfg(feature = "service")]
                service_registry.remove(home);
            }
        }
        // Forget pools whose home is gone (left), so joining them again starts at once.
        pools.retain(|home, pool| {
            let keep = pool.task.is_some() || homes.contains(home);
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            if !keep {
                registry.clear_mounted(home);
            }
            #[cfg(feature = "service")]
            if !keep {
                service_registry.remove(home);
            }
            keep
        });
        for home in &homes {
            // A pool being left is never started again, and its marker is not ours to remove.
            if leave::is_leaving(home) {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                registry.clear_mounted(home);
                continue;
            }
            let pool = pools.entry(home.clone()).or_insert_with(|| {
                std::fs::remove_file(error_path(home)).ok(); // from an earlier run
                Pool::default()
            });
            if pool.task.is_none() && pool.retry.is_none_or(|t| t <= Instant::now()) {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let reg = registry.clone();
                #[cfg(feature = "service")]
                let sreg = service_registry.clone();
                pool.task = Some(spawn(
                    home.clone(),
                    options.clone(),
                    stop.clone(),
                    report,
                    #[cfg(any(target_os = "macos", target_os = "linux"))]
                    reg,
                    #[cfg(feature = "service")]
                    sreg,
                )?);
            }
        }

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if let Some(mount_opts) = &options.mount {
            let user = &mount_opts.user;
            let desired = match &root_override {
                Some(path) => Ok((true, path.clone().unwrap_or_else(|| layout::shared_root(user)))),
                None => root::load_config(&base).map(|c| (c.enabled, c.path.unwrap_or_else(|| layout::shared_root(user)))),
            };
            match desired {
                Ok((wanted, raw_dir)) => {
                    let target_dir = if wanted {
                        root::validate_path(&base, user, &raw_dir)
                    } else {
                        Ok(raw_dir.clone())
                    };
                    match target_dir {
                        Ok(dir) => {
                            #[cfg(target_os = "macos")]
                            if let Some(active) = &active_root
                                && !active.mounted.is_live().await
                            {
                                if wanted {
                                    tracing::warn!(target: "puddle", "shared root volume was unmounted; mounting it again");
                                }
                                let old = active_root.take().unwrap();
                                old.stop.send(true).ok();
                                drop(old.mounted);
                            }
                            let need_release = active_root.as_ref().is_some_and(|a| !wanted || a.dir != dir);
                            if need_release && root_release_retry <= Instant::now() {
                                let released = active_root.as_ref().unwrap().mounted.release().await.unwrap_or_else(|e| {
                                    tracing::warn!(target: "puddle", "unmounting shared root: {e:#}");
                                    false
                                });
                                if released {
                                    let old = active_root.take().unwrap();
                                    old.stop.send(true).ok();
                                    drop(old.mounted);
                                    remove_empty_root(&old.dir, user);
                                    root::clear_runtime(&base);
                                    root_error.clear();
                                    tracing::info!(target: "puddle", "shared root volume is no longer mounted");
                                } else {
                                    root_release_retry = Instant::now() + Duration::from_secs(3);
                                }
                            }
                            if !wanted && active_root.is_none() {
                                mount::clear_dead(&dir).await;
                                remove_empty_root(&dir, user);
                                root::clear_runtime(&base);
                                root_error.clear();
                            }
                            if wanted && active_root.is_none() && root_retry <= Instant::now() {
                                let (rstop_tx, rstop_rx) = watch::channel(false);
                                match mount::mount_root(&base, &dir, registry.clone(), rstop_rx).await {
                                    Ok((mounted, fs)) => {
                                        let entries = fs.refresh();
                                        let rt = RootRuntime {
                                            path: dir.clone(),
                                            mounted: true,
                                            error: None,
                                            entries: entries.clone(),
                                        };
                                        root::save_runtime(&base, &rt).ok();
                                        report(Event::RootMounted { dir: &dir });
                                        root_error.clear();
                                        active_root = Some(ActiveRoot {
                                            dir,
                                            mounted,
                                            fs,
                                            stop: rstop_tx,
                                            last_entries: entries,
                                        });
                                    }
                                    Err(e) => {
                                        let msg = format!("{e:#}");
                                        if msg != root_error {
                                            report(Event::RootError { error: &msg });
                                            root_error = msg.clone();
                                        }
                                        let rt = RootRuntime {
                                            path: dir,
                                            mounted: false,
                                            error: Some(msg),
                                            entries: Vec::new(),
                                        };
                                        root::save_runtime(&base, &rt).ok();
                                        root_retry = Instant::now() + RETRY;
                                    }
                                }
                            } else if let Some(active) = &mut active_root {
                                let entries = active.fs.refresh();
                                if entries != active.last_entries {
                                    active.last_entries = entries.clone();
                                    let rt = RootRuntime {
                                        path: active.dir.clone(),
                                        mounted: true,
                                        error: None,
                                        entries,
                                    };
                                    root::save_runtime(&base, &rt).ok();
                                }
                            }
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            if msg != root_error {
                                report(Event::RootError { error: &msg });
                                root_error = msg.clone();
                            }
                            let rt = RootRuntime {
                                path: raw_dir,
                                mounted: false,
                                error: Some(msg),
                                entries: Vec::new(),
                            };
                            root::save_runtime(&base, &rt).ok();
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if msg != root_error {
                        report(Event::RootError { error: &msg });
                        root_error = msg;
                    }
                }
            }
        }

        tokio::select! {
            _ = stop.wait_for(|s| *s) => break,
            _ = tokio::time::sleep(SCAN) => {}
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        if let Some(active) = active_root.take() {
            // Unmount while the server still answers, or the kernel can hang on it.
            if let Err(e) = active.mounted.unmount().await {
                report(Event::UnmountError(&e));
            }
            active.stop.send(true).ok();
            if let Some(mount_opts) = &options.mount {
                remove_empty_root(&active.dir, &mount_opts.user);
            }
        }
        root::clear_runtime(&base);
    }

    tokio::task::spawn_blocking(move || pools.iter_mut().for_each(|(home, pool)| pool.reap(home, report))).await?;
    #[cfg(feature = "service")]
    let _ = service_task.await;
    #[cfg(all(feature = "service", feature = "cli"))]
    let _ = tokio::join!(orders_task, welcomes_task);
    Ok(())
}

/// Each pool gets its own runtime: dropping it ends all of the pool's background
/// tasks, so a failed pool leaves nothing behind and can be started again.
fn spawn(
    home: PathBuf,
    options: StartOptions,
    stop: watch::Receiver<bool>,
    report: fn(Event<'_>),
    #[cfg(any(target_os = "macos", target_os = "linux"))] registry: Arc<RootRegistry>,
    #[cfg(feature = "service")] service_registry: Arc<crate::service::PoolRegistry>,
) -> Result<JoinHandle<Result<()>>> {
    Ok(std::thread::Builder::new().name("pool".into()).spawn(move || {
        let runtime = tokio::runtime::Runtime::new()?;
        let pool_home = home.clone();
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let event_registry = registry.clone();
        #[cfg(feature = "service")]
        let event_service_registry = service_registry.clone();
        let result = runtime.block_on(start_pool(
            &home,
            options,
            stop,
            move |event| {
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                match &event {
                    Event::Mounted { pool, id, dir } => {
                        event_registry.set_mounted(
                            pool_home.clone(),
                            MountedPool { name: (*pool).to_owned(), pool_id: *id, dir: (*dir).to_owned() },
                        );
                    }
                    Event::Unmounted { .. } => {
                        event_registry.clear_mounted(&pool_home);
                    }
                    _ => {}
                }
                #[cfg(feature = "service")]
                if let Event::ServiceSnapshot(snap) = &event {
                    event_service_registry.update(pool_home.clone(), snap.clone());
                }
                report(event);
            },
            None,
        ));
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        registry.clear_mounted(&home);
        #[cfg(feature = "service")]
        service_registry.remove(&home);
        runtime.shutdown_timeout(Duration::from_secs(5));
        result
    })?)
}
