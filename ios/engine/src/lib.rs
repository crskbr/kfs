// SPDX-License-Identifier: MPL-2.0
//! Synchronous bindings. Run calls off the UI thread. Each Engine owns one
//! runtime. A Pool refers to exactly one start, even after a later restart.
mod light;
mod types;
mod operations;
pub use types::*;
pub use light::LightPool;
pub use operations::Transfer;

use kfs::embedded::{self, Session};
use std::{
    collections::HashMap,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock, atomic::{AtomicBool, Ordering::SeqCst}},
    thread, time::{Duration, Instant},
};
use tokio::{runtime::Runtime, sync::watch};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// Atomic replacement. Deleting an absent id succeeds. Called on arbitrary
/// threads, including during startup and shutdown. Do not call back into kfs.
#[uniffi::export(callback_interface)]
pub trait KeyStore: Send + Sync {
    fn load(&self, id: String) -> Result<Option<Vec<u8>>>;
    fn save(&self, id: String, record: Vec<u8>) -> Result<()>;
    fn delete(&self, id: String) -> Result<()>;
}

impl From<uniffi::UnexpectedUniFFICallbackError> for EngineError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self { Self::other("Key store unavailable") }
}

struct Keys(Box<dyn KeyStore>);

impl kfs::KeyStore for Keys {
    fn load(&self, id: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.0.load(id.into())?)
    }
    fn save(&self, id: &str, record: &[u8]) -> anyhow::Result<()> {
        Ok(self.0.save(id.into(), record.to_vec())?)
    }
    fn delete(&self, id: &str) -> anyhow::Result<()> {
        Ok(self.0.delete(id.into())?)
    }
}

#[uniffi::export(callback_interface)]
pub trait Changes: Send + Sync {
    fn changed(&self);
}

#[derive(uniffi::Object)]
pub struct Engine {
    runtime: Arc<Runtime>,
    base: PathBuf,
    keys: Arc<Keys>,
    relay: String,
    sessions: Mutex<HashMap<String, Arc<Pool>>>,
    enrollment: Mutex<()>,
}

#[derive(uniffi::Object)]
pub struct Pool {
    runtime: Arc<Runtime>,
    session: RwLock<Option<Session>>,
    stop: watch::Sender<bool>,
    failed: AtomicBool,
    ready: AtomicBool,
    observer: Mutex<Option<thread::JoinHandle<()>>>,
    callback: Arc<Mutex<()>>,
}

fn guarded<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or(Err(EngineError::Failed))
}

#[uniffi::export]
impl Engine {
    #[uniffi::constructor]
    pub fn new(base: String, keys: Box<dyn KeyStore>, relay: String) -> Result<Self> {
        guarded(|| {
            if !Path::new(&base).is_absolute() { return Err(EngineError::BadName) }
            embedded::relay(&relay).map_err(|_| EngineError::other("Invalid relay"))?;
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2)
                .enable_all().build().map_err(|_| EngineError::other("Cannot create runtime"))?;
            Ok(Self { runtime: Arc::new(runtime), base: base.into(), keys: Arc::new(Keys(keys)),
                relay, sessions: Mutex::default(), enrollment: Mutex::default() })
        })
    }

    /// Returns the recovery code. Display once and never log it.
    pub fn create(&self, name: String, device: String) -> Result<String> {
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            Ok(embedded::create(&self.base, &name, device, self.keys.clone())?)
        })
    }

    pub fn join(&self, invite: String, device: String) -> Result<String> {
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            Ok(embedded::join(&self.base, &Zeroizing::new(invite), device, self.keys.clone())?)
        })
    }

    pub fn recover(&self, address: String, code: String, device: String) -> Result<String> {
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            Ok(self.runtime.block_on(embedded::recover(&self.base, &address, &Zeroizing::new(code),
                device, embedded::relay(&self.relay)?, self.keys.clone()))?)
        })
    }

    pub fn pools(&self) -> Result<Vec<PoolInfo>> {
        guarded(|| {
            let homes = embedded::pools(&self.base)?;
            let sessions = self.sessions.lock().unwrap();
            Ok(homes.into_iter().map(|(name, leaving)| {
                let state = if leaving { PoolState::Leaving }
                    else if let Some(pool) = sessions.get(&name) { pool.state() }
                    else { PoolState::Stopped };
                PoolInfo { name, state }
            }).collect())
        })
    }

    pub fn start(&self, name: String, changes: Option<Box<dyn Changes>>) -> Result<Arc<Pool>> {
        let name = embedded::nfc(&name);
        embedded::validate_name(&name)?;
        let pool = Arc::new(Pool {
            runtime: self.runtime.clone(), session: RwLock::default(), stop: watch::Sender::new(false),
            ready: AtomicBool::new(false), failed: AtomicBool::new(false),
            observer: Mutex::default(), callback: Arc::default(),
        });
        // Publish the slot before opening keys or files. A racing stop signals
        // startup and then waits for this exclusive guard to be released.
        let mut slot = pool.session.write().unwrap();
        {
            let mut sessions = self.sessions.lock().unwrap();
            if sessions.contains_key(&name) { return Err(EngineError::AlreadyRunning) }
            sessions.insert(name.clone(), pool.clone());
        }
        let result = pool.guard(|| {
            let session = self.runtime.block_on(Session::start(&self.base, &name,
                embedded::relay(&self.relay)?, self.keys.clone(), pool.stop.subscribe()))?;
            let receiver = session.changes();
            *slot = Some(session);
            if let Some(changes) = changes { pool.observe(receiver, changes)? }
            if *pool.stop.borrow() { return Err(EngineError::NotRunning) }
            pool.ready.store(true, SeqCst);
            Ok(pool.clone())
        });
        drop(slot);
        if result.is_err() { self.shutdown(&name, &pool, Instant::now())? }
        result
    }

    /// Milliseconds remaining for final publication. Local commits and shutdown
    /// always drain, including when this budget is zero.
    pub fn stop(&self, name: String, deadline_ms: u32) -> Result<()> {
        let name = embedded::nfc(&name);
        let pool = self.sessions.lock().unwrap().get(&name).cloned();
        if let Some(pool) = pool {
            self.shutdown(&name, &pool, Instant::now() + Duration::from_millis(deadline_ms.into()))?;
        }
        Ok(())
    }

    /// Remove a pool whose keys are gone (`KeysMissing` from start). Everything it stores
    /// is lost to this device; only files whose import had not finished are saved.
    pub fn forget(&self, name: String, destination: String) -> Result<Option<String>> {
        let name = embedded::nfc(&name);
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let _runtime = self.runtime.enter();
            Ok(embedded::forget(&self.base, &name, Path::new(&destination), self.keys.clone())?
                .map(|p| p.to_string_lossy().into_owned()))
        })
    }

    /// Start before leaving. After interruption call leave again without starting.
    pub fn leave(&self, name: String, destination: String, force: bool) -> Result<Option<String>> {
        let name = embedded::nfc(&name);
        let pool = self.sessions.lock().unwrap().get(&name).cloned();
        if let Some(pool) = pool {
            pool.guard(|| {
                let slot = pool.session.write().unwrap();
                pool.running()?;
                let session = slot.as_ref().ok_or(EngineError::NotRunning)?;
                self.runtime.block_on(session.prepare_leave(Path::new(&destination), force))?;
                pool.stop.send_replace(true);
                Ok(())
            })?;
            self.shutdown(&name, &pool, Instant::now() + Duration::from_secs(2))?;
        }
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let _runtime = self.runtime.enter();
            Ok(embedded::finish_leave(&self.base, &name, Path::new(&destination), self.keys.clone())?
                .map(|p| p.to_string_lossy().into_owned()))
        })
    }
}

impl Engine {
    fn shutdown(&self, name: &str, pool: &Arc<Pool>, deadline: Instant) -> Result<()> {
        pool.shutdown(deadline)?;
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.get(name).is_some_and(|current| Arc::ptr_eq(current, pool)) {
            sessions.remove(name);
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        for pool in self.sessions.get_mut().unwrap_or_else(|e| e.into_inner()).values() {
            let _ = pool.shutdown(Instant::now());
        }
    }
}

impl Pool {
    fn state(&self) -> PoolState {
        if self.failed.load(SeqCst) || self.session.try_read().is_ok_and(|slot| slot.as_ref().is_some_and(Session::failed)) {
            PoolState::Failed
        }
        else if *self.stop.borrow() { PoolState::Stopping }
        else if self.ready.load(SeqCst) { PoolState::Running }
        else { PoolState::Starting }
    }

    fn running(&self) -> Result<()> {
        if *self.stop.borrow() { return Err(EngineError::NotRunning) }
        if self.failed.load(SeqCst) { return Err(EngineError::Failed) }
        Ok(())
    }

    fn guard<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        let result = guarded(work);
        if matches!(result, Err(EngineError::Failed)) { self.failed.store(true, SeqCst) }
        result
    }

    fn call<T>(&self, work: impl FnOnce(&Session) -> Result<T>) -> Result<T> {
        self.running()?;
        let slot = self.session.read().unwrap_or_else(|e| e.into_inner());
        self.running()?;
        self.guard(|| {
            let session = slot.as_ref().ok_or(EngineError::NotRunning)?;
            if session.failed() { return Err(EngineError::Failed) }
            let result = work(session);
            if session.failed() { return Err(EngineError::Failed) }
            result
        })
    }

    fn wait<T>(&self, work: impl Future<Output = T>) -> Result<T> {
        let mut stop = self.stop.subscribe();
        self.runtime.block_on(async {
            tokio::select! {
                biased;
                _ = stop.wait_for(|s| *s) => Err(EngineError::NotRunning),
                result = work => Ok(result),
            }
        })
    }

    // The observer never holds an engine lock or runs on a Tokio worker.
    // Waiting after each delivery leaves a trailing watch update pending.
    fn observe(self: &Arc<Self>, mut changes: watch::Receiver<u64>, sink: Box<dyn Changes>) -> Result<()> {
        let mut stop = self.stop.subscribe();
        let weak = Arc::downgrade(self);
        let runtime = self.runtime.clone();
        let callback = self.callback.clone();
        let handle = thread::Builder::new().spawn(move || {
            while runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|s| *s) => false,
                    r = changes.changed() => r.is_ok(),
                }
            }) {
                {
                    let _active = callback.lock().unwrap();
                    if *stop.borrow() { break }
                    if catch_unwind(AssertUnwindSafe(|| sink.changed())).is_err() {
                        if let Some(pool) = weak.upgrade() { pool.failed.store(true, SeqCst) }
                        break;
                    }
                }
                if runtime.block_on(async {
                    tokio::time::timeout(Duration::from_millis(250), stop.wait_for(|s| *s)).await.is_ok()
                }) { break }
            }
        }).map_err(|_| EngineError::other("Cannot start observer"))?;
        *self.observer.lock().unwrap() = Some(handle);
        Ok(())
    }

    fn shutdown(&self, deadline: Instant) -> Result<()> {
        self.stop.send_replace(true);
        self.guard(|| {
            let mut slot = self.session.write().unwrap_or_else(|e| e.into_inner());
            if let Some(session) = slot.as_ref() { self.runtime.block_on(session.stop(deadline)) }
            *slot = None;
            Ok(())
        })?;
        // Reentrant stop must never join its own thread. Concurrent stoppers
        // all wait for the callback in progress, outside the session lock.
        let observer = self.observer.lock().unwrap();
        if observer.as_ref().is_some_and(|h| h.thread().id() == thread::current().id()) { return Ok(()) }
        drop(observer);
        drop(self.callback.lock().unwrap());
        let handle = self.observer.lock().unwrap().take();
        if let Some(handle) = handle { handle.join().map_err(|_| EngineError::Failed)? }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
