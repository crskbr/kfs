// SPDX-License-Identifier: MPL-2.0
//! Synchronous bindings. Run calls off the UI thread. Each Engine owns one
//! runtime. A Pool refers to exactly one start, even after a later restart.
mod catalog;
#[cfg(feature = "console")]
mod console;
mod db;
mod journal;
mod light;
mod types;
mod operations;
pub use types::*;
pub use catalog::{Catalog, FilesPool, files_pools, readable_files_pools};
pub use journal::{FilesSaved, FilesWaiting, Forgotten};
pub use light::LightPool;
pub use operations::Transfer;

use puddle::embedded::{self, Session};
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

/// Keep personal credentials separate from the per-pool device key store.
/// The returned private bytes go straight to the personal Keychain item.
#[uniffi::export]
pub fn new_personal_identity(name: String) -> Result<Vec<u8>> {
    guarded(|| Ok(puddle::identity::Identity::generate(&name)?.encode().to_vec()))
}

#[uniffi::export]
pub fn personal_identity_id(record: Vec<u8>) -> Result<String> {
    let record = Zeroizing::new(record);
    guarded(|| Ok(puddle::identity::Identity::decode(&record)?.id().to_string()))
}

#[uniffi::export]
pub fn inspect_address(address: String) -> Result<PoolAddress> {
    guarded(|| {
        let info = embedded::inspect_address(&address)?;
        Ok(PoolAddress { name: info.name, pool: info.pool, admin: info.admin })
    })
}

/// Atomic replacement. Deleting an absent id succeeds. Called on arbitrary
/// threads, including during startup and shutdown. Do not call back into puddle.
#[uniffi::export(callback_interface)]
pub trait KeyStore: Send + Sync {
    fn load(&self, id: String) -> Result<Option<Vec<u8>>>;
    fn save(&self, id: String, record: Vec<u8>) -> Result<()>;
    fn delete(&self, id: String) -> Result<()>;
}

impl From<uniffi::UnexpectedUniFFICallbackError> for EngineError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self { Self::other("Key store unavailable") }
}

/// How long a stop may take to bring the Files app's list up to date.
const LAST_LIST: Duration = Duration::from_millis(300);

struct Keys(Box<dyn KeyStore>);

impl puddle::KeyStore for Keys {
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
    #[cfg(feature = "console")]
    console: Mutex<puddle::service::phone::Phone>,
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
    /// Present while the pool is shown in the Files app.
    files: Mutex<Option<FilesTask>>,
    /// Why changes from the Files app wait, if there is a reason.
    held: Arc<Mutex<Option<EngineError>>>,
    listed: watch::Sender<u64>,
}

/// Keeps the catalog in step with the pool, on its own thread.
struct FilesTask {
    writer: Arc<Mutex<catalog::Writer>>,
    applier: Arc<journal::Applier>,
    renames: catalog::Renames,
    stop: watch::Sender<bool>,
    thread: thread::JoinHandle<()>,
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
                relay, sessions: Mutex::default(), enrollment: Mutex::default(),
                #[cfg(feature = "console")]
                console: Mutex::default(),
            })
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

    pub fn pending_devices(&self) -> Result<HashMap<String, String>> {
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            Ok(embedded::pending_devices(&self.base, self.keys.clone())?)
        })
    }

    pub fn cancel_enrollment(&self, name: String, device: String) -> Result<()> {
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            Ok(embedded::cancel_enrollment(&self.base, &name, &device, self.keys.clone())?)
        })
    }

    pub fn enroll_address(&self, address: String, pool: String, admin: String, device: String,
                          user: String, record: Vec<u8>) -> Result<String> {
        let record = Zeroizing::new(record);
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let identity = puddle::identity::Identity::decode(&record)?;
            if identity.id().to_string() != user { return Err(EngineError::BadInvite) }
            Ok(self.runtime.block_on(embedded::enroll_address(&self.base, &address, &pool, &admin,
                device, &identity, embedded::relay(&self.relay)?, self.keys.clone()))?)
        })
    }

    pub fn approval_address(&self, address: String, pool: String, admin: String, device: String,
                            user: String, record: Vec<u8>, withdraw: bool,
                            storage: Option<String>) -> Result<Option<String>> {
        let record = Zeroizing::new(record);
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let identity = puddle::identity::Identity::decode(&record)?;
            if identity.id().to_string() != user { return Err(EngineError::BadInvite) }
            Ok(self.runtime.block_on(embedded::approval_address(&self.base, &address, &pool, &admin,
                device, &identity, embedded::relay(&self.relay)?, self.keys.clone(), withdraw,
                storage.as_deref()))?)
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
            files: Mutex::default(), held: Arc::default(), listed: watch::Sender::new(0),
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
        else if let Ok(id) = embedded::pool_id(&self.base, &name) && catalog::enabled(&self.base, &id) {
            // The pool works without it, and the next start tries again.
            let _ = pool.start_files(&self.base, &id, &self.keys);
        }
        result
    }

    pub fn files_enabled(&self, name: String) -> Result<bool> {
        guarded(|| Ok(catalog::enabled(&self.base, &embedded::pool_id(&self.base, &name)?)))
    }

    /// Show a pool in the Files app, or stop doing so. Works on a stopped pool as well,
    /// whose list is then written when it next starts.
    pub fn set_files_enabled(&self, name: String, on: bool) -> Result<()> {
        let name = embedded::nfc(&name);
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let id = embedded::pool_id(&self.base, &name)?;
            let pool = self.sessions.lock().unwrap().get(&name).cloned();
            if on {
                catalog::enable(&self.base, &id)?;
                if let Some(pool) = pool { pool.start_files(&self.base, &id, &self.keys)? }
                return Ok(());
            }
            if !journal::Journal::open(&self.base, &id, &*self.keys.0)?.map_or(Ok(true), |j| j.close())? { return Err(EngineError::Waiting) }
            if let Some(pool) = pool { pool.stop_files()? }
            catalog::disable(&self.base, &id, &self.keys)
        })
    }

    /// Changes made in the Files app that are not in the pool yet.
    pub fn files_waiting(&self, name: String) -> Result<FilesWaiting> {
        let name = embedded::nfc(&name);
        guarded(|| {
            let id = embedded::pool_id(&self.base, &name)?;
            let journal = match self.waiting(&name) {
                // It is damaged, and cannot be set aside now, as when the disk is full.
                Err(e) if e != EngineError::KeysMissing && journal::Journal::count_sealed(&self.base, &id) > 0 =>
                    return Ok(FilesWaiting { changes: journal::Journal::count_sealed(&self.base, &id), problem: Some(e), only_damaged: false }),
                journal => journal?,
            };
            let changes = journal.as_ref().map_or(Ok(0), |j| j.count())?;
            let mut problem = self.sessions.lock().unwrap().get(&name).and_then(|p| p.held.lock().unwrap().clone());
            let only_damaged = journal.is_some_and(|j| j.has_damaged()) && problem.is_none();
            if only_damaged { problem = Some(EngineError::ChangeDamaged) }
            Ok(FilesWaiting { changes, problem: problem.filter(|_| changes > 0), only_damaged })
        })
    }

    /// Readable copies of files that were added or edited in the Files app and are not in
    /// the pool, in a folder that exists.
    pub fn save_files_waiting(&self, name: String, destination: String) -> Result<FilesSaved> {
        guarded(|| self.waiting(&embedded::nfc(&name))?.map_or(Ok(FilesSaved::default()), |j| j.save(Path::new(&destination))))
    }

    /// Give up on the changes that wait. Save them first.
    pub fn drop_files_waiting(&self, name: String) -> Result<()> {
        let name = embedded::nfc(&name);
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let id = embedded::pool_id(&self.base, &name)?;
            let pool = self.sessions.lock().unwrap().get(&name).cloned();
            if let Some(pool) = &pool { pool.stop_files()? }
            if let Some(journal) = self.waiting(&name)? {
                // Changes made since a journal was set aside are fine, unless they are stuck as well.
                let held = pool.as_ref().is_some_and(|p| p.held.lock().unwrap().is_some());
                if held || !journal.has_damaged() { journal.give_up()? }
                if journal.has_damaged() {
                    // Nobody knows all items that iOS has to hear about.
                    catalog::drop_list(&self.base, &id)?;
                    journal.drop_damaged()?;
                }
            }
            if let Some(pool) = pool && catalog::enabled(&self.base, &id) { pool.start_files(&self.base, &id, &self.keys)? }
            Ok(())
        })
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
    /// is lost to this device. Only files whose import had not finished are saved, and those that
    /// wait from the Files app, in a folder of their own.
    pub fn forget(&self, name: String, destination: String) -> Result<Forgotten> {
        let name = embedded::nfc(&name);
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let _runtime = self.runtime.enter();
            // Refuses if the keys are there, and then nothing may be gone.
            let pool = embedded::forget(&self.base, &name, self.keys.clone())?;
            let (waiting, lost) = self.save_waiting(&name, Path::new(&destination))?;
            self.drop_files(&name)?;
            let folder = pool.finish(Path::new(&destination))?.or(waiting).map(|p| p.to_string_lossy().into_owned());
            Ok(Forgotten { folder, lost })
        })
    }

    /// Throws what `forget` would if the pool may not be removed. Changes nothing.
    pub fn check_forget(&self, name: String) -> Result<()> {
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let _runtime = self.runtime.enter();
            Ok(embedded::forget(&self.base, &embedded::nfc(&name), self.keys.clone()).map(drop)?)
        })
    }

    /// Whether the Files app can still hand over edits of a pool. It has keys of its own for that,
    /// which may be there without the pool's.
    pub fn files_take_edits(&self, name: String) -> Result<bool> {
        guarded(|| {
            let id = embedded::pool_id(&self.base, &embedded::nfc(&name))?;
            if !catalog::enabled(&self.base, &id) || !catalog::has_key(&id, &self.keys)? { return Ok(false) }
            match journal::Journal::open(&self.base, &id, &*self.keys.0) {
                Err(EngineError::KeysMissing) => Ok(false),
                journal => journal?.map_or(Ok(false), |j| j.is_open()),
            }
        })
    }

    /// Start before leaving. After interruption call leave again without starting, also after
    /// `Unsaved`. `lose_unsaved` then deletes the files that it is about with the rest.
    pub fn leave(&self, name: String, destination: String, force: bool, lose_unsaved: bool) -> Result<Option<String>> {
        let name = embedded::nfc(&name);
        let pool = self.sessions.lock().unwrap().get(&name).cloned();
        // Nothing can be added from here on, unless the pool stays.
        let journal = if embedded::retired(&self.base, &name)? { None } else { self.waiting(&name)? };
        if let Some(journal) = &journal && !journal.close()? {
            return Err(EngineError::Waiting);
        }
        if let Some(pool) = pool {
            pool.guard(|| {
                let slot = pool.session.write().unwrap();
                pool.running()?;
                let session = slot.as_ref().ok_or(EngineError::NotRunning)?;
                self.runtime.block_on(session.prepare_leave(Path::new(&destination), force))?;
                pool.stop.send_replace(true);
                Ok(())
            }).inspect_err(|_| if let Some(journal) = &journal { let _ = journal.reopen(); })?;
            self.shutdown(&name, &pool, Instant::now() + Duration::from_secs(2))?;
        }
        guarded(|| {
            let _guard = self.enrollment.lock().unwrap_or_else(|e| e.into_inner());
            let _runtime = self.runtime.enter();
            self.drop_files(&name)?;
            Ok(embedded::finish_leave(&self.base, &name, Path::new(&destination), self.keys.clone(), lose_unsaved)?
                .map(|p| p.to_string_lossy().into_owned()))
        })
    }
}

impl Engine {
    fn waiting(&self, name: &str) -> Result<Option<journal::Journal>> {
        let journal = journal::Journal::open(&self.base, &embedded::pool_id(&self.base, name)?, &*self.keys.0)?;
        if let Some(j) = &journal && matches!(j.count(), Err(EngineError::ChangeDamaged)) { j.renew()? }
        Ok(journal)
    }

    /// Save what waits from the Files app and take no more. The journal has a key of its own, which
    /// may be there without the pool's. The number is of those that nobody can read any more.
    fn save_waiting(&self, name: &str, destination: &Path) -> Result<(Option<PathBuf>, u64)> {
        let Ok(id) = embedded::pool_id(&self.base, name) else { return Ok((None, 0)) };
        let sealed = || journal::Journal::count_sealed(&self.base, &id);
        let journal = match self.waiting(name) {
            Ok(None) => return Ok((None, 0)),
            Err(EngineError::KeysMissing) => return Ok((None, sealed())),
            journal => journal?.unwrap(),
        };
        let folder = (1..).map(|n| destination.join(journal::numbered(&format!("{name} from Files"), n)))
            .find(|p| p.symlink_metadata().is_err()).unwrap();
        std::fs::create_dir(&folder).map_err(|e| EngineError::from(anyhow::Error::from(e)))?;
        let saved = journal.save_and_close(&folder);
        // Fails unless it is empty.
        let empty = std::fs::remove_dir(&folder).is_ok();
        match saved {
            Ok(saved) => Ok(((!empty).then_some(folder), saved.failed)),
            Err(EngineError::KeysMissing | EngineError::ChangeDamaged) => Ok(((!empty).then_some(folder), sealed())),
            Err(e) => Err(e),
        }
    }

    /// For a pool that is about to go. After an interruption its ID may be gone already,
    /// and then so is its catalog.
    fn drop_files(&self, name: &str) -> Result<()> {
        match embedded::pool_id(&self.base, name) {
            Ok(id) if catalog::enabled(&self.base, &id) => catalog::disable(&self.base, &id, &self.keys),
            _ => Ok(()),
        }
    }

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
        let (mut stop, mut listed) = (self.stop.subscribe(), self.listed.subscribe());
        let weak = Arc::downgrade(self);
        let runtime = self.runtime.clone();
        let callback = self.callback.clone();
        let handle = thread::Builder::new().spawn(move || {
            while runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|s| *s) => false,
                    r = changes.changed() => r.is_ok(),
                    r = listed.changed() => r.is_ok(),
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

    fn start_files(self: &Arc<Self>, base: &Path, id: &str, keys: &Arc<Keys>) -> Result<()> {
        let mut slot = self.files.lock().unwrap();
        if slot.is_some() || *self.stop.borrow() { return Ok(()) }
        let renames = catalog::Renames::default();
        let writer = Arc::new(Mutex::new(catalog::Writer::new(base, id, keys.clone(), &renames)));
        let stop = watch::Sender::new(false);
        let (weak, runtime, work) = (Arc::downgrade(self), self.runtime.clone(), writer.clone());
        let (mut ended, mut closing) = (stop.subscribe(), self.stop.subscribe());
        let applier = Arc::new(journal::Applier::new(journal::Journal::create(base, id, keys)?, self.held.clone()));
        let apply = applier.clone();
        let mut changes = self.call(|s| Ok(s.changes()))?;
        let thread = thread::Builder::new().name("puddle-files".into()).spawn(move || {
            loop {
                changes.borrow_and_update();
                let Some(pool) = weak.upgrade() else { return };
                let stopped = || *ended.borrow() || *closing.borrow();
                let result = pool.call(|s| {
                    let mut writer = work.lock().unwrap();
                    let (changed, more) = apply.run(&pool, s, &mut writer, &stopped)?;
                    Ok((changed, more))
                });
                if let Ok((true, _)) = result { pool.listed.send_modify(|n| *n += 1) }
                if stopped() { return }
                drop(pool);
                if matches!(result, Ok((_, true))) { continue }
                // Whether other devices have a file can change without a change to the list,
                // and the Files extension cannot say that it added something.
                let quiet = result.is_ok() && !work.lock().unwrap().waiting();
                let go_on = runtime.block_on(async {
                    let mut stop = std::pin::pin!(async {
                        tokio::select! { _ = ended.wait_for(|s| *s) => {}, _ = closing.wait_for(|s| *s) => {} }
                    });
                    tokio::select! {
                        biased;
                        _ = &mut stop => return false,
                        r = changes.changed() => if r.is_err() { return false },
                        _ = async {
                            loop {
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                if !quiet || !apply.idle() { return }
                            }
                        } => {}
                    }
                    // Changes come in bursts.
                    tokio::time::timeout(Duration::from_millis(500), stop).await.is_err()
                });
                if !go_on { return }
            }
        }).map_err(|_| EngineError::other("Cannot start the Files app's list"))?;
        *slot = Some(FilesTask { writer, applier, renames, stop, thread });
        Ok(())
    }

    fn stop_files(&self) -> Result<()> {
        let Some(task) = self.files.lock().unwrap().take() else { return Ok(()) };
        task.stop.send_replace(true);
        // It may hold the last reference to this pool, and so be the thread that drops it.
        if task.thread.thread().id() == thread::current().id() { return Ok(()) }
        task.thread.join().map_err(|_| EngineError::Failed)
    }

    fn renaming(&self, from: &str, to: &str) {
        if let Some(files) = &*self.files.lock().unwrap() { files.renames.add(from, to) }
    }

    fn shutdown(&self, deadline: Instant) -> Result<()> {
        self.stop.send_replace(true);
        self.guard(|| {
            let mut slot = self.session.write().unwrap_or_else(|e| e.into_inner());
            if let Some(session) = slot.as_ref() {
                self.runtime.block_on(session.stop(deadline));
                // The last changes, so that the Files app does not show an older list.
                if let Some(files) = &*self.files.lock().unwrap() {
                    let mut writer = files.writer.lock().unwrap();
                    let end = Instant::now() + LAST_LIST;
                    let _ = files.applier.finish(session, &mut writer, &|| Instant::now() > end);
                }
            }
            *slot = None;
            Ok(())
        })?;
        self.stop_files()?;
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
