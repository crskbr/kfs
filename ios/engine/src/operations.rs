// SPDX-License-Identifier: MPL-2.0
use super::*;
use puddle::files::Version;

fn version(bytes: Option<Vec<u8>>) -> Result<Option<Version>> {
    bytes.map(|v| v.try_into().map_err(|_| EngineError::other("Invalid version"))).transpose()
}

fn page(limit: u32) -> usize { limit.clamp(1, 500) as usize }

/// One per operation. Poll progress from the UI independently of engine work.
#[derive(uniffi::Object)]
pub struct Transfer {
    cancel: watch::Sender<bool>,
    progress: Mutex<Progress>,
    started: AtomicBool,
    #[cfg(test)]
    pub(crate) paused: Mutex<Option<Arc<std::sync::Barrier>>>,
}

#[uniffi::export]
impl Transfer {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { cancel: watch::Sender::new(false), progress: Mutex::default(), started: AtomicBool::new(false),
            #[cfg(test)] paused: Mutex::default() }
    }

    pub fn cancel(&self) { self.cancel.send_replace(true); }
    pub fn progress(&self) -> Progress { self.progress.lock().unwrap().clone() }
}

impl Transfer {
    pub(crate) fn report(&self, bytes: u64, total: u64) {
        *self.progress.lock().unwrap() = Progress { bytes, total };
        #[cfg(test)]
        if let Some(b) = self.paused.lock().unwrap().take() {
            b.wait();
            b.wait();
        }
    }

    pub(crate) async fn run<T>(&self, operation: impl Future<Output = T>) -> Result<T> {
        if self.started.swap(true, SeqCst) { return Err(EngineError::other("Transfer already used")) }
        let mut cancel = self.cancel.subscribe();
        tokio::select! {
            biased;
            _ = cancel.wait_for(|c| *c) => Err(EngineError::Cancelled),
            result = operation => Ok(result),
        }
    }
}

#[uniffi::export]
impl Pool {
    pub fn status(&self) -> Result<PoolStatus> {
        self.call(|session| {
            let mut s = session.status();
            // The app waits for these files to reach a lasting device. With Extend they stay here.
            // Leaving the pool counts them for itself and still warns.
            if s.mode == "extend" {
                (s.only_here, s.only_here_bytes) = (0, 0);
                if let Some(i) = &mut s.inventory { i.needs_backup = 0 }
            }
            Ok(PoolStatus {
                name: s.pool, device: s.device, id: s.id, role: session.role().map(Into::into),
                waiting: s.waiting.is_some(), files: s.files as u64, conflicts: s.conflicts as u64,
                shared: s.shared as u64, only_here: s.only_here as u64, only_here_bytes: s.only_here_bytes,
                last_copies: s.last_copies as u64, unindexed: s.unindexed as u64, unavailable: s.unavailable as u64,
                cached: s.cached, cache_limit: s.cache_limit, history_days: s.history_days,
                used_bytes: s.used_bytes.unwrap_or(s.cached),
                held_files: s.inventory.as_ref().map(|i| i.held as u64),
                needs_backup: s.inventory.as_ref().map(|i| i.needs_backup as u64),
                deletes_paused: s.deletes_paused.map(|n| n as u64), offload: s.offload,
                console_mount: session.console_mount(),
                online_peers: s.peers.iter().filter(|p| p.online).count() as u64,
            })
        })
    }

    /// Root is "". After is a child name, excluding its parent.
    pub fn list(&self, folder: String, after: Option<String>, limit: u32) -> Result<Vec<Entry>> {
        self.call(|s| Ok(self.wait(s.files().list(&folder, after.as_deref(), page(limit)))??
            .into_iter().map(Entry::from).collect()))
    }

    pub fn stat(&self, path: String) -> Result<Entry> {
        self.call(|s| Ok(self.wait(s.files().stat(&path))??.into()))
    }

    pub fn read(&self, path: String, offset: u64, count: u32) -> Result<Vec<u8>> {
        self.call(|s| {
            if count > 8 << 20 { return Err(EngineError::other("Read at most 8 MiB at once")) }
            Ok(self.wait(s.files().read(&path, offset..offset.saturating_add(count.into())))??)
        })
    }

    pub fn export_file(&self, path: String, destination: String, transfer: Arc<Transfer>) -> Result<()> {
        self.call(|s| {
            let files = s.files();
            let export = files.export(&path, Path::new(&destination), |n, total| transfer.report(n, total));
            self.wait(transfer.run(export))???;
            Ok(())
        })
    }

    pub fn import_file(&self, source: String, path: String, base: Option<Vec<u8>>, transfer: Arc<Transfer>) -> Result<ImportResult> {
        self.call(|s| {
            let files = s.files();
            let mut accepted = None;
            let copy = transfer.clone();
            let import = files.import_observed(Path::new(&source), &path, version(base)?, move |n, total| {
                copy.report(n, total);
                !*copy.cancel.borrow()
            }, |v| accepted = Some(v));
            let result = self.wait(transfer.run(import)).and_then(|r| r).and_then(|r| r.map_err(Into::into));
            match result {
                Ok(v) => Ok(ImportResult::Published { version: v.into() }),
                Err(_) if accepted.is_some() => Ok(ImportResult::Accepted { version: accepted.unwrap().into() }),
                Err(EngineError::Cancelled | EngineError::NotRunning) => Ok(ImportResult::Cancelled),
                Err(EngineError::Unavailable) if *transfer.cancel.borrow() => Ok(ImportResult::Cancelled),
                Err(e) => Err(e),
            }
        })
    }

    pub fn make_dir(&self, path: String) -> Result<()> {
        self.call(|s| Ok(self.wait(s.files().make_dir(&path))??))
    }

    pub fn rename(&self, from: String, to: String) -> Result<()> {
        self.renaming(&from, &to);
        self.call(|s| Ok(self.wait(s.files().rename(&from, &to))??))
    }

    pub fn delete(&self, path: String, base: Option<Vec<u8>>) -> Result<()> {
        self.call(|s| Ok(self.wait(s.files().delete(&path, version(base)?))??))
    }

    pub fn backup(&self, path: String) -> Result<Backup> {
        self.call(|s| {
            let b = self.wait(s.files().backup(&path))??;
            Ok(Backup { files: b.files as u64, backed_up: b.backed_up as u64 })
        })
    }

    pub fn history(&self, path: String, offset: u32, limit: u32) -> Result<Vec<Revision>> {
        self.call(|s| {
            if s.role().is_none() { return Err(EngineError::Unavailable) }
            let rows = match self.wait(s.history(&path, offset as usize, page(limit)))?.map_err(|_| EngineError::NotFound)? {
                embedded::History::File { versions, .. } => versions,
                embedded::History::Folder { files, .. } => files,
            };
            Ok(rows.into_iter().map(|v| Revision {
                path: v.path.unwrap_or_else(|| path.clone()), version: v.version, size: v.size,
                modified_ms: v.modified, author: v.by, current: v.current.unwrap_or(false),
                replaced_ms: v.replaced, replaced_by: v.replaced_by, deleted: v.deleted.unwrap_or(false),
            }).collect())
        })
    }

    pub fn restore(&self, path: String, version: Option<String>) -> Result<u64> {
        self.call(|s| {
            editor(s)?;
            Ok(self.wait(s.restore(&path, version))?? as u64)
        })
    }

    pub fn keep(&self, path: String) -> Result<()> { self.mark(path, false) }
    pub fn unkeep(&self, path: String) -> Result<()> { self.mark(path, true) }

    /// Remove copies from this device once an ordinary member has them. Marked paths stay.
    pub fn set_offload(&self, on: bool) -> Result<()> { self.call(|s| Ok(s.set_offload(on)?)) }

    pub fn address(&self) -> Result<String> { self.call(|s| Ok(s.address())) }

    pub fn members(&self, offset: u32, limit: u32) -> Result<Vec<Member>> {
        self.call(|s| {
            let role = s.role().ok_or(EngineError::Unavailable)?;
            let status = s.status();
            let me = Member { id: status.id, name: status.device, role: role.into(), online: true,
                this_device: true, removable: false, withheld: false, files: status.files as u64 };
            std::iter::once(Ok(me)).chain(status.peers.into_iter().map(|p| Ok(Member {
                id: p.id, name: p.name, role: p.role.parse::<puddle::Role>()?.into(), online: p.online,
                this_device: false, removable: p.removable, withheld: p.withheld, files: p.files as u64,
            }))).skip(offset as usize).take(page(limit)).collect()
        })
    }

    pub fn invite(&self, role: Role, uses: u32, days: u32) -> Result<String> {
        self.call(|s| {
            if s.role() != Some(puddle::Role::Admin) { return Err(EngineError::ReadOnly) }
            Ok(s.invite(role.into(), uses, days)?)
        })
    }

    pub fn remove(&self, device: String, recovery: Option<String>) -> Result<String> {
        self.call(|s| Ok(s.remove(&device, recovery)?))
    }

    pub fn deletes(&self) -> Result<Deletions> {
        self.call(|s| {
            let (paused, count) = s.deletes();
            Ok(Deletions { paused, count: count as u64 })
        })
    }

    pub fn undo(&self) -> Result<UndoResult> {
        self.call(|s| {
            editor(s)?;
            let (restored, skipped) = self.wait(s.undo())??;
            Ok(UndoResult { restored: restored as u64, skipped: skipped as u64 })
        })
    }

    pub fn allow(&self) -> Result<()> {
        self.call(|s| { editor(s)?; Ok(s.allow()?) })
    }
}

impl Pool {
    fn mark(&self, path: String, stop: bool) -> Result<()> {
        self.call(|s| {
            if s.role().is_none() { return Err(EngineError::Unavailable) }
            Ok(self.wait(s.keep(&path, stop))??)
        })
    }
}

fn editor(session: &Session) -> Result<()> {
    if session.role().is_some_and(puddle::Role::edits) { Ok(()) }
    else { Err(EngineError::ReadOnly) }
}
