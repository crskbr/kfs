// SPDX-License-Identifier: MPL-2.0
//! The Files extension's way to a file while the engine is stopped.
use super::*;
use puddle::embedded::{FileBody, Light};

/// Takes the pool lock from `open` to `close`; `AlreadyRunning` means the app has it.
#[derive(uniffi::Object)]
pub struct LightPool {
    // One worker, to keep connections alive between calls at the lowest cost in memory.
    runtime: Runtime,
    light: RwLock<Option<Light>>,
}

#[uniffi::export]
impl LightPool {
    #[uniffi::constructor]
    pub fn open(base: String, name: String, keys: Box<dyn KeyStore>, relay: String) -> Result<Self> {
        guarded(|| {
            if !Path::new(&base).is_absolute() { return Err(EngineError::BadName) }
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1)
                .enable_all().build().map_err(|_| EngineError::other("Cannot create runtime"))?;
            let light = runtime.block_on(Light::open(Path::new(&base), &name,
                embedded::relay(&relay)?, Arc::new(Keys(keys))))?;
            Ok(Self { runtime, light: RwLock::new(Some(light)) })
        })
    }

    /// Fetch an item of the catalog and decrypt it to `destination`, which must not exist.
    pub fn fetch(&self, catalog: Arc<Catalog>, item: String, destination: String, transfer: Arc<Transfer>) -> Result<()> {
        self.fetch_body(&catalog.body(&item)?, Path::new(&destination), &transfer)
    }

    /// Cancels running fetches. The pool lock is free when this returns.
    pub fn close(&self) -> Result<()> {
        guarded(|| {
            if let Some(light) = &*self.light.read().unwrap() { self.runtime.block_on(light.close()) }
            drop(self.light.write().unwrap().take());
            Ok(())
        })
    }
}

impl LightPool {
    pub(crate) fn fetch_body(&self, file: &FileBody, destination: &Path, transfer: &Transfer) -> Result<()> {
        guarded(|| {
            let light = self.light.read().unwrap();
            let light = light.as_ref().ok_or(EngineError::NotRunning)?;
            let fetch = light.fetch(file, destination, |n, total| transfer.report(n, total));
            self.runtime.block_on(transfer.run(fetch))??;
            Ok(())
        })
    }
}

impl Drop for LightPool {
    fn drop(&mut self) { let _ = self.close(); }
}
