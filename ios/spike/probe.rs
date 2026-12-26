// SPDX-License-Identifier: MPL-2.0
use std::{
    ffi::{CStr, CString, c_char},
    fs::{self, File, TryLockError},
    os::unix::ffi::OsStrExt,
    path::Path,
};

use super::*;

const NAME: &str = "probe.txt";
const CONTENT: &[u8] = b"kfs iOS spike\n";

/// The caller supplies a NUL-terminated app-container path. Null means success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kfs_ios_spike(path: *const c_char) -> *mut c_char {
    let result = std::panic::catch_unwind(|| {
        ensure!(!path.is_null(), "missing pool directory");
        let home = Path::new(std::ffi::OsStr::from_bytes(unsafe { CStr::from_ptr(path) }.to_bytes()));
        let mut pool_lock = None;
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        runtime.block_on(run(home, &mut pool_lock))
    });
    let message = match result {
        Ok(Ok(())) => return std::ptr::null_mut(),
        Ok(Err(err)) => format!("{err:#}"),
        Err(_) => "Rust probe panicked".into(),
    };
    CString::new(message).unwrap_or_else(|_| CString::new("invalid error message").unwrap()).into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn kfs_ios_spike_free(error: *mut c_char) {
    if !error.is_null() {
        drop(unsafe { CString::from_raw(error) });
    }
}

async fn run(home: &Path, pool_lock: &mut Option<File>) -> Result<()> {
    let reopen = home.join("config.json").try_exists()?;
    let original_life = reopen.then(|| fs::read(home.join("life.json"))).transpose()?;
    let cfg = if reopen {
        Config::load(home)?
    } else {
        let root = SecretKey::generate();
        let cfg = Config::new(root.public(), "iOS Spike".into(), "iOS".into());
        let (log, _) = Log::create(&root, cfg.as_device(), now_ms())?;
        cfg.init(home, &log)?;
        cfg
    };
    // Same open options and primitive as leave::try_lock. The caller owns it through runtime teardown.
    let open_lock = || File::options().create(true).truncate(false).write(true).open(home.join("pool.lock"));
    let lock = open_lock()?;
    lock.try_lock().context("taking pool lock")?;
    ensure!(matches!(open_lock()?.try_lock(), Err(TryLockError::WouldBlock)), "second pool lock did not contend");
    *pool_lock = Some(lock);
    ensure!(rustix::fs::statvfs(home).context("statvfs")?.f_frsize > 0, "invalid statvfs block size");

    let work = crate::layout::work(home)?;
    let set = Settings::new(home.to_owned(), work.clone(), RelayMode::Disabled, Discovery::default(), Default::default());
    let (core, router) = start(cfg, set).await.context("starting engine")?;
    let result = async {
        let file = if let Some(original_life) = original_life {
            ensure!(fs::read(home.join("life.json"))? == original_life, "write slot changed on reopen");
            ensure!(!work.join(NAME).try_exists()?, "remove the synthetic work file before the reopen test");
            indexed(&core.state.read().unwrap()).context("file missing from reopened index")?
        } else {
            fs::write(work.join(NAME), CONTENT)?;
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    {
                        let st = core.state.read().unwrap();
                        if let Some(file) = indexed(&st)
                            && st.blobs.get(&file.hash).is_some_and(|b| b.complete)
                            && core.spike_announced.load(Ordering::Acquire) >= st.generation
                        {
                            break file;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }).await.context("waiting for work import and gossip submission")?
        };

        let bytes = tokio::time::timeout(Duration::from_secs(15), core.read(&file, 0..file.size))
            .await.context("waiting for Core::read")??;
        ensure!(bytes == CONTENT, "read-back bytes differ");
        Ok(())
    }.await;
    let shutdown = router.shutdown().await;
    result?;
    shutdown.context("shutting down router")?;
    Ok(())
}

fn indexed(st: &State) -> Option<crate::index::FileBody> {
    let record = st.index.records.get(NAME)?;
    record.heads.iter().find_map(|h| match &h.body {
        Body::File(file) => Some(file.clone()),
        _ => None,
    })
}

#[path = "memory.rs"]
mod memory;
