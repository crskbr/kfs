// SPDX-License-Identifier: MPL-2.0
use super::*;
use crate::index::FileBody;
use iroh_blobs::api::blobs::{AddPathOptions, ImportMode};
use std::{ffi::c_void, io::Write};

const SIZE: u64 = 500_000_000;
const RANGE: u64 = 1 << 20;

type Checkpoint = extern "C" fn(*mut c_void);

fn ffi(path: *const c_char, run: impl FnOnce(&Path) -> Result<()> + std::panic::UnwindSafe) -> *mut c_char {
    let result = std::panic::catch_unwind(|| {
        ensure!(!path.is_null(), "missing test directory");
        let path = unsafe { CStr::from_ptr(path) };
        run(Path::new(std::ffi::OsStr::from_bytes(path.to_bytes())))
    });
    match result {
        Ok(Ok(())) => std::ptr::null_mut(),
        Ok(Err(e)) => CString::new(format!("{e:#}").replace('\0', "?")).unwrap().into_raw(),
        Err(_) => CString::new("memory probe panicked").unwrap().into_raw(),
    }
}

fn runtime(workers: u32) -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers as usize).enable_all().build()?)
}

#[unsafe(no_mangle)]
extern "C" fn kfs_memory_prepare(path: *const c_char) -> *mut c_char {
    ffi(path, |base| runtime(2)?.block_on(prepare(base)))
}

fn make_plain(path: &Path) -> Result<()> {
    let mut file = File::options().write(true).create_new(true).open(path)?;
    let block = vec![0x5a; RANGE as usize];
    for offset in (0..SIZE).step_by(block.len()) {
        file.write_all(&block[..(SIZE - offset).min(RANGE) as usize])?;
    }
    file.sync_all()?;
    Ok(())
}

async fn prepare(base: &Path) -> Result<()> {
    let plain = base.join("plain");
    make_plain(&plain)?;
    for count in [1_000, 10_000, 100_000, 1] {
        let home = base.join(format!("pool-{count}"));
        let root = SecretKey::generate();
        let cfg = Config::new(root.public(), "Synthetic memory pool".into(), "Spike".into());
        let (log, key) = Log::create(&root, cfg.as_device(), now_ms())?;
        cfg.init(&home, &log)?;
        let (_, id) = log.view().epoch().context("missing fixture epoch")?;
        let store = open_store(&home).await?;
        let mut index = Index::default();
        let author = cfg.key().public();
        if count == 1 {
            let encrypted = base.join("import");
            let result = async {
                let sealed = crypto::seal_file(&plain, &encrypted, &crypto::derive(&key, "files"))?;
                let opts = AddPathOptions { path: encrypted.clone(), format: BlobFormat::Raw, mode: ImportMode::Copy };
                let tag = store.blobs().add_path_with_opts(opts).temp_tag().await?;
                let hash = tag.hash();
                store.tags().set(format!("blob/{}", hash.to_hex()), HashAndFormat { hash, format: BlobFormat::Raw }).await?;
                let body = FileBody { hash, size: sealed.size, key: sealed.key, plain: sealed.plain, exec: false };
                index.write("large", author, Body::File(body), 1, 1);
                anyhow::Ok(())
            }.await;
            fs::remove_file(&encrypted).ok();
            result?;
        } else {
            for n in 0..count {
                let plain = *blake3::hash(&(n as u64).to_le_bytes()).as_bytes();
                let body = FileBody { hash: Hash::new(&plain), size: 4096, key: [0; 32], plain, exec: false };
                index.write(&format!("dir-{:03}/file-{n:06}", n / 1000), author, Body::File(body), 1, 1);
            }
        }
        let mut buckets = Vec::new();
        for part in index.encode(index.buckets()) {
            let hash = match part {
                Some(bytes) => Some(put(&store, crypto::seal_bytes(&listing_key(&key), b"index", &bytes)).await?),
                None => None,
            };
            buckets.push(hash);
        }
        let hash = put(&store, postcard::to_stdvec(&Root { buckets })?).await?;
        save_index(&store, &home, id, hash).await?;
        store.shutdown().await?;
    }
    Ok(())
}

async fn put(store: &Store, bytes: Vec<u8>) -> Result<Hash> {
    let hash = Hash::new(&bytes);
    store.blobs().add_bytes(bytes).with_named_tag(format!("own/{}", hash.to_hex())).await?;
    Ok(hash)
}

#[unsafe(no_mangle)]
extern "C" fn kfs_memory_step(path: *const c_char, kind: u32, workers: u32, files: u32,
    context: *mut c_void, checkpoint: Checkpoint) -> *mut c_char {
    ffi(path, |base| {
        let measured = || checkpoint(context);
        match kind {
            0 => measured(),
            5 => {
                let output = base.join("seal-output");
                let result = crypto::seal_file(&base.join("plain"), &output, &[0x17; 32]);
                measured();
                fs::remove_file(output).ok();
                ensure!(result?.size == SIZE, "wrong sealed size");
            }
            _ => runtime(workers)?.block_on(run(base, kind, files as usize, workers, measured))?,
        }
        Ok(())
    })
}

async fn run(base: &Path, kind: u32, files: usize, workers: u32, measured: impl Fn()) -> Result<()> {
    let settle = || tokio::time::sleep(Duration::from_secs(1));
    match kind {
        1 | 2 => {
            let ep = endpoint(&SecretKey::generate(), &MemoryLookup::new(), RelayMode::Disabled, Discovery::default())?
                .bind().await?;
            if kind == 2 {
                let home = base.join(format!("store-{workers}"));
                let store = open_store(&home).await?;
                settle().await;
                measured();
                store.shutdown().await?;
            } else {
                settle().await;
                measured();
            }
            ep.close().await;
        }
        3 | 4 => {
            let name = if kind == 3 && workers == 2 { format!("pool-{files}-copy") } else { format!("pool-{files}") };
            let home = base.join(name);
            let cfg = Config::load(&home)?;
            let settings = Settings::new(home.clone(), crate::layout::work(&home)?, RelayMode::Disabled,
                Discovery::default(), Default::default());
            let (core, router) = start(cfg, settings).await?;
            ensure!(core.state.read().unwrap().index.records.len() == files, "wrong number of indexed files");
            if kind == 4 {
                let file = core.state.read().unwrap().index.records.get("large")
                    .and_then(|r| r.heads.first())
                    .and_then(|head| match &head.body { Body::File(file) => Some(file.clone()), _ => None })
                    .context("missing large file")?;
                ensure!(file.size == SIZE, "wrong large-file size");
                for start in (0..SIZE).step_by(RANGE as usize) {
                    let end = (start + RANGE).min(SIZE);
                    let bytes = core.read(&file, start..end).await?;
                    ensure!(bytes.len() as u64 == end - start, "short range");
                    ensure!(bytes.first() == Some(&0x5a) && bytes.last() == Some(&0x5a), "wrong range data");
                }
            } else {
                settle().await;
            }
            measured();
            router.shutdown().await?;
        }
        _ => anyhow::bail!("unknown memory step"),
    }
    Ok(())
}
