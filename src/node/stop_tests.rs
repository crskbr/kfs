// SPDX-License-Identifier: MPL-2.0
use std::fs;

use super::*;
use crate::{layout, leave, settings::Saved, swarm::PIECE};

struct Home(PathBuf);

impl Drop for Home {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

impl Home {
    fn new() -> Result<Self> {
        let home = Self(std::env::temp_dir().join(format!("puddle-stop-{}", rand::random::<u64>())));
        crate::create_pool(&home.0, None, "test", Some("one".into()), None)?;
        Ok(home)
    }

    fn settings(&self, control: bool) -> Result<Settings> {
        let mut set = Settings::new(self.0.clone(), layout::work(&self.0)?, RelayMode::Disabled,
            Discovery::default(), Saved { replicas: Some(0), ..Default::default() });
        set.control = control;
        Ok(set)
    }

    async fn open(&self, control: bool) -> Result<Arc<Core>> {
        let (_tx, mut rx) = watch::channel(false);
        start(Config::load_with(&self.0, None)?, self.settings(control)?, &mut rx).await?.context("stopped during start")
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

async fn until(mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }).await.unwrap();
}

async fn stop(core: Arc<Core>) {
    let weak = Arc::downgrade(&core);
    let tasks = core.tasks.clone();
    let elapsed = tokio::time::timeout(Duration::from_secs(15), core.stop(deadline())).await.unwrap();
    assert!(core.ep.is_closed());
    assert_eq!(core.stop(Instant::now()).await, elapsed);
    drop(core);
    assert_eq!(tasks.count(), 0);
    assert!(weak.upgrade().is_none());
}

#[tokio::test]
async fn fifty_restarts() -> Result<()> {
    // Isolate process-wide descriptor counts from the parallel test runner.
    const CHILD: &str = "PUDDLE_TEST_RESTART_CHILD";
    let home = Home::new()?;
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "node::stop_tests::fifty_restarts", "--nocapture"])
            .env(CHILD, "1").env("HOME", &home.0).status()?;
        assert!(status.success());
        return Ok(());
    }
    let descriptors = || fs::read_dir(if cfg!(target_os = "linux") { "/proc/self/fd" } else { "/dev/fd" })
        .unwrap().count();
    let socket = control::socket_path(&home.0)?;
    let mut baseline = 0;
    for n in 0..50 {
        let lock = leave::try_lock(&home.0)?.unwrap();
        let control = n % 2 == 0;
        let core = home.open(control).await?;
        assert_eq!(socket.exists(), control);
        let client = if control { Some(tokio::net::UnixStream::connect(&socket).await?) } else { None };
        assert!(leave::try_lock(&home.0)?.is_none());
        stop(core).await;
        assert!(!socket.exists());
        drop(client);
        drop(lock);
        // Let the runtime reap closed UDP sockets, including after first-use setup.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let count = descriptors();
        if n == 0 {
            baseline = count;
        }
        assert!(count <= baseline, "cycle {n}: {count} descriptors, started with {baseline}");
    }
    eprintln!("50 cycles, descriptors after first and last: {baseline}, {}", descriptors());
    let _lock = leave::try_lock(&home.0)?.unwrap();
    open_store(&home.0, true).await?.shutdown().await?;
    Ok(())
}

#[cfg(feature = "cli")]
#[tokio::test(flavor = "multi_thread")]
async fn status_is_not_written_to_disk() -> Result<()> {
    let home = Home::new()?;
    let file = home.0.join("status.json");
    let read = || tokio::task::block_in_place(|| crate::read_status(&home.0));
    // What an older puddle, which cannot be asked, leaves there while it runs.
    let mut old = Status { pool: "older".into(), updated: now_ms(), ..Default::default() };
    fs::write(&file, serde_json::to_vec(&old)?)?;
    assert_eq!(read()?.pool, "older");
    old.updated -= 11_000;
    fs::write(&file, serde_json::to_vec(&old)?)?;
    assert!(read().is_err());

    let options = crate::StartOptions {
        transient: false, control: true, mount: None, relay: RelayMode::Disabled, discovery: Discovery::default(), settings: Saved::default(),
    };
    let (tx, rx) = watch::channel(false);
    let check = async {
        until(|| read().is_ok()).await;
        let first = read()?;
        assert_eq!((first.pool.as_str(), first.device.as_str()), ("test", "one"));
        until(|| read().is_ok_and(|s| s.updated > first.updated)).await;
        assert!(!file.exists());
        tx.send(true)?;
        anyhow::Ok(())
    };
    let (ran, checked) = tokio::join!(crate::start_pool(&home.0, options, rx, |_| {}, None), check);
    checked.and(ran)?;
    assert!(read().is_err() && !file.exists());
    Ok(())
}

#[tokio::test]
async fn interrupted_and_failed_start() -> Result<()> {
    let home = Home::new()?;
    let options = crate::StartOptions {
        transient: false, control: false, mount: None, relay: RelayMode::Disabled, discovery: Discovery::default(), settings: Saved::default(),
    };
    let (tx, rx) = watch::channel(false);
    let run = crate::start_pool(&home.0, options, rx, |_| {}, None);
    let interrupt = async {
        while !home.0.join("blobs").is_dir() {
            tokio::task::yield_now().await;
        }
        assert!(!home.0.join("status.json").exists());
        tx.send(true).unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(run, interrupt)
    }).await?;
    result?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    assert!(!home.0.join("status.json").exists());

    let index = home.0.join("index.json");
    fs::write(&index, b"damaged")?;
    assert!(home.open(true).await.is_err());
    assert_eq!(fs::read(&index)?, b"damaged");
    assert!(!control::socket_path(&home.0)?.exists());
    fs::remove_file(index)?;
    stop(home.open(false).await?).await;
    Ok(())
}

#[tokio::test]
async fn concurrent_stop_while_joining() -> Result<()> {
    let home = Home::new()?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let pool = SecretKey::generate().public();
    let mut cfg = Config::new(pool, "test".into(), "two".into());
    cfg.joining = Some(crate::config::Invite { seed: [1; 32], role: Role::Editor, expires: now_ms() + 60_000 });
    cfg.save(&home.0)?;
    fs::write(home.0.join("members.bin"), Log::new(pool).encode())?;
    let core = home.open(false).await?;
    until(|| !core.members.read().unwrap().log.ops().is_empty()).await;
    assert!(core.role().is_none());
    let (a, b) = tokio::join!(core.stop(Instant::now()), core.stop(deadline()));
    assert_eq!(a, b);
    assert_eq!(a, core.stop(deadline()).await);
    assert_eq!(core.tasks.count(), 0);
    drop(core);
    assert!(Config::load_with(&home.0, None)?.joining.is_some());
    stop(home.open(false).await?).await;
    Ok(())
}

#[tokio::test]
async fn a_storage_invite_cannot_hide_another_role() -> Result<()> {
    let source = Home::new()?;
    let _source_lock = leave::try_lock(&source.0)?.unwrap();
    let admin = source.open(false).await?;
    let port = admin.ep.bound_sockets().into_iter().find(|a| a.is_ipv4()).unwrap().port();
    let addr = EndpointAddr::new(admin.ep.id()).with_ip_addr(([127, 0, 0, 1], port).into());
    // The role in an invite is not signed. Only the admin's member log says what the seed gives.
    for (claimed, allowed) in [(Role::Storage, false), (Role::Editor, true)] {
        let seed = admin.change_members(|log, _| log.invite(&admin.key, Role::Editor, 1, now_ms() + 60_000, now_ms()))?;
        let dest = Home(std::env::temp_dir().join(format!("puddle-role-{}", rand::random::<u64>())));
        let mut cfg = Config::new(admin.pool, "test".into(), "two".into());
        cfg.peers = vec![addr.clone()];
        cfg.joining = Some(crate::config::Invite { seed, role: claimed, expires: now_ms() + 60_000 });
        cfg.init(&dest.0, &Log::new(admin.pool))?;
        let _dest_lock = leave::try_lock(&dest.0)?.unwrap();
        let core = dest.open(false).await?;
        if allowed {
            until(|| core.role() == Some(Role::Editor)).await;
        } else {
            until(|| core.waiting.read().unwrap().as_deref().is_some_and(|w| w.contains("this invite says"))).await;
            assert!(core.role().is_none());
            assert!(core.members.read().unwrap().ring.is_empty());
            let saved = Log::decode(admin.pool, &fs::read(dest.0.join("members.bin"))?)?;
            assert!(saved.view().epoch().is_none(), "saved a member list that holds the sealed pool key");
        }
        stop(core).await;
    }
    stop(admin).await;
    Ok(())
}

async fn check_file(home: &Home, data: &[u8]) -> Result<()> {
    assert!(!home.0.join("work/draft").exists(), "published plaintext left behind");
    assert_eq!(fs::read_dir(home.0.join("tmp"))?.count(), 0);
    let core = home.open(false).await?;
    let f = file(&core);
    assert_eq!(core.read(&f, 0..f.len()).await?, data);
    stop(core).await;
    Ok(())
}

fn file(core: &Core) -> crate::index::FileBody {
    let st = core.state.read().unwrap();
    let Body::File(f) = &st.index.records["draft"].heads[0].body else { panic!() };
    f.clone()
}

#[tokio::test]
async fn stop_during_import() -> Result<()> {
    let home = Home::new()?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let core = home.open(false).await?;
    let gate = core.mount_gate.write().await;
    fs::write(core.set.work.join("draft"), b"an edit")?;
    // The import has sealed the bytes and must take this gate before it
    // can edit the index. Stop must wait for it before publishing.
    let c = core.clone();
    tokio::spawn(core.tasks.track(async move { c.import_now().await }));
    until(|| !core.state.read().unwrap().blobs.is_empty()).await;
    let release = async {
        core.tasks.cancelled().await;
        drop(gate);
    };
    tokio::join!(core.stop(deadline()), release);
    stop(core).await;
    check_file(&home, b"an edit").await
}

#[tokio::test]
async fn stop_does_not_wait_for_a_large_import() -> Result<()> {
    let home = Home::new()?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let core = home.open(false).await?;
    // Sparse, so it takes no space here, but seconds to hash and encrypt.
    let large = core.set.work.join("large");
    fs::File::create(&large)?.set_len(8 << 30)?;
    let c = core.clone();
    tokio::spawn(core.tasks.track(async move { c.import_now().await }));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(core.stop(deadline()).await < Duration::from_secs(2));
    assert!(core.state.read().unwrap().index.records.get("large").is_none());
    stop(core).await;
    assert_eq!(fs::metadata(&large)?.len(), 8 << 30);
    assert_eq!(fs::read_dir(home.0.join("tmp"))?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn stop_during_publication() -> Result<()> {
    let home = Home::new()?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let core = home.open(false).await?;
    until(|| home.0.join("index.json").exists()).await;
    let old = saved_index(&home.0)?;
    fs::write(core.set.work.join("draft"), b"an edit")?;
    core.import_now().await;
    let gate = core.mount_gate.write().await;
    // Between the durable rename and clearing pending in mark_published.
    until(|| saved_index(&home.0).unwrap() != old).await;
    assert_eq!(core.state.read().unwrap().published, 0);
    let release = async {
        core.tasks.cancelled().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(gate);
    };
    let (elapsed, ()) = tokio::join!(core.stop(Instant::now()), release);
    assert!(elapsed >= Duration::from_millis(20));
    stop(core).await;
    check_file(&home, b"an edit").await
}

#[tokio::test]
async fn stop_during_download() -> Result<()> {
    let source = Home::new()?;
    let dest = Home(std::env::temp_dir().join(format!("puddle-copy-{}", rand::random::<u64>())));
    let _source_lock = leave::try_lock(&source.0)?.unwrap();
    let sender = source.open(false).await?;
    let cfg = Config::new(sender.pool, "test".into(), "two".into());
    let peer = cfg.key().public();
    sender.change_members(|log, ring| {
        log.add(&sender.key, cfg.as_device(), Role::Editor, now_ms())?;
        log.grant(&sender.key, peer, ring, now_ms())
    })?;
    cfg.init(&dest.0, &sender.members.read().unwrap().log)?;
    let _dest_lock = leave::try_lock(&dest.0)?.unwrap();
    let data = vec![42; 4 * PIECE as usize];
    fs::write(sender.set.work.join("draft"), &data)?;
    sender.import_now().await;
    let record = sender.state.read().unwrap().index.records["draft"].clone();

    // Use the real blob protocol over loopback, without waiting for gossip.
    let id = sender.ep.id();
    let port = sender.ep.bound_sockets().into_iter().find(|a| a.is_ipv4()).unwrap().port();
    let connect = |core: &Core| {
        core.lookup.add_endpoint_info(EndpointAddr::new(id).with_ip_addr(([127, 0, 0, 1], port).into()));
        core.swarm.set_providers(Arc::new(move |_| (vec![id], vec![])));
    };
    let core = dest.open(false).await?;
    connect(&core);
    until(|| dest.0.join("index.json").exists()).await;
    core.merge_index(Hash::new(b"bucket"), vec![("draft".into(), record)]);
    let f = file(&core);
    let size = f.sealed();
    core.keep(f.hash).await?;
    core.swarm.ensure(f.hash, size, 0..PIECE).await?;
    let c = core.clone();
    core.tasks.spawn(async move {
        c.swarm.fetch_all(f.hash, size, || true).await.ok();
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while core.swarm.download_progress().is_empty() {
            tokio::task::yield_now().await;
        }
    }).await?;
    assert!(core.swarm.download_progress()[0].verified >= PIECE);
    stop(core).await;

    let core = dest.open(false).await?;
    connect(&core);
    let f = file(&core);
    assert_eq!(core.read(&f, 0..f.len()).await?, data);
    stop(sender).await;
    stop(core).await;
    check_file(&dest, &data).await
}

#[tokio::test]
async fn stop_keeps_unpublished_changed_and_open_files() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let home = Home::new()?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let core = home.open(false).await?;
    let work = core.set.work.clone();
    let index = home.0.join("index.json");
    until(|| index.exists()).await;
    for name in ["open", "changed", "draft"] {
        fs::write(work.join(name), b"first")?;
    }
    core.import_now().await;
    until(|| core.state.read().unwrap().published == 3).await;
    let inode = fs::metadata(work.join("open"))?.ino();
    core.pins.lock().unwrap().insert(inode, 1);
    // Force publication to fail even if there is time for one last attempt.
    let backup = home.0.join("last-good");
    fs::rename(&index, &backup)?;
    fs::create_dir(&index)?;
    fs::write(work.join("draft"), b"second")?;
    core.import_now().await;
    fs::write(work.join("changed"), b"unsampled")?;
    stop(core).await;
    assert_eq!(fs::read(work.join("open"))?, b"first");
    assert_eq!(fs::read(work.join("changed"))?, b"unsampled");
    assert_eq!(fs::read(work.join("draft"))?, b"second");

    fs::remove_dir(&index)?;
    fs::rename(backup, index)?;
    let core = home.open(false).await?;
    core.import_now().await;
    stop(core).await;
    check_file(&home, b"second").await?;
    assert_eq!(fs::read_dir(work)?.count(), 0);
    Ok(())
}
