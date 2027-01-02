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
            Discovery::default(), Saved::default());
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
    core.merge_index(id, Hash::new(b"bucket"), vec![("draft".into(), record)]);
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

/// An admin that was away removes the device that let this one in, and so takes back the key that
/// device handed over. What is stored here must still open, or the only copy of a file is gone.
#[tokio::test]
async fn a_device_reads_and_saves_its_files_after_its_key_was_taken_back() -> Result<()> {
    let now = now_ms();
    let root = SecretKey::generate();
    let cfg = |n: &str| Config::new(root.public(), "test".into(), n.into());
    let (e, l, f) = (cfg("e"), cfg("laptop"), cfg("f"));
    let (mut log, _) = Log::create(&root, e.as_device(), now)?;
    let ring = |log: &Log, c: &Config| log.view().unlock(&c.key().public(), &c.seal());
    log.add(&e.key(), l.as_device(), Role::Editor, now)?;
    let r = ring(&log, &e);
    log.grant(&e.key(), l.key().public(), &r, now)?;
    let seed = log.invite(&e.key(), Role::Editor, 1, now + 3_600_000, now)?;
    let mut far = log.clone();
    let op = log.join(&f.key(), &seed, f.as_device(), now)?;
    log.merge(vec![op]);
    let r = ring(&log, &l);
    log.grant(&l.key(), f.key().public(), &r, now)?;

    let home = Home(std::env::temp_dir().join(format!("puddle-cut-{}", rand::random::<u64>())));
    f.init(&home.0, &log)?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let core = home.open(false).await?;
    fs::write(core.set.work.join("draft"), b"the only copy")?;
    core.import_now().await;
    until(|| core.state.read().unwrap().published == 1).await;
    stop(core).await;
    check_file(&home, b"the only copy").await?;

    let r = ring(&far, &e);
    far.remove(&e.key(), l.key().public(), &r, now)?;
    let core = home.open(false).await?;
    core.merge_members(&far)?;
    assert!(core.role() == Some(Role::Editor) && core.pool_key().is_none());
    assert_eq!(core.waiting().as_deref(), Some(WITHHELD));
    // Changed while it has no key, so that nothing can be published.
    fs::write(core.set.work.join("later"), b"written since")?;
    core.import_now().await;
    stop(core).await;

    let core = home.open(false).await?;
    let f = file(&core);
    assert_eq!(core.read(&f, 0..f.len()).await?, b"the only copy");
    stop(core).await;
    assert_eq!(fs::read(home.0.join("work/later"))?, b"written since");
    let dest = home.0.join("out");
    fs::create_dir(&dest)?;
    storage::export(&home.0, &dest, &Config::load_with(&home.0, None)?).await?;
    assert_eq!(fs::read(dest.join("draft"))?, b"the only copy");
    Ok(())
}

/// Its invite stopped counting, and its own list says so as well, now and after a restart.
#[tokio::test]
async fn a_device_that_its_own_list_dropped_says_so() -> Result<()> {
    let now = now_ms();
    let root = SecretKey::generate();
    let cfg = |n: &str| Config::new(root.public(), "test".into(), n.into());
    let (a, b, c) = (cfg("a"), cfg("b"), cfg("c"));
    let (mut log, _) = Log::create(&root, a.as_device(), now)?;
    log.add(&a.key(), b.as_device(), Role::Admin, now)?;
    let ring = log.view().unlock(&a.key().public(), &a.seal());
    log.grant(&a.key(), b.key().public(), &ring, now)?;
    let mut far = log.clone();
    log.add(&b.key(), c.as_device(), Role::Editor, now)?;
    log.grant(&b.key(), c.key().public(), &ring, now)?;
    far.remove(&a.key(), b.key().public(), &ring, now)?;

    let home = Home(std::env::temp_dir().join(format!("puddle-dropped-{}", rand::random::<u64>())));
    c.init(&home.0, &log)?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    for restarted in [false, true] {
        let core = home.open(false).await?;
        if !restarted {
            assert!(core.role().is_some() && core.waiting().is_none());
            core.merge_members(&far)?;
        }
        let status = core.status();
        assert!(status.role.is_none() && !core.members.read().unwrap().view.removed.contains(&c.key().public()));
        assert_eq!(status.waiting.as_deref(), Some(UNLISTED), "restarted: {restarted}");
        stop(core).await;
    }
    Ok(())
}

/// The numbers run out before both removals are made again. The others get their key all the same.
#[tokio::test]
async fn a_removal_that_cannot_be_made_again_keeps_no_key_from_the_others() -> Result<()> {
    use crate::members::Body;
    let now = now_ms();
    let root = SecretKey::generate();
    let cfg = |n: &str| Config::new(root.public(), "test".into(), n.into());
    let (a, new) = (cfg("a"), cfg("new"));
    let thieves = [cfg("one"), cfg("two")];
    let (mut log, _) = Log::create(&root, a.as_device(), now)?;
    for c in thieves.iter().chain([&new]) { log.add(&a.key(), c.as_device(), Role::Editor, now)?; }
    let ring = log.view().unlock(&a.key().public(), &a.seal());
    let mut backup = log.clone();
    for t in &thieves { log.remove(&a.key(), t.key().public(), &ring, now)?; }
    // Each removal came with a new key.
    for _ in 0..4 { backup.invite(&a.key(), Role::Editor, 1, now + 60_000, now)?; }
    log.merge(backup.ops());
    log.push_at(u64::MAX - 1, &a.key(), Body::SetCopies { number: 1, copies: None }, now)?;
    assert_eq!(log.view().undone.len(), 2);
    assert!(log.clone().redo_removals(&a.key(), &ring, now).is_err());

    let home = Home(std::env::temp_dir().join(format!("puddle-redo-{}", rand::random::<u64>())));
    a.init(&home.0, &log)?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let core = home.open(false).await?;
    let keys = |c: &Config| core.members.read().unwrap().view.unlock(&c.key().public(), &c.seal()).len();
    until(|| keys(&new) == 1).await;
    assert!(thieves.iter().all(|t| keys(t) == 0));
    stop(core).await;
    Ok(())
}

fn restore_from_backup(home: &Home) -> Result<()> {
    // A copy of the file is another file, which is how a restored home is recognised.
    let (file, copy) = (home.0.join("life.json"), home.0.join("copy"));
    fs::copy(&file, &copy)?;
    Ok(fs::rename(copy, file)?)
}

#[tokio::test]
async fn a_restored_copy_signs_nothing_until_it_heard_from_a_member() -> Result<()> {
    let now = now_ms();
    let root = SecretKey::generate();
    let cfg = |n: &str| Config::new(root.public(), "test".into(), n.into());
    let (a, b) = (cfg("a"), cfg("b"));
    let (alone, _) = Log::create(&root, a.as_device(), now)?;
    let mut log = alone.clone();
    log.add(&a.key(), b.as_device(), Role::Admin, now)?;
    let invite = |core: &Core| core.change_members(|log, _| log.invite(&core.key, Role::Editor, 1, now_ms() + 60_000, now_ms()));
    let home = Home(std::env::temp_dir().join(format!("puddle-restored-{}", rand::random::<u64>())));
    a.init(&home.0, &log)?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let core = home.open(false).await?;
    invite(&core)?;
    until(|| core.members.read().unwrap().view.without_key(now_ms()).is_empty()).await;
    stop(core).await;

    restore_from_backup(&home)?;
    // Also after another restart, when nothing else tells that this is a copy.
    for _ in 0..2 {
        let core = home.open(false).await?;
        let before = core.members.read().unwrap().log.ops();
        assert!(invite(&core).unwrap_err().to_string().contains("restored from a backup"));
        assert!(core.remove_member("b", None).is_err() && core.status().notice.is_some());
        // The recovery code numbers its changes by the same list.
        assert!(core.remove_member("b", Some(crypto::recovery_encode(&root.to_bytes()))).is_err());
        assert!(core.members.read().unwrap().log.ops() == before);
        // Taking in what others know is no change of its own.
        core.merge_members(&log)?;
        stop(core).await;
    }
    let core = home.open(false).await?;
    assert!(core.go_on_alone()? && !core.go_on_alone()?);
    invite(&core)?;
    assert!(core.status().notice.is_none());
    stop(core).await;
    let core = home.open(false).await?;
    invite(&core)?;
    stop(core).await;

    // The only member there is has nobody to wait for.
    let home = Home(std::env::temp_dir().join(format!("puddle-restored-{}", rand::random::<u64>())));
    a.init(&home.0, &alone)?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    stop(home.open(false).await?).await;
    restore_from_backup(&home)?;
    let core = home.open(false).await?;
    assert!(core.status().notice.is_none());
    invite(&core)?;
    stop(core).await;
    Ok(())
}

#[tokio::test]
async fn a_device_makes_its_own_undone_removal_again() -> Result<()> {
    let now = now_ms();
    let root = SecretKey::generate();
    let cfg = |n: &str| Config::new(root.public(), "test".into(), n.into());
    let (a, t) = (cfg("a"), cfg("thief"));
    let (mut log, _) = Log::create(&root, a.as_device(), now)?;
    log.add(&a.key(), t.as_device(), Role::Editor, now)?;
    let ring = log.view().unlock(&a.key().public(), &a.seal());
    log.grant(&a.key(), t.key().public(), &ring, now)?;
    let mut backup = log.clone();
    log.remove(&a.key(), t.key().public(), &ring, now)?;
    backup.invite(&a.key(), Role::Editor, 1, now + 60_000, now)?;
    log.merge(backup.ops());
    let number = log.view().epoch().unwrap().0;
    assert!(log.view().role(&t.key().public()).is_some());
    let home = Home(std::env::temp_dir().join(format!("puddle-redo-{}", rand::random::<u64>())));
    a.init(&home.0, &log)?;
    let _lock = leave::try_lock(&home.0)?.unwrap();
    let core = home.open(false).await?;
    let warning = core.status().peers[0].warning();
    assert!(warning.is_none_or(|w| w.contains("thief")));
    until(|| core.members.read().unwrap().view.removed.contains(&t.key().public())).await;
    stop(core).await;
    let saved = Log::decode(root.public(), &fs::read(home.0.join("members.bin"))?)?.view();
    assert!(saved.removed.contains(&t.key().public()) && saved.undone.is_empty());
    assert!(saved.epoch().unwrap().0 > number && saved.unlock(&t.key().public(), &t.seal()).len() == 1);
    Ok(())
}
