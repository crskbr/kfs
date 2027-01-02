// SPDX-License-Identifier: MPL-2.0
use super::*;
use std::{fs, sync::{Barrier, atomic::AtomicUsize, mpsc}};
use tempfile::TempDir;
use EngineError::*;

const WAIT: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct Memory {
    records: Mutex<HashMap<String, Vec<u8>>>,
    loads: AtomicUsize,
    block_load: Mutex<Option<Arc<Barrier>>>,
    fail_save: AtomicBool,
    fail_delete: AtomicBool,
    on_delete: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Memory {
    pub fn all(&self) -> HashMap<String, Vec<u8>> { self.records.lock().unwrap().clone() }
}

impl KeyStore for Arc<Memory> {
    fn load(&self, id: String) -> Result<Option<Vec<u8>>> {
        self.loads.fetch_add(1, SeqCst);
        if let Some(b) = self.block_load.lock().unwrap().take() {
            b.wait();
            b.wait();
        }
        Ok(self.records.lock().unwrap().get(&id).cloned())
    }

    fn save(&self, id: String, record: Vec<u8>) -> Result<()> {
        if self.fail_save.load(SeqCst) { return Err(EngineError::other("private detail")) }
        self.records.lock().unwrap().insert(id, record);
        Ok(())
    }

    fn delete(&self, id: String) -> Result<()> {
        if let Some(check) = self.on_delete.lock().unwrap().as_ref() { check() }
        if self.fail_delete.load(SeqCst) { return Err(Unavailable) }
        self.records.lock().unwrap().remove(&id);
        Ok(())
    }
}

pub(crate) struct App {
    pub engine: Arc<Engine>,
    pub memory: Arc<Memory>,
    pub dir: TempDir,
}

impl App {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let memory = Arc::new(Memory::default());
        let engine = Engine::new(text(dir.path()), Box::new(memory.clone()), "none".into()).unwrap();
        Self { engine: Arc::new(engine), memory, dir }
    }

    pub fn create(&self) -> String { self.engine.create("test".into(), "one".into()).unwrap() }
    pub fn start(&self) -> Arc<Pool> { self.engine.start("test".into(), None).unwrap() }
    pub fn stop(&self) { self.engine.stop("test".into(), 1000).unwrap() }
    fn home(&self) -> PathBuf { self.dir.path().join("pools/test") }

    pub fn source(&self, bytes: &[u8]) -> String {
        let path = self.dir.path().join("source");
        fs::write(&path, bytes).unwrap();
        text(&path)
    }

    fn import(&self, pool: &Pool, bytes: &[u8]) -> Vec<u8> {
        let t = transfer();
        let result = pool.import_file(self.source(bytes), "photo".into(), None, t.clone()).unwrap();
        assert_eq!(t.progress().bytes, bytes.len() as u64);
        let ImportResult::Published { version } = result else { panic!("not published") };
        version
    }
}

pub(crate) fn transfer() -> Arc<Transfer> { Arc::new(Transfer::new()) }
pub(crate) fn text(path: &Path) -> String { path.to_str().unwrap().to_owned() }
pub(crate) fn until(mut check: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !check() {
        assert!(Instant::now() < end, "timed out");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn round_trip_and_file_errors() {
    let app = App::new();
    app.create();
    let p = app.start();
    assert!(matches!(app.engine.start("test".into(), None), Err(AlreadyRunning)));
    assert_eq!(p.status().unwrap().role, Some(Role::Admin));
    assert!(!app.home().join("control.sock").exists());
    assert_eq!(p.stat("gone".into()).unwrap_err(), NotFound);
    assert_eq!(p.make_dir("../bad".into()), Err(BadName));
    p.make_dir("a".into()).unwrap();
    assert_eq!(p.make_dir("a".into()), Err(Exists));
    p.make_dir("a/b".into()).unwrap();
    assert_eq!(p.delete("a".into(), None), Err(NotEmpty));
    assert_eq!(p.read("a".into(), 0, 1), Err(IsFolder));
    let v = app.import(&p, b"contents");
    assert_eq!(p.stat("photo".into()).unwrap().version, Some(v.clone()));
    assert_eq!(p.list("photo".into(), None, 1).unwrap_err(), NotFolder);
    assert_eq!(p.list("".into(), None, 1).unwrap()[0].path, "a");
    assert_eq!(p.list("".into(), Some("a".into()), 1).unwrap()[0].path, "photo");
    assert!(matches!(p.read("photo".into(), 0, (8 << 20) + 1), Err(Other { .. })));
    assert_eq!(p.read("photo".into(), 1, 3).unwrap(), b"ont");
    p.keep("photo".into()).unwrap();
    p.unkeep("photo".into()).unwrap();
    assert_eq!(p.backup("".into()).unwrap().backed_up, 0);
    app.stop();
    app.stop();
    let q = app.start();
    assert!(matches!(p.status(), Err(NotRunning)));
    assert_eq!(p.make_dir("old".into()), Err(NotRunning));
    assert_eq!(p.read("".into(), 0, u32::MAX), Err(NotRunning));
    assert_eq!(q.read("photo".into(), 0, 100).unwrap(), b"contents");
    let out = app.dir.path().join("out");
    let t = transfer();
    q.export_file("photo".into(), text(&out), t.clone()).unwrap();
    assert_eq!(t.progress().bytes, 8);
    assert_eq!(fs::read(out).unwrap(), b"contents");
    q.delete("photo".into(), Some(v)).unwrap();
    let rev = q.history("photo".into(), 0, 1).unwrap().pop().unwrap();
    assert_eq!(q.restore("photo".into(), Some(rev.version)).unwrap(), 1);
    q.rename("photo".into(), "other".into()).unwrap();
    assert_eq!(q.read("other".into(), 0, 8).unwrap(), b"contents");
    app.stop();
}

#[test]
fn keys_and_secret_errors() {
    let app = App::new();
    app.memory.fail_save.store(true, SeqCst);
    let err = app.engine.create("test".into(), "one".into()).unwrap_err();
    assert!(!format!("{err:?}").contains("private detail"));
    app.memory.fail_save.store(false, SeqCst);
    app.create();
    app.memory.records.lock().unwrap().clear();
    assert_eq!(app.engine.pools().unwrap()[0].state, PoolState::Stopped);
    assert_eq!(app.memory.loads.load(SeqCst), 0);
    assert!(matches!(app.engine.start("test".into(), None), Err(KeysMissing)));
    assert!(matches!(app.engine.join("secret".into(), "two".into()), Err(BadInvite)));
    assert_eq!(EngineError::from(puddle::files::Error::NoSpace), NoSpace);
    assert_eq!(EngineError::from(puddle::files::Error::Unavailable), Unavailable);
}

#[test]
fn storage_invite_writes_nothing() {
    let admin = App::new();
    admin.create();
    let p = admin.start();
    let app = App::new();
    let ticket = p.invite(Role::Storage, 1, 1).unwrap();
    let result = app.engine.join(ticket, "two".into());
    assert_eq!(fs::read_dir(app.dir.path()).unwrap().count(), 0, "storage invite wrote to disk");
    assert!(app.memory.records.lock().unwrap().is_empty());
    assert!(matches!(result, Err(StorageInvite)));
    // Postcard ticket with the public base point, name x, an editor invite
    // expiring at 1 ms since the epoch and no peers.
    let mut expired = vec![0x58];
    expired.extend([0x66; 31]);
    expired.extend([1, b'x', 1]);
    expired.extend([0; 32]);
    expired.extend([1, 1, 0]);
    let ticket = format!("puddle2{}", data_encoding::BASE32_NOPAD.encode(&expired));
    assert!(matches!(app.engine.join(ticket, "two".into()), Err(ExpiredInvite)));
}

#[test]
fn join_share_recover_and_remove_without_relay() {
    let (a, b, c) = (App::new(), App::new(), App::new());
    let code = a.create();
    let p = a.start();
    a.import(&p, b"shared");
    let invite = on_loopback(p.invite(Role::Reader, 1, 1).unwrap());
    b.engine.join(invite.to_uppercase(), "two".into()).unwrap();
    assert!(matches!(b.engine.join(invite, "duplicate".into()), Err(Exists)));
    let q = b.start();
    until(|| q.stat("photo".into()).is_ok());
    assert_eq!(q.read("photo".into(), 0, 100).unwrap(), b"shared");
    assert_eq!(q.make_dir("dir".into()), Err(ReadOnly));
    assert_eq!(p.members(0, 20).unwrap().len(), 2);
    let address = p.address().unwrap();
    c.engine.recover(address, code, "three".into()).unwrap();
    assert_eq!(c.start().status().unwrap().role, Some(Role::Admin));
    p.remove("two".into(), None).unwrap();
    assert!(p.members(0, 20).unwrap().iter().all(|m| m.name != "two"));
}

#[test]
fn leave_order_and_resume() {
    let app = App::new();
    app.create();
    let pool = app.start();
    app.import(&pool, b"only copy");
    let root = app.dir.path().to_owned();
    let leave = |force| app.engine.leave("test".into(), text(&root), force, false);
    assert!(matches!(leave(false), Err(UnsafeLeave { only_here: 1, .. })));
    assert!(pool.status().is_ok());
    let home = app.home();
    let saved = root.join("test (left puddle)/photo");
    *app.memory.on_delete.lock().unwrap() = Some(Box::new(move || {
        assert_eq!(fs::read(&saved).unwrap(), b"only copy");
        assert!(!home.join("config.json").exists(), "active config at key deletion");
        assert!(home.join("leaving-config.json").is_file());
        assert!(home.join("members.bin").is_file());
    }));
    app.memory.fail_delete.store(true, SeqCst);
    assert!(matches!(leave(true), Err(Other { .. })));
    assert!(app.home().join("leaving-config.json").is_file());
    assert!(puddle::pool_homes(&root).unwrap().is_empty());
    assert_eq!(app.engine.pools().unwrap()[0].state, PoolState::Leaving);
    app.memory.fail_delete.store(false, SeqCst);
    let folder = leave(true).unwrap().unwrap();
    assert_eq!(fs::read(Path::new(&folder).join("photo")).unwrap(), b"only copy");
    assert!(app.memory.records.lock().unwrap().is_empty());
    assert!(app.engine.pools().unwrap().is_empty());
    assert!(!app.home().exists());
}

#[test]
fn with_extend_files_that_stay_here_do_not_wait_but_leaving_still_warns() {
    let app = App::new();
    app.create();
    let pool = app.start();
    app.import(&pool, b"only copy");
    until(|| pool.status().unwrap().unindexed == 0);
    let waits = || {
        let s = pool.status().unwrap();
        let mut shown = Vec::new();
        pool.call(|s| Ok(s.view(|v| v.walk(&mut |p| shown.push(p.only_here))))).unwrap();
        (s.only_here, s.only_here_bytes > 0, shown)
    };
    assert_eq!(waits(), (1, true, vec![true]));
    pool.call(|s| Ok(s.set_copies(Some(0), true)?)).unwrap();
    assert_eq!(waits(), (0, false, vec![false]));
    let root = text(app.dir.path());
    assert!(matches!(app.engine.leave("test".into(), root, false, false), Err(UnsafeLeave { only_here: 1, .. })));
    assert!(pool.status().is_ok());
}

#[test]
fn leaving_names_the_files_whose_copies_are_damaged() {
    let app = App::new();
    app.create();
    let pool = app.start();
    let data: Vec<u8> = (0..900_000u32).map(|i| (i % 251) as u8).collect();
    app.import(&pool, &data);
    until(|| pool.status().unwrap().unindexed == 0);
    let leave = |lose| app.engine.leave("test".into(), text(app.dir.path()), true, lose);
    app.stop();
    let blob = fs::read_dir(app.home().join("blobs/data")).unwrap().map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "data")).max_by_key(|p| fs::metadata(p).unwrap().len()).unwrap();
    app.start();
    let mut raw = fs::read(&blob).unwrap();
    raw[5000] ^= 1;
    fs::write(&blob, raw).unwrap();
    for _ in 0..2 {
        assert_eq!(leave(false), Err(Unsaved { files: 1, names: vec!["photo".into()] }), "force alone gives nothing up");
        assert!(blob.exists() && app.home().join("config.json").exists());
    }
    leave(true).unwrap();
    assert!(!app.home().exists());
}

#[test]
fn stop_during_start() {
    let app = App::new();
    app.create();
    let barrier = Arc::new(Barrier::new(2));
    *app.memory.block_load.lock().unwrap() = Some(barrier.clone());
    thread::scope(|s| {
        let start = s.spawn(|| app.engine.start("test".into(), None));
        barrier.wait();
        let stop = s.spawn(|| app.stop());
        until(|| app.engine.pools().unwrap()[0].state == PoolState::Stopping);
        barrier.wait();
        stop.join().unwrap();
        assert!(matches!(start.join().unwrap(), Err(NotRunning)));
    });
    app.start();
}

#[test]
fn panic_fails_only_this_session() {
    let app = App::new();
    app.create();
    let pool = app.start();
    let result: Result<()> = pool.call(|_| panic!("test hook"));
    assert_eq!(result, Err(Failed));
    assert_eq!(app.engine.pools().unwrap()[0].state, PoolState::Failed);
    assert!(matches!(pool.status(), Err(Failed)));
    app.stop();
    assert!(app.start().status().is_ok());
}

struct Observe<F>(F);
impl<F: Fn() + Send + Sync> Changes for Observe<F> {
    fn changed(&self) { self.0() }
}

#[test]
fn coalesces_and_delivers_last() {
    let app = App::new();
    app.create();
    let (tx, rx) = mpsc::channel();
    let engine = Arc::downgrade(&app.engine);
    let p = app.engine.start("test".into(), Some(Box::new(Observe(move || {
        let Some(engine) = engine.upgrade() else { return };
        let pool = engine.sessions.lock().unwrap().get("test").cloned();
        if let Some(pool) = pool {
            let n = pool.list("".into(), None, 500).map(|v| v.len()).unwrap_or_default();
            let _ = tx.send((Instant::now(), n));
        }
    })))).unwrap();
    p.make_dir("first".into()).unwrap();
    let first = rx.recv_timeout(WAIT).unwrap();
    for i in 0..30 { p.make_dir(i.to_string()).unwrap() }
    let last = rx.recv_timeout(WAIT).unwrap();
    assert!(last.0.duration_since(first.0) >= Duration::from_millis(200));
    assert_eq!(last.1, 31);
    app.stop();
}

#[test]
fn no_callback_after_stop() {
    let app = App::new();
    app.create();
    let (tx, rx) = mpsc::channel();
    let barrier = Arc::new(Barrier::new(2));
    let gate = barrier.clone();
    let p = app.engine.start("test".into(), Some(Box::new(Observe(move || {
        tx.send("entered").unwrap();
        gate.wait();
        tx.send("returned").unwrap();
    })))).unwrap();
    p.make_dir("one".into()).unwrap();
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), "entered");
    p.make_dir("two".into()).unwrap();
    thread::scope(|scope| {
        let a = scope.spawn(|| app.stop());
        let b = scope.spawn(|| app.stop());
        until(|| *p.stop.borrow());
        thread::sleep(Duration::from_millis(300));
        let early = a.is_finished() || b.is_finished();
        barrier.wait();
        assert!(!early, "stop returned during callback");
    });
    assert_eq!(rx.recv_timeout(WAIT).unwrap(), "returned");
    assert!(rx.recv_timeout(Duration::from_millis(350)).is_err());
}

#[test]
fn reentrant_stop() {
    let app = App::new();
    app.create();
    let engine = Arc::downgrade(&app.engine);
    let (tx, rx) = mpsc::channel();
    let started = Arc::new(AtomicBool::new(false));
    let ready = started.clone();
    let p = app.engine.start("test".into(), Some(Box::new(Observe(move || {
        // Opening the pool can report a change too. Stopping then makes start fail.
        if !ready.load(SeqCst) { return }
        engine.upgrade().unwrap().stop("test".into(), 0).unwrap();
        tx.send(()).unwrap();
    })))).unwrap();
    started.store(true, SeqCst);
    // A change from opening the pool may already have stopped it.
    let _ = p.make_dir("one".into());
    rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(p.status(), Err(NotRunning)));
    app.start();
}

#[test]
fn stop_during_import_and_export() {
    let app = App::new();
    app.create();
    let p = app.start();
    let data = vec![7; 2 << 20];
    let src = app.source(&data);
    let t = transfer();
    let gate = Arc::new(Barrier::new(2));
    *t.paused.lock().unwrap() = Some(gate.clone());
    thread::scope(|s| {
        let import = s.spawn(|| p.import_file(src, "first".into(), None, t.clone()));
        gate.wait();
        let stop = s.spawn(|| app.stop());
        until(|| *p.stop.borrow());
        gate.wait();
        stop.join().unwrap();
        assert_eq!(import.join().unwrap().unwrap(), ImportResult::Cancelled);
    });
    let p = app.start();
    assert_eq!(p.stat("first".into()).unwrap_err(), NotFound);
    app.import(&p, &data);
    let dest = app.dir.path().join("export");
    let t = transfer();
    *t.paused.lock().unwrap() = Some(gate.clone());
    thread::scope(|s| {
        let export = s.spawn(|| p.export_file("photo".into(), text(&dest), t.clone()));
        gate.wait();
        let stop = s.spawn(|| app.stop());
        until(|| *p.stop.borrow());
        gate.wait();
        stop.join().unwrap();
        assert_eq!(export.join().unwrap(), Err(NotRunning));
    });
    assert!(!dest.exists());
    let p = app.start();
    assert_eq!(p.read("photo".into(), 0, 1).unwrap(), [7]);
    let t = transfer();
    t.cancel();
    assert_eq!(p.export_file("photo".into(), text(&dest), t), Err(Cancelled));
}

// Restrict the invite's bootstrap addresses to localhost. Keep the real
// membership operation and the real network protocol for both engines.
fn on_loopback(invite: String) -> String {
    type Ticket = ([u8; 32], String, Option<([u8; 32], u32, u64)>, Vec<iroh::EndpointAddr>);
    let encoding = data_encoding::BASE32_NOPAD;
    let raw = encoding.decode(invite.strip_prefix("puddle2").unwrap().to_ascii_uppercase().as_bytes()).unwrap();
    let mut t: Ticket = postcard::from_bytes(&raw).unwrap();
    for peer in &mut t.3 {
        let port = peer.ip_addrs().find(|a| a.is_ipv4()).unwrap().port();
        *peer = iroh::EndpointAddr::new(peer.id).with_ip_addr(([127, 0, 0, 1], port).into());
    }
    format!("puddle2{}", encoding.encode(&postcard::to_stdvec(&t).unwrap()))
}

#[test]
fn deletion_pause_undo_and_space() {
    let app = App::new();
    app.create();
    fs::write(app.home().join("deletes.bin"), b"damaged").unwrap();
    let p = app.start();
    let v = app.import(&p, b"safe");
    assert!(p.deletes().unwrap().paused);
    assert_eq!(p.delete("photo".into(), Some(v.clone())), Err(DeletesPaused));
    p.allow().unwrap();
    app.stop();
    let p = app.start();
    p.delete("photo".into(), Some(v)).unwrap();
    assert_eq!(p.undo().unwrap().restored, 1);
    assert_eq!(p.read("photo".into(), 0, 10).unwrap(), b"safe");
    let file = app.dir.path().join("sparse");
    // ext4 allows files of just under 16 TiB.
    fs::File::create(&file).unwrap().set_len(1 << 43).unwrap();
    assert_eq!(p.import_file(text(&file), "large".into(), None, transfer()), Err(NoSpace));
}

#[test]
fn cancellation_after_admission_reports_the_complete_edit() {
    let app = App::new();
    app.create();
    let p = app.start();
    let index = app.home().join("index.json");
    // Block publication after admission, as in the Files test for retries.
    until(|| index.is_file());
    let saved = app.home().join("saved");
    fs::rename(&index, &saved).unwrap();
    fs::create_dir(&index).unwrap();
    let t = transfer();
    thread::scope(|s| {
        let pending = s.spawn(|| p.import_file(app.source(b"complete"), "photo".into(), None, t.clone()));
        until(|| p.stat("photo".into()).is_ok());
        t.cancel();
        assert!(matches!(pending.join().unwrap(), Ok(ImportResult::Accepted { .. })));
    });
    fs::remove_dir(&index).unwrap();
    fs::rename(saved, index).unwrap();
    app.stop();
    let p = app.start();
    until(|| p.read("photo".into(), 0, 100).is_ok_and(|v| v == b"complete"));
}

#[test]
fn waiting_for_an_offline_admin_is_unavailable() {
    let (a, b) = (App::new(), App::new());
    a.create();
    let invite = on_loopback(a.start().invite(Role::Editor, 1, 1).unwrap());
    a.stop();
    b.engine.join(invite, "two".into()).unwrap();
    let p = b.start();
    assert_eq!(p.list("".into(), None, 1).unwrap_err(), Unavailable);
    b.stop();
}

#[test]
fn leave_warns_about_unsaved_recovery_code() {
    let app = App::new();
    app.create();
    app.start();
    let code = app.home().join("recovery.key");
    fs::write(&code, b"test").unwrap();
    let leave = |force| app.engine.leave("test".into(), text(app.dir.path()), force, false);
    assert!(matches!(leave(false), Err(UnsafeLeave { recovery: true, .. })));
    assert!(code.exists());
    leave(true).unwrap();
    assert!(!code.exists());
}

#[test]
fn leave_empty_pool_without_force() {
    let app = App::new();
    app.create();
    let p = app.start();
    assert_eq!(app.engine.leave("test".into(), text(app.dir.path()), false, false).unwrap(), None);
    assert!(matches!(p.status(), Err(NotRunning)));
    assert!(app.engine.pools().unwrap().is_empty());
}

#[test]
fn forgets_a_pool_only_without_its_keys() {
    let app = App::new();
    app.create();
    let pool = app.start();
    app.import(&pool, b"stored");
    drop(pool);
    app.stop();
    let root = text(app.dir.path());
    let forget = || app.engine.forget("test".into(), root.clone());
    assert_eq!(forget(), Err(NotRunning));
    assert!(app.home().join("config.json").is_file());

    fs::create_dir_all(app.home().join("work")).unwrap();
    fs::write(app.home().join("work/draft"), b"not shared yet").unwrap();
    app.memory.records.lock().unwrap().clear();
    assert!(matches!(app.engine.start("test".into(), None), Err(KeysMissing)));
    let folder = forget().unwrap().folder.unwrap();
    assert_eq!(fs::read(Path::new(&folder).join("draft")).unwrap(), b"not shared yet");
    assert!(app.engine.pools().unwrap().is_empty());
    assert!(!app.home().exists());
    app.create();
}

/// iOS may give the app's folders another path between two tries.
#[test]
fn leaving_continues_after_the_folders_moved() {
    for made in [true, false] {
        let app = App::new();
        app.create();
        let pool = app.start();
        app.import(&pool, b"only copy");
        drop(pool);
        app.stop();
        let marker = app.home().join("leaving");
        fs::write(&marker, "/gone/Documents/test (left puddle) 2").unwrap();
        let now = app.dir.path().join("Documents");
        fs::create_dir(&now).unwrap();
        let dest = now.join("test (left puddle) 2");
        if made {
            fs::create_dir(&dest).unwrap();
            fs::write(dest.join("moved before"), b"kept").unwrap();
        }
        let folder = app.engine.leave("test".into(), text(&now), true, false).unwrap().unwrap();
        assert_eq!(Path::new(&folder), dest.canonicalize().unwrap());
        assert_eq!(fs::read(dest.join("photo")).unwrap(), b"only copy");
        assert_eq!(dest.join("moved before").exists(), made);
        assert!(app.engine.pools().unwrap().is_empty());
    }
}

#[test]
fn a_damaged_pool_does_not_stop_joining_another() {
    let (a, b) = (App::new(), App::new());
    a.create();
    let invite = a.start().invite(Role::Editor, 1, 1).unwrap();
    let broken = b.dir.path().join("pools/broken");
    fs::create_dir_all(&broken).unwrap();
    fs::write(broken.join("config.json"), b"{").unwrap();
    assert_eq!(b.engine.join(invite, "two".into()).unwrap(), "test");
}

/// A computer with files, and a phone that knows of them and has stopped its engine.
fn phone_and_files(files: &[(&str, &[u8])]) -> (App, App, Vec<puddle::embedded::FileBody>) {
    let (mac, phone) = (App::new(), App::new());
    mac.create();
    let p = mac.start();
    let invite = on_loopback(p.invite(Role::Editor, 1, 1).unwrap());
    phone.engine.join(invite, "phone".into()).unwrap();
    let q = phone.start();
    until(|| q.status().unwrap().role.is_some());
    for (name, bytes) in files {
        p.import_file(mac.source(bytes), name.to_string(), None, transfer()).unwrap();
    }
    until(|| files.iter().all(|(name, _)| q.stat(name.to_string()).is_ok()));
    let bodies = files.iter().map(|(name, _)| q.call(|s| Ok(q.wait(s.body(name))??)).unwrap()).collect();
    phone.stop();
    (mac, phone, bodies)
}

impl App {
    fn light(&self) -> Result<LightPool> {
        LightPool::open(text(self.dir.path()), "test".into(), Box::new(self.memory.clone()), "none".into())
    }
}

pub(crate) fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    (0..len).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect()
}

#[test]
fn light_fetch_shares_the_store_with_the_engine() {
    let large = noise(3_300_001);
    let (mac, phone, bodies) = phone_and_files(&[("large", &large), ("small", b"small"), ("empty", b""), ("later", b"later")]);
    let before = phone.start().status().unwrap().cached;
    phone.stop();
    let light = phone.light().unwrap();
    assert!(matches!(phone.engine.start("test".into(), None), Err(AlreadyRunning)));
    assert!(matches!(phone.light(), Err(AlreadyRunning)));
    let dir = tempfile::tempdir().unwrap();
    for (i, want) in [&large[..], b"small", b""].into_iter().enumerate() {
        let (dest, t) = (dir.path().join(i.to_string()), transfer());
        light.fetch_body(&bodies[i], &dest, &t).unwrap();
        assert!(fs::read(&dest).unwrap() == want, "file {i} differs");
        assert_eq!((t.progress().bytes, t.progress().total), (want.len() as u64, want.len() as u64));
        assert_eq!(light.fetch_body(&bodies[i], &dest, &transfer()), Err(Exists));
    }
    let (mut key, mut plain, orig) = (bodies[0].clone(), bodies[0].clone(), bodies[0].clone());
    key.key[0] ^= 1;
    plain.plain[0] ^= 1;
    let size = puddle::embedded::FileBody::new(orig.hash, u64::MAX, orig.key, orig.plain, orig.exec);
    for wrong in [key, plain, size] {
        assert_eq!(light.fetch_body(&wrong, &dir.path().join("wrong"), &transfer()), Err(Damaged));
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3, "left something behind");
    light.close().unwrap();
    assert_eq!(light.fetch_body(&bodies[1], &dir.path().join("closed"), &transfer()), Err(NotRunning));

    // What was fetched needs nobody else, and the engine counts it as its own cache.
    mac.stop();
    let light = phone.light().unwrap();
    light.fetch_body(&bodies[0], &dir.path().join("offline"), &transfer()).unwrap();
    assert!(fs::read(dir.path().join("offline")).unwrap() == large);
    assert_eq!(light.fetch_body(&bodies[3], &dir.path().join("later"), &transfer()), Err(Unavailable));
    drop(light);
    let q = phone.start();
    assert!(q.status().unwrap().cached >= before + large.len() as u64);
    assert_eq!(q.read("large".into(), 3_300_000, 1).unwrap(), large[3_300_000..]);
    assert_eq!(q.list("".into(), None, 10).unwrap().len(), 4);
}

/// Flips a byte in every file of the phone's store that holds more than a few segments.
fn damage_store(phone: &App) {
    let mut n = 0;
    for e in fs::read_dir(phone.home().join("blobs/data")).unwrap().map(|e| e.unwrap().path()) {
        if e.extension().is_none_or(|x| x != "data") { continue }
        let mut bytes = fs::read(&e).unwrap();
        bytes[5000] ^= 1;
        fs::write(&e, bytes).unwrap();
        n += 1;
    }
    assert!(n > 1, "nothing to damage");
}

#[test]
fn a_damaged_copy_is_fetched_again_when_it_is_opened() {
    let (whole, chunked) = (noise(900_000), noise((9 << 20) + 5));
    let (mac, phone, bodies) = phone_and_files(&[("whole", &whole), ("chunked", &chunked)]);
    let dir = tempfile::tempdir().unwrap();
    let fetch = |name: &str| {
        let light = phone.light().unwrap();
        for (i, want) in [&whole, &chunked].into_iter().enumerate() {
            let dest = dir.path().join(format!("{name}{i}"));
            assert_eq!(light.fetch_body(&bodies[i], &dest, &transfer()), Ok(()), "{name}");
            assert!(fs::read(&dest).unwrap() == *want, "{name}");
        }
        light.close().unwrap();
    };
    fetch("first");
    damage_store(&phone);
    fetch("repaired");

    damage_store(&phone);
    let p = phone.start();
    until(|| p.status().unwrap().online_peers > 0);
    for (path, want) in [("whole", &whole), ("chunked", &chunked)] {
        let dest = dir.path().join(path);
        // Also once the other device says what it has.
        until(|| p.export_file(path.into(), text(&dest), transfer()).is_ok());
        assert!(fs::read(&dest).unwrap() == *want);
    }
    phone.stop();
    mac.stop();
    // They were put right here, not read from the other device each time.
    fetch("offline");
}

#[test]
fn a_pool_that_cannot_be_read_keeps_its_place_in_the_files_app() {
    let app = App::new();
    app.create();
    app.engine.create("other".into(), "one".into()).unwrap();
    app.engine.create("hidden".into(), "one".into()).unwrap();
    for name in ["test", "other"] { app.engine.set_files_enabled(name.into(), true).unwrap() }
    let base = text(app.dir.path());
    assert_eq!(files_pools(base.clone()).unwrap().len(), 2);
    let names = |pools: Vec<FilesPool>| pools.into_iter().map(|p| p.name).collect::<Vec<_>>();
    let config = |name: &str| app.dir.path().join("pools").join(name).join("config.json");
    let good = fs::read(config("test")).unwrap();
    fs::write(config("test"), b"{").unwrap();
    assert!(files_pools(base.clone()).is_err());
    assert_eq!(names(readable_files_pools(base.clone()).unwrap()), ["other"]);
    fs::write(config("test"), good).unwrap();
    // One that was never there is in nobody's way.
    fs::write(config("hidden"), b"{").unwrap();
    assert_eq!(names(files_pools(base).unwrap()), ["other", "test"]);
}

#[test]
fn light_fetch_cancels_and_continues() {
    let data = noise(24 << 20);
    let (mac, phone, bodies) = phone_and_files(&[("large", &data)]);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("out");
    let light = phone.light().unwrap();
    let (t, gate) = (transfer(), Arc::new(Barrier::new(2)));
    *t.paused.lock().unwrap() = Some(gate.clone());
    thread::scope(|s| {
        let fetch = s.spawn(|| light.fetch_body(&bodies[0], &dest, &t));
        gate.wait();
        gate.wait();
        until(|| t.progress().bytes > 0);
        t.cancel();
        assert_eq!(fetch.join().unwrap(), Err(Cancelled));
    });
    assert!(t.progress().bytes < data.len() as u64);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    // Closing cancels as well, also while nobody answers, and lets go of the lock.
    mac.stop();
    thread::scope(|s| {
        let fetch = s.spawn(|| light.fetch_body(&bodies[0], &dest, &transfer()));
        thread::sleep(Duration::from_millis(100));
        light.close().unwrap();
        assert!(matches!(fetch.join().unwrap(), Err(Cancelled | Unavailable)));
    });
    let q = phone.start();
    let partial = q.status().unwrap().cached;
    assert!(partial >= t.progress().bytes && partial < data.len() as u64, "kept {partial}");
}

#[test]
fn light_fetches_at_the_same_time() {
    let files: Vec<_> = (1..5).map(|i| noise(i * 1_500_000)).collect();
    let names = ["a", "b", "c", "d"];
    let list: Vec<_> = names.iter().zip(&files).map(|(n, f)| (*n, &f[..])).collect();
    let (_mac, phone, bodies) = phone_and_files(&list);
    let (light, dir) = (phone.light().unwrap(), tempfile::tempdir().unwrap());
    thread::scope(|s| {
        for (body, name) in bodies.iter().zip(names) {
            let (light, dest) = (&light, dir.path().join(name));
            s.spawn(move || light.fetch_body(body, &dest, &transfer()).unwrap());
        }
    });
    for (name, data) in &list { assert!(fs::read(dir.path().join(name)).unwrap() == *data) }
}

#[test]
fn light_fetch_is_refused_after_removal() {
    let (mac, phone, bodies) = phone_and_files(&[("secret", b"secret")]);
    let p = mac.engine.sessions.lock().unwrap()["test"].clone();
    p.remove("phone".into(), None).unwrap();
    let light = phone.light().unwrap();
    let dest = phone.dir.path().join("out");
    assert_eq!(light.fetch_body(&bodies[0], &dest, &transfer()), Err(NotMember));
    assert!(!dest.exists());
}

/// Prints the peak memory of a process that only fetches. An iOS extension may use 20 MiB.
/// With PUDDLE_LIGHT_DAMAGED=1 it has to replace damaged copies.
/// PUDDLE_LIGHT_MB=2048 cargo test --release -p puddle-engine light_memory -- --ignored --nocapture
#[test]
#[ignore = "measures, on macOS"]
fn light_memory() {
    const ME: &str = "tests::light_memory";
    if let Ok(dir) = std::env::var("PUDDLE_LIGHT_CHILD") {
        let dir = Path::new(&dir);
        let (records, body): (HashMap<String, Vec<u8>>, puddle::embedded::FileBody) =
            postcard::from_bytes(&fs::read(dir.join("child")).unwrap()).unwrap();
        let memory = Arc::new(Memory { records: Mutex::new(records), ..Default::default() });
        let light = LightPool::open(text(dir), "test".into(), Box::new(memory), "none".into()).unwrap();
        if std::env::var("PUDDLE_LIGHT_IDLE").is_err() {
            light.fetch_body(&body, &dir.join("fetched"), &transfer()).unwrap();
        }
        return light.close().unwrap();
    }
    let mb: usize = std::env::var("PUDDLE_LIGHT_MB").map_or(64, |v| v.parse().unwrap());
    let data = noise(mb << 20);
    let (_mac, phone, bodies) = phone_and_files(&[("large", &data)]);
    if std::env::var("PUDDLE_LIGHT_DAMAGED").is_ok() {
        phone.light().unwrap().fetch_body(&bodies[0], &phone.dir.path().join("before"), &transfer()).unwrap();
        damage_store(&phone);
    }
    let child = (phone.memory.records.lock().unwrap().clone(), bodies[0].clone());
    fs::write(phone.dir.path().join("child"), postcard::to_stdvec(&child).unwrap()).unwrap();
    for idle in [true, false] {
        let mut run = std::process::Command::new("/usr/bin/time");
        run.arg("-l").arg(std::env::current_exe().unwrap()).args([ME, "--exact", "--ignored"])
            .env("PUDDLE_LIGHT_CHILD", phone.dir.path());
        if idle { run.env("PUDDLE_LIGHT_IDLE", "1"); }
        let start = Instant::now();
        let out = run.output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let err = String::from_utf8_lossy(&out.stderr);
        let peak: f64 = err.lines().find(|l| l.contains("peak memory footprint")).unwrap()
            .split_whitespace().next().unwrap().parse().unwrap();
        println!("idle {idle}: peak {:.1} MiB in {:.1} s", peak / 1048576.0, start.elapsed().as_secs_f32());
    }
    assert_eq!(fs::metadata(phone.dir.path().join("fetched")).unwrap().len(), data.len() as u64);
}

#[test]
fn files_app_lists_and_fetches_while_the_engine_is_stopped() {
    let data = noise(2_000_000);
    let (mac, phone, _) = phone_and_files(&[("photo", &data)]);
    let base = text(phone.dir.path());
    assert!(files_pools(base.clone()).unwrap().is_empty() && !phone.engine.files_enabled("test".into()).unwrap());
    phone.engine.set_files_enabled("test".into(), true).unwrap();
    assert!(phone.engine.files_enabled("test".into()).unwrap());
    let pool = files_pools(base.clone()).unwrap().pop().unwrap();
    assert_eq!(pool.name, "test");
    let open = || Catalog::open(base.clone(), pool.id.clone(), Box::new(phone.memory.clone()));
    assert!(matches!(open(), Err(Unavailable)));

    let (tx, rx) = mpsc::channel();
    let q = phone.engine.start("test".into(), Some(Box::new(Observe(move || { let _ = tx.send(()); })))).unwrap();
    // The list exists before it is filled, but cannot say which pool it is for.
    until(|| open().is_ok_and(|c| c.about().is_ok()));
    rx.recv_timeout(WAIT).unwrap();
    let c = Arc::new(open().unwrap());
    assert_eq!(c.about().unwrap(), catalog::FilesAbout { name: "test".into(), can_edit: true });
    let root = || c.children("root".into(), None, 100).unwrap().items;
    let photo = root().pop().unwrap();
    assert_eq!((&*photo.name, photo.size, photo.folder, photo.only_here), ("photo", 2_000_000, false, false));

    // The rename and the new file are there straight after a stop.
    q.make_dir("album".into()).unwrap();
    q.rename("photo".into(), "album/renamed".into()).unwrap();
    q.import_file(phone.source(b"mine"), "mine".into(), None, transfer()).unwrap();
    phone.stop();
    let moved = c.item(photo.id.clone()).unwrap();
    assert_eq!((&*moved.name, &moved.content), ("renamed", &photo.content));
    assert_ne!(moved.metadata, photo.metadata);
    let mine = root().into_iter().find(|i| i.name == "mine").unwrap();
    // The other device is a phone too in this test, so its copy does not count.
    assert!(mine.only_here);
    let light = phone.light().unwrap();
    let out = phone.dir.path().join("out");
    light.fetch(c.clone(), photo.id.clone(), text(&out), transfer()).unwrap();
    assert!(fs::read(&out).unwrap() == data);
    assert_eq!(light.fetch(c.clone(), moved.parent, text(&out), transfer()), Err(IsFolder));
    light.close().unwrap();
    phone.start();
    drop(mac);

    phone.engine.set_files_enabled("test".into(), false).unwrap();
    assert!(files_pools(base.clone()).unwrap().is_empty() && !phone.dir.path().join("files").join(&pool.id).exists());
    assert_eq!(c.anchor(), Err(Unavailable));
    assert_eq!(phone.memory.records.lock().unwrap().len(), 1);
    phone.engine.set_files_enabled("test".into(), true).unwrap();
    until(|| open().is_ok_and(|c| c.about().is_ok()));
    phone.engine.leave("test".into(), base.clone(), true, false).unwrap();
    assert!(phone.memory.records.lock().unwrap().is_empty());
    assert!(!phone.dir.path().join("files").join(&pool.id).exists());
}

#[test]
fn files_app_lists_and_fetches_a_large_file() {
    let data = noise((9 << 20) + 123);
    let (mac, phone, bodies) = phone_and_files(&[("large.bin", &data)]);
    assert!(bodies[0].is_chunked());
    assert_eq!(bodies[0].len(), data.len() as u64);
    assert!(bodies[0].blob_size() < data.len() as u64);

    let base = text(phone.dir.path());
    phone.engine.set_files_enabled("test".into(), true).unwrap();
    let pool = files_pools(base.clone()).unwrap().pop().unwrap();
    let open = || Catalog::open(base.clone(), pool.id.clone(), Box::new(phone.memory.clone()));
    let q = phone.start();
    let stat = q.stat("large.bin".into()).unwrap();
    assert_eq!((stat.size, stat.version.as_deref()), (data.len() as u64, Some(bodies[0].plain.as_slice())));
    until(|| open().is_ok_and(|c| c.about().is_ok() && !c.children("root".into(), None, 100).unwrap().items.is_empty()));
    phone.stop();

    let c = Arc::new(open().unwrap());
    let item = c.children("root".into(), None, 100).unwrap().items.pop().unwrap();
    assert_eq!((&*item.name, item.size, item.folder), ("large.bin", data.len() as u64, false));
    assert_ne!(item.size, bodies[0].blob_size());
    assert_eq!(item.content, bodies[0].plain);
    assert_eq!(c.item(item.id.clone()).unwrap(), item);

    let light = phone.light().unwrap();
    let (out, t) = (phone.dir.path().join("out"), transfer());
    light.fetch(c.clone(), item.id.clone(), text(&out), t.clone()).unwrap();
    assert_eq!((t.progress().bytes, t.progress().total), (data.len() as u64, data.len() as u64));
    assert!(fs::read(&out).unwrap() == data);
    light.close().unwrap();
    drop(mac);
}

#[test]
fn offload_setting_applies_at_once_and_lasts() {
    let app = App::new();
    app.create();
    let p = app.start();
    assert!(!p.status().unwrap().offload);
    p.set_offload(true).unwrap();
    assert!(p.status().unwrap().offload);
    app.stop();
    let p = app.start();
    assert!(p.status().unwrap().offload);
    p.set_offload(false).unwrap();
    assert!(!p.status().unwrap().offload);
}
