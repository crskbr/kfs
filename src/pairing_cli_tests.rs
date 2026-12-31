// SPDX-License-Identifier: MPL-2.0
use super::*;
use std::{
    collections::HashMap,
    os::unix::fs::MetadataExt,
    sync::{Arc, Mutex},
};
use data_encoding::HEXLOWER;
use iroh::{EndpointAddr, SecretKey};
use puddle::{
    cli::{
        config::Ticket,
        members::Log,
    },
    pair::Admin,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("puddle-pair-test-{label}-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path { &self.0 }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fast_timing() -> Timing {
    Timing {
        request_wait: Duration::from_secs(60),
        poll_wait: Duration::from_millis(250),
        attempt_wait: Duration::from_secs(4),
        offer_wait: Duration::from_secs(4),
        idle_sleep: Duration::from_millis(5),
        retry_base: Duration::from_millis(5),
        retry_max: Duration::from_millis(20),
        retry_attempts: 4,
    }
}

struct FakeBox {
    opener: String,
    opened: u64,
    expires: u64,
    messages: Vec<RawMessage>,
}

#[derive(Default)]
struct FakeHubState {
    boxes: HashMap<[u8; 16], FakeBox>,
    closed: Vec<[u8; 16]>,
    opened_ids: Vec<[u8; 16]>,
    all_posts: Vec<Vec<u8>>,
    posted_ids: BTreeSet<[u8; 16]>,
    poll_waits: Vec<Duration>,
    // Fault queues (popped from front per operation):
    open_faults: VecDeque<MailboxError>,
    list_faults: VecDeque<MailboxError>,
    post_faults: VecDeque<MailboxError>,
    msg_faults: VecDeque<MailboxError>,
    // Permanent error returned for every call when set:
    permanent_fault: Option<MailboxError>,
    // Reverse message rows returned by messages() to simulate reordering:
    reverse_rows: bool,
    stall_messages: bool,
    // Drop next posted message matching kind (1..=5):
    drop_kinds: VecDeque<u8>,
    // Duplicate next posted message matching kind under a new seq:
    duplicate_kinds: VecDeque<u8>,
}

#[derive(Clone)]
struct FakeMailbox {
    machine: String,
    state: Arc<Mutex<FakeHubState>>,
}

impl FakeMailbox {
    fn pair() -> (Self, Self, Arc<Mutex<FakeHubState>>) {
        let state = Arc::new(Mutex::new(FakeHubState::default()));
        (
            Self { machine: "new-machine".into(), state: state.clone() },
            Self { machine: "approver-machine".into(), state: state.clone() },
            state,
        )
    }

    fn inject_raw(&self, id: [u8; 16], side: &str, machine: &str, bytes: Vec<u8>) {
        let mut st = self.state.lock().unwrap();
        let b = st.boxes.get_mut(&id).expect("box exists");
        let seq = b.messages.len() as u64 + 1;
        b.messages.push((seq, side.into(), machine.into(), bytes));
    }
}

impl MailboxApi for FakeMailbox {
    fn machine_id(&self) -> &str { &self.machine }

    async fn open(&self, id: [u8; 16]) -> MailboxResult<()> {
        let mut st = self.state.lock().unwrap();
        if let Some(err) = &st.permanent_fault { return Err(err.clone()); }
        if let Some(err) = st.open_faults.pop_front() { return Err(err); }
        let now = node::now_ms();
        st.opened_ids.push(id);
        st.boxes.insert(id, FakeBox {
            opener: self.machine.clone(),
            opened: now,
            expires: now + 86_400_000,
            messages: Vec::new(),
        });
        Ok(())
    }

    async fn list(&self) -> MailboxResult<Vec<OpenRequest>> {
        let mut st = self.state.lock().unwrap();
        if let Some(err) = &st.permanent_fault { return Err(err.clone()); }
        if let Some(err) = st.list_faults.pop_front() { return Err(err); }
        Ok(st.boxes.iter().map(|(id, b)| OpenRequest {
            request_id: HEXLOWER.encode(id),
            opened: b.opened,
            expires: b.expires,
            version: "2".into(),
        }).collect())
    }

    async fn post(&self, id: [u8; 16], bytes: &[u8]) -> MailboxResult<u64> {
        let mut st = self.state.lock().unwrap();
        if let Some(err) = &st.permanent_fault { return Err(err.clone()); }
        if let Some(err) = st.post_faults.pop_front() { return Err(err); }
        st.all_posts.push(bytes.to_vec());
        st.posted_ids.insert(id);
        if let Some(&k) = bytes.first() && st.drop_kinds.front() == Some(&k) {
            st.drop_kinds.pop_front();
            let b = st.boxes.get(&id).ok_or(MailboxError::Missing)?;
            return Ok(b.messages.len() as u64 + 1);
        }
        let dup = bytes.first().is_some_and(|k| st.duplicate_kinds.front() == Some(k));
        if dup { st.duplicate_kinds.pop_front(); }
        let b = st.boxes.get_mut(&id).ok_or(MailboxError::Missing)?;
        let side = if self.machine == b.opener { "new" } else { "approver" };
        let seq = b.messages.len() as u64 + 1;
        b.messages.push((seq, side.into(), self.machine.clone(), bytes.to_vec()));
        if dup {
            let seq2 = b.messages.len() as u64 + 1;
            b.messages.push((seq2, side.into(), self.machine.clone(), bytes.to_vec()));
        }
        Ok(seq)
    }

    async fn messages(&self, id: [u8; 16], after: u64, wait: Duration) -> MailboxResult<Vec<RawMessage>> {
        if self.state.lock().unwrap().stall_messages {
            std::future::pending::<()>().await;
        }
        let mut st = self.state.lock().unwrap();
        st.poll_waits.push(wait);
        if let Some(err) = &st.permanent_fault { return Err(err.clone()); }
        if let Some(err) = st.msg_faults.pop_front() { return Err(err); }
        let reverse = st.reverse_rows;
        let b = st.boxes.get(&id).ok_or(MailboxError::Missing)?;
        let mut rows: Vec<RawMessage> = b.messages.iter().filter(|m| m.0 > after).cloned().collect();
        if reverse { rows.reverse(); }
        Ok(rows)
    }

    async fn close(&self, id: [u8; 16]) -> MailboxResult<()> {
        let mut st = self.state.lock().unwrap();
        st.closed.push(id);
        st.boxes.remove(&id);
        Ok(())
    }
}

fn make_pool(name: &str) -> (SecretKey, Pool) {
    let pool_key = SecretKey::generate();
    let admin_key = SecretKey::generate();
    let pool = Pool {
        id: pool_key.public(),
        name: name.into(),
        admins: vec![Admin { addr: EndpointAddr::from(admin_key.public()), permission: [7u8; 32] }],
    };
    (pool_key, pool)
}

fn make_storage_ticket(name: &str) -> (SecretKey, String) {
    let pool_key = SecretKey::generate();
    let admin_key = SecretKey::generate();
    let ticket = Ticket {
        pool: pool_key.public(),
        name: name.into(),
        invite: Some(puddle::cli::config::Invite {
            seed: rand::random(),
            role: Role::Storage,
            expires: node::now_ms() + 600_000,
        }),
        peers: vec![EndpointAddr::from(admin_key.public())],
    };
    (pool_key, ticket.encode())
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o777
}

#[tokio::test]
async fn removed_link_stops_live_pairing_before_counters_return() {
    let dir = TempDir::new("live-unlink");
    let base = dir.path().to_owned();
    write_durable(&base.join("service.json"),
        br#"{"url":"http://127.0.0.1:9","machine_id":"machine","token":"old"}"#).unwrap();
    let (new_mail, _app_mail, _hub) = FakeMailbox::pair();
    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let task_base = base.clone();
    let task = tokio::spawn(async move {
        let _lock = lock_pairing(&task_base).unwrap();
        new_device_with(&task_base, &new_mail, "phone".into(), false, fast_timing(), stop_rx,
            |_| {}, |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() })).await
    });
    code_rx.changed().await.unwrap();
    service::unlink(&base).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), task).await;
    assert!(result.is_ok(), "pairing kept running after unlink");
    let err = result.unwrap().unwrap().unwrap_err();
    assert!(format!("{err:#}").contains("service link"), "{err:#}");
    assert!(!base.join(COUNT_FILE).exists());
}

#[tokio::test]
async fn replaced_link_stops_live_pairing_before_counters_return() {
    let dir = TempDir::new("live-relink");
    let base = dir.path().to_owned();
    write_durable(&base.join("service.json"),
        br#"{"url":"http://127.0.0.1:9","machine_id":"machine","token":"old"}"#).unwrap();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let task_base = base.clone();
    let task = tokio::spawn(async move {
        new_device_with(&task_base, &new_mail, "phone".into(), false, fast_timing(), stop_rx,
            |_| {}, |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() })).await
    });
    code_rx.changed().await.unwrap();
    service::unlink(&base).unwrap();
    write_durable(&base.join("service.json"),
        br#"{"url":"http://127.0.0.1:9","machine_id":"machine","token":"new"}"#).unwrap();
    let id = hub.lock().unwrap().opened_ids[0];
    let wrong = Code::parse("000000").unwrap();
    let (_, mut begin) = Approver::begin(Flow::Personal, id, &wrong, 0).unwrap();
    app_mail.post(id, &begin.take_bytes(250).unwrap()).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), task).await;
    assert!(result.is_ok(), "pairing kept running after relink");
    let err = result.unwrap().unwrap().unwrap_err();
    assert!(format!("{err:#}").contains("service link"), "{err:#}");
    assert!(!base.join(COUNT_FILE).exists());
}

#[tokio::test]
async fn ended_link_stops_live_pairing_cleanly() {
    // Part 1: service.json is marked ended (e.g. after a 401 on the reporter) while idle.
    let dir = TempDir::new("live-ended");
    let base = dir.path().to_owned();
    write_durable(&base.join("service.json"),
        br#"{"url":"http://127.0.0.1:9","machine_id":"machine","token":"old"}"#).unwrap();
    let (new_mail, _app_mail, _hub) = FakeMailbox::pair();
    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let task_base = base.clone();
    let task = tokio::spawn(async move {
        let _lock = lock_pairing(&task_base).unwrap();
        new_device_with(&task_base, &new_mail, "phone".into(), false, fast_timing(), stop_rx,
            |_| {}, |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() })).await
    });
    code_rx.changed().await.unwrap();
    assert!(base.join(COUNT_FILE).is_file());
    write_durable(&base.join("service.json"),
        br#"{"url":"http://127.0.0.1:9","machine_id":"machine","ended":true}"#).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), task).await;
    assert!(result.is_ok(), "pairing kept running after link ended");
    let err = result.unwrap().unwrap().unwrap_err();
    assert!(format!("{err:#}").contains("service link"), "{err:#}");
    assert!(base.join(COUNT_FILE).is_file(), "ending a link must not reset live counters");

    // Part 2: the mailbox itself answers 401 (Unauthorized) while waiting.
    let dir2 = TempDir::new("live-401");
    let base2 = dir2.path().to_owned();
    write_durable(&base2.join("service.json"),
        br#"{"url":"http://127.0.0.1:9","machine_id":"machine","token":"old"}"#).unwrap();
    let (new_mail2, _app_mail2, hub2) = FakeMailbox::pair();
    let (code_tx2, mut code_rx2) = watch::channel(String::new());
    let (_stop_tx2, stop_rx2) = watch::channel(false);
    let task_base2 = base2.clone();
    let task2 = tokio::spawn(async move {
        let _lock = lock_pairing(&task_base2).unwrap();
        new_device_with(&task_base2, &new_mail2, "phone".into(), false, fast_timing(), stop_rx2,
            |_| {}, |_, code| { let _ = code_tx2.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() })).await
    });
    code_rx2.changed().await.unwrap();
    hub2.lock().unwrap().permanent_fault = Some(MailboxError::Unauthorized);
    let result2 = tokio::time::timeout(Duration::from_secs(2), task2).await;
    assert!(result2.is_ok(), "pairing kept running after 401");
    let err2 = result2.unwrap().unwrap().unwrap_err();
    assert!(matches!(err2.downcast_ref::<PairingError>(), Some(PairingError::Mailbox(MailboxError::Unauthorized))), "{err2:#}");
    assert!(base2.join(COUNT_FILE).is_file(), "401 must not reset live counters");
}

fn fake_join_success(home: &Path, cfg: &Config) -> Result<Role> {
    let log = Log::new(cfg.pool);
    let final_home = if home.parent().and_then(Path::file_name).is_some_and(|n| n == "pairing") {
        let base = home.parent().unwrap().parent().unwrap();
        layout::new_home(base, &cfg.name, None)?
    } else { home.to_owned() };
    cfg.init(&final_home, &log)?;
    Ok(Role::Editor)
}

#[tokio::test]
async fn stalled_mailbox_poll_stops_at_the_local_deadline() {
    let (mail, _, hub) = FakeMailbox::pair();
    let id = [9; 16];
    mail.open(id).await.unwrap();
    hub.lock().unwrap().stall_messages = true;
    let start = Instant::now();
    let err = Inbox::default().next_message(&mail, id, "approver",
        Duration::from_millis(35), fast_timing(), None, None).await.unwrap_err();
    assert!(matches!(err, PairingError::Timeout), "{err:#}");
    assert!(start.elapsed() < Duration::from_millis(300));
}

#[test]
fn one_saved_admin_among_offered_admins_is_enough() {
    let dir = TempDir::new("offered-admin");
    let (base, pool) = (dir.path(), SecretKey::generate().public());
    let saved = SecretKey::generate().public();
    domains::run(base, domains::Action::Trust {
        domain: "work.example.org".into(), pool_id: pool, admin_id: saved,
    }).unwrap();
    let other = SecretKey::generate().public();
    check_offered_name(base, "work.example.org", pool, &[other, saved]).unwrap();
    assert!(check_offered_name(base, "work.example.org", pool, &[other]).is_err());
}

#[test]
fn saved_domain_keeps_only_its_admin_peer() {
    let dir = TempDir::new("domain-peer-filter");
    let base = dir.path();
    let (_, mut pool) = make_pool("work.example.org");
    let saved = pool.admins[0].addr.id;
    let rogue = SecretKey::generate().public();
    pool.admins.insert(0, Admin { addr: EndpointAddr::from(rogue), permission: [9; 32] });
    domains::run(base, domains::Action::Trust {
        domain: pool.name.clone(), pool_id: pool.id, admin_id: saved,
    }).unwrap();
    let offer = PersonalOffer { user: SecretKey::generate().public(), pools: vec![pool] };
    let (accepted, refusals, _) = plan_personal_offer(base, &offer, "phone").unwrap();
    assert!(refusals.is_empty());
    assert_eq!(accepted[0].1.peers.len(), 1);
    assert_eq!(accepted[0].1.peers[0].id, saved);
}

#[test]
fn joined_pool_and_taken_name_are_refused_before_device_planning() {
    let dir = TempDir::new("joined-offer");
    let base = dir.path();
    let (_, joined) = make_pool("family");
    let local = Config::new(joined.id, joined.name.clone(), "old".into());
    local.init(base, &Log::new(local.pool)).unwrap();
    for pool in [joined, make_pool("family").1] {
        let offer = PersonalOffer { user: SecretKey::generate().public(), pools: vec![pool] };
        let (accepted, refused, _) = plan_personal_offer(base, &offer, "phone").unwrap();
        assert!(accepted.is_empty());
        assert_eq!(refused.len(), 1);
    }
}

#[tokio::test]
async fn offline_cancel_removes_damaged_staging_and_counters() {
    let dir = TempDir::new("cancel-stage");
    let base = dir.path();
    let stage = stage_home(base, SecretKey::generate().public()).unwrap();
    private_dir(&stage).unwrap();
    write_durable(&stage.join(KEY_FILE), b"damaged").unwrap();
    write_durable(&stage.join(PENDING_FILE), b"damaged").unwrap();
    write_durable(&base.join(COUNT_FILE), b"damaged").unwrap();
    cancel(base).await.unwrap();
    assert!(!stage.exists() && !base.join("pairing").exists());
    assert!(!base.join(COUNT_FILE).exists());
}

#[tokio::test]
async fn cancel_warns_and_removes_only_unfinished_admitted_homes() {
    for nested in [false, true] {
        let dir = TempDir::new("cancel-admitted");
        let base = dir.path();
        let key = SecretKey::generate();
        let cfg = Config::new(key.public(), "family".into(), "phone".into());
        let (log, _) = Log::create(&key, cfg.as_device(), 1).unwrap();
        let stage = stage_home(base, cfg.pool).unwrap();
        private_dir(&stage).unwrap();
        write_durable(&stage.join(PENDING_FILE), &serde_json::to_vec(&(&cfg, Vec::<Enrollment>::new())).unwrap()).unwrap();
        let home = if nested { base.join("pools/family") } else { base.to_owned() };
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join("members.bin"), log.encode()).unwrap();
        fs::write(home.join("pool.lock"), b"").unwrap();
        cancel(base).await.unwrap();
        assert!(!home.join("members.bin").exists());
        assert!(!stage.exists());
    }
    for blocker in ["config.json", "notes.txt"] {
        let dir = TempDir::new("cancel-keeps-home");
        let base = dir.path();
        let key = SecretKey::generate();
        let cfg = Config::new(key.public(), "family".into(), "phone".into());
        let (log, _) = Log::create(&key, cfg.as_device(), 1).unwrap();
        let stage = stage_home(base, cfg.pool).unwrap();
        private_dir(&stage).unwrap();
        write_durable(&stage.join(PENDING_FILE), &serde_json::to_vec(&(&cfg, Vec::<Enrollment>::new())).unwrap()).unwrap();
        let home = base.join("pools/family");
        fs::create_dir_all(&home).unwrap();
        fs::write(home.join("members.bin"), log.encode()).unwrap();
        fs::write(home.join(blocker), b"keep").unwrap();
        cancel(base).await.unwrap();
        assert!(home.join("members.bin").exists(), "{blocker}");
        assert_eq!(fs::read(home.join(blocker)).unwrap(), b"keep", "{blocker}");
    }
}

#[tokio::test]
async fn cancel_base_partial_keeps_link_and_identity() {
    let dir = TempDir::new("cancel-linked-base");
    let base = dir.path();
    let key = SecretKey::generate();
    let cfg = Config::new(key.public(), "family".into(), "phone".into());
    let (log, _) = Log::create(&key, cfg.as_device(), 1).unwrap();
    let stage = stage_home(base, cfg.pool).unwrap();
    private_dir(&stage).unwrap();
    write_durable(&stage.join(PENDING_FILE), &serde_json::to_vec(&(&cfg, Vec::<Enrollment>::new())).unwrap()).unwrap();
    fs::write(base.join("members.bin"), log.encode()).unwrap();
    fs::write(base.join("service.json"), b"link").unwrap();
    fs::write(base.join("identity.bin"), b"identity").unwrap();
    cancel(base).await.unwrap();
    assert!(!base.join("members.bin").exists());
    assert_eq!(fs::read(base.join("service.json")).unwrap(), b"link");
    assert_eq!(fs::read(base.join("identity.bin")).unwrap(), b"identity");
}

#[tokio::test]
async fn cancel_continues_after_a_half_home_read_error() {
    let dir = TempDir::new("cancel-error");
    let base = dir.path();
    let cfg = Config::new(SecretKey::generate().public(), "bad".into(), "phone".into());
    let bad = stage_home(base, cfg.pool).unwrap();
    private_dir(&bad).unwrap();
    write_durable(&bad.join(PENDING_FILE), &serde_json::to_vec(&(&cfg, Vec::<Enrollment>::new())).unwrap()).unwrap();
    let blocked = base.join("members.bin");
    fs::create_dir(&blocked).unwrap();
    let good = loop {
        let path = stage_home(base, SecretKey::generate().public()).unwrap();
        if path > bad { break path; }
    };
    private_dir(&good).unwrap();
    write_durable(&good.join(KEY_FILE), b"keys").unwrap();
    assert!(cancel(base).await.is_err());
    assert!(!good.exists());
}

#[tokio::test]
async fn unrelated_pairing_folder_files_are_ignored() {
    let dir = TempDir::new("pairing-dotfile");
    let base = dir.path();
    private_dir(&base.join("pairing")).unwrap();
    fs::write(base.join("pairing/.DS_Store"), b"keep").unwrap();
    assert!(pending_pairings(base).is_empty());
    cancel(base).await.unwrap();
    assert_eq!(fs::read(base.join("pairing/.DS_Store")).unwrap(), b"keep");
}

#[tokio::test]
async fn cancel_removes_keys_left_by_an_interrupted_write() {
    let dir = TempDir::new("cancel-tmp");
    let base = dir.path();
    for files in [vec![".puddle-1.tmp"], vec![".puddle-1.tmp", KEY_FILE, PENDING_FILE]] {
        let stage = stage_home(base, SecretKey::generate().public()).unwrap();
        private_dir(&stage).unwrap();
        for file in files { fs::write(stage.join(file), b"keys").unwrap(); }
    }
    cancel(base).await.unwrap();
    assert!(!base.join("pairing").exists());
}

#[test]
fn publishing_finishes_after_a_crash_at_any_step() {
    // Each case is what a crash can leave in the pool home before config.json is in place.
    for case in ["nothing", "directory", "lock", "unfinished log", "log", "older log", "unfinished config"] {
        let dir = TempDir::new("publish-crash");
        let base = dir.path();
        // Another pool holds the base, so this one goes under pools/.
        let other = Config::new(SecretKey::generate().public(), "other".into(), "new".into());
        other.init(base, &Log::new(other.pool)).unwrap();
        let (key, pool) = make_pool("family");
        let cfg = Config::new(pool.id, "family".into(), "new".into());
        let admin = Config::new(pool.id, "family".into(), "admin".into());
        let (log, _) = Log::create(&key, admin.as_device(), 1).unwrap();
        let home = base.join("pools/family");
        if case != "nothing" { fs::create_dir_all(&home).unwrap(); }
        if !matches!(case, "nothing" | "directory") { fs::write(home.join("pool.lock"), b"").unwrap(); }
        if case.starts_with("unfinished") { fs::write(home.join(".puddle-1.tmp"), b"keys").unwrap(); }
        if matches!(case, "log" | "unfinished config") { fs::write(home.join("members.bin"), log.encode()).unwrap(); }
        if case == "older log" {
            fs::write(home.join("members.bin"), Log::new(cfg.pool).encode()).unwrap();
        }
        publish_home(base, &cfg, &log).unwrap_or_else(|e| panic!("{case}: {e:#}"));
        assert_eq!(Config::load(&home).unwrap().as_device(), cfg.as_device(), "{case}");
        assert!(!home.join(".puddle-1.tmp").exists(), "{case}");
    }
}

#[test]
fn half_made_base_home_is_reused_only_by_its_pool() {
    let dir = TempDir::new("base-recovery");
    let base = dir.path();
    let pool_key = SecretKey::generate();
    let first = Config::new(pool_key.public(), "first".into(), "phone".into());
    let (log, _) = Log::create(&pool_key, first.as_device(), 1).unwrap();
    fs::write(base.join("members.bin"), log.encode()).unwrap();
    assert_eq!(final_pair_home(base, &first).unwrap(), base);
    let other = Config::new(SecretKey::generate().public(), "other".into(), "phone".into());
    assert_eq!(final_pair_home(base, &other).unwrap(), base.join("pools/other"));
}

#[test]
fn private_pairing_dirs_tighten_permissions_and_refuse_parent_symlinks() {
    let dir = TempDir::new("private-dirs");
    let base = dir.path();
    let root = base.join("pairing");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    let stage = root.join("stage");
    private_dir(&stage).unwrap();
    assert_eq!(mode_of(&root), 0o700);
    fs::remove_dir(&stage).unwrap();
    fs::remove_dir(&root).unwrap();
    std::os::unix::fs::symlink(base, &root).unwrap();
    assert!(private_dir(&stage).is_err());
}

#[test]
fn symlinked_base_keeps_its_chosen_mode() {
    let dir = TempDir::new("linked-base");
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
    let base = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &base).unwrap();
    let stage = stage_home(&base, SecretKey::generate().public()).unwrap();
    private_dir(&stage).unwrap();
    assert_eq!(mode_of(&real), 0o755);
    assert_eq!(mode_of(&real.join("pairing")), 0o700);
}

#[test]
fn existing_pool_lock_keeps_its_owner_chosen_mode() {
    let dir = TempDir::new("lock-mode");
    let path = dir.path().join("pool.lock");
    fs::write(&path, b"").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let lock = puddle::cli::leave::try_lock(dir.path()).unwrap().unwrap();
    assert_eq!(mode_of(&path), 0o644);
    drop(lock);
}

#[test]
fn missing_stage_still_cleans_empty_root_and_pool_lock_is_private() {
    let dir = TempDir::new("empty-root");
    let base = dir.path();
    fs::create_dir(base.join("pairing")).unwrap();
    let stage = stage_home(base, SecretKey::generate().public()).unwrap();
    clear_stage(&stage).unwrap();
    assert!(!base.join("pairing").exists());
    let cfg = Config::new(SecretKey::generate().public(), "family".into(), "phone".into());
    cfg.init(base, &Log::new(cfg.pool)).unwrap();
    assert_eq!(mode_of(&base.join("pool.lock")), 0o600);
}

#[tokio::test]
async fn keys_only_pairing_explains_how_to_resume_or_cancel() {
    let dir = TempDir::new("keys-only");
    let base = dir.path();
    let cfg = Config::new(SecretKey::generate().public(), "family".into(), "phone".into());
    let stage = stage_home(base, cfg.pool).unwrap();
    private_dir(&stage).unwrap();
    write_durable(&stage.join(KEY_FILE), &serde_json::to_vec(&cfg).unwrap()).unwrap();
    assert!(pending_pairings(base)[0].contains("up --code"));
    let err = retry_pending_with(base, |_, _, _| Box::pin(async { Ok(Role::Editor) })).await.unwrap_err();
    assert!(format!("{err:#}").contains("up --code"));
}

#[test]
fn publishing_leaves_another_pools_files_alone() {
    let dir = TempDir::new("publish-other");
    let base = dir.path();
    let other = Config::new(SecretKey::generate().public(), "other".into(), "new".into());
    other.init(base, &Log::new(other.pool)).unwrap();
    let cfg = Config::new(SecretKey::generate().public(), "family".into(), "new".into());
    let home = base.join("pools/family");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("note.txt"), b"mine").unwrap();
    assert!(publish_home(base, &cfg, &Log::new(cfg.pool)).is_err());
    assert_eq!(fs::read(home.join("note.txt")).unwrap(), b"mine");
}

#[test]
fn joined_name_collision_leaves_staged_keys_outside_pool_home() {
    let dir = TempDir::new("stage-name-collision");
    let base = dir.path();
    let old = Config::new(SecretKey::generate().public(), "same".into(), "old".into());
    old.init(base, &Log::new(old.pool)).unwrap();
    let fresh = Config::new(SecretKey::generate().public(), "same".into(), "new".into());
    let stage = stage_home(base, fresh.pool).unwrap();
    private_dir(&stage).unwrap();
    write_durable(&stage.join(KEY_FILE), &serde_json::to_vec(&fresh).unwrap()).unwrap();
    let err = final_pair_home(base, &fresh).unwrap_err();
    assert!(err.to_string().contains("different pool"), "{err:#}");
    assert!(stage.join(KEY_FILE).exists());
    assert_eq!(fs::read(base.join("config.json")).is_ok(), true);
}

#[tokio::test]
async fn damaged_pending_entry_does_not_block_another_pool() {
    let dir = TempDir::new("pending-damage");
    let base = dir.path();
    let good = Config::new(SecretKey::generate().public(), "good".into(), "new".into());
    let bad = SecretKey::generate().public();
    for pool in [good.pool, bad] { private_dir(&stage_home(base, pool).unwrap()).unwrap(); }
    let good_stage = stage_home(base, good.pool).unwrap();
    write_durable(&good_stage.join(PENDING_FILE), &serde_json::to_vec(&(&good, Vec::<Enrollment>::new())).unwrap()).unwrap();
    let bad_stage = stage_home(base, bad).unwrap();
    write_durable(&bad_stage.join(PENDING_FILE), b"{bad").unwrap();
    let result = retry_pending_with(base, |home, cfg, _| {
        let role = fake_join_success(home, &cfg);
        Box::pin(async move { role })
    }).await;
    assert!(result.is_err());
    assert!(base.join("config.json").exists());
    assert!(bad_stage.join(PENDING_FILE).exists());
}

#[tokio::test]
async fn symlink_loop_entry_is_reported_without_blocking_other_stages() {
    let dir = TempDir::new("bad-stage");
    let base = dir.path();
    private_dir(&base.join("pairing")).unwrap();
    let bad = base.join("pairing").join("a".repeat(64));
    std::os::unix::fs::symlink(&bad, &bad).unwrap();
    let cfg = Config::new(SecretKey::generate().public(), "good".into(), "phone".into());
    let good = stage_home(base, cfg.pool).unwrap();
    private_dir(&good).unwrap();
    write_durable(&good.join(PENDING_FILE), &serde_json::to_vec(&(&cfg, Vec::<Enrollment>::new())).unwrap()).unwrap();
    assert!(pending_pairings(base).iter().any(|name| name.contains(&"a".repeat(64))));
    let _ = retry_pending_with(base, |home, cfg, _| {
        let role = fake_join_success(home, &cfg);
        Box::pin(async move { role })
    }).await;
    assert!(base.join("config.json").exists());
    assert!(cancel(base).await.is_err());
    assert!(!good.exists());
}

#[tokio::test]
async fn removed_joined_device_clears_matching_staging() {
    let dir = TempDir::new("removed-joined");
    let base = dir.path();
    let cfg = Config::new(SecretKey::generate().public(), "family".into(), "phone".into());
    cfg.init(base, &Log::new(cfg.pool)).unwrap();
    let stage = stage_home(base, cfg.pool).unwrap();
    private_dir(&stage).unwrap();
    write_durable(&stage.join(KEY_FILE), &serde_json::to_vec(&cfg).unwrap()).unwrap();
    let err = enroll_and_publish(base, &stage, cfg, vec![], RelayMode::Disabled,
        node::Discovery::default()).await.unwrap_err();
    assert!(format!("{err:#}").contains("no longer has a role"));
    assert!(!stage.exists());
}

fn assert_no_secrets_in_mailbox(state: &Arc<Mutex<FakeHubState>>, needles: &[&[u8]]) {
    let st = state.lock().unwrap();
    for msg in &st.all_posts {
        for needle in needles {
            assert!(!needle.is_empty());
            assert!(!msg.windows(needle.len()).any(|w| w == *needle),
                "secret leaked in mailbox message");
        }
    }
}

#[test]
fn pairing_lock_is_0600_and_does_not_block_service_or_allow_duplicates() {
    let dir = TempDir::new("lock");
    let base = dir.path();
    let svc_path = base.join("service.json");
    write_durable(&svc_path, br#"{"url":"http://127.0.0.1:9","machine_id":"m1","token":"tok"}"#).unwrap();

    let lock = lock_pairing(base).unwrap();
    assert_eq!(mode_of(&base.join(LOCK_FILE)), 0o600);
    // A second lock fails immediately without deadlocking.
    assert!(lock_pairing(base).is_err());
    // service::load, service::status, and service::unlink all take the home dir flock
    // and must return immediately while pairing.lock is held.
    assert!(service::load(base).unwrap().is_some());
    assert!(service::status(base).unwrap().linked);
    assert!(service::unlink(base).unwrap());
    assert!(!service::status(base).unwrap().linked);
    drop(lock);
    // Releasing the lock lets a new pairing lock succeed.
    let _lock2 = lock_pairing(base).unwrap();
}

#[tokio::test]
async fn honest_personal_flow_single_and_multi_pool_with_0600_cleanup_and_no_leaks() {
    let dir = TempDir::new("personal");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let identity = Identity::generate("Chris").unwrap();
    let (pk1, pool1) = make_pool("alpha");
    let (pk2, pool2) = make_pool("beta");
    let pools = vec![pool1.clone(), pool2.clone()];
    let timing = fast_timing();

    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let keys_modes = Arc::new(Mutex::new(Vec::<(PathBuf, u32)>::new()));
    let keys_modes_cb = keys_modes.clone();
    let stages = [pool1.id, pool2.id].map(|id| stage_home(&base, id).unwrap());
    let first_pool = pool1.id;

    let base_new = base.clone();
    let new_task = tokio::spawn(async move {
        new_device_with(
            &base_new,
            &new_mail,
            "laptop".into(),
            false,
            timing,
            stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            move |home, cfg, proofs| {
                assert_eq!(proofs.len(), 1);
                if cfg.pool == first_pool {
                    for stage in &stages {
                        assert!(stage.join(PENDING_FILE).is_file(), "all pools must be pending before first enrollment");
                    }
                }
                let kp = home.join(KEY_FILE);
                assert!(kp.is_file(), "pair-keys.json must exist before enroll");
                keys_modes_cb.lock().unwrap().push((kp.clone(), mode_of(&kp)));
                let res = fake_join_success(home, &cfg);
                Box::pin(async move { res })
            },
        ).await
    });

    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let matched = match_open_requests(&app_mail, Flow::Personal, &code, timing).await.unwrap();
    assert_eq!(matched.hello.name, "laptop");
    complete_personal_approval_with(&app_mail, matched, &identity, pools, timing).await.unwrap();
    new_task.await.unwrap().unwrap();

    // First pool goes into base (per layout::new_home), second into base/pools/beta.
    assert!(base.join("config.json").is_file());
    assert!(base.join("pools/beta/config.json").is_file());
    assert!(!base.join(KEY_FILE).exists());
    assert!(!base.join("pools/beta").join(KEY_FILE).exists());
    assert!(!base.join(COUNT_FILE).exists());
    assert_eq!(hub.lock().unwrap().closed.len(), 1);
    let modes = keys_modes.lock().unwrap();
    assert_eq!(modes.len(), 2);
    for (_, mode) in modes.iter() { assert_eq!(*mode, 0o600); }
    assert_no_secrets_in_mailbox(&hub, &[
        code.as_bytes(),
        pk1.public().as_bytes(),
        pk2.public().as_bytes(),
        identity.id().as_bytes(),
    ]);
}

#[tokio::test]
async fn honest_storage_flow_multi_pool_and_no_leaks() {
    let dir = TempDir::new("storage");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let (pk1, t1) = make_storage_ticket("vault-a");
    let (pk2, t2) = make_storage_ticket("vault-b");
    let timing = fast_timing();

    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_new = base.clone();
    let new_task = tokio::spawn(async move {
        new_device_with(
            &base_new, &new_mail, "box".into(), true, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!("storage does not call enroll") }),
        ).await
    });

    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let matched = match_open_requests(&app_mail, Flow::Storage, &code, timing).await.unwrap();
    send_storage_offer_with(&app_mail, matched, &[t1.as_str(), t2.as_str()], timing).await.unwrap();
    new_task.await.unwrap().unwrap();

    assert!(base.join("config.json").is_file());
    assert!(base.join("pools/vault-b/config.json").is_file());
    assert!(!base.join(COUNT_FILE).exists());
    assert_eq!(hub.lock().unwrap().closed.len(), 1);
    assert_no_secrets_in_mailbox(&hub, &[
        code.as_bytes(),
        t1.as_bytes(),
        t2.as_bytes(),
        pk1.public().as_bytes(),
        pk2.public().as_bytes(),
    ]);
}

#[tokio::test]
async fn dropped_duplicated_reordered_corrupted_wrong_side_and_single_timebase() {
    let dir = TempDir::new("adversarial");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let identity = Identity::generate("Chris").unwrap();
    let (_, pool) = make_pool("photos");
    let timing = fast_timing();

    {
        let mut st = hub.lock().unwrap();
        st.reverse_rows = true;
        // Duplicate the live Begin (kind 1) under a second seq while new_device is in AwaitOffer!
        // Without is_fresh_begin, this would abort the live attempt.
        st.duplicate_kinds.push_back(1);
    }

    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_new = base.clone();
    let new_mail_task = new_mail.clone();
    let new_task = tokio::spawn(async move {
        new_device_with(
            &base_new, &new_mail_task, "phone".into(), false, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |home, cfg, _| {
                let res = fake_join_success(home, &cfg);
                Box::pin(async move { res })
            },
        ).await
    });

    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let req_id = hub.lock().unwrap().opened_ids[0];

    // Inject corrupted Begin, wrong-side message, and own-machine echo before real attempt.
    app_mail.inject_raw(req_id, "approver", "approver-machine", vec![1, 0, 9, 9]);
    app_mail.inject_raw(req_id, "new", "approver-machine", vec![1, 1, 2, 3]);
    app_mail.inject_raw(req_id, "approver", "new-machine", vec![1, 1, 2, 3]);

    // First attempt: drop the Offer (kind 3) so new_device abandons when the next Begin arrives.
    hub.lock().unwrap().drop_kinds.push_back(3);
    let first = match_open_requests(&app_mail, Flow::Personal, &code, timing).await.unwrap();
    let dropped_offer = first.approver;
    let mut dropped_offer = dropped_offer;
    let out = dropped_offer.offer_personal(&identity, vec![pool.clone()]).unwrap();
    publish(&app_mail, first.id, out, first.start, timing, None).await.unwrap();

    // Second attempt: honest match, then pause 500ms to test single Instant time base
    // (old code created a fresh Instant::now() and would sleep an extra ~750ms+),
    // AND inject corrupted kind-4 Devices + wrong-side messages before real Devices!
    let matched = match_open_requests(&app_mail, Flow::Personal, &code, timing).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Inject forged kind-4 (Devices) and wrong-side kind-4 before real Devices arrives.
    new_mail.inject_raw(req_id, "new", "new-machine", vec![4; 80]);
    new_mail.inject_raw(req_id, "approver", "new-machine", vec![4; 80]);
    // Inject corrupted kind-3 (Offer) and kind-5 (Proofs) to new_device as well.
    app_mail.inject_raw(req_id, "approver", "approver-machine", vec![3; 80]);
    app_mail.inject_raw(req_id, "approver", "approver-machine", vec![5; 80]);

    let t_offer = Instant::now();
    complete_personal_approval_with(&app_mail, matched, &identity, vec![pool], timing).await.unwrap();
    // Single Instant timebase means offer_personal's not_before was already elapsed during the 400ms pause,
    // so the whole offer->devices->proofs finishes well within ~1.2s (not delayed by an extra 400ms+ per step).
    assert!(t_offer.elapsed() < Duration::from_secs(3), "took too long: {:?}", t_offer.elapsed());
    new_task.await.unwrap().unwrap();
    assert!(base.join("config.json").is_file());
}

#[tokio::test]
async fn transient_errors_recover_and_stop_interrupts_backoff() {
    let dir = TempDir::new("transient");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let (_, ticket) = make_storage_ticket("docs");
    let timing = fast_timing();

    {
        let mut st = hub.lock().unwrap();
        st.open_faults.push_back(MailboxError::Transient("503".into()));
        st.open_faults.push_back(MailboxError::Transient("429".into()));
        st.list_faults.push_back(MailboxError::Transient("timeout".into()));
        st.post_faults.push_back(MailboxError::Transient("502".into()));
        st.msg_faults.push_back(MailboxError::Transient("connect".into()));
        st.msg_faults.push_back(MailboxError::Transient("500".into()));
    }

    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_new = base.clone();
    let new_task = tokio::spawn(async move {
        new_device_with(
            &base_new, &new_mail, "box".into(), true, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });

    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let matched = match_open_requests(&app_mail, Flow::Storage, &code, timing).await.unwrap();
    send_storage_offer_with(&app_mail, matched, &[ticket.as_str()], timing).await.unwrap();
    new_task.await.unwrap().unwrap();
    assert!(base.join("config.json").is_file());

    // Now verify stop interrupts long retry backoff immediately and clears counters.
    let dir2 = TempDir::new("cancel-backoff");
    let (new_mail2, _, hub2) = FakeMailbox::pair();
    let slow_retry = Timing {
        retry_base: Duration::from_secs(30),
        retry_max: Duration::from_secs(60),
        retry_attempts: 5,
        ..fast_timing()
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let (opened_tx, mut opened_rx) = watch::channel(false);
    let base2 = dir2.path().to_owned();
    let hub2_clone = hub2.clone();
    let t = tokio::spawn(async move {
        new_device_with(
            &base2, &new_mail2, "box".into(), true, slow_retry, stop_rx,
            |_| { let _ = opened_tx.send(true); },
            |_, _| {},
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });
    opened_rx.changed().await.unwrap();
    hub2_clone.lock().unwrap().permanent_fault = Some(MailboxError::Transient("503".into()));
    tokio::time::sleep(Duration::from_millis(30)).await;
    let t0 = Instant::now();
    stop_tx.send(true).unwrap();
    let err = t.await.unwrap().unwrap_err();
    assert!(matches!(err.downcast_ref::<PairingError>(), Some(PairingError::Cancelled)));
    assert!(t0.elapsed() < Duration::from_secs(2), "backoff ignored stop: {:?}", t0.elapsed());
    assert!(!dir2.path().join(COUNT_FILE).exists());
    assert_eq!(hub2.lock().unwrap().closed.len(), 1);
}

#[tokio::test]
async fn permanent_service_failure_preserves_counters_and_resumes() {
    let dir = TempDir::new("perm-fail");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let timing = fast_timing();

    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_run1 = base.clone();
    let new_mail1 = new_mail.clone();
    let run1 = tokio::spawn(async move {
        new_device_with(
            &base_run1, &new_mail1, "laptop".into(), true, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });

    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    assert!(match_open_requests(&app_mail, Flow::Storage, wrong, timing).await.is_err());

    // Now make the service fail permanently with 500 (exhausts transient retries).
    hub.lock().unwrap().permanent_fault = Some(MailboxError::Transient("500 internal".into()));
    let err = run1.await.unwrap().unwrap_err();
    assert!(matches!(err.downcast_ref::<PairingError>(), Some(PairingError::Mailbox(MailboxError::Transient(_)))));
    // Request was NOT closed and pair-counters.json was preserved with 1 recorded failure!
    assert!(hub.lock().unwrap().closed.is_empty());
    let saved: SavedCounters = serde_json::from_slice(&fs::read(base.join(COUNT_FILE)).unwrap()).unwrap();
    assert_eq!(saved.state.failures(), 1);
    let req_id = saved.state.request();

    // Service fails with non-transient 401 -> still must NOT clear counters!
    hub.lock().unwrap().permanent_fault = Some(MailboxError::Unauthorized);
    let (_s_tx, s_rx) = watch::channel(false);
    let err2 = new_device_with(
        &base, &new_mail, "laptop".into(), true, timing, s_rx,
        |_| {}, |_, _| {}, |_, _, _| Box::pin(async { unreachable!() }),
    ).await.unwrap_err();
    assert!(matches!(err2.downcast_ref::<PairingError>(), Some(PairingError::Mailbox(MailboxError::Unauthorized))));
    assert!(base.join(COUNT_FILE).is_file());

    // Service recovers -> rerun resumes the SAME request ID and completes!
    hub.lock().unwrap().permanent_fault = None;
    let (_, ticket) = make_storage_ticket("recovered");
    let (code_tx2, mut code_rx2) = watch::channel(String::new());
    let (_stop_tx2, stop_rx2) = watch::channel(false);
    let base_run2 = base.clone();
    let run2 = tokio::spawn(async move {
        new_device_with(
            &base_run2, &new_mail, "laptop".into(), true, timing, stop_rx2,
            |opened| assert!(!opened, "must resume existing request"),
            |_, code| { let _ = code_tx2.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });
    code_rx2.changed().await.unwrap();
    let code2 = code_rx2.borrow().clone();
    assert_eq!(hub.lock().unwrap().opened_ids, vec![req_id]);
    let matched = match_open_requests(&app_mail, Flow::Storage, &code2, timing).await.unwrap();
    assert_eq!(matched.id, req_id);
    send_storage_offer_with(&app_mail, matched, &[ticket.as_str()], timing).await.unwrap();
    run2.await.unwrap().unwrap();
    assert!(!base.join(COUNT_FILE).exists());
}

#[tokio::test]
async fn missing_request_handles_pre_open_crash_and_service_drop() {
    let timing = fast_timing();

    // Case A: Crash between saving pair-counters.json (open: false) and mail.open().
    let dir_a = TempDir::new("pre-open");
    let base_a = dir_a.path().to_owned();
    let (new_mail_a, app_mail_a, hub_a) = FakeMailbox::pair();
    let dev = NewDevice::new(Flow::Storage, hello("box".into()), 0).unwrap();
    let pre_id = dev.counters().request();
    save_counters(&base_a, &SavedCounters {
        state: dev.counters().clone(),
        opened: node::now_ms(),
        name: "box".into(),
        open: false,
    }, None).unwrap();
    let (_, ticket) = make_storage_ticket("vault");
    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_a2 = base_a.clone();
    let task_a = tokio::spawn(async move {
        new_device_with(
            &base_a2, &new_mail_a, "box".into(), true, timing, stop_rx,
            |opened| assert!(opened, "pre-open crash must open the saved request"),
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });
    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    assert_eq!(hub_a.lock().unwrap().opened_ids, vec![pre_id]);
    let matched = match_open_requests(&app_mail_a, Flow::Storage, &code, timing).await.unwrap();
    assert_eq!(matched.id, pre_id);
    send_storage_offer_with(&app_mail_a, matched, &[ticket.as_str()], timing).await.unwrap();
    task_a.await.unwrap().unwrap();

    // Case B: Already opened (open: true) and service dropped it -> clear counters & ask user to rerun.
    let dir_b = TempDir::new("dropped-req");
    let base_b = dir_b.path().to_owned();
    let (new_mail_b, _, hub_b) = FakeMailbox::pair();
    let dev_b = NewDevice::new(Flow::Storage, hello("box".into()), 0).unwrap();
    save_counters(&base_b, &SavedCounters {
        state: dev_b.counters().clone(),
        opened: node::now_ms(),
        name: "box".into(),
        open: true,
    }, None).unwrap();
    let (_stop_tx, stop_rx) = watch::channel(false);
    let err = new_device_with(
        &base_b, &new_mail_b, "box".into(), true, timing, stop_rx,
        |_| {}, |_, _| {}, |_, _, _| Box::pin(async { unreachable!() }),
    ).await.unwrap_err();
    assert!(matches!(err.downcast_ref::<PairingError>(), Some(PairingError::RequestMissing)));
    assert!(!base_b.join(COUNT_FILE).exists(), "dropped request counters must be cleared");
    assert!(hub_b.lock().unwrap().opened_ids.is_empty(), "must never silently open a fresh request");

    // Case C: Request disappears mid-wait (404/410) -> clear counters, return RequestMissing, no reopen.
    let dir_c = TempDir::new("gone-mid-wait");
    let base_c = dir_c.path().to_owned();
    let (new_mail_c, _, hub_c) = FakeMailbox::pair();
    let (opened_tx, mut opened_rx) = watch::channel(false);
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_c2 = base_c.clone();
    let task_c = tokio::spawn(async move {
        new_device_with(
            &base_c2, &new_mail_c, "box".into(), true, timing, stop_rx,
            |_| { let _ = opened_tx.send(true); },
            |_, _| {},
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });
    opened_rx.changed().await.unwrap();
    hub_c.lock().unwrap().boxes.clear();
    let err_c = task_c.await.unwrap().unwrap_err();
    assert!(matches!(err_c.downcast_ref::<PairingError>(), Some(PairingError::RequestMissing)));
    assert!(!base_c.join(COUNT_FILE).exists());
    assert_eq!(hub_c.lock().unwrap().opened_ids.len(), 1);
}

#[tokio::test]
async fn attempt_limit_persists_across_restarts() {
    let dir = TempDir::new("limit");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let timing = Timing {
        offer_wait: Duration::from_millis(600),
        attempt_wait: Duration::from_millis(1200),
        ..fast_timing()
    };

    // Helper: send a single Begin with wrong code directly so 20 attempts finish quickly.
    let send_wrong_begin = |mail: &FakeMailbox, id: [u8; 16]| {
        let wrong = Code::parse("000000").unwrap();
        let (_, mut out) = Approver::begin(Flow::Storage, id, &wrong, 0).unwrap();
        let bytes = out.take_bytes(250).unwrap();
        let mail = mail.clone();
        async move { mail.post(id, &bytes).await.unwrap(); }
    };

    // Run 1: open request and record 12 failed attempts, then simulate service error.
    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base1 = base.clone();
    let new_mail1 = new_mail.clone();
    let run1 = tokio::spawn(async move {
        new_device_with(
            &base1, &new_mail1, "box".into(), true, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });
    code_rx.changed().await.unwrap();
    let req_id = hub.lock().unwrap().opened_ids[0];
    let current_failures = |base: &Path| -> usize {
        fs::read(base.join(COUNT_FILE)).ok()
            .and_then(|raw| serde_json::from_slice::<SavedCounters>(&raw).ok())
            .map_or(0, |s| s.state.failures())
    };
    while current_failures(&base) < 12 {
        let before = current_failures(&base);
        send_wrong_begin(&app_mail, req_id).await;
        // A Begin arriving right after the 5th/10th failure triggers code rotation
        // and is discarded so it does not spend an attempt of the new code.
        let deadline = Instant::now() + Duration::from_millis(400);
        while Instant::now() < deadline && current_failures(&base) == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    hub.lock().unwrap().permanent_fault = Some(MailboxError::Other("service down".into()));
    let _ = run1.await.unwrap().unwrap_err();
    let saved: SavedCounters = serde_json::from_slice(&fs::read(base.join(COUNT_FILE)).unwrap()).unwrap();
    assert_eq!(saved.state.failures(), 12);

    // Run 2: service returns, resume same request, send wrong attempts up to 20 -> AttemptLimit!
    hub.lock().unwrap().permanent_fault = None;
    let (code_tx2, mut code_rx2) = watch::channel(String::new());
    let (_stop_tx2, stop_rx2) = watch::channel(false);
    let base2 = base.clone();
    let run2 = tokio::spawn(async move {
        new_device_with(
            &base2, &new_mail, "box".into(), true, timing, stop_rx2,
            |opened| assert!(!opened),
            |_, code| { let _ = code_tx2.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });
    code_rx2.changed().await.unwrap();
    while current_failures(&base) < 20 && !run2.is_finished() {
        let before = current_failures(&base);
        send_wrong_begin(&app_mail, req_id).await;
        let deadline = Instant::now() + Duration::from_millis(400);
        while Instant::now() < deadline && current_failures(&base) == before && !run2.is_finished() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    // Wait for the 20th attempt to time out (offer_wait = 600ms) -> AttemptLimit!
    let err = run2.await.unwrap().unwrap_err();
    assert!(matches!(err.downcast_ref::<PairingError>(), Some(PairingError::AttemptLimit)), "{err:#}");
    assert!(!base.join(COUNT_FILE).exists(), "attempt limit must clear counters");
    assert_eq!(hub.lock().unwrap().closed, vec![req_id]);
}

#[tokio::test]
async fn domain_conflict_refuses_without_creating_dirs_or_sending_devices() {
    let dir = TempDir::new("conflicts");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let identity = Identity::generate("Chris").unwrap();
    let timing = fast_timing();

    // 1. Create an existing pool "existing" in base, and a trusted domain "work.example.org".
    let existing_pool = SecretKey::generate();
    let existing_cfg = Config::new(existing_pool.public(), "existing".into(), "laptop".into());
    existing_cfg.init(&base, &Log::new(existing_pool.public())).unwrap();
    let original_config = fs::read(base.join("config.json")).unwrap();

    let trusted_pool = SecretKey::generate().public();
    let trusted_admin = SecretKey::generate().public();
    domains::run(&base, domains::Action::Trust {
        domain: "work.example.org".into(),
        pool_id: trusted_pool,
        admin_id: trusted_admin,
    }).unwrap();

    // A trusted domain points to a different pool.
    let (_, domain_conflict) = make_pool("work.example.org");
    let bad_pools = vec![domain_conflict];

    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_new = base.clone();
    let new_task = tokio::spawn(async move {
        new_device_with(
            &base_new, &new_mail, "laptop".into(), false, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!("refused pools must not enroll") }),
        ).await
    });

    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let matched = match_open_requests(&app_mail, Flow::Personal, &code, timing).await.unwrap();
    // The new device refuses the pool before sending Devices.
    let mut approver = matched.approver;
    let offer_msg = approver.offer_personal(&identity, bad_pools).unwrap();
    publish(&app_mail, matched.id, offer_msg, matched.start, timing, None).await.unwrap();

    let err = new_task.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("1 pool(s) could not be joined"), "{err:#}");
    // No Devices message (kind 4) was ever posted!
    assert!(!hub.lock().unwrap().all_posts.iter().any(|m| m.first() == Some(&4)));
    // No pool directories were created, and existing config.json is byte-for-byte untouched!
    assert!(!base.join("pools").exists());
    assert_eq!(fs::read(base.join("config.json")).unwrap(), original_config);
}

#[tokio::test]
async fn several_pools_partial_failure_pending_permission_changed_and_retry() {
    let dir = TempDir::new("multi-outcome");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, _hub) = FakeMailbox::pair();
    let identity = Identity::generate("Chris").unwrap();
    let (_, pool_ok) = make_pool("good");
    let (_, pool_offline) = make_pool("offline");
    let (_, pool_revoked) = make_pool("revoked");
    let pools = vec![pool_ok.clone(), pool_offline.clone(), pool_revoked.clone()];
    let timing = fast_timing();

    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_new = base.clone();
    let new_task = tokio::spawn(async move {
        new_device_with(
            &base_new, &new_mail, "laptop".into(), false, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |home, cfg, proofs| {
                let res = match cfg.name.as_str() {
                    "good" => fake_join_success(home, &cfg),
                    "offline" => {
                        let raw = Zeroizing::new(serde_json::to_vec(&(&cfg, &proofs)).unwrap());
                        write_durable(&home.join(PENDING_FILE), &raw).unwrap();
                        Err(anyhow::anyhow!("no issuing admin is online"))
                    }
                    "revoked" => Err(anyhow::Error::new(EnrollPairedError::PermissionChanged)),
                    other => panic!("unexpected pool {other}"),
                };
                Box::pin(async move { res })
            },
        ).await
    });

    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let matched = match_open_requests(&app_mail, Flow::Personal, &code, timing).await.unwrap();
    complete_personal_approval_with(&app_mail, matched, &identity, pools, timing).await.unwrap();

    let err = new_task.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("puddle up --retry"), "{err:#}");
    assert!(err.to_string().contains("1 pool(s) could not be joined"), "{err:#}");

    // "good" joined in base and its pair-keys.json is gone.
    assert!(base.join("config.json").is_file());
    assert!(!base.join(KEY_FILE).exists());
    // "revoked" has no config, no pair-keys, no pair-pending, and its empty dir was cleaned up.
    assert!(!base.join("pools/revoked").exists());
    // "offline" has 0600 pair-pending.json and no redundant pair-keys.json.
    let pending_path = stage_home(&base, pool_offline.id).unwrap().join(PENDING_FILE);
    assert!(pending_path.is_file());
    assert_eq!(mode_of(&pending_path), 0o600);
    assert!(!stage_home(&base, pool_offline.id).unwrap().join(KEY_FILE).exists());

    // First retry while admin is still offline -> fails naming `puddle up --retry`, pending file survives.
    let err_still = retry_pending_with(&base, |_, _, _| {
        Box::pin(async { Err(anyhow::anyhow!("still offline")) })
    }).await.unwrap_err();
    assert!(err_still.to_string().contains("puddle up --retry"), "{err_still:#}");
    assert!(pending_path.is_file());

    // Second retry when admin comes online -> joins "offline" and cleans up pending file!
    retry_pending_with(&base, |home, cfg, _| {
        let res = fake_join_success(home, &cfg).and_then(|role| {
            fs::remove_file(home.join(PENDING_FILE))?;
            Ok(role)
        });
        Box::pin(async move { res })
    }).await.unwrap();
    assert!(base.join("pools/offline/config.json").is_file());
    assert!(!pending_path.exists());
}

#[tokio::test]
async fn crash_after_pair_keys_saved_recovers_with_same_device_key() {
    let dir = TempDir::new("crash-keys");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let identity = Identity::generate("Chris").unwrap();
    let (_, pool) = make_pool("family");
    let timing = fast_timing();

    // Run 1: drop Proofs (kind 5) so new_device saves pair-keys.json, sends Devices, then times out / crashes!
    hub.lock().unwrap().drop_kinds.push_back(5);
    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base1 = base.clone();
    let new_mail1 = new_mail.clone();
    let run1 = tokio::spawn(async move {
        new_device_with(
            &base1, &new_mail1, "laptop".into(), false,
            Timing { attempt_wait: Duration::from_millis(600), ..timing },
            stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });
    code_rx.changed().await.unwrap();
    let code1 = code_rx.borrow().clone();
    let matched1 = match_open_requests(&app_mail, Flow::Personal, &code1, timing).await.unwrap();
    complete_personal_approval_with(&app_mail, matched1, &identity, vec![pool.clone()], timing).await.unwrap();
    let err1 = run1.await.unwrap().unwrap_err();
    assert!(matches!(err1.downcast_ref::<PairingError>(), Some(PairingError::Timeout)));

    // pair-keys.json survived (0600) with the device's keypair!
    let key_path = stage_home(&base, pool.id).unwrap().join(KEY_FILE);
    assert!(key_path.is_file());
    assert_eq!(mode_of(&key_path), 0o600);
    let saved_dev_id = load_pair_keys(&stage_home(&base, pool.id).unwrap()).unwrap().unwrap().key().public();

    // Run 2: pair again -> must reuse the exact same device keypair and clean up pair-keys.json!
    let (code_tx2, mut code_rx2) = watch::channel(String::new());
    let (_stop_tx2, stop_rx2) = watch::channel(false);
    let enrolled_id = Arc::new(Mutex::new(None));
    let enrolled_id_cb = enrolled_id.clone();
    let base2 = base.clone();
    let run2 = tokio::spawn(async move {
        new_device_with(
            &base2, &new_mail, "laptop".into(), false, timing, stop_rx2,
            |_| {},
            |_, code| { let _ = code_tx2.send(code.to_owned()); },
            move |home, cfg, _| {
                *enrolled_id_cb.lock().unwrap() = Some(cfg.key().public());
                let res = fake_join_success(home, &cfg);
                Box::pin(async move { res })
            },
        ).await
    });
    code_rx2.changed().await.unwrap();
    let code2 = code_rx2.borrow().clone();
    let matched2 = match_open_requests(&app_mail, Flow::Personal, &code2, timing).await.unwrap();
    complete_personal_approval_with(&app_mail, matched2, &identity, vec![pool], timing).await.unwrap();
    run2.await.unwrap().unwrap();

    assert_eq!(*enrolled_id.lock().unwrap(), Some(saved_dev_id));
    assert!(base.join("config.json").is_file());
    assert!(!key_path.exists());
}

#[tokio::test]
async fn storage_offer_partial_conflict_joins_valid_pool_and_exits_nonzero() {
    let dir = TempDir::new("storage-partial");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, _hub) = FakeMailbox::pair();
    let timing = fast_timing();

    // Trust a domain that conflicts with the first storage ticket, while the second is valid.
    let trusted_pool = SecretKey::generate().public();
    let trusted_admin = SecretKey::generate().public();
    domains::run(&base, domains::Action::Trust {
        domain: "blocked.example.org".into(),
        pool_id: trusted_pool,
        admin_id: trusted_admin,
    }).unwrap();
    let (_, bad_ticket) = make_storage_ticket("blocked.example.org");
    let (_, good_ticket) = make_storage_ticket("good-vault");

    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_new = base.clone();
    let task = tokio::spawn(async move {
        new_device_with(
            &base_new, &new_mail, "box".into(), true, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });

    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let matched = match_open_requests(&app_mail, Flow::Storage, &code, timing).await.unwrap();
    send_storage_offer_with(&app_mail, matched, &[bad_ticket.as_str(), good_ticket.as_str()], timing).await.unwrap();

    let err = task.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("1 pool(s) could not be joined"), "{err:#}");
    assert!(!base.join("pools/blocked.example.org").exists());
    // The valid pool joined into base (since blocked was refused before touching base).
    assert_eq!(puddle::pool_name(&base).unwrap(), "good-vault");
}

#[tokio::test]
async fn approve_stops_if_roles_change_after_confirmation() {
    let user = SecretKey::generate().public();
    let pool_id = SecretKey::generate().public();
    let admin = EndpointAddr::from(SecretKey::generate().public());
    let perm = [7u8; 32];
    let home = PathBuf::from("/unused/pool");

    // 1. Personal pool shown as reader, changed to admin before confirmation finishes.
    let choice = ApprovedChoice {
        home: home.clone(),
        name: "family".into(),
        grant: None,
        shown_roles: BTreeSet::from(["reader".to_owned()]),
    };
    let err = resolve_confirmed_personal(vec![choice], user, |_, req| {
        let admin = admin.clone();
        async move {
            match req {
                Request::PairingView { .. } => Ok(serde_json::json!({
                    "pool": pool_id,
                    "name": "family",
                    "role": "editor",
                    "admins": [{"addr": admin, "permission": perm, "role": "admin"}],
                })),
                _ => panic!("unexpected request"),
            }
        }
    }).await.unwrap_err();
    assert!(format!("{err:#}").contains("puddle approve"), "{err:#}");

    // 2. Grant choice where another admin added a permission before confirmation: must not call SetEnrollment.
    let grant_choice = ApprovedChoice {
        home: home.clone(),
        name: "family".into(),
        grant: Some(Role::Editor),
        shown_roles: BTreeSet::from(["editor".to_owned()]),
    };
    let set_called = Arc::new(Mutex::new(false));
    let set_called_cb = set_called.clone();
    let err = resolve_confirmed_personal(vec![grant_choice], user, |_, req| {
        let admin = admin.clone();
        let set_called = set_called_cb.clone();
        async move {
            match req {
                Request::PairingView { .. } => Ok(serde_json::json!({
                    "pool": pool_id,
                    "name": "family",
                    "role": "admin",
                    "admins": [{"addr": admin, "permission": perm, "role": "admin"}],
                })),
                Request::SetEnrollment { .. } => {
                    *set_called.lock().unwrap() = true;
                    Ok(serde_json::Value::Null)
                }
                _ => panic!("unexpected request"),
            }
        }
    }).await.unwrap_err();
    assert!(format!("{err:#}").contains("puddle approve"), "{err:#}");
    assert!(!*set_called.lock().unwrap(), "must not mutate enrollment after roles changed");

    // 3. Unchanged personal roles succeed.
    let ok_choice = ApprovedChoice {
        home: home.clone(),
        name: "family".into(),
        grant: None,
        shown_roles: BTreeSet::from(["editor".to_owned()]),
    };
    let pools = resolve_confirmed_personal(vec![ok_choice], user, |_, req| {
        let admin = admin.clone();
        async move {
            match req {
                Request::PairingView { .. } => Ok(serde_json::json!({
                    "pool": pool_id,
                    "name": "family",
                    "role": "editor",
                    "admins": [{"addr": admin, "permission": perm, "role": "editor"}],
                })),
                _ => panic!("unexpected request"),
            }
        }
    }).await.unwrap();
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].id, pool_id);

    // 4. Storage pool where device lost admin role before confirmation: must not mint an invite.
    let storage_choice = ApprovedChoice {
        home,
        name: "vault".into(),
        grant: None,
        shown_roles: BTreeSet::from(["storage".to_owned()]),
    };
    let invite_called = Arc::new(Mutex::new(false));
    let invite_called_cb = invite_called.clone();
    let err = resolve_confirmed_storage(&[storage_choice], |_, req| {
        let invite_called = invite_called_cb.clone();
        async move {
            match req {
                Request::PairingView { .. } => Ok(serde_json::json!({
                    "pool": pool_id,
                    "name": "vault",
                    "role": "editor",
                    "admins": [],
                })),
                Request::PairStorageInvite => {
                    *invite_called.lock().unwrap() = true;
                    Ok(serde_json::json!("puddle-ticket"))
                }
                _ => panic!("unexpected request"),
            }
        }
    }).await.unwrap_err();
    assert!(format!("{err:#}").contains("puddle approve"), "{err:#}");
    assert!(!*invite_called.lock().unwrap(), "must not mint storage invite after role changed");
}

#[test]
fn cancel_advice_names_pool_and_device_for_admin_removal() {
    let cfg = Config::new(SecretKey::generate().public(), "family".into(), "phone".into());
    let advice = cancel_advice(&cfg);
    assert!(advice.contains("family"), "{advice}");
    assert!(advice.contains(&cfg.key().public().to_string()), "{advice}");
    assert!(advice.contains("already be admitted"), "{advice}");
    assert!(advice.contains("admin may need to remove it"), "{advice}");
}

#[tokio::test]
async fn trusted_domain_saves_only_the_saved_admins_proof() {
    let dir = TempDir::new("domain-saved-proofs");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, _hub) = FakeMailbox::pair();
    let identity = Identity::generate("Chris").unwrap();
    let (_, mut pool) = make_pool("work.example.org");
    let saved_admin = pool.admins[0].addr.id;
    let rogue_admin = SecretKey::generate().public();
    pool.admins.insert(0, Admin { addr: EndpointAddr::from(rogue_admin), permission: [9u8; 32] });
    domains::run(&base, domains::Action::Trust {
        domain: pool.name.clone(),
        pool_id: pool.id,
        admin_id: saved_admin,
    }).unwrap();
    let timing = fast_timing();
    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (_stop_tx, stop_rx) = watch::channel(false);
    let base_new = base.clone();
    let pool_id = pool.id;
    let task = tokio::spawn(async move {
        new_device_with(
            &base_new, &new_mail, "laptop".into(), false, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { Err(anyhow::anyhow!("admin offline")) }),
        ).await
    });
    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let matched = match_open_requests(&app_mail, Flow::Personal, &code, timing).await.unwrap();
    complete_personal_approval_with(&app_mail, matched, &identity, vec![pool], timing).await.unwrap();
    assert!(task.await.unwrap().is_err());
    let stage = stage_home(&base, pool_id).unwrap();
    let (saved_cfg, saved_proofs) = load_pair_pending(&stage).unwrap().expect("pair-pending.json saved");
    assert_eq!(saved_cfg.peers.len(), 1);
    assert_eq!(saved_cfg.peers[0].id, saved_admin);
    assert_eq!(saved_proofs.len(), 1, "expected only the saved admin's proof, got {}", saved_proofs.len());
    assert_eq!(saved_proofs[0].admin.addr.id, saved_admin);
}

#[tokio::test]
async fn joined_pool_and_taken_name_post_no_devices_message() {
    let identity = Identity::generate("Chris").unwrap();
    let timing = fast_timing();
    let (_, joined_pool) = make_pool("family");
    let (_, taken_name_pool) = make_pool("family");
    for (label, offered) in [("already-joined", joined_pool.clone()), ("taken-name", taken_name_pool)] {
        let dir = TempDir::new(label);
        let base = dir.path().to_owned();
        let existing = Config::new(joined_pool.id, "family".into(), "old".into());
        existing.init(&base, &Log::new(existing.pool)).unwrap();
        let (new_mail, app_mail, hub) = FakeMailbox::pair();
        let (code_tx, mut code_rx) = watch::channel(String::new());
        let (_stop_tx, stop_rx) = watch::channel(false);
        let base_new = base.clone();
        let task = tokio::spawn(async move {
            new_device_with(
                &base_new, &new_mail, "phone".into(), false, timing, stop_rx,
                |_| {},
                |_, code| { let _ = code_tx.send(code.to_owned()); },
                |_, _, _| Box::pin(async { unreachable!("refused pool must not enroll") }),
            ).await
        });
        code_rx.changed().await.unwrap();
        let code = code_rx.borrow().clone();
        let matched = match_open_requests(&app_mail, Flow::Personal, &code, timing).await.unwrap();
        let mut approver = matched.approver;
        let offer = approver.offer_personal(&identity, vec![offered]).unwrap();
        publish(&app_mail, matched.id, offer, matched.start, timing, None).await.unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("1 pool(s) could not be joined"), "{label}: {err:#}");
        assert!(!hub.lock().unwrap().all_posts.iter().any(|m| m.first() == Some(&4)),
            "{label}: posted kind-4 Devices message for refused pool");
    }
}

#[tokio::test]
async fn unreadable_mode_000_stage_does_not_block_other_entries() {
    if rustix::process::geteuid().is_root() { return; }
    let dir = TempDir::new("mode-000");
    let base = dir.path();
    let bad_pool = SecretKey::generate().public();
    let bad_stage = stage_home(base, bad_pool).unwrap();
    // Pick a good stage that sorts after bad_stage so bad_stage is visited first.
    let (good_cfg, good_stage) = loop {
        let cfg = Config::new(SecretKey::generate().public(), "good".into(), "phone".into());
        let stage = stage_home(base, cfg.pool).unwrap();
        if stage > bad_stage { break (cfg, stage); }
    };
    private_dir(&bad_stage).unwrap();
    write_durable(&bad_stage.join(PENDING_FILE), b"blocked").unwrap();
    private_dir(&good_stage).unwrap();
    write_durable(&good_stage.join(PENDING_FILE),
        &serde_json::to_vec(&(&good_cfg, Vec::<Enrollment>::new())).unwrap()).unwrap();
    // Lock down bad_stage with mode 000 and restore permissions on drop so TempDir cleans up.
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }
    fs::set_permissions(&bad_stage, fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = RestoreMode(bad_stage.clone());

    let listed = pending_pairings(base);
    assert!(listed.iter().any(|s| s == "good"), "{listed:?}");

    let retry = retry_pending_with(base, |home, cfg, _| {
        let role = fake_join_success(home, &cfg);
        Box::pin(async move { role })
    }).await;
    assert!(retry.is_err());
    assert!(base.join("config.json").exists(), "mode 000 entry blocked good pool retry");

    // Re-stage good_stage and verify cancel still clears good_stage despite bad_stage failing.
    private_dir(&good_stage).unwrap();
    write_durable(&good_stage.join(KEY_FILE), b"keys").unwrap();
    assert!(cancel(base).await.is_err());
    assert!(!good_stage.exists(), "mode 000 entry blocked cancel of good stage");
}

#[test]
fn symlinked_pools_directory_is_refused() {
    let dir = TempDir::new("symlink-pools");
    let base = dir.path();
    let outside = TempDir::new("outside-pools");
    let existing = Config::new(SecretKey::generate().public(), "first".into(), "phone".into());
    existing.init(base, &Log::new(existing.pool)).unwrap();
    std::os::unix::fs::symlink(outside.path(), base.join("pools")).unwrap();

    let second = Config::new(SecretKey::generate().public(), "second".into(), "phone".into());
    let err = final_pair_home(base, &second).unwrap_err();
    assert!(format!("{err:#}").contains("symbolic link"), "{err:#}");

    let existing_list = existing_pools(base).unwrap();
    let mut used_base = false;
    let mut planned_homes = BTreeSet::new();
    let mut planned_names = Vec::new();
    let err2 = plan_offer_home(
        base, &existing_list, &mut used_base, &mut planned_homes, &mut planned_names,
        second.pool, &second.name, &[], None,
    ).err().expect("symlinked pools dir must be refused");
    assert!(format!("{err2:#}").contains("symbolic link"), "{err2:#}");
}

#[tokio::test]
async fn cancel_is_refused_while_pairing_is_running() {
    let dir = TempDir::new("cancel-while-running");
    let base = dir.path();
    let _lock = lock_pairing(base).unwrap();
    let err = cancel(base).await.unwrap_err();
    assert!(format!("{err:#}").contains("already running"), "{err:#}");
}

#[tokio::test]
async fn approve_tries_at_most_four_open_requests() {
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    for i in 1u8..=6 {
        new_mail.open([i; 16]).await.unwrap();
    }
    let timing = Timing { attempt_wait: Duration::from_millis(40), ..fast_timing() };
    let err = match_open_requests(&app_mail, Flow::Personal, "234567", timing).await.err().expect("no match");
    assert!(format!("{err:#}").contains("wrong or expired code"), "{err:#}");
    assert_eq!(hub.lock().unwrap().posted_ids.len(), 4);
}

#[tokio::test]
async fn inbox_caps_mailbox_poll_wait_at_twenty_seconds() {
    let (mail, _, hub) = FakeMailbox::pair();
    let id = [0x42; 16];
    mail.open(id).await.unwrap();
    mail.inject_raw(id, "approver", "other-machine", vec![1, 2, 3]);
    let timing = Timing { poll_wait: Duration::from_secs(60), ..fast_timing() };
    let msg = Inbox::default().next_message(&mail, id, "approver",
        Duration::from_secs(60), timing, None, None).await.unwrap();
    assert_eq!(msg, vec![1, 2, 3]);
    let waits = hub.lock().unwrap().poll_waits.clone();
    assert_eq!(waits, vec![Duration::from_secs(20)]);
}

#[test]
fn pool_filter_matches_across_nfc_and_nfd() {
    let nfc = "caf\u{00e9}".to_owned();
    let nfd = "cafe\u{0301}".to_owned();
    let homes = vec![
        (PathBuf::from("/p/nfc"), nfc.clone()),
        (PathBuf::from("/p/other"), "other".to_owned()),
    ];
    let matched = filter_selected_pools(homes, std::slice::from_ref(&nfd)).unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].1, nfc);

    let homes_nfd = vec![(PathBuf::from("/p/nfd"), nfd.clone())];
    let matched2 = filter_selected_pools(homes_nfd, std::slice::from_ref(&nfc)).unwrap();
    assert_eq!(matched2.len(), 1);
    assert_eq!(matched2[0].1, nfd);

    let missing = filter_selected_pools(vec![(PathBuf::from("/p/a"), "a".into())], &["missing".into()]);
    assert!(missing.is_err());
}

#[tokio::test]
async fn past_service_expires_does_not_stop_a_match() {
    let dir = TempDir::new("past-expires");
    let base = dir.path().to_owned();
    let (new_mail, app_mail, hub) = FakeMailbox::pair();
    let timing = fast_timing();
    let (code_tx, mut code_rx) = watch::channel(String::new());
    let (stop_tx, stop_rx) = watch::channel(false);
    let base_new = base.clone();
    let task = tokio::spawn(async move {
        new_device_with(
            &base_new, &new_mail, "phone".into(), false, timing, stop_rx,
            |_| {},
            |_, code| { let _ = code_tx.send(code.to_owned()); },
            |_, _, _| Box::pin(async { unreachable!() }),
        ).await
    });
    code_rx.changed().await.unwrap();
    let code = code_rx.borrow().clone();
    let id = hub.lock().unwrap().opened_ids[0];
    // Service reports an expiry timestamp in the past (wrong local clock scenario).
    hub.lock().unwrap().boxes.get_mut(&id).unwrap().expires = 1;
    let matched = match_open_requests(&app_mail, Flow::Personal, &code, timing).await.unwrap();
    assert_eq!(matched.id, id);
    stop_tx.send(true).unwrap();
    let _ = task.await;
}
