//! Pools made in the console, with a service in this process that a test controls.
use super::*;
use crate::{
    config::Config,
    crypto::{open_p256, seal_to},
    layout,
    members::Log,
    orders::{Action, DeviceSettings, Founding, Hex32, KeepMode, Order, OrderMember, SignedOrder, testing::{assertion, passkey}},
    service::pools::{self, SignedWelcome, WELCOME_SIG, Welcome, welcome_context},
};
use data_encoding::BASE64URL_NOPAD;

/// The secret of the backup key that the test passkey has.
const BACKUP: [u8; 32] = [21; 32];

fn owner() -> crate::orders::Passkey {
    let (mut key, _) = passkey(7);
    let public = p256::ecdsa::SigningKey::from_slice(&BACKUP).unwrap();
    key.backup_key = Some(BASE64URL_NOPAD.encode(public.verifying_key().to_encoded_point(false).as_bytes()));
    key
}

/// A linked device without pools.
fn linked(name: &str, url: &str) -> PathBuf {
    let base = scratch(name);
    save_linked(&base, url.into(), "01".repeat(16), name, name.into(), None).unwrap();
    let mut link = load(&base).unwrap().unwrap();
    link.pinned = Some(PinnedPasskeys { org_id: owner().org_id, at_ms: 1, passkeys: vec![owner()] });
    write_durable(&file_path(&base), &serde_json::to_vec(&link).unwrap()).unwrap();
    base
}

fn join_key(base: &Path) -> JoinKey {
    load(base).unwrap().unwrap().join_key.clone().unwrap()
}

fn members(devices: &[(&Path, KeepMode)]) -> Vec<OrderMember> {
    let mut out: Vec<_> = devices.iter().map(|(base, keep)| {
        let key = join_key(base);
        OrderMember { device: key.device().public(), seal_key: Hex32(key.seal().public()),
            settings: DeviceSettings { keep: *keep, limit: (*keep != KeepMode::All).then_some(1 << 30), mount: false } }
    }).collect();
    out.sort_by_key(|m| *m.device.as_bytes());
    out
}

fn order(pool: Option<EndpointId>, executor: EndpointId, action: Action) -> SignedOrder {
    let (key, signing) = passkey(7);
    let order = Order { version: 1, org_id: key.org_id.clone(), pool_id: pool.map_or("00".repeat(32), |p| service_pool_id(&p)),
        executor, action, id: Hex32(rand::random()), issued_ms: now_ms(), expires_ms: now_ms() + 600_000 };
    let assertion = assertion(&order, &key, &signing);
    SignedOrder { order, assertion }
}

fn create(devices: &[(&Path, KeepMode)]) -> SignedOrder {
    let action = Action::CreatePool { name: "family".into(), copies: Some(1), members: members(devices) };
    order(None, join_key(devices[0].0).device().public(), action)
}

fn opened(home: &Path) -> (Config, Log) {
    let cfg = Config::load(home).unwrap();
    let log = Log::decode(cfg.pool, &std::fs::read(home.join("members.bin")).unwrap()).unwrap();
    (cfg, log)
}

fn welcomes_of(home: &Path, order: &Hex32) -> Vec<(EndpointId, String)> {
    let (cfg, log) = opened(home);
    pools::welcomes(&cfg.key(), cfg.pool, &log, order, vec![]).unwrap()
}

#[test]
fn a_pool_is_made_and_joined_once_wherever_it_was_cut_off() {
    let url = "https://console.example";
    let (a, b) = (linked("make-a", url), linked("make-b", url));
    let order = create(&[(&a, KeepMode::All), (&b, KeepMode::Recent)]);
    let id = order.order.id;
    let link_before = |base: &Path| std::fs::read(file_path(base)).unwrap();

    // An attempt that stopped before the pool was in place.
    std::fs::create_dir_all(a.join("making-pool/blobs")).unwrap();
    std::fs::write(a.join("making-pool/recovery.key"), "old").unwrap();
    let before = link_before(&a);
    let home = pools::make(&a, order.clone()).unwrap();
    let (cfg, log) = opened(&home);
    assert!(!a.join("making-pool").exists());
    // And one that stopped right after: the join key still looks unused, and the order comes again.
    std::fs::write(file_path(&a), before).unwrap();
    assert_eq!(join_key(&a).device().public(), cfg.key().public());
    for _ in 0..2 { assert_eq!(pools::make(&a, order.clone()).unwrap(), home); }
    assert_eq!(layout::private_homes(&a).unwrap(), [home.clone()]);
    assert_ne!(join_key(&a).device().public(), cfg.key().public());
    assert_eq!(opened(&home).1.view().epoch(), log.view().epoch());
    let mode = |p: &Path| std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(p).unwrap().permissions()) & 0o777;
    assert_eq!((mode(&home), mode(&home.join("recovery.key"))), (0o700, 0o600));

    // The others are told until that worked. Then they join, once.
    assert_eq!(pools::due(&home), [id]);
    let list = welcomes_of(&home, &id);
    assert_eq!(list.len(), 1);
    let before = link_before(&b);
    std::fs::create_dir_all(b.join("making-pool")).unwrap();
    pools::join(&b, &id, &list[0].1).unwrap();
    std::fs::write(file_path(&b), before).unwrap();
    pools::join(&b, &id, &list[0].1).unwrap();
    pools::join(&b, &id, &list[0].1).unwrap();
    let homes = layout::private_homes(&b).unwrap();
    assert_eq!(homes.len(), 1);
    let (joined, theirs) = opened(&homes[0]);
    assert_eq!((joined.pool, joined.name.as_str()), (cfg.pool, "family"));
    assert_ne!(join_key(&b).device().public(), joined.key().public());
    let view = theirs.view();
    assert!(view.unlock(&joined.key().public(), &joined.seal()).contains_key(&view.epoch().unwrap().1));
    assert!(!homes[0].join("recovery.key").exists());
    let saved = crate::settings::load(&homes[0]).unwrap();
    assert_eq!((saved.cache, saved.mount, saved.offload, saved.recent), (Some(1 << 30), Some(false), Some(true), Some(true)));
    // A pool of the same name gets another one here.
    let second = pools::make(&a, create(&[(&a, KeepMode::Used)])).unwrap();
    assert_eq!(second, a.join("pools/family 2"));
    for base in [a, b] { std::fs::remove_dir_all(base).unwrap(); }
}

#[test]
fn an_order_that_was_changed_or_not_approved_makes_nothing() {
    let url = "https://console.example";
    let (a, b) = (linked("order-a", url), linked("order-b", url));
    let good = create(&[(&a, KeepMode::Used), (&b, KeepMode::Used)]);
    let refused = |order: SignedOrder| {
        assert!(pools::make(&a, order).is_err());
        assert!(layout::private_homes(&a).unwrap().is_empty());
    };
    let change = |f: &dyn Fn(&mut Order)| { let mut o = good.clone(); f(&mut o.order); o };
    refused(change(&|o| if let Action::CreatePool { name, .. } = &mut o.action { *name = "other".into() }));
    refused(change(&|o| if let Action::CreatePool { members, .. } = &mut o.action { members[0].seal_key = Hex32([9; 32]) }));
    refused(change(&|o| if let Action::CreatePool { members, .. } = &mut o.action { members[1].settings.keep = KeepMode::All }));
    refused(change(&|o| o.executor = join_key(&b).device().public()));
    refused(change(&|o| o.expires_ms += 1));
    // For another device, too old, or by another passkey.
    refused(order(None, join_key(&b).device().public(), good.order.action.clone()));
    let resign = |order: Order, seed| {
        let (key, signing) = passkey(seed);
        SignedOrder { assertion: assertion(&order, &key, &signing), order }
    };
    refused(resign(Order { issued_ms: 1, expires_ms: 2, ..good.order.clone() }, 7));
    refused(resign(good.order.clone(), 8));
    let mut link = load(&a).unwrap().unwrap();
    link.pinned = None;
    write_durable(&file_path(&a), &serde_json::to_vec(&link).unwrap()).unwrap();
    refused(good);
    for base in [a, b] { std::fs::remove_dir_all(base).unwrap(); }
}

#[test]
fn a_false_welcome_is_refused() {
    let url = "https://console.example";
    let (a, b, c) = (linked("false-a", url), linked("false-b", url), linked("false-c", url));
    let made = create(&[(&a, KeepMode::Used), (&b, KeepMode::Used), (&c, KeepMode::Used)]);
    let id = made.order.id;
    let home = pools::make(&a, made.clone()).unwrap();
    let (cfg, log) = opened(&home);
    let me = join_key(&b).device().public();
    let list: BTreeMap<_, _> = welcomes_of(&home, &id).into_iter().collect();
    let refused = |what: &str, id: &Hex32, sealed: &str| {
        assert!(pools::join(&b, id, sealed).is_err(), "{what}");
        assert!(layout::private_homes(&b).unwrap().is_empty(), "{what}");
    };
    // As the service could send it: sealed for this device, with anything inside.
    let craft = |from: &SecretKey, to: EndpointId, order: &Hex32, pool: EndpointId, log: &Log| {
        let body = postcard::to_stdvec(&Welcome { version: 1, order: order.0, to, pool, peers: vec![], log: log.encode() }).unwrap();
        let sig = from.sign(&[WELCOME_SIG, &body].concat()).to_bytes().to_vec();
        let sealed = seal_to(&join_key(&b).seal().public(), &welcome_context(&order.0, &from.public(), &me),
            &postcard::to_stdvec(&SignedWelcome { body, sig }).unwrap()).unwrap();
        BASE64URL_NOPAD.encode(&[from.public().as_bytes().as_slice(), &sealed].concat())
    };
    refused("nonsense", &id, "AAAA");
    refused("too large", &id, &"A".repeat(pools::MAX_WELCOME * 2));
    refused("another device's", &id, &list[&join_key(&c).device().public()]);
    refused("another order's", &Hex32([9; 32]), &list[&me]);
    refused("naming another device", &id, &craft(&cfg.key(), join_key(&c).device().public(), &id, cfg.pool, &log));
    refused("from a member that was not to send it", &id, &craft(&join_key(&c).device(), me, &id, cfg.pool, &log));

    // The service has the order. It must not be able to make its own pool from it.
    let maker = cfg.as_device();
    let root = SecretKey::generate();
    let founding = |keys: Vec<crate::orders::Passkey>| Founding { passkeys: keys, create: made.clone() };
    let (fake, _) = Log::found(&root, &maker, founding(vec![owner()]), now_ms()).unwrap();
    refused("a pool by the service", &id, &craft(&root, me, &id, root.public(), &fake));
    refused("a pool by a stranger", &id, &craft(&SecretKey::generate(), me, &id, root.public(), &fake));
    // Not even the maker can slip in a passkey.
    let (fake, _) = Log::found(&root, &maker, founding(vec![owner(), passkey(8).0]), now_ms()).unwrap();
    refused("one more passkey", &id, &craft(&cfg.key(), me, &id, root.public(), &fake));
    let mut other = owner();
    other.backup_key = None;
    let (fake, _) = Log::found(&root, &maker, founding(vec![other]), now_ms()).unwrap();
    refused("another backup key", &id, &craft(&cfg.key(), me, &id, root.public(), &fake));

    // Removed again before it got here.
    let mut later = log.clone();
    let ring = later.view().unlock(&cfg.key().public(), &cfg.seal());
    later.carry_out(&cfg.key(), order(Some(cfg.pool), cfg.key().public(), Action::RemoveDevice { device: me }), &ring, now_ms()).unwrap();
    refused("a pool it was removed from", &id, &craft(&cfg.key(), me, &id, cfg.pool, &later));
    // What is wrong with the welcome stays wrong. A full disk, or no passkey yet, does not.
    assert!(pools::join(&b, &id, "AAAA").unwrap_err().is::<pools::Unusable>());
    std::fs::write(b.join("making-pool"), "in the way").unwrap();
    assert!(!pools::join(&b, &id, &list[&me]).unwrap_err().is::<pools::Unusable>());
    std::fs::remove_file(b.join("making-pool")).unwrap();
    pools::join(&b, &id, &list[&me]).unwrap();
    for base in [a, b, c] { std::fs::remove_dir_all(base).unwrap(); }
}

#[test]
fn a_new_device_knows_of_removals_from_the_start() {
    let url = "https://console.example";
    let (a, b, c) = (linked("intro-a", url), linked("intro-b", url), linked("intro-c", url));
    let made = create(&[(&a, KeepMode::Used), (&b, KeepMode::Used)]);
    let gone = join_key(&b).device().public();
    let (cfg, mut log) = opened(&pools::make(&a, made).unwrap());
    let me = cfg.key().public();
    let mut run = |action| {
        let ring = log.view().unlock(&me, &cfg.seal());
        let signed = order(Some(cfg.pool), me, action);
        log.carry_out(&cfg.key(), signed.clone(), &ring, now_ms()).unwrap();
        signed.order.id
    };
    run(Action::RemoveDevice { device: gone });
    let id = run(Action::AddDevices { members: members(&[(&c, KeepMode::Used)]) });
    let list = pools::welcomes(&cfg.key(), cfg.pool, &log, &id, vec![]).unwrap();
    pools::join(&c, &id, &list[0].1).unwrap();
    let (joined, theirs) = opened(&layout::private_homes(&c).unwrap()[0]);
    let view = theirs.view();
    assert!(view.removed.contains(&gone) && !view.needs_rotation() && view.without_key(now_ms()).is_empty());
    assert!(view.unlock(&joined.key().public(), &joined.seal()).contains_key(&log.view().epoch().unwrap().1));
    for base in [a, b, c] { std::fs::remove_dir_all(base).unwrap(); }
}

#[test]
fn the_backup_opens_with_the_passkeys_key_only() {
    let a = linked("backup", "https://console.example");
    let home = pools::make(&a, create(&[(&a, KeepMode::Used)])).unwrap();
    let code = pools::unsaved_code(&home).unwrap().unwrap();
    let (pool_id, backup) = pools::backup(&home).unwrap().unwrap();
    // The same again, or the service would refuse the second try.
    assert_eq!(pools::backup(&home).unwrap().unwrap().1, backup);
    assert_eq!(backup.items.len(), 1);
    let item = &backup.items[0];
    let sealed = BASE64URL_NOPAD.decode(item.sealed.as_bytes()).unwrap();
    let aad = [pool_id.as_bytes(), item.credential_id.as_bytes()].concat();
    let plain = open_p256(&BACKUP, pools::BACKUP_INFO, &sealed, &aad).unwrap();
    let plain: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!((plain["code"].as_str(), plain["name"].as_str()), (Some(code.as_str()), Some("family")));
    let root = SecretKey::from_bytes(&crate::crypto::recovery_decode(&code).unwrap());
    assert_eq!(plain["pool"], root.public().to_string());
    assert!(open_p256(&[22; 32], pools::BACKUP_INFO, &sealed, &aad).is_err());
    assert!(open_p256(&BACKUP, pools::BACKUP_INFO, &sealed, &aad[1..]).is_err());
    pools::forget_code(&home).unwrap();
    assert!(pools::unsaved_code(&home).unwrap().is_none() && pools::backup(&home).unwrap().is_none());
    // The console opens the same one in its tests.
    let vector: serde_json::Value = serde_json::from_str(include_str!("../../../tests/backup_vectors.json")).unwrap();
    let field = |name: &str| BASE64URL_NOPAD.decode(vector[name].as_str().unwrap().as_bytes()).unwrap();
    let aad = format!("{}{}", vector["pool_id"].as_str().unwrap(), vector["credential_id"].as_str().unwrap());
    let plain = open_p256(&field("private_key_pkcs8")[36..68], pools::BACKUP_INFO, &field("sealed"), aad.as_bytes()).unwrap();
    assert_eq!(String::from_utf8(plain).unwrap(), vector["plaintext"].as_str().unwrap());
    std::fs::remove_dir_all(a).unwrap();
}

#[derive(Default)]
struct Fake {
    /// By the token of the machine that is to do it.
    orders: BTreeMap<String, Vec<(String, SignedOrder)>>,
    results: Vec<(String, String)>,
    machines: BTreeMap<String, String>,
    welcomes: Vec<(String, String, String)>,
    backups: BTreeMap<String, serde_json::Value>,
}

fn answer(state: &Mutex<Fake>, req: &TestReq) -> TestReply {
    let mut st = state.lock().unwrap();
    let token = req.header("authorization").unwrap_or_default().trim_start_matches("Bearer ").to_owned();
    let path = req.path.split('?').next().unwrap();
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let body = || serde_json::from_slice::<serde_json::Value>(&req.body).unwrap();
    let text = |v: &serde_json::Value, key: &str| v[key].as_str().unwrap().to_owned();
    match (req.method.as_str(), parts.as_slice()) {
        ("POST", ["v1", "report"]) => TestReply::status(204, "OK"),
        ("GET", ["v1", "actions"]) => {
            let list: Vec<_> = st.orders.get(&token).into_iter().flatten()
                .map(|(id, o)| serde_json::json!({ "id": id, "order": o.order, "assertion": o.assertion })).collect();
            TestReply::json(200, "OK", &serde_json::json!({ "actions": list, "org": { "org_id": owner().org_id, "passkeys": [] } }))
        }
        ("POST", ["v1", "actions", id, "result"]) => {
            st.results.push((id.to_string(), text(&body(), "status")));
            for list in st.orders.values_mut() { list.retain(|(i, _)| i != id) }
            TestReply::status(204, "OK")
        }
        ("POST", ["v1", "welcomes"]) => {
            let b = body();
            let new = (text(&b, "order_id"), text(&b, "device_key"), text(&b, "sealed"));
            if st.welcomes.iter().any(|w| w.0 == new.0 && w.1 == new.1) { return TestReply::status(409, "Conflict") }
            st.welcomes.push(new);
            TestReply::status(204, "OK")
        }
        ("GET", ["v1", "welcomes"]) => {
            let mine = st.machines.get(&token);
            let list: Vec<_> = st.welcomes.iter().filter(|w| Some(&w.1) == mine)
                .map(|w| serde_json::json!({ "order_id": w.0, "sealed": w.2 })).collect();
            TestReply::json(200, "OK", &serde_json::json!({ "welcomes": list }))
        }
        ("DELETE", ["v1", "welcomes", id]) => {
            let mine = st.machines.get(&token).cloned();
            st.welcomes.retain(|w| w.0 != *id || Some(&w.1) != mine.as_ref());
            TestReply::status(204, "OK")
        }
        ("PUT", ["v1", "pools", pool, "backup"]) => {
            let b = body();
            let saved = st.backups.entry(pool.to_string()).or_insert_with(|| b.clone());
            if *saved == b { TestReply::status(204, "OK") } else { TestReply::status(409, "Conflict") }
        }
        ("GET", ["v1", "pools", pool, "backup"]) => match st.backups.get(*pool) {
            Some(b) => TestReply::json(200, "OK", b),
            None => TestReply::status(404, "Not Found"),
        },
        _ => TestReply::status(404, "Not Found"),
    }
}

/// Four devices that run the whole time without a pool. One order makes a pool on the first
/// and puts the next two in it, another adds the fourth, and a third removes a device.
#[tokio::test(flavor = "multi_thread")]
async fn running_devices_get_a_pool_from_the_console() {
    let state = Arc::new(Mutex::new(Fake::default()));
    let st = state.clone();
    let (url, server) = start_server(move |req| {
        let reply = answer(&st, &req);
        async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            reply
        }
    }).await;
    let bases: Vec<PathBuf> = ["d0", "d1", "d2", "d3"].iter().map(|n| linked(n, &url)).collect();
    for (n, base) in bases.iter().enumerate() {
        let token = format!("d{n}");
        assert_eq!(load(base).unwrap().unwrap().token.as_deref(), Some(token.as_str()));
        state.lock().unwrap().machines.insert(token, join_key(base).device().public().to_string());
    }
    let (stop, stopped) = watch::channel(false);
    let running: Vec<_> = bases.iter().map(|base| {
        let options = crate::StartOptions { transient: false, control: true, mount: None, relay: iroh::RelayMode::Disabled,
            discovery: Default::default(), settings: Default::default() };
        tokio::spawn(crate::supervisor::run(base.clone(), options, None, None, stopped.clone(), |_| {}))
    }).collect();
    let until = async |what: &str, f: &dyn Fn() -> bool| {
        let end = Instant::now() + Duration::from_secs(60);
        while !f() {
            assert!(Instant::now() < end, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let home = |n: usize| layout::private_homes(&bases[n]).unwrap().first().cloned();
    let status = |n: usize| home(n).and_then(|h| crate::node::control::latest_status(&h).ok());

    let made = create(&[(&bases[0], KeepMode::All), (&bases[1], KeepMode::Recent), (&bases[2], KeepMode::Recent)]);
    state.lock().unwrap().orders.insert("d0".into(), vec![("a1".repeat(16), made)]);
    until("three devices see each other", &|| (0..3).all(|n| status(n).is_some_and(|s| s.peers.iter().filter(|p| p.online).count() == 2))).await;
    until("the order is reported", &|| state.lock().unwrap().results == [("a1".repeat(16), "done".to_owned())]).await;
    // The code is in the console and no longer here.
    until("the recovery code is backed up", &|| !home(0).unwrap().join("recovery.key").exists()).await;
    assert_eq!(state.lock().unwrap().backups.len(), 1);

    // Each has the name it was linked with, once it said so itself.
    until("the names arrive", &|| ["d0", "d1", "d2"].iter().all(|n| opened(&home(0).unwrap()).1.view().members.values().any(|m| m.device.name == *n))).await;
    let work = layout::work(&home(0).unwrap()).unwrap();
    // Give each large file multiple blobs, and let the recent device fetch them as a read would.
    for name in ["one", "two"] {
        let mut bytes = vec![0; 6 << 20];
        use rand::RngExt;
        rand::rng().fill(bytes.as_mut_slice());
        std::fs::write(work.join(name), bytes).unwrap();
    }
    until("the recent device sees the files and their keeper", &|| status(1).is_some_and(|s| {
        s.offload && s.recent && s.files == 2 && s.peers.iter().any(|p| p.name == "d0" && p.keeper && p.role != "storage")
    })).await;
    use crate::node::control::{Request, request};
    request(&home(1).unwrap(), &Request::Keep { path: Some(".".into()), stop: false }).await.unwrap();
    until("the keeper sees two cached files without counting them as backups", &|| status(0).is_some_and(|s| {
        s.used_bytes.is_some_and(|n| n >= 12 << 20) && s.last_copies == 0
            && s.inventory.is_some_and(|i| i.held == 2 && i.needs_backup == 2)
            && s.peers.iter().any(|p| p.name == "d1" && p.transient == Some(true) && p.files == 0 && p.held_files == Some(2))
    })).await;

    let (cfg, _) = opened(&home(0).unwrap());
    let first = opened(&home(1).unwrap()).0.key().public();
    let add = order(Some(cfg.pool), first, Action::AddDevices { members: members(&[(&bases[3], KeepMode::Recent)]) });
    // Not the device that made the pool. The order comes again, as if its result was lost.
    state.lock().unwrap().orders.insert("d1".into(), vec![("a2".repeat(16), add.clone()), ("a3".repeat(16), add)]);
    // An order for a device that has only just joined, whose pool does not run yet.
    until("the fourth has the pool", &|| home(3).is_some()).await;
    let fourth = opened(&home(3).unwrap()).0.key().public();
    let set = Action::SetDevice { device: fourth, settings: DeviceSettings { keep: KeepMode::All, limit: Some(7_000_000_000), mount: false } };
    state.lock().unwrap().orders.insert("d3".into(), vec![("a5".repeat(16), order(Some(cfg.pool), fourth, set))]);
    until("the fourth joins", &|| (0..4).all(|n| status(n).is_some_and(|s| s.peers.iter().filter(|p| p.online).count() == 3))).await;
    // Without a limit in the console, the disk is the limit.
    until("the limits apply", &|| [(0, false), (1, true), (3, true)].iter().all(|&(n, limited)| status(n).is_some_and(|s| s.cache_limited == limited))).await;
    assert_eq!(status(3).unwrap().cache_limit, 7_000_000_000);
    assert!(status(3).unwrap().governed);
    until("all are reported", &|| state.lock().unwrap().results.len() == 4).await;
    assert!(state.lock().unwrap().results.iter().all(|r| r.1 == "done"));
    until("no welcome is left", &|| state.lock().unwrap().welcomes.is_empty()).await;
    assert!(bases.iter().all(|b| layout::private_homes(b).unwrap().len() == 1));

    let gone = opened(&home(0).unwrap()).0.key().public();
    let out = order(Some(cfg.pool), first, Action::RemoveDevice { device: gone });
    state.lock().unwrap().orders.insert("d1".into(), vec![("a4".repeat(16), out)]);
    until("the others hear of the removal", &|| (1..4).all(|n| {
        let (cfg, log) = opened(&home(n).unwrap());
        let view = log.view();
        view.removed.contains(&gone) && !view.needs_rotation() && view.epoch().is_some_and(|(number, key)| number > 1
            && view.unlock(&cfg.key().public(), &cfg.seal()).contains_key(&key))
    })).await;
    stop.send(true).unwrap();
    for r in running { r.await.unwrap().unwrap(); }
    server.abort();
    for base in bases { std::fs::remove_dir_all(base).unwrap(); }
}
