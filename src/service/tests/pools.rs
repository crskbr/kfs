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
    let mut stopped = build_report_from_snapshots(&[]);
    stopped.check_unlink(&a);
    assert!(stopped.unlink_blocked);
    let linked = link_before(&a);
    assert!(unlink(&a).unwrap_err().to_string().contains("Leave all console-managed pools"));
    assert_eq!(link_before(&a), linked);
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
fn no_pool_appears_once_the_device_was_signed_out() {
    let a = linked("signed-out-a", "https://console.example");
    let order = create(&[(&a, KeepMode::Used)]);
    // `puddle down` ran after the link was read and before the pool was in place.
    let link = load(&a).unwrap().unwrap();
    assert!(unlink(&a).unwrap());
    assert!(pools::make_with(&a, &link, order, None).unwrap_err().to_string().contains("signed out"));
    assert!(layout::private_homes(&a).unwrap().is_empty());
    std::fs::remove_dir_all(a).unwrap();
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

/// The passkey and organization of somebody else, who shares a pool with `owner()` or the reverse.
fn signed_by(seed: u8, org: &str, pool_id: String, executor: EndpointId, action: Action) -> SignedOrder {
    let (mut key, signing) = passkey(seed);
    key.org_id = org.into();
    let order = Order { version: 1, org_id: org.into(), pool_id, executor, action, id: Hex32(rand::random()),
        issued_ms: now_ms(), expires_ms: now_ms() + 600_000 };
    SignedOrder { assertion: assertion(&order, &key, &signing), order }
}

fn guest(name: &str, url: &str) -> PathBuf {
    let base = linked(name, url);
    let mut link = load(&base).unwrap().unwrap();
    let (mut key, _) = passkey(9);
    key.org_id = "02".repeat(16);
    link.pinned = Some(PinnedPasskeys { org_id: key.org_id.clone(), at_ms: 1, passkeys: vec![key] });
    write_durable(&file_path(&base), &serde_json::to_vec(&link).unwrap()).unwrap();
    base
}

#[test]
fn a_shared_pool_is_joined_only_after_both_owners_agreed() {
    let url = "https://console.example";
    let (a, b) = (linked("share-a", url), guest("share-b", url));
    let org = "02".repeat(16);
    let (cfg, mut log) = opened(&pools::make(&a, create(&[(&a, KeepMode::Used)])).unwrap());
    let me = cfg.key().public();
    let pool_id = service_pool_id(&cfg.pool);
    let mut add = |keep| {
        let ring = log.view().unlock(&me, &cfg.seal());
        let signed = order(Some(cfg.pool), me, Action::AddDevices { members: members(&[(&b, keep)]) });
        log.carry_out(&cfg.key(), signed.clone(), &ring, now_ms()).unwrap();
        (signed.order.id, pools::welcomes(&cfg.key(), cfg.pool, &log, &signed.order.id, vec![]).unwrap()[0].1.clone())
    };
    let key = join_key(&b).device().public();
    let settings = members(&[(&b, KeepMode::Recent)])[0].settings.clone();
    let accept = |seed, org: &str, pool: &str, to| signed_by(seed, org, pool.into(), to, Action::AcceptPool { settings: settings.clone() });
    let (id, welcome) = add(KeepMode::Recent);
    let refused = |what: &str| {
        assert!(pools::join(&b, &id, &welcome).unwrap_err().is::<pools::Unusable>(), "{what}");
        assert!(layout::private_homes(&b).unwrap().is_empty(), "{what}");
    };
    refused("nobody here accepted it");

    // Only the passkey this device knows, for this device and its organization, and in time.
    assert!(pools::accept(&b, &accept(7, &owner().org_id, &pool_id, key)).is_err());
    assert!(pools::accept(&b, &accept(8, &org, &pool_id, key)).is_err());
    assert!(pools::accept(&b, &accept(9, &org, &pool_id, me)).is_err());
    let mut changed = accept(9, &org, &pool_id, key);
    changed.order.pool_id = "03".repeat(32);
    assert!(pools::accept(&b, &changed).is_err());
    let mut changed = accept(9, &org, &pool_id, key);
    if let Action::AcceptPool { settings } = &mut changed.order.action { settings.keep = KeepMode::All }
    assert!(pools::accept(&b, &changed).is_err());
    refused("no valid order");

    pools::accept(&b, &accept(9, &org, &"03".repeat(32), key)).unwrap();
    refused("another pool was accepted");
    let other = signed_by(9, &org, pool_id.clone(), key, Action::AcceptPool { settings: DeviceSettings { keep: KeepMode::All, limit: None, mount: true } });
    pools::accept(&b, &other).unwrap();
    refused("other settings were accepted");
    pools::accept(&b, &accept(9, &org, &pool_id, key)).unwrap();
    assert_eq!(status(&b).unwrap().accepted_pools, 2);
    let mut old = load(&b).unwrap().unwrap();
    let kept = old.accepted.clone();
    for a in &mut old.accepted { a.until_ms = 1 }
    write_durable(&file_path(&b), &serde_json::to_vec(&old).unwrap()).unwrap();
    refused("it was accepted too long ago");
    for a in &mut old.accepted { a.until_ms = now_ms() - 60_000 }
    write_durable(&file_path(&b), &serde_json::to_vec(&old).unwrap()).unwrap();
    refused("the owner signed too late");
    old.accepted = kept;
    write_durable(&file_path(&b), &serde_json::to_vec(&old).unwrap()).unwrap();
    // The other organization's passkeys give this device no orders of any kind.
    let theirs = order(Some(cfg.pool), key, Action::SetDevice { device: key, settings: settings.clone() }).order;
    assert!(pools::check_owner(&old, &theirs).is_err());
    assert!(pools::check_owner(&old, &accept(9, &org, &pool_id, key).order).is_ok());

    pools::join(&b, &id, &welcome).unwrap();
    let home = layout::private_homes(&b).unwrap().pop().unwrap();
    let (joined, theirs) = opened(&home);
    assert_eq!(joined.pool, cfg.pool);
    assert!(theirs.view().unlock(&joined.key().public(), &joined.seal()).contains_key(&log_epoch(&a)));
    // Used up: once this device has left, the pool's owner cannot put it back alone.
    assert_eq!(load(&b).unwrap().unwrap().accepted.iter().map(|a| a.pool_id.clone()).collect::<Vec<_>>(), ["03".repeat(32)]);
    // The same if it was stopped right after joining, before it wrote that down.
    write_durable(&file_path(&b), &serde_json::to_vec(&old).unwrap()).unwrap();
    settle_join_key(&b).unwrap();
    assert!(load(&b).unwrap().unwrap().accepted.iter().all(|a| a.pool_id != pool_id));
    std::fs::remove_dir_all(&home).unwrap();
    assert!(pools::join(&b, &id, &welcome).is_err());
    let (id, welcome) = add(KeepMode::Recent);
    assert!(pools::join(&b, &id, &welcome).unwrap_err().is::<pools::Unusable>());
    for base in [a, b] { std::fs::remove_dir_all(base).unwrap(); }
}

fn log_epoch(base: &Path) -> crate::members::KeyId {
    opened(&layout::private_homes(base).unwrap()[0]).1.view().epoch().unwrap().1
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
    /// The last report of each machine.
    reports: BTreeMap<String, serde_json::Value>,
}

fn answer(state: &Mutex<Fake>, req: &TestReq) -> TestReply {
    let mut st = state.lock().unwrap();
    let token = req.header("authorization").unwrap_or_default().trim_start_matches("Bearer ").to_owned();
    let path = req.path.split('?').next().unwrap();
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let body = || serde_json::from_slice::<serde_json::Value>(&req.body).unwrap();
    let text = |v: &serde_json::Value, key: &str| v[key].as_str().unwrap().to_owned();
    match (req.method.as_str(), parts.as_slice()) {
        ("POST", ["v1", "report"]) => {
            st.reports.insert(token, body());
            TestReply::status(204, "OK")
        }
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

#[derive(Clone)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

/// One that has a welcome already, and one that was unlinked since the order was signed.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_takes_no_welcome_does_not_keep_it_from_the_others() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let seen = sent.clone();
    let (url, server) = start_server(move |req| {
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        let device = body["device_key"].as_str().unwrap().to_owned();
        let reply = match device.as_str() {
            "known" => TestReply::status(409, "Conflict"),
            "unlinked" => TestReply::json(404, "Not Found", &serde_json::json!({ "error": "Not found." })),
            "proxy" => TestReply::bytes(404, "Not Found", "text/html", b"<h1>Not found</h1>"),
            "busy" => TestReply::status(503, "Service Unavailable"),
            _ => TestReply::status(204, "OK"),
        };
        seen.lock().unwrap().push(device);
        async move { reply }
    }).await;
    let home = scratch("skips");
    std::fs::create_dir_all(&home).unwrap();
    let client = build_client().unwrap();
    let mailbox = orders_client::HttpMailbox { client: &client, base_url: &url, token: "t" };
    let id = Hex32([5; 32]);
    let list = |names: &[&str]| names.iter().map(|n| (n.to_string(), "sealed".to_string())).collect::<Vec<_>>();
    pools::mark_due(&home, &id).unwrap();
    // Anything else is tried again later.
    for name in ["busy", "proxy"] {
        assert!(mailbox.send_welcomes(&home, &id, list(&[name])).await.is_err());
        assert_eq!(pools::due(&home), [id]);
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    let out = Written(log.clone());
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || out.clone()).finish();
    let logging = tracing::subscriber::set_default(subscriber);
    mailbox.send_welcomes(&home, &id, list(&["known", "unlinked", "new"])).await.unwrap();
    drop(logging);
    assert_eq!(*sent.lock().unwrap(), ["busy", "proxy", "known", "unlinked", "new"]);
    // Nobody tries those again, so the log says which they were.
    let log = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    let warned = |name: &str| log.lines().any(|l| l.contains("WARN") && l.contains(&format!("{name:?}")));
    assert!(warned("known") && warned("unlinked") && !warned("new"), "{log}");
    assert!(pools::due(&home).is_empty());
    server.abort();
    std::fs::remove_dir_all(home).unwrap();
}

/// Devices `d0`, `d1` and so on that run without a pool, each linked with its name as the token.
type Device = (watch::Sender<bool>, tokio::task::JoinHandle<Result<()>>);

fn started(base: &Path) -> Device {
    let options = crate::StartOptions { transient: false, control: true, mount: None, relay: iroh::RelayMode::Disabled,
        discovery: Default::default(), settings: Default::default() };
    let (stop, stopped) = watch::channel(false);
    (stop, tokio::spawn(crate::supervisor::run(base.to_owned(), options, None, None, stopped, |_| {})))
}

async fn stopped((stop, running): Device) {
    stop.send(true).unwrap();
    running.await.unwrap().unwrap();
}

struct Fleet {
    state: Arc<Mutex<Fake>>,
    bases: Vec<PathBuf>,
    running: Vec<Option<Device>>,
    server: tokio::task::JoinHandle<()>,
}

impl Fleet {
    async fn start(count: usize) -> Self {
        let state = Arc::new(Mutex::new(Fake::default()));
        let st = state.clone();
        let (url, server) = start_server(move |req| {
            let reply = answer(&st, &req);
            async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                reply
            }
        }).await;
        let bases: Vec<PathBuf> = (0..count).map(|n| linked(&format!("d{n}"), &url)).collect();
        for (n, base) in bases.iter().enumerate() {
            let token = format!("d{n}");
            assert_eq!(load(base).unwrap().unwrap().token.as_deref(), Some(token.as_str()));
            state.lock().unwrap().machines.insert(token, join_key(base).device().public().to_string());
        }
        let running = bases.iter().map(|base| Some(started(base))).collect();
        Self { state, bases, running, server }
    }

    async fn end(self) {
        for r in self.running.into_iter().flatten() { stopped(r).await; }
        self.server.abort();
        for base in self.bases.iter().filter(|b| b.exists()) { std::fs::remove_dir_all(base).unwrap(); }
    }
}

async fn until(what: &str, f: &dyn Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !f() {
        assert!(Instant::now() < end, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// One order makes a pool on the first of four devices and puts the next two in it, another adds
/// the fourth, and a third removes a device.
#[tokio::test(flavor = "multi_thread")]
async fn running_devices_get_a_pool_from_the_console() {
    let fleet = Fleet::start(4).await;
    let (state, bases) = (&fleet.state, &fleet.bases);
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
    until("the keeper meets Extend while the recent device only caches", &|| status(0).is_some_and(|s| {
        s.used_bytes.is_some_and(|n| n >= 12 << 20) && s.last_copies == 0
            && s.inventory.is_some_and(|i| i.held == 2 && i.needs_backup == 0)
            && s.copies.is_some_and(|c| c.target == 1 && c.short_items == 0 && c.loss_tolerance == 0)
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

    let policy = order(Some(cfg.pool), first, Action::SetCopies { previous: 1, copies: 3 });
    state.lock().unwrap().orders.insert("d1".into(), vec![("a6".repeat(16), policy)]);
    until("every member sees the new target", &|| (0..4).all(|n|
        status(n).is_some_and(|s| s.copies.is_some_and(|c| c.target == 3)))).await;

    // The pool keeps 90 days, so an order signed for another time changes nothing.
    let stale = order(Some(cfg.pool), first, Action::SetHistory { previous: 30, days: 1 });
    let history = order(Some(cfg.pool), first, Action::SetHistory { previous: 90, days: 0 });
    state.lock().unwrap().orders.insert("d1".into(), vec![("a7".repeat(16), stale), ("a8".repeat(16), history)]);
    until("every member keeps old versions for ever", &|| (0..4).all(|n|
        status(n).is_some_and(|s| s.history_days.is_none()))).await;
    until("both history orders are answered", &|| {
        let s = state.lock().unwrap();
        let result = |id: &str| s.results.iter().find(|r| r.0 == id.repeat(16)).map(|r| r.1.clone());
        result("a7").is_some_and(|r| r != "done") && result("a8").as_deref() == Some("done")
    }).await;

    let gone = opened(&home(0).unwrap()).0.key().public();
    let out = order(Some(cfg.pool), first, Action::RemoveDevice { device: gone });
    let removal = serde_json::json!([out.order.id]);
    assert!(state.lock().unwrap().reports.values().all(|r| r["pools"][0].get("removals") == Some(&serde_json::json!([]))));
    state.lock().unwrap().orders.insert("d1".into(), vec![("a4".repeat(16), out)]);
    until("the others hear of the removal", &|| (1..4).all(|n| {
        let (cfg, log) = opened(&home(n).unwrap());
        let view = log.view();
        view.removed.contains(&gone) && !view.needs_rotation() && view.epoch().is_some_and(|(number, key)| number > 1
            && view.unlock(&cfg.key().public(), &cfg.seal()).contains_key(&key))
    })).await;
    // Not only the one that carried it out says so.
    until("the others report the removal", &|| {
        let st = state.lock().unwrap();
        ["d1", "d2", "d3"].iter().all(|n| st.reports[*n]["pools"][0]["removals"] == removal)
    }).await;
    fleet.end().await;
}

fn backups(devices: &[&Path]) -> Action {
    Action::AddBackups { members: members(&devices.iter().map(|d| (*d, KeepMode::All)).collect::<Vec<_>>()) }
}

/// The files below a folder that hold one of these.
fn holding(dir: &Path, needles: &[Vec<u8>]) -> Vec<PathBuf> {
    let (mut out, mut todo) = (vec![], vec![dir.to_owned()]);
    let holds = |data: &[u8]| needles.iter().any(|n| data.windows(n.len()).any(|w| w[0] == n[0] && w == n));
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let (path, kind) = (entry.path(), entry.file_type().unwrap());
            if kind.is_dir() { todo.push(path) }
            else if kind.is_file() && std::fs::read(&path).is_ok_and(|data| holds(&data)) { out.push(path) }
        }
    }
    out
}

#[test]
fn a_backup_server_joins_without_the_key_and_only_as_ordered() {
    let url = "https://console.example";
    let (a, b, s, x) = (linked("backup-a", url), linked("backup-b", url), linked("backup-s", url), linked("backup-x", url));
    let (cfg, mut log) = opened(&pools::make(&a, create(&[(&a, KeepMode::Used)])).unwrap());
    let me = cfg.key().public();
    let run = |log: &mut Log, action| {
        let ring = log.view().unlock(&me, &cfg.seal());
        let signed = order(Some(cfg.pool), me, action);
        log.carry_out(&cfg.key(), signed.clone(), &ring, now_ms()).unwrap();
        signed.order.id
    };
    let id = run(&mut log, backups(&[&s]));
    let sealed = pools::welcomes(&cfg.key(), cfg.pool, &log, &id, vec![]).unwrap().remove(0).1;
    // A phone is no place for the copies of others, and is never one.
    let link = load(&s).unwrap().unwrap();
    let keys: Arc<dyn crate::KeyStore> = Arc::new(Keychain::default());
    assert!(pools::join_with(&s, &link, &id, &sealed, Some(keys)).unwrap_err().is::<pools::Unusable>());
    assert!(layout::private_homes(&s).unwrap().is_empty());
    for _ in 0..2 { pools::join(&s, &id, &sealed).unwrap(); }
    let home = layout::private_homes(&s).unwrap().remove(0);
    let (joined, theirs) = opened(&home);
    let (view, mine) = (theirs.view(), joined.key().public());
    assert_eq!((view.role(&mine), view.name(&mine).as_deref()), (Some(crate::members::Role::Storage), Some("backup-s")));
    assert!(view.unlock(&mine, &joined.seal()).is_empty() && theirs.every_key(&mine, &joined.seal()).is_empty());
    let saved = crate::settings::load(&home).unwrap();
    assert_eq!((saved.cache, saved.mount), (None, Some(false)));
    // It has a join key of its own for the next pool, or another order could make it a member
    // with the key under the same one.
    assert_ne!(join_key(&s).device().public(), mine);

    // A pool of another organization cannot have one here, whatever was accepted.
    let mut shared = load(&x).unwrap().unwrap();
    let org = "02".repeat(16);
    shared.pinned.as_mut().unwrap().org_id = org;
    shared.accepted = vec![AcceptedPool { pool_id: service_pool_id(&cfg.pool), until_ms: now_ms() + 600_000,
        settings: DeviceSettings { keep: KeepMode::All, limit: None, mount: false } }];
    write_durable(&file_path(&x), &serde_json::to_vec(&shared).unwrap()).unwrap();
    let id = run(&mut log, backups(&[&x]));
    let sealed = pools::welcomes(&cfg.key(), cfg.pool, &log, &id, vec![]).unwrap().remove(0).1;
    let refused = pools::join(&x, &id, &sealed).unwrap_err();
    assert!(format!("{refused:#}").contains("its own organization"), "{refused:#}");

    // Ordered as both before it joined: it does not join at all.
    let id = run(&mut log, backups(&[&b]));
    let add = order(Some(cfg.pool), me, Action::AddDevices { members: members(&[(&b, KeepMode::Used)]) });
    log.write_down(&cfg.key(), add);
    assert!(pools::welcomes(&cfg.key(), cfg.pool, &log, &id, vec![]).unwrap().is_empty());
    for base in [a, b, s, x] { std::fs::remove_dir_all(base).unwrap(); }
}

/// The whole way, with the disk of the backup server searched for the key, names and contents.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_server_holds_every_file_and_can_read_none() {
    let fleet = Fleet::start(3).await;
    let (state, bases) = (&fleet.state, &fleet.bases);
    let home = |n: usize| layout::private_homes(&bases[n]).unwrap().first().cloned();
    let status = |n: usize| home(n).and_then(|h| crate::node::control::latest_status(&h).ok());
    let give = |n: usize, id: &str, signed| { state.lock().unwrap().orders.insert(format!("d{n}"), vec![(id.repeat(16), signed)]); };
    let result = |id: &str| state.lock().unwrap().results.iter().find(|r| r.0 == id.repeat(16)).map(|r| r.1.clone());

    let made = create(&[(&bases[0], KeepMode::Used), (&bases[1], KeepMode::Recent)]);
    give(0, "a1", made);
    until("two devices see each other", &|| (0..2).all(|n| status(n).is_some_and(|s| s.peers.iter().any(|p| p.online)))).await;
    let (cfg, _) = opened(&home(0).unwrap());
    let pool = Some(cfg.pool);
    let text = |n: u8| format!("CONFIDENTIAL-ZQ7-{n} ").repeat(40_000).into_bytes();
    let names = ["quarterly-memo-zq7.txt", "zz-secret-folder/inner-kx9.bin", "after-the-removal-zq8.txt"];
    let work = layout::work(&home(0).unwrap()).unwrap();
    std::fs::create_dir(work.join("zz-secret-folder")).unwrap();
    for n in 0..2 { std::fs::write(work.join(names[n]), text(n as u8)).unwrap(); }

    // By the device that did not make the pool, and for one that runs already.
    let second = opened(&home(1).unwrap()).0.key().public();
    give(1, "a2", order(pool, second, backups(&[&bases[2]])));
    until("the backup server holds both files", &|| status(2).is_some_and(|s| s.role.as_deref() == Some("storage") && s.governed
        && s.inventory.is_some_and(|i| i.held == 2))).await;
    until("its copies count", &|| status(0).is_some_and(|s| s.copies.is_some_and(|c| c.target == 1 && c.short_items == 0)
        && s.peers.iter().any(|p| p.name == "d2" && p.role == "storage" && p.keeper && p.stable == Some(true)))).await;
    let server = opened(&home(2).unwrap()).0.key().public();
    // It knows only the encrypted sizes, so that is what the console compares.
    until("its size agrees with that of a device that can read", &|| {
        let st = state.lock().unwrap();
        let pool = |d: &str| st.reports.get(d).map(|r| r["pools"][0].clone()).unwrap_or_default();
        let (reader, server) = (pool("d0"), pool("d2"));
        reader["stored"].is_u64() && reader["stored"] == server["size"] && reader["stored"].as_u64() > reader["size"].as_u64() && server.get("stored").is_none()
    }).await;
    until("it reports what it is", &|| state.lock().unwrap().reports.get("d2").is_some_and(|r| {
        let p = &r["pools"][0];
        r["kind"] == "storage" && r["admin"] == false && r["can_add_backups"] == true && p["role"] == "storage" && p["complete"] == true
            && p["capacity"].is_u64() && p["settings"]["keep"] == "all" && p["settings"]["mount"] == false
            && p["settings"]["can_set_copies"] == false && p["settings"].get("history_days").is_none() && p["settings"].get("offline").is_none()
    })).await;

    // Its space limit is all that it takes from the console.
    let settings = |keep, limit, mount| Action::SetDevice { device: server, settings: DeviceSettings { keep, limit, mount } };
    give(2, "b1", order(pool, server, settings(KeepMode::All, Some(7_000_000_000), false)));
    until("the limit applies", &|| status(2).is_some_and(|s| s.cache_limited && s.cache_limit == 7_000_000_000)).await;
    until("and is reported", &|| state.lock().unwrap().reports["d2"]["pools"][0]["settings"]["limit"] == 7_000_000_000u64).await;
    let refused = [("b2", settings(KeepMode::Used, None, true)), ("b3", Action::RemoveDevice { device: second }),
        ("b4", Action::SetCopies { previous: 1, copies: 2 }), ("b5", Action::SetHistory { previous: 90, days: 1 }),
        ("b6", Action::SetOffline { device: server, on: true })].map(|(id, action)| (id.repeat(16), order(pool, server, action)));
    let ids: Vec<_> = refused.iter().map(|r| r.0.clone()).collect();
    state.lock().unwrap().orders.insert("d2".into(), refused.into());
    until("it refuses anything else", &|| ids.iter().all(|id| state.lock().unwrap().results.contains(&(id.clone(), "refused".into())))).await;

    // Nor the recovery code, which would be read by whoever runs it. It is not even looked at.
    let code = |n: usize| { let home = home(n).unwrap(); async move {
        let remove = crate::node::control::Request::Remove { device: first_name(&home), recovery: Some("no code".into()) };
        crate::node::control::request(&home, &remove).await.unwrap_err().to_string()
    } };
    assert!(code(2).await.contains("never enter its recovery code here") && !code(0).await.contains("never enter"));
    assert!(crate::ensure_trusted(&home(2).unwrap()).is_err() && crate::ensure_trusted(&home(0).unwrap()).is_ok());

    // The next key does not reach it either, and it goes on holding what is added under it.
    let first = cfg.key().public();
    let old = opened(&home(0).unwrap()).1.view().epoch();
    give(0, "a3", order(pool, first, Action::RemoveDevice { device: second }));
    until("the key has changed", &|| opened(&home(0).unwrap()).1.view().epoch() != old && !opened(&home(0).unwrap()).1.view().needs_rotation()).await;
    std::fs::write(work.join(names[2]), text(2)).unwrap();
    until("the backup server holds the new file", &|| status(2).is_some_and(|s| s.inventory.is_some_and(|i| i.held == 3))
        && status(0).is_some_and(|s| s.copies.is_some_and(|c| c.short_items == 0))).await;

    let (_, log) = opened(&home(0).unwrap());
    let ring = log.view().unlock(&first, &cfg.seal());
    assert!(ring.len() == 2 && ring.contains_key(&log.view().epoch().unwrap().1));
    let mut secret: Vec<Vec<u8>> = names.iter().map(|n| n.rsplit('/').next().unwrap().as_bytes().to_vec()).collect();
    secret.push(b"zz-secret-folder".to_vec());
    secret.extend((0..3).map(|n| text(n)[..19].to_vec()));
    assert!(!holding(&work, &secret).is_empty(), "the search finds nothing at all");
    for key in ring.values() {
        secret.extend([key.to_vec(), data_encoding::HEXLOWER.encode(key).into_bytes(), BASE64URL_NOPAD.encode(key)[..40].into()]);
    }
    assert_eq!(holding(&bases[2], &secret), Vec::<PathBuf>::new());
    let (theirs, log) = opened(&home(2).unwrap());
    assert!(log.view().unlock(&server, &theirs.seal()).is_empty() && log.every_key(&server, &theirs.seal()).is_empty());

    // Removing it changes no key.
    let epoch = opened(&home(0).unwrap()).1.view().epoch();
    give(0, "a4", order(pool, first, Action::RemoveDevice { device: server }));
    until("it is out", &|| result("a4").as_deref() == Some("done")).await;
    let view = opened(&home(0).unwrap()).1.view();
    assert!(view.removed.contains(&server) && view.epoch() == epoch);
    fleet.end().await;
}

/// Another device of the pool, as `puddle remove` takes it.
fn first_name(home: &std::path::Path) -> String {
    let (cfg, log) = opened(home);
    log.view().members.keys().find(|id| **id != cfg.key().public() && **id != cfg.pool).unwrap().to_string()
}

/// Every other device is lost. What the backup server holds and the recovery code give back every
/// file, as `puddle recover`, `puddle keep .` and `puddle leave` do.
#[tokio::test(flavor = "multi_thread")]
async fn a_pool_comes_back_from_a_backup_server_alone() {
    use crate::node::control::{Request, latest_status, request};
    use rand::RngExt;
    let mut fleet = Fleet::start(2).await;
    let (state, bases) = (fleet.state.clone(), fleet.bases.clone());
    let home = |n: usize| layout::private_homes(&bases[n]).unwrap().first().cloned();
    let status = |n: usize| home(n).and_then(|h| latest_status(&h).ok());
    let random = |len: usize| { let mut bytes = vec![0; len]; rand::rng().fill(bytes.as_mut_slice()); bytes };

    state.lock().unwrap().orders.insert("d0".into(), vec![("a1".repeat(16), create(&[(&bases[0], KeepMode::Used)]))]);
    until("the pool runs", &|| status(0).is_some()).await;
    let (cfg, _) = opened(&home(0).unwrap());
    let work = layout::work(&home(0).unwrap()).unwrap();
    // The third is stored as a list of chunks.
    let files = BTreeMap::from([("note.txt", b"short".to_vec()), ("empty", vec![]), ("folder/deep/video.bin", random(9 << 20)), ("folder/one.bin", random(300_000))]);
    std::fs::create_dir_all(work.join("folder/deep")).unwrap();
    for (name, bytes) in &files { std::fs::write(work.join(name), bytes).unwrap(); }
    state.lock().unwrap().orders.insert("d0".into(), vec![("a2".repeat(16), order(Some(cfg.pool), cfg.key().public(), backups(&[&bases[1]])))]);
    until("the backup server has everything", &|| status(0).is_some_and(|s| s.files == files.len() && s.only_here == 0 && s.copies.is_some_and(|c| c.short_items == 0))
        && status(1).is_some_and(|s| s.inventory.is_some_and(|i| i.held > files.len()))).await;
    until("the recovery code is backed up", &|| !home(0).unwrap().join("recovery.key").exists()).await;

    stopped(fleet.running[0].take().unwrap()).await;
    std::fs::remove_dir_all(&bases[0]).unwrap();
    stopped(fleet.running[1].take().unwrap()).await;
    fleet.running[1] = Some(started(&bases[1]));
    let root = {
        let backup = state.lock().unwrap().backups.values().next().unwrap().clone();
        let aad = crate::orders::service_pool_id(&cfg.pool) + &owner().credential_id;
        let sealed = BASE64URL_NOPAD.decode(backup["items"][0]["sealed"].as_str().unwrap().as_bytes()).unwrap();
        let plain: serde_json::Value = serde_json::from_slice(&open_p256(&BACKUP, pools::BACKUP_INFO, &sealed, aad.as_bytes()).unwrap()).unwrap();
        SecretKey::from_bytes(&crate::crypto::recovery_decode(plain["code"].as_str().unwrap()).unwrap())
    };
    // The old status file says nothing about the run that has just begun.
    let end = Instant::now() + Duration::from_secs(60);
    let address = loop {
        if let Ok(address) = request(&home(1).unwrap(), &Request::Address).await { break address }
        assert!(Instant::now() < end, "the backup server does not start again");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let ticket = crate::config::Ticket::decode(address.as_str().unwrap()).unwrap();

    let base = scratch("restored");
    let fresh = layout::new_home(&base, &ticket.name, None).unwrap();
    let mut saved = Config::new(ticket.pool, ticket.name, "restored".into());
    saved.peers = ticket.peers;
    crate::node::recover(&saved, &fresh, &root, iroh::RelayMode::Disabled, Default::default()).await.unwrap();
    let device = started(&base);
    until("the new device sees the files", &|| latest_status(&fresh).is_ok_and(|s| s.files == files.len())).await;
    request(&fresh, &Request::Keep { path: Some(".".into()), stop: false }).await.unwrap();
    until("the new device has every file", &|| latest_status(&fresh).is_ok_and(|s| s.inventory.is_some_and(|i| i.held == files.len()))).await;
    stopped(device).await;
    fleet.end().await;

    let to = scratch("files");
    crate::leave::leave(&base, &fresh, &to, true, false, Some(&to), None).unwrap();
    let out = std::fs::read_dir(&to).unwrap().next().unwrap().unwrap().path();
    for (name, bytes) in &files { assert!(std::fs::read(out.join(name)).unwrap() == *bytes, "{name} came back changed"); }
    for dir in [base, to] { std::fs::remove_dir_all(dir).unwrap(); }
}

#[derive(Default)]
struct Keychain(Mutex<BTreeMap<String, Vec<u8>>>);

impl crate::KeyStore for Keychain {
    fn load(&self, id: &str) -> Result<Option<Vec<u8>>> { Ok(self.0.lock().unwrap().get(id).cloned()) }
    fn save(&self, id: &str, record: &[u8]) -> Result<()> { self.0.lock().unwrap().insert(id.into(), record.into()); Ok(()) }
    fn delete(&self, id: &str) -> Result<()> { self.0.lock().unwrap().remove(id); Ok(()) }
}

/// The pool that the app runs, if it has opened it.
#[derive(Default)]
struct Opened(Option<crate::embedded::Session>);

impl phone::RunningPools for Opened {
    fn snapshots(&self, machine: &str) -> Vec<phone::Snapshot> {
        self.0.iter().map(|s| s.phone_snapshot(machine)).collect()
    }
    fn publish<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> { operation() }
    fn execute(&self, order: &Order, assertion: &crate::orders::Assertion) -> Option<Result<String>> {
        Some(self.0.as_ref()?.run_console_order(order, assertion))
    }
    fn welcomes(&self, _: &str, order: &Hex32) -> Option<Result<Vec<(String, String)>>> {
        Some(self.0.as_ref()?.console_welcomes(order))
    }
}

/// Signing in from the phone: approval, expiry, cancelling, and a link that ends.
#[tokio::test]
async fn a_phone_signs_in_by_approval_in_the_browser() {
    use phone::{Phone, State};
    let answer = Arc::new(Mutex::new("waiting"));
    let (shared, address) = (answer.clone(), Arc::new(Mutex::new(String::new())));
    let at = address.clone();
    let (url, server) = start_server(move |req| {
        let status = *shared.lock().unwrap();
        let url = at.lock().unwrap().clone();
        let reply = match req.path.as_str() {
            "/v1/link/start" => TestReply::json(200, "OK", &serde_json::json!({ "poll_secret": "poll-secret",
                "link_code": "ABCD-1234", "url": format!("{url}/d/ABCD-1234"), "expires": now_ms() + 600_000 })),
            "/v1/link/poll" if status == "gone" => TestReply::status(410, "Gone"),
            "/v1/link/poll" if status == "waiting" => TestReply::json(200, "OK", &serde_json::json!({ "status": "waiting" })),
            "/v1/link/poll" => TestReply::json(200, "OK", &serde_json::json!({ "status": "linked", "machine_id": "ab".repeat(16), "token": "machine-token" })),
            "/v1/report" => TestReply::status(401, "Unauthorized"),
            _ => TestReply::status(404, "Not Found"),
        };
        async move { reply }
    }).await;
    *address.lock().unwrap() = url.clone();
    let base = scratch("phone-sign-in");
    let keys = Arc::new(Keychain::default());
    let stored = || String::from_utf8(keys.0.lock().unwrap().values().next().cloned().unwrap_or_default()).unwrap();
    // A new one each time, as if the app was started again.
    let begin = async || Phone::with(url.clone()).begin(&*keys, "iPhone".into()).await.unwrap();
    let step = async || Phone::with(url.clone()).step(&base, keys.clone(), &Opened::default()).await.unwrap();
    let waiting = State::Waiting(format!("{url}/d/ABCD-1234"));

    assert_eq!(step().await, State::SignedOut);
    assert_eq!(begin().await, waiting);
    assert_eq!(step().await, waiting);
    assert_eq!(Phone::with(url.clone()).cancel(&*keys).unwrap(), State::SignedOut);
    assert!(stored().is_empty());
    assert_eq!(begin().await, waiting);
    *answer.lock().unwrap() = "gone";
    assert_eq!(step().await, State::Expired);
    assert!(!stored().contains("poll-secret"));
    assert_eq!(begin().await, waiting);
    *answer.lock().unwrap() = "linked";
    assert_eq!(step().await, State::Linked);
    assert!(stored().contains("machine-token") && !stored().contains("poll-secret"));

    // The console ends the link. Signing in again works, and signing out needs no network.
    assert_eq!(step().await, State::Disconnected);
    assert!(!stored().contains("machine-token"));
    *answer.lock().unwrap() = "linked";
    assert_eq!(begin().await, waiting);
    assert_eq!(step().await, State::Linked);
    server.abort();
    Phone::with(url.clone()).sign_out(&*keys).unwrap();
    assert!(stored().is_empty());
    std::fs::remove_dir_all(base).unwrap();
}

/// A phone makes a pool, or joins one, and follows the orders for it while the app runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_gets_pools_and_settings_from_the_console() {
    use phone::{Phone, State};
    let state = Arc::new(Mutex::new(Fake::default()));
    let st = state.clone();
    let (url, server) = start_server(move |req| { let reply = answer(&st, &req); async move { reply } }).await;
    let computer = linked("computer", &url);
    let base = scratch("phone-pools");
    let keys = Arc::new(Keychain::default());
    let mut link = new_link(url.clone(), "02".repeat(16), "iPhone", "phone".into(), None, None).unwrap();
    link.pinned = Some(PinnedPasskeys { org_id: owner().org_id, at_ms: 1, passkeys: vec![owner()] });
    phone::save_link(&*keys, link).unwrap();
    let key = || phone::linked(&*keys).unwrap().join_key.clone().unwrap();
    let member = |key: &JoinKey, keep| OrderMember { device: key.device().public(), seal_key: Hex32(key.seal().public()),
        settings: DeviceSettings { keep, limit: None, mount: true } };
    let mut app = Phone::with(url.clone());

    // Joining a pool that a computer made. The phone is told to keep everything.
    let first = key();
    let mut both = vec![member(&join_key(&computer), KeepMode::All), member(&first, KeepMode::All)];
    both.sort_by_key(|m| *m.device.as_bytes());
    let made = order(None, join_key(&computer).device().public(), Action::CreatePool { name: "family".into(), copies: Some(1), members: both });
    let home = pools::make(&computer, made.clone()).unwrap();
    let list = welcomes_of(&home, &made.order.id);
    let me = first.device().public();
    {
        let mut st = state.lock().unwrap();
        st.machines.insert("phone".into(), me.to_string());
        st.welcomes.push((data_encoding::HEXLOWER.encode(&made.order.id.0), me.to_string(), list[0].1.clone()));
    }
    assert_eq!(app.step(&base, keys.clone(), &Opened::default()).await.unwrap(), State::Linked);
    assert!(state.lock().unwrap().welcomes.is_empty());
    let homes = layout::private_homes(&base).unwrap();
    assert_eq!(homes, [base.join("pools/family")]);
    assert_ne!(key().device().public(), me, "a key is for one pool");
    let saved = crate::settings::load(&homes[0]).unwrap();
    assert_eq!((saved.cache, saved.mount, saved.offload), (Some(crate::settings::DEFAULT_CACHE), Some(true), Some(false)));
    // The keys are in the Keychain, and not in the folder.
    let config = std::fs::read_to_string(homes[0].join("config.json")).unwrap();
    assert!(!config.contains(&data_encoding::HEXLOWER.encode(&first.device().to_bytes())) && !config.contains("secret"));
    assert_eq!(keys.0.lock().unwrap().len(), 2);

    // An order waits until the app has opened the pool.
    let pool = opened(&home).0.pool;
    let set = order(Some(pool), me, Action::SetDevice { device: me, settings: DeviceSettings { keep: KeepMode::Recent, limit: Some(1 << 30), mount: false } });
    let days = order(Some(pool), me, Action::SetCacheDays { device: me, days: 7 });
    state.lock().unwrap().orders.insert("phone".into(), vec![("b1".repeat(16), set), ("b2".repeat(16), days)]);
    app.step(&base, keys.clone(), &Opened::default()).await.unwrap();
    assert!(state.lock().unwrap().results.is_empty());
    let (_stop, stopped) = watch::channel(false);
    let session = crate::embedded::Session::start(&base, "family", iroh::RelayMode::Disabled, keys.clone(), stopped).await.unwrap();
    assert_eq!(session.console_mount(), Some(true));
    let running = Opened(Some(session));
    let report = phone::phone_report(&phone::RunningPools::snapshots(&running, &"02".repeat(16)), &phone::linked(&*keys).unwrap());
    let (reported, sent) = (&report.pools[0], serde_json::to_value(&report).unwrap());
    assert_eq!(report.kind, "phone");
    assert!(!reported.complete && reported.capacity.is_none() && reported.device_proof.is_some());
    assert_eq!(sent["pools"][0]["settings"], serde_json::json!({ "keep": "used", "limit": crate::settings::DEFAULT_CACHE, "mount": true, "can_set_copies": true, "extend": false, "short_bytes": 0, "history_days": 90 }));
    app.step(&base, keys.clone(), &running).await.unwrap();
    assert_eq!(state.lock().unwrap().results, [("b1".repeat(16), "done".to_owned()), ("b2".repeat(16), "refused".to_owned())]);
    assert_eq!(running.0.as_ref().unwrap().console_mount(), Some(false));
    let saved = crate::settings::load(&homes[0]).unwrap();
    assert_eq!((saved.cache, saved.offload, saved.recent, saved.cache_days), (Some(1 << 30), Some(true), Some(true), None));

    // Making one itself. Its recovery code goes to the console once the pool is open.
    let second = key();
    let make = order(None, second.device().public(), Action::CreatePool { name: "mine".into(), copies: Some(1), members: vec![member(&second, KeepMode::Used)] });
    state.lock().unwrap().orders.insert("phone".into(), vec![("b3".repeat(16), make)]);
    app.step(&base, keys.clone(), &running).await.unwrap();
    assert_eq!(state.lock().unwrap().results.last().unwrap(), &("b3".repeat(16), "done".to_owned()));
    let mine = base.join("pools/mine");
    assert!(mine.join("recovery.key").exists());
    let (_stop, stopped) = watch::channel(false);
    let session = crate::embedded::Session::start(&base, "mine", iroh::RelayMode::Disabled, keys.clone(), stopped).await.unwrap();
    app.step(&base, keys.clone(), &Opened(Some(session))).await.unwrap();
    assert!(!mine.join("recovery.key").exists());
    assert_eq!(state.lock().unwrap().backups.len(), 1);
    server.abort();
    for base in [computer, base] { std::fs::remove_dir_all(base).unwrap(); }
}
