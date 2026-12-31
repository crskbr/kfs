// SPDX-License-Identifier: MPL-2.0
use iroh::{EndpointAddr, SecretKey, Signature};

use crate::{config::Invite, crypto::SealKey, identity::Identity};
use super::{
    wire::{self, Channel, Exchange, Kind, Pake}, *,
};

const NOW: u64 = 1_000;
const LIFE: u64 = 600_000;
const REQUEST: RequestId = [41; 16];

fn hello(name: &str) -> Hello {
    Hello { name: name.into(), platform: "macOS".into(), version: "0.1.3".into() }
}

fn pool(name: &str) -> Pool {
    Pool {
        id: SecretKey::generate().public(),
        name: name.into(),
        admins: (0..2).map(|i| Admin {
            addr: EndpointAddr::new(SecretKey::generate().public()),
            permission: [i; 32],
        }).collect(),
    }
}

fn ticket(pool: &Pool, role: Role) -> String {
    Ticket {
        pool: pool.id,
        name: pool.name.clone(),
        invite: Some(Invite { seed: [71; 32], role, expires: 900_000 }),
        peers: pool.admins.iter().map(|a| a.addr.clone()).collect(),
    }.encode()
}

fn new(flow: Flow) -> NewDevice {
    NewDevice::with_request(flow, REQUEST, hello("Private laptop"), NOW).unwrap()
}

fn begin(device: &NewDevice, flow: Flow) -> (Approver, Outgoing) {
    Approver::begin(flow, REQUEST, device.code(NOW).unwrap(), NOW + 1).unwrap()
}

fn reject<T>(result: Result<T>) {
    assert!(matches!(result, Err(Error::Rejected)));
}

fn accept(device: &mut NewDevice, message: &Outgoing) -> Outgoing {
    device.receive_begin(&message.bytes, NOW + 2, |_| Ok(())).unwrap()
}

struct Personal {
    person: Identity,
    pools: Vec<Pool>,
    keys: Vec<(SecretKey, SealKey)>,
}

impl Personal {
    fn new() -> Self {
        let pools = vec![pool("Private pool"), pool("Other private pool")];
        let keys = pools.iter().map(|_| (SecretKey::generate(), SealKey::generate())).collect();
        Self { person: Identity::generate("Alex").unwrap(), pools, keys }
    }

    fn local_devices(&self) -> Vec<LocalDevice<'_>> {
        self.pools.iter().zip(&self.keys).map(|(pool, (signing_key, seal))| LocalDevice {
            pool: pool.id, signing_key,
            device: Device { id: signing_key.public(), seal: seal.public(), name: "Private laptop".into() },
        }).collect()
    }

    fn offer(&self, approver: &mut Approver, reply: &Outgoing) -> Outgoing {
        approver.receive_reply(&reply.bytes, NOW + 3).unwrap();
        approver.offer_personal(&self.person, self.pools.clone()).unwrap()
    }

    fn devices(&self, device: &mut NewDevice, offer: &Outgoing) -> Outgoing {
        device.receive_offer(&offer.bytes, NOW + 4, |_| Ok(())).unwrap();
        device.send_devices(&self.local_devices(), |_| Ok(())).unwrap()
    }
}

#[test]
fn personal_flow_requires_confirmation_and_durable_saves() {
    let mut device = new(Flow::Personal);
    let code = Zeroizing::new(device.code(NOW).unwrap().as_str().to_owned());
    let fixture = Personal::new();
    let (mut approver, begin) = begin(&device, Flow::Personal);
    reject(approver.offer_personal(&fixture.person, fixture.pools.clone()));
    reject(device.send_devices(&fixture.local_devices(), |_| panic!("no offer")));
    assert_eq!(begin.not_before(), NOW + 251);

    let mut saved = Vec::new();
    let reply = device.receive_begin(&begin.bytes, NOW + 2, |state| {
        assert_eq!(state.failures(), 1);
        saved = postcard::to_stdvec(state).unwrap();
        Ok(())
    }).unwrap();
    assert_eq!(reply.not_before(), NOW + 252);
    assert_eq!(approver.receive_reply(&reply.bytes, NOW + 3).unwrap(), hello("Private laptop"));
    let offer = approver.offer_personal(&fixture.person, fixture.pools.clone()).unwrap();
    assert_eq!(offer.not_before(), NOW + 253);
    let chosen = device.receive_offer(&offer.bytes, NOW + 4, |state| {
        assert_eq!(state.failures(), 0);
        saved = postcard::to_stdvec(state).unwrap();
        Ok(())
    }).unwrap();
    let Offer::Personal(chosen) = chosen else { panic!("personal offer"); };
    assert_eq!(chosen.pools, fixture.pools);
    assert_eq!(chosen.user, fixture.person.id());
    assert!(device.code(NOW + 4).is_none());
    let state = postcard::from_bytes(&saved).unwrap();
    let restored = NewDevice::restore(state, hello("Private laptop"), NOW + 5).unwrap();
    assert_eq!(restored.status(NOW + 5), Status::Ended);
    let local = fixture.local_devices();
    assert!(matches!(device.send_devices(&local, |_| Err(io::Error::other("save"))), Err(Error::Persistence(_))));
    let devices = device.send_devices(&local, |keys| {
        assert_eq!(keys.len(), 2);
        Ok(())
    }).unwrap();
    assert_eq!(devices.not_before(), NOW + 254);
    let proofs = approver.receive_devices(&devices.bytes, NOW + 5, &fixture.person).unwrap();
    assert_eq!(proofs.not_before(), NOW + 255);
    let verified = device.receive_proofs(&proofs.bytes).unwrap();
    assert_eq!(verified.len(), 4);
    for (enrollment, (pool, admin, local)) in verified.iter().zip(
        fixture.pools.iter().zip(&local).flat_map(|(pool, local)| {
            pool.admins.iter().map(move |admin| (pool, admin, local))
        })
    ) {
        assert_eq!((enrollment.pool, &enrollment.admin, &enrollment.device), (pool.id, admin, &local.device));
        assert_eq!(enrollment.user, fixture.person.id());
        members::check_enrollment(pool.id, admin.addr.id, fixture.person.id(), &local.device,
                                  Some(admin.permission), &enrollment.proof).unwrap();
    }
    for bytes in [&begin.bytes, &reply.bytes, &offer.bytes, &devices.bytes, &proofs.bytes] {
        assert!(!bytes.windows(code.len()).any(|w| w == code.as_bytes()));
        assert!(!bytes.windows(chosen.pools[0].name.len()).any(|w| w == chosen.pools[0].name.as_bytes()));
        assert!(!bytes.windows(14).any(|w| w == b"Private laptop"));
        for pool in &fixture.pools {
            assert!(!bytes.windows(32).any(|w| w == pool.id.as_bytes()));
        }
    }
    reject(device.receive_proofs(&proofs.bytes));
    reject(approver.receive_devices(&devices.bytes, NOW + 6, &fixture.person));
}

#[test]
fn storage_flow_releases_only_storage_tickets() {
    let mut device = new(Flow::Storage);
    let code = Zeroizing::new(device.code(NOW).unwrap().as_str().to_owned());
    let pool = pool("Backup pool");
    let raw = Zeroizing::new(ticket(&pool, Role::Storage));
    let editor = Zeroizing::new(ticket(&pool, Role::Editor));
    let (mut approver, begin) = begin(&device, Flow::Storage);
    reject(approver.offer_storage(&[&raw]));
    let reply = accept(&mut device, &begin);
    approver.receive_reply(&reply.bytes, NOW + 3).unwrap();
    reject(approver.offer_storage(&[&editor]));
    reject(approver.offer_storage(&[&raw, &raw]));
    let offer = approver.offer_storage(&[&raw]).unwrap();
    let Offer::Storage(pools) = device.receive_offer(&offer.bytes, NOW + 4, |_| Ok(())).unwrap()
        else { panic!("storage offer"); };
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0].id, pool.id);
    assert_eq!(pools[0].name, pool.name);
    assert_eq!(*pools[0].ticket, *raw);
    assert_eq!(device.status(NOW + 4), Status::Ended);
    reject(device.send_devices(&[], |_| panic!("storage devices use tickets")));
    reject(approver.receive_devices(&offer.bytes, NOW + 5, &Identity::generate("Alex").unwrap()));
    for bytes in [&begin.bytes, &reply.bytes, &offer.bytes] {
        for secret in [code.as_bytes(), raw.as_bytes(), pool.name.as_bytes(), pool.id.as_bytes()] {
            assert!(!bytes.windows(secret.len()).any(|w| w == secret));
        }
    }
}

fn damaged(input: &[u8], i: usize) -> Vec<u8> {
    let mut bad = input.to_vec();
    if i < input.len() { bad[i] ^= 1; }
    else { bad.truncate(i - input.len()); }
    bad
}

#[test]
fn hostile_mailbox_flips_each_byte_and_truncates_each_step() {
    let fixture = Personal::new();
    let mut device = new(Flow::Personal);
    let (mut approver, start) = begin(&device, Flow::Personal);
    let reply = accept(&mut device, &start);
    let offer = fixture.offer(&mut approver, &reply);
    let devices = fixture.devices(&mut device, &offer);
    let proofs = approver.receive_devices(&devices.bytes, NOW + 5, &fixture.person).unwrap();

    for i in 0..2 * start.bytes.len() {
        let mut device = new(Flow::Personal);
        let (mut approver, start) = begin(&device, Flow::Personal);
        let bad = damaged(&start.bytes, i);
        let mut saves = 0;
        match device.receive_begin(&bad, NOW + 2, |state| {
            saves += 1;
            assert_eq!(state.failures(), 1);
            Ok(())
        }) {
            Err(Error::Rejected) => assert_eq!(saves, 0),
            Ok(reply) => {
                assert_eq!(saves, 1);
                reject(approver.receive_reply(&reply.bytes, NOW + 3));
            }
            Err(error) => panic!("{error}"),
        }
        reject(approver.offer_personal(&fixture.person, fixture.pools.clone()));
    }
    for i in 0..2 * reply.bytes.len() {
        let mut device = new(Flow::Personal);
        let (mut approver, start) = begin(&device, Flow::Personal);
        let reply = accept(&mut device, &start);
        reject(approver.receive_reply(&damaged(&reply.bytes, i), NOW + 3));
        reject(approver.offer_personal(&fixture.person, fixture.pools.clone()));
    }
    for i in 0..2 * offer.bytes.len() {
        let mut device = new(Flow::Personal);
        let (mut approver, start) = begin(&device, Flow::Personal);
        let reply = accept(&mut device, &start);
        let offer = fixture.offer(&mut approver, &reply);
        reject(device.receive_offer(&damaged(&offer.bytes, i), NOW + 4, |_| panic!("damaged offer saved")));
        reject(device.send_devices(&fixture.local_devices(), |_| panic!("damaged offer")));
    }

    // Failed authentication does not advance the last two steps, so use one
    // live recipient for the whole sweep and then deliver the correct message.
    let mut device = new(Flow::Personal);
    let (mut approver, start) = begin(&device, Flow::Personal);
    let reply = accept(&mut device, &start);
    let offer = fixture.offer(&mut approver, &reply);
    let devices = fixture.devices(&mut device, &offer);
    for i in 0..2 * devices.bytes.len() {
        reject(approver.receive_devices(&damaged(&devices.bytes, i), NOW + 5, &fixture.person));
    }
    let actual = approver.receive_devices(&devices.bytes, NOW + 5, &fixture.person).unwrap();
    assert_eq!(actual.bytes.len(), proofs.bytes.len());
    for i in 0..2 * actual.bytes.len() {
        reject(device.receive_proofs(&damaged(&actual.bytes, i)));
    }
    assert!(device.receive_proofs(&actual.bytes).is_ok());
}

#[test]
fn hostile_mailbox_damages_storage_offer() {
    let raw = Zeroizing::new(ticket(&pool("Storage pool"), Role::Storage));
    for i in 0.. {
        let mut device = new(Flow::Storage);
        let (mut approver, start) = begin(&device, Flow::Storage);
        let reply = accept(&mut device, &start);
        approver.receive_reply(&reply.bytes, NOW + 3).unwrap();
        let offer = approver.offer_storage(&[&raw]).unwrap();
        if i == 2 * offer.bytes.len() { break; }
        reject(device.receive_offer(&damaged(&offer.bytes, i), NOW + 4, |_| panic!("damaged offer saved")));
    }
}

#[test]
fn hostile_mailbox_replays_reorders_reflects_and_splices() {
    let fixture = Personal::new();
    let mut device = new(Flow::Personal);
    let (mut a, start) = begin(&device, Flow::Personal);
    let (mut other, other_start) = begin(&device, Flow::Personal);
    let (_, wrong_flow) = begin(&device, Flow::Storage);
    let (_, wrong_request) = Approver::begin(Flow::Personal, [42; 16], device.code(NOW).unwrap(), NOW).unwrap();
    for m in [&wrong_flow, &wrong_request] {
        reject(device.receive_begin(&m.bytes, NOW + 2, |_| panic!("wrong envelope")));
    }
    reject(a.receive_reply(&start.bytes, NOW + 2));
    reject(a.receive_devices(&start.bytes, NOW + 2, &fixture.person));
    let reply = accept(&mut device, &start);
    reject(device.receive_begin(&other_start.bytes, NOW + 2, |_| panic!("one attempt")));
    reject(device.receive_begin(&start.bytes, NOW + 2, |_| panic!("replay")));
    reject(other.receive_reply(&reply.bytes, NOW + 3));
    reject(device.receive_offer(&reply.bytes, NOW + 3, |_| panic!("reflection")));
    let offer = fixture.offer(&mut a, &reply);
    reject(a.receive_reply(&reply.bytes, NOW + 3));
    reject(a.receive_devices(&offer.bytes, NOW + 4, &fixture.person));
    reject(device.receive_proofs(&offer.bytes));
    let devices = fixture.devices(&mut device, &offer);
    reject(device.receive_offer(&offer.bytes, NOW + 4, |_| panic!("replay")));
    reject(device.receive_proofs(&devices.bytes));
    let proofs = a.receive_devices(&devices.bytes, NOW + 5, &fixture.person).unwrap();
    reject(a.receive_devices(&proofs.bytes, NOW + 5, &fixture.person));
    reject(device.receive_proofs(&offer.bytes));
    assert!(device.receive_proofs(&proofs.bytes).is_ok());

    // Relabel a Begin so it passes the outer header. The real approver must
    // still reject it when the mailbox rewrites Reply to match the old route.
    for (flow, request) in [(Flow::Storage, REQUEST), (Flow::Personal, [42; 16])] {
        let mut device = new(Flow::Personal);
        let (mut a, mut begin) = Approver::begin(flow, request, device.code(NOW).unwrap(), NOW).unwrap();
        begin.bytes[1] = Flow::Personal as u8;
        begin.bytes[2..18].copy_from_slice(&REQUEST);
        let mut reply = accept(&mut device, &begin);
        reply.bytes[1] = flow as u8;
        reply.bytes[2..18].copy_from_slice(&request);
        reject(a.receive_reply(&reply.bytes, NOW + 3));
    }
}

#[test]
fn wrong_code_never_authorizes_either_side() {
    let mut device = new(Flow::Personal);
    let (mut real, real_start) = begin(&device, Flow::Personal);
    let mut wrong = device.code(NOW).unwrap().0.clone();
    wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };
    let wrong = Code(wrong);
    let fake_exchange = Exchange { flow: Flow::Personal, request: REQUEST, attempt: [91; 16] };
    let (pake, y) = Pake::start(true, &wrong.0).unwrap();
    let fake_start = fake_exchange.encode(Kind::Begin, NOW, &[&y]).unwrap();
    let real_reply = accept(&mut device, &fake_start);
    let body = fake_exchange.body(&real_reply.bytes, Kind::Reply).unwrap();
    let (x, body) = body.split_first_chunk::<33>().unwrap();
    let (tag, _) = body.split_first_chunk::<32>().unwrap();
    let fake_channel = Channel::new(fake_exchange, x, &y, pake.finish(x).unwrap()).unwrap();
    reject(Channel::confirm(fake_channel.tag_n(), tag));
    assert_eq!(device.counters().failures(), 1);

    let (exchange, y) = Exchange::decode(&real_start.bytes, Kind::Begin, Flow::Personal, REQUEST).unwrap();
    let y = y.try_into().unwrap();
    let (pake, x) = Pake::start(false, &wrong.0).unwrap();
    let channel = Channel::new(exchange, &x, y, pake.finish(y).unwrap()).unwrap();
    let sealed = channel.seal(Kind::Reply, &hello("Pretend laptop")).unwrap();
    let fake_reply = exchange.encode(Kind::Reply, NOW, &[&x, channel.tag_n(), &sealed]).unwrap();
    reject(real.receive_reply(&fake_reply.bytes, NOW + 3));
    let sealed = fake_channel.seal(Kind::Offer, &()).unwrap();
    let fake_offer = fake_exchange.encode(Kind::Offer, NOW, &[fake_channel.tag_a(), &sealed]).unwrap();
    reject(device.receive_offer(&fake_offer.bytes, NOW + 4, |_| panic!("wrong session")));
}

#[test]
fn separate_authenticated_sessions_reject_spliced_bytes() {
    let fixture = Personal::new();
    let mut device = new(Flow::Personal);
    let (mut real, real_start) = begin(&device, Flow::Personal);
    let (mut other, fake_start) = begin(&device, Flow::Personal);
    let fake_hello = hello("Other laptop");
    let (exchange, y) = Exchange::decode(&real_start.bytes, Kind::Begin, Flow::Personal, REQUEST).unwrap();
    let y = y.try_into().unwrap();
    let (pake, x) = Pake::start(false, &device.code(NOW).unwrap().0).unwrap();
    let channel = Channel::new(exchange, &x, y, pake.finish(y).unwrap()).unwrap();
    let sealed = channel.seal(Kind::Reply, &fake_hello).unwrap();
    let independent = exchange.encode(Kind::Reply, NOW, &[&x, channel.tag_n(), &sealed]).unwrap();
    assert_eq!(real.receive_reply(&independent.bytes, NOW).unwrap(), fake_hello);
    let offer = real.offer_personal(&fixture.person, fixture.pools.clone()).unwrap();
    let reply = accept(&mut device, &fake_start);
    assert!(other.receive_reply(&reply.bytes, NOW + 3).is_ok());
    let mut moved = offer.bytes;
    moved[18..34].copy_from_slice(&fake_start.bytes[18..34]);
    reject(device.receive_offer(&moved, NOW + 4, |_| panic!("other transcript")));
    let own_offer = other.offer_personal(&fixture.person, fixture.pools.clone()).unwrap();
    assert!(device.receive_offer(&own_offer.bytes, NOW + 4, |_| Ok(())).is_ok());
}

#[test]
fn durable_limits_restart_expiry_and_save_failure() {
    let mut device = new(Flow::Personal);
    let mut saved = Vec::new();
    let (_, first) = begin(&device, Flow::Personal);
    assert!(matches!(
        device.receive_begin(&first.bytes, NOW + 2, |state| {
            saved = postcard::to_stdvec(state).unwrap();
            Err(io::Error::other("uncertain write"))
        }),
        Err(Error::Persistence(_))
    ));
    assert_eq!(device.counters().failures(), 1);
    reject(device.receive_begin(&first.bytes, NOW + 2, |_| panic!("already charged")));
    let state = postcard::from_bytes(&saved).unwrap();
    device = NewDevice::restore(state, hello("Laptop after restart"), NOW).unwrap();
    reject(device.receive_begin(&first.bytes, NOW + 2, |_| panic!("already charged")));
    assert_eq!(device.counters().failures(), 1);

    for total in 2..=20 {
        let code_before = Zeroizing::new(device.code(NOW).unwrap().as_str().to_owned());
        let (_, start) = begin(&device, Flow::Personal);
        let reply = device.receive_begin(&start.bytes, NOW + 2, |state| {
            saved = postcard::to_stdvec(state).unwrap();
            assert_eq!(state.failures(), total);
            Ok(())
        }).unwrap();
        assert_eq!(reply.not_before(), NOW + 252);
        assert_eq!(device.status(NOW + 2), Status::Active);
        reject(device.rotate_code(NOW + 2));
        device.abandon_attempt();
        if total == 20 {
            assert_eq!(device.status(NOW + 2), Status::Ended);
        } else if (total - 1) % 5 == 0 {
            assert_eq!(device.status(NOW + 2), Status::RefreshCode);
            let old = code_before;
            let (_, fresh) = Approver::begin(Flow::Personal, REQUEST, &Code::parse(&old).unwrap(), NOW).unwrap();
            reject(device.receive_begin(&fresh.bytes, NOW + 2, |_| panic!("rotation required")));
            device.rotate_code(NOW).unwrap();
            assert_ne!(device.code(NOW).unwrap().as_str(), *old);
        } else {
            assert_eq!(device.status(NOW + 2), Status::Ready);
        }
    }
    let restored = NewDevice::restore(postcard::from_bytes(&saved).unwrap(), hello("Laptop"), NOW).unwrap();
    assert_eq!(restored.counters().failures(), 20);
    assert_eq!(restored.status(NOW), Status::Ended);

    let mut device = new(Flow::Personal);
    let (_, start) = begin(&device, Flow::Personal);
    assert_eq!(device.status(NOW + LIFE - 1), Status::Ready);
    assert_eq!(device.status(NOW + LIFE), Status::RefreshCode);
    reject(device.receive_begin(&start.bytes, NOW + LIFE, |_| panic!("expired")));
    device.rotate_code(NOW + LIFE).unwrap();
    assert_eq!(device.status(NOW + LIFE), Status::Ready);
}

#[test]
fn garbage_and_size_checks_and_code_input() {
    assert_eq!(Code::parse("oI-l 2aZ").unwrap().as_str(), "0112AZ");
    for bad in ["", "12345", "1234567", "12345U", "12345\t", "👋123456"] { reject(Code::parse(bad)); }
    let fixture = Personal::new();
    let mut device = new(Flow::Personal);
    let (mut approver, mut start) = begin(&device, Flow::Personal);
    let blank = vec![0; MAX_MESSAGE + 1];
    for bytes in [&blank[..], &blank[..MAX_MESSAGE], &blank[..12], &blank[..0], b"garbage"] {
        reject(approver.receive_reply(bytes, NOW + 3));
        reject(device.receive_begin(bytes, NOW + 2, |_| panic!("garbage")));
    }
    start.bytes.push(0);
    reject(device.receive_begin(&start.bytes, NOW + 2, |_| panic!("trailing byte")));
    start.bytes.pop();
    let mut reply = accept(&mut device, &start);
    reply.bytes.push(0);
    reject(approver.receive_reply(&reply.bytes, NOW + 3));
    reply.bytes.pop();
    approver.receive_reply(&reply.bytes, NOW + 3).unwrap();
    let mut pools = fixture.pools.clone();
    pools.resize_with(9, || pool("Extra"));
    reject(approver.offer_personal(&fixture.person, pools));
    let mut pools = fixture.pools.clone();
    pools[0].name = "../unsafe".into();
    reject(approver.offer_personal(&fixture.person, pools));
    let mut pools = fixture.pools.clone();
    pools[0].admins.extend((0..3).map(|_| Admin { addr: pool("extra").admins.remove(0).addr, permission: [7; 32] }));
    reject(approver.offer_personal(&fixture.person, pools));
    reject(NewDevice::with_request(Flow::Personal, REQUEST, hello("bad\nname"), NOW));
}

#[test]
fn padding_keeps_short_and_long_names_in_the_same_bucket() {
    let fixture = Personal::new();
    let mut sizes = vec![];
    for name in ["x", &"y".repeat(64)] {
        let mut device = NewDevice::with_request(Flow::Personal, REQUEST, hello(name), NOW).unwrap();
        let (mut approver, start) = begin(&device, Flow::Personal);
        let reply = accept(&mut device, &start);
        approver.receive_reply(&reply.bytes, NOW + 3).unwrap();
        let mut pools = fixture.pools.clone();
        pools[0].name = name.into();
        let offer = approver.offer_personal(&fixture.person, pools).unwrap();
        sizes.push((reply.bytes.len(), offer.bytes.len()));
        assert!(!offer.bytes.windows(64).any(|w| w == name.as_bytes()));
    }
    assert_eq!(sizes[0], sizes[1]);
}

#[test]
fn authenticated_payload_with_trailing_data_or_invalid_proof_is_rejected() {
    let fixture = Personal::new();
    let mut device = new(Flow::Personal);
    let exchange = Exchange { flow: Flow::Personal, request: REQUEST, attempt: [19; 16] };
    let (pake, y) = Pake::start(true, &device.code(NOW).unwrap().0).unwrap();
    let start = exchange.encode(Kind::Begin, NOW + 250, &[&y]).unwrap();
    let reply = accept(&mut device, &start);
    let body = exchange.body(&reply.bytes, Kind::Reply).unwrap();
    let (x, _) = body.split_first_chunk::<33>().unwrap();
    let channel = Channel::new(exchange, x, &y, pake.finish(x).unwrap()).unwrap();
    let offer = PersonalOffer { user: fixture.person.id(), pools: fixture.pools.clone() };
    let sealed = channel.seal(Kind::Offer, &offer).unwrap();
    let mut plaintext = channel.open(Kind::Offer, &sealed).unwrap();
    let old = u16::from_le_bytes(plaintext[..2].try_into().unwrap());
    plaintext[..2].copy_from_slice(&(old + 1).to_le_bytes());
    reject(wire::payload::<PersonalOffer>(&plaintext));
    let offer = exchange.encode(Kind::Offer, NOW, &[channel.tag_a(), &sealed]).unwrap();
    let _ = fixture.devices(&mut device, &offer);
    let good: Vec<_> = fixture.pools.iter().zip(fixture.local_devices()).flat_map(|(pool, local)| {
        pool.admins.iter().map(move |admin| {
            members::enrollment_message(pool.id, admin.addr.id, &local.device, Some(admin.permission)).unwrap()
        })
    }).map(|message| fixture.person.signing_key().sign(&message)).collect();
    let sealed = channel.seal(Kind::Proofs, &good).unwrap();
    let mut plain = channel.open(Kind::Proofs, &sealed).unwrap();
    assert!(wire::payload::<Vec<Signature>>(&plain).is_ok());
    *plain.last_mut().unwrap() = 1;
    reject(wire::payload::<Vec<Signature>>(&plain));

    for bad in ["wrong", "swapped", "missing", "valid"] {
        let mut proofs = good.clone();
        match bad {
            "wrong" => proofs[0] = fixture.person.signing_key().sign(b"not an enrollment"),
            "swapped" => proofs.swap(0, 1),
            "missing" => { proofs.pop(); }
            _ => {}
        }
        let sealed = channel.seal(Kind::Proofs, &proofs).unwrap();
        let message = exchange.encode(Kind::Proofs, NOW, &[&sealed]).unwrap();
        let result = device.receive_proofs(&message.bytes);
        if bad == "valid" { assert_eq!(result.unwrap().len(), good.len()); } else { reject(result); }
    }
}

#[test]
fn authenticated_approver_cannot_send_a_non_storage_invite_in_storage_flow() {
    let mut device = new(Flow::Storage);
    let exchange = Exchange { flow: Flow::Storage, request: REQUEST, attempt: [23; 16] };
    let (pake, y) = Pake::start(true, &device.code(NOW).unwrap().0).unwrap();
    let start = exchange.encode(Kind::Begin, NOW + 250, &[&y]).unwrap();
    let reply = accept(&mut device, &start);
    let body = exchange.body(&reply.bytes, Kind::Reply).unwrap();
    let (x, _) = body.split_first_chunk::<33>().unwrap();
    let channel = Channel::new(exchange, x, &y, pake.finish(x).unwrap()).unwrap();
    let raw = Zeroizing::new(ticket(&pool("Pool"), Role::Reader));
    let sealed = channel.seal(Kind::Offer, &vec![raw.as_str()]).unwrap();
    let offer = exchange.encode(Kind::Offer, NOW, &[channel.tag_a(), &sealed]).unwrap();
    reject(device.receive_offer(&offer.bytes, NOW + 4, |state| {
        assert_eq!(state.failures(), 0);
        Ok(())
    }));
    assert_eq!(device.status(NOW + 4), Status::Ended);
}

#[test]
fn authenticated_new_device_must_sign_its_record_for_this_pool_and_transcript() {
    let device = new(Flow::Personal);
    let fixture = Personal::new();
    let (mut approver, start) = begin(&device, Flow::Personal);
    let (exchange, y) = Exchange::decode(&start.bytes, Kind::Begin, Flow::Personal, REQUEST).unwrap();
    let y = y.try_into().unwrap();
    let (pake, x) = Pake::start(false, &device.code(NOW).unwrap().0).unwrap();
    let channel = Channel::new(exchange, &x, y, pake.finish(y).unwrap()).unwrap();
    let sealed = channel.seal(Kind::Reply, &hello("Private laptop")).unwrap();
    let reply = exchange.encode(Kind::Reply, NOW, &[&x, channel.tag_n(), &sealed]).unwrap();
    approver.receive_reply(&reply.bytes, NOW + 3).unwrap();
    let local = fixture.local_devices();
    let _ = approver.offer_personal(&fixture.person, fixture.pools.clone()).unwrap();
    let wrong_identity = Identity::generate("Other person").unwrap();
    for case in ["identity", "count", "order", "duplicate", "pool", "transcript",
                 "signature", "name", "zero", "low order", "valid"] {
        let mut signed = Vec::new();
        for (i, local) in local.iter().enumerate() {
            let mut record = local.device.clone();
            let mut transcript = channel.transcript;
            let mut pool = local.pool;
            let mut signer = local.signing_key;
            if i == 0 {
                match case {
                    "pool" => pool = fixture.pools[1].id,
                    "transcript" => transcript[0] ^= 1,
                    "signature" => signer = wrong_identity.signing_key(),
                    "name" => record.name = "Unapproved laptop".into(),
                    "zero" => record.seal = [0; 32],
                    "low order" => { record.seal = [0; 32]; record.seal[0] = 1; }
                    _ => {}
                }
            }
            let message = wire::device_message(&transcript, pool, &record).unwrap();
            signed.push(wire::SignedDevice { device: record, signature: signer.sign(&message) });
        }
        match case {
            "count" => { signed.pop(); }
            "order" => signed.swap(0, 1),
            "duplicate" => {
                signed[1].device = signed[0].device.clone();
                let message = wire::device_message(&channel.transcript, local[1].pool, &signed[1].device).unwrap();
                signed[1].signature = local[0].signing_key.sign(&message);
            }
            _ => {}
        }
        let sealed = channel.seal(Kind::Devices, &signed).unwrap();
        let devices = exchange.encode(Kind::Devices, NOW, &[&sealed]).unwrap();
        let identity = if case == "identity" { &wrong_identity } else { &fixture.person };
        let result = approver.receive_devices(&devices.bytes, NOW + 5, identity);
        if case == "valid" { assert!(result.is_ok()); } else { reject(result); }
    }
}

#[test]
fn damaged_offer_and_failed_save_leave_the_genuine_offer_retryable() {
    let fixture = Personal::new();
    for damage in ["flip", "truncate", "save"] {
        let mut device = new(Flow::Personal);
        let (mut approver, start) = begin(&device, Flow::Personal);
        let reply = accept(&mut device, &start);
        let offer = fixture.offer(&mut approver, &reply);
        let mut bytes = offer.bytes.clone();
        let result = match damage {
            "flip" | "truncate" => {
                if damage == "flip" { *bytes.last_mut().unwrap() ^= 1; } else { bytes.pop(); }
                let mut saved = false;
                let result = device.receive_offer(&bytes, NOW + 4, |_| { saved = true; Ok(()) });
                assert!(!saved, "{damage}");
                result
            }
            _ => device.receive_offer(&bytes, NOW + 4, |_| Err(io::Error::other("save failed"))),
        };
        assert!(result.is_err());
        assert_eq!(device.counters().failures(), 1, "{damage}");
        assert_eq!(device.status(NOW + 4), Status::Active);
        assert!(device.receive_offer(&offer.bytes, NOW + 5, |_| Ok(())).is_ok());
    }
}

#[test]
fn observed_expiry_survives_clock_rollback() {
    let mut device = new(Flow::Personal);
    let (_, start) = begin(&device, Flow::Personal);
    assert_eq!(device.status(NOW + LIFE), Status::RefreshCode);
    assert_eq!(device.status(NOW), Status::RefreshCode);
    reject(device.receive_begin(&start.bytes, NOW, |_| panic!("expired")));
    device.rotate_code(NOW).unwrap();
    assert_eq!(device.status(NOW), Status::Ready);
}

#[test]
fn hello_rejects_unsafe_display_fields() {
    for invalid in [" lead", "trail ", "same\u{202e}name", "line\u{2028}break", "line\u{2029}break", "left\u{2066}right", "right\u{200f}left", "arabic\u{061c}mark"] {
        for field in 0..3 {
            let mut value = hello("Laptop");
            *[&mut value.name, &mut value.platform, &mut value.version][field] = invalid.into();
            reject(value.check());
        }
    }
}

#[test]
fn local_device_must_match_the_approved_name_and_have_a_usable_seal() {
    let fixture = Personal::new();
    let mut device = new(Flow::Personal);
    let (mut approver, start) = begin(&device, Flow::Personal);
    let reply = accept(&mut device, &start);
    let offer = fixture.offer(&mut approver, &reply);
    device.receive_offer(&offer.bytes, NOW + 4, |_| Ok(())).unwrap();
    for bad in ["different name", "zero key", "low-order key"] {
        let mut keys = fixture.local_devices();
        match bad {
            "different name" => keys[0].device.name = "Different name".into(),
            "zero key" => keys[0].device.seal = [0; 32],
            _ => { keys[0].device.seal = [0; 32]; keys[0].device.seal[0] = 1; }
        }
        let mut saved = false;
        reject(device.send_devices(&keys, |_| { saved = true; Ok(()) }));
        assert!(!saved, "{bad}");
    }
}

#[test]
fn new_request_and_outgoing_are_ready_once_at_the_deadline() {
    let new = || NewDevice::new(Flow::Personal, hello("Laptop"), NOW).unwrap();
    let device = new();
    assert_ne!(device.counters().request(), new().counters().request());
    let (_, mut start) = Approver::begin(
        Flow::Personal, device.counters().request(), device.code(NOW).unwrap(), NOW,
    ).unwrap();
    assert_eq!(start.not_before(), NOW + 250);
    assert!(start.take_bytes(NOW + 249).is_none());
    let bytes = start.take_bytes(NOW + 250).unwrap();
    assert_eq!(Exchange::decode(&bytes, Kind::Begin, Flow::Personal, device.counters().request())
        .unwrap().0.request, device.counters().request());
    assert!(start.take_bytes(NOW + 251).is_none());
}

#[test]
fn confirmation_on_the_fifth_and_twentieth_charges_still_works() {
    let fixture = Personal::new();
    for last in [5, 20] {
        let mut device = new(Flow::Personal);
        for attempt in 1..=last {
            let (mut approver, start) = begin(&device, Flow::Personal);
            let reply = accept(&mut device, &start);
            if attempt == last {
                let offer = fixture.offer(&mut approver, &reply);
                let mut wrong_flow = offer.bytes.clone();
                wrong_flow[1] = Flow::Storage as u8;
                reject(device.receive_offer(&wrong_flow, NOW + 4, |_| panic!("wrong flow")));
                assert!(device.receive_offer(&offer.bytes, NOW + 4, |state| {
                    assert_eq!(state.failures(), last - 1);
                    Ok(())
                }).is_ok());
            } else {
                device.abandon_attempt();
                if attempt % 5 == 0 { device.rotate_code(NOW).unwrap(); }
            }
        }
        assert_eq!(device.counters().failures(), last - 1);
    }
}

#[test]
fn restore_rejects_malformed_counter_state() {
    for (seen, confirmed) in [
        (vec![], true),
        (vec![[1; 16], [1; 16]], false),
        ((0..21).map(|i| [i; 16]).collect(), false),
    ] {
        let bytes = postcard::to_stdvec(&(REQUEST, Flow::Personal, seen, confirmed)).unwrap();
        let counters = postcard::from_bytes(&bytes).unwrap();
        reject(NewDevice::restore(counters, hello("Laptop"), NOW));
    }
}

#[test]
fn an_unrepresentable_offer_deadline_never_changes_the_saved_state() {
    let fixture = Personal::new();
    let start_ms = u64::MAX - LIFE;
    let mut device = NewDevice::with_request(Flow::Personal, REQUEST, hello("Private laptop"), start_ms).unwrap();
    let (mut approver, start) = Approver::begin(Flow::Personal, REQUEST, device.code(start_ms).unwrap(), start_ms).unwrap();
    let reply = device.receive_begin(&start.bytes, start_ms + 1, |_| Ok(())).unwrap();
    let offer = fixture.offer(&mut approver, &reply);
    reject(device.receive_offer(&offer.bytes, u64::MAX - 1, |_| panic!("deadline overflows")));
    assert_eq!(device.counters().failures(), 1);
    assert_eq!(device.status(u64::MAX - 1), Status::Active);
    assert!(device.receive_offer(&offer.bytes, u64::MAX - 251, |_| Ok(())).is_ok());
}
