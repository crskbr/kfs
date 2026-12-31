// SPDX-License-Identifier: MPL-2.0
//! Interactive adapter between the code exchange, local pools and service mailbox.
//! Only compiled when both optional pieces are selected.
use std::{collections::BTreeSet, fs, io::{self, IsTerminal, Write}, os::unix::fs::DirBuilderExt,
    path::Path, time::{Duration, Instant}};

use anyhow::{Context, Result, bail, ensure};
use iroh::RelayMode;
use kfs::{
    cli::{config::{Config, write_durable}, members::Role,
        node::{self, control::{Request, request}}},
    identity::Identity,
    pair::{self, Approver, Code, CounterState, Flow, Hello, LocalDevice, NewDevice, Offer, Outgoing, Pool, Status},
    service::{self, mailbox::Mailbox},
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use zeroize::Zeroizing;

const REQUEST_WAIT: Duration = Duration::from_secs(24 * 60 * 60);
const ATTEMPT_WAIT: Duration = Duration::from_secs(35);
const OFFER_WAIT: Duration = Duration::from_secs(90);
const COUNT_FILE: &str = "pair-counters.json";
const KEY_FILE: &str = "pair-keys.json";
const TIMEOUT: &str = "pairing timed out; try a fresh code";

#[derive(Serialize, Deserialize)]
struct SavedCounters { state: CounterState, opened: u64, name: String }

fn now(start: Instant) -> u64 { start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64 }

fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    Ok(())
}

fn save_counters(base: &Path, record: &SavedCounters) -> io::Result<()> {
    let data = serde_json::to_vec(record).map_err(io::Error::other)?;
    write_durable(&base.join(COUNT_FILE), &data).map_err(io::Error::other)
}

fn clear_counters(base: &Path) -> Result<()> {
    match fs::remove_file(base.join(COUNT_FILE)) {
        Ok(()) => fs::File::open(base)?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

async fn publish(mail: &Mailbox, id: [u8; 16], mut out: Outgoing, start: Instant) -> Result<()> {
    let due = out.not_before();
    if due > now(start) { tokio::time::sleep(Duration::from_millis(due - now(start))).await; }
    let bytes = out.take_bytes(now(start)).context("pairing message was sent too early")?;
    mail.post(id, &bytes).await?;
    Ok(())
}

async fn next_message(mail: &Mailbox, id: [u8; 16], side: &str, seen: &mut BTreeSet<u64>,
    timeout: Duration, stop: Option<&mut watch::Receiver<bool>>) -> Result<Vec<u8>> {
    let until = Instant::now() + timeout;
    let mut stop = stop;
    loop {
        ensure!(Instant::now() < until, "{TIMEOUT}");
        if stop.as_ref().is_some_and(|s| *s.borrow()) { bail!("pairing cancelled"); }
        let after = seen.iter().next_back().copied().unwrap_or(0);
        let poll = mail.messages(id, after);
        let mut rows = if let Some(ref mut stop) = stop {
            tokio::select! {
                rows = poll => rows?,
                _ = stop.wait_for(|s| *s) => bail!("pairing cancelled"),
            }
        } else { poll.await? };
        rows.sort_by_key(|row| row.0);
        let mut fresh = false;
        for (seq, from, machine, bytes) in rows {
            fresh |= seq > after;
            if !seen.insert(seq) || from != side || machine == mail.machine_id() { continue; }
            return Ok(bytes);
        }
        if !fresh { tokio::time::sleep(Duration::from_millis(100)).await; }
    }
}

fn hello(name: String) -> Hello {
    Hello { name, platform: std::env::consts::OS.to_string(), version: env!("CARGO_PKG_VERSION").to_string() }
}

pub async fn new_device(base: &Path, name: String, storage: bool, retry: bool,
    mut stop: watch::Receiver<bool>) -> Result<()> {
    private_dir(base)?;
    let lock = fs::File::open(base)?;
    lock.try_lock().context("pairing is already running in this home")?;
    let _lock = lock;
    let link = service::load(base)?.context("link this device first with `kfs up --service URL`")?;
    let mail = Mailbox::new(&link)?;
    if retry { return retry_pending(base).await; }
    let start = Instant::now();
    let flow = if storage { Flow::Storage } else { Flow::Personal };
    let mut saved = match fs::read(base.join(COUNT_FILE)) {
        Ok(raw) => Some(serde_json::from_slice::<SavedCounters>(&raw).context("damaged pairing counters")?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(record) = &saved {
        let ended = record.state.failures() >= 20 || NewDevice::restore(record.state.clone(),
            hello(record.name.clone()), now(start))?.status(now(start)) == Status::Ended;
        let expired = node::now_ms().saturating_sub(record.opened) >= REQUEST_WAIT.as_millis() as u64;
        if ended || expired {
            let _ = mail.close(record.state.request()).await;
            clear_counters(base)?;
            saved = None;
        }
    }
    let (mut device, mut record, opened) = if let Some(saved) = saved {
        ensure!(saved.state.flow() == flow, "an unfinished pairing request uses the other device type");
        ensure!(node::now_ms().saturating_sub(saved.opened) < REQUEST_WAIT.as_millis() as u64,
            "pairing request expired; start a new one");
        let rows = mail.list().await?;
        ensure!(rows.iter().any(|r| Mailbox::parse_id(&r.request_id).ok() == Some(saved.state.request())),
            "pairing request expired; start a new one");
        let device = NewDevice::restore(saved.state.clone(), hello(saved.name.clone()), now(start))?;
        (device, saved, false)
    } else {
        let device = NewDevice::new(flow, hello(name.clone()), now(start))?;
        let saved = SavedCounters { state: device.counters().clone(), opened: node::now_ms(), name };
        save_counters(base, &saved)?;
        mail.open(device.counters().request()).await?;
        (device, saved, true)
    };
    let id = device.counters().request();
    if opened { println!("Pairing request opened."); }
    println!("Code on this device: {}\nEnter it in `kfs approve` on a device you already use. Waiting…", device.code(now(start)).context("pairing request ended")?.as_str());
    let mut seen = BTreeSet::new();
    let mut incoming_begin = None;
    let result = async {
        loop {
            match device.status(now(start)) {
                Status::Ended => bail!("pairing attempt limit reached; start a new request"),
                Status::RefreshCode => {
                    device.rotate_code(now(start))?;
                    println!("Code replaced: {}", device.code(now(start)).context("code missing")?.as_str());
                }
                _ => {}
            }
            ensure!(node::now_ms().saturating_sub(record.opened) < REQUEST_WAIT.as_millis() as u64,
                "pairing request expired");
            let bytes = if let Some(bytes) = incoming_begin.take() { bytes } else {
                match next_message(&mail, id, "approver", &mut seen, Duration::from_secs(28), Some(&mut stop)).await {
                    Ok(bytes) => bytes,
                    Err(e) if e.to_string() == TIMEOUT => continue,
                    Err(e) => return Err(e),
                }
            };
            if bytes.first() != Some(&1) { continue; }
            let reply = match device.receive_begin(&bytes, now(start), |state| {
                record.state = state.clone();
                save_counters(base, &record)
            }) {
                Ok(out) => out,
                Err(pair::Error::Rejected) => continue,
                Err(e) => return Err(e.into()),
            };
            publish(&mail, id, reply, start).await?;
            let offer = loop {
                match next_message(&mail, id, "approver", &mut seen, OFFER_WAIT, Some(&mut stop)).await {
                    Ok(bytes) if bytes.first() == Some(&3) => {
                        match device.receive_offer(&bytes, now(start), |state| {
                            record.state = state.clone();
                            save_counters(base, &record)
                        }) {
                            Ok(offer) => break Some(offer),
                            Err(pair::Error::Rejected) => continue,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Ok(bytes) if bytes.first() == Some(&1) => {
                        device.abandon_attempt();
                        incoming_begin = Some(bytes);
                        break None;
                    }
                    Ok(_) => continue,
                    Err(e) if e.to_string() == TIMEOUT => { device.abandon_attempt(); break None; }
                    Err(e) => return Err(e),
                }
            };
            let Some(offer) = offer else { continue };
            match offer {
                Offer::Storage(pools) => {
                    for pool in pools {
                        let home = base.join("pools").join(&pool.name);
                        private_dir(&home)?;
                        let (name, _) = kfs::join_local(&home, Some(&pool.name), &pool.ticket, Some(record.name.clone()), None, None)?;
                        println!("Joining {name:?} as storage.");
                    }
                    println!("Run `kfs start` to connect to these pools.");
                }
                Offer::Personal(offer) => {
                    let mut configs = Vec::new();
                    for pool in &offer.pools {
                        let home = base.join("pools").join(&pool.name);
                        private_dir(&home)?;
                        let key_path = home.join(KEY_FILE);
                        let mut cfg: Config = if key_path.exists() {
                            serde_json::from_slice(&fs::read(&key_path)?)?
                        } else { Config::new(pool.id, pool.name.clone(), record.name.clone()) };
                        ensure!(cfg.pool == pool.id && cfg.name == pool.name && cfg.device == record.name,
                            "another pairing is pending for this pool");
                        cfg.peers = pool.admins.iter().map(|a| a.addr.clone()).collect();
                        configs.push((home, cfg));
                    }
                    let signing_keys: Vec<_> = configs.iter().map(|(_, cfg)| cfg.key()).collect();
                    let keys: Vec<_> = configs.iter().zip(&signing_keys).map(|((_, cfg), key)| LocalDevice {
                        pool: cfg.pool, device: cfg.as_device(), signing_key: key,
                    }).collect();
                    let devices = device.send_devices(&keys, |_| {
                        for (home, cfg) in &configs {
                            write_durable(&home.join(KEY_FILE), &serde_json::to_vec(cfg).map_err(io::Error::other)?)
                                .map_err(io::Error::other)?;
                        }
                        Ok(())
                    })?;
                    publish(&mail, id, devices, start).await?;
                    let proofs = loop {
                        let bytes = next_message(&mail, id, "approver", &mut seen, ATTEMPT_WAIT, Some(&mut stop)).await?;
                        if bytes.first() != Some(&5) { continue; }
                        if let Ok(proofs) = device.receive_proofs(&bytes) { break proofs; }
                    };
                    for (home, cfg) in configs {
                        let pool_proofs: Vec<_> = proofs.iter().filter(|p| p.pool == cfg.pool).cloned().collect();
                        match node::enroll_paired(&home, cfg, &pool_proofs, RelayMode::Disabled, node::Discovery::default()).await {
                            Ok(role) => {
                                fs::remove_file(home.join(KEY_FILE))?;
                                fs::File::open(&home)?.sync_all()?;
                                println!("Joined {:?} as {role}.", offer.pools.iter().find(|p| p.id == pool_proofs[0].pool).unwrap().name);
                            }
                            Err(e) if e.to_string().contains("enrollment permission changed") =>
                                println!("{:?}: {e:#}", home.file_name().unwrap_or_default()),
                            Err(e) => println!("Enrollment is pending for {:?}: {e:#}", home.file_name().unwrap_or_default()),
                        }
                    }
                    println!("Run `kfs start` to mount joined pools. Retry any pending enrollment with `kfs up --retry`.");
                }
            }
            return Ok(());
        }
    }.await;
    let _ = mail.close(id).await;
    clear_counters(base)?;
    result
}

async fn retry_pending(base: &Path) -> Result<()> {
    let mut any = false;
    for entry in fs::read_dir(base.join("pools")).into_iter().flatten() {
        let home = entry?.path();
        if !home.join("pair-pending.json").is_file() { continue; }
        any = true;
        let raw = fs::read(home.join("pair-pending.json"))?;
        let (cfg, proofs): (Config, Vec<pair::Enrollment>) = serde_json::from_slice(&raw)?;
        match node::enroll_paired(&home, cfg, &proofs, RelayMode::Disabled, node::Discovery::default()).await {
            Ok(role) => {
                if home.join(KEY_FILE).exists() { fs::remove_file(home.join(KEY_FILE))?; }
                fs::File::open(&home)?.sync_all()?;
                println!("Joined {:?} as {role}.", home.file_name().unwrap_or_default());
            }
            Err(e) => println!("Still waiting for an issuing admin for {:?}: {e:#}", home.file_name().unwrap_or_default()),
        }
    }
    ensure!(any, "no paired enrollment is pending");
    Ok(())
}

fn prompt(line: &str) -> Result<String> {
    print!("{line}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    ensure!(input.len() <= 128, "input too long");
    Ok(input.trim().to_owned())
}

fn prompt_code() -> Result<Zeroizing<String>> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = io::stdin();
    if !stdin.is_terminal() { return Ok(Zeroizing::new(prompt("Code shown on the new device: ")?)); }
    let original = tcgetattr(&stdin)?;
    let mut hidden = original.clone();
    hidden.local_modes.remove(LocalModes::ECHO);
    struct Restore<'a>(&'a io::Stdin, rustix::termios::Termios);
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = rustix::termios::tcsetattr(self.0, rustix::termios::OptionalActions::Now, &self.1);
        }
    }
    tcsetattr(&stdin, OptionalActions::Now, &hidden)?;
    let guard = Restore(&stdin, original);
    let answer = prompt("Code shown on the new device: ")?;
    drop(guard);
    println!();
    Ok(Zeroizing::new(answer))
}

async fn match_request(mail: Mailbox, id: [u8; 16], flow: Flow, code: &Code)
    -> Result<Option<(Approver, Hello)>> {
    let start = Instant::now();
    let (mut approver, begin) = Approver::begin(flow, id, code, now(start))?;
    publish(&mail, id, begin, start).await?;
    let mut seen = BTreeSet::new();
    let until = Instant::now() + ATTEMPT_WAIT;
    while Instant::now() < until {
        let bytes = match next_message(&mail, id, "new", &mut seen, ATTEMPT_WAIT, None).await {
            Ok(bytes) => bytes, Err(_) => break,
        };
        if !approver.matches_reply(&bytes) { continue; }
        return match approver.receive_reply(&bytes, now(start)) {
            Ok(hello) => Ok(Some((approver, hello))),
            Err(_) => Ok(None),
        };
    }
    Ok(None)
}

pub async fn approve(base: &Path, code_text: Option<String>, selected: Vec<String>, storage: bool) -> Result<()> {
    let link = service::load(base)?.context("link this device first with `kfs up --service URL`")?;
    let mail = Mailbox::new(&link)?;
    let code_text = match code_text { Some(code) => Zeroizing::new(code), None => prompt_code()? };
    Code::parse(&code_text).map_err(|_| anyhow::anyhow!("invalid pairing code"))?;
    let flow = if storage { Flow::Storage } else { Flow::Personal };
    let rows = mail.list().await?;
    ensure!(!rows.is_empty(), "there are no open pairing requests for this account");
    let mut tasks = tokio::task::JoinSet::new();
    for row in rows.into_iter().take(4) {
        if row.version != "2" || row.expires <= node::now_ms() { continue; }
        let id = Mailbox::parse_id(&row.request_id)?;
        let mail = mail.clone();
        let code = Code::parse(&code_text)?;
        tasks.spawn(async move { (id, match_request(mail, id, flow, &code).await) });
    }
    let mut matched = Vec::new();
    while let Some(row) = tasks.join_next().await {
        let (id, result) = row?;
        if let Ok(Some((approver, hello))) = result { matched.push((id, approver, hello)); }
    }
    ensure!(!matched.is_empty(), "wrong or expired code; check the new device's screen");
    ensure!(matched.len() == 1, "more than one request matched; stop and use a fresh code");
    let (id, mut approver, hello) = matched.pop().unwrap();
    println!("New device: {}\nPlatform: {}\nVersion: {}", hello.name, hello.platform, hello.version);
    println!("Only continue if the code came from a device in front of you.");
    let identity = if storage { None } else { Some(Identity::load(base)?) };
    let mut choices = Vec::new();
    for home in kfs::pool_homes(base)? {
        let view = request(&home, &Request::PairingView { user: identity.as_ref().map(Identity::id) }).await?;
        let name = view["name"].as_str().context("invalid local pool name")?.to_owned();
        if !selected.is_empty() && !selected.contains(&name) { continue; }
        let role: Role = serde_json::from_value(view["role"].clone())?;
        if storage && role != Role::Admin { continue; }
        if !storage && view["admins"].as_array().is_none_or(Vec::is_empty) {
            if role != Role::Admin {
                println!("{name:?}: ask an admin to allow your personal identity in this pool.");
                continue;
            }
            let chosen = prompt(&format!("{name:?} has no permission for this identity. Allow as reader, editor or admin? (blank to skip): "))?;
            let Some(grant_role) = (match chosen.as_str() {
                "reader" => Some(Role::Reader), "editor" => Some(Role::Editor), "admin" => Some(Role::Admin),
                "" => None, _ => bail!("choose reader, editor, admin or blank"),
            }) else { continue };
            choices.push((home, name, Some(grant_role)));
        } else { choices.push((home, name, None)); }
        ensure!(choices.len() <= 8, "choose at most eight pools");
    }
    ensure!(!choices.is_empty(), "no eligible pools were selected");
    for (_, name, grant) in &choices {
        match grant {
            Some(role) => println!("  {name}: allow this identity as {role}, then offer"),
            None => println!("  {name}: offer"),
        }
    }
    ensure!(prompt("Approve these pools? Type yes: ")? == "yes", "pairing cancelled");
    if storage {
        let mut tickets = Vec::new();
        for (home, _, _) in &choices {
            tickets.push(request(home, &Request::PairStorageInvite).await?.as_str()
                .context("invalid local storage invite")?.to_owned());
        }
        let refs: Vec<&str> = tickets.iter().map(String::as_str).collect();
        publish(&mail, id, approver.offer_storage(&refs)?, Instant::now()).await?;
        println!("Storage invite sent for {} pool(s).", choices.len());
    } else {
        let identity = identity.unwrap();
        let mut pools = Vec::new();
        for (home, name, grant) in choices {
            if let Some(role) = grant {
                request(&home, &Request::SetEnrollment { user: identity.id(), role: Some(role) }).await?;
            }
            let view = request(&home, &Request::PairingView { user: Some(identity.id()) }).await?;
            let admins = serde_json::from_value(view["admins"].clone())?;
            pools.push(Pool { id: serde_json::from_value(view["pool"].clone())?, name, admins });
        }
        let start = Instant::now();
        publish(&mail, id, approver.offer_personal(&identity, pools)?, start).await?;
        let mut seen = BTreeSet::new();
        loop {
            let bytes = next_message(&mail, id, "new", &mut seen, ATTEMPT_WAIT, None).await
                .map_err(|e| if e.to_string() == TIMEOUT {
                    anyhow::anyhow!("the new device did not answer; another approver may have finished first")
                } else { e })?;
            if bytes.first() != Some(&4) { continue; }
            let proofs = approver.receive_devices(&bytes, now(start), &identity)?;
            publish(&mail, id, proofs, start).await?;
            println!("Enrollment proofs sent. The new device is contacting an issuing admin.");
            break;
        }
    }
    Ok(())
}
