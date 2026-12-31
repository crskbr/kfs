// SPDX-License-Identifier: MPL-2.0
//! Interactive adapter between the code exchange, local pools and service mailbox.
//! Only compiled when both optional pieces are selected.
use std::{
    collections::{BTreeSet, VecDeque},
    fmt,
    fs,
    future::Future,
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use iroh::{EndpointId, RelayMode};
use puddle::{
    cli::{
        config::{Config, write_durable},
        layout,
        members::{Log, Role},
        node::{
            self, EnrollPairedError,
            control::{Request, request},
        },
    },
    identity::Identity,
    pair::{
        self, Approver, Code, CounterState, Enrollment, Flow, Hello, LocalDevice, NewDevice, Offer,
        Outgoing, PersonalOffer, Pool, Status, StoragePool,
    },
    service::{
        self,
        mailbox::{Mailbox, MailboxError, MailboxResult, OpenRequest},
    },
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::domains;

const LOCK_FILE: &str = "pairing.lock";
const COUNT_FILE: &str = "pair-counters.json";
const KEY_FILE: &str = "pair-keys.json";
const PENDING_FILE: &str = "pair-pending.json";
const MAX_PAIR_FILE: u64 = 64 * 1024;

#[derive(Clone, Copy)]
struct Timing {
    request_wait: Duration,
    poll_wait: Duration,
    attempt_wait: Duration,
    offer_wait: Duration,
    idle_sleep: Duration,
    retry_base: Duration,
    retry_max: Duration,
    retry_attempts: usize,
}

impl Timing {
    const fn production() -> Self {
        Self {
            request_wait: Duration::from_secs(24 * 60 * 60),
            poll_wait: Duration::from_secs(28),
            attempt_wait: Duration::from_secs(35),
            offer_wait: Duration::from_secs(90),
            idle_sleep: Duration::from_millis(100),
            retry_base: Duration::from_millis(500),
            retry_max: Duration::from_secs(4),
            retry_attempts: 5,
        }
    }
}

#[derive(Debug)]
enum PairingError {
    Timeout,
    Cancelled,
    Expired,
    AttemptLimit,
    RequestMissing,
    Mailbox(MailboxError),
    Protocol(pair::Error),
    Other(anyhow::Error),
}

impl PairingError {
    fn from_mailbox(err: MailboxError) -> Self {
        match err {
            MailboxError::Missing => Self::RequestMissing,
            other => Self::Mailbox(other),
        }
    }
}

impl fmt::Display for PairingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("pairing timed out; try a fresh code"),
            Self::Cancelled => f.write_str("pairing cancelled"),
            Self::Expired => f.write_str("pairing request expired; start a new one"),
            Self::AttemptLimit => f.write_str("pairing attempt limit reached; start a new request"),
            Self::RequestMissing => f.write_str("pairing request is no longer open on the service; run `puddle up --code` again"),
            Self::Mailbox(e) => fmt::Display::fmt(e, f),
            Self::Protocol(e) => fmt::Display::fmt(e, f),
            Self::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for PairingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Mailbox(e) => Some(e),
            Self::Protocol(e) => Some(e),
            Self::Other(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

impl From<pair::Error> for PairingError {
    fn from(err: pair::Error) -> Self { Self::Protocol(err) }
}

impl From<anyhow::Error> for PairingError {
    fn from(err: anyhow::Error) -> Self { Self::Other(err) }
}

type RawMessage = (u64, String, String, Vec<u8>);

trait MailboxApi: Clone + Send + Sync + 'static {
    fn machine_id(&self) -> &str;
    fn open(&self, id: [u8; 16]) -> impl Future<Output = MailboxResult<()>> + Send;
    fn list(&self) -> impl Future<Output = MailboxResult<Vec<OpenRequest>>> + Send;
    fn post(&self, id: [u8; 16], bytes: &[u8]) -> impl Future<Output = MailboxResult<u64>> + Send;
    fn messages(&self, id: [u8; 16], after: u64, wait: Duration) -> impl Future<Output = MailboxResult<Vec<RawMessage>>> + Send;
    fn close(&self, id: [u8; 16]) -> impl Future<Output = MailboxResult<()>> + Send;
}

impl MailboxApi for Mailbox {
    fn machine_id(&self) -> &str { Mailbox::machine_id(self) }
    fn open(&self, id: [u8; 16]) -> impl Future<Output = MailboxResult<()>> + Send { Mailbox::open(self, id) }
    fn list(&self) -> impl Future<Output = MailboxResult<Vec<OpenRequest>>> + Send { Mailbox::list(self) }
    fn post(&self, id: [u8; 16], bytes: &[u8]) -> impl Future<Output = MailboxResult<u64>> + Send { Mailbox::post(self, id, bytes) }
    fn messages(&self, id: [u8; 16], after: u64, wait: Duration) -> impl Future<Output = MailboxResult<Vec<RawMessage>>> + Send { Mailbox::messages(self, id, after, wait) }
    fn close(&self, id: [u8; 16]) -> impl Future<Output = MailboxResult<()>> + Send { Mailbox::close(self, id) }
}

#[derive(Serialize, Deserialize)]
struct SavedCounters {
    state: CounterState,
    opened: u64,
    name: String,
    #[serde(default = "default_open")]
    open: bool,
}

fn default_open() -> bool { true }

fn now(start: Instant) -> u64 { start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64 }

fn private_dir(path: &Path) -> Result<()> {
    let root = if path.parent().is_some_and(|p| p.file_name().is_some_and(|n| n == "pairing")) {
        path.parent().unwrap().parent().context("no pairing home")?
    } else if path.file_name().is_some_and(|n| n == "pairing") {
        path.parent().context("no pairing home")?
    } else { path };
    if !root.exists() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(root)?;
    }
    if path == root { return Ok(()); }
    let mut current = root.join("pairing");
    loop {
        match fs::create_dir(&current) {
            Ok(()) => fs::File::open(current.parent().unwrap())?.sync_all()?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {},
            Err(e) => return Err(e.into()),
        }
        let meta = current.symlink_metadata()?;
        ensure!(meta.is_dir() && !meta.file_type().is_symlink(), "pairing directory is a symbolic link");
        fs::set_permissions(&current, fs::Permissions::from_mode(0o700))?;
        if current == path { break; }
        current = path.to_owned();
    }
    Ok(())
}

fn lock_pairing(base: &Path) -> Result<fs::File> {
    private_dir(base)?;
    let path = base.join(LOCK_FILE);
    ensure!(!path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()), "invalid pairing lock");
    let file = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => bail!("pairing is already running in this home"),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

fn save_counters(base: &Path, record: &SavedCounters, link: Option<&service::StoredLink>) -> io::Result<()> {
    let data = serde_json::to_vec(record).map_err(io::Error::other)?;
    if let Some(link) = link {
        service::save_pairing_counters_if_link(base, link, &data).map_err(io::Error::other)
    } else {
        write_durable(&base.join(COUNT_FILE), &data).map_err(io::Error::other)
    }
}

fn remove_if_present(dir: &Path, file: &str) -> Result<()> {
    match fs::remove_file(dir.join(file)) {
        Ok(()) => fs::File::open(dir)?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn clear_counters(base: &Path) -> Result<()> {
    remove_if_present(base, COUNT_FILE)
}

async fn sleep_or_stop(dur: Duration, stop: Option<&mut watch::Receiver<bool>>) -> std::result::Result<(), PairingError> {
    if let Some(stop) = stop {
        if *stop.borrow() { return Err(PairingError::Cancelled); }
        if dur.is_zero() { return Ok(()); }
        tokio::select! {
            _ = tokio::time::sleep(dur) => Ok(()),
            _ = stop.wait_for(|s| *s) => Err(PairingError::Cancelled),
        }
    } else {
        if !dur.is_zero() { tokio::time::sleep(dur).await; }
        Ok(())
    }
}

async fn with_retry<T, F, Fut>(
    timing: Timing,
    deadline: Option<Instant>,
    mut stop: Option<&mut watch::Receiver<bool>>,
    mut op: F,
) -> std::result::Result<T, PairingError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = MailboxResult<T>>,
{
    let mut delay = timing.retry_base;
    let attempts = timing.retry_attempts.max(1);
    for attempt in 0..attempts {
        if stop.as_ref().is_some_and(|s| *s.borrow()) {
            return Err(PairingError::Cancelled);
        }
        let call = op();
        let res = if let Some(ref mut stop) = stop {
            tokio::select! {
                r = call => r,
                _ = stop.wait_for(|s| *s) => return Err(PairingError::Cancelled),
            }
        } else {
            call.await
        };
        match res {
            Ok(v) => return Ok(v),
            Err(e) if e.is_transient() && attempt + 1 < attempts => {
                let wait = if let Some(until) = deadline {
                    let rem = until.saturating_duration_since(Instant::now());
                    if rem.is_zero() { return Err(PairingError::Mailbox(e)); }
                    delay.min(rem)
                } else {
                    delay
                };
                sleep_or_stop(wait, stop.as_deref_mut()).await?;
                delay = delay.saturating_mul(2).min(timing.retry_max);
            }
            Err(e) => return Err(PairingError::from_mailbox(e)),
        }
    }
    unreachable!()
}

async fn publish<M: MailboxApi>(
    mail: &M,
    id: [u8; 16],
    mut out: Outgoing,
    start: Instant,
    timing: Timing,
    mut stop: Option<&mut watch::Receiver<bool>>,
) -> std::result::Result<(), PairingError> {
    while now(start) < out.not_before() {
        let wait = Duration::from_millis(out.not_before() - now(start));
        sleep_or_stop(wait, stop.as_deref_mut()).await?;
    }
    let bytes = out.take_bytes(now(start))
        .ok_or_else(|| PairingError::Other(anyhow::anyhow!("pairing message was sent too early")))?;
    with_retry(timing, None, stop, || mail.post(id, &bytes)).await?;
    Ok(())
}

#[derive(Default)]
struct Inbox {
    seen: BTreeSet<u64>,
    queued: VecDeque<RawMessage>,
}

fn ensure_pairing_link(base: &Path, expected: Option<&service::StoredLink>) -> std::result::Result<(), PairingError> {
    if let Some(link) = expected
        && !service::pairing_link_is_current(base, link)?
    {
        return Err(PairingError::Other(anyhow::anyhow!(
            "service link ended or changed; pairing stopped"
        )));
    }
    Ok(())
}

impl Inbox {
    async fn next_message<M: MailboxApi>(
        &mut self,
        mail: &M,
        id: [u8; 16],
        side: &str,
        timeout: Duration,
        timing: Timing,
        mut stop: Option<&mut watch::Receiver<bool>>,
        link: Option<(&Path, &service::StoredLink)>,
    ) -> std::result::Result<Vec<u8>, PairingError> {
        let until = Instant::now() + timeout;
        loop {
            if let Some((base, expected)) = link {
                ensure_pairing_link(base, Some(expected))?;
            }
            while let Some((_, from, machine, bytes)) = self.queued.pop_front() {
                if from != side || machine == mail.machine_id() { continue; }
                return Ok(bytes);
            }
            if stop.as_ref().is_some_and(|s| *s.borrow()) {
                return Err(PairingError::Cancelled);
            }
            let rem = until.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(PairingError::Timeout);
            }
            let after = self.seen.iter().next_back().copied().unwrap_or(0);
            let poll_wait = rem.min(timing.poll_wait).min(Duration::from_secs(20));
            let mut rows = tokio::time::timeout(rem,
                with_retry(timing, Some(until), stop.as_deref_mut(), || mail.messages(id, after, poll_wait)))
                .await.map_err(|_| PairingError::Timeout)??;
            if let Some((base, expected)) = link {
                ensure_pairing_link(base, Some(expected))?;
            }
            rows.sort_by_key(|row| row.0);
            let mut fresh = false;
            for row in rows {
                fresh |= row.0 > after;
                if self.seen.insert(row.0) {
                    self.queued.push_back(row);
                }
            }
            if !self.queued.is_empty() { continue; }
            if !fresh {
                let wait = timing.idle_sleep.min(until.saturating_duration_since(Instant::now()));
                if wait.is_zero() { return Err(PairingError::Timeout); }
                sleep_or_stop(wait, stop.as_deref_mut()).await?;
            }
        }
    }
}

fn hello(name: String) -> Hello {
    Hello { name, platform: std::env::consts::OS.to_string(), version: env!("CARGO_PKG_VERSION").to_string() }
}

fn existing_pools(base: &Path) -> Result<Vec<(PathBuf, EndpointId, String)>> {
    let mut out = Vec::new();
    for home in layout::private_homes(base)? {
        let (pool, name) = puddle::cli::pool_metadata(&home)?;
        out.push((home, pool, name));
    }
    Ok(out)
}

fn load_pair_keys(home: &Path) -> Result<Option<Config>> {
    let path = home.join(KEY_FILE);
    if !path.try_exists()? { return Ok(None); }
    let raw = private_record(&path)?;
    Ok(Some(serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("pending pairing keys are damaged"))?))
}

fn load_pair_pending(home: &Path) -> Result<Option<(Config, Vec<Enrollment>)>> {
    let path = home.join(PENDING_FILE);
    if !path.try_exists()? { return Ok(None); }
    let raw = private_record(&path)?;
    Ok(Some(serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("pending pairing is damaged"))?))
}

fn private_record(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_file() && meta.permissions().mode() & 0o077 == 0,
        "pending pairing file must be private");
    let mut raw = Zeroizing::new(Vec::new());
    fs::File::open(path)?.take(MAX_PAIR_FILE + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64 <= MAX_PAIR_FILE, "pending pairing file is too large");
    Ok(raw)
}

fn pending_home_cfg(home: &Path) -> Result<Option<Config>> {
    if let Some(cfg) = load_pair_keys(home)? { return Ok(Some(cfg)); }
    if let Some((cfg, _)) = load_pair_pending(home)? { return Ok(Some(cfg)); }
    Ok(None)
}

fn stage_home(base: &Path, pool: EndpointId) -> Result<PathBuf> {
    puddle::cli::leave::pairing_stage(base, pool)
}

fn clear_stage(stage: &Path) -> Result<()> {
    puddle::cli::leave::clear_pairing_stage(stage)
}

/// A file `write_durable` had not finished when puddle stopped.
fn is_unfinished(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| n.starts_with(".puddle-") && n.ends_with(".tmp"))
}

fn final_pair_home(base: &Path, cfg: &Config) -> Result<PathBuf> {
    ensure!(!base.join("pools").symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()),
        "pools directory is a symbolic link");
    for (_, id, name) in existing_pools(base)? {
        if id != cfg.pool && names_collide(&name, &cfg.name) {
            bail!("a different pool already uses the name {:?}; pairing remains pending", cfg.name);
        }
    }
    let mut home = layout::new_home(base, &cfg.name, None)?;
    if home == base && base_is_occupied(base)? {
        let member = base.join("members.bin");
        let same_partial = !base.join("config.json").try_exists()?
            && member.try_exists()?
            && Log::decode(cfg.pool, &fs::read(&member)?).is_ok()
            && !base.join("leaving").try_exists()?
            && !base.join("pending-enrollment.json").try_exists()?
            && !base.join("enrolling/config.json").try_exists()?;
        if !same_partial { home = base.join("pools").join(&cfg.name); }
    }
    ensure!(!home.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()),
        "pool name is a symbolic link; pairing remains pending");
    if home != base && home.exists() {
        ensure!(home.is_dir(), "pool name is in use; pairing remains pending");
        for entry in fs::read_dir(&home)? {
            let entry = entry?;
            ensure!(matches!(entry.file_name().to_str(), Some("pool.lock" | "members.bin")) || is_unfinished(&entry.file_name()),
                "pool name is in use; pairing remains pending");
            ensure!(entry.file_type()?.is_file(), "pool name is in use; pairing remains pending");
        }
    }
    Ok(home)
}

/// Create the pool home of an admitted device. A run that stopped partway may have left a
/// member log and unfinished files, but no config, so nothing in it is in use.
fn publish_home(base: &Path, cfg: &Config, log: &Log) -> Result<()> {
    let home = final_pair_home(base, cfg)?;
    let members = home.join("members.bin");
    if members.try_exists()? {
        // The pool may have changed since, so only its identity has to match.
        ensure!(Log::decode(cfg.pool, &fs::read(&members)?).is_ok(),
            "pool home contains another pool's member log; pairing remains pending");
    }
    if home != base && home.is_dir() {
        for entry in fs::read_dir(&home)? {
            let entry = entry?;
            if is_unfinished(&entry.file_name()) { fs::remove_file(entry.path())?; }
        }
    }
    cfg.init(&home, log).context("pool was admitted but its name is in use; pairing remains pending")
}

async fn enroll_and_publish(base: &Path, stage: &Path, cfg: Config, proofs: Vec<Enrollment>,
    relay: RelayMode, discovery: node::Discovery) -> Result<Role> {
    ensure!(stage == stage_home(base, cfg.pool)?, "wrong pairing staging directory");
    private_dir(stage)?;
    let record = Zeroizing::new(serde_json::to_vec(&(&cfg, &proofs))?);
    write_durable(&stage.join(PENDING_FILE), &record)?;
    for (home, id, _) in existing_pools(base)? {
        if id == cfg.pool {
            let saved = Config::load(&home)?;
            ensure!(saved.as_device() == cfg.as_device(), "this pool is already joined with a different device key");
            let log = Log::decode(cfg.pool, &fs::read(home.join("members.bin"))?)?;
            let Some(role) = log.view().role(&cfg.key().public()) else {
                clear_stage(stage)?;
                bail!("joined device no longer has a role; ask an admin before pairing again");
            };
            clear_stage(stage)?;
            return Ok(role);
        }
    }
    let (log, role) = match node::enroll_paired(&cfg, &proofs, relay, discovery).await {
        Ok(admitted) => admitted,
        Err(err) if err.downcast_ref::<EnrollPairedError>() == Some(&EnrollPairedError::PermissionChanged) => {
            clear_stage(stage)?;
            return Err(err);
        }
        Err(err) => return Err(err),
    };
    publish_home(base, &cfg, &log)?;
    clear_stage(stage)?;
    Ok(role)
}

fn names_collide(a: &str, b: &str) -> bool {
    let (na, nb) = (layout::nfc(a), layout::nfc(b));
    na == nb || (cfg!(target_os = "macos") && na.eq_ignore_ascii_case(&nb))
}

fn check_offered_name(base: &Path, name: &str, pool: EndpointId, admins: &[EndpointId]) -> Result<()> {
    if admins.is_empty() { return domains::check_local_name(base, name, pool, None); }
    let mut last = None;
    for &admin in admins {
        match domains::check_local_name(base, name, pool, Some(admin)) {
            Ok(()) => return Ok(()),
            Err(err) => last = Some(err),
        }
    }
    Err(last.context("no offered admin matches the saved domain")?)
}

fn base_is_occupied(base: &Path) -> Result<bool> {
    Ok(base.join("config.json").try_exists()?
        || base.join("members.bin").try_exists()?
        || base.join("leaving").try_exists()?
        || base.join("pending-enrollment.json").try_exists()?
        || base.join("enrolling").join("config.json").try_exists()?
        || base.join(KEY_FILE).try_exists()?
        || base.join(PENDING_FILE).try_exists()?)
}

/// Validate a pool offered during pairing and pick its home directory without
/// creating any directory or touching existing files.
fn plan_offer_home(
    base: &Path,
    existing: &[(PathBuf, EndpointId, String)],
    used_base: &mut bool,
    planned_homes: &mut BTreeSet<PathBuf>,
    planned_names: &mut Vec<String>,
    pool_id: EndpointId,
    pool_name: &str,
    admins: &[EndpointId],
    personal_device: Option<&str>,
) -> Result<(PathBuf, Option<Config>)> {
    ensure!(!base.join("pools").symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()),
        "pools directory is a symbolic link");
    layout::validate(pool_name)?;
    check_offered_name(base, pool_name, pool_id, admins)?;
    for (_, existing_id, existing_name) in existing {
        if *existing_id == pool_id {
            bail!("pool {pool_name:?} is already joined on this device");
        }
        if names_collide(existing_name, pool_name) {
            bail!("a different pool already uses the name {pool_name:?}");
        }
    }
    if planned_names.iter().any(|n| names_collide(n, pool_name)) {
        bail!("duplicate pool name {pool_name:?} in pairing offer");
    }

    // For personal pairing, reuse an existing pending home for this exact pool and device.
    let mut matched: Option<(PathBuf, Config)> = None;
    if let Some(dev_name) = personal_device {
        for candidate in [base.to_owned(), base.join("pools").join(pool_name)] {
            if candidate.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) { continue; }
            if candidate.join("config.json").try_exists()? || candidate.join("leaving").try_exists()? { continue; }
            if let Some(cfg) = pending_home_cfg(&candidate)? {
                if cfg.pool == pool_id && cfg.name == pool_name && cfg.device == dev_name {
                    matched = Some((candidate, cfg));
                    break;
                }
                if names_collide(&cfg.name, pool_name) {
                    bail!("another pairing is pending for {pool_name:?}");
                }
            }
        }
    } else if !base.join("config.json").try_exists()? {
        if let Some(cfg) = pending_home_cfg(base)? && names_collide(&cfg.name, pool_name) {
            bail!("another pairing is pending for {pool_name:?}");
        }
    }

    let (home, resumed_cfg) = if let Some((home, cfg)) = matched {
        (home, Some(cfg))
    } else {
        let mut home = layout::new_home(base, pool_name, None)?;
        if home == base && (*used_base || base_is_occupied(base)?) {
            home = base.join("pools").join(pool_name);
        }
        (home, None)
    };

    ensure!(!planned_homes.contains(&home), "pool path conflict for {pool_name:?}");
    ensure!(!home.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()),
        "pool path for {pool_name:?} is a symbolic link");

    if home.try_exists()? {
        if home != base {
            ensure!(home.is_dir(), "path for pool {pool_name:?} already exists and is not a directory");
        }
        if home.join("config.json").try_exists()? {
            if let Ok((id, _)) = puddle::cli::pool_metadata(&home) && id == pool_id {
                bail!("pool {pool_name:?} is already joined on this device");
            }
            bail!("a different pool already uses the name {pool_name:?}");
        }
        if home.join("leaving").try_exists()? {
            bail!("a pool named {pool_name:?} is being left");
        }
        if home.join("pending-enrollment.json").try_exists()?
            || home.join("enrolling").join("config.json").try_exists()? {
            bail!("another enrollment is pending for {pool_name:?}");
        }
        if resumed_cfg.is_none()
            && (home.join(KEY_FILE).try_exists()? || home.join(PENDING_FILE).try_exists()?) {
            bail!("another pairing is pending for {pool_name:?}");
        }
    }

    if home == base { *used_base = true; }
    planned_homes.insert(home.clone());
    planned_names.push(pool_name.to_owned());
    Ok((home, resumed_cfg))
}

enum ExchangeOutcome {
    Storage { pools: Vec<StoragePool>, device_name: String },
    PersonalRefused { refusals: Vec<(String, anyhow::Error)> },
    Personal { accepted: Vec<(PathBuf, Config)>, refusals: Vec<(String, anyhow::Error)>, proofs: Vec<Enrollment> },
}

type EnrollFuture<'a> = Pin<Box<dyn Future<Output = Result<Role>> + Send + 'a>>;

pub async fn new_device(
    base: &Path,
    name: String,
    storage: bool,
    retry: bool,
    relay: RelayMode,
    discovery: node::Discovery,
    stop: watch::Receiver<bool>,
) -> Result<()> {
    let _lock = lock_pairing(base)?;
    if retry {
        return retry_pending_with(base, |home, cfg, proofs| {
            let relay = relay.clone();
            let base = base.to_path_buf();
            Box::pin(async move { enroll_and_publish(&base, home, cfg, proofs, relay, discovery).await })
        }).await;
    }
    let link = service::load(base)?.context("link this device first with `puddle up --service URL`")?;
    let mail = Mailbox::new(&link)?;
    new_device_with(
        base,
        &mail,
        name,
        storage,
        Timing::production(),
        stop,
        |opened| if opened { println!("Pairing request opened."); },
        |replaced, code| {
            if replaced {
                println!("Code replaced: {code}");
            } else {
                println!("Code on this device: {code}\nEnter it in `puddle approve` on a device you already use. Waiting…");
            }
        },
        |home, cfg, proofs| {
            let relay = relay.clone();
            let base = base.to_path_buf();
            Box::pin(async move { enroll_and_publish(&base, home, cfg, proofs, relay, discovery).await })
        },
    ).await
}

#[allow(clippy::too_many_arguments)]
async fn new_device_with<M, FOpen, FCode, FEnroll>(
    base: &Path,
    mail: &M,
    name: String,
    storage: bool,
    timing: Timing,
    mut stop: watch::Receiver<bool>,
    mut on_open: FOpen,
    mut on_code: FCode,
    mut enroll: FEnroll,
) -> Result<()>
where
    M: MailboxApi,
    FOpen: FnMut(bool),
    FCode: FnMut(bool, &str),
    for<'a> FEnroll: FnMut(&'a Path, Config, Vec<Enrollment>) -> EnrollFuture<'a>,
{
    let start = Instant::now();
    let flow = if storage { Flow::Storage } else { Flow::Personal };
    let expected_link = service::load(base)?;
    if let Some(link) = &expected_link {
        ensure!(link.is_active(), "the service link has ended; run `puddle up` again");
    }
    let save = |record: &SavedCounters| save_counters(base, record, expected_link.as_ref());
    let mut saved = if base.join(COUNT_FILE).try_exists()? {
        let raw = private_record(&base.join(COUNT_FILE))?;
        Some(serde_json::from_slice::<SavedCounters>(&raw).context("damaged pairing counters")?)
    } else { None };
    if let Some(record) = &saved {
        let ended = NewDevice::restore(record.state.clone(), hello(record.name.clone()), now(start))?
            .status(now(start)) == Status::Ended;
        let expired = node::now_ms().saturating_sub(record.opened) >= timing.request_wait.as_millis() as u64;
        if ended || expired {
            let _ = mail.close(record.state.request()).await;
            clear_counters(base)?;
            saved = None;
        }
    }

    let (mut device, mut record, opened) = if let Some(mut saved) = saved {
        ensure!(saved.state.flow() == flow, "an unfinished pairing request uses the other device type");
        let rows = match with_retry(timing, None, Some(&mut stop), || mail.list()).await {
            Ok(rows) => rows,
            Err(PairingError::Cancelled) => {
                let _ = mail.close(saved.state.request()).await;
                clear_counters(base)?;
                return Err(PairingError::Cancelled.into());
            }
            Err(e) => return Err(e.into()),
        };
        let present = rows.iter().any(|r| Mailbox::parse_id(&r.request_id).ok() == Some(saved.state.request()));
        let opened = if present {
            if !saved.open {
                saved.open = true;
                save(&saved)?;
            }
            false
        } else if !saved.open && saved.state.failures() == 0 {
            match with_retry(timing, None, Some(&mut stop), || mail.open(saved.state.request())).await {
                Ok(()) => {}
                Err(PairingError::Cancelled) => {
                    let _ = mail.close(saved.state.request()).await;
                    clear_counters(base)?;
                    return Err(PairingError::Cancelled.into());
                }
                Err(e) => return Err(e.into()),
            }
            saved.open = true;
            save(&saved)?;
            true
        } else {
            clear_counters(base)?;
            return Err(PairingError::RequestMissing.into());
        };
        let device = NewDevice::restore(saved.state.clone(), hello(saved.name.clone()), now(start))?;
        (device, saved, opened)
    } else {
        let device = NewDevice::new(flow, hello(name.clone()), now(start))?;
        let mut saved = SavedCounters { state: device.counters().clone(), opened: node::now_ms(), name, open: false };
        save(&saved)?;
        match with_retry(timing, None, Some(&mut stop), || mail.open(saved.state.request())).await {
            Ok(()) => {}
            Err(PairingError::Cancelled) => {
                let _ = mail.close(saved.state.request()).await;
                clear_counters(base)?;
                return Err(PairingError::Cancelled.into());
            }
            Err(e) => return Err(e.into()),
        }
        saved.open = true;
        save(&saved)?;
        (device, saved, true)
    };

    let id = device.counters().request();
    on_open(opened);
    on_code(false, device.code(now(start)).context("pairing request ended")?.as_str());

    let mut inbox = Inbox::default();
    let mut incoming_begin: Option<Vec<u8>> = None;
    let link_check = expected_link.as_ref().map(|link| (base, link));
    let exchange: std::result::Result<ExchangeOutcome, PairingError> = async {
        loop {
            ensure_pairing_link(base, expected_link.as_ref())?;
            match device.status(now(start)) {
                Status::Ended => return Err(PairingError::AttemptLimit),
                Status::RefreshCode => {
                    device.rotate_code(now(start))?;
                    incoming_begin = None;
                    on_code(true, device.code(now(start)).context("code missing")?.as_str());
                }
                _ => {}
            }
            if node::now_ms().saturating_sub(record.opened) >= timing.request_wait.as_millis() as u64 {
                return Err(PairingError::Expired);
            }
            let bytes = if let Some(bytes) = incoming_begin.take() { bytes } else {
                match inbox.next_message(mail, id, "approver", timing.poll_wait, timing, Some(&mut stop), link_check).await {
                    Ok(bytes) => bytes,
                    Err(PairingError::Timeout) => continue,
                    Err(e) => return Err(e),
                }
            };
            if bytes.first() != Some(&1) { continue; }
            let reply = match device.receive_begin(&bytes, now(start), |state| {
                record.state = state.clone();
                save(&record)
            }) {
                Ok(out) => out,
                Err(pair::Error::Rejected) => continue,
                Err(e) => return Err(PairingError::Protocol(e)),
            };
            publish(mail, id, reply, start, timing, Some(&mut stop)).await?;

            let offer_until = Instant::now() + timing.offer_wait;
            let offer = loop {
                let rem = offer_until.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    device.abandon_attempt();
                    break None;
                }
                match inbox.next_message(mail, id, "approver", rem, timing, Some(&mut stop), link_check).await {
                    Ok(bytes) if bytes.first() == Some(&3) => {
                        match device.receive_offer(&bytes, now(start), |state| {
                            record.state = state.clone();
                            save(&record)
                        }) {
                            Ok(offer) => break Some(offer),
                            Err(pair::Error::Rejected) => continue,
                            Err(e) => return Err(PairingError::Protocol(e)),
                        }
                    }
                    Ok(bytes) if device.is_fresh_begin(&bytes) => {
                        device.abandon_attempt();
                        incoming_begin = Some(bytes);
                        break None;
                    }
                    Ok(_) => continue,
                    Err(PairingError::Timeout) => {
                        device.abandon_attempt();
                        break None;
                    }
                    Err(e) => return Err(e),
                }
            };
            let Some(offer) = offer else { continue };
            match offer {
                Offer::Storage(pools) => {
                    return Ok(ExchangeOutcome::Storage { pools, device_name: record.name.clone() });
                }
                Offer::Personal(offer) => {
                    let (accepted, refusals, all_configs) = plan_personal_offer(base, &offer, &record.name)?;
                    if accepted.is_empty() {
                        return Ok(ExchangeOutcome::PersonalRefused { refusals });
                    }
                    let signing_keys: Vec<_> = all_configs.iter().map(Config::key).collect();
                    let keys: Vec<_> = all_configs.iter().zip(&signing_keys).map(|(cfg, key)| LocalDevice {
                        pool: cfg.pool, device: cfg.as_device(), signing_key: key,
                    }).collect();
                    let devices = device.send_devices(&keys, |_| {
                        for (home, cfg) in &accepted {
                            private_dir(home).map_err(io::Error::other)?;
                            let raw = Zeroizing::new(serde_json::to_vec(cfg).map_err(io::Error::other)?);
                            write_durable(&home.join(KEY_FILE), &raw).map_err(io::Error::other)?;
                        }
                        Ok(())
                    })?;
                    drop(keys);
                    drop(signing_keys);
                    drop(all_configs);
                    publish(mail, id, devices, start, timing, Some(&mut stop)).await?;
                    let proofs_until = Instant::now() + timing.attempt_wait;
                    let proofs = loop {
                        let rem = proofs_until.saturating_duration_since(Instant::now());
                        if rem.is_zero() { return Err(PairingError::Timeout); }
                        let bytes = inbox.next_message(mail, id, "approver", rem, timing, Some(&mut stop), link_check).await?;
                        if bytes.first() != Some(&5) { continue; }
                        if let Ok(proofs) = device.receive_proofs(&bytes) { break proofs; }
                    };
                    for (home, cfg) in &accepted {
                        let selected: Vec<_> = proofs.iter().filter(|p: &&Enrollment| p.pool == cfg.pool
                            && cfg.peers.iter().any(|peer| peer.id == p.admin.addr.id)).cloned().collect();
                        let raw = Zeroizing::new(serde_json::to_vec(&(&cfg, &selected)).map_err(anyhow::Error::from)?);
                        write_durable(&home.join(PENDING_FILE), &raw)?;
                    }
                    return Ok(ExchangeOutcome::Personal { accepted, refusals, proofs });
                }
            }
        }
    }.await;

    let outcome = match exchange {
        Ok(outcome) => {
            let _ = mail.close(id).await;
            clear_counters(base)?;
            outcome
        }
        Err(err @ (PairingError::Cancelled | PairingError::Expired | PairingError::AttemptLimit | PairingError::Timeout)) => {
            let _ = mail.close(id).await;
            clear_counters(base)?;
            return Err(err.into());
        }
        Err(err @ PairingError::RequestMissing) => {
            clear_counters(base)?;
            return Err(err.into());
        }
        Err(err) => {
            // Preserve counters on transient or permanent service/protocol errors so
            // rerunning resumes the same request and attempt limit.
            return Err(err.into());
        }
    };

    match outcome {
        ExchangeOutcome::Storage { pools, device_name } => {
            apply_storage_offer(base, pools, &device_name)
        }
        ExchangeOutcome::PersonalRefused { refusals } => {
            for (pool_name, err) in &refusals {
                eprintln!("{pool_name:?}: {err:#}");
            }
            bail!("{} pool(s) could not be joined", refusals.len());
        }
        ExchangeOutcome::Personal { accepted, refusals, proofs } => {
            apply_personal_offer(base, accepted, refusals, proofs, &mut enroll).await
        }
    }
}

fn plan_personal_offer(
    base: &Path,
    offer: &PersonalOffer,
    device_name: &str,
) -> Result<(Vec<(PathBuf, Config)>, Vec<(String, anyhow::Error)>, Vec<Config>)> {
    let existing = existing_pools(base)?;
    let mut planned_names: Vec<String> = Vec::new();
    let mut accepted = Vec::new();
    let mut refusals = Vec::new();
    let mut all_configs = Vec::with_capacity(offer.pools.len());

    for pool in &offer.pools {
        let admin_ids: Vec<EndpointId> = pool.admins.iter().map(|a| a.addr.id).collect();
        let planned = (|| -> Result<(PathBuf, Option<Config>)> {
            layout::validate(&pool.name)?;
            ensure!(!planned_names.iter().any(|name| names_collide(name, &pool.name)),
                "duplicate pool name in pairing offer");
            check_offered_name(base, &pool.name, pool.id, &admin_ids)?;
            let stage = stage_home(base, pool.id)?;
            let previous = pending_home_cfg(&stage)?;
            for (home, id, name) in &existing {
                if *id == pool.id {
                    ensure!(previous.as_ref().is_some_and(|cfg| Config::load(home)
                        .is_ok_and(|joined| joined.as_device() == cfg.as_device())),
                        "this pool is already joined");
                } else {
                    ensure!(!names_collide(name, &pool.name),
                        "a different pool already uses this name");
                }
            }
            if let Some(cfg) = &previous {
                ensure!(cfg.pool == pool.id && cfg.name == pool.name && cfg.device == device_name,
                    "another pairing is pending for this pool");
            }
            planned_names.push(pool.name.clone());
            Ok((stage, previous))
        })();
        match planned {
            Ok((home, resumed)) => {
                let mut cfg = resumed.unwrap_or_else(|| Config::new(pool.id, pool.name.clone(), device_name.to_owned()));
                let saved_admin = if domains::canonical(&pool.name).is_ok() {
                    domains::binding(base, &pool.name, Some(pool.id), None)?.map(|binding| binding.admin)
                } else { None };
                cfg.peers = pool.admins.iter().filter(|a| saved_admin.is_none_or(|id| a.addr.id == id))
                    .map(|a| a.addr.clone()).collect();
                all_configs.push(cfg.clone());
                accepted.push((home, cfg));
            }
            Err(err) => {
                refusals.push((pool.name.clone(), err));
                // Ephemeral in-memory placeholder only used if other pools in this offer proceed;
                // never persisted and never enrolled.
                all_configs.push(Config::new(pool.id, pool.name.clone(), device_name.to_owned()));
            }
        }
    }
    Ok((accepted, refusals, all_configs))
}

fn apply_storage_offer(base: &Path, pools: Vec<StoragePool>, device_name: &str) -> Result<()> {
    let existing = existing_pools(base)?;
    let mut used_base = false;
    let mut planned_homes = BTreeSet::new();
    let mut planned_names = Vec::new();
    let mut joined = 0usize;
    let mut failed = 0usize;

    for pool in pools {
        let home = match plan_offer_home(
            base, &existing, &mut used_base, &mut planned_homes, &mut planned_names,
            pool.id, &pool.name, &[], None,
        ) {
            Ok((home, _)) => home,
            Err(err) => {
                eprintln!("{:?}: {err:#}", pool.name);
                failed += 1;
                continue;
            }
        };
        match puddle::join_local(&home, Some(&pool.name), &pool.ticket, Some(device_name.to_owned()), None, None) {
            Ok((name, _)) => {
                println!("Joining {name:?} as storage.");
                joined += 1;
            }
            Err(err) => {
                eprintln!("{:?}: {err:#}", pool.name);
                failed += 1;
            }
        }
    }
    if joined > 0 {
        println!("Run `puddle start` to connect to these pools.");
    }
    if failed > 0 {
        bail!("{failed} pool(s) could not be joined");
    }
    Ok(())
}

async fn apply_personal_offer<FEnroll>(
    _base: &Path,
    accepted: Vec<(PathBuf, Config)>,
    refusals: Vec<(String, anyhow::Error)>,
    proofs: Vec<Enrollment>,
    enroll: &mut FEnroll,
) -> Result<()>
where
    for<'a> FEnroll: FnMut(&'a Path, Config, Vec<Enrollment>) -> EnrollFuture<'a>,
{
    let mut joined = 0usize;
    let mut pending = 0usize;
    let mut failed = refusals.len();

    for (pool_name, err) in &refusals {
        eprintln!("{pool_name:?}: {err:#}");
    }

    for (home, cfg) in accepted {
        let pool_name = cfg.name.clone();
        let pool_proofs: Vec<_> = proofs.iter().filter(|p| p.pool == cfg.pool
            && cfg.peers.iter().any(|peer| peer.id == p.admin.addr.id)).cloned().collect();
        match enroll(&home, cfg.clone(), pool_proofs).await {
            Ok(role) => {
                clear_stage(&home)?;
                println!("Joined {pool_name:?} as {role}.");
                joined += 1;
            }
            Err(err) if err.downcast_ref::<EnrollPairedError>() == Some(&EnrollPairedError::PermissionChanged) => {
                clear_stage(&home)?;
                eprintln!("{pool_name:?}: {err:#}");
                failed += 1;
            }
            Err(err) => {
                if home.join(PENDING_FILE).is_file() {
                    remove_if_present(&home, KEY_FILE)?;
                    eprintln!("Enrollment is pending for {pool_name:?}: {err:#}");
                    pending += 1;
                } else {
                    eprintln!("{pool_name:?}: {err:#}");
                    failed += 1;
                }
            }
        }
    }

    if joined > 0 {
        println!("Run `puddle start` to mount joined pools.");
    }
    finish_pool_summary(pending, failed)
}

fn finish_pool_summary(pending: usize, failed: usize) -> Result<()> {
    match (pending, failed) {
        (0, 0) => Ok(()),
        (p, 0) => bail!("{p} enrollment(s) are pending; retry with `puddle up --retry`"),
        (0, f) => bail!("{f} pool(s) could not be joined"),
        (p, f) => bail!("{f} pool(s) could not be joined and {p} enrollment(s) are pending; retry pending enrollments with `puddle up --retry`"),
    }
}

/// Every staging directory, including one that holds only an unfinished file.
fn stage_dirs(base: &Path) -> Result<Vec<PathBuf>> {
    let root = base.join("pairing");
    ensure!(!root.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()),
        "pairing directory is a symbolic link");
    let mut dirs = Vec::new();
    match fs::read_dir(&root) {
        Ok(list) => {
            for entry in list {
                let entry = entry?;
                let name = entry.file_name();
                if name.to_str().is_some_and(|s| s.len() == 64
                    && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
                    dirs.push(entry.path());
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    dirs.sort();
    Ok(dirs)
}

fn pending_pair_homes(base: &Path) -> Result<Vec<PathBuf>> {
    stage_dirs(base)
}

pub fn pending_pairings(base: &Path) -> Vec<String> {
    pending_pair_homes(base).unwrap_or_default().into_iter().map(|home| {
        let name = pending_home_cfg(&home).ok().flatten().map(|cfg| cfg.name)
            .unwrap_or_else(|| home.file_name().unwrap_or_default().to_string_lossy().into_owned());
        if home.join(PENDING_FILE).exists() { name }
        else { format!("{name} (run `puddle up --code` or `puddle up --cancel`)") }
    }).collect()
}

fn remove_half_made_home(base: &Path, cfg: &Config) -> Result<()> {
    for home in [base.to_owned(), base.join("pools").join(&cfg.name)] {
        if home.join("config.json").exists() || !home.join("members.bin").exists() { continue; }
        ensure!(home.join("members.bin").symlink_metadata()?.is_file(), "unfinished member log is not a file");
        if Log::decode(cfg.pool, &fs::read(home.join("members.bin"))?).is_err() { continue; }
        let safe = |home: &Path| -> Result<bool> {
            for entry in fs::read_dir(home)? {
                let entry = entry?;
                let name = entry.file_name();
                let own = matches!(name.to_str(), Some("members.bin" | "pool.lock"));
                if home == base {
                    let other_pool_file = name.to_str().is_some_and(|n|
                        puddle::cli::leave::OWN_FILES.contains(&n) && !own);
                    let other_pool_dir = name.to_str().is_some_and(|n|
                        puddle::cli::leave::OWN_DIRS.contains(&n) || matches!(n, "work" | "leaving"));
                    if other_pool_file || other_pool_dir || (own && entry.file_type()?.is_symlink()) { return Ok(false); }
                } else if !(own || is_unfinished(&name)) || entry.file_type()?.is_symlink() {
                    return Ok(false);
                }
            }
            Ok(!home.join("config.json").exists())
        };
        if !safe(&home)? { continue; }
        let Some(lock) = puddle::cli::leave::try_lock(&home)? else { continue; };
        if !safe(&home)? { continue; }
        fs::remove_file(home.join("members.bin"))?;
        for entry in fs::read_dir(&home)? {
            let entry = entry?;
            if home != base && is_unfinished(&entry.file_name()) { fs::remove_file(entry.path())?; }
        }
        drop(lock);
        remove_if_present(&home, "pool.lock")?;
        if home != base { let _ = fs::remove_dir(&home); }
    }
    Ok(())
}

fn cancel_advice(cfg: &Config) -> String {
    format!("{:?}: device {} may already be admitted; an admin may need to remove it.", cfg.name, cfg.key().public())
}

pub async fn cancel(base: &Path) -> Result<()> {
    let _lock = lock_pairing(base)?;
    let request = private_record(&base.join(COUNT_FILE)).ok()
        .and_then(|raw| serde_json::from_slice::<SavedCounters>(&raw).ok())
        .map(|record| record.state.request());
    if let Some(id) = request {
        if let Ok(Some(link)) = service::load(base) {
            if let Ok(mail) = Mailbox::new(&link) {
                let _ = tokio::time::timeout(Duration::from_secs(5), mail.close(id)).await;
            }
        }
    }
    clear_counters(base)?;
    let mut first_error = None;
    for home in stage_dirs(base)? {
        if home.join(PENDING_FILE).exists() {
            if let Ok(Some((cfg, _))) = load_pair_pending(&home) {
                println!("{}", cancel_advice(&cfg));
                if let Err(err) = remove_half_made_home(base, &cfg) {
                    if first_error.is_none() { first_error = Some(err); }
                }
            }
        }
        if let Err(err) = clear_stage(&home) {
            if first_error.is_none() { first_error = Some(err); }
        }
    }
    if let Some(err) = first_error { return Err(err); }
    println!("Pending pairing cancelled.");
    Ok(())
}

async fn retry_pending_with<FEnroll>(base: &Path, mut enroll: FEnroll) -> Result<()>
where
    for<'a> FEnroll: FnMut(&'a Path, Config, Vec<Enrollment>) -> EnrollFuture<'a>,
{
    let homes = pending_pair_homes(base)?;
    ensure!(!homes.is_empty(), "no paired enrollment is pending");
    let mut joined = 0usize;
    let mut pending = 0usize;
    let mut failed = 0usize;
    let mut keys_only = 0usize;
    for home in homes {
        if !home.join(PENDING_FILE).try_exists().unwrap_or(false) {
            eprintln!("Pairing has saved keys but no proof; run `puddle up --code` or `puddle up --cancel`.");
            failed += 1;
            keys_only += 1;
            continue;
        }
        let raw = match private_record(&home.join(PENDING_FILE)) {
            Ok(raw) => raw,
            Err(_) => { eprintln!("A pending pairing file is unsafe or damaged; use `puddle up --cancel`."); failed += 1; continue; }
        };
        let (cfg, proofs): (Config, Vec<Enrollment>) = match serde_json::from_slice(&raw) {
            Ok(record) => record,
            Err(_) => { eprintln!("A pending pairing is damaged; use `puddle up --cancel` to discard it."); failed += 1; continue; }
        };
        let pool_name = cfg.name.clone();
        match enroll(&home, cfg.clone(), proofs).await {
            Ok(role) => {
                clear_stage(&home)?;
                println!("Joined {pool_name:?} as {role}.");
                joined += 1;
            }
            Err(err) if err.downcast_ref::<EnrollPairedError>() == Some(&EnrollPairedError::PermissionChanged) => {
                clear_stage(&home)?;
                eprintln!("{pool_name:?}: {err:#}");
                failed += 1;
            }
            Err(err) => {
                eprintln!("Still waiting for an issuing admin for {pool_name:?}: {err:#}");
                pending += 1;
            }
        }
    }
    if joined > 0 {
        println!("Run `puddle start` to mount joined pools.");
    }
    if keys_only > 0 {
        bail!("{keys_only} pairing(s) need `puddle up --code` or `puddle up --cancel`; {pending} enrollment(s) remain pending; {failed} pool(s) did not join");
    }
    finish_pool_summary(pending, failed)
}

fn prompt(line: &str) -> Result<String> {
    print!("{line}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    ensure!(input.len() <= 128, "input too long");
    Ok(input.trim().to_owned())
}

fn prompt_secret(line: &str) -> Result<Zeroizing<String>> {
    print!("{line}");
    io::stdout().flush()?;
    let mut input = Zeroizing::new(String::new());
    io::stdin().read_line(&mut input)?;
    ensure!(input.len() <= 128, "input too long");
    Ok(Zeroizing::new(input.trim().to_owned()))
}

fn prompt_code() -> Result<Zeroizing<String>> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = io::stdin();
    if !stdin.is_terminal() { return prompt_secret("Code shown on the new device: "); }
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
    let answer = prompt_secret("Code shown on the new device: ")?;
    drop(guard);
    println!();
    Ok(answer)
}

struct MatchedRequest {
    id: [u8; 16],
    approver: Approver,
    hello: Hello,
    start: Instant,
    inbox: Inbox,
}

async fn match_request_with<M: MailboxApi>(
    mail: M,
    id: [u8; 16],
    flow: Flow,
    code: &Code,
    timing: Timing,
) -> std::result::Result<Option<MatchedRequest>, PairingError> {
    let start = Instant::now();
    let (mut approver, begin) = Approver::begin(flow, id, code, now(start))?;
    publish(&mail, id, begin, start, timing, None).await?;
    let mut inbox = Inbox::default();
    let until = Instant::now() + timing.attempt_wait;
    loop {
        let rem = until.saturating_duration_since(Instant::now());
        if rem.is_zero() { return Ok(None); }
        let bytes = match inbox.next_message(&mail, id, "new", rem, timing, None, None).await {
            Ok(bytes) => bytes,
            Err(PairingError::Timeout) => return Ok(None),
            Err(e) => return Err(e),
        };
        if !approver.matches_reply(&bytes) { continue; }
        return match approver.receive_reply(&bytes, now(start)) {
            Ok(hello) => Ok(Some(MatchedRequest { id, approver, hello, start, inbox })),
            Err(_) => Ok(None),
        };
    }
}

async fn match_open_requests<M: MailboxApi>(
    mail: &M,
    flow: Flow,
    code_text: &str,
    timing: Timing,
) -> Result<MatchedRequest> {
    Code::parse(code_text).map_err(|_| anyhow::anyhow!("invalid pairing code"))?;
    let rows = with_retry(timing, None, None, || mail.list()).await?;
    ensure!(!rows.is_empty(), "there are no open pairing requests for this account");
    let mut tasks = tokio::task::JoinSet::new();
    for row in rows.into_iter().take(4) {
        if row.version != "2" { continue; }
        let id = Mailbox::parse_id(&row.request_id)?;
        let mail = mail.clone();
        let code = Code::parse(code_text)?;
        tasks.spawn(async move { match_request_with(mail, id, flow, &code, timing).await });
    }
    let mut matched = Vec::new();
    let mut saw_clean_miss = false;
    let mut last_err: Option<PairingError> = None;
    while let Some(row) = tasks.join_next().await {
        match row? {
            Ok(Some(m)) => matched.push(m),
            Ok(None) => saw_clean_miss = true,
            Err(e) => last_err = Some(e),
        }
    }
    if matched.is_empty() && !saw_clean_miss {
        if let Some(err) = last_err {
            return Err(err.into());
        }
    }
    ensure!(!matched.is_empty(), "wrong or expired code; check the new device's screen");
    ensure!(matched.len() == 1, "more than one request matched; stop and use a fresh code");
    Ok(matched.pop().unwrap())
}

async fn send_storage_offer_with<M: MailboxApi>(
    mail: &M,
    mut matched: MatchedRequest,
    tickets: &[&str],
    timing: Timing,
) -> Result<()> {
    let out = matched.approver.offer_storage(tickets)?;
    publish(mail, matched.id, out, matched.start, timing, None).await?;
    Ok(())
}

async fn complete_personal_approval_with<M: MailboxApi>(
    mail: &M,
    mut matched: MatchedRequest,
    identity: &Identity,
    pools: Vec<Pool>,
    timing: Timing,
) -> Result<()> {
    let out = matched.approver.offer_personal(identity, pools)?;
    publish(mail, matched.id, out, matched.start, timing, None).await?;
    let deadline = Instant::now() + timing.attempt_wait;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            bail!("the new device did not answer; another approver may have finished first");
        }
        let bytes = match matched.inbox.next_message(mail, matched.id, "new", rem, timing, None, None).await {
            Ok(bytes) => bytes,
            Err(PairingError::Timeout) => {
                bail!("the new device did not answer; another approver may have finished first");
            }
            Err(e) => return Err(e.into()),
        };
        if bytes.first() != Some(&4) { continue; }
        let proofs = match matched.approver.receive_devices(&bytes, now(matched.start), identity) {
            Ok(proofs) => proofs,
            Err(pair::Error::Rejected) => continue,
            Err(e) => return Err(e.into()),
        };
        publish(mail, matched.id, proofs, matched.start, timing, None).await?;
        break;
    }
    Ok(())
}

struct ApprovedChoice {
    home: PathBuf,
    name: String,
    grant: Option<Role>,
    shown_roles: BTreeSet<String>,
}

fn view_roles(view: &serde_json::Value, storage: bool) -> Result<BTreeSet<String>> {
    let mut roles = BTreeSet::new();
    if storage {
        let role: Role = serde_json::from_value(view["role"].clone())?;
        if role == Role::Admin { roles.insert("storage".to_owned()); }
    } else if let Some(admins) = view["admins"].as_array() {
        for admin in admins {
            if let Some(role) = admin["role"].as_str() { roles.insert(role.to_owned()); }
        }
    }
    Ok(roles)
}

async fn resolve_confirmed_personal<F, Fut>(
    choices: Vec<ApprovedChoice>,
    user: EndpointId,
    mut send: F,
) -> Result<Vec<Pool>>
where
    F: FnMut(PathBuf, Request) -> Fut,
    Fut: Future<Output = Result<serde_json::Value>>,
{
    let mut views = Vec::with_capacity(choices.len());
    for choice in &choices {
        let view = send(choice.home.clone(), Request::PairingView { user: Some(user) }).await?;
        let current = view_roles(&view, false)?;
        let changed = if choice.grant.is_some() {
            let role: Role = serde_json::from_value(view["role"].clone())?;
            role != Role::Admin || !current.is_empty()
        } else {
            current != choice.shown_roles
        };
        ensure!(!changed, "roles for {:?} changed before confirmation; run `puddle approve` again", choice.name);
        views.push(view);
    }
    let mut pools = Vec::with_capacity(choices.len());
    for (choice, mut view) in choices.into_iter().zip(views) {
        if let Some(role) = choice.grant {
            send(choice.home.clone(), Request::SetEnrollment { user, role: Some(role) }).await?;
            view = send(choice.home.clone(), Request::PairingView { user: Some(user) }).await?;
            ensure!(view_roles(&view, false)? == choice.shown_roles,
                "roles for {:?} changed before confirmation; run `puddle approve` again", choice.name);
        }
        let admins = serde_json::from_value(view["admins"].clone())?;
        pools.push(Pool { id: serde_json::from_value(view["pool"].clone())?, name: choice.name, admins });
    }
    Ok(pools)
}

async fn resolve_confirmed_storage<F, Fut>(
    choices: &[ApprovedChoice],
    mut send: F,
) -> Result<Zeroizing<Vec<String>>>
where
    F: FnMut(PathBuf, Request) -> Fut,
    Fut: Future<Output = Result<serde_json::Value>>,
{
    for choice in choices {
        let view = send(choice.home.clone(), Request::PairingView { user: None }).await?;
        ensure!(view_roles(&view, true)? == choice.shown_roles,
            "roles for {:?} changed before confirmation; run `puddle approve` again", choice.name);
    }
    let mut tickets = Zeroizing::new(Vec::new());
    for choice in choices {
        tickets.push(send(choice.home.clone(), Request::PairStorageInvite).await?.as_str()
            .context("invalid local storage invite")?.to_owned());
    }
    Ok(tickets)
}

fn filter_selected_pools(homes: Vec<(PathBuf, String)>, selected: &[String]) -> Result<Vec<(PathBuf, String)>> {
    let selected: Vec<_> = selected.iter().map(|name| layout::nfc(name)).collect();
    for name in &selected {
        ensure!(homes.iter().any(|(_, n)| layout::nfc(n) == *name), "no pool named {name:?} on this device");
    }
    Ok(homes.into_iter().filter(|(_, name)| selected.is_empty() || selected.contains(&layout::nfc(name))).collect())
}

pub async fn approve(base: &Path, code_text: Option<String>, selected: Vec<String>, storage: bool) -> Result<()> {
    let link = service::load(base)?.context("link this device first with `puddle up --service URL`")?;
    let mail = Mailbox::new(&link)?;
    let code_text = match code_text { Some(code) => Zeroizing::new(code), None => prompt_code()? };
    let flow = if storage { Flow::Storage } else { Flow::Personal };
    let timing = Timing::production();
    let matched = match_open_requests(&mail, flow, &code_text, timing).await?;
    println!("New device: {}\nPlatform: {}\nVersion: {}", matched.hello.name, matched.hello.platform, matched.hello.version);
    println!("Only continue if the code came from a device in front of you.");
    let identity = if storage { None } else { Some(Identity::load(base)?) };
    let mut choices: Vec<ApprovedChoice> = Vec::new();
    let mut homes = Vec::new();
    for home in puddle::pool_homes(base)? {
        let (_, name) = puddle::cli::pool_metadata(&home)?;
        homes.push((home, name));
    }
    let selected_empty = selected.is_empty();
    let homes = filter_selected_pools(homes, &selected)?;
    for (home, name) in homes {
        let view = match request(&home, &Request::PairingView { user: identity.as_ref().map(Identity::id) }).await {
            Ok(view) => view,
            // One stopped pool must not block the others.
            Err(e) if selected_empty => {
                println!("{name:?}: skipped, {e:#}");
                continue;
            }
            Err(e) => return Err(e.context(format!("pool {name:?}"))),
        };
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
            choices.push(ApprovedChoice {
                home, name, grant: Some(grant_role),
                shown_roles: BTreeSet::from([grant_role.to_string()]),
            });
        } else {
            let shown_roles = view_roles(&view, storage)?;
            choices.push(ApprovedChoice { home, name, grant: None, shown_roles });
        }
        ensure!(choices.len() <= 8, "choose at most eight pools");
    }
    ensure!(!choices.is_empty(), "no eligible pools were selected");
    for choice in &choices {
        let role = choice.shown_roles.iter().cloned().collect::<Vec<_>>().join(" or ");
        match choice.grant {
            Some(role) => println!("  {}: allow this identity as {role}, then offer", choice.name),
            None => println!("  {}: offer as {role}", choice.name),
        }
    }
    ensure!(prompt("Approve these pools? Type yes: ")? == "yes", "pairing cancelled");
    if storage {
        let tickets = resolve_confirmed_storage(&choices, |home, req| async move { request(&home, &req).await }).await?;
        let refs: Vec<&str> = tickets.iter().map(String::as_str).collect();
        send_storage_offer_with(&mail, matched, &refs, timing).await?;
        println!("Storage invite sent for {} pool(s).", choices.len());
    } else {
        let identity = identity.unwrap();
        let pools = resolve_confirmed_personal(choices, identity.id(), |home, req| async move { request(&home, &req).await }).await?;
        complete_personal_approval_with(&mail, matched, &identity, pools, timing).await?;
        println!("Enrollment proofs sent. The new device is contacting an issuing admin.");
    }
    Ok(())
}

#[cfg(test)]
#[path = "pairing_cli_tests.rs"]
mod tests;
