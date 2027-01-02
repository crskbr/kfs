// SPDX-License-Identifier: MPL-2.0
//! Optional client for linking this machine to a hosted puddle-service and sending
//! periodic pool summaries. The service is untrusted: every response is size-bounded
//! and validated, redirects are refused, HTTPS is required outside loopback, and
//! a response alone cannot change a pool, setting or file. Optional orders need
//! a locally registered passkey assertion and are checked by the pool daemon.
use std::{
    collections::BTreeMap,
    fmt,
    fs::File,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use iroh::EndpointId;
use iroh::SecretKey;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use url::{Host, Url};
use zeroize::{Zeroize, Zeroizing};

use crate::{config::write_durable, crypto::SealKey, members::Role, node::now_ms};

pub mod orders_client;
pub mod pools;
#[cfg(any(test, feature = "phone-service"))]
pub mod phone;

pub use crate::orders::{POOL_ID_CONTEXT, service_pool_id};

const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_URL_LEN: usize = 2048;
const MAX_POLL_SECRET_LEN: usize = 256;
const MAX_LINK_CODE_LEN: usize = 32;
const MAX_MACHINE_ID_LEN: usize = 128;
const MAX_TOKEN_LEN: usize = 256;
const MAX_ERROR_LEN: usize = 256;
const MAX_NAME_LEN: usize = 120;
const MAX_POOLS_PER_REPORT: usize = 128;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_POLL_INTERVAL: Duration = Duration::from_secs(2);
const RATE_LIMIT_POLL_INTERVAL: Duration = Duration::from_secs(5);
const MAX_LINK_WAIT: Duration = Duration::from_secs(15 * 60);

const REPORT_INTERVAL: Duration = Duration::from_secs(60);
/// Totals change every second during a transfer. Changes wait this long after the last report.
const CHANGE_INTERVAL: Duration = Duration::from_secs(10);
/// Pools take a moment to open. Until then "no pools" would be wrong, so nothing is sent.
const STARTUP_GRACE: Duration = Duration::from_secs(10);
/// How long the service may hold a request for orders open.
#[cfg(feature = "cli")]
const ORDER_WAIT: Duration = Duration::from_secs(25);
/// Between requests for orders, for a service that answers at once or repeats itself.
#[cfg(feature = "cli")]
const ORDER_INTERVAL: Duration = if cfg!(test) { Duration::from_millis(200) } else { Duration::from_secs(5) };
const RELOAD_INTERVAL: Duration = Duration::from_secs(2);
const BACKOFF_BASE: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(5 * 60);

/// Plain disclosure printed before linking a machine to a service.
pub fn disclosure(service_url: &str) -> String {
    format!(
        "Linking this device to {service_url}.\n\
         The service will see this device's name, system version, free disk space and when it is online,\n\
         pool names, sizes, roles and storage use,\n\
         and its public keys in each pool: this device's and its owner's.\n\
         An approved console order also reveals its target public keys, value and passkey assertion.\n\
         It never sees file names, contents or private keys."
    )
}

fn platform_name() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macOS",
        "linux" => "Linux",
        "ios" => "iOS",
        other => other,
    }
}

/// The system with its version, as `macOS 27.1` or `Ubuntu 26.04`. In a container only the image's
/// is known, and it says so. `None` if the system does not tell.
fn system_version() -> Option<String> {
    let os = if cfg!(any(target_os = "macos", target_os = "ios")) {
        let plist = std::fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist").ok()?;
        format!("{} {}", platform_name(), plist_string(&plist, "ProductVersion")?)
    } else {
        let release = std::fs::read_to_string("/etc/os-release").ok()?;
        let container = ["/.dockerenv", "/run/.containerenv"].iter().any(|p| Path::new(p).exists());
        format!("{}{}", os_release_name(&release)?, if container { " (container)" } else { "" })
    };
    Some(sanitize_text(&os, MAX_NAME_LEN)).filter(|os| !os.is_empty())
}

fn plist_string<'a>(plist: &'a str, key: &str) -> Option<&'a str> {
    let rest = plist.split_once(&format!("<key>{key}</key>"))?.1.trim_start().strip_prefix("<string>")?;
    Some(rest.split_once("</string>")?.0.trim())
}

fn os_release_name(release: &str) -> Option<String> {
    let field = |key: &str| release.lines()
        .find_map(|line| line.trim().strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim_matches(['"', '\'']).to_string())
        .filter(|v| !v.is_empty());
    let name = field("NAME")?;
    Some(field("VERSION_ID").map_or(name.clone(), |version| format!("{name} {version}")))
}

/// Free and total bytes of the disk that holds the pools: of the fullest one, if they are on several.
fn disk_space<'a>(folders: impl Iterator<Item = &'a Path>) -> Option<(u64, u64)> {
    folders
        .filter_map(|folder| rustix::fs::statvfs(folder).ok())
        .map(|v| (v.f_bavail.saturating_mul(v.f_frsize), v.f_blocks.saturating_mul(v.f_frsize)))
        .filter(|(_, total)| *total > 0)
        .min_by_key(|(free, _)| *free)
}

fn is_loopback_host(host: Option<Host<&str>>) -> bool {
    match host {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validate and normalize a base service URL. Requires `https://`, except `http://`
/// is permitted for loopback (`localhost`, `127.0.0.1`, `[::1]`).
pub fn validate_service_url(raw: &str) -> Result<String> {
    ensure!(!raw.chars().any(char::is_control), "service URL contains control characters");
    let raw = raw.trim();
    ensure!(!raw.is_empty(), "service URL cannot be empty");
    ensure!(raw.len() <= MAX_URL_LEN, "service URL is too long");
    let url = Url::parse(raw).context("invalid service URL")?;
    ensure!(url.username().is_empty() && url.password().is_none(), "service URL must not contain credentials");
    ensure!(url.query().is_none() && url.fragment().is_none(), "service URL must not contain a query or fragment");
    ensure!(url.host().is_some(), "service URL must include a host");
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(url.host()) => {}
        "http" => bail!("service URL must use https (http is only allowed for loopback)"),
        _ => bail!("service URL must use https"),
    }
    let normalized = url.as_str().trim_end_matches('/').to_string();
    Ok(normalized)
}

/// Validate a URL returned by the service before displaying it to the user.
fn validate_display_url(raw: &str, service_url: &str) -> Result<String> {
    ensure!(!raw.is_empty(), "service returned an empty URL");
    ensure!(raw.len() <= MAX_URL_LEN, "service returned an oversized URL");
    ensure!(!raw.chars().any(char::is_control), "service returned a URL with control characters");
    let url = Url::parse(raw).context("service returned an invalid URL")?;
    ensure!(url.username().is_empty() && url.password().is_none(), "service returned a URL with credentials");
    ensure!(url.host().is_some(), "service returned a URL without a host");
    let service = Url::parse(service_url).context("invalid service URL")?;
    ensure!(url.host() == service.host(), "service returned a URL on a different host");
    match url.scheme() {
        "https" => {}
        "http" if service.scheme() == "http" => {}
        _ => bail!("service returned a non-https URL"),
    }
    Ok(url.into())
}

fn validate_field(field: &str, value: &str, max_len: usize) -> Result<String> {
    ensure!(!value.is_empty(), "service returned an empty {field}");
    ensure!(value.len() <= max_len, "service returned an oversized {field}");
    ensure!(!value.chars().any(char::is_control), "service returned control characters in {field}");
    Ok(value.to_string())
}

fn sanitize_text(value: &str, max_len: usize) -> String {
    let cleaned: String = value.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_len {
        return trimmed.to_string();
    }
    let end = trimmed.floor_char_boundary(max_len);
    trimmed[..end].trim_end().to_string()
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

// ---- persistent link state (`service.json`) ----

fn file_path(base: &Path) -> PathBuf {
    base.join("service.json")
}

fn lock_home(base: &Path) -> Result<File> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
    let dir = File::open(base)?;
    dir.lock()?;
    Ok(dir)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredLink {
    pub url: String,
    pub machine_id: String,
    /// What this device was called when it was linked, which pools call it too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<PinnedPasskeys>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_key: Option<JoinKey>,
    /// Pools of other organizations that the owner's passkey let this device join.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted: Vec<AcceptedPool>,
}

/// The derived ID covers the pool's root key, and that signed the passkeys that decide there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedPool {
    pub pool_id: String,
    pub settings: crate::orders::DeviceSettings,
    /// The pool's owner has to sign by then.
    pub until_ms: u64,
}

impl AcceptedPool {
    /// This device may be away when the owner adds it. The service keeps a welcome for 30 days.
    fn is_kept(&self, now: u64) -> bool { now < self.until_ms.saturating_add(30 * 86_400_000) }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PinnedPasskeys {
    pub org_id: String,
    pub at_ms: u64,
    pub passkeys: Vec<crate::orders::Passkey>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct JoinKey {
    device_secret: [u8; 32],
    seal_secret: [u8; 32],
}

impl JoinKey {
    fn fresh() -> Self {
        Self { device_secret: SecretKey::generate().to_bytes(), seal_secret: SealKey::generate().to_bytes() }
    }
    pub fn device(&self) -> SecretKey { SecretKey::from_bytes(&self.device_secret) }
    pub fn seal(&self) -> SealKey { SealKey::from_bytes(&self.seal_secret) }
    fn report(&self, url: &str, machine_id: &str) -> JoinReport {
        let device = self.device();
        let seal_key = data_encoding::HEXLOWER.encode(&self.seal().public());
        let message = format!("puddle service join key v1\n{url}\n{machine_id}\n{seal_key}");
        JoinReport { device_key: device.public().to_string(), seal_key,
            proof: data_encoding::BASE64URL_NOPAD.encode(&device.sign(message.as_bytes()).to_bytes()) }
    }
}

impl Drop for JoinKey {
    fn drop(&mut self) { self.device_secret.zeroize(); self.seal_secret.zeroize(); }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinReport {
    pub device_key: String,
    pub seal_key: String,
    pub proof: String,
}

#[derive(Clone, Deserialize)]
pub struct OrgPasskeys {
    pub org_id: String,
    pub passkeys: Vec<OrgCredential>,
}

#[derive(Clone, Deserialize)]
pub struct OrgCredential {
    pub credential_id: String,
    pub public_key: String,
    pub rp_id: String,
    pub origin: String,
    #[serde(default)]
    pub backup_key: Option<String>,
}

fn checked_passkeys(url: &str, org: &OrgPasskeys) -> Result<Vec<crate::orders::Passkey>> {
    let service = Url::parse(url)?;
    let origin = service.origin().ascii_serialization();
    let host = service.host_str().context("service URL has no host")?;
    ensure!(org.passkeys.len() <= 16, "service offered too many passkeys");
    let mut keys = Vec::with_capacity(org.passkeys.len());
    for row in &org.passkeys {
        ensure!(row.origin == origin && row.rp_id == host, "passkey does not match service URL");
        let key = crate::orders::Passkey { org_id: org.org_id.clone(), credential_id: row.credential_id.clone(),
            public_key: row.public_key.clone(), rp_id: row.rp_id.clone(), origin: row.origin.clone(),
            backup_key: row.backup_key.clone() };
        key.validate()?;
        ensure!(!keys.iter().any(|prior: &crate::orders::Passkey| prior.credential_id == key.credential_id),
            "service offered duplicate passkeys");
        keys.push(key);
    }
    Ok(keys)
}

/// The first non-empty list is bound to the active link. Later service lists cannot replace it.
pub fn pin_passkeys(base: &Path, expected: &StoredLink, org: &OrgPasskeys) -> Result<()> {
    let _dir = lock_home(base)?;
    let mut current = load_unlocked(base)?.context("service link was removed")?;
    ensure!(current.is_active() && current.url == expected.url && current.machine_id == expected.machine_id
        && current.token == expected.token, "service link changed");
    if current.pinned.is_some() { return Ok(()); }
    let keys = checked_passkeys(&expected.url, org)?;
    if keys.is_empty() { return Ok(()); }
    current.pinned = Some(PinnedPasskeys { org_id: org.org_id.clone(), at_ms: now_ms(), passkeys: keys });
    write_durable(&file_path(base), &serde_json::to_vec_pretty(&current)?)?;
    Ok(())
}

fn join_report(base: &Path, url: &str, machine_id: &str, token: &str) -> Result<Option<JoinReport>> {
    let _dir = lock_home(base)?;
    let Some(mut link) = load_unlocked(base)? else { return Ok(None) };
    if !link.is_active() || link.url != url || link.machine_id != machine_id
        || link.token.as_deref() != Some(token) { return Ok(None) }
    if settle(base, &mut link)? {
        write_durable(&file_path(base), &serde_json::to_vec_pretty(&link)?)?;
    }
    Ok(link.join_key.as_ref().map(|key| key.report(url, machine_id)))
}

/// A join key is for one pool. Once a pool here uses it, the next one gets another. This looks
/// at the pools, so it also catches up after a stop in between.
fn settle(base: &Path, link: &mut StoredLink) -> Result<bool> {
    let used = |key: &JoinKey| -> Result<bool> {
        let me = key.device().public();
        Ok(crate::layout::private_homes(base)?.iter()
            .any(|home| crate::config::Config::load_with(home, None).is_ok_and(|cfg| cfg.key().public() == me)))
    };
    Ok(rotate_join_key(link, used)? | pools::forget_joined(base, link)?)
}

fn rotate_join_key(link: &mut StoredLink, used: impl FnOnce(&JoinKey) -> Result<bool>) -> Result<bool> {
    if match &link.join_key { Some(key) => !used(key)?, None => false } { return Ok(false) }
    link.join_key = Some(JoinKey::fresh());
    Ok(true)
}

pub(crate) fn settle_join_key(base: &Path) -> Result<()> {
    let _dir = lock_home(base)?;
    let Some(mut link) = load_unlocked(base)? else { return Ok(()) };
    if link.is_active() && settle(base, &mut link)? {
        write_durable(&file_path(base), &Zeroizing::new(serde_json::to_vec_pretty(&link)?))?;
    }
    Ok(())
}

#[cfg(feature = "cli")]
fn change_link(base: &Path, change: impl FnOnce(&mut StoredLink) -> Result<()>) -> Result<()> {
    let _dir = lock_home(base)?;
    let mut link = load_unlocked(base)?.filter(StoredLink::is_active).context("this device is not linked")?;
    change(&mut link)?;
    write_durable(&file_path(base), &Zeroizing::new(serde_json::to_vec_pretty(&link)?))
}

impl fmt::Debug for StoredLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredLink")
            .field("url", &self.url)
            .field("machine_id", &self.machine_id)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("last_report", &self.last_report)
            .field("ended", &self.ended)
            .field("pinned_passkeys", &self.pinned.as_ref().map(|p| p.passkeys.len()))
            .finish()
    }
}

impl Drop for StoredLink {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

impl StoredLink {
    pub fn is_active(&self) -> bool {
        !self.ended && self.token.as_deref().is_some_and(|t| !t.is_empty())
    }
}

/// Public link status shown by `puddle up --status [--json]`. Never contains the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkStatus {
    pub linked: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report: Option<u64>,
    pub pinned_passkeys: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkey_codes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_at_ms: Option<u64>,
    /// Pools of other organizations that this device may join once their owners add it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub accepted_pools: usize,
}

fn load_unlocked(base: &Path) -> Result<Option<StoredLink>> {
    match std::fs::read(file_path(base)) {
        Ok(raw) => {
            let raw = zeroize::Zeroizing::new(raw);
            let link: StoredLink = serde_json::from_slice(&raw)
                .map_err(|_| anyhow!("service.json is damaged; run `puddle down` to clear it"))?;
            Ok(Some(link))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("reading service.json"),
    }
}

pub fn load(base: &Path) -> Result<Option<StoredLink>> {
    if !base.exists() {
        return Ok(None);
    }
    let _lock = lock_home(base)?;
    load_unlocked(base)
}

pub fn status(base: &Path) -> Result<LinkStatus> {
    match load(base)? {
        None => Ok(LinkStatus {
            linked: false,
            ended: false,
            url: None,
            machine_id: None,
            last_report: None,
            pinned_passkeys: 0,
            passkey_codes: vec![],
            pinned_at_ms: None,
            accepted_pools: 0,
        }),
        Some(s) => Ok(LinkStatus {
            linked: s.is_active(),
            ended: s.ended,
            url: Some(s.url.clone()),
            machine_id: Some(s.machine_id.clone()),
            last_report: s.last_report,
            pinned_passkeys: s.pinned.as_ref().map_or(0, |p| p.passkeys.len()),
            passkey_codes: s.pinned.iter().flat_map(|p| &p.passkeys).map(|k| k.device_code()).collect(),
            pinned_at_ms: s.pinned.as_ref().map(|p| p.at_ms),
            accepted_pools: s.accepted.iter().filter(|a| a.until_ms > now_ms()).count(),
        }),
    }
}

/// Signing in again does not change whose orders this device accepts. Otherwise a service could
/// end the link and offer its own passkeys with the next one. Only `puddle down` forgets them.
fn keep_pinned(earlier: Option<PinnedPasskeys>, offered: Option<PinnedPasskeys>) -> Result<Option<PinnedPasskeys>> {
    let (Some(earlier), Some(offered)) = (&earlier, &offered) else { return Ok(earlier.or(offered)) };
    let codes = |p: &PinnedPasskeys| p.passkeys.iter().map(|k| k.device_code()).collect::<Vec<_>>().join(", ");
    ensure!(offered.passkeys.iter().any(|key| earlier.passkeys.contains(key)),
        "the console now offers other passkeys than the ones this device trusts.\n\
         Trusted here: {}\nOffered now: {}\n\
         If you replaced them yourself, or are moving this device to another organization, run `puddle down` and then `puddle up` again",
        codes(earlier), codes(offered));
    Ok(Some(earlier.clone()))
}

fn save_linked(base: &Path, url: String, machine_id: String, name: &str, token: String, org: Option<OrgPasskeys>) -> Result<()> {
    let _dir = lock_home(base)?;
    let earlier = load_unlocked(base)?.filter(|link| link.url == url).and_then(|mut link| link.pinned.take());
    let link = new_link(url, machine_id, name, token, org, earlier)?;
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(&link)?);
    write_durable(&file_path(base), &bytes)?;
    Ok(())
}

fn new_link(url: String, machine_id: String, name: &str, token: String, org: Option<OrgPasskeys>,
    earlier: Option<PinnedPasskeys>) -> Result<StoredLink>
{
    let mut token = Zeroizing::new(token);
    let pinned = match org {
        Some(org) => {
            let keys = checked_passkeys(&url, &org)?;
            (!keys.is_empty()).then_some(PinnedPasskeys { org_id: org.org_id, at_ms: now_ms(), passkeys: keys })
        }
        None => None,
    };
    let pinned = keep_pinned(earlier, pinned)?;
    Ok(StoredLink {
        url,
        machine_id,
        name: Some(name.into()),
        token: Some(std::mem::take(&mut *token)),
        last_report: None,
        ended: false,
        pinned,
        join_key: Some(JoinKey::fresh()),
        accepted: Vec::new(),
    })
}

/// Remove `service.json` under lock. Works offline and touches no pool.
/// Returns `true` if a link file existed and was removed.
pub fn unlink(base: &Path) -> Result<bool> {
    if !base.exists() {
        return Ok(false);
    }
    let dir = lock_home(base)?;
    if !file_path(base).try_exists()? { return Ok(false) }
    pools::check_sign_out(base)?;
    let removed = match std::fs::remove_file(file_path(base)) {
        Ok(()) => {
            dir.sync_all()?;
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e).context("removing service.json"),
    };
    Ok(removed)
}

/// Update `last_report` only if `service.json` still holds the same active link.
/// Prevents resurrecting `service.json` if `puddle down` ran while a report was in flight.
fn record_report(base: &Path, url: &str, machine_id: &str, token: &str, at: u64) -> Result<bool> {
    let _lock = lock_home(base)?;
    let Some(mut link) = load_unlocked(base)? else {
        return Ok(false);
    };
    if !link.is_active()
        || link.url != url
        || link.machine_id != machine_id
        || link.token.as_deref() != Some(token)
    {
        return Ok(false);
    }
    link.last_report = Some(at);
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&link)?);
    write_durable(&file_path(base), &bytes)?;
    Ok(true)
}

/// Mark the link ended and wipe its token, only if `service.json` still holds the same link.
fn record_ended(base: &Path, url: &str, machine_id: &str, token: &str) -> Result<bool> {
    let _lock = lock_home(base)?;
    let Some(mut link) = load_unlocked(base)? else {
        return Ok(false);
    };
    if link.url != url || link.machine_id != machine_id || link.token.as_deref() != Some(token) {
        return Ok(false);
    }
    link.token.zeroize();
    link.token = None;
    link.ended = true;
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&link)?);
    write_durable(&file_path(base), &bytes)?;
    Ok(true)
}

// ---- HTTP client & bounded response reading ----

fn build_client() -> Result<reqwest::Client> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .context("creating HTTP client")
}

async fn read_bounded(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        bail!("service response exceeded {limit} byte limit");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("reading service response")? {
        ensure!(
            buf.len().saturating_add(chunk.len()) <= limit,
            "service response exceeded {limit} byte limit"
        );
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[derive(Deserialize)]
struct ErrorBody {
    error: Option<String>,
}

fn format_service_error(status: reqwest::StatusCode, body: &[u8]) -> String {
    if let Ok(parsed) = serde_json::from_slice::<ErrorBody>(body)
        && let Some(msg) = parsed.error
    {
        let clean = sanitize_text(&msg, MAX_ERROR_LEN);
        if !clean.is_empty() {
            return format!("service returned {status}: {clean}");
        }
    }
    format!("service returned {status}")
}

// ---- linking (`puddle up`) ----

#[derive(Serialize)]
struct LinkStartRequest<'a> {
    name: &'a str,
    platform: &'a str,
    version: &'a str,
}

#[derive(Deserialize)]
struct LinkStartResponse {
    poll_secret: String,
    link_code: String,
    url: String,
    #[cfg(any(test, feature = "phone-service"))]
    #[serde(default)]
    expires: u64,
}

impl Drop for LinkStartResponse {
    fn drop(&mut self) {
        self.poll_secret.zeroize();
    }
}

#[derive(Serialize)]
struct LinkPollRequest<'a> {
    poll_secret: &'a str,
}

#[derive(Deserialize)]
struct LinkPollResponse {
    status: String,
    #[serde(default)]
    machine_id: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    org: Option<OrgPasskeys>,
}

impl Drop for LinkPollResponse {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LinkOutcome {
    AlreadyLinked { url: String, machine_id: String },
    Linked { url: String, machine_id: String },
    Cancelled,
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// One private retry secret per unfinished sign-in. Keep it across a crash, even
/// if the service committed the request before we received the response.
pub async fn link_with_key(base: &Path, service_url: &str, name: &str, key: &str,
    mut stop: watch::Receiver<bool>) -> Result<LinkOutcome> {
    use std::os::unix::fs::OpenOptionsExt;
    let url = validate_service_url(service_url)?;
    drop(lock_home(base)?);
    let guard = File::options().write(true).create(true).truncate(false).mode(0o600)
        .open(base.join("sign-in.lock"))?;
    guard.try_lock().context("another sign-in is in progress")?;
    if let Some(link) = load(base)? && link.is_active() {
        return Ok(LinkOutcome::AlreadyLinked { url: link.url.clone(), machine_id: link.machine_id.clone() });
    }
    let key = key.trim();
    ensure!(key.strip_prefix("puddle-key-").is_some_and(|s| lower_hex(s, 64)), "invalid sign-in key");
    let pending = base.join("sign-in.pending");
    let seed = match std::fs::read(&pending) {
        Ok(bytes) => Zeroizing::new(<[u8; 32]>::try_from(bytes).map_err(|_| anyhow!("damaged sign-in state"))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = Zeroizing::new(rand::random::<[u8; 32]>());
            write_durable(&pending, &seed[..])?;
            seed
        }
        Err(e) => return Err(e.into()),
    };
    let mut hash = blake3::Hasher::new_keyed(&seed);
    hash.update(url.as_bytes()).update(key.as_bytes());
    let secret = Zeroizing::new(hash.finalize().to_hex().to_string());
    #[derive(Serialize)]
    struct Request<'a> {
        key: &'a str,
        poll_secret: &'a str,
        #[serde(flatten)]
        device: LinkStartRequest<'a>,
    }
    let body = Zeroizing::new(serde_json::to_vec(&Request {
        key, poll_secret: &secret,
        device: LinkStartRequest { name, platform: platform_name(), version: env!("CARGO_PKG_VERSION") },
    })?);
    let client = build_client()?;
    // Never display service text or JSON parser errors: a reply can echo a credential.
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::select! {
                _ = stop.wait_for(|s| *s) => return Ok(LinkOutcome::Cancelled),
                _ = tokio::time::sleep(MIN_POLL_INTERVAL) => {}
            }
        }
        let send = client.post(format!("{url}/v1/link/key"))
            .header(reqwest::header::CONTENT_TYPE, "application/json").body(body.to_vec()).send();
        let resp = tokio::select! {
            _ = stop.wait_for(|s| *s) => return Ok(LinkOutcome::Cancelled),
            r = send => match r { Ok(resp) => resp, Err(_) => continue },
        };
        if resp.status().is_server_error() { continue }
        ensure!(resp.status() != reqwest::StatusCode::TOO_MANY_REQUESTS, "too many sign-in requests; try again later");
        ensure!(resp.status() == reqwest::StatusCode::OK, "sign-in key refused; check the key and console address");
        let bytes = match read_bounded(resp, MAX_RESPONSE_BYTES).await {
            Ok(b) => Zeroizing::new(b),
            Err(e) if e.is::<reqwest::Error>() => continue,
            Err(e) => return Err(e),
        };
        let mut reply: LinkPollResponse = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow!("invalid sign-in response"))?;
        let machine_id = reply.machine_id.take().unwrap_or_default();
        let token = Zeroizing::new(reply.token.take().unwrap_or_default());
        ensure!(reply.status == "linked" && lower_hex(&machine_id, 32) && lower_hex(&token, 64)
            && reply.org.as_ref().is_some_and(|org| lower_hex(&org.org_id, 32)), "invalid sign-in response");
        save_linked(base, url.clone(), machine_id.clone(), name, token.to_string(), reply.org.take())
            .map_err(|_| anyhow!("could not validate or save the service link"))?;
        let _ = std::fs::remove_file(pending);
        return Ok(LinkOutcome::Linked { url, machine_id });
    }
    bail!("could not reach the console; try signing in again")
}

/// The hosted console, where `puddle up` links a device unless it is told another.
pub const CONSOLE: &str = "https://console.puddlefs.com";

pub async fn link_machine(
    base: &Path,
    service_url: &str,
    name: &str,
    stop: watch::Receiver<bool>,
    on_disclosure: impl FnOnce(&str),
    on_url: impl FnOnce(&str),
) -> Result<LinkOutcome> {
    link_machine_with(
        base,
        service_url,
        name,
        stop,
        MIN_POLL_INTERVAL,
        on_disclosure,
        on_url,
    )
    .await
}

async fn link_machine_with(
    base: &Path,
    service_url: &str,
    name: &str,
    mut stop: watch::Receiver<bool>,
    poll_interval: Duration,
    on_disclosure: impl FnOnce(&str),
    on_url: impl FnOnce(&str),
) -> Result<LinkOutcome> {
    let base_url = validate_service_url(service_url)?;
    if let Some(existing) = load(base)?
        && existing.is_active()
    {
        return Ok(LinkOutcome::AlreadyLinked {
            url: existing.url.clone(),
            machine_id: existing.machine_id.clone(),
        });
    }

    on_disclosure(&disclosure(&base_url));

    let client = build_client()?;
    let start_url = format!("{base_url}/v1/link/start");
    let start_req = LinkStartRequest {
        name,
        platform: platform_name(),
        version: env!("CARGO_PKG_VERSION"),
    };
    let start_body = serde_json::to_vec(&start_req)?;
    let resp = tokio::select! {
        r = client
            .post(&start_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(start_body)
            .send() => r.context("contacting service")?,
        _ = stop.wait_for(|s| *s) => return Ok(LinkOutcome::Cancelled),
    };
    let status = resp.status();
    if status.is_redirection() {
        bail!("service returned a redirect, which is refused");
    }
    let body = Zeroizing::new(read_bounded(resp, MAX_RESPONSE_BYTES).await?);
    if !status.is_success() {
        bail!("{}", format_service_error(status, &body));
    }
    let started: LinkStartResponse =
        serde_json::from_slice(&body).context("service returned a malformed link response")?;
    let poll_secret = zeroize::Zeroizing::new(validate_field("poll_secret", &started.poll_secret, MAX_POLL_SECRET_LEN)?);
    let _link_code = validate_field("link_code", &started.link_code, MAX_LINK_CODE_LEN)?;
    let display_url = validate_display_url(&started.url, &base_url)?;

    on_url(&display_url);

    // The service decides when the link expires and answers 404. This device's clock may be
    // wrong, so its `expires` time is not compared here.
    let deadline = Instant::now() + MAX_LINK_WAIT;
    let poll_url = format!("{base_url}/v1/link/poll");
    let mut next_wait = poll_interval;

    loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return Ok(LinkOutcome::Cancelled),
            _ = tokio::time::sleep(next_wait) => {}
        }
        next_wait = poll_interval;
        if Instant::now() >= deadline {
            bail!("link expired; run `puddle up` again");
        }

        let poll_body = zeroize::Zeroizing::new(serde_json::to_vec(&LinkPollRequest {
            poll_secret: &poll_secret,
        })?);
        let send = client
            .post(&poll_url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(poll_body.to_vec())
            .send();
        let resp = match tokio::select! {
            r = send => r,
            _ = stop.wait_for(|s| *s) => return Ok(LinkOutcome::Cancelled),
        } {
            Ok(r) => r,
            Err(e) => {
                // Lost reply or transient network failure: the same poll_secret can
                // be retried until the token is first used.
                tracing::debug!("link poll failed, retrying: {e}");
                continue;
            }
        };

        let status = resp.status();
        if status.is_redirection() {
            bail!("service returned a redirect, which is refused");
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            bail!("link expired; run `puddle up` again");
        }
        if status == reqwest::StatusCode::GONE {
            bail!("link was already completed");
        }
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            next_wait = poll_interval.max(RATE_LIMIT_POLL_INTERVAL);
            continue;
        }
        if status.is_server_error() {
            tracing::debug!("link poll got {status}, retrying");
            continue;
        }
        let body = match read_bounded(resp, MAX_RESPONSE_BYTES).await {
            Ok(body) => Zeroizing::new(body),
            // The connection broke mid-reply. The same secret gets a fresh token.
            Err(e) if e.is::<reqwest::Error>() => {
                tracing::debug!("link poll reply was cut off, retrying: {e:#}");
                continue;
            }
            Err(e) => return Err(e),
        };
        if !status.is_success() {
            bail!("{}", format_service_error(status, &body));
        }
        let polled: LinkPollResponse =
            serde_json::from_slice(&body).context("service returned a malformed poll response")?;
        match polled.status.as_str() {
            "waiting" => {}
            "linked" => {
                let machine_id = validate_field(
                    "machine_id",
                    polled.machine_id.as_deref().unwrap_or(""),
                    MAX_MACHINE_ID_LEN,
                )?;
                let mut token = Zeroizing::new(validate_field(
                    "token",
                    polled.token.as_deref().unwrap_or(""),
                    MAX_TOKEN_LEN,
                )?);
                save_linked(base, base_url.clone(), machine_id.clone(), name, std::mem::take(&mut *token), polled.org.clone())?;
                return Ok(LinkOutcome::Linked { url: base_url, machine_id });
            }
            other => {
                let clean = sanitize_text(other, 32);
                bail!("service returned unknown link status {clean:?}");
            }
        }
    }
}

// ---- pool snapshots & report construction ----

/// Cache time belongs only to this device, outside the shared member log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedSettings {
    #[serde(flatten)]
    pub settings: crate::orders::DeviceSettings,
    /// None on a phone, which has no cache time to set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_days: Option<u32>,
    #[serde(default)]
    pub can_set_copies: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_bytes: Option<u64>,
    /// How long the pool keeps old versions, 0 for ever. Also says that this device can carry
    /// out an order to change it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_days: Option<u32>,
    /// Whether every file is downloaded here. Also says that this device can carry out an order
    /// to change it. None on a phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline: Option<bool>,
    /// Whether this device holds copies only when servers cannot. Also says that it can carry
    /// out an order to change that. None on a phone and a backup server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<bool>,
    /// Whether the pool keeps files where they were added, with `copies` 1. Also says that this
    /// device can carry out an order to change that. None on a backup server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extend: Option<bool>,
}

/// Per-pool summary published by each running pool to the supervisor's registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSnapshot {
    pub removals: Option<Vec<crate::orders::Hex32>>,
    pub settings: Option<ReportedSettings>,
    pub pool: EndpointId,
    /// This device's own public key in the pool.
    pub device: EndpointId,
    /// The person this device was enrolled for, if any.
    pub person: Option<EndpointId>,
    pub name: String,
    pub role: Option<Role>,
    pub size: u64,
    /// The encrypted size of the same files, from a device that can read them.
    pub stored: Option<u64>,
    pub holds: u64,
    pub used: u64,
    pub limit: u64,
    pub offload: bool,
    pub transient: bool,
    pub complete: bool,
    /// How much of the pool this device could hold, if it is there to keep every file.
    pub capacity: Option<u64>,
    /// How many devices should have each file, if the pool sets it.
    pub copies: Option<u8>,
    /// The recovery code is only on this device so far.
    pub recovery_unsaved: bool,
}

/// Exact payload for `POST /v1/report` per API.md.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRequest {
    /// Running pool snapshots can omit a stopped console pool.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlink_blocked: bool,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Of the disk that holds the pools. Filled in as a report is sent: it changes all the time,
    /// which is no reason to send one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_free: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_total: Option<u64>,
    pub used: u64,
    pub limit: u64,
    pub offload: bool,
    pub kind: String,
    pub admin: bool,
    pub pools: Vec<ReportPool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<JoinReport>,
    /// The passkeys this device accepts orders from. Those in the console may be more.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned: Vec<String>,
    /// This version understands `accept_pool`. An older one cannot read a list with that order.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_accept_pools: bool,
    /// The same for `add_backups`. It also knows the backup servers in a pool, and can remove one.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_add_backups: bool,
}

impl ReportRequest {
    fn check_unlink(&mut self, base: &Path) {
        self.unlink_blocked = self.pools.iter().any(|p| p.settings.is_some())
            || pools::check_sign_out(base).is_err();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPool {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<ReportedSettings>,
    pub id: String,
    pub name: String,
    /// Of the files themselves, or from a storage device of their encrypted copies, all it knows.
    pub size: u64,
    /// What a storage device with every current file reports as `size`. Only from a device that
    /// can read the files, so that the console can compare the two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored: Option<u64>,
    pub role: String,
    /// Complete encrypted blobs on this device, including history and cached copies.
    pub holds: u64,
    /// This device holds the current data. See `transient` before treating it as a backup.
    pub complete: bool,
    /// Its reported copies may be dropped and do not count as backups.
    #[serde(default, skip_serializing_if = "is_false")]
    pub transient: bool,
    /// Public keys that a passkey order has to name. A device reports only its own.
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_id: Option<String>,
    /// Signatures by those two keys. Without them another machine could report these keys as
    /// its own, and somebody would sign the removal of the wrong device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_proof: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub recovery_unsaved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copies: Option<u8>,
    /// Signed removals that this device has in the member log of a pool made in the console.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removals: Option<Vec<crate::orders::Hex32>>,
}

pub fn build_report_from_snapshots(snaps: &[PoolSnapshot]) -> ReportRequest {
    let cap = |n: u64| n.min(i64::MAX as u64);
    let mut used = 0u64;
    let mut limit = 0u64;
    let mut offload = false;
    let mut admin = false;
    let mut transient = false;
    let mut pools = Vec::new();

    for s in snaps {
        used = cap(used.saturating_add(s.used));
        limit = cap(limit.saturating_add(s.limit));
        offload |= s.offload;
        transient |= s.transient;
        if let Some(role) = s.role {
            if role == Role::Admin {
                admin = true;
            }
            let name = sanitize_text(&s.name, MAX_NAME_LEN);
            let name = if name.is_empty() { "pool".to_string() } else { name };
            pools.push(ReportPool {
                settings: s.settings.clone(),
                id: service_pool_id(&s.pool),
                name,
                size: cap(s.size),
                stored: s.stored.map(cap),
                role: role.to_string(),
                holds: cap(s.holds),
                complete: s.complete,
                transient: s.transient || s.offload,
                device_id: Some(s.device.to_string()),
                person_id: s.person.map(|id| id.to_string()),
                device_proof: None,
                person_proof: None,
                recovery_unsaved: s.recovery_unsaved,
                capacity: s.capacity.map(cap),
                copies: s.copies,
                removals: s.removals.clone(),
            });
        }
    }

    pools.sort_by(|a, b| a.id.cmp(&b.id));
    pools.truncate(MAX_POOLS_PER_REPORT);

    let kind = if cfg!(target_os = "ios") || transient {
        "phone"
    } else if pools.is_empty() {
        "unassigned"
    } else if pools.iter().all(|p| p.role == "storage") {
        "storage"
    } else {
        "computer"
    };

    ReportRequest {
        unlink_blocked: false,
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: None,
        disk_free: None,
        disk_total: None,
        used,
        limit,
        offload,
        kind: kind.to_string(),
        admin,
        pools,
        join: None,
        pinned: Vec::new(),
        can_accept_pools: true,
        can_add_backups: true,
    }
}

/// What a reported key signs. It names the service and this machine's ID there, so the proof is
/// worth nothing to another machine or another service.
pub fn key_proof_message(kind: &str, url: &str, machine_id: &str, pool_id: &str) -> Vec<u8> {
    format!("puddle service key proof v1\n{kind}\n{url}\n{machine_id}\n{pool_id}").into_bytes()
}

/// Sign for the keys in a report. A key this device cannot sign for is left out.
fn prove_keys(report: &mut ReportRequest, homes: &BTreeMap<String, PathBuf>, base: &Path, url: &str, machine_id: &str) {
    let person = crate::identity::Identity::load_optional(base).ok().flatten();
    // The service chose this ID. Only its real form is signed.
    let plain = machine_id.len() == 32 && machine_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    for pool in &mut report.pools {
        let sign = |kind: &str, claimed: &Option<String>, key: Option<&iroh::SecretKey>| {
            let key = key.filter(|k| plain && claimed.as_deref() == Some(k.public().to_string().as_str()))?;
            let message = key_proof_message(kind, url, machine_id, &pool.id);
            Some(data_encoding::HEXLOWER.encode(&key.sign(&message).to_bytes()))
        };
        let device = homes.get(&pool.id).and_then(|home| crate::config::Config::load_with(home, None).ok()).map(|c| c.key());
        let device_proof = sign("device", &pool.device_id, device.as_ref());
        let person_proof = sign("person", &pool.person_id, person.as_ref().map(|p| p.signing_key()));
        if device_proof.is_none() { pool.device_id = None }
        if person_proof.is_none() { pool.person_id = None }
        (pool.device_proof, pool.person_proof) = (device_proof, person_proof);
    }
}

/// Shared registry of running pool snapshots owned by the supervisor.
#[derive(Default)]
pub struct PoolRegistry {
    pools: Mutex<BTreeMap<PathBuf, PoolSnapshot>>,
    changed: Notify,
}

impl PoolRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn update(&self, home: PathBuf, snap: PoolSnapshot) {
        let mut map = self.pools.lock().unwrap();
        let changed = map.get(&home).is_none_or(|prev| prev != &snap);
        if changed {
            map.insert(home, snap);
            drop(map);
            self.changed.notify_one();
        }
    }

    pub fn remove(&self, home: &Path) {
        let removed = self.pools.lock().unwrap().remove(home).is_some();
        if removed {
            self.changed.notify_one();
        }
    }

    pub fn build_report(&self) -> ReportRequest {
        let map = self.pools.lock().unwrap();
        let snaps: Vec<PoolSnapshot> = map.values().cloned().collect();
        drop(map);
        build_report_from_snapshots(&snaps)
    }

    fn homes(&self) -> BTreeMap<String, PathBuf> {
        self.pools.lock().unwrap().iter().map(|(home, snap)| (service_pool_id(&snap.pool), home.clone())).collect()
    }

    #[cfg(feature = "cli")]
    fn order_homes(&self) -> BTreeMap<String, PathBuf> {
        self.pools.lock().unwrap().iter()
            .map(|(home, snap)| (service_pool_id(&snap.pool), home.clone()))
            .collect()
    }

    async fn notified(&self) {
        self.changed.notified().await;
    }
}

// ---- background reporting task ----

/// Exponential backoff capped at `max`, with jitter in `[0.75, 1.0]` of the base delay.
pub fn backoff_delay(failures: u32, base: Duration, max: Duration, jitter_unit: f64) -> Duration {
    let shift = failures.saturating_sub(1).min(10);
    let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
    let raw = base.saturating_mul(mult).min(max);
    let factor = 0.75 + 0.25 * jitter_unit.clamp(0.0, 1.0);
    Duration::from_secs_f64((raw.as_secs_f64() * factor).min(max.as_secs_f64()))
}

enum ReportOutcome {
    Accepted,
    Unauthorized,
}

async fn send_report(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
    report: &ReportRequest,
) -> Result<ReportOutcome> {
    let url = format!("{base_url}/v1/report");
    let body = serde_json::to_vec(report)?;
    let resp = client
        .post(&url)
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| anyhow!("report request failed: {}", e.without_url()))?;
    let status = resp.status();
    if status.is_redirection() {
        bail!("service returned a redirect, which is refused");
    }
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return Ok(ReportOutcome::Unauthorized);
    }
    if status == reqwest::StatusCode::NO_CONTENT || status.is_success() {
        return Ok(ReportOutcome::Accepted);
    }
    let body = read_bounded(resp, MAX_RESPONSE_BYTES).await.unwrap_or_default();
    bail!("{}", format_service_error(status, &body));
}

#[derive(Clone, Copy)]
struct ReporterConfig {
    report_interval: Duration,
    change_interval: Duration,
    startup_grace: Duration,
    reload_interval: Duration,
    backoff_base: Duration,
    backoff_max: Duration,
}

impl Default for ReporterConfig {
    fn default() -> Self {
        Self {
            report_interval: REPORT_INTERVAL,
            change_interval: CHANGE_INTERVAL,
            startup_grace: STARTUP_GRACE,
            reload_interval: RELOAD_INTERVAL,
            backoff_base: BACKOFF_BASE,
            backoff_max: BACKOFF_MAX,
        }
    }
}

/// Runs in the supervisor for the lifetime of `puddle start`. Never delays or stops a pool.
pub async fn run_reporter(base: PathBuf, registry: Arc<PoolRegistry>, stop: watch::Receiver<bool>) {
    run_reporter_with(base, registry, stop, ReporterConfig::default()).await;
}

/// The usable link, or none when this device is not linked.
fn active_link(base: &Path) -> Option<(String, String, Zeroizing<String>)> {
    match load(base) {
        Ok(Some(mut link)) if link.is_active() => match validate_service_url(&link.url) {
            Ok(url) => link.token.take().map(|t| (url, link.machine_id.clone(), Zeroizing::new(t))),
            Err(e) => {
                tracing::debug!("ignoring invalid service URL in service.json: {e:#}");
                None
            }
        },
        Ok(_) => None,
        Err(e) => {
            tracing::debug!("reading service.json: {e:#}");
            None
        }
    }
}

/// Runs in the supervisor beside `run_reporter`. While this device is linked and trusts a passkey
/// for a pool it administers, it keeps a request for orders open, so one arrives within seconds.
#[cfg(feature = "cli")]
pub async fn run_orders(base: PathBuf, registry: Arc<PoolRegistry>, stop: watch::Receiver<bool>) {
    run_orders_with(base, registry, stop, ORDER_INTERVAL).await;
}

/// Runs beside them: joins the pools that the console has put this device in.
#[cfg(feature = "cli")]
pub async fn run_welcomes(base: PathBuf, stop: watch::Receiver<bool>) {
    run_welcomes_with(base, stop, ORDER_INTERVAL).await;
}

#[cfg(feature = "cli")]
async fn run_welcomes_with(base: PathBuf, mut stop: watch::Receiver<bool>, interval: Duration) {
    let Ok(client) = build_client() else { return };
    let mut failures = 0u32;
    // A welcome that cannot be used stays there for a person to look at.
    let mut refused = std::collections::BTreeSet::new();
    while !*stop.borrow() {
        let mut pause = RELOAD_INTERVAL.min(interval);
        if let Some(link) = active_link(&base) {
            let begun = Instant::now();
            let mailbox = orders_client::HttpMailbox { client: &client, base_url: &link.0, token: &link.2 };
            let answer = tokio::select! {
                r = mailbox.welcomes(ORDER_WAIT) => r,
                _ = stop.wait_for(|s| *s) => return,
            };
            let done = async {
                for w in answer? {
                    if active_link(&base).as_ref() != Some(&link) { break }
                    if refused.contains(&w) { continue }
                    match pools::join(&base, &w.order_id, &w.sealed) {
                        Ok(()) => mailbox.welcomed(&w.order_id).await?,
                        Err(e) if e.is::<pools::Unusable>() => {
                            tracing::warn!("not joining a pool from the console: {e:#}");
                            if refused.len() >= 64 { refused.clear() }
                            refused.insert(w);
                        }
                        Err(e) => {
                            tracing::warn!("joining a pool from the console, will try again: {e:#}");
                            return Err(e);
                        }
                    }
                }
                anyhow::Ok(())
            }.await;
            pause = match done {
                Ok(()) => {
                    failures = 0;
                    interval.saturating_sub(begun.elapsed())
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    tracing::debug!("asking for new pools failed: {e:#}");
                    backoff_delay(failures, interval, BACKOFF_MAX, rand::random::<f64>())
                }
            };
        }
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            _ = tokio::time::sleep(pause) => {}
        }
    }
}

#[cfg(feature = "cli")]
async fn run_orders_with(base: PathBuf, registry: Arc<PoolRegistry>, mut stop: watch::Receiver<bool>, interval: Duration) {
    let Ok(client) = build_client() else { return };
    let mut failures = 0u32;
    let mut backed_up_at: Option<Instant> = None;
    while !*stop.borrow() {
        let homes = registry.order_homes();
        let link = active_link(&base);
        let mut pause = RELOAD_INTERVAL.min(interval);
        if let Some(link) = link {
            let begun = Instant::now();
            let mailbox = orders_client::HttpMailbox { client: &client, base_url: &link.0, token: &link.2 };
            // The pool answers once it runs, which takes a moment for a new one.
            let mut left = mailbox.tell(&homes).await;
            if backed_up_at.is_none_or(|t| t.elapsed() > Duration::from_secs(20)) {
                backed_up_at = Some(Instant::now());
                mailbox.back_up(&homes).await;
            }
            left |= crate::layout::private_homes(&base).is_ok_and(|all| all.iter().any(|h| !pools::due(h).is_empty()));
            let wait = if left { Duration::from_secs(1) } else { ORDER_WAIT };
            let answer = tokio::select! {
                r = mailbox.waiting(wait) => r,
                _ = stop.wait_for(|s| *s) => return,
            };
            let done = match answer {
                Ok((orders, org)) => {
                    let pinned = if let Some(org) = org {
                        load(&base).and_then(|link| {
                            let expected = link.context("service link ended")?;
                            pin_passkeys(&base, &expected, &org)
                        })
                    } else { Ok(()) };
                    match pinned {
                        Ok(()) => orders_client::process(&mailbox, &orders_client::LocalExecutor { registry: registry.clone(), base: base.clone() }, orders,
                            || active_link(&base).as_ref() == Some(&link)).await,
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            };
            pause = match done {
                Ok(()) => {
                    failures = 0;
                    if left { RELOAD_INTERVAL.min(interval) } else { interval.saturating_sub(begun.elapsed()) }
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    tracing::debug!("service order poll failed: {e:#}");
                    backoff_delay(failures, interval, BACKOFF_MAX, rand::random::<f64>())
                }
            };
        }
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            _ = tokio::time::sleep(pause) => {}
        }
    }
}

async fn run_reporter_with(
    base: PathBuf,
    registry: Arc<PoolRegistry>,
    mut stop: watch::Receiver<bool>,
    cfg: ReporterConfig,
) {
    let client = match build_client() {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("service reporter could not create HTTP client: {e:#}");
            return;
        }
    };

    let started = Instant::now();
    let mut active_key: Option<(String, String, Zeroizing<String>)> = None;
    // Saved for `puddle up --status`, at most once per report interval to spare the disk.
    let mut last_saved_at: Option<Instant> = None;
    let mut last_sent: Option<ReportRequest> = None;
    let mut last_sent_at: Option<Instant> = None;
    let mut failures: u32 = 0;
    let mut next_retry: Option<Instant> = None;

    loop {
        if *stop.borrow() {
            break;
        }

        let Some((url, machine_id, token)) = active_link(&base) else {
            active_key = None;
            last_sent = None;
            last_sent_at = None;
            failures = 0;
            next_retry = None;
            tokio::select! {
                _ = stop.wait_for(|s| *s) => break,
                _ = tokio::time::sleep(cfg.reload_interval) => {}
            }
            continue;
        };

        let key = (url.clone(), machine_id.clone(), token.clone());
        if active_key.as_ref() != Some(&key) {
            active_key = Some(key);
            last_saved_at = None;
            last_sent = None;
            last_sent_at = None;
            failures = 0;
            next_retry = None;
        }

        if let Some(retry_at) = next_retry {
            let now = Instant::now();
            if now < retry_at {
                let wait = (retry_at - now).min(cfg.reload_interval);
                tokio::select! {
                    _ = stop.wait_for(|s| *s) => break,
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            }
        }

        let report = registry.build_report();
        let opening = report.pools.is_empty() && started.elapsed() < cfg.startup_grace;
        let wait_for = if last_sent.as_ref() == Some(&report) { cfg.report_interval } else { cfg.change_interval };
        let due = !opening && last_sent_at.is_none_or(|t| t.elapsed() >= wait_for);

        if due {
            let mut proven = report.clone();
            proven.check_unlink(&base);
            let homes = registry.homes();
            prove_keys(&mut proven, &homes, &base, &url, &machine_id);
            proven.os = system_version();
            let space = disk_space(homes.values().map(PathBuf::as_path))
                .or_else(|| disk_space(std::iter::once(base.as_path())));
            (proven.disk_free, proven.disk_total) = (space.map(|s| s.0), space.map(|s| s.1));
            let outcome = match join_report(&base, &url, &machine_id, &token) {
                Ok(join) => {
                    proven.join = join;
                    proven.pinned = load(&base).ok().flatten().and_then(|link| link.pinned.clone())
                        .map(|p| p.passkeys.into_iter().map(|key| key.credential_id).collect()).unwrap_or_default();
                    tokio::select! {
                        r = send_report(&client, &url, &token, &proven) => r,
                        _ = stop.wait_for(|s| *s) => break,
                    }
                }
                Err(e) => Err(e),
            };
            match outcome {
                Ok(ReportOutcome::Accepted) => {
                    last_sent = Some(report);
                    last_sent_at = Some(Instant::now());
                    failures = 0;
                    next_retry = None;
                    if last_saved_at.is_none_or(|t| t.elapsed() >= cfg.report_interval / 2) {
                        match record_report(&base, &url, &machine_id, &token, now_ms()) {
                            Ok(_) => last_saved_at = Some(Instant::now()),
                            Err(e) => tracing::debug!("updating service.json after report: {e:#}"),
                        }
                    }
                }
                Ok(ReportOutcome::Unauthorized) => {
                    tracing::warn!("service link ended (unauthorized); run `puddle up` to link again");
                    if let Err(e) = record_ended(&base, &url, &machine_id, &token) {
                        tracing::debug!("marking service link ended: {e:#}");
                    }
                    active_key = None;
                    last_sent = None;
                    last_sent_at = None;
                    failures = 0;
                    next_retry = None;
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let delay = backoff_delay(
                        failures,
                        cfg.backoff_base,
                        cfg.backoff_max,
                        rand::random::<f64>(),
                    );
                    next_retry = Some(Instant::now() + delay);
                    tracing::debug!(
                        "service report failed (attempt {failures}, retrying in {:.1}s): {e:#}",
                        delay.as_secs_f64()
                    );
                }
            }
            continue;
        }

        let until_due = match last_sent_at {
            Some(t) => wait_for.saturating_sub(t.elapsed()),
            None => cfg.startup_grace.saturating_sub(started.elapsed()),
        };
        let wait = until_due.min(cfg.reload_interval);
        let pacing = last_sent.is_some() && last_sent.as_ref() != Some(&report);
        tokio::select! {
            _ = stop.wait_for(|s| *s) => break,
            _ = registry.notified(), if !pacing => {}
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::Signature;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[cfg(feature = "cli")]
    mod pools;

    #[test]
    fn names_the_system_and_the_fullest_disk() {
        let plist = "<dict>\n\t<key>ProductName</key>\n\t<string>macOS</string>\n\t<key>ProductVersion</key>\n\t<string>27.1</string>\n</dict>";
        assert_eq!(plist_string(plist, "ProductVersion"), Some("27.1"));
        assert_eq!(plist_string(plist, "Missing"), None);
        let ubuntu = "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\n";
        assert_eq!(os_release_name(ubuntu).as_deref(), Some("Ubuntu 26.04"));
        assert_eq!(os_release_name("NAME='Arch Linux'\n").as_deref(), Some("Arch Linux"));
        assert_eq!(os_release_name("ID=x\n"), None);
        if cfg!(target_os = "macos") {
            assert!(system_version().unwrap().starts_with("macOS "));
        }

        let here = std::env::temp_dir();
        let (free, total) = disk_space([here.as_path(), Path::new("/no/such/folder")].into_iter()).unwrap();
        assert!(free <= total && total > 0);
        assert_eq!(disk_space([Path::new("/no/such/folder")].into_iter()), None);
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "puddle-svc-{name}-{:016x}",
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn first_passkeys_are_pinned_to_the_link_and_join_key_rotates_once() {
        let base = scratch("pin-join");
        let url = "https://console.example";
        save_linked(&base, url.into(), "01".repeat(16), "studio", "token".into(), None).unwrap();
        let link = load(&base).unwrap().unwrap();
        let signing = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let credential = OrgCredential {
            credential_id: data_encoding::BASE64URL_NOPAD.encode(&[3; 16]),
            public_key: data_encoding::BASE64URL_NOPAD.encode(signing.verifying_key().to_encoded_point(false).as_bytes()),
            rp_id: "console.example".into(), origin: url.into(), backup_key: None,
        };
        let org = OrgPasskeys { org_id: "02".repeat(16), passkeys: vec![credential.clone()] };
        let mut bad = org.clone();
        bad.passkeys[0].origin = "https://attacker.example".into();
        assert!(pin_passkeys(&base, &link, &bad).is_err());
        assert_eq!(status(&base).unwrap().pinned_passkeys, 0);
        pin_passkeys(&base, &link, &org).unwrap();
        let first = load(&base).unwrap().unwrap().pinned.clone().unwrap();
        assert_eq!(first.passkeys.len(), 1);
        let other = OrgPasskeys { org_id: "03".repeat(16), passkeys: vec![OrgCredential {
            credential_id: "changed".into(), ..credential
        }] };
        pin_passkeys(&base, &link, &other).unwrap();
        assert_eq!(load(&base).unwrap().unwrap().pinned.clone().unwrap().org_id, first.org_id);

        let report = join_report(&base, url, &link.machine_id, "token").unwrap().unwrap();
        let device: EndpointId = report.device_key.parse().unwrap();
        let message = format!("puddle service join key v1\n{url}\n{}\n{}", link.machine_id, report.seal_key);
        let sig = data_encoding::BASE64URL_NOPAD.decode(report.proof.as_bytes()).unwrap();
        device.verify(message.as_bytes(), &Signature::from_bytes(&sig.try_into().unwrap())).unwrap();
        assert_eq!(join_report(&base, url, &link.machine_id, "token").unwrap().unwrap().device_key, report.device_key);
        // A pool that uses it, however it got there.
        let join = load(&base).unwrap().unwrap().join_key.clone().unwrap();
        let cfg = crate::config::Config::with_keys(SecretKey::generate().public(), "x".into(), "x".into(), &join.device(), &join.seal());
        cfg.init(&base.join("pools/x"), &crate::members::Log::new(cfg.pool)).unwrap();
        assert_ne!(join_report(&base, url, &link.machine_id, "token").unwrap().unwrap().device_key, report.device_key);
        unlink(&base).unwrap();
        assert_eq!(status(&base).unwrap().pinned_passkeys, 0);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn signing_in_again_keeps_the_trusted_passkeys() {
        let base = scratch("pin-again");
        let url = "https://console.example";
        let credential = |n: u8| OrgCredential {
            credential_id: data_encoding::BASE64URL_NOPAD.encode(&[n; 16]),
            public_key: data_encoding::BASE64URL_NOPAD.encode(
                p256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap().verifying_key().to_encoded_point(false).as_bytes()),
            rp_id: "console.example".into(), origin: url.into(), backup_key: None,
        };
        let org = |keys: &[u8]| Some(OrgPasskeys { org_id: "02".repeat(16), passkeys: keys.iter().map(|&n| credential(n)).collect() });
        let machine = "01".repeat(16);
        let sign_in = |org| save_linked(&base, url.into(), machine.clone(), "studio", "token".into(), org);
        let codes = || status(&base).unwrap().passkey_codes;
        sign_in(org(&[3])).unwrap();
        let trusted = codes();
        assert_eq!(trusted.len(), 1);
        assert!(record_ended(&base, url, &machine, "token").unwrap());

        // Others are refused, and nothing is saved.
        let error = sign_in(org(&[4])).unwrap_err().to_string();
        assert!(error.contains(&trusted[0]) && error.contains("puddle down"), "{error}");
        assert!(status(&base).unwrap().ended);
        // Neither an empty list nor an added passkey changes the trusted ones.
        for offered in [None, org(&[]), org(&[3, 4])] {
            sign_in(offered).unwrap();
            assert_eq!(codes(), trusted);
            assert!(record_ended(&base, url, &machine, "token").unwrap());
        }
        unlink(&base).unwrap();
        sign_in(org(&[4])).unwrap();
        assert_ne!(codes(), trusted);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[derive(Clone, Debug)]
    struct TestReq {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl TestReq {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    enum TestReply {
        Raw(Vec<u8>),
        Drop,
    }

    impl TestReply {
        fn json(status: u16, reason: &str, body: &serde_json::Value) -> Self {
            let bytes = serde_json::to_vec(body).unwrap();
            Self::bytes(status, reason, "application/json", &bytes)
        }

        fn bytes(status: u16, reason: &str, content_type: &str, body: &[u8]) -> Self {
            let mut raw = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            raw.extend_from_slice(body);
            Self::Raw(raw)
        }

        fn status(status: u16, reason: &str) -> Self {
            Self::Raw(
                format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .into_bytes(),
            )
        }

        fn redirect(location: &str) -> Self {
            Self::Raw(
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
            )
        }
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<TestReq> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = head.split("\r\n");
        let first = lines.next()?;
        let mut parts = first.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();
        let mut headers = Vec::new();
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let v = v.trim().to_string();
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.parse().unwrap_or(0);
                }
                headers.push((k.trim().to_string(), v));
            }
        }
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        Some(TestReq { method, path, headers, body })
    }

    async fn start_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(TestReq) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = TestReply> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let handler = handler.clone();
                tokio::spawn(async move {
                    if let Some(req) = read_http_request(&mut stream).await {
                        match handler(req).await {
                            TestReply::Raw(bytes) => {
                                let _ = stream.write_all(&bytes).await;
                                let _ = stream.shutdown().await;
                            }
                            TestReply::Drop => {
                                drop(stream);
                            }
                        }
                    }
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn validates_service_urls_and_refuses_non_loopback_http() {
        assert_eq!(
            validate_service_url("https://service.example.com/").unwrap(),
            "https://service.example.com"
        );
        assert_eq!(
            validate_service_url("http://127.0.0.1:8791/").unwrap(),
            "http://127.0.0.1:8791"
        );
        assert_eq!(
            validate_service_url("http://localhost:8791").unwrap(),
            "http://localhost:8791"
        );
        assert_eq!(
            validate_service_url("http://[::1]:8791/").unwrap(),
            "http://[::1]:8791"
        );
        assert!(validate_service_url("http://example.com").is_err());
        assert!(validate_service_url("http://192.168.1.5:8787").is_err());
        assert!(validate_service_url("ftp://localhost").is_err());
        assert!(validate_service_url("https://user:pass@example.com").is_err());
        assert!(validate_service_url("https://example.com?a=1").is_err());
        assert!(validate_service_url("https://example.com\n").is_err());
        assert!(validate_service_url("https://example.com/\x1b[31m").is_err());
    }

    #[test]
    fn display_urls_use_the_configured_console_host() {
        let console = "https://console.example";
        let link = "https://console.example/d/ABCD1234";
        assert_eq!(validate_display_url(link, console).unwrap(), link);
        assert!(validate_display_url("https://other.example/d/ABCD1234", console).is_err());
        assert!(validate_display_url("https://console.example/d/1234\x1b[2J", console).is_err());
        assert!(validate_display_url("https://user@console.example/d/ABCD1234", console).is_err());
        assert!(validate_display_url("javascript:alert(1)", console).is_err());

        let local = "http://127.0.0.1:8787";
        let local_link = "http://127.0.0.1:8787/d/ABCD1234";
        assert_eq!(validate_display_url(local_link, local).unwrap(), local_link);
        assert!(validate_display_url(local_link, "https://127.0.0.1:8787").is_err());
        assert!(validate_display_url("http://localhost:8787/d/ABCD1234", local).is_err());
        assert!(validate_display_url("https://127.0.0.1:8787/d/ABCD1234", local).is_ok());
    }

    #[test]
    fn backoff_scales_with_jitter_and_caps_at_five_minutes() {
        let base = BACKOFF_BASE;
        let max = BACKOFF_MAX;
        assert_eq!(backoff_delay(1, base, max, 1.0), Duration::from_secs(5));
        assert_eq!(backoff_delay(1, base, max, 0.0), Duration::from_millis(3750));
        assert_eq!(backoff_delay(2, base, max, 1.0), Duration::from_secs(10));
        assert_eq!(backoff_delay(3, base, max, 1.0), Duration::from_secs(20));
        assert_eq!(backoff_delay(20, base, max, 1.0), max);
        assert_eq!(backoff_delay(20, base, max, 0.0), Duration::from_secs(225));
        for attempt in 1..=15 {
            let lo = backoff_delay(attempt, base, max, 0.0);
            let hi = backoff_delay(attempt, base, max, 1.0);
            assert!(lo <= hi && hi <= max);
        }
    }

    #[tokio::test]
    async fn key_sign_in_rejects_hostile_replies_without_echoing_secrets() {
        let base = scratch("key-link");
        let key = format!("puddle-key-{}", "a".repeat(64));
        let (_tx, stop) = watch::channel(false);
        let calls = AtomicUsize::new(0);
        let (url, srv) = start_server(move |req| {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(req.path, "/v1/link/key");
                match n {
                    0 => TestReply::redirect("/trap"),
                    1 => TestReply::json(200, "OK", &serde_json::json!({"status": body["key"]})),
                    2 => TestReply::json(200, "OK", &serde_json::json!({"status":"linked",
                        "machine_id":"1".repeat(32), "token":"2".repeat(64),
                        "org":{"org_id":"3".repeat(32),"passkeys":[{
                            "origin":"https://elsewhere.example","rp_id":"elsewhere.example",
                            "public_key":"bad","credential_id":"bad"}]}})),
                    _ => TestReply::json(200, "OK", &serde_json::json!({"status":"x".repeat(MAX_RESPONSE_BYTES)})),
                }
            }
        }).await;
        for _ in 0..4 {
            let err = link_with_key(&base, &url, "rack", &key, stop.clone()).await.unwrap_err();
            assert!(!format!("{err:#}").contains(&key));
            assert!(load(&base).unwrap().is_none());
        }
        srv.abort();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[tokio::test]
    async fn link_success_file_mode_already_linked_and_status_hides_token() {
        use std::os::unix::fs::PermissionsExt;
        let base = scratch("link-ok");
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_srv = polls.clone();
        let (url, srv) = start_server(move |req| {
            let polls = polls_srv.clone();
            async move {
                match (req.method.as_str(), req.path.as_str()) {
                    ("POST", "/v1/link/start") => TestReply::json(
                        200,
                        "OK",
                        &serde_json::json!({
                            "poll_secret": "a".repeat(64),
                            "link_code": "ABCD1234",
                            "url": format!("http://{}/d/ABCD1234", req.header("host").unwrap()),
                            "expires": now_ms() + 60_000,
                        }),
                    ),
                    ("POST", "/v1/link/poll") => {
                        if polls.fetch_add(1, Ordering::SeqCst) == 0 {
                            TestReply::json(200, "OK", &serde_json::json!({"status": "waiting"}))
                        } else {
                            TestReply::json(
                                200,
                                "OK",
                                &serde_json::json!({
                                    "status": "linked",
                                    "machine_id": "11111111111111111111111111111111",
                                    "token": "super-secret-machine-token-999",
                                }),
                            )
                        }
                    }
                    _ => TestReply::status(404, "Not Found"),
                }
            }
        })
        .await;

        let (_tx, rx) = watch::channel(false);
        let mut disclosed = String::new();
        let mut shown_url = String::new();
        let out = link_machine_with(
            &base,
            &url,
            "my-laptop",
            rx.clone(),
            Duration::from_millis(10),
            |m| disclosed = m.to_string(),
            |u| shown_url = u.to_string(),
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            LinkOutcome::Linked {
                url: url.clone(),
                machine_id: "11111111111111111111111111111111".into(),
            }
        );
        assert!(disclosed.contains("never sees file names, contents or private keys"));
        assert_eq!(shown_url, format!("{url}/d/ABCD1234"));

        // File mode must be 0600.
        let mode = std::fs::metadata(file_path(&base)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Status JSON and Debug output must never contain the token.
        let st = status(&base).unwrap();
        assert!(st.linked && !st.ended);
        let st_json = serde_json::to_string(&st).unwrap();
        assert!(!st_json.contains("super-secret-machine-token-999"));
        let stored = load(&base).unwrap().unwrap();
        assert!(!format!("{stored:?}").contains("super-secret-machine-token-999"));

        // Running link again reports AlreadyLinked without contacting the server.
        let out2 = link_machine_with(&base, &url, "my-laptop", rx, Duration::from_millis(10), |_| {}, |_| {})
            .await
            .unwrap();
        assert_eq!(
            out2,
            LinkOutcome::AlreadyLinked {
                url: url.clone(),
                machine_id: "11111111111111111111111111111111".into(),
            }
        );

        // Unlink works offline and clears state.
        assert!(unlink(&base).unwrap());
        assert!(!unlink(&base).unwrap());
        assert!(!status(&base).unwrap().linked);

        srv.abort();
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn link_expiry_and_interruption() {
        let base = scratch("link-exp-int");
        let (url, srv) = start_server(|req| async move {
            match req.path.as_str() {
                "/v1/link/start" => TestReply::json(
                    200,
                    "OK",
                    &serde_json::json!({
                        "poll_secret": "b".repeat(64),
                        "link_code": "WXYZ5678",
                        "url": format!("http://{}/d/WXYZ5678", req.header("host").unwrap()),
                        "expires": now_ms() + 60_000,
                    }),
                ),
                "/v1/link/poll" => TestReply::status(404, "Not Found"),
                _ => TestReply::status(404, "Not Found"),
            }
        })
        .await;
        let (_tx, rx) = watch::channel(false);
        let err = link_machine_with(&base, &url, "dev", rx, Duration::from_millis(10), |_| {}, |_| {})
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("expired"), "{err:#}");
        assert!(load(&base).unwrap().is_none());
        srv.abort();

        // Interruption while polling.
        let (url2, srv2) = start_server(|req| async move {
            match req.path.as_str() {
                "/v1/link/start" => TestReply::json(
                    200,
                    "OK",
                    &serde_json::json!({
                        "poll_secret": "c".repeat(64),
                        "link_code": "INT12345",
                        "url": format!("http://{}/d/INT12345", req.header("host").unwrap()),
                        "expires": now_ms() + 60_000,
                    }),
                ),
                "/v1/link/poll" => TestReply::json(200, "OK", &serde_json::json!({"status": "waiting"})),
                _ => TestReply::status(404, "Not Found"),
            }
        })
        .await;
        let (tx, rx) = watch::channel(false);
        let cancel = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = tx.send(true);
        });
        let out = link_machine_with(&base, &url2, "dev", rx, Duration::from_secs(5), |_| {}, |_| {})
            .await
            .unwrap();
        assert_eq!(out, LinkOutcome::Cancelled);
        assert!(load(&base).unwrap().is_none());
        cancel.await.unwrap();
        srv2.abort();
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn link_recovers_from_lost_reply_on_poll() {
        let base = scratch("link-lost");
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_srv = polls.clone();
        let (url, srv) = start_server(move |req| {
            let polls = polls_srv.clone();
            async move {
                match req.path.as_str() {
                    "/v1/link/start" => TestReply::json(
                        200,
                        "OK",
                        &serde_json::json!({
                            "poll_secret": "d".repeat(64),
                            "link_code": "LOST1234",
                            "url": format!("http://{}/d/LOST1234", req.header("host").unwrap()),
                            // As seen by a device whose clock runs far ahead.
                            "expires": 1,
                        }),
                    ),
                    "/v1/link/poll" => match polls.fetch_add(1, Ordering::SeqCst) {
                        0 => TestReply::Drop,
                        1 => TestReply::status(503, "Service Unavailable"),
                        // Cut off after the headers, with the token already issued.
                        2 => TestReply::Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n{\"status\":".to_vec()),
                        _ => TestReply::json(
                            200,
                            "OK",
                            &serde_json::json!({
                                "status": "linked",
                                "machine_id": "22222222222222222222222222222222",
                                "token": "recovered-token-abc",
                            }),
                        ),
                    },
                    _ => TestReply::status(404, "Not Found"),
                }
            }
        })
        .await;
        let (_tx, rx) = watch::channel(false);
        let out = link_machine_with(&base, &url, "dev", rx, Duration::from_millis(10), |_| {}, |_| {})
            .await
            .unwrap();
        assert_eq!(
            out,
            LinkOutcome::Linked {
                url,
                machine_id: "22222222222222222222222222222222".into(),
            }
        );
        assert_eq!(polls.load(Ordering::SeqCst), 4);
        srv.abort();
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn refuses_redirects_oversized_malformed_and_control_chars() {
        let base = scratch("link-hostile");
        let (_tx, rx) = watch::channel(false);

        // 1. Redirect refusal (and verify redirect target is never hit).
        let target_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = target_hits.clone();
        let (url, srv) = start_server(move |req| {
            let hits = hits_srv.clone();
            async move {
                if req.path == "/redirected" {
                    hits.fetch_add(1, Ordering::SeqCst);
                    return TestReply::status(200, "OK");
                }
                TestReply::redirect("/redirected")
            }
        })
        .await;
        let err = link_machine_with(&base, &url, "dev", rx.clone(), Duration::from_millis(10), |_| {}, |_| {})
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("redirect"), "{err:#}");
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        srv.abort();

        // 2. Oversized response (> 16 KiB).
        let (url, srv) = start_server(|_| async move {
            let huge = vec![b'x'; MAX_RESPONSE_BYTES + 100];
            TestReply::bytes(200, "OK", "application/json", &huge)
        })
        .await;
        let err = link_machine_with(&base, &url, "dev", rx.clone(), Duration::from_millis(10), |_| {}, |_| {})
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("limit"), "{err:#}");
        srv.abort();

        // 3. Malformed JSON.
        let (url, srv) = start_server(|_| async move {
            TestReply::bytes(200, "OK", "application/json", b"{not valid json")
        })
        .await;
        let err = link_machine_with(&base, &url, "dev", rx.clone(), Duration::from_millis(10), |_| {}, |_| {})
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("malformed"), "{err:#}");
        srv.abort();

        // 4. Control characters in returned URL.
        let (url, srv) = start_server(|_| async move {
            TestReply::json(
                200,
                "OK",
                &serde_json::json!({
                    "poll_secret": "e".repeat(64),
                    "link_code": "CTRL1234",
                    "url": "https://service.example/d/CTRL1234\x1b]0;pwned\x07",
                    "expires": now_ms() + 60_000,
                }),
            )
        })
        .await;
        let err = link_machine_with(&base, &url, "dev", rx.clone(), Duration::from_millis(10), |_| {}, |_| {})
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("control"), "{err:#}");
        srv.abort();

        // 5. Control characters in error message are stripped.
        let (url, srv) = start_server(|_| async move {
            TestReply::json(
                400,
                "Bad Request",
                &serde_json::json!({"error": "bad\x1b[31m\ninput"}),
            )
        })
        .await;
        let err = link_machine_with(&base, &url, "dev", rx, Duration::from_millis(10), |_| {}, |_| {})
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(!msg.chars().any(char::is_control), "{msg:?}");
        assert!(msg.contains("bad[31minput"), "{msg:?}");
        srv.abort();

        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn reporter_handles_401_and_stops() {
        let base = scratch("rep-401");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let (url, srv) = start_server(move |req| {
            let hits = hits_srv.clone();
            async move {
                if req.path == "/v1/report" {
                    hits.fetch_add(1, Ordering::SeqCst);
                    return TestReply::status(401, "Unauthorized");
                }
                TestReply::status(404, "Not Found")
            }
        })
        .await;
        save_linked(&base, url.clone(), "33333333333333333333333333333333".into(), "studio", "tok-401".into(), None).unwrap();

        let registry = PoolRegistry::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = ReporterConfig {
            report_interval: Duration::from_millis(40),
            change_interval: Duration::from_millis(10),
            startup_grace: Duration::ZERO,
            reload_interval: Duration::from_millis(20),
            backoff_base: Duration::from_millis(10),
            backoff_max: Duration::from_millis(50),
        };
        let task = tokio::spawn(run_reporter_with(base.clone(), registry, stop_rx, cfg));

        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = stop_tx.send(true);
        task.await.unwrap();

        assert_eq!(hits.load(Ordering::SeqCst), 1, "must stop reporting after 401");
        let st = status(&base).unwrap();
        assert!(!st.linked);
        assert!(st.ended);
        assert_eq!(st.machine_id.as_deref(), Some("33333333333333333333333333333333"));
        assert!(load(&base).unwrap().unwrap().token.is_none(), "token must be wiped on 401");

        srv.abort();
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn down_while_report_is_in_flight_does_not_resurrect_service_json() {
        let base = scratch("rep-inflight-down");
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let entered_srv = entered.clone();
        let release_srv = release.clone();
        let (url, srv) = start_server(move |req| {
            let entered = entered_srv.clone();
            let release = release_srv.clone();
            async move {
                if req.path == "/v1/report" {
                    entered.notify_one();
                    release.notified().await;
                    return TestReply::status(204, "No Content");
                }
                TestReply::status(404, "Not Found")
            }
        })
        .await;
        save_linked(&base, url, "44444444444444444444444444444444".into(), "studio", "tok-inflight".into(), None).unwrap();

        let registry = PoolRegistry::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = ReporterConfig {
            report_interval: Duration::from_secs(60),
            change_interval: Duration::from_millis(10),
            startup_grace: Duration::ZERO,
            reload_interval: Duration::from_millis(20),
            backoff_base: Duration::from_millis(10),
            backoff_max: Duration::from_millis(50),
        };
        let task = tokio::spawn(run_reporter_with(base.clone(), registry, stop_rx, cfg));

        // Wait until the report request is in flight on the server.
        entered.notified().await;
        // Run `puddle down` while the request is in flight.
        assert!(unlink(&base).unwrap());
        assert!(!file_path(&base).exists());
        // Let the server reply 204.
        release.notify_one();
        tokio::time::sleep(Duration::from_millis(80)).await;

        let _ = stop_tx.send(true);
        task.await.unwrap();

        assert!(!file_path(&base).exists(), "service.json must not be resurrected after down");
        assert!(!status(&base).unwrap().linked);

        srv.abort();
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn reporter_waits_for_pools_to_open_and_paces_changes() {
        let base = scratch("rep-pace");
        let received = Arc::new(Mutex::new(Vec::<ReportRequest>::new()));
        let received_srv = received.clone();
        let (url, srv) = start_server(move |req| {
            received_srv.lock().unwrap().push(serde_json::from_slice(&req.body).unwrap());
            async { TestReply::status(204, "No Content") }
        })
        .await;
        save_linked(&base, url, "66666666666666666666666666666666".into(), "studio", "tok-pace".into(), None).unwrap();
        let registry = PoolRegistry::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = ReporterConfig {
            report_interval: Duration::from_secs(60),
            change_interval: Duration::from_millis(500),
            startup_grace: Duration::from_secs(60),
            reload_interval: Duration::from_millis(10),
            backoff_base: Duration::from_millis(10),
            backoff_max: Duration::from_millis(50),
        };
        let task = tokio::spawn(run_reporter_with(base.clone(), registry.clone(), stop_rx, cfg));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(received.lock().unwrap().is_empty(), "reported no pools while they were still opening");

        let mut snap = PoolSnapshot {
            removals: None, settings: None,
            pool: iroh::SecretKey::generate().public(),
            device: iroh::SecretKey::generate().public(),
            person: None,
            name: "studio".into(),
            role: Some(Role::Editor),
            size: 0,
            stored: None,
            holds: 0,
            used: 0,
            limit: 0,
            offload: false,
            transient: false,
            complete: false,
            capacity: None,
                copies: None,
                recovery_unsaved: false,
        };
        let begun = Instant::now();
        while begun.elapsed() < Duration::from_millis(900) {
            snap.size += 1;
            registry.update(base.join("pool-a"), snap.clone());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
        let got = received.lock().unwrap().clone();
        assert!((2..=4).contains(&got.len()), "sent {} reports", got.len());
        assert_eq!(got.last().unwrap().pools[0].size, snap.size, "the last change was not reported");

        let _ = stop_tx.send(true);
        task.await.unwrap();
        srv.abort();
        std::fs::remove_dir_all(&base).ok();
    }

    #[cfg(feature = "cli")]
    #[tokio::test]
    async fn orders_are_polled_for_linked_devices_and_dropped_after_unlinking() {
        let base = scratch("orders-poll");
        let home = base.join("pool-a");
        std::fs::create_dir_all(&home).unwrap();
        let pool = iroh::SecretKey::generate().public();
        let me = iroh::SecretKey::generate().public();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let order = serde_json::json!([{"id": "03".repeat(16), "order": {"version": 1, "org_id": "01".repeat(16),
            "pool_id": service_pool_id(&pool), "executor": me, "action": {"kind": "remove_device", "device": me},
            "id": "09".repeat(32), "issued_ms": 1, "expires_ms": 2}, "assertion": {"credential_id": "x",
            "client_data_json": "x", "authenticator_data": "x", "signature": "x"}}]);
        let (seen_srv, order_srv, base_srv) = (seen.clone(), order.clone(), base.clone());
        let (url, srv) = start_server(move |req| {
            let (seen, order, base) = (seen_srv.clone(), order_srv.clone(), base_srv.clone());
            async move {
                let polls = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(req.path.clone());
                    seen.iter().filter(|p| p.starts_with("/v1/actions?")).count()
                };
                if req.path.ends_with("/result") { return TestReply::status(204, "No Content") }
                // The device is unlinked while the third request is open.
                if polls == 3 { unlink(&base).unwrap(); }
                if polls >= 2 { TestReply::json(200, "OK", &order) } else { TestReply::json(200, "OK", &serde_json::json!([])) }
            }
        }).await;
        save_linked(&base, url, "55".repeat(16), "studio", "tok".into(), None).unwrap();
        let registry = PoolRegistry::new();
        registry.update(home.clone(), PoolSnapshot { removals: None, settings: None, pool, device: me, person: None, name: "studio".into(),
            role: Some(Role::Admin), size: 0, stored: None, holds: 0, used: 0, limit: 0, offload: false, transient: false, complete: true, capacity: None, copies: None, recovery_unsaved: false });
        let (stop_tx, stop_rx) = watch::channel(false);
        let task = tokio::spawn(run_orders_with(base.clone(), registry, stop_rx, Duration::from_millis(20)));
        tokio::time::sleep(Duration::from_millis(300)).await;
        let paths = seen.lock().unwrap().clone();
        let result = format!("/v1/actions/{}/result", "03".repeat(16));
        assert_eq!(paths, ["/v1/actions?wait=25", "/v1/actions?wait=25", &result, "/v1/actions?wait=25"],
            "the order that came after unlinking must not be answered");
        let _ = stop_tx.send(true);
        task.await.unwrap();
        srv.abort();
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn reporter_notices_up_and_down_without_restart() {
        let base = scratch("rep-live-up-down");
        let received = Arc::new(Mutex::new(Vec::<ReportRequest>::new()));
        let received_srv = received.clone();
        let (url, srv) = start_server(move |req| {
            let received = received_srv.clone();
            async move {
                if req.path == "/v1/report" && req.header("authorization") == Some("Bearer tok-live") {
                    let parsed: ReportRequest = serde_json::from_slice(&req.body).unwrap();
                    received.lock().unwrap().push(parsed);
                    return TestReply::status(204, "No Content");
                }
                TestReply::status(401, "Unauthorized")
            }
        })
        .await;

        let registry = PoolRegistry::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let cfg = ReporterConfig {
            report_interval: Duration::from_secs(60),
            change_interval: Duration::from_millis(10),
            startup_grace: Duration::ZERO,
            reload_interval: Duration::from_millis(20),
            backoff_base: Duration::from_millis(10),
            backoff_max: Duration::from_millis(50),
        };
        let task = tokio::spawn(run_reporter_with(base.clone(), registry.clone(), stop_rx, cfg));

        // Starts unlinked: no reports sent.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(received.lock().unwrap().is_empty());

        // Link while running: reporter picks it up and sends initial report.
        save_linked(&base, url, "55555555555555555555555555555555".into(), "studio", "tok-live".into(), None).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(received.lock().unwrap().len(), 1);
        assert!(status(&base).unwrap().last_report.is_some());

        // Pool change triggers another report immediately.
        let pool_id = iroh::SecretKey::generate().public();
        registry.update(
            base.join("pool-a"),
            PoolSnapshot {
                removals: None, settings: None,
                pool: pool_id,
                device: iroh::SecretKey::generate().public(),
                person: None,
                name: "studio".into(),
                role: Some(Role::Admin),
                size: 1024,
                stored: Some(1040),
                holds: 1040,
                used: 1040,
                limit: 5 << 30,
                offload: false,
                transient: false,
                complete: true,
                capacity: None,
                copies: None,
                recovery_unsaved: false,
            },
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(received.lock().unwrap().len(), 2);
        // The disk changes all the time. That alone must not send another.
        let last = received.lock().unwrap()[1].clone();
        assert!(last.disk_total.unwrap() >= last.disk_free.unwrap());
        assert_eq!(last.os, system_version());

        // Unlink while running: further pool changes send nothing.
        assert!(unlink(&base).unwrap());
        tokio::time::sleep(Duration::from_millis(60)).await;
        let count_after_down = received.lock().unwrap().len();
        registry.remove(&base.join("pool-a"));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(received.lock().unwrap().len(), count_after_down);

        let _ = stop_tx.send(true);
        task.await.unwrap();
        srv.abort();
        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn report_from_real_pool_omits_file_names_raw_pool_id_and_other_members() -> Result<()> {
        use crate::{
            config::Config,
            index::FileBody,
            members::Log,
            node::{Discovery, Settings, start},
        };

        let dir = scratch("rep-privacy");
        let root = iroh::SecretKey::generate();
        let pool_id = root.public();
        let alice_cfg = Config::new(pool_id, "Studio".into(), "alice-mac".into());
        let bob_cfg = Config::new(pool_id, "Studio".into(), "bob-box".into());
        let alice_id = alice_cfg.key().public();
        let bob_id = bob_cfg.key().public();
        let now = now_ms();
        let (mut log, _) = Log::create(&root, alice_cfg.as_device(), now)?;
        log.add(&root, bob_cfg.as_device(), Role::Storage, now + 1)?;
        alice_cfg.init(&dir, &log)?;

        let work = crate::layout::work(&dir)?;
        let set = Settings::new(dir.clone(), work, iroh::RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&dir, None)?, set, &mut stop).await?.context("stopped")?;

        let secret_file_name = "top-secret-payroll-2026-xyz987.xlsx";
        let file_size = 42_000u64;
        let hash = iroh_blobs::Hash::new("secret-blob-bytes");
        let body = FileBody::new(hash, file_size, [3; 32], [9; 32], false);
        core.insert_test_file_for_service(secret_file_name, body.clone(), true);

        let snap = core.service_snapshot();
        let mut cached = snap.clone();
        cached.offload = true;
        let cached_report = build_report_from_snapshots(&[cached]);
        assert_eq!(cached_report.pools[0].holds, body.sealed());
        assert!(cached_report.pools[0].complete && cached_report.pools[0].transient);
        let report = build_report_from_snapshots(&[snap]);
        let json = serde_json::to_string(&report)?;

        assert!(!json.contains(secret_file_name), "leaked file name: {json}");
        assert!(!json.contains("payroll"), "leaked file path part: {json}");
        assert!(!json.contains(&pool_id.to_string()), "leaked raw pool ID: {json}");
        assert!(!json.contains(&pool_id.fmt_short().to_string()), "leaked short pool ID: {json}");
        assert!(!json.contains(&bob_id.to_string()), "leaked member ID: {json}");
        assert!(!json.contains("bob-box"), "leaked peer device name: {json}");

        assert_eq!(report.kind, "computer");
        assert!(report.admin);
        assert_eq!(report.pools.len(), 1);
        assert_eq!(report.pools[0].id, service_pool_id(&pool_id));
        assert_eq!(report.pools[0].device_id, Some(alice_id.to_string()));
        assert_eq!(report.pools[0].person_id, None);

        // Each reported key signs for this machine at this service. One it cannot sign for goes.
        let machine = "0a".repeat(16);
        let homes = BTreeMap::from([(service_pool_id(&pool_id), dir.clone())]);
        let mut proven = report.clone();
        proven.pools[0].person_id = Some(bob_id.to_string());
        prove_keys(&mut proven, &homes, &dir, "https://console.example", &machine);
        let raw = data_encoding::HEXLOWER.decode(proven.pools[0].device_proof.as_ref().unwrap().as_bytes())?;
        let signature = iroh::Signature::from_bytes(raw.as_slice().try_into()?);
        let message = |machine: &str| key_proof_message("device", "https://console.example", machine, &service_pool_id(&pool_id));
        alice_id.verify(&message(&machine), &signature)?;
        assert!(alice_id.verify(&message(&"0b".repeat(16)), &signature).is_err(), "another machine could use it");
        assert_eq!((&proven.pools[0].person_id, &proven.pools[0].person_proof), (&None, &None));
        let mut odd = report.clone();
        prove_keys(&mut odd, &homes, &dir, "https://console.example", "chosen\nby the service");
        assert_eq!((&odd.pools[0].device_id, &odd.pools[0].device_proof), (&None, &None));
        assert_eq!(report.pools[0].name, "Studio");
        assert_eq!(report.pools[0].role, "admin");
        assert_eq!(report.pools[0].size, file_size);
        assert_eq!(report.pools[0].holds, body.sealed());
        assert!(report.pools[0].complete);

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn storage_device_reports_complete_only_when_wanted_is_known_and_held() -> Result<()> {
        use crate::{
            config::Config,
            members::Log,
            node::{Discovery, Settings, start},
        };

        let dir = scratch("rep-storage");
        let root = iroh::SecretKey::generate();
        let pool_id = root.public();
        let admin_cfg = Config::new(pool_id, "Archive".into(), "admin-mac".into());
        let box_cfg = Config::new(pool_id, "Archive".into(), "tank".into());
        let now = now_ms();
        let (mut log, _) = Log::create(&root, admin_cfg.as_device(), now)?;
        log.add(&root, box_cfg.as_device(), Role::Storage, now + 1)?;
        box_cfg.init(&dir, &log)?;

        let work = crate::layout::work(&dir)?;
        let set = Settings::new(dir.clone(), work, iroh::RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = watch::channel(false);
        let core = start(Config::load_with(&dir, None)?, set, &mut stop).await?.context("stopped")?;

        // Before hearing any wanted list, wanted_known is false -> complete must be false.
        let snap = core.service_snapshot();
        assert!(!snap.complete);
        let rep = build_report_from_snapshots(&[snap]);
        assert_eq!(rep.kind, "storage");
        assert!(!rep.admin);
        assert_eq!(rep.pools[0].role, "storage");
        assert!(!rep.pools[0].complete);

        // Once wanted_known is true and all current blobs are held, complete is true.
        let h1 = iroh_blobs::Hash::new("blob-1");
        let h2 = iroh_blobs::Hash::new("blob-2");
        // The running node recomputes this state now and then, so set it again until it is seen.
        let settles = |wanted: &[(iroh_blobs::Hash, u64)], held: &[iroh_blobs::Hash], known, expected: (bool, u64, u64)| {
            let mut seen = None;
            for _ in 0..50 {
                core.set_storage_wanted_for_service(wanted, held, known);
                let snap = core.service_snapshot();
                seen = Some((snap.complete, snap.size, snap.holds));
                if seen == Some(expected) { return }
            }
            panic!("expected {expected:?}, last saw {seen:?}");
        };
        settles(&[(h1, 1000), (h2, 2000)], &[h1, h2], true, (true, 3000, 3000));
        // Missing one current blob -> complete is false.
        settles(&[(h1, 1000), (h2, 2000)], &[h1], true, (false, 3000, 1000));
        // wanted_known false even when holding all listed blobs -> complete is false.
        settles(&[(h1, 1000)], &[h1], false, (false, 1000, 1000));

        core.stop(Instant::now() + Duration::from_secs(2)).await;
        std::fs::remove_dir_all(&dir).ok();
        Ok(())
    }


}
