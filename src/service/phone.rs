// SPDX-License-Identifier: MPL-2.0
//! The app's console client. Its caller serializes each step and decides when
//! the app may use the network. One Keychain record changes from pending to
//! linked before the machine token is ever used.
use std::{collections::BTreeMap, path::{Path, PathBuf}, sync::Arc, time::{Duration, Instant}};

use anyhow::{Context, Result, ensure};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use super::{CONSOLE, LinkPollRequest, LinkPollResponse, LinkStartRequest, LinkStartResponse, OrgPasskeys,
    PinnedPasskeys, PoolSnapshot, ReportOutcome, StoredLink, build_client, checked_passkeys, new_link,
    now_ms, orders_client::{HttpMailbox, OrderMailbox, Status}, pools, read_bounded, rotate_join_key,
    send_report, service_pool_id, validate_field, MAX_MACHINE_ID_LEN, MAX_POLL_SECRET_LEN,
    MAX_RESPONSE_BYTES, MAX_TOKEN_LEN};
use crate::{KeyStore, config::Config, orders::{Action, Assertion, Hex32, Order, SignedOrder}};
use zeroize::{Zeroize, Zeroizing};

const RECORD: &str = "console-link-v1";
const POLL_INTERVAL: Duration = Duration::from_secs(5);
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    SignedOut, Waiting(String), Linked, Expired,
    /// The console ended the link. The passkeys trusted here are kept for the next sign-in.
    Disconnected,
    /// The console offered none of the passkeys trusted here. Only signing out forgets those.
    OtherPasskeys,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    name: String,
    page: String,
    secret: String,
    expires: u64,
    /// From the sign-in before this one.
    trusted: Option<PinnedPasskeys>,
    refused: bool,
}

impl Pending {
    /// What is left of a sign-in that ended without a link.
    fn over(name: String, trusted: Option<PinnedPasskeys>, refused: bool) -> Self {
        Self { name, page: String::new(), secret: String::new(), expires: 0, trusted, refused }
    }

    fn state(&self) -> State {
        if self.refused { State::OtherPasskeys }
            else if self.page.is_empty() { State::Disconnected }
            else if now_ms() >= self.expires { State::Expired }
            else { State::Waiting(self.page.clone()) }
    }
}

impl Drop for Pending {
    fn drop(&mut self) { self.secret.zeroize(); }
}

#[derive(Deserialize, Serialize)]
enum Record { Pending(Pending), Linked(Box<StoredLink>) }

pub struct Snapshot {
    pub home: PathBuf,
    pub pool: PoolSnapshot,
    pub proof: String,
}

pub trait RunningPools {
    fn snapshots(&self, machine: &str) -> Vec<Snapshot>;
    fn publish<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T>;
    /// None if the pool isn't running yet. Try again without sending a result.
    fn execute(&self, order: &Order, assertion: &Assertion) -> Option<Result<String>>;
    fn welcomes(&self, pool: &str, order: &Hex32) -> Option<Result<Vec<(String, String)>>>;
}

pub struct Phone {
    url: String,
    client: Option<reqwest::Client>,
    next_poll: Option<Instant>,
    last_report: Option<(Instant, super::ReportRequest)>,
}

impl Default for Phone {
    fn default() -> Self { Self::with(CONSOLE.into()) }
}

fn load(keys: &dyn KeyStore) -> Result<Option<Record>> {
    let Some(raw) = keys.load(RECORD)? else { return Ok(None) };
    let raw = Zeroizing::new(raw);
    serde_json::from_slice(&raw).map(Some).map_err(|_| anyhow::anyhow!("Console sign-in could not be read"))
}

fn save(keys: &dyn KeyStore, record: Record) -> Result<()> {
    keys.save(RECORD, &Zeroizing::new(serde_json::to_vec(&record)?))
}

#[cfg(test)]
pub(super) fn save_link(keys: &dyn KeyStore, link: StoredLink) -> Result<()> { save(keys, Record::Linked(Box::new(link))) }

#[cfg(test)]
pub(super) fn linked(keys: &dyn KeyStore) -> Option<StoredLink> {
    match load(keys).unwrap()? { Record::Linked(link) => Some(*link), Record::Pending(_) => None }
}

fn approval_page(url: &str, code: &str, offered: &str) -> Result<String> {
    ensure!(!code.is_empty() && code.len() <= super::MAX_LINK_CODE_LEN
        && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "Invalid console link");
    let page = format!("{url}/d/{code}");
    ensure!(page == offered, "Invalid console link");
    Ok(page)
}

/// The approval was given. Take the link, unless it comes with passkeys that are not trusted here.
fn finish(url: &str, keys: &dyn KeyStore, mut pending: Pending, machine: String, token: String, org: Option<OrgPasskeys>)
    -> Result<State>
{
    let trusted = pending.trusted.take();
    let offered = org.as_ref().map(|org| checked_passkeys(url, org)).transpose()?;
    if let (Some(trusted), Some(offered)) = (&trusted, &offered) && !offered.is_empty()
        && !offered.iter().any(|key| trusted.passkeys.contains(key))
    {
        let _token = Zeroizing::new(token);
        let name = std::mem::take(&mut pending.name);
        save(keys, Record::Pending(Pending::over(name, Some(trusted.clone()), true)))?;
        return Ok(State::OtherPasskeys);
    }
    let link = new_link(url.into(), machine, &pending.name, token, org, trusted)?;
    save(keys, Record::Linked(Box::new(link)))?;
    Ok(State::Linked)
}

async fn link_reply<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> Result<T> {
    ensure!(response.status().is_success(), "Console sign-in request failed");
    let bytes = Zeroizing::new(read_bounded(response, MAX_RESPONSE_BYTES).await?);
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("Invalid console sign-in response"))
}

impl Phone {
    pub(super) fn with(url: String) -> Self {
        Self { url, client: None, next_poll: None, last_report: None }
    }

    fn client(&mut self) -> Result<reqwest::Client> {
        if self.client.is_none() { self.client = Some(build_client()?); }
        Ok(self.client.as_ref().unwrap().clone())
    }

    pub fn sign_out(&mut self, keys: &dyn KeyStore) -> Result<()> {
        keys.delete(RECORD)?;
        self.next_poll = None;
        self.last_report = None;
        Ok(())
    }

    /// Stop waiting for approval. Unlike signing out, this keeps the passkeys trusted here.
    pub fn cancel(&mut self, keys: &dyn KeyStore) -> Result<State> {
        if let Some(Record::Pending(mut pending)) = load(keys)? {
            let Some(trusted) = pending.trusted.take() else {
                self.sign_out(keys)?;
                return Ok(State::SignedOut);
            };
            let name = std::mem::take(&mut pending.name);
            save(keys, Record::Pending(Pending::over(name, Some(trusted), pending.refused)))?;
        }
        self.state(keys)
    }

    pub async fn begin(&mut self, keys: &dyn KeyStore, name: String) -> Result<State> {
        let trusted = match load(keys)? {
            None => None,
            Some(Record::Pending(mut pending)) => match pending.state() {
                state @ (State::Waiting(_) | State::OtherPasskeys) => return Ok(state),
                _ => pending.trusted.take(),
            },
            Some(Record::Linked(link)) if link.is_active() => return Ok(State::Linked),
            Some(Record::Linked(mut link)) => link.pinned.take(),
        };
        let name = crate::device_name(Some(name))?;
        let request = LinkStartRequest { name: &name, platform: "iOS", version: env!("CARGO_PKG_VERSION") };
        let response = self.client()?.post(format!("{}/v1/link/start", self.url))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&request)?).send().await?;
        let mut started: LinkStartResponse = link_reply(response).await?;
        let page = approval_page(&self.url, &started.link_code, &started.url)?;
        validate_field("poll secret", &started.poll_secret, MAX_POLL_SECRET_LEN)?.zeroize();
        ensure!(started.expires != 0, "Console sign-in has no expiry");
        let expires = started.expires.min(now_ms().saturating_add(15 * 60 * 1000));
        save(keys, Record::Pending(Pending { name, page: page.clone(),
            secret: std::mem::take(&mut started.poll_secret), expires, trusted, refused: false }))?;
        self.next_poll = None;
        Ok(State::Waiting(page))
    }

    async fn poll(&mut self, keys: &dyn KeyStore, mut pending: Pending) -> Result<State> {
        match pending.state() { State::Waiting(_) => {} state => return Ok(state) }
        if self.next_poll.is_some_and(|next| next > Instant::now()) {
            return Ok(State::Waiting(pending.page.clone()));
        }
        self.next_poll = Some(Instant::now() + POLL_INTERVAL);
        let response = self.client()?.post(format!("{}/v1/link/poll", self.url))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&LinkPollRequest { poll_secret: &pending.secret })?).send().await?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => {
                pending.secret.zeroize();
                pending.expires = 0;
                save(keys, Record::Pending(pending))?;
                return Ok(State::Expired);
            }
            StatusCode::TOO_MANY_REQUESTS => return Ok(State::Waiting(pending.page.clone())),
            _ => {}
        }
        let mut reply: LinkPollResponse = link_reply(response).await?;
        match reply.status.as_str() {
            "waiting" => Ok(State::Waiting(pending.page.clone())),
            "linked" => {
                let machine = validate_field("device ID", reply.machine_id.as_deref().unwrap_or(""), MAX_MACHINE_ID_LEN)?;
                ensure!(valid_id(&machine), "Invalid console device ID");
                let mut token = Zeroizing::new(reply.token.take().context("Missing console credential")?);
                validate_field("device credential", &token, MAX_TOKEN_LEN)?.zeroize();
                finish(&self.url, keys, pending, machine, std::mem::take(&mut *token), reply.org.take())
            }
            _ => anyhow::bail!("Invalid console sign-in status"),
        }
    }

    pub fn state(&self, keys: &dyn KeyStore) -> Result<State> {
        Ok(match load(keys)? {
            None => State::SignedOut,
            Some(Record::Pending(p)) => p.state(),
            Some(Record::Linked(link)) if link.is_active() => State::Linked,
            Some(Record::Linked(_)) => State::Disconnected,
        })
    }

    pub async fn step(&mut self, base: &Path, keys: Arc<dyn KeyStore>, pools: &impl RunningPools) -> Result<State> {
        match load(&*keys)? {
            None => Ok(State::SignedOut),
            Some(Record::Pending(pending)) => self.poll(&*keys, pending).await,
            Some(Record::Linked(mut link)) if link.is_active() => self.sync(base, keys, pools, &mut link).await,
            Some(Record::Linked(_)) => Ok(State::Disconnected),
        }
    }

    async fn sync(&mut self, base: &Path, keys: Arc<dyn KeyStore>, running: &impl RunningPools, link: &mut StoredLink) -> Result<State> {
        ensure!(link.url == self.url && valid_id(&link.machine_id), "Invalid console device");
        let client = self.client()?;
        let url = self.url.clone();
        if settle(base, link)? { save(&*keys, Record::Linked(Box::new(link.clone())))?; }
        let snapshots = running.snapshots(&link.machine_id);
        let report = phone_report(&snapshots, link);
        let due = self.last_report.as_ref().is_none_or(|(at, last)| {
            at.elapsed() >= if last == &report { REPORT_INTERVAL } else { POLL_INTERVAL }
        });
        if due {
            let token = link.token.as_deref().context("Missing console credential")?;
            let mut outgoing = report.clone();
            outgoing.check_unlink(base);
            match send_report(&client, &self.url, token, &outgoing).await? {
                ReportOutcome::Accepted => self.last_report = Some((Instant::now(), report)),
                ReportOutcome::Unauthorized => {
                    link.token.zeroize();
                    link.token = None;
                    link.ended = true;
                    save(&*keys, Record::Linked(Box::new(link.clone())))?;
                    self.last_report = None;
                    return Ok(State::Disconnected);
                }
            }
        }

        let token = Zeroizing::new(link.token.clone().context("Missing console credential")?);
        let mailbox = HttpMailbox { client: &client, base_url: &url, token: &token };
        let (orders, org) = mailbox.waiting(Duration::ZERO).await?;
        if let Some(org) = org && pin(link, org)? {
            save(&*keys, Record::Linked(Box::new(link.clone())))?;
        }

        ensure!(orders.len() <= 8, "Too many console orders");
        for waiting in orders {
            waiting.validate()?;
            // The device may have been suspended since the server sent this batch.
            if waiting.order.expires_ms <= now_ms() { continue }
            let result = if let Err(e) = pools::check_owner(link, &waiting.order) {
                Err(e)
            } else if matches!(waiting.order.action, Action::CreatePool { .. }) {
                let signed = SignedOrder { order: waiting.order, assertion: waiting.assertion };
                running.publish(|| pools::make_with(base, link, signed, Some(keys.clone()))).map(drop)
            } else if matches!(waiting.order.action, Action::AcceptPool { .. }) {
                let signed = SignedOrder { order: waiting.order, assertion: waiting.assertion };
                let result = pools::accept_with(link, &signed);
                if result.is_ok() { save(&*keys, Record::Linked(Box::new(link.clone())))?; }
                result
            } else {
                let Some(result) = running.execute(&waiting.order, &waiting.assertion) else { continue };
                result.map(drop)
            };
            if settle(base, link)? { save(&*keys, Record::Linked(Box::new(link.clone())))?; }
            let (status, message) = if result.is_ok() { (Status::Done, "Done") }
                else { (Status::Refused, "This device could not accept the signed order.") };
            mailbox.report(&waiting.id, status, message).await?;
        }

        if link.pinned.is_some() {
            for welcome in mailbox.welcomes(Duration::ZERO).await? {
                match running.publish(|| pools::join_with(base, link, &welcome.order_id, &welcome.sealed, Some(keys.clone()))) {
                    Ok(()) => {
                        if settle(base, link)? { save(&*keys, Record::Linked(Box::new(link.clone())))?; }
                        mailbox.welcomed(&welcome.order_id).await?;
                    }
                    Err(e) if e.is::<pools::Unusable>() => continue,
                    Err(e) => return Err(e),
                }
            }
        }

        for snapshot in snapshots {
            let home = &snapshot.home;
            let pool = service_pool_id(&snapshot.pool.pool);
            for order in pools::due(home) {
                if let Some(Ok(list)) = running.welcomes(&pool, &order) {
                    let _ = mailbox.send_welcomes(home, &order, list).await;
                }
            }
            let _ = mailbox.back_up_one(home).await;
        }
        Ok(State::Linked)
    }
}

/// Before a pool here goes: its keys and an acceptance of it are used up, also if the app was
/// stopped right after joining and has not noted that yet.
#[cfg(feature = "phone-service")]
pub(crate) fn before_leaving(base: &Path, keys: &dyn KeyStore) -> Result<()> {
    if let Some(Record::Linked(mut link)) = load(keys)? && link.is_active() && settle(base, &mut link)? {
        save(keys, Record::Linked(link))?;
    }
    Ok(())
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn settle(base: &Path, link: &mut StoredLink) -> Result<bool> {
    let rotated = rotate_join_key(link, |key| {
        let me = key.device().public();
        Ok(crate::layout::private_homes(base)?.iter().any(|home| Config::external_device(home).is_ok_and(|id| id == me)))
    })?;
    Ok(rotated | pools::forget_joined(base, link)?)
}

fn pin(link: &mut StoredLink, org: OrgPasskeys) -> Result<bool> {
    if link.pinned.is_some() { return Ok(false) }
    let passkeys = checked_passkeys(&link.url, &org)?;
    if passkeys.is_empty() { return Ok(false) }
    link.pinned = Some(PinnedPasskeys { org_id: org.org_id, at_ms: now_ms(), passkeys });
    Ok(true)
}

pub(super) fn phone_report(snapshots: &[Snapshot], link: &StoredLink) -> super::ReportRequest {
    let by_pool: BTreeMap<_, _> = snapshots.iter().map(|s| (service_pool_id(&s.pool.pool), s)).collect();
    let mut report = super::build_report_from_snapshots(&snapshots.iter().map(|s| s.pool.clone()).collect::<Vec<_>>());
    report.kind = "phone".into();
    report.join = link.join_key.as_ref().map(|key| key.report(&link.url, &link.machine_id));
    report.pinned = link.pinned.iter().flat_map(|p| &p.passkeys).map(|key| key.credential_id.clone()).collect();
    for pool in &mut report.pools {
        let s = by_pool[&pool.id];
        pool.complete = false;
        pool.capacity = None;
        pool.person_id = None;
        pool.device_proof = Some(s.proof.clone());
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_console_can_open_an_approval_page() {
        let page = "https://console.puddlefs.com/d/ABCD-1234";
        assert_eq!(approval_page(CONSOLE, "ABCD-1234", page).unwrap(), page);
        for bad in ["/d/ABCD-1234", "http://console.puddlefs.com/d/ABCD-1234",
            "https://console.puddlefs.com:444/d/ABCD-1234", "https://console.puddlefs.com.evil.test/d/ABCD-1234",
            "https://console.puddlefs.com@evil.test/d/ABCD-1234", "https://console.puddlefs.com/d/ABCD-1234?next=x"] {
            assert!(approval_page(CONSOLE, "ABCD-1234", bad).is_err());
        }
        assert!(approval_page(CONSOLE, "../", "https://console.puddlefs.com/d/../").is_err());
    }

    #[test]
    fn reports_phone_even_before_it_has_pools() {
        let link = new_link(CONSOLE.into(), "00".repeat(16), "iPhone", "credential".into(), None, None).unwrap();
        let report = phone_report(&[], &link);
        assert_eq!(report.kind, "phone");
        assert!(report.join.is_some());
        assert!(report.pools.is_empty());
    }

    #[derive(Default)]
    struct Keys(std::sync::Mutex<BTreeMap<String, Vec<u8>>>);

    impl KeyStore for Keys {
        fn load(&self, id: &str) -> Result<Option<Vec<u8>>> { Ok(self.0.lock().unwrap().get(id).cloned()) }
        fn save(&self, id: &str, record: &[u8]) -> Result<()> { self.0.lock().unwrap().insert(id.into(), record.into()); Ok(()) }
        fn delete(&self, id: &str) -> Result<()> { self.0.lock().unwrap().remove(id); Ok(()) }
    }

    /// Otherwise a service could end the link, and offer its own passkeys with the next one.
    #[test]
    fn only_signing_out_forgets_the_trusted_passkeys() {
        let keys = Keys::default();
        let offer = |seeds: &[u8]| Some(OrgPasskeys { org_id: "01".repeat(16), passkeys: seeds.iter().map(|&n| {
            let (key, _) = crate::orders::testing::passkey(n);
            super::super::OrgCredential { credential_id: key.credential_id, public_key: key.public_key,
                rp_id: "console.puddlefs.com".into(), origin: CONSOLE.into(), backup_key: None }
        }).collect() });
        let trusted = || linked(&keys).unwrap().pinned.clone().unwrap().passkeys;
        let pending = |trusted| Pending { name: "iPhone".into(), page: "page".into(), secret: "secret".into(),
            expires: u64::MAX, trusted, refused: false };
        let approve = |pending, org| finish(CONSOLE, &keys, pending, "ab".repeat(16), "token".into(), org).unwrap();
        assert_eq!(approve(pending(None), offer(&[3])), State::Linked);
        let first = trusted();
        let again = linked(&keys).unwrap().pinned.clone();

        for org in [None, offer(&[]), offer(&[3, 4])] {
            assert_eq!(approve(pending(again.clone()), org), State::Linked);
            assert_eq!(trusted(), first);
        }
        assert_eq!(approve(pending(again.clone()), offer(&[4])), State::OtherPasskeys);
        let mut phone = Phone::default();
        assert_eq!(phone.state(&keys).unwrap(), State::OtherPasskeys);
        assert_eq!(phone.cancel(&keys).unwrap(), State::OtherPasskeys);
        assert!(!String::from_utf8(keys.load(RECORD).unwrap().unwrap()).unwrap().contains("token"));
        // Cancelling keeps them too.
        save(&keys, Record::Pending(pending(again))).unwrap();
        assert_eq!(phone.cancel(&keys).unwrap(), State::Disconnected);
        let Some(Record::Pending(mut left)) = load(&keys).unwrap() else { panic!("nothing left") };
        assert_eq!(left.trusted.take().unwrap().passkeys, first);
        phone.sign_out(&keys).unwrap();
        assert_eq!(phone.state(&keys).unwrap(), State::SignedOut);
    }
}
