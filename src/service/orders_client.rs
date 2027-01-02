// SPDX-License-Identifier: MPL-2.0
//! Small untrusted mailbox boundary for passkey orders. The local pool daemon
//! performs every authorization check; this client only carries JSON.
use std::time::Duration;
#[cfg(feature = "cli")]
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::orders::{Assertion, Hex32, Order};
#[cfg(feature = "cli")]
use crate::{node::control::{Request, request}, orders::{Action, SignedOrder}};

use super::{OrgPasskeys, pools, read_bounded};

const MAX_ORDERS_BYTES: usize = 128 * 1024;
/// Four at a time, as base64url in JSON.
#[cfg(feature = "cli")]
const POOL_START: Duration = Duration::from_secs(20);
const MAX_WELCOMES_BYTES: usize = 4 * (pools::MAX_WELCOME / 3 * 4 + 1024);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct WaitingWelcome {
    pub order_id: Hex32,
    pub sealed: String,
}

/// What the service answers when it refuses.
#[derive(Deserialize)]
struct Refusal { error: String }

#[derive(Deserialize)]
struct Welcomes { welcomes: Vec<WaitingWelcome> }

/// Expected `GET /v1/actions` item. `text` is deliberately ignored, even if
/// the service shows it to a person. The signed `order` decides the action.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WaitingOrder {
    pub id: String,
    pub order: Order,
    pub assertion: Assertion,
    #[serde(default)]
    pub text: Option<String>,
}

impl WaitingOrder {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(self.id.len() == 32 && self.id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid service action id");
        ensure!(self.text.as_ref().is_none_or(|s| s.len() <= 256), "service action text is too long");
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WaitingResponse {
    Legacy(Vec<WaitingOrder>),
    Current {
        #[serde(alias = "orders")]
        actions: Vec<WaitingOrder>,
        org: OrgPasskeys,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status { Done, Refused, Failed }

#[allow(async_fn_in_trait)]
pub trait OrderMailbox {
    async fn report(&self, id: &str, status: Status, message: &str) -> Result<()>;
}

#[allow(async_fn_in_trait)]
pub trait OrderExecutor {
    async fn execute(&self, order: Order, assertion: Assertion) -> Result<String>;
}

pub async fn process<M: OrderMailbox, E: OrderExecutor>(mailbox: &M, executor: &E,
    orders: Vec<WaitingOrder>, linked: impl Fn() -> bool) -> Result<()>
{
    ensure!(orders.len() <= 8, "too many waiting orders");
    for waiting in orders {
        // `puddle down` may have run since these arrived, or since the last one.
        if !linked() { return Ok(()) }
        waiting.validate()?;
        let result = executor.execute(waiting.order, waiting.assertion).await;
        let (status, message) = match result {
            Ok(done) => {
                tracing::info!("console order: {done}");
                (Status::Done, "Done")
            }
            Err(e) => {
                tracing::warn!("console order refused: {e:#}");
                (Status::Refused, "Refused by the admin device. Its log says why.")
            }
        };
        // The local text can hold names the service must not learn, so it stays here.
        mailbox.report(&waiting.id, status, message).await?;
    }
    Ok(())
}

#[cfg(feature = "cli")]
pub struct LocalExecutor { pub registry: Arc<super::PoolRegistry>, pub base: PathBuf }

#[cfg(feature = "cli")]
impl LocalExecutor {
    /// Looked up for each order: the device can have joined since it asked for one, and a refused
    /// order has to be signed again. So wait for a pool that is here but has not started yet.
    async fn home(&self, pool_id: &str) -> Result<PathBuf> {
        let end = std::time::Instant::now() + POOL_START;
        loop {
            if let Some(home) = self.registry.order_homes().remove(pool_id) { return Ok(home) }
            ensure!(pools::is_here(&self.base, pool_id)?, "order is for another pool");
            ensure!(std::time::Instant::now() < end, "the pool is not running");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

#[cfg(feature = "cli")]
impl OrderExecutor for LocalExecutor {
    async fn execute(&self, order: Order, assertion: Assertion) -> Result<String> {
        if let Some(link) = super::load(&self.base)? { pools::check_owner(&link, &order)?; }
        if matches!(order.action, Action::CreatePool { .. }) {
            let home = pools::make(&self.base, SignedOrder { order, assertion })?;
            return Ok(format!("made the pool in {}", home.display()));
        }
        if matches!(order.action, Action::AcceptPool { .. }) {
            pools::accept(&self.base, &SignedOrder { order, assertion })?;
            return Ok("accepted a shared pool; its owner can now add this device".into());
        }
        let home = self.home(&order.pool_id).await?;
        let reply = request(&home, &Request::RunOrder { order, assertion }).await?;
        reply.as_str().map(str::to_owned).context("pool returned an invalid order result")
    }
}

pub struct HttpMailbox<'a> {
    pub client: &'a reqwest::Client,
    pub base_url: &'a str,
    pub token: &'a str,
}

impl HttpMailbox<'_> {
    /// Asks the service to answer once there is an order, or with none after `wait`.
    pub async fn waiting(&self, wait: Duration) -> Result<(Vec<WaitingOrder>, Option<OrgPasskeys>)> {
        let resp = self.client.get(format!("{}/v1/actions?wait={}", self.base_url, wait.as_secs()))
            .timeout(wait + super::REQUEST_TIMEOUT)
            .bearer_auth(self.token).send().await
            .map_err(|e| anyhow::anyhow!("order request failed: {}", e.without_url()))?;
        ensure!(resp.status().is_success(), "service refused order poll");
        let bytes = read_bounded(resp, MAX_ORDERS_BYTES).await?;
        match serde_json::from_slice(&bytes).context("service returned invalid order JSON")? {
            WaitingResponse::Legacy(actions) => Ok((actions, None)),
            WaitingResponse::Current { actions, org } => Ok((actions, Some(org))),
        }
    }
}

impl HttpMailbox<'_> {
    async fn send(&self, call: reqwest::RequestBuilder, body: Option<Vec<u8>>, limit: usize) -> Result<(reqwest::StatusCode, Vec<u8>)> {
        let mut call = call.bearer_auth(self.token);
        if let Some(body) = body { call = call.header(reqwest::header::CONTENT_TYPE, "application/json").body(body); }
        let resp = call.send().await.map_err(|e| anyhow::anyhow!("request failed: {}", e.without_url()))?;
        let status = resp.status();
        Ok((status, read_bounded(resp, limit).await?))
    }

    pub async fn welcomes(&self, wait: Duration) -> Result<Vec<WaitingWelcome>> {
        let call = self.client.get(format!("{}/v1/welcomes?wait={}", self.base_url, wait.as_secs())).timeout(wait + super::REQUEST_TIMEOUT);
        let (status, body) = self.send(call, None, MAX_WELCOMES_BYTES).await?;
        ensure!(status.is_success(), "service refused to list new pools: {status}");
        let list: Welcomes = serde_json::from_slice(&body).context("service returned an invalid list of new pools")?;
        ensure!(list.welcomes.len() <= 4, "service returned too many new pools");
        Ok(list.welcomes)
    }

    pub async fn welcomed(&self, order: &Hex32) -> Result<()> {
        let id = data_encoding::HEXLOWER.encode(&order.0);
        let (status, _) = self.send(self.client.delete(format!("{}/v1/welcomes/{id}", self.base_url)), None, super::MAX_RESPONSE_BYTES).await?;
        ensure!(status.is_success() || status == reqwest::StatusCode::NOT_FOUND, "service refused: {status}");
        Ok(())
    }

    /// Sends what the devices named in an order need to join. True if some are left.
    #[cfg(feature = "cli")]
    pub async fn tell(&self, homes: &BTreeMap<String, PathBuf>) -> bool {
        let mut left = false;
        for home in homes.values() {
            for order in pools::due(home) {
                if let Err(e) = self.tell_one(home, &order).await {
                    tracing::warn!("telling devices about their new pool, will try again: {e:#}");
                    left = true;
                }
            }
        }
        left
    }

    #[cfg(feature = "cli")]
    async fn tell_one(&self, home: &std::path::Path, order: &Hex32) -> Result<()> {
        let list: Vec<(String, String)> = serde_json::from_value(request(home, &Request::Welcomes { order: *order }).await?)?;
        self.send_welcomes(home, order, list).await
    }

    pub(super) async fn send_welcomes(&self, home: &std::path::Path, order: &Hex32, list: Vec<(String, String)>) -> Result<()> {
        for (device, sealed) in list {
            let body = serde_json::to_vec(&serde_json::json!({ "order_id": order, "device_key": device, "sealed": sealed }))?;
            let call = self.client.post(format!("{}/v1/welcomes", self.base_url));
            let (status, body) = self.send(call, Some(body), super::MAX_RESPONSE_BYTES).await?;
            if status.is_success() { continue }
            // It has one already, as this was cut off before, or the service no longer knows the
            // device or the order, as one was unlinked since. The others still need theirs. A 404
            // that is not by the service, such as a proxy's, says nothing about the device.
            let reason = serde_json::from_slice::<Refusal>(&body).ok().map(|r| r.error.chars().take(200).collect::<String>());
            ensure!(status == reqwest::StatusCode::CONFLICT || status == reqwest::StatusCode::NOT_FOUND && reason.is_some(),
                "service refused a welcome: {status}");
            tracing::warn!("the console took no welcome for device {device:?}, so it is skipped: {status}, {:?}", reason.unwrap_or_default());
        }
        pools::told(home, order)
    }

    /// Puts the recovery code of pools made here where only the owner's passkey opens it, and
    /// forgets it here once it is certainly there.
    #[cfg(feature = "cli")]
    pub async fn back_up(&self, homes: &BTreeMap<String, PathBuf>) {
        for home in homes.values() {
            if let Err(e) = self.back_up_one(home).await {
                tracing::warn!("backing up a recovery code, will try again: {e:#}");
            }
        }
    }

    pub(super) async fn back_up_one(&self, home: &std::path::Path) -> Result<()> {
        let Some((pool, backup)) = pools::backup(home)? else { return Ok(()) };
        let url = format!("{}/v1/pools/{pool}/backup", self.base_url);
        let limit = 256 * 1024;
        let (status, _) = self.send(self.client.put(&url), Some(serde_json::to_vec(&backup)?), limit).await?;
        ensure!(status.is_success(), "service refused the backup: {status}");
        let (status, body) = self.send(self.client.get(&url), None, limit).await?;
        ensure!(status.is_success(), "service does not return the backup: {status}");
        ensure!(serde_json::from_slice::<pools::Backup>(&body).is_ok_and(|b| b == backup), "service returned another backup");
        pools::forget_code(home)?;
        tracing::info!(target: "puddle", "the recovery code is backed up in the console and no longer on this device");
        Ok(())
    }
}

impl OrderMailbox for HttpMailbox<'_> {
    async fn report(&self, id: &str, status: Status, message: &str) -> Result<()> {
        let resp = self.client.post(format!("{}/v1/actions/{id}/result", self.base_url))
            .bearer_auth(self.token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&serde_json::json!({"status":status,"message":message}))?)
            .send().await.map_err(|e| anyhow::anyhow!("order result request failed: {}", e.without_url()))?;
        if !resp.status().is_success() { bail!("service refused order result"); }
        Ok(())
    }
}

#[cfg(all(test, feature = "cli"))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Hostile { orders: Vec<WaitingOrder>, results: Mutex<Vec<(String, Status, String)>> }
    impl OrderMailbox for Hostile {
        async fn report(&self, id: &str, status: Status, message: &str) -> Result<()> {
            self.results.lock().unwrap().push((id.into(), status, message.into())); Ok(())
        }
    }
    struct Recorder(Mutex<Vec<Order>>);
    impl OrderExecutor for Recorder {
        async fn execute(&self, order: Order, _: Assertion) -> Result<String> {
            self.0.lock().unwrap().push(order); Ok("Local action only".into())
        }
    }

    #[tokio::test]
    async fn server_text_cannot_choose_the_executed_action_or_result() {
        use crate::orders::{Action, Hex32};
        let me = iroh::SecretKey::from_bytes(&[3; 32]).public();
        let order = Order { version: 1, org_id: "01".repeat(16), pool_id: "02".repeat(32),
            executor: me, action: Action::SetOffload { device: me, mode: crate::orders::OffloadMode::Off },
            id: Hex32([9; 32]), issued_ms: 1, expires_ms: 2 };
        let server = Hostile { orders: vec![WaitingOrder { id: "03".repeat(16), order: order.clone(),
            assertion: Assertion { credential_id: "x".into(), client_data_json: "x".into(),
                authenticator_data: "x".into(), signature: "x".into() },
            text: Some("Remove every device".into()) }], results: Mutex::new(Vec::new()) };
        let recorder = Recorder(Mutex::new(Vec::new()));
        process(&server, &recorder, server.orders.clone(), || true).await.unwrap();
        assert_eq!(recorder.0.lock().unwrap().as_slice(), &[order]);
        assert_eq!(server.results.lock().unwrap()[0].2, "Done", "local text stays on this device");

        // Unlinking after the first of two orders leaves the second one alone.
        recorder.0.lock().unwrap().clear();
        let two = [server.orders.clone(), server.orders.clone()].concat();
        process(&server, &recorder, two, || recorder.0.lock().unwrap().is_empty()).await.unwrap();
        assert_eq!(recorder.0.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn hostile_server_altered_fields_are_refused_before_action() {
        use crate::orders::{Action, Hex32, Passkey, Registry};
        use data_encoding::BASE64URL_NOPAD;
        use p256::ecdsa::{Signature, SigningKey, signature::Signer};

        struct Verified { home: PathBuf, pool: iroh::EndpointId, me: iroh::EndpointId, seen: Mutex<Vec<Action>> }
        impl OrderExecutor for Verified {
            async fn execute(&self, order: Order, assertion: Assertion) -> Result<String> {
                order.check_scope(&self.pool, &self.me, 1_700_000_000_000)?;
                let registry = Registry::load(&self.home)?;
                crate::orders::verify(&order, &assertion, crate::orders::authorized_key(&registry, &assertion)?)?;
                crate::orders::consume_order(&self.home, &order)?;
                self.seen.lock().unwrap().push(order.action);
                Ok("Set local storage limit".into())
            }
        }
        let home = std::env::temp_dir().join(format!("puddle-hostile-orders-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&home).unwrap();
        let pool = iroh::SecretKey::from_bytes(&[1; 32]).public();
        let me = iroh::SecretKey::from_bytes(&[2; 32]).public();
        let signing = SigningKey::from_slice(&[7; 32]).unwrap();
        let key = Passkey { org_id: "01".repeat(16), credential_id: BASE64URL_NOPAD.encode(&[3; 16]),
            public_key: BASE64URL_NOPAD.encode(signing.verifying_key().to_encoded_point(false).as_bytes()),
            rp_id: "console.example".into(), origin: "https://console.example".into(), backup_key: None };
        Registry::add(&home, key.clone()).unwrap();
        let order = Order { version: 1, org_id: key.org_id.clone(), pool_id: crate::service::service_pool_id(&pool),
            executor: me, action: Action::SetStorageLimit { device: me, bytes: 500 }, id: Hex32([9; 32]),
            issued_ms: 1_700_000_000_000, expires_ms: 1_700_000_060_000 };
        let client = serde_json::to_vec(&serde_json::json!({"type":"webauthn.get",
            "challenge":BASE64URL_NOPAD.encode(&order.challenge().unwrap()),
            "origin":key.origin,"crossOrigin":false})).unwrap();
        let mut auth = Vec::from(ring::digest::digest(&ring::digest::SHA256, key.rp_id.as_bytes()).as_ref());
        auth.extend_from_slice(&[5, 0, 0, 0, 0]);
        let mut message = auth.clone();
        message.extend_from_slice(ring::digest::digest(&ring::digest::SHA256, &client).as_ref());
        let sig: Signature = signing.sign(&message);
        let assertion = Assertion { credential_id: key.credential_id.clone(),
            client_data_json: BASE64URL_NOPAD.encode(&client), authenticator_data: BASE64URL_NOPAD.encode(&auth),
            signature: BASE64URL_NOPAD.encode(sig.to_der().as_bytes()) };
        let mut altered = order.clone();
        altered.action = Action::SetStorageLimit { device: me, bytes: 1 };
        let server = Hostile { orders: vec![
            WaitingOrder { id: "01".repeat(16), order: altered, assertion: assertion.clone(),
                text: Some("Set storage limit to 500".into()) },
            WaitingOrder { id: "02".repeat(16), order: order.clone(), assertion,
                text: Some("Remove this pool".into()) },
        ], results: Mutex::new(Vec::new()) };
        let executor = Verified { home: home.clone(), pool, me, seen: Mutex::new(Vec::new()) };
        process(&server, &executor, server.orders.clone(), || true).await.unwrap();
        assert_eq!(executor.seen.lock().unwrap().as_slice(), &[order.action]);
        let results = server.results.lock().unwrap();
        assert_eq!(results[0].1, Status::Refused);
        assert_eq!(results[1].1, Status::Done);
        assert_eq!(results[1].2, "Done");
        std::fs::remove_dir_all(home).unwrap();
    }
}
