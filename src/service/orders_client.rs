// SPDX-License-Identifier: MPL-2.0
//! Small untrusted mailbox boundary for passkey orders. The local pool daemon
//! performs every authorization check; this client only carries JSON.
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::{node::control::{Request, request}, orders::{Assertion, Order}};

use super::{OrgPasskeys, read_bounded};

const MAX_ORDERS_BYTES: usize = 128 * 1024;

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
        ensure!(waiting.id.len() == 32 && waiting.id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid service action id");
        ensure!(waiting.text.as_ref().is_none_or(|s| s.len() <= 256), "service action text is too long");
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

pub struct LocalExecutor { pub homes: BTreeMap<String, PathBuf> }

impl OrderExecutor for LocalExecutor {
    async fn execute(&self, order: Order, assertion: Assertion) -> Result<String> {
        let home = self.homes.get(&order.pool_id).context("order is for another pool")?;
        let reply = request(home, &Request::RunOrder { order, assertion }).await?;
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

#[cfg(test)]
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
