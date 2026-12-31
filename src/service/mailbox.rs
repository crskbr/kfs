// SPDX-License-Identifier: MPL-2.0
//! Bounded, opaque transport for the untrusted pairing mailbox.
use anyhow::{Context, Result, bail, ensure};
use data_encoding::{BASE64, HEXLOWER};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::time::Duration;

use super::{StoredLink, build_client, read_bounded, validate_service_url, format_service_error};

const MAX_WIRE: usize = 16 * 1024;
const MAX_JSON: usize = 64 * (4 * MAX_WIRE / 3 + 256);
const MAX_MESSAGES: u64 = 64;

#[derive(Clone)]
pub struct Mailbox {
    client: Client,
    url: String,
    token: String,
    machine: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpenRequest {
    pub request_id: String,
    pub opened: u64,
    pub expires: u64,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Message {
    pub seq: u64,
    pub side: String,
    pub machine_id: String,
    pub body: String,
}

#[derive(Serialize)]
struct Open<'a> { request_id: &'a str, version: &'a str }
#[derive(Serialize)]
struct Body<'a> { body: &'a str }

fn request_id(raw: &str) -> Result<[u8; 16]> {
    ensure!(raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "invalid mailbox request ID");
    let mut id = [0; 16];
    HEXLOWER.decode_mut(raw.as_bytes(), &mut id).map_err(|_| anyhow::anyhow!("invalid mailbox request ID"))?;
    Ok(id)
}

impl Mailbox {
    pub fn new(link: &StoredLink) -> Result<Self> {
        ensure!(link.is_active(), "the service link has ended; run `kfs up` again");
        Ok(Self { client: build_client()?, url: validate_service_url(&link.url)?,
            token: link.token.clone().context("service link has no token")?, machine: link.machine_id.clone() })
    }

    pub fn machine_id(&self) -> &str { &self.machine }

    async fn send<T: Serialize>(&self, method: Method, path: &str, body: Option<&T>) -> Result<(StatusCode, Vec<u8>)> {
        let mut req = self.client.request(method, format!("{}{}", self.url, path))
            .bearer_auth(&self.token).timeout(Duration::from_secs(30));
        if let Some(body) = body {
            req = req.header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(body)?);
        }
        let response = req.send().await.context("mailbox is unavailable")?;
        let status = response.status();
        let raw = read_bounded(response, MAX_JSON).await?;
        if status == StatusCode::UNAUTHORIZED {
            bail!("service link was revoked; run `kfs up --service URL` to link again");
        }
        if status == StatusCode::GONE {
            bail!("pairing request expired; show a new code with `kfs up --code`");
        }
        if !status.is_success() { bail!("{}", format_service_error(status, &raw)); }
        Ok((status, raw))
    }

    pub async fn open(&self, id: [u8; 16]) -> Result<()> {
        let hex = HEXLOWER.encode(&id);
        let (status, _) = self.send(Method::POST, "/v1/mailbox", Some(&Open { request_id: &hex, version: "2" })).await?;
        ensure!(status == StatusCode::CREATED, "unexpected mailbox response");
        Ok(())
    }

    pub async fn list(&self) -> Result<Vec<OpenRequest>> {
        let (_, raw) = self.send::<()>(Method::GET, "/v1/mailbox", None).await?;
        let rows: Vec<OpenRequest> = serde_json::from_slice(&raw)?;
        ensure!(rows.len() <= 4, "service listed too many pairing requests");
        for row in &rows {
            request_id(&row.request_id)?;
            ensure!(row.version.len() <= 120, "invalid mailbox version");
        }
        Ok(rows)
    }

    pub async fn post(&self, id: [u8; 16], bytes: &[u8]) -> Result<u64> {
        ensure!(bytes.len() <= MAX_WIRE, "pairing message too large");
        let path = format!("/v1/mailbox/{}/messages", HEXLOWER.encode(&id));
        let encoded = BASE64.encode(bytes);
        let (_, raw) = self.send(Method::POST, &path, Some(&Body { body: &encoded })).await?;
        #[derive(Deserialize)] struct Sent { seq: u64 }
        let seq = serde_json::from_slice::<Sent>(&raw)?.seq;
        ensure!((1..=MAX_MESSAGES).contains(&seq), "mailbox message limit reached");
        Ok(seq)
    }

    pub async fn messages(&self, id: [u8; 16], after: u64) -> Result<Vec<(u64, String, String, Vec<u8>)>> {
        ensure!(after <= MAX_MESSAGES, "mailbox message limit reached");
        let path = format!("/v1/mailbox/{}/messages?after={after}&wait=25", HEXLOWER.encode(&id));
        let (_, raw) = self.send::<()>(Method::GET, &path, None).await?;
        let rows: Vec<Message> = serde_json::from_slice(&raw)?;
        ensure!(rows.len() <= MAX_MESSAGES as usize, "too many mailbox messages");
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            ensure!((1..=MAX_MESSAGES).contains(&row.seq) && (row.side == "new" || row.side == "approver")
                && row.machine_id.len() <= 128 && row.body.len() <= 4 * MAX_WIRE / 3 + 4,
                "invalid mailbox message");
            let bytes = BASE64.decode(row.body.as_bytes()).map_err(|_| anyhow::anyhow!("invalid mailbox body"))?;
            ensure!(bytes.len() <= MAX_WIRE, "mailbox body too large");
            out.push((row.seq, row.side, row.machine_id, bytes));
        }
        Ok(out)
    }

    pub async fn close(&self, id: [u8; 16]) -> Result<()> {
        let path = format!("/v1/mailbox/{}", HEXLOWER.encode(&id));
        self.send::<()>(Method::DELETE, &path, None).await?;
        Ok(())
    }

    pub fn parse_id(raw: &str) -> Result<[u8; 16]> { request_id(raw) }
}
