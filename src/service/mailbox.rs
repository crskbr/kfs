// SPDX-License-Identifier: MPL-2.0
//! Bounded, opaque transport for the untrusted pairing mailbox.
use anyhow::{Context, Result, ensure};
use data_encoding::{BASE64, HEXLOWER};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::{fmt, time::Duration};

use super::{StoredLink, build_client, read_bounded, validate_service_url, format_service_error};

const MAX_WIRE: usize = 16 * 1024;
const MAX_JSON: usize = 64 * (4 * MAX_WIRE / 3 + 256);
const MAX_MESSAGES: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailboxError {
    Transient(String),
    Unauthorized,
    Missing,
    Other(String),
}

impl MailboxError {
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Transient(_))
    }
}

impl fmt::Display for MailboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient(msg) => f.write_str(msg),
            Self::Unauthorized => f.write_str("service link was revoked; run `kfs up --service URL` to link again"),
            Self::Missing => f.write_str("pairing request is no longer open on the service; run `kfs up --code` again"),
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for MailboxError {}

pub type MailboxResult<T> = std::result::Result<T, MailboxError>;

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

    async fn send<T: Serialize>(&self, method: Method, path: &str, body: Option<&T>,
        request_scoped: bool) -> MailboxResult<(StatusCode, Vec<u8>)> {
        let mut req = self.client.request(method, format!("{}{}", self.url, path))
            .bearer_auth(&self.token).timeout(Duration::from_secs(30));
        if let Some(body) = body {
            let encoded = serde_json::to_vec(body).map_err(|e| MailboxError::Other(e.to_string()))?;
            req = req.header(reqwest::header::CONTENT_TYPE, "application/json").body(encoded);
        }
        let response = req.send().await.map_err(|e| {
            let msg = if e.is_timeout() { "mailbox request timed out" } else { "mailbox is unavailable" };
            MailboxError::Transient(msg.into())
        })?;
        let status = response.status();
        if status.is_redirection() {
            return Err(MailboxError::Other("service returned a redirect, which is refused".into()));
        }
        let raw = read_bounded(response, MAX_JSON).await.map_err(|e| {
            if e.is::<reqwest::Error>() {
                MailboxError::Transient("mailbox connection was interrupted".into())
            } else {
                MailboxError::Other(format!("{e:#}"))
            }
        })?;
        if status == StatusCode::UNAUTHORIZED {
            return Err(MailboxError::Unauthorized);
        }
        if status == StatusCode::GONE || (request_scoped && status == StatusCode::NOT_FOUND) {
            return Err(MailboxError::Missing);
        }
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return Err(MailboxError::Transient(format_service_error(status, &raw)));
        }
        if !status.is_success() {
            return Err(MailboxError::Other(format_service_error(status, &raw)));
        }
        Ok((status, raw))
    }

    pub async fn open(&self, id: [u8; 16]) -> MailboxResult<()> {
        let hex = HEXLOWER.encode(&id);
        let (status, _) = self.send(Method::POST, "/v1/mailbox", Some(&Open { request_id: &hex, version: "2" }), false).await?;
        if status != StatusCode::CREATED {
            return Err(MailboxError::Other("unexpected mailbox response".into()));
        }
        Ok(())
    }

    pub async fn list(&self) -> MailboxResult<Vec<OpenRequest>> {
        let (_, raw) = self.send::<()>(Method::GET, "/v1/mailbox", None, false).await?;
        let rows: Vec<OpenRequest> = serde_json::from_slice(&raw)
            .map_err(|_| MailboxError::Other("malformed mailbox list".into()))?;
        if rows.len() > 4 {
            return Err(MailboxError::Other("service listed too many pairing requests".into()));
        }
        for row in &rows {
            request_id(&row.request_id).map_err(|e| MailboxError::Other(format!("{e:#}")))?;
            if row.version.len() > 120 {
                return Err(MailboxError::Other("invalid mailbox version".into()));
            }
        }
        Ok(rows)
    }

    pub async fn post(&self, id: [u8; 16], bytes: &[u8]) -> MailboxResult<u64> {
        if bytes.len() > MAX_WIRE {
            return Err(MailboxError::Other("pairing message too large".into()));
        }
        let path = format!("/v1/mailbox/{}/messages", HEXLOWER.encode(&id));
        let encoded = BASE64.encode(bytes);
        let (_, raw) = self.send(Method::POST, &path, Some(&Body { body: &encoded }), true).await?;
        #[derive(Deserialize)] struct Sent { seq: u64 }
        let seq = serde_json::from_slice::<Sent>(&raw)
            .map_err(|_| MailboxError::Other("malformed mailbox post response".into()))?.seq;
        if !(1..=MAX_MESSAGES).contains(&seq) {
            return Err(MailboxError::Other("mailbox message limit reached".into()));
        }
        Ok(seq)
    }

    pub async fn messages(&self, id: [u8; 16], after: u64) -> MailboxResult<Vec<(u64, String, String, Vec<u8>)>> {
        if after > MAX_MESSAGES {
            return Err(MailboxError::Other("mailbox message limit reached".into()));
        }
        let path = format!("/v1/mailbox/{}/messages?after={after}&wait=25", HEXLOWER.encode(&id));
        let (_, raw) = self.send::<()>(Method::GET, &path, None, true).await?;
        let rows: Vec<Message> = serde_json::from_slice(&raw)
            .map_err(|_| MailboxError::Other("malformed mailbox messages".into()))?;
        if rows.len() > MAX_MESSAGES as usize {
            return Err(MailboxError::Other("too many mailbox messages".into()));
        }
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if !(1..=MAX_MESSAGES).contains(&row.seq) || (row.side != "new" && row.side != "approver")
                || row.machine_id.len() > 128 || row.body.len() > 4 * MAX_WIRE / 3 + 4 {
                return Err(MailboxError::Other("invalid mailbox message".into()));
            }
            let bytes = BASE64.decode(row.body.as_bytes())
                .map_err(|_| MailboxError::Other("invalid mailbox body".into()))?;
            if bytes.len() > MAX_WIRE {
                return Err(MailboxError::Other("mailbox body too large".into()));
            }
            out.push((row.seq, row.side, row.machine_id, bytes));
        }
        Ok(out)
    }

    pub async fn close(&self, id: [u8; 16]) -> MailboxResult<()> {
        let path = format!("/v1/mailbox/{}", HEXLOWER.encode(&id));
        self.send::<()>(Method::DELETE, &path, None, true).await?;
        Ok(())
    }

    pub fn parse_id(raw: &str) -> Result<[u8; 16]> { request_id(raw) }
}
