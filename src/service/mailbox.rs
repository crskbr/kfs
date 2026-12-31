// SPDX-License-Identifier: MPL-2.0
//! Bounded, opaque transport for the untrusted pairing mailbox.
use anyhow::{Context, Result, ensure};
use data_encoding::{BASE64, HEXLOWER};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, time::Duration};
use zeroize::Zeroizing;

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
            Self::Unauthorized => f.write_str("service link was revoked; run `puddle up --service URL` to link again"),
            Self::Missing => f.write_str("pairing request is no longer open on the service; run `puddle up --code` again"),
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
    token: Zeroizing<String>,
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
        ensure!(link.is_active(), "the service link has ended; run `puddle up` again");
        Ok(Self { client: build_client()?, url: validate_service_url(&link.url)?,
            token: Zeroizing::new(link.token.as_deref().context("service link has no token")?.to_owned()),
            machine: link.machine_id.clone() })
    }

    pub fn machine_id(&self) -> &str { &self.machine }

    async fn send<T: Serialize>(&self, method: Method, path: &str, body: Option<&T>,
        request_scoped: bool, timeout: Duration) -> MailboxResult<(StatusCode, Vec<u8>)> {
        let mut req = self.client.request(method, format!("{}{}", self.url, path))
            .bearer_auth(&*self.token).timeout(timeout);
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
        let (status, _) = self.send(Method::POST, "/v1/mailbox", Some(&Open { request_id: &hex, version: "2" }), false, Duration::from_secs(15)).await?;
        if status != StatusCode::CREATED {
            return Err(MailboxError::Other("unexpected mailbox response".into()));
        }
        Ok(())
    }

    pub async fn list(&self) -> MailboxResult<Vec<OpenRequest>> {
        let (_, raw) = self.send::<()>(Method::GET, "/v1/mailbox", None, false, Duration::from_secs(15)).await?;
        parse_open_requests(&raw)
    }

    pub async fn post(&self, id: [u8; 16], bytes: &[u8]) -> MailboxResult<u64> {
        if bytes.len() > MAX_WIRE {
            return Err(MailboxError::Other("pairing message too large".into()));
        }
        let path = format!("/v1/mailbox/{}/messages", HEXLOWER.encode(&id));
        let encoded = BASE64.encode(bytes);
        let (_, raw) = self.send(Method::POST, &path, Some(&Body { body: &encoded }), true, Duration::from_secs(15)).await?;
        #[derive(Deserialize)] struct Sent { seq: u64 }
        let seq = serde_json::from_slice::<Sent>(&raw)
            .map_err(|_| MailboxError::Other("malformed mailbox post response".into()))?.seq;
        if !(1..=MAX_MESSAGES).contains(&seq) {
            return Err(MailboxError::Other("mailbox message limit reached".into()));
        }
        Ok(seq)
    }

    pub async fn messages(&self, id: [u8; 16], after: u64, wait: Duration) -> MailboxResult<Vec<(u64, String, String, Vec<u8>)>> {
        if after > MAX_MESSAGES {
            return Err(MailboxError::Other("mailbox message limit reached".into()));
        }
        let wait_secs = wait.as_secs().min(25);
        let path = format!("/v1/mailbox/{}/messages?after={after}&wait={wait_secs}", HEXLOWER.encode(&id));
        let timeout = Duration::from_secs(wait_secs.saturating_add(5)).max(Duration::from_secs(10));
        let (_, raw) = self.send::<()>(Method::GET, &path, None, true, timeout).await?;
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
        self.send::<()>(Method::DELETE, &path, None, true, Duration::from_secs(15)).await?;
        Ok(())
    }

    pub fn parse_id(raw: &str) -> Result<[u8; 16]> { request_id(raw) }
}

fn parse_open_requests(raw: &[u8]) -> MailboxResult<Vec<OpenRequest>> {
    let rows: Vec<OpenRequest> = serde_json::from_slice(raw)
        .map_err(|_| MailboxError::Other("malformed mailbox list".into()))?;
    if rows.len() > 4 {
        return Err(MailboxError::Other("service listed too many pairing requests".into()));
    }
    let mut seen = BTreeSet::new();
    for row in &rows {
        let id = request_id(&row.request_id).map_err(|e| MailboxError::Other(format!("{e:#}")))?;
        if !seen.insert(id) {
            return Err(MailboxError::Other("service listed duplicate pairing request IDs".into()));
        }
        if row.version.len() > 120 {
            return Err(MailboxError::Other("invalid mailbox version".into()));
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_rejects_duplicate_request_ids() {
        let dup = br#"[
            {"request_id":"00112233445566778899aabbccddeeff","opened":1,"expires":2,"version":"2"},
            {"request_id":"00112233445566778899aabbccddeeff","opened":1,"expires":2,"version":"2"}
        ]"#;
        let err = parse_open_requests(dup).unwrap_err();
        assert!(matches!(err, MailboxError::Other(ref msg) if msg.contains("duplicate")), "{err:?}");

        let ok = br#"[
            {"request_id":"00112233445566778899aabbccddeeff","opened":1,"expires":2,"version":"2"},
            {"request_id":"ffeeddccbbaa99887766554433221100","opened":1,"expires":2,"version":"2"}
        ]"#;
        assert_eq!(parse_open_requests(ok).unwrap().len(), 2);
    }

    #[test]
    fn list_rejects_more_than_four_requests() {
        let five = br#"[
            {"request_id":"00000000000000000000000000000001","opened":1,"expires":2,"version":"2"},
            {"request_id":"00000000000000000000000000000002","opened":1,"expires":2,"version":"2"},
            {"request_id":"00000000000000000000000000000003","opened":1,"expires":2,"version":"2"},
            {"request_id":"00000000000000000000000000000004","opened":1,"expires":2,"version":"2"},
            {"request_id":"00000000000000000000000000000005","opened":1,"expires":2,"version":"2"}
        ]"#;
        let err = parse_open_requests(five).unwrap_err();
        assert!(matches!(err, MailboxError::Other(ref msg) if msg.contains("too many")), "{err:?}");
    }

    #[tokio::test]
    async fn messages_caps_wait_query_at_twenty_five_seconds() {
        use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").await.unwrap();
            head
        });
        let link = StoredLink {
            url: format!("http://{addr}"),
            machine_id: "m1".into(),
            token: Some("tok".into()),
            last_report: None,
            ended: false,
        };
        let mail = Mailbox::new(&link).unwrap();
        let rows = mail.messages([0xab; 16], 0, Duration::from_secs(120)).await.unwrap();
        assert!(rows.is_empty());
        let req = server.await.unwrap();
        assert!(req.contains("?after=0&wait=25 "), "expected wait=25 cap, got: {req}");
    }
}
