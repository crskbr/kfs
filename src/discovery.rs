// SPDX-License-Identifier: MPL-2.0
//! Public bootstrap hints only. Never encode an invite, a local IP address, a pool
//! name or other members' contact details. DNS replies confer no trust or membership.
use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use iroh::{EndpointId, RelayUrl, dns::TxtRecordData};
use crate::config::Ticket;
use iroh::{EndpointAddr, RelayMode, dns::DnsResolver};
use std::time::Duration;

const PREFIX: &str = "v=puddle1;pool=";
const MAX_RECORDS: usize = 4;
const MAX_BYTES: usize = 255;

/// ASCII DNS host names only. Accept a trailing root dot and use absolute queries
/// so resolvers can't append a local search suffix.
fn hostname(name: &str) -> Result<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    ensure!(name.len() <= 253 && name.contains('.') && name.split('.').all(|label| {
        (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    }), "expected a DNS domain such as example.org");
    let last = name.rsplit('.').next().unwrap();
    ensure!(last.bytes().any(|c| c.is_ascii_alphabetic())
        && !last.eq_ignore_ascii_case("local") && !last.eq_ignore_ascii_case("localhost"),
        "expected a DNS domain such as example.org");
    Ok(name)
}

pub fn owner(domain: &str) -> Result<String> {
    let domain = hostname(domain)?;
    ensure!(domain.len() + "_puddle.".len() <= 253, "domain too long for a puddle record");
    Ok(format!("_puddle.{}.", domain.to_ascii_lowercase()))
}

/// Only publish a relay origin. Prefixes, credentials and queries can contain
/// secrets. Require exactly the spelling we emit, including the final slash.
fn check_relay(relay: &RelayUrl) -> Result<()> {
    ensure!(relay.scheme() == "https" && relay.username().is_empty() && relay.password().is_none()
        && relay.query().is_none() && relay.fragment().is_none() && relay.path() == "/"
        && relay.port() != Some(0), "expected a plain HTTPS relay origin");
    hostname(relay.domain().context("the relay needs a DNS name")?)?;
    Ok(())
}

pub fn record(address: &Ticket) -> Result<String> {
    ensure!(address.invite.is_none(), "cannot publish an invitation");
    // Request::Address always puts the local endpoint first, then up to two peers.
    let peer = address.peers.first().context("missing local endpoint")?;
    ensure!(address.pool != peer.id, "invalid bootstrap peer");
    let relay = peer.relay_urls().next().context("this device has no relay yet; check its connection and relay settings")?;
    check_relay(relay)?;
    let txt = format!("{PREFIX}{};peer={};relay={relay}", address.pool, peer.id);
    ensure!(txt.len() <= MAX_BYTES, "the relay name is too long for a puddle TXT record");
    Ok(txt)
}

fn id(value: &str) -> Result<EndpointId> {
    let key: EndpointId = value.parse().ok().context("invalid puddle public key")?;
    ensure!(key.to_string() == value, "expected a canonical puddle public key");
    Ok(key)
}

fn parse(txt: &TxtRecordData) -> Result<(EndpointId, EndpointId, RelayUrl)> {
    let mut bytes = Vec::new();
    for (i, part) in txt.iter().enumerate() {
        ensure!(i < MAX_BYTES && part.len() <= MAX_BYTES - bytes.len(), "puddle TXT record too long");
        bytes.extend_from_slice(part);
    }
    let s = std::str::from_utf8(&bytes).context("invalid TXT data")?;
    let s = s.strip_prefix(PREFIX).context("unsupported puddle TXT record")?;
    let (pool, s) = s.split_once(";peer=").context("missing bootstrap peer")?;
    let (peer, url) = s.split_once(";relay=").context("missing relay")?;
    let (pool, peer) = (id(pool)?, id(peer)?);
    ensure!(pool != peer, "invalid bootstrap peer");
    // Don't pass paths or arbitrary query text through URL parsing/logging.
    let host = url.strip_prefix("https://").and_then(|s| s.strip_suffix('/'))
        .context("expected an HTTPS relay origin")?;
    ensure!(host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':')),
        "invalid relay host");
    let relay: RelayUrl = url.parse().ok().context("invalid relay URL")?;
    check_relay(&relay)?;
    ensure!(relay.as_str() == url, "expected a canonical relay URL");
    Ok((pool, peer, relay))
}

/// Multiple publishers may advertise the same pool. Refuse ambiguity instead
/// of picking whichever record happened to arrive first.
pub fn records(
    txt: impl Iterator<Item = TxtRecordData>, expect: Option<EndpointId>,
) -> Result<(EndpointId, BTreeMap<EndpointId, RelayUrl>)> {
    let mut pool = None;
    let mut peers = BTreeMap::new();
    for (i, record) in txt.enumerate() {
        ensure!(i < MAX_RECORDS, "too many puddle records (maximum {MAX_RECORDS})");
        let (key, peer, relay) = parse(&record)?;
        ensure!(*pool.get_or_insert(key) == key, "DNS returned conflicting pool IDs");
        ensure!(peers.insert(peer, relay).is_none(), "duplicate bootstrap peer");
    }
    let pool = pool.context("no puddle TXT records found")?;
    ensure!(expect.is_none_or(|id| id == pool), "DNS returned a different pool ID than expected");
    Ok((pool, peers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::{EndpointAddr, SecretKey};

    fn address() -> Ticket {
        let local = EndpointAddr::new(SecretKey::generate().public())
            .with_ip_addr("192.168.1.1:42".parse().unwrap())
            .with_relay_url("https://relay.example.org./".parse().unwrap());
        let other = EndpointAddr::new(SecretKey::generate().public())
            .with_relay_url("https://private.example.org/".parse().unwrap());
        Ticket {
            name: "sensitive pool name".into(), pool: SecretKey::generate().public(),
            invite: None, peers: vec![local, other],
        }
    }

    fn txt(s: &str) -> TxtRecordData {
        vec![s.to_string()].into()
    }

    #[test]
    fn absolute_owner_and_invalid_domains() {
        assert_eq!(owner("Photos.Example.ORG.").unwrap(), "_puddle.photos.example.org.");
        for name in ["", "org", "..", "a..b", "a.b..", "a.b/c", "a.b\n", "a.-b", "a-.b",
            "host.LOCAL", "a.localhost", "_puddle.example.org", "192.168.1.1", "https://example.org"] {
            assert!(owner(name).is_err(), "{name:?}");
        }
        assert!(owner(&format!("{}.org", "a".repeat(64))).is_err());
        assert!(owner(&format!("{}org", "a.".repeat(123))).is_err());
    }

    #[test]
    fn only_public_local_relay_is_published() {
        let mut a = address();
        let s = record(&a).unwrap();
        assert_eq!(s, format!("{PREFIX}{};peer={};relay=https://relay.example.org./", a.pool, a.peers[0].id));
        let split: TxtRecordData = vec![s[..40].to_string(), s[40..].to_string()].into();
        let (pool, peers) = records([split].into_iter(), None).unwrap();
        assert_eq!(pool, a.pool);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[&a.peers[0].id].as_str(), "https://relay.example.org./");
        let mut invitation = a.clone();
        invitation.invite = Some(serde_json::from_value(serde_json::json!({
            "seed": vec![7; 32], "role": "editor", "expires": 123
        })).unwrap());
        assert!(record(&invitation).is_err());
        a.peers[0] = EndpointAddr::new(a.peers[0].id);
        assert!(record(&a).is_err());
        a.peers[0] = a.peers[0].clone().with_relay_url("https://user:secret@relay.example.org/".parse().unwrap());
        assert!(record(&a).is_err());
    }

    #[test]
    fn bounded_unambiguous_answers() {
        let a = address();
        let mut b = address();
        let first = txt(&record(&a).unwrap());
        assert!(records([first.clone()].into_iter(), Some(a.pool)).is_ok());
        assert!(records([first.clone()].into_iter(), Some(b.pool)).is_err());
        let second = txt(&record(&b).unwrap());
        assert!(records([first.clone(), second].into_iter(), None).is_err());
        assert!(records([first.clone(), first.clone()].into_iter(), None).is_err());
        b.pool = a.pool;
        let second = txt(&record(&b).unwrap());
        let ab = records([first.clone(), second.clone()].into_iter(), None).unwrap();
        assert_eq!(ab, records([second, first].into_iter(), None).unwrap());
        assert_eq!(ab.1.len(), 2);
        let many = (0..=MAX_RECORDS).map(|_| txt(&record(&Ticket { pool: a.pool, ..address() }).unwrap()));
        assert!(records(many, None).is_err());
        assert!(records(std::iter::empty(), None).is_err());
    }

    #[test]
    fn reject_unsafe_record_fields() {
        let a = address();
        let s = record(&a).unwrap();
        for bad in [s.replace("puddle1", "puddle9"), s.replace(&a.pool.to_string(), "invalid"),
            s.replace(&a.peers[0].id.to_string(), &a.pool.to_string()), "a".repeat(MAX_BYTES + 1),
            format!("{s};invite=secret")] {
            assert!(parse(&txt(&bad)).is_err());
        }
        for url in ["http://relay.example.org/", "https://127.0.0.1/", "https://host.local/",
            "https://user:pw@relay.example.org/", "https://relay.example.org:0/",
            "https://relay.example.org/token/", "https://relay.example.org/?token=secret",
            "https://relay.example.org/\n", "https://relay.example.org/#fragment"] {
            let bad = s.replace("https://relay.example.org./", url);
            assert!(parse(&txt(&bad)).is_err(), "{url}");
        }
    }
}

type Hints = BTreeMap<EndpointId, RelayUrl>;

pub async fn lookup(domain: &str, expect: Option<EndpointId>) -> Result<(String, EndpointId, Hints)> {
    let name = owner(domain)?;
    let resolver = DnsResolver::builder().with_system_defaults().disable_fallback().build();
    let txt = resolver.lookup_txt(&name, Duration::from_secs(5)).await
        .with_context(|| format!("cannot look up TXT records for {name}"))?;
    let (pool, peers) = records(txt, expect)?;
    Ok((name, pool, peers))
}

pub(crate) fn select_admin(peers: &Hints, admin: EndpointId, relay: &RelayMode) -> Result<EndpointAddr> {
    let url = peers.get(&admin).context("the expected admin is missing from DNS")?;
    ensure!(relay.relay_map().contains(url), "the admin's relay is not in the configured relay list");
    Ok(EndpointAddr::new(admin).with_relay_url(url.clone()))
}

pub async fn address(domain: &str, pool: EndpointId, admin: EndpointId, relay: &RelayMode) -> Result<Ticket> {
    let name = domain.trim_end_matches('.').to_ascii_lowercase();
    crate::layout::validate(&name)?;
    let (_, _, hints) = lookup(domain, Some(pool)).await?;
    let peer = select_admin(&hints, admin, relay)?;
    Ok(Ticket { pool, name, peers: vec![peer], invite: None })
}

#[cfg(test)]
mod lookup_tests {
    use super::*;

    #[test]
    fn enrollment_only_contacts_the_chosen_admin_at_a_configured_relay() {
        let admin = iroh::SecretKey::generate().public();
        let other = iroh::SecretKey::generate().public();
        let relay: RelayUrl = "https://relay.example.org/".parse().unwrap();
        let peers = Hints::from([(admin, relay.clone())]);
        let mode = RelayMode::Custom(relay.clone().into());
        assert_eq!(select_admin(&peers, admin, &mode).unwrap().id, admin);
        assert!(select_admin(&peers, other, &mode).is_err());
        assert!(select_admin(&peers, admin, &RelayMode::Disabled).is_err());
        assert!(select_admin(&peers, admin, &RelayMode::Default).is_err());
    }
}
