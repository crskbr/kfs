// SPDX-License-Identifier: MPL-2.0
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

use anyhow::{Context, Result, ensure};
use iroh::{EndpointAddr, EndpointId, RelayMode, RelayUrl, dns::DnsResolver};
use kfs::cli::{config::Ticket, node::control::{request, Request}};
use serde_json::json;

use crate::discovery::{owner, record, records};

pub async fn dns(home: PathBuf, domain: &str, json: bool) -> Result<()> {
    let name = owner(domain)?;
    let address = request(&home, &Request::Address).await?;
    let address = Ticket::decode(address.as_str().context("missing pool address")?)?;
    let txt = record(&address)?;
    if json {
        println!("{}", json!({ "name": name, "type": "TXT", "value": txt, "pool": address.pool, "peer": address.peers[0].id }));
    } else {
        println!("{name} 300 IN TXT \"{txt}\"");
    }
    Ok(())
}

type Hints = BTreeMap<EndpointId, RelayUrl>;

async fn lookup(domain: &str, expect: Option<EndpointId>) -> Result<(String, EndpointId, Hints)> {
    let name = owner(domain)?;
    let resolver = DnsResolver::builder().with_system_defaults().disable_fallback().build();
    let txt = resolver.lookup_txt(&name, Duration::from_secs(5)).await
        .with_context(|| format!("cannot look up TXT records for {name}"))?;
    let (pool, peers) = records(txt, expect)?;
    Ok((name, pool, peers))
}

fn select_admin(peers: &Hints, admin: EndpointId, relay: &RelayMode) -> Result<EndpointAddr> {
    let url = peers.get(&admin).context("the expected admin is missing from DNS")?;
    ensure!(relay.relay_map().contains(url), "the admin's relay is not in the configured relay list");
    Ok(EndpointAddr::new(admin).with_relay_url(url.clone()))
}

pub async fn address(domain: &str, pool: EndpointId, admin: EndpointId, relay: &RelayMode) -> Result<Ticket> {
    let name = domain.trim_end_matches('.').to_ascii_lowercase();
    kfs::cli::layout::validate(&name)?;
    let (_, _, hints) = lookup(domain, Some(pool)).await?;
    let peer = select_admin(&hints, admin, relay)?;
    Ok(Ticket { pool, name, peers: vec![peer], invite: None })
}

pub async fn resolve(base: &std::path::Path, domain: &str, expect: Option<EndpointId>, json: bool) -> Result<()> {
    let saved = if domain.trim_end_matches('.').len() <= 64 {
        crate::domains::binding(base, domain, expect, None)?
    } else { None };
    let expect = expect.or_else(|| saved.map(|s| s.pool));
    let (name, pool, peers) = lookup(domain, expect).await?;
    if let Some(binding) = saved {
        ensure!(peers.contains_key(&binding.admin), "the saved admin is missing from DNS");
    }
    if json {
        let peers: Vec<_> = peers.iter().map(|(id, relay)| json!({ "id": id, "relay": relay })).collect();
        println!("{}", json!({ "name": name, "pool": pool, "peers": peers, "verified": false, "matched_saved_binding": saved.is_some(), "matched_expected_id": expect.is_some() }));
    } else {
        let check = if expect.is_some() { "matches the supplied ID" } else { "unverified" };
        println!("Pool  {pool} ({check})");
        for (peer, relay) in peers {
            println!("Peer  {peer} via {relay}");
        }
        if expect.is_none() {
            println!("Check the pool ID with an admin.");
        }
        println!("Peer addresses are unverified. No connection or membership change was made.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
