// SPDX-License-Identifier: MPL-2.0
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use iroh::EndpointId;
use puddle::cli::{config::Ticket, node::control::{request, Request}};
use serde_json::json;

use puddle::discovery::{owner, record, lookup};
pub use puddle::discovery::address;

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
