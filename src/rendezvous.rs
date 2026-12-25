//! Best-effort public rendezvous. The common signing key provides no trust.
//! Only exchange endpoint IDs. Iroh resolves and authenticates peers separately.
use std::time::Duration;

use iroh::EndpointId;
use iroh_gossip::GossipSender;
use n0_mainline::{Dht, MutableItem, SigningKey};

use crate::{config::Ticket, node::now_ms};

async fn exchange(dht: &Dht, me: EndpointId) -> anyhow::Result<Vec<EndpointId>> {
    let key = SigningKey::from_bytes(&Ticket::global().derive("rendezvous"));
    let current = dht
        .get_mutable_most_recent(key.verifying_key().as_bytes(), None)
        .await?;
    // Newest first. Keep well below the BEP 44 limit of 1000 bytes.
    let mut peers = Vec::new();
    if let Some(record) = &current {
        for bytes in record.value().as_chunks::<32>().0.iter().take(23) {
            if let Ok(id) = EndpointId::from_bytes(bytes)
                && id != me
                && !peers.contains(&id)
            {
                peers.push(id);
            }
        }
    }
    let mut value = me.as_bytes().to_vec();
    for id in &peers {
        value.extend_from_slice(id.as_bytes());
    }
    let old = current.as_ref().map(MutableItem::seq);
    let seq = (now_ms() as i64).max(old.unwrap_or_default().saturating_add(1));
    let item = MutableItem::new(&key, &value, seq, None);
    // Racing writers can still use the peers they read and retry next round.
    if let Err(e) = dht.put_mutable(item, old).await {
        tracing::warn!("global peer publication failed: {e}");
    }
    Ok(peers)
}

pub async fn run(dht: Dht, me: EndpointId, gossip: &GossipSender) {
    loop {
        let delay = match exchange(&dht, me).await {
            Ok(peers) if !peers.is_empty() => {
                let _ = gossip.join_peers(peers).await;
                120
            }
            Ok(_) => 20,
            Err(e) => {
                tracing::warn!("global discovery failed: {e}");
                20
            }
        };
        tokio::time::sleep(Duration::from_secs(delay + rand::random_range(0..10))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn independent_members_find_each_other() -> anyhow::Result<()> {
        let net = n0_mainline::Testnet::new(10).await?;
        let a = Dht::builder().bootstrap(&net.bootstrap).build()?;
        let b = Dht::builder().bootstrap(&net.bootstrap).build()?;
        let alice = iroh::SecretKey::generate().public();
        let bob = iroh::SecretKey::generate().public();
        assert!(exchange(&a, alice).await?.is_empty());
        assert_eq!(exchange(&b, bob).await?, vec![alice]);
        assert_eq!(exchange(&a, alice).await?, vec![bob]);
        Ok(())
    }
}
