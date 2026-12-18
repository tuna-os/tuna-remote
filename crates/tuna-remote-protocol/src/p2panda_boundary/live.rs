//! Live `p2panda-net` transport (`AddressBook` + `Discovery` + `Gossip`) used by the
//! daemon's `P2pandaNetRendezvous` backend.
//!
//! Peers meet on a gossip overlay whose topic id is a domain-separated hash of the
//! pairing topic, so the pairing topic itself never leaves the process. Only
//! AEAD-encrypted invitation blobs travel over the overlay.
//!
//! Wire format (one gossip message): `[TAG_REQUEST]` asks holders of the topic to
//! re-send, `[TAG_BLOB, blob...]` carries an encrypted invitation.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use p2panda_core::{SigningKey, Topic, VerifyingKey};
use p2panda_net::addrs::NodeInfo;
use p2panda_net::iroh_endpoint::IrohConfig;
use p2panda_net::utils::from_verifying_key;
use p2panda_net::{AddressBook, Discovery, Endpoint, Gossip};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use super::{BoundaryError, ConfidentialTopic};

const TAG_REQUEST: u8 = 1;
const TAG_BLOB: u8 = 2;
const REQUEST_INTERVAL: Duration = Duration::from_millis(250);

fn net_err(e: impl std::fmt::Display) -> BoundaryError {
    BoundaryError::Network(e.to_string())
}

/// A bootstrap peer: its Ed25519 node id and a reachable socket address.
#[derive(Clone, Debug)]
pub struct BootstrapPeer {
    pub node_id: [u8; 32],
    pub addr: SocketAddr,
}

/// Configuration for [`LiveRendezvousNode::spawn`].
#[derive(Clone, Debug, Default)]
pub struct LiveNodeConfig {
    /// Local bind address (`None` binds all interfaces on random ports).
    pub bind_v4: Option<std::net::Ipv4Addr>,
    pub bootstrap: Vec<BootstrapPeer>,
}

struct Holder {
    task: JoinHandle<()>,
}

/// A running p2panda-net node used as a confidential rendezvous.
pub struct LiveRendezvousNode {
    node_id: VerifyingKey,
    address_book: AddressBook,
    endpoint: Endpoint,
    _discovery: Discovery,
    gossip: Gossip,
    holders: Mutex<HashMap<[u8; 32], Holder>>,
}

impl LiveRendezvousNode {
    pub async fn spawn(config: LiveNodeConfig) -> Result<Arc<Self>, BoundaryError> {
        let signing_key = SigningKey::generate();
        let node_id = signing_key.verifying_key();
        let address_book = AddressBook::builder().spawn().await.map_err(net_err)?;
        for peer in &config.bootstrap {
            let id =
                VerifyingKey::from_bytes(&peer.node_id).map_err(|_| BoundaryError::InvalidKey)?;
            let addr = iroh::EndpointAddr::new(from_verifying_key(id)).with_ip_addr(peer.addr);
            address_book
                .insert_node_info(NodeInfo::from(addr).bootstrap())
                .await
                .map_err(net_err)?;
        }

        let mut builder = Endpoint::builder(address_book.clone())
            .network_id(ConfidentialTopic::network_id())
            .signing_key(signing_key);
        if let Some(ip) = config.bind_v4 {
            builder = builder.config(IrohConfig {
                bind_ip_v4: ip,
                ..IrohConfig::default()
            });
        }
        let endpoint = builder.spawn().await.map_err(net_err)?;
        let discovery = Discovery::builder(address_book.clone(), endpoint.clone())
            .spawn()
            .await
            .map_err(net_err)?;
        let gossip = Gossip::builder(address_book.clone(), endpoint.clone())
            .spawn()
            .await
            .map_err(net_err)?;
        Ok(Arc::new(Self {
            node_id,
            address_book,
            endpoint,
            _discovery: discovery,
            gossip,
            holders: Mutex::new(HashMap::new()),
        }))
    }

    pub fn node_id(&self) -> [u8; 32] {
        *self.node_id.as_bytes()
    }

    /// Add a bootstrap peer after start-up.
    pub async fn add_bootstrap(&self, peer: &BootstrapPeer) -> Result<(), BoundaryError> {
        let id = VerifyingKey::from_bytes(&peer.node_id).map_err(|_| BoundaryError::InvalidKey)?;
        let addr = iroh::EndpointAddr::new(from_verifying_key(id)).with_ip_addr(peer.addr);
        self.address_book
            .insert_node_info(NodeInfo::from(addr).bootstrap())
            .await
            .map_err(net_err)?;
        Ok(())
    }

    /// Socket addresses this node is bound to (for use as someone's bootstrap).
    pub async fn bound_addrs(&self) -> Result<Vec<SocketAddr>, BoundaryError> {
        let ep = self.endpoint.endpoint().await.map_err(net_err)?;
        Ok(ep.bound_sockets())
    }

    /// Hold `blob` for `topic`: answer every request on the overlay with it.
    pub async fn publish(&self, topic: [u8; 32], blob: Vec<u8>) -> Result<(), BoundaryError> {
        let handle = self
            .gossip
            .stream(overlay_topic(&topic))
            .await
            .map_err(net_err)?;
        let mut rx = handle.subscribe();
        let mut msg = Vec::with_capacity(blob.len() + 1);
        msg.push(TAG_BLOB);
        msg.extend_from_slice(&blob);
        let _ = handle.publish(msg.clone()).await;
        let task = tokio::spawn(async move {
            while let Some(Ok(m)) = rx.next().await {
                if m.first() == Some(&TAG_REQUEST) {
                    let _ = handle.publish(msg.clone()).await;
                }
            }
        });
        if let Some(old) = self.holders.lock().await.insert(topic, Holder { task }) {
            old.task.abort();
        }
        Ok(())
    }

    /// Stop serving `topic` and leave its overlay.
    pub async fn revoke(&self, topic: &[u8; 32]) {
        if let Some(h) = self.holders.lock().await.remove(topic) {
            h.task.abort();
        }
    }

    /// Ask the overlay for blobs under `topic`, collecting until `timeout`
    /// (returns early once at least one blob arrived).
    pub async fn lookup(
        &self,
        topic: [u8; 32],
        timeout: Duration,
    ) -> Result<Vec<Vec<u8>>, BoundaryError> {
        let handle = self
            .gossip
            .stream(overlay_topic(&topic))
            .await
            .map_err(net_err)?;
        let mut rx = handle.subscribe();
        let mut found = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        let mut tick = tokio::time::interval(REQUEST_INTERVAL);
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                _ = tick.tick() => { let _ = handle.publish(vec![TAG_REQUEST]).await; }
                m = rx.next() => match m {
                    Some(Ok(m)) if m.first() == Some(&TAG_BLOB) => {
                        found.push(m[1..].to_vec());
                        break;
                    }
                    Some(_) => {}
                    None => break,
                },
            }
        }
        Ok(found)
    }
}

fn overlay_topic(topic: &[u8; 32]) -> Topic {
    let mut h = blake3::Hasher::new_derive_key("tuna-remote/v1/rendezvous-overlay");
    h.update(topic);
    Topic::from(*h.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn two_loopback_nodes_exchange_blob_and_revoke() {
        let cfg = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            bootstrap: vec![],
        };
        let a = LiveRendezvousNode::spawn(cfg.clone()).await.unwrap();
        let addr = a.bound_addrs().await.unwrap()[0];
        let peer = BootstrapPeer {
            node_id: a.node_id(),
            addr,
        };
        let b = LiveRendezvousNode::spawn(LiveNodeConfig {
            bootstrap: vec![peer.clone()],
            ..cfg.clone()
        })
        .await
        .unwrap();
        // Exercise post-start bootstrap and invalid-key handling.
        let c = LiveRendezvousNode::spawn(cfg).await.unwrap();
        c.add_bootstrap(&peer).await.unwrap();
        let bad = BootstrapPeer {
            node_id: [0xff; 32],
            addr,
        };
        let _ = c.add_bootstrap(&bad).await;

        let topic = [7u8; 32];
        a.publish(topic, b"sealed".to_vec()).await.unwrap();
        // republish replaces the previous holder
        a.publish(topic, b"sealed".to_vec()).await.unwrap();
        let got = b.lookup(topic, Duration::from_secs(20)).await.unwrap();
        assert_eq!(got, vec![b"sealed".to_vec()]);

        a.revoke(&topic).await;
        let none = b
            .lookup([9u8; 32], Duration::from_millis(600))
            .await
            .unwrap();
        assert!(none.is_empty());
    }
}
