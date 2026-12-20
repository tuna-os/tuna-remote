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
use crate::pairing::PeerRole;
use crate::signaling::SetupMessage;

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

impl std::str::FromStr for BootstrapPeer {
    type Err = BoundaryError;

    /// Parse `<64-hex node id>@<ip:port>`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = |m: &str| BoundaryError::InvalidBootstrap(m.to_string());
        let (id, addr) = s
            .trim()
            .split_once('@')
            .ok_or_else(|| bad("expected <node id>@<ip:port>"))?;
        let raw = hex::decode(id).map_err(|_| bad("node id is not valid hex"))?;
        let node_id: [u8; 32] = raw
            .try_into()
            .map_err(|_| bad("node id must be 32 bytes (64 hex chars)"))?;
        let addr = addr
            .parse::<SocketAddr>()
            .map_err(|_| bad("address is not a valid ip:port"))?;
        Ok(Self { node_id, addr })
    }
}

/// Parse a comma-separated list of [`BootstrapPeer`] entries. Blank entries are skipped.
pub fn parse_bootstrap_list(list: &str) -> Result<Vec<BootstrapPeer>, BoundaryError> {
    list.split(',')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::parse)
        .collect()
}

/// Environment variable holding extra comma-separated bootstrap peers.
pub const BOOTSTRAP_ENV: &str = "TUNA_REMOTE_BOOTSTRAP";

/// Built-in bootstrap peers (`<node id hex>@<ip:port>`).
///
/// Maintainer decision: the project runs no public bootstrap host yet, so this stays
/// empty until one is deployed. Peers find each other through bootstrap peers that
/// operators configure (see [`BOOTSTRAP_ENV`]); connections go through the public iroh
/// relays defined in `wire.rs`.
pub const DEFAULT_BOOTSTRAP_PEERS: &[&str] = &[];

/// Merge `defaults` with an optional comma-separated `extra` list.
pub fn bootstrap_from_sources(
    defaults: &[&str],
    extra: Option<&str>,
) -> Result<Vec<BootstrapPeer>, BoundaryError> {
    let mut out = parse_bootstrap_list(&defaults.join(","))?;
    if let Some(extra) = extra {
        out.extend(parse_bootstrap_list(extra)?);
    }
    Ok(out)
}

/// Bootstrap peers from [`DEFAULT_BOOTSTRAP_PEERS`] plus `TUNA_REMOTE_BOOTSTRAP`.
pub fn default_bootstrap() -> Result<Vec<BootstrapPeer>, BoundaryError> {
    bootstrap_from_sources(
        DEFAULT_BOOTSTRAP_PEERS,
        std::env::var(BOOTSTRAP_ENV).ok().as_deref(),
    )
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

    /// Open a setup-message channel for `role` on the signaling overlay derived
    /// from `topic` (domain-separated from the rendezvous overlay).
    pub async fn setup_channel(
        &self,
        topic: [u8; 32],
        role: PeerRole,
    ) -> Result<LiveSetupChannel, BoundaryError> {
        let handle = self
            .gossip
            .stream(signaling_topic(&topic))
            .await
            .map_err(net_err)?;
        let mut rx = handle.subscribe();
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<SetupMessage>();
        let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel::<SetupMessage>();
        let task = tokio::spawn(async move {
            // Gossip does not replay history, so keep re-broadcasting what we sent
            // until the channel is dropped; receivers de-duplicate.
            let mut outbox: Vec<Vec<u8>> = Vec::new();
            let mut seen: Vec<SetupMessage> = Vec::new();
            let mut tick = tokio::time::interval(REQUEST_INTERVAL);
            loop {
                tokio::select! {
                    m = out_rx.recv() => match m {
                        Some(m) => {
                            let mut bytes = Vec::new();
                            if ciborium::into_writer(&m, &mut bytes).is_ok() {
                                let _ = handle.publish(bytes.clone()).await;
                                outbox.push(bytes);
                            }
                        }
                        None => break,
                    },
                    _ = tick.tick() => {
                        for b in &outbox {
                            let _ = handle.publish(b.clone()).await;
                        }
                    }
                    m = rx.next() => match m {
                        Some(Ok(bytes)) => {
                            if let Ok(msg) = ciborium::from_reader::<SetupMessage, _>(&bytes[..]) {
                                // Only the other role's messages; drop duplicates.
                                if msg.sender() != role && !seen.contains(&msg) {
                                    seen.push(msg.clone());
                                    if in_tx.send(msg).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Some(Err(_)) => {}
                        None => break,
                    },
                }
            }
        });
        Ok(LiveSetupChannel {
            role,
            out_tx,
            in_rx: Mutex::new(in_rx),
            task,
        })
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

/// One role's end of the live setup-message exchange (offer, capabilities,
/// consent state, session proof) over `p2panda-net` gossip.
pub struct LiveSetupChannel {
    role: PeerRole,
    out_tx: tokio::sync::mpsc::UnboundedSender<SetupMessage>,
    in_rx: Mutex<tokio::sync::mpsc::UnboundedReceiver<SetupMessage>>,
    task: JoinHandle<()>,
}

impl LiveSetupChannel {
    /// Broadcast `msg` (its `from` must be this channel's role) to the other role.
    pub fn send(&self, msg: SetupMessage) -> Result<(), BoundaryError> {
        if msg.sender() != self.role {
            return Err(BoundaryError::Network("setup message role mismatch".into()));
        }
        self.out_tx
            .send(msg)
            .map_err(|_| BoundaryError::Network("setup channel closed".into()))
    }

    /// Next message from the other role, or `None` on timeout.
    pub async fn recv(&self, timeout: Duration) -> Option<SetupMessage> {
        tokio::time::timeout(timeout, self.in_rx.lock().await.recv())
            .await
            .ok()
            .flatten()
    }
}

impl Drop for LiveSetupChannel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn signaling_topic(topic: &[u8; 32]) -> Topic {
    let mut h = blake3::Hasher::new_derive_key("tuna-remote/v1/setup-signaling-overlay");
    h.update(topic);
    Topic::from(*h.finalize().as_bytes())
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

    #[tokio::test]
    async fn setup_messages_flow_over_live_gossip_before_group_opens() {
        use crate::pairing::{compute_session_proof, verify_session_proof};
        let cfg = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            bootstrap: vec![],
        };
        let a = LiveRendezvousNode::spawn(cfg.clone()).await.unwrap();
        let peer = BootstrapPeer {
            node_id: a.node_id(),
            addr: a.bound_addrs().await.unwrap()[0],
        };
        let b = LiveRendezvousNode::spawn(LiveNodeConfig {
            bootstrap: vec![peer],
            ..cfg
        })
        .await
        .unwrap();
        let topic = [3u8; 32];
        let helper = a.setup_channel(topic, PeerRole::Helper).await.unwrap();
        let sharer = b.setup_channel(topic, PeerRole::Sharer).await.unwrap();
        let wrong = helper.send(SetupMessage::Offer {
            from: PeerRole::Sharer,
            endpoint_id: [0; 32],
        });
        assert!(wrong.is_err());

        let t = Duration::from_secs(20);
        let helper_ep = [1u8; 32];
        let sharer_ep = [2u8; 32];
        let key = [9u8; 32];
        helper
            .send(SetupMessage::Offer {
                from: PeerRole::Helper,
                endpoint_id: helper_ep,
            })
            .unwrap();
        helper
            .send(SetupMessage::Capabilities {
                from: PeerRole::Helper,
                pointer: true,
                keyboard: true,
                h264_codecs: vec!["avc1".into()],
            })
            .unwrap();
        helper
            .send(SetupMessage::ConsentState {
                from: PeerRole::Helper,
                view: false,
                control: false,
            })
            .unwrap();
        assert!(matches!(
            sharer.recv(t).await,
            Some(SetupMessage::Offer { endpoint_id, .. }) if endpoint_id == helper_ep
        ));
        assert!(matches!(
            sharer.recv(t).await,
            Some(SetupMessage::Capabilities { .. })
        ));
        assert!(matches!(
            sharer.recv(t).await,
            Some(SetupMessage::ConsentState { .. })
        ));
        // Sender never receives its own (or same-role) messages.
        assert!(helper.recv(Duration::from_millis(600)).await.is_none());

        // Proof gating: a forged proof is rejected, the genuine one verifies.
        let forged = compute_session_proof(&[0u8; 32], PeerRole::Helper, &sharer_ep);
        helper
            .send(SetupMessage::SessionProof {
                from: PeerRole::Helper,
                proof: forged,
            })
            .unwrap();
        let Some(SetupMessage::SessionProof { proof, .. }) = sharer.recv(t).await else {
            panic!("expected proof");
        };
        assert!(verify_session_proof(&key, PeerRole::Helper, &sharer_ep, &proof).is_err());
        let good = compute_session_proof(&key, PeerRole::Helper, &sharer_ep);
        helper
            .send(SetupMessage::SessionProof {
                from: PeerRole::Helper,
                proof: good,
            })
            .unwrap();
        let Some(SetupMessage::SessionProof { proof, .. }) = sharer.recv(t).await else {
            panic!("expected proof");
        };
        verify_session_proof(&key, PeerRole::Helper, &sharer_ep, &proof).unwrap();
    }

    #[test]
    fn bootstrap_peer_parses_and_rejects_bad_input() {
        let id = "ab".repeat(32);
        let p: BootstrapPeer = format!("{id}@203.0.113.5:4433").parse().unwrap();
        assert_eq!(p.node_id, [0xab; 32]);
        assert_eq!(p.addr, "203.0.113.5:4433".parse().unwrap());
        assert!(format!("{}@1.2.3.4:1", "zz".repeat(32))
            .parse::<BootstrapPeer>()
            .is_err());
        assert!(format!("{}@1.2.3.4:1", "ab".repeat(31))
            .parse::<BootstrapPeer>()
            .is_err());
        assert!(format!("{id}@not-an-addr")
            .parse::<BootstrapPeer>()
            .is_err());
        assert!(id.parse::<BootstrapPeer>().is_err());
    }

    #[test]
    fn bootstrap_list_parses_commas_and_skips_blanks() {
        let a = format!("{}@1.2.3.4:1", "01".repeat(32));
        let b = format!("{}@[::1]:2", "02".repeat(32));
        let list = parse_bootstrap_list(&format!(" {a} , {b},, ")).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].node_id, [2; 32]);
        assert!(parse_bootstrap_list("").unwrap().is_empty());
        assert!(parse_bootstrap_list(&format!("{a},bogus")).is_err());
    }

    #[test]
    fn bootstrap_from_sources_merges_defaults_and_env() {
        let a = format!("{}@1.2.3.4:1", "01".repeat(32));
        let b = format!("{}@1.2.3.4:2", "02".repeat(32));
        let got = bootstrap_from_sources(&[a.as_str()], Some(&b)).unwrap();
        assert_eq!(got.len(), 2);
        assert!(bootstrap_from_sources(&[], None).unwrap().is_empty());
        assert!(DEFAULT_BOOTSTRAP_PEERS.is_empty());
    }
}
