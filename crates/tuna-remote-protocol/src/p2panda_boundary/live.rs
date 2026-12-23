//! Live `p2panda-net` transport (`AddressBook` + `Discovery` + `Gossip`) used by the
//! daemon's `P2pandaNetRendezvous` backend.
//!
//! Peers meet on a gossip overlay whose topic id is a domain-separated hash of the
//! pairing topic, so the pairing topic itself never leaves the process. Only
//! AEAD-encrypted invitation blobs travel over the overlay.
//!
//! Wire format (one gossip message): `[TAG_REQUEST, random...]` asks holders of the topic
//! to re-send, `[TAG_BLOB, blob...]` carries an encrypted invitation.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use p2panda_core::{Body, Header, Operation, SigningKey, Topic, VerifyingKey};
use p2panda_net::addrs::NodeInfo;
use p2panda_net::iroh_endpoint::IrohConfig;
use p2panda_net::sync::authoriser::{BlockListMode, SyncBlockList};
use p2panda_net::utils::from_verifying_key;
use p2panda_net::{AddressBook, Discovery, Endpoint, Gossip, LogSync};
use p2panda_store::operations::OperationStore;
use p2panda_store::topics::TopicStore;
use p2panda_store::{SqliteStoreBuilder, Transaction};
use p2panda_sync::protocols::TopicLogSyncEvent;
use p2panda_sync::FromSync;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use super::{BoundaryError, ConfidentialTopic};
use crate::pairing::PeerRole;
use crate::record::SessionEvent;
use crate::signaling::SetupMessage;
use crate::wire::DEFAULT_PUBLIC_RELAYS;

const TAG_REQUEST: u8 = 1;
const TAG_BLOB: u8 = 2;
const REQUEST_INTERVAL: Duration = Duration::from_millis(250);
const RELAY_TIMEOUT: Duration = Duration::from_secs(15);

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
/// The project runs no public bootstrap host, and pairing does not need one: the sharer
/// calls the helper by the identity that the code gives it ([`LiveRendezvousNode::lookup`]),
/// through the relays in `wire.rs`. Operators can still add their own ([`BOOTSTRAP_ENV`]).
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

/// The public relays from [`DEFAULT_PUBLIC_RELAYS`], for [`LiveNodeConfig::relays`].
pub fn default_relays() -> Vec<String> {
    DEFAULT_PUBLIC_RELAYS
        .iter()
        .map(|u| (*u).to_owned())
        .collect()
}

/// Configuration for [`LiveRendezvousNode::spawn`].
#[derive(Clone, Debug, Default)]
pub struct LiveNodeConfig {
    /// Local bind address (`None` binds all interfaces on random ports).
    pub bind_v4: Option<std::net::Ipv4Addr>,
    /// Fixed UDP port for IPv4 and IPv6 (`None` picks random ports). Starting fails if
    /// the IPv4 port is taken.
    pub port: Option<u16>,
    pub bootstrap: Vec<BootstrapPeer>,
    /// iroh relay URLs. Without one, a node behind a router cannot be reached, so two
    /// computers on different networks never join the same overlay. Empty means direct
    /// connections only (tests, one network). See [`default_relays`].
    pub relays: Vec<String>,
}

struct Holder {
    task: JoinHandle<()>,
}

/// A running p2panda-net node used as a confidential rendezvous.
pub struct LiveRendezvousNode {
    node_id: VerifyingKey,
    signing_key: SigningKey,
    address_book: AddressBook,
    endpoint: Endpoint,
    relays: Vec<iroh::RelayUrl>,
    _discovery: Discovery,
    gossip: Gossip,
    holders: Mutex<HashMap<[u8; 32], Holder>>,
}

impl LiveRendezvousNode {
    /// Start a node with a fresh key, so its node id is new each time.
    pub async fn spawn(config: LiveNodeConfig) -> Result<Arc<Self>, BoundaryError> {
        Self::spawn_inner(config, SigningKey::generate()).await
    }

    /// Start a node with a stable identity. Only bootstrap nodes need this; the app
    /// uses [`Self::spawn`] so that it cannot be recognised from one pairing to the next.
    pub async fn spawn_with_key(
        config: LiveNodeConfig,
        secret: &[u8; 32],
    ) -> Result<Arc<Self>, BoundaryError> {
        Self::spawn_inner(config, SigningKey::from_bytes(secret)).await
    }

    /// Start the node that holds the invitation for `topic`. Its identity follows from the
    /// topic, so whoever knows the code can call it directly ([`Self::lookup`]). Nobody else
    /// can: the topic takes an Argon2id run per guess, and only a hash of it leaves the process.
    ///
    /// With relays configured this returns once one of them is connected, so that a code is
    /// not given out before it can work.
    pub async fn spawn_for_topic(
        config: LiveNodeConfig,
        topic: &[u8; 32],
    ) -> Result<Arc<Self>, BoundaryError> {
        Self::spawn_for_topic_within(config, topic, RELAY_TIMEOUT).await
    }

    async fn spawn_for_topic_within(
        config: LiveNodeConfig,
        topic: &[u8; 32],
        relay_timeout: Duration,
    ) -> Result<Arc<Self>, BoundaryError> {
        let node = Self::spawn_inner(config, holder_key(topic)).await?;
        if !node.relays.is_empty() {
            let endpoint = node.endpoint.endpoint().await.map_err(net_err)?;
            tokio::time::timeout(relay_timeout, endpoint.online())
                .await
                .map_err(|_| BoundaryError::NoRelay)?;
        }
        Ok(node)
    }

    async fn spawn_inner(
        config: LiveNodeConfig,
        signing_key: SigningKey,
    ) -> Result<Arc<Self>, BoundaryError> {
        let node_id = signing_key.verifying_key();
        let log_key = signing_key.clone();
        let relays = config
            .relays
            .iter()
            .map(|raw| {
                raw.parse::<iroh::RelayUrl>()
                    .map_err(|e| BoundaryError::InvalidRelay(format!("{raw}: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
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
        for url in &relays {
            builder = builder.relay_url(url.clone());
        }
        let mut net = IrohConfig::default();
        if let Some(ip) = config.bind_v4 {
            net.bind_ip_v4 = ip;
        }
        if let Some(port) = config.port {
            // p2panda-net only logs a bind failure, so find out here.
            std::net::UdpSocket::bind((net.bind_ip_v4, port))
                .map_err(|_| BoundaryError::PortUnavailable(port))?;
            net.bind_port_v4 = port;
            net.bind_port_v6 = port;
        }
        let endpoint = builder.config(net).spawn().await.map_err(net_err)?;
        if let Some(port) = config.port {
            let bound = endpoint.endpoint().await.map_err(net_err)?.bound_sockets();
            if !bound.iter().any(|a| a.is_ipv4() && a.port() == port) {
                return Err(BoundaryError::PortUnavailable(port));
            }
        }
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
            signing_key: log_key,
            address_book,
            endpoint,
            relays,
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

    /// Replicate the signed session record with the remote group member over
    /// `p2panda-sync` (log sync on `p2panda-net`), returning the remote's events
    /// ordered by `seq`.
    ///
    /// Both members call this concurrently. The sync topic is derived from the
    /// pairing `topic` and `session_id` under its own domain (distinct from the
    /// rendezvous and signaling overlays), and sessions are accepted only with
    /// `remote_identity` (the remote node id from the verified session proof);
    /// any other peer is rejected. Returns `SyncTimeout` if no sync with the
    /// member finishes within `timeout`. Events are *not* trusted: callers must
    /// run `verify_event_chain` (the daemon does, via `AuditStore::sync_peer_events`).
    pub async fn sync_session_record(
        &self,
        topic: [u8; 32],
        session_id: &str,
        local_events: &[SessionEvent],
        remote_identity: &[u8; 32],
        timeout: Duration,
    ) -> Result<Vec<SessionEvent>, BoundaryError> {
        let remote =
            VerifyingKey::from_bytes(remote_identity).map_err(|_| BoundaryError::InvalidKey)?;
        let sync_topic = record_sync_topic(&topic, session_id);
        let store = SqliteStoreBuilder::memory()
            .build()
            .await
            .map_err(|e| BoundaryError::Store(e.to_string()))?;

        // One p2panda operation per event, chained by backlink, in log 0.
        let log_id: u64 = 0;
        let mut backlink = None;
        for (seq, ev) in local_events.iter().enumerate() {
            let mut bytes = Vec::new();
            ciborium::into_writer(ev, &mut bytes).map_err(net_err)?;
            let body = Body::from_bytes(&bytes);
            let header = Header::builder()
                .seq_num(seq as u32)
                .backlink(backlink)
                .body(&body)
                .build(&self.signing_key, ());
            let op = Operation::from_parts(header, Some(body));
            backlink = Some(op.hash);
            let permit = store.begin().await.map_err(net_err)?;
            OperationStore::insert_operation_tx(&store, &op.hash, &op, &log_id)
                .await
                .map_err(net_err)?;
            store.commit(permit).await.map_err(net_err)?;
        }
        let permit = store.begin().await.map_err(net_err)?;
        TopicStore::associate_tx(&store, &sync_topic, &self.node_id, &log_id)
            .await
            .map_err(net_err)?;
        store.commit(permit).await.map_err(net_err)?;

        let allow = SyncBlockList::with_mode(BlockListMode::Restrictive);
        allow.allow(remote).await;
        let log_sync: LogSync<_, u64, ()> =
            LogSync::builder(store, self.endpoint.clone(), self.gossip.clone())
                .hooks(allow)
                .spawn()
                .await
                .map_err(net_err)?;
        // Live mode, although nothing is sent live: only then does closing the stream send
        // a last message and wait for the remote to have read up to it. Otherwise each side
        // hangs up as soon as it is finished itself, which can cut off the end of its log.
        let handle = log_sync.stream(sync_topic, true).await.map_err(net_err)?;
        let mut sub = handle.subscribe().await.map_err(net_err)?;

        let mut received: Vec<SessionEvent> = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        let outcome = loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break Err(BoundaryError::SyncTimeout),
                m = sub.next() => match m {
                    Some(Ok(FromSync { remote: from, event, .. })) if from == remote => match event {
                        TopicLogSyncEvent::OperationReceived { operation, .. }
                            if operation.header.verifying_key == remote =>
                        {
                            if let Some(body) = &operation.body {
                                let ev = ciborium::from_reader::<SessionEvent, _>(body.to_bytes().as_slice())
                                    .map_err(net_err)?;
                                received.push(ev);
                            }
                        }
                        TopicLogSyncEvent::SyncFinished { .. } => break Ok(()),
                        _ => {}
                    },
                    Some(_) => {}
                    None => break Err(BoundaryError::SyncTimeout),
                },
            }
        };
        let _ = handle.close().await;
        outcome?;
        received.sort_by_key(|e| e.seq);
        received.dedup_by_key(|e| e.seq);
        Ok(received)
    }

    /// Make the holder of `topic` known here, so that gossip calls it right away. Finding it
    /// through discovery instead means trying the nodes a bootstrap peer knows, one by one.
    async fn add_holder(&self, topic: &[u8; 32]) -> Result<(), BoundaryError> {
        let id = holder_key(topic).verifying_key();
        if id == self.node_id {
            return Ok(());
        }
        let info = if self.relays.is_empty() {
            // An address without content would count as newer than what a bootstrap peer says.
            NodeInfo::new(id)
        } else {
            // It is connected to one of the relays that both sides use. Iroh tries them all.
            let addr = iroh::EndpointAddr::new(from_verifying_key(id));
            NodeInfo::from(
                self.relays
                    .iter()
                    .fold(addr, |addr, url| addr.with_relay_url(url.clone())),
            )
        };
        // Marked as a bootstrap peer so that one failed attempt does not write it off.
        self.address_book
            .insert_node_info(info.bootstrap())
            .await
            .map_err(net_err)?;
        self.address_book
            .add_topic(id, overlay_topic(topic))
            .await
            .map_err(net_err)
    }

    /// Ask the holder of `topic`, and anyone else on its overlay, for a blob that `wanted`
    /// accepts, until `timeout`. Others are ignored: anyone on the overlay can send one.
    pub async fn lookup(
        &self,
        topic: [u8; 32],
        timeout: Duration,
        wanted: impl Fn(&[u8]) -> bool,
    ) -> Result<Option<Vec<u8>>, BoundaryError> {
        self.add_holder(&topic).await?;
        let handle = self
            .gossip
            .stream(overlay_topic(&topic))
            .await
            .map_err(net_err)?;
        let mut rx = handle.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        let mut tick = tokio::time::interval(REQUEST_INTERVAL);
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return Ok(None),
                _ = tick.tick() => {
                    // Gossip drops a message with the content of an earlier one, whoever
                    // sent that, so each request is unique.
                    let mut request = [TAG_REQUEST; 17];
                    OsRng.fill_bytes(&mut request[1..]);
                    let _ = handle.publish(request.to_vec()).await;
                }
                m = rx.next() => match m {
                    Some(Ok(m)) if m.first() == Some(&TAG_BLOB) && wanted(&m[1..]) => {
                        return Ok(Some(m[1..].to_vec()));
                    }
                    Some(_) => {}
                    None => return Ok(None),
                },
            }
        }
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

fn record_sync_topic(topic: &[u8; 32], session_id: &str) -> Topic {
    let mut h = blake3::Hasher::new_derive_key("tuna-remote/v1/session-record-sync");
    h.update(topic);
    h.update(session_id.as_bytes());
    Topic::from(*h.finalize().as_bytes())
}

/// The key of the node that holds the invitation for `topic`.
fn holder_key(topic: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&blake3::derive_key(
        "tuna-remote/v1/rendezvous-holder-key",
        topic,
    ))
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
            ..LiveNodeConfig::default()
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
        let got = b
            .lookup(topic, Duration::from_secs(20), |_| true)
            .await
            .unwrap();
        assert_eq!(got, Some(b"sealed".to_vec()));

        // Anyone on the overlay can answer, and the holder answers everyone who asks.
        b.publish(topic, b"junk".to_vec()).await.unwrap();
        let got = c
            .lookup(topic, Duration::from_secs(20), |blob| blob == b"sealed")
            .await
            .unwrap();
        assert_eq!(got, Some(b"sealed".to_vec()));

        a.revoke(&topic).await;
        let none = b
            .lookup([9u8; 32], Duration::from_millis(600), |_| true)
            .await
            .unwrap();
        assert_eq!(none, None);
    }

    #[tokio::test]
    async fn setup_messages_flow_over_live_gossip_before_group_opens() {
        use crate::pairing::{compute_session_proof, verify_session_proof};
        let cfg = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..LiveNodeConfig::default()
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

    fn session_log(sid: &str, n: usize) -> Vec<SessionEvent> {
        use crate::record::{SessionEventPayload, SessionIdentityKey, SessionLogBuilder};
        let mut b = SessionLogBuilder::new(sid.into(), SessionIdentityKey::generate());
        (0..n)
            .map(|i| {
                b.append(
                    i as u64,
                    SessionEventPayload::ConsentViewRequested {
                        session_id: sid.into(),
                    },
                )
                .unwrap()
            })
            .collect()
    }

    #[tokio::test]
    async fn session_record_syncs_over_p2panda_sync_and_rejects_outsiders() {
        use crate::record::verify_event_chain;
        let cfg = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..LiveNodeConfig::default()
        };
        let a = LiveRendezvousNode::spawn(cfg.clone()).await.unwrap();
        let peer = BootstrapPeer {
            node_id: a.node_id(),
            addr: a.bound_addrs().await.unwrap()[0],
        };
        let cfg2 = LiveNodeConfig {
            bootstrap: vec![peer],
            ..cfg
        };
        let b = LiveRendezvousNode::spawn(cfg2.clone()).await.unwrap();
        let topic = [5u8; 32];
        let sid = "sess-1";
        let a_log = session_log(sid, 3);
        let b_log = session_log(sid, 2);
        let t = Duration::from_secs(30);
        let (a_id, b_id) = (a.node_id(), b.node_id());

        let (a_got, b_got) = tokio::join!(
            a.sync_session_record(topic, sid, &a_log, &b_id, t),
            b.sync_session_record(topic, sid, &b_log, &a_id, t),
        );
        let (a_got, b_got) = (a_got.unwrap(), b_got.unwrap());
        assert_eq!(a_got, b_log);
        assert_eq!(b_got, a_log);
        verify_event_chain(sid, &a_got).unwrap();

        // A tampered peer log still travels, but verification rejects it.
        let mut tampered = a_log.clone();
        tampered[1].ts += 1;
        let (_, got) = tokio::join!(
            a.sync_session_record(topic, "sess-2", &tampered, &b_id, t),
            b.sync_session_record(topic, "sess-2", &b_log, &a_id, t),
        );
        let got = got.unwrap();
        assert_eq!(got, tampered);
        assert!(verify_event_chain(sid, &got).is_err());

        // A non-member `c` cannot sync with `a`, which only accepts `b`.
        let c = LiveRendezvousNode::spawn(cfg2).await.unwrap();
        let short = Duration::from_secs(6);
        let (a_res, c_res) = tokio::join!(
            a.sync_session_record(topic, "sess-3", &a_log, &b_id, short),
            c.sync_session_record(topic, "sess-3", &a_log, &a_id, short),
        );
        assert!(matches!(a_res, Err(BoundaryError::SyncTimeout)));
        assert!(matches!(c_res, Err(BoundaryError::SyncTimeout)));
    }

    /// `sync_session_record` must not hang up when it has everything itself but the peer
    /// is still reading (issue #73). The peer is driven by hand: it opens the only
    /// session and pauses after its last message, so the other side finishes first.
    #[tokio::test]
    async fn the_side_that_finishes_first_waits_for_a_slow_reader() {
        use futures_util::SinkExt;
        use p2panda_net::codec::{into_codec_sink, into_codec_stream};
        use p2panda_sync::protocols::{
            LogSyncMessage, TopicHandshakeInitiator, TopicHandshakeMessage, TopicLogSyncMessage,
        };
        use p2panda_sync::traits::Protocol;
        type Msg = TopicLogSyncMessage<u64>;

        let cfg = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..LiveNodeConfig::default()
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
        let (topic, sid) = ([6u8; 32], "sess-slow");
        let log = session_log(sid, 3);
        let b_id = b.node_id();

        let slow_reader = async {
            // `a` refuses sessions until its stream is open, so try again until then.
            let (connection, mut tx, mut rx) = loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let Ok(connection) = b.endpoint.connect(a.node_id, b"p2panda/log_sync/v1").await
                else {
                    continue;
                };
                let Ok((tx, rx)) = connection.open_bi().await else {
                    continue;
                };
                let mut tx = into_codec_sink::<TopicHandshakeMessage<Topic>, _>(tx);
                let mut rx = into_codec_stream::<TopicHandshakeMessage<Topic>, _>(rx);
                let (events, _events_rx) = tokio::sync::mpsc::channel(8);
                let handshake =
                    TopicHandshakeInitiator::new(record_sync_topic(&topic, sid), events);
                if handshake.run(&mut tx, &mut rx).await.is_err() {
                    continue;
                }
                let Ok((tx, rx)) = connection.open_bi().await else {
                    continue;
                };
                let mut tx = into_codec_sink::<Msg, _>(tx);
                let mut rx = into_codec_stream::<Msg, _>(rx);
                let have = Msg::Sync(LogSyncMessage::Have(Default::default()));
                if tx.send(have).await.is_err() {
                    continue;
                }
                if let Some(Ok(Msg::Sync(LogSyncMessage::Have(_)))) = rx.next().await {
                    break (connection, tx, rx);
                }
            };
            // Nothing to send, so `a` is finished once it has written its own log.
            tx.send(Msg::Sync(LogSyncMessage::Done)).await.unwrap();
            // Hanging up now would discard whatever has not been transmitted yet.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(connection.close_reason(), None, "hung up on the reader");

            let mut operations = 0;
            loop {
                match rx.next().await.expect("stream ended before Done") {
                    Ok(Msg::Sync(LogSyncMessage::Operation(_))) => operations += 1,
                    Ok(Msg::Sync(LogSyncMessage::Done)) => break,
                    Ok(_) => {}
                    Err(e) => panic!("lost the log after {operations} events: {e:?}"),
                }
            }
            let _ = tx.send(Msg::Close).await;
            operations
        };
        let (a_got, operations) = tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(
                a.sync_session_record(topic, sid, &log, &b_id, Duration::from_secs(20)),
                slow_reader,
            )
        })
        .await
        .unwrap();
        assert_eq!(operations, log.len());
        assert!(a_got.unwrap().is_empty());
    }

    #[tokio::test]
    async fn bad_relay_url_is_refused_and_default_relays_parse() {
        let res = LiveRendezvousNode::spawn(LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            relays: vec!["not a url".into()],
            ..LiveNodeConfig::default()
        })
        .await;
        assert!(matches!(res, Err(BoundaryError::InvalidRelay(_))));

        let relays = default_relays();
        assert_eq!(relays.len(), DEFAULT_PUBLIC_RELAYS.len());
        for url in relays {
            url.parse::<iroh::RelayUrl>().unwrap();
        }
    }

    /// The bootstrap node is the only peer both sides know, and it never joins the
    /// pairing topic itself.
    #[tokio::test]
    async fn two_nodes_meet_through_a_bootstrap_node_with_a_stable_id() {
        let cfg = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..LiveNodeConfig::default()
        };
        let secret = [0x42; 32];
        let first = LiveRendezvousNode::spawn_with_key(cfg.clone(), &secret)
            .await
            .unwrap();
        let hub = LiveRendezvousNode::spawn_with_key(cfg.clone(), &secret)
            .await
            .unwrap();
        assert_eq!(first.node_id(), hub.node_id());
        drop(first);

        let with_hub = LiveNodeConfig {
            bootstrap: vec![BootstrapPeer {
                node_id: hub.node_id(),
                addr: hub.bound_addrs().await.unwrap()[0],
            }],
            ..cfg
        };
        let a = LiveRendezvousNode::spawn(with_hub.clone()).await.unwrap();
        let b = LiveRendezvousNode::spawn(with_hub).await.unwrap();
        let topic = [8u8; 32];
        a.publish(topic, b"sealed".to_vec()).await.unwrap();
        let got = b
            .lookup(topic, Duration::from_secs(30), |_| true)
            .await
            .unwrap();
        assert_eq!(got, Some(b"sealed".to_vec()));
    }

    #[tokio::test]
    async fn a_taken_port_is_an_error_not_a_random_port() {
        let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let res = LiveRendezvousNode::spawn(LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            port: Some(port),
            ..LiveNodeConfig::default()
        })
        .await;
        assert!(matches!(res, Err(BoundaryError::PortUnavailable(p)) if p == port));
    }

    #[tokio::test]
    async fn no_code_is_held_without_a_relay_to_reach_it_through() {
        let config = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            relays: vec!["http://127.0.0.1:1".into()],
            ..LiveNodeConfig::default()
        };
        let node =
            LiveRendezvousNode::spawn_for_topic_within(config, &[7; 32], REQUEST_INTERVAL).await;
        assert!(matches!(node, Err(BoundaryError::NoRelay)));
    }

    /// What the network sees of a topic must not be enough to take over its holder's identity.
    #[test]
    fn holder_identity_needs_the_topic_itself() {
        let topic = [7u8; 32];
        assert_eq!(
            holder_key(&topic).as_bytes(),
            holder_key(&topic).as_bytes(),
            "both sides must get the same identity"
        );
        assert_ne!(holder_key(&topic).as_bytes(), &topic);
        for seen in [overlay_topic(&topic), signaling_topic(&topic)] {
            assert_ne!(
                holder_key(&topic).as_bytes(),
                holder_key(seen.as_bytes()).as_bytes()
            );
        }
        assert_ne!(
            holder_key(&topic).as_bytes(),
            holder_key(&[8u8; 32]).as_bytes()
        );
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
