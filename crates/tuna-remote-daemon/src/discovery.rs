//! Confidential discovery and signaling (`docs/protocol-sketch.md` §1, issue #3).
//!
//! Peers match topics via salted PSI exchange (`tuna_remote_protocol::p2panda_boundary`)
//! without revealing raw topics to the rendezvous or non-matching peers. All failure
//! modes (missing blob, expired code, undecryptable blob, attempt cap) collapse to the
//! single user-facing outcome `"that code did not work"`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use tuna_remote_protocol::p2panda_boundary::live::{LiveNodeConfig, LiveRendezvousNode};
use tuna_remote_protocol::p2panda_boundary::{psi_salt_topic, ConfidentialTopic};
use tuna_remote_protocol::{
    decrypt_invitation, derive_pairing_keys, encrypt_invitation, pairing_epoch, pairing_epochs_at,
    Argon2Params, AttemptLimiter, InvitationPayload, PairingCode, PairingError, PairingKeys,
    UsedInvitationTracker, USER_FACING_CODE_ERROR,
};

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("{USER_FACING_CODE_ERROR}")]
    CodeDidNotWork,

    #[error("rendezvous node failed to start: {0}")]
    NodeFailed(String),

    #[error("failed to publish invitation: {0}")]
    PublishFailed(String),
}

/// Abstract confidential rendezvous backend supporting PSI salted lookup.
///
/// In tests and local harnesses, `InMemoryRendezvous` simulates an untrusted
/// rendezvous node that only observes salted topic hashes, never raw topics
/// or plaintext invitations.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Tells whether a blob is an invitation for the code that is looked up. The rendezvous is
/// open to everybody, so a blob that fails this is skipped and the search goes on.
pub type BlobFilter = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

pub trait RendezvousBackend: Send + Sync {
    fn publish_blob<'a>(
        &'a self,
        topic: [u8; 32],
        encrypted_blob: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), DiscoveryError>>;

    fn psi_lookup<'a>(
        &'a self,
        querier_topics: HashSet<[u8; 32]>,
        wanted: BlobFilter,
    ) -> BoxFuture<'a, Result<Vec<Vec<u8>>, DiscoveryError>>;

    fn revoke_topic<'a>(&'a self, topic: [u8; 32]) -> BoxFuture<'a, ()>;
}

/// In-memory confidential PSI rendezvous for CI & local integration tests.
///
/// Stores `(topic, encrypted_blob)` internally to simulate the publishing peer's
/// local topic set during PSI handshake: only salted PSI tokens cross the lookup
/// boundary.
#[derive(Default, Clone)]
pub struct InMemoryRendezvous {
    published: Arc<RwLock<HashMap<[u8; 32], Vec<u8>>>>,
    peer_ip_attempts: Arc<RwLock<HashMap<String, u32>>>,
}

impl InMemoryRendezvous {
    pub fn new() -> Self {
        Self::default()
    }

    /// Optional rendezvous peer-IP rate limit check (Q1).
    pub async fn check_peer_rate_limit(&self, peer_label: &str, max_per_window: u32) -> bool {
        let mut map = self.peer_ip_attempts.write().await;
        let count = map.entry(peer_label.to_owned()).or_insert(0);
        if *count >= max_per_window {
            return false;
        }
        *count += 1;
        true
    }
}

impl RendezvousBackend for InMemoryRendezvous {
    fn publish_blob<'a>(
        &'a self,
        topic: [u8; 32],
        encrypted_blob: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), DiscoveryError>> + Send + 'a>>
    {
        Box::pin(async move {
            let mut guard = self.published.write().await;
            guard.insert(topic, encrypted_blob);
            Ok(())
        })
    }

    fn psi_lookup<'a>(
        &'a self,
        querier_topics: HashSet<[u8; 32]>,
        wanted: BlobFilter,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<Vec<u8>>, DiscoveryError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let mut salt_alice = [0u8; 32];
            let mut salt_bob = [0u8; 32];
            OsRng.fill_bytes(&mut salt_alice);
            OsRng.fill_bytes(&mut salt_bob);

            let guard = self.published.read().await;
            let peer_salted: HashSet<[u8; 32]> = guard
                .keys()
                .map(|t| psi_salt_topic(t, &salt_alice, &salt_bob))
                .collect();

            // Confidential PSI intersection: only topics present on both sides match.
            let mut results = Vec::new();
            for q in querier_topics {
                let ct = ConfidentialTopic::from_bytes(q);
                let salted = psi_salt_topic(ct.as_bytes(), &salt_alice, &salt_bob);
                if peer_salted.contains(&salted) {
                    if let Some(blob) = guard.get(ct.as_bytes()).filter(|b| wanted(b)) {
                        results.push(blob.clone());
                    }
                }
            }
            Ok(results)
        })
    }

    fn revoke_topic<'a>(
        &'a self,
        topic: [u8; 32],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.published.write().await.remove(&topic);
        })
    }
}

/// Live rendezvous over `p2panda-net` (address book, discovery, gossip), reached only
/// through `tuna_remote_protocol::p2panda_boundary::live`.
///
/// The pairing topic is hashed into a gossip overlay id; only AEAD-encrypted invitation
/// blobs cross the network. See `docs/security-model.md` (Q1) for the rendezvous
/// peer-IP rate-limiting behaviour.
pub struct P2pandaNetRendezvous {
    /// `None` when the node was given to [`Self::new`], which then runs all the time.
    config: Option<LiveNodeConfig>,
    running: Mutex<Weak<LiveRendezvousNode>>,
    /// Keeps a given node alive.
    _given: Option<Arc<LiveRendezvousNode>>,
    /// The node that holds each published topic.
    published: Mutex<HashMap<[u8; 32], Arc<LiveRendezvousNode>>>,
    lookup_timeout: Duration,
}

impl P2pandaNetRendezvous {
    /// Use a node that is running already.
    pub fn new(node: Arc<LiveRendezvousNode>, lookup_timeout: Duration) -> Self {
        Self {
            config: None,
            running: Mutex::new(Arc::downgrade(&node)),
            _given: Some(node),
            published: Mutex::default(),
            lookup_timeout,
        }
    }

    /// Run a node only while a code is published or looked up. Until then nothing is sent
    /// to a relay or bootstrap peer. Each start uses a new node id.
    pub fn on_demand(config: LiveNodeConfig, lookup_timeout: Duration) -> Self {
        Self {
            config: Some(config),
            running: Mutex::default(),
            _given: None,
            published: Mutex::default(),
            lookup_timeout,
        }
    }

    /// The running node, or a new one. It stops when the last `Arc` is dropped.
    async fn node(&self) -> Result<Arc<LiveRendezvousNode>, DiscoveryError> {
        let mut running = self.running.lock().await;
        if let Some(node) = running.upgrade() {
            return Ok(node);
        }
        let config = self.config.clone().unwrap_or_default();
        let node = LiveRendezvousNode::spawn(config)
            .await
            .map_err(|e| DiscoveryError::NodeFailed(e.to_string()))?;
        *running = Arc::downgrade(&node);
        Ok(node)
    }
}

impl RendezvousBackend for P2pandaNetRendezvous {
    fn publish_blob<'a>(
        &'a self,
        topic: [u8; 32],
        encrypted_blob: Vec<u8>,
    ) -> BoxFuture<'a, Result<(), DiscoveryError>> {
        Box::pin(async move {
            // The sharer calls this node by the identity that the topic gives it, so it needs
            // one of its own.
            let node = match &self.config {
                Some(config) => LiveRendezvousNode::spawn_for_topic(config.clone(), &topic)
                    .await
                    .map_err(|e| DiscoveryError::NodeFailed(e.to_string()))?,
                None => self.node().await?,
            };
            node.publish(topic, encrypted_blob)
                .await
                .map_err(|e| DiscoveryError::PublishFailed(e.to_string()))?;
            self.published.lock().await.insert(topic, node);
            Ok(())
        })
    }

    fn psi_lookup<'a>(
        &'a self,
        querier_topics: HashSet<[u8; 32]>,
        wanted: BlobFilter,
    ) -> BoxFuture<'a, Result<Vec<Vec<u8>>, DiscoveryError>> {
        Box::pin(async move {
            let node = self
                .node()
                .await
                .inspect_err(|e| tracing::warn!("cannot look up a code: {e}"))?;
            // All topics at once, until one has an answer: at most one of them exists, and
            // the others only end by timeout.
            let mut lookups = tokio::task::JoinSet::new();
            for topic in querier_topics {
                let (node, timeout, wanted) = (node.clone(), self.lookup_timeout, wanted.clone());
                lookups.spawn(async move { node.lookup(topic, timeout, |b| wanted(b)).await });
            }
            while let Some(found) = lookups.join_next().await {
                // Network errors collapse into "no match" (uniform user-facing error).
                if let Ok(Ok(Some(blob))) = found {
                    return Ok(vec![blob]);
                }
            }
            Ok(Vec::new())
        })
    }

    fn revoke_topic<'a>(&'a self, topic: [u8; 32]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let node = self.published.lock().await.remove(&topic);
            if let Some(node) = node {
                node.revoke(&topic).await;
            }
        })
    }
}

/// Helper + Sharer confidential discovery client enforcing attempt caps, single-use
/// tracking, and uniform error collapsing (`"that code did not work"`).
pub struct DiscoveryService<B: RendezvousBackend> {
    backend: Arc<B>,
    kdf_params: Argon2Params,
    attempt_limiter: AttemptLimiter,
    replay_guard: UsedInvitationTracker,
    /// Topic and session ID of invitations that were tried and led to no session.
    failed: HashSet<([u8; 32], String)>,
}

impl<B: RendezvousBackend> DiscoveryService<B> {
    pub fn new(backend: Arc<B>, kdf_params: Argon2Params) -> Self {
        Self {
            backend,
            kdf_params,
            attempt_limiter: AttemptLimiter::new(),
            replay_guard: UsedInvitationTracker::new(),
            failed: HashSet::new(),
        }
    }

    /// Helper side: derive keys from generated code, encrypt invitation, publish under topic.
    pub async fn publish_invitation(
        &self,
        code: &PairingCode,
        invitation: &InvitationPayload,
    ) -> Result<PairingKeys, DiscoveryError> {
        let epoch = pairing_epoch(invitation.issued_at);
        let keys = derive_pairing_keys(code, epoch, self.kdf_params)
            .map_err(|e| DiscoveryError::PublishFailed(e.to_string()))?;
        let blob = encrypt_invitation(&keys, invitation)
            .map_err(|e| DiscoveryError::PublishFailed(e.to_string()))?;
        self.backend.publish_blob(keys.topic, blob).await?;
        Ok(keys)
    }

    /// The keys that a valid `raw_code` can have at `now_ms`: one set per possible hour of issue.
    fn candidate_keys(&self, raw_code: &str, now_ms: u64) -> Option<Vec<PairingKeys>> {
        let code = PairingCode::parse(raw_code).ok()?;
        pairing_epochs_at(now_ms)
            .into_iter()
            .map(|epoch| derive_pairing_keys(&code, epoch, self.kdf_params).ok())
            .collect()
    }

    fn record_failure(&mut self, candidates: &[PairingKeys]) {
        for keys in candidates {
            self.attempt_limiter.record_failure(&keys.topic);
        }
    }

    /// Sharer side: parse code, perform PSI discovery, decrypt invitation, enforce TTL & single-use.
    ///
    /// All failure modes (bad code, missing blob, timeout, wrong code, expired, replay, attempt cap)
    /// collapse into `DiscoveryError::CodeDidNotWork` (`"that code did not work"`).
    pub async fn resolve_code(
        &mut self,
        raw_code: &str,
        now_ms: u64,
    ) -> Result<(PairingKeys, InvitationPayload), DiscoveryError> {
        self.resolve(raw_code, now_ms, None).await
    }

    /// Like [`Self::resolve_code`] but with the network lookup bounded by `timeout`. A
    /// timeout is a failed attempt: it counts against the cap and yields the same uniform error.
    pub async fn resolve_code_with_timeout(
        &mut self,
        raw_code: &str,
        now_ms: u64,
        timeout: Duration,
    ) -> Result<(PairingKeys, InvitationPayload), DiscoveryError> {
        self.resolve(raw_code, now_ms, Some(timeout)).await
    }

    async fn resolve(
        &mut self,
        raw_code: &str,
        now_ms: u64,
        timeout: Option<Duration>,
    ) -> Result<(PairingKeys, InvitationPayload), DiscoveryError> {
        let candidates = self
            .candidate_keys(raw_code, now_ms)
            .ok_or(DiscoveryError::CodeDidNotWork)?;
        for keys in &candidates {
            if self.attempt_limiter.check_allowed(&keys.topic).is_err() {
                return Err(DiscoveryError::CodeDidNotWork);
            }
        }

        // Whoever could encrypt it knows the code, so an invitation that is expired or
        // malformed ends the search too.
        let wanted: BlobFilter = Arc::new({
            let candidates = candidates.clone();
            move |blob| {
                candidates.iter().any(|keys| {
                    decrypt_invitation(keys, blob, now_ms, None) != Err(PairingError::DecryptFailed)
                })
            }
        });
        let lookup = self
            .backend
            .psi_lookup(candidates.iter().map(|k| k.topic).collect(), wanted);
        let blobs = match timeout {
            Some(t) => tokio::time::timeout(t, lookup)
                .await
                .unwrap_or_else(|_| Ok(Vec::new())),
            None => lookup.await,
        }
        .unwrap_or_default();

        for blob in blobs {
            for keys in &candidates {
                if let Ok(inv) =
                    decrypt_invitation(keys, &blob, now_ms, Some(&mut self.replay_guard))
                {
                    return Ok((keys.clone(), inv));
                }
            }
        }

        self.record_failure(&candidates);
        Err(DiscoveryError::CodeDidNotWork)
    }

    /// Sharer side: the code was found, but no session came of it. The user may try the same
    /// code again, up to the attempt cap. A code that led to a session stays used up here,
    /// whether or not the helper's side withdrew it.
    pub fn connection_failed(&mut self, keys: &PairingKeys, invitation: &InvitationPayload) {
        self.replay_guard
            .release(&keys.topic, &invitation.session_id);
        self.attempt_limiter.record_failure(&keys.topic);
        self.failed
            .insert((keys.topic, invitation.session_id.clone()));
    }

    /// Whether this invitation was tried before, see [`Self::connection_failed`]. Only then
    /// may its session ID be in the log store already.
    pub fn is_retry(&self, keys: &PairingKeys, invitation: &InvitationPayload) -> bool {
        self.failed
            .contains(&(keys.topic, invitation.session_id.clone()))
    }

    pub async fn withdraw_invitation(&self, topic: [u8; 32]) {
        self.backend.revoke_topic(topic).await;
    }

    pub fn attempts_for_topic(&self, topic: &[u8; 32]) -> u32 {
        self.attempt_limiter.failure_count(topic)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tuna_remote_protocol::encode_session_id;
    use tuna_remote_protocol::p2panda_boundary::live::BootstrapPeer;

    fn topic_at(code: &PairingCode, now_ms: u64) -> [u8; 32] {
        derive_pairing_keys(code, pairing_epoch(now_ms), Argon2Params::TEST_FAST)
            .unwrap()
            .topic
    }

    #[tokio::test]
    async fn code_issued_just_before_the_hour_works_just_after_it() {
        let rendezvous = Arc::new(InMemoryRendezvous::new());
        let helper = DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST);
        let mut sharer = DiscoveryService::new(rendezvous, Argon2Params::TEST_FAST);
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let hour = 472_222 * tuna_remote_protocol::PAIRING_EPOCH_MS;
        let inv = InvitationPayload::new(
            encode_session_id(&[0x11; 16]),
            [0x22; 32],
            [0x33; 32],
            [0x44; 32],
            hour - 5_000,
        );
        helper.publish_invitation(&code, &inv).await.unwrap();
        let (_, got) = sharer
            .resolve_code("7K3Q-9F2M", hour + 60_000)
            .await
            .unwrap();
        assert_eq!(got.session_id, inv.session_id);
        // Still single-use.
        assert!(sharer
            .resolve_code("7K3Q-9F2M", hour + 61_000)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn p2panda_net_rendezvous_pairs_two_local_nodes() {
        let cfg = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..LiveNodeConfig::default()
        };
        let helper_node = LiveRendezvousNode::spawn(cfg.clone()).await.unwrap();
        let addr = helper_node.bound_addrs().await.unwrap()[0];
        let sharer_node = LiveRendezvousNode::spawn(LiveNodeConfig {
            bootstrap: vec![BootstrapPeer {
                node_id: helper_node.node_id(),
                addr,
            }],
            ..cfg
        })
        .await
        .unwrap();

        let t = Duration::from_secs(20);
        let helper = DiscoveryService::new(
            Arc::new(P2pandaNetRendezvous::new(helper_node, t)),
            Argon2Params::TEST_FAST,
        );
        let mut sharer = DiscoveryService::new(
            Arc::new(P2pandaNetRendezvous::new(sharer_node, t)),
            Argon2Params::TEST_FAST,
        );

        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let inv = InvitationPayload::new(
            encode_session_id(&[0x11; 16]),
            [0x22; 32],
            [0x33; 32],
            [0x44; 32],
            1_700_000_000_000,
        );
        helper.publish_invitation(&code, &inv).await.unwrap();

        let (_k, resolved) = sharer
            .resolve_code("7K3Q-9F2M", 1_700_000_002_000)
            .await
            .unwrap();
        assert_eq!(resolved.session_id, inv.session_id);
    }

    async fn local_relay() -> (iroh_relay::server::Server, String) {
        use iroh_relay::server::{RelayConfig, Server, ServerConfig};
        let mut config = ServerConfig::default();
        config.relay = Some(RelayConfig::new((std::net::Ipv4Addr::LOCALHOST, 0)));
        let server = Server::spawn(config).await.unwrap();
        let url = format!("http://{}", server.http_addr().unwrap());
        (server, url)
    }

    /// Publish on one node and look up from another, which know each other only by the code.
    async fn pair(config: LiveNodeConfig) -> Duration {
        let service = || {
            DiscoveryService::new(
                Arc::new(P2pandaNetRendezvous::on_demand(
                    config.clone(),
                    Duration::from_secs(20),
                )),
                Argon2Params::TEST_FAST,
            )
        };
        let (helper, mut sharer) = (service(), service());
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let inv = InvitationPayload::new(
            encode_session_id(&[0x11; 16]),
            [0x22; 32],
            [0x33; 32],
            [0x44; 32],
            1_700_000_000_000,
        );
        helper.publish_invitation(&code, &inv).await.unwrap();
        let started = std::time::Instant::now();
        let (_, found) = sharer
            .resolve_code("7K3Q-9F2M", 1_700_000_002_000)
            .await
            .unwrap();
        assert_eq!(found.session_id, inv.session_id);
        started.elapsed()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pairing_needs_only_a_relay_and_no_bootstrap_peer() {
        let (_relay, url) = local_relay().await;
        let took = pair(LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            relays: vec![url],
            ..LiveNodeConfig::default()
        })
        .await;
        eprintln!("paired after {took:?}");
    }

    /// A bootstrap peer remembers everyone who ever paired. The sharer must not have to go
    /// through them to find the helper.
    #[tokio::test(flavor = "multi_thread")]
    async fn pairing_works_when_the_bootstrap_peer_knows_many_gone_nodes() {
        let (_relay, url) = local_relay().await;
        let config = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            relays: vec![url],
            ..LiveNodeConfig::default()
        };
        let hub = LiveRendezvousNode::spawn(config.clone()).await.unwrap();
        let config = LiveNodeConfig {
            bootstrap: vec![BootstrapPeer {
                node_id: hub.node_id(),
                addr: hub.bound_addrs().await.unwrap()[0],
            }],
            ..config
        };
        let mut gone = Vec::new();
        for _ in 0..20 {
            gone.push(LiveRendezvousNode::spawn(config.clone()).await.unwrap());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        drop(gone);
        let took = pair(config).await;
        eprintln!("paired after {took:?}");
    }

    /// Manual two-machine check; see `docs/internet-pairing.md`.
    /// Role `TUNA_REMOTE_TEST_ROLE=share` publishes, anything else (default) resolves.
    #[tokio::test]
    #[ignore = "needs the internet and TUNA_REMOTE_TEST_TOPIC"]
    async fn internet_pairing() {
        let Ok(code_str) = std::env::var("TUNA_REMOTE_TEST_TOPIC") else {
            eprintln!("skipping: set TUNA_REMOTE_TEST_TOPIC (pairing code, e.g. 7K3Q-9F2M)");
            return;
        };
        let mut svc = DiscoveryService::new(
            Arc::new(P2pandaNetRendezvous::on_demand(
                LiveNodeConfig {
                    bootstrap: tuna_remote_protocol::p2panda_boundary::live::default_bootstrap()
                        .unwrap(),
                    relays: tuna_remote_protocol::p2panda_boundary::live::default_relays(),
                    ..LiveNodeConfig::default()
                },
                Duration::from_secs(60),
            )),
            Argon2Params::default(),
        );
        let code = PairingCode::parse(&code_str).unwrap();
        let inv = InvitationPayload::new(
            encode_session_id(&[0x11; 16]),
            [0x22; 32],
            [0x33; 32],
            [0x44; 32],
            1_700_000_000_000,
        );
        if std::env::var("TUNA_REMOTE_TEST_ROLE").as_deref() == Ok("share") {
            svc.publish_invitation(&code, &inv).await.unwrap();
            eprintln!("published; keeping node alive for 120s");
            tokio::time::sleep(Duration::from_secs(120)).await;
        } else {
            let (_k, got) = svc
                .resolve_code(&code_str, 1_700_000_002_000)
                .await
                .unwrap();
            assert_eq!(got.session_id, inv.session_id);
        }
    }

    #[tokio::test]
    async fn confidential_discovery_roundtrip_and_uniform_error_on_failures() {
        let rendezvous = Arc::new(InMemoryRendezvous::new());
        let mut helper = DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST);
        let mut sharer = DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST);

        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let inv = InvitationPayload::new(
            encode_session_id(&[0x11; 16]),
            [0x22; 32],
            [0x33; 32],
            [0x44; 32],
            1_700_000_000_000,
        );

        let keys = helper.publish_invitation(&code, &inv).await.unwrap();

        // Wrong code collapses to "that code did not work"
        let err = sharer
            .resolve_code("7K3Q-9F2N", 1_700_000_001_000)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), USER_FACING_CODE_ERROR);

        // Valid code resolves cleanly
        let (_k, resolved) = sharer
            .resolve_code("7k3q 9f2m", 1_700_000_002_000)
            .await
            .unwrap();
        assert_eq!(resolved.session_id, inv.session_id);

        // Reuse of same code fails with "that code did not work"
        let replay_err = sharer
            .resolve_code("7K3Q-9F2M", 1_700_000_003_000)
            .await
            .unwrap_err();
        assert_eq!(replay_err.to_string(), USER_FACING_CODE_ERROR);
        let _ = keys;
        let _ = &mut helper;
    }

    #[tokio::test]
    async fn expired_code_resolves_to_uniform_error_and_counts_as_failure() {
        let rendezvous = Arc::new(InMemoryRendezvous::new());
        let helper = DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST);
        let mut sharer = DiscoveryService::new(rendezvous, Argon2Params::TEST_FAST);
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let created = 1_700_000_000_000;
        let inv = InvitationPayload::new(
            encode_session_id(&[0x11; 16]),
            [0x22; 32],
            [0x33; 32],
            [0x44; 32],
            created,
        );
        let keys = helper.publish_invitation(&code, &inv).await.unwrap();

        // More than 10 minutes later the code no longer works.
        let err = sharer
            .resolve_code("7K3Q-9F2M", created + 10 * 60 * 1000 + 1)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), USER_FACING_CODE_ERROR);
        assert_eq!(sharer.attempts_for_topic(&keys.topic), 1);
    }

    #[tokio::test]
    async fn guessed_topic_with_undecryptable_blob_yields_uniform_error() {
        let rendezvous = Arc::new(InMemoryRendezvous::new());
        let mut sharer = DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST);
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let topic = topic_at(&code, 1_700_000_000_000);

        // An attacker who knows only the topic can publish bytes under it, but
        // cannot produce a blob that decrypts under the code-derived key.
        rendezvous
            .publish_blob(topic, vec![0xAB; 96])
            .await
            .unwrap();

        let err = sharer
            .resolve_code("7K3Q-9F2M", 1_700_000_000_000)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), USER_FACING_CODE_ERROR);
        assert_eq!(sharer.attempts_for_topic(&topic), 1);
    }

    #[tokio::test]
    async fn an_answer_from_somebody_else_does_not_end_the_search() {
        let config = LiveNodeConfig {
            bind_v4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..LiveNodeConfig::default()
        };
        let stranger = LiveRendezvousNode::spawn(config.clone()).await.unwrap();
        let config = LiveNodeConfig {
            bootstrap: vec![BootstrapPeer {
                node_id: stranger.node_id(),
                addr: stranger.bound_addrs().await.unwrap()[0],
            }],
            ..config
        };
        let t = Duration::from_secs(20);
        let service = |node| {
            DiscoveryService::new(
                Arc::new(P2pandaNetRendezvous::new(node, t)),
                Argon2Params::TEST_FAST,
            )
        };
        let helper = service(LiveRendezvousNode::spawn(config.clone()).await.unwrap());
        let mut sharer = service(LiveRendezvousNode::spawn(config).await.unwrap());
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let now = 1_700_000_000_000;
        stranger
            .publish(topic_at(&code, now), vec![0xAB; 96])
            .await
            .unwrap();
        // The sharer searches with only the stranger there, then the helper appears.
        let later = async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let inv = InvitationPayload::new(
                encode_session_id(&[0x11; 16]),
                [0x22; 32],
                [0x33; 32],
                [0x44; 32],
                now,
            );
            helper.publish_invitation(&code, &inv).await.unwrap();
            inv
        };
        let (found, inv) = tokio::join!(sharer.resolve_code("7K3Q-9F2M", now), later);
        assert_eq!(found.unwrap().1.session_id, inv.session_id);
    }

    #[tokio::test]
    async fn discovery_attempt_cap_locks_after_five_failures() {
        let rendezvous = Arc::new(InMemoryRendezvous::new());
        let mut sharer = DiscoveryService::new(rendezvous, Argon2Params::TEST_FAST);
        let code = PairingCode::parse("2222-3333").unwrap();
        let topic = topic_at(&code, 1_700_000_000_000);

        for _ in 0..5 {
            let err = sharer
                .resolve_code("2222-3333", 1_700_000_000_000)
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), USER_FACING_CODE_ERROR);
        }
        assert_eq!(sharer.attempts_for_topic(&topic), 5);

        // Even if published later, 6th attempt is rejected by cap
        let err = sharer
            .resolve_code("2222-3333", 1_700_000_000_000)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), USER_FACING_CODE_ERROR);
    }

    /// Backend that never answers, to exercise the timeout path.
    struct HangingBackend;
    impl RendezvousBackend for HangingBackend {
        fn publish_blob<'a>(
            &'a self,
            _: [u8; 32],
            _: Vec<u8>,
        ) -> BoxFuture<'a, Result<(), DiscoveryError>> {
            Box::pin(async { Ok(()) })
        }
        fn psi_lookup<'a>(
            &'a self,
            _: HashSet<[u8; 32]>,
            _: BlobFilter,
        ) -> BoxFuture<'a, Result<Vec<Vec<u8>>, DiscoveryError>> {
            Box::pin(std::future::pending())
        }
        fn revoke_topic<'a>(&'a self, _: [u8; 32]) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn discovery_timeout_is_uniform_error_counts_attempt_and_does_not_hang() {
        let mut sharer = DiscoveryService::new(Arc::new(HangingBackend), Argon2Params::TEST_FAST);
        let topic = topic_at(&PairingCode::parse("7K3Q-9F2M").unwrap(), 1_700_000_000_000);
        let err = sharer
            .resolve_code_with_timeout("7K3Q-9F2M", 1_700_000_000_000, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), USER_FACING_CODE_ERROR);
        assert_eq!(sharer.attempts_for_topic(&topic), 1);
    }

    #[tokio::test]
    async fn missing_blob_with_timeout_wrapper_counts_attempt() {
        let mut sharer =
            DiscoveryService::new(Arc::new(InMemoryRendezvous::new()), Argon2Params::TEST_FAST);
        let topic = topic_at(&PairingCode::parse("7K3Q-9F2M").unwrap(), 1_700_000_000_000);
        let err = sharer
            .resolve_code_with_timeout("7K3Q-9F2M", 1_700_000_000_000, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), USER_FACING_CODE_ERROR);
        assert_eq!(sharer.attempts_for_topic(&topic), 1);
    }
}
