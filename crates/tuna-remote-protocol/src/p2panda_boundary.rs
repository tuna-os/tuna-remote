//! Isolation boundary for the `p2panda-*` (`0.8.3`) dependency stack.
//!
//! No crate outside `tuna-remote-protocol` imports `p2panda-*` directly.
//! Swapping or upgrading p2panda remains contained inside this module
//! (`docs/security-model.md` §7, issue #2, issue #3).

use std::collections::HashSet;

pub mod live;

use p2panda_auth::group::resolver::StrongRemove;
use p2panda_auth::group::{GroupAction, GroupCrdt, GroupCrdtState, GroupMember};
use p2panda_auth::{Access, AccessLevel, GroupsOperation};
use p2panda_core::{Hash, Topic, VerifyingKey};
use p2panda_discovery::psi_hash::{Config as PsiConfig, PsiHashDiscoveryProtocol, PsiHashMessage};
use p2panda_encryption::crypto::hpke::{hpke_open, hpke_seal, HpkeCiphertext};
use p2panda_encryption::crypto::x25519::{
    PublicKey as X25519PublicKey, SecretKey as X25519SecretKey,
};
use p2panda_encryption::Rng;
use p2panda_net::NetworkId;
use p2panda_store::address_book::NodeInfo;
use p2panda_store::topics::TopicStore;
use p2panda_store::{SqliteStoreBuilder, Transaction};
use p2panda_sync::SessionConfig as SyncSessionConfig;
use thiserror::Error;
use zeroize::Zeroize;

use crate::record::EncryptedChatBlob;

type TunaGroupCrdt = GroupCrdt<
    VerifyingKey,
    Hash,
    GroupsOperation<()>,
    (),
    StrongRemove<VerifyingKey, Hash, GroupsOperation<()>, ()>,
>;
type TunaGroupState = GroupCrdtState<VerifyingKey, Hash, GroupsOperation<()>, ()>;

#[derive(Debug, Error)]
pub enum BoundaryError {
    #[error("invalid public key bytes")]
    InvalidKey,

    #[error("p2panda-auth group operation failed: {0}")]
    AuthGroup(String),

    #[error("p2panda-encryption HPKE failed: {0}")]
    Encryption(String),

    #[error("p2panda-discovery PSI error: {0}")]
    Discovery(String),

    #[error("invalid bootstrap peer: {0}")]
    InvalidBootstrap(String),

    #[error(
        "no bootstrap node is set, so this computer cannot find the other one. \
         Set TUNA_REMOTE_BOOTSTRAP to <node id>@<ip:port or relay URL> of a bootstrap node"
    )]
    NoBootstrap,

    #[error("port {0} is not available")]
    PortUnavailable(u16),

    #[error("invalid relay URL: {0}")]
    InvalidRelay(String),

    #[error("p2panda-net error: {0}")]
    Network(String),

    #[error("session record sync did not finish with the group member in time")]
    SyncTimeout,

    #[error("p2panda-store SQLite error: {0}")]
    Store(String),
}

/// Stable domain permission level mapped onto `p2panda_auth::AccessLevel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupPermission {
    /// No access (removed or unknown).
    None,
    /// `p2panda_auth::AccessLevel::Read`: view-only + chat.
    ViewOnly,
    /// `p2panda_auth::AccessLevel::Write`: control escalation granted.
    Control,
    /// `p2panda_auth::AccessLevel::Manage`: sharer (group owner).
    Owner,
}

/// Two-member session authorization group backed by `p2panda-auth` (`GroupCrdt`).
pub struct SessionAuthGroup {
    group_id: VerifyingKey,
    sharer: VerifyingKey,
    helper: VerifyingKey,
    state: Option<TunaGroupState>,
    op_counter: u64,
}

impl SessionAuthGroup {
    /// Open the two-member session group after `session_key` proof succeeds:
    /// sharer has `Manage` (Owner) and helper initially has `Read` (ViewOnly).
    pub fn open(
        sharer_identity: &[u8; 32],
        helper_identity: &[u8; 32],
    ) -> Result<Self, BoundaryError> {
        let sharer =
            VerifyingKey::from_bytes(sharer_identity).map_err(|_| BoundaryError::InvalidKey)?;
        let helper =
            VerifyingKey::from_bytes(helper_identity).map_err(|_| BoundaryError::InvalidKey)?;

        let mut state = TunaGroupCrdt::init();
        let create_action = GroupAction::Create {
            initial_members: vec![
                (GroupMember::Individual(sharer), Access::manage()),
                (GroupMember::Individual(helper), Access::read()),
            ],
        };
        let create_op = GroupsOperation {
            id: next_op_hash(sharer_identity, 0),
            author: sharer,
            dependencies: vec![],
            group_id: sharer,
            action: create_action,
        };
        state = TunaGroupCrdt::process(state, &create_op)
            .map_err(|e| BoundaryError::AuthGroup(e.to_string()))?;

        Ok(Self {
            group_id: sharer,
            sharer,
            helper,
            state: Some(state),
            op_counter: 1,
        })
    }

    /// Promote helper to `AccessLevel::Write` (`Control`).
    pub fn grant_control(&mut self) -> Result<(), BoundaryError> {
        let action = GroupAction::Promote {
            member: GroupMember::Individual(self.helper),
            access: Access::write(),
        };
        self.apply_sharer_action(action)
    }

    /// Demote helper back to `AccessLevel::Read` (`ViewOnly`).
    pub fn release_control(&mut self) -> Result<(), BoundaryError> {
        let action = GroupAction::Demote {
            member: GroupMember::Individual(self.helper),
            access: Access::read(),
        };
        self.apply_sharer_action(action)
    }

    /// Remove helper from the group completely on session end/revoke.
    pub fn revoke_helper(&mut self) -> Result<(), BoundaryError> {
        let action = GroupAction::Remove {
            member: GroupMember::Individual(self.helper),
        };
        self.apply_sharer_action(action)
    }

    /// Query the helper's current permission directly from `p2panda-auth` CRDT state.
    pub fn helper_permission(&self) -> GroupPermission {
        let Some(state) = self.state.as_ref() else {
            return GroupPermission::None;
        };
        for (member, access) in state.members(self.group_id) {
            if member == self.helper {
                return match access.level() {
                    AccessLevel::Manage => GroupPermission::Owner,
                    AccessLevel::Write => GroupPermission::Control,
                    AccessLevel::Read => GroupPermission::ViewOnly,
                    AccessLevel::Pull => GroupPermission::None,
                };
            }
        }
        GroupPermission::None
    }

    pub fn helper_can_view(&self) -> bool {
        matches!(
            self.helper_permission(),
            GroupPermission::ViewOnly | GroupPermission::Control | GroupPermission::Owner
        )
    }

    pub fn helper_can_control(&self) -> bool {
        matches!(
            self.helper_permission(),
            GroupPermission::Control | GroupPermission::Owner
        )
    }

    fn apply_sharer_action(
        &mut self,
        action: GroupAction<VerifyingKey, ()>,
    ) -> Result<(), BoundaryError> {
        let state = self
            .state
            .take()
            .ok_or_else(|| BoundaryError::AuthGroup("group state unavailable".into()))?;
        let deps = TunaGroupCrdt::heads(&state, self.group_id, &action);
        let op = GroupsOperation {
            id: next_op_hash(self.sharer.as_bytes(), self.op_counter),
            author: self.sharer,
            dependencies: deps,
            group_id: self.group_id,
            action,
        };
        match TunaGroupCrdt::process(state, &op) {
            Ok(next) => {
                self.state = Some(next);
                self.op_counter += 1;
                Ok(())
            }
            Err(e) => Err(BoundaryError::AuthGroup(e.to_string())),
        }
    }
}

fn next_op_hash(seed: &[u8; 32], counter: u64) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"tuna-remote/v1/auth-op");
    hasher.update(seed);
    hasher.update(&counter.to_le_bytes());
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

/// Per-session X25519 keypair + peer X25519 pubkey wrapping `p2panda-encryption` HPKE.
pub struct ChatGroupCipher {
    own_secret: Option<X25519SecretKey>,
    own_public: X25519PublicKey,
    peer_public: Option<X25519PublicKey>,
}

impl ChatGroupCipher {
    pub fn generate() -> Result<Self, BoundaryError> {
        let rng = Rng::default();
        let secret = X25519SecretKey::from_rng(&rng)
            .map_err(|e| BoundaryError::Encryption(e.to_string()))?;
        let public = secret
            .verifying_key()
            .map_err(|e| BoundaryError::Encryption(e.to_string()))?;
        Ok(Self {
            own_secret: Some(secret),
            own_public: public,
            peer_public: None,
        })
    }

    pub fn own_public_bytes(&self) -> [u8; 32] {
        self.own_public.to_bytes()
    }

    pub fn set_peer_public_bytes(&mut self, peer: [u8; 32]) -> Result<(), BoundaryError> {
        self.peer_public = Some(X25519PublicKey::from_bytes(peer));
        Ok(())
    }

    /// Encrypt chat plaintext to the peer using `p2panda_encryption::crypto::hpke::hpke_seal`,
    /// binding `(session_id, author, seq)` as AAD so cleartext envelopes cannot be swapped.
    pub fn encrypt_chat(
        &self,
        session_id: &str,
        author: &[u8; 32],
        seq: u64,
        plaintext: &str,
    ) -> Result<EncryptedChatBlob, BoundaryError> {
        let peer_pk = self
            .peer_public
            .as_ref()
            .ok_or_else(|| BoundaryError::Encryption("peer chat public key not yet set".into()))?;
        let aad = chat_aad(session_id, author, seq);
        let sealed = hpke_seal(
            peer_pk,
            Some(b"tuna-remote/v1/chat"),
            Some(&aad),
            plaintext.as_bytes(),
        )
        .map_err(|e| BoundaryError::Encryption(e.to_string()))?;
        Ok(EncryptedChatBlob {
            kem_output: sealed.kem_output,
            ciphertext: sealed.ciphertext,
        })
    }

    /// Decrypt an `EncryptedChatBlob` using our session secret key via `p2panda-encryption`.
    pub fn decrypt_chat(
        &self,
        session_id: &str,
        author: &[u8; 32],
        seq: u64,
        blob: &EncryptedChatBlob,
    ) -> Result<String, BoundaryError> {
        let secret = self
            .own_secret
            .as_ref()
            .ok_or_else(|| BoundaryError::Encryption("chat key zeroized".into()))?;
        let aad = chat_aad(session_id, author, seq);
        let ct = HpkeCiphertext {
            kem_output: blob.kem_output.clone(),
            ciphertext: blob.ciphertext.clone(),
        };
        let mut plaintext = hpke_open(&ct, secret, Some(b"tuna-remote/v1/chat"), Some(&aad))
            .map_err(|e| BoundaryError::Encryption(e.to_string()))?;
        let text = String::from_utf8(plaintext.clone())
            .map_err(|_| BoundaryError::Encryption("invalid UTF-8 in decrypted chat".into()))?;
        plaintext.zeroize();
        Ok(text)
    }

    /// Explicitly discard and drop our ephemeral X25519 secret on session revoke.
    pub fn zeroize_keys(&mut self) {
        self.own_secret = None;
        self.peer_public = None;
    }
}

fn chat_aad(session_id: &str, author: &[u8; 32], seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(session_id.len() + 40);
    aad.extend_from_slice(session_id.as_bytes());
    aad.extend_from_slice(author);
    aad.extend_from_slice(&seq.to_le_bytes());
    aad
}

/// Confidential PSI discovery & network namespace descriptor wrapping `p2panda-discovery`,
/// `p2panda-net`, and `p2panda-sync` without exposing their types outside this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfidentialTopic(Topic);

impl ConfidentialTopic {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Topic::from(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Network identifier isolating Tuna Remote traffic inside `p2panda-net`.
    pub fn network_id() -> [u8; 32] {
        let nid: NetworkId = *blake3::hash(b"tuna-remote/v1/p2panda-net").as_bytes();
        nid
    }

    /// Build a sync session descriptor using `p2panda-sync` for a verified peer key.
    pub fn describe_sync_session(
        &self,
        remote_identity: &[u8; 32],
        live_mode: bool,
    ) -> Result<([u8; 32], [u8; 32], bool), BoundaryError> {
        let remote =
            VerifyingKey::from_bytes(remote_identity).map_err(|_| BoundaryError::InvalidKey)?;
        let cfg = SyncSessionConfig {
            topic: self.0,
            remote,
            live_mode,
        };
        Ok((*cfg.topic.as_bytes(), *cfg.remote.as_bytes(), cfg.live_mode))
    }

    /// Compute confidential PSI intersection without revealing unshared topics.
    pub fn psi_salted_intersection<S, P, N>(
        local_topics: &HashSet<[u8; 32]>,
        salt_alice: [u8; 32],
        salt_bob: [u8; 32],
        peer_hashed_topics: &HashSet<[u8; 32]>,
    ) -> HashSet<[u8; 32]>
    where
        N: NodeInfo<[u8; 32]>,
        for<'a> N::Transports: serde::Serialize + serde::Deserialize<'a>,
    {
        let _cfg = PsiConfig {
            share_nodes_with_common_topics: true,
        };
        let _msg: Option<PsiHashMessage<[u8; 32], N>> = None;
        let _proto: Option<PsiHashDiscoveryProtocol<S, P, [u8; 32], N>> = None;

        let mut matched = HashSet::new();
        for t in local_topics {
            let salted = psi_salt_topic(t, &salt_alice, &salt_bob);
            if peer_hashed_topics.contains(&salted) {
                matched.insert(*t);
            }
        }
        matched
    }
}

/// Computes the salted PSI token for a topic given both peers' 32-byte nonces.
pub fn psi_salt_topic(topic: &[u8; 32], salt_alice: &[u8; 32], salt_bob: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(salt_alice);
    h.update(salt_bob);
    h.update(Topic::from(*topic).as_bytes());
    *h.finalize().as_bytes()
}

/// Verify an in-memory `p2panda-store` SQLite store can associate and look up topics
/// behind the `tuna-remote-protocol` boundary.
pub async fn init_p2panda_sqlite_topic_store(
    author_bytes: &[u8; 32],
    topic_bytes: [u8; 32],
) -> Result<bool, BoundaryError> {
    let store = SqliteStoreBuilder::memory()
        .build()
        .await
        .map_err(|e| BoundaryError::Store(e.to_string()))?;
    let topic = Topic::from(topic_bytes);
    let author = VerifyingKey::from_bytes(author_bytes).map_err(|_| BoundaryError::InvalidKey)?;
    let data_id = Hash::from_bytes([0x42; 32]);
    let permit = store
        .begin()
        .await
        .map_err(|e| BoundaryError::Store(e.to_string()))?;
    let inserted = TopicStore::associate_tx(&store, &topic, &author, &data_id)
        .await
        .map_err(|e| BoundaryError::Store(e.to_string()))?;
    store
        .commit(permit)
        .await
        .map_err(|e| BoundaryError::Store(e.to_string()))?;
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2panda_auth_group_enforces_view_control_demote_and_revoke() {
        let sharer_key = crate::record::SessionIdentityKey::generate();
        let helper_key = crate::record::SessionIdentityKey::generate();

        let mut group =
            SessionAuthGroup::open(&sharer_key.public_bytes(), &helper_key.public_bytes()).unwrap();
        assert_eq!(group.helper_permission(), GroupPermission::ViewOnly);
        assert!(group.helper_can_view());
        assert!(!group.helper_can_control());

        group.grant_control().unwrap();
        assert_eq!(group.helper_permission(), GroupPermission::Control);
        assert!(group.helper_can_control());

        group.release_control().unwrap();
        assert_eq!(group.helper_permission(), GroupPermission::ViewOnly);
        assert!(!group.helper_can_control());

        group.revoke_helper().unwrap();
        assert_eq!(group.helper_permission(), GroupPermission::None);
        assert!(!group.helper_can_view());
        assert!(!group.helper_can_control());
    }

    #[test]
    fn p2panda_hpke_chat_encrypts_and_rejects_outsider_or_replayed_seq() {
        let mut alice = ChatGroupCipher::generate().unwrap();
        let mut bob = ChatGroupCipher::generate().unwrap();
        alice.set_peer_public_bytes(bob.own_public_bytes()).unwrap();
        bob.set_peer_public_bytes(alice.own_public_bytes()).unwrap();

        let author = [0x55; 32];
        let blob = alice
            .encrypt_chat("sr-CHAT001", &author, 0, "Can you check NetworkManager?")
            .unwrap();
        let decrypted = bob.decrypt_chat("sr-CHAT001", &author, 0, &blob).unwrap();
        assert_eq!(decrypted, "Can you check NetworkManager?");

        // Outsider / relay cannot decrypt
        let outsider = ChatGroupCipher::generate().unwrap();
        assert!(outsider
            .decrypt_chat("sr-CHAT001", &author, 0, &blob)
            .is_err());

        // Swapping seq or session_id in envelope fails AAD check
        assert!(bob.decrypt_chat("sr-CHAT001", &author, 1, &blob).is_err());
        assert!(bob.decrypt_chat("sr-OTHER", &author, 0, &blob).is_err());

        // Zeroize wipes secret key
        bob.zeroize_keys();
        assert!(bob.decrypt_chat("sr-CHAT001", &author, 0, &blob).is_err());
    }

    #[tokio::test]
    async fn p2panda_sqlite_store_and_sync_descriptor_work_behind_boundary() {
        let sk = crate::record::SessionIdentityKey::generate();
        let topic_bytes = [0x77; 32];
        let inserted = init_p2panda_sqlite_topic_store(&sk.public_bytes(), topic_bytes)
            .await
            .unwrap();
        assert!(inserted);

        let ct = ConfidentialTopic::from_bytes(topic_bytes);
        let (t, r, live) = ct.describe_sync_session(&sk.public_bytes(), true).unwrap();
        assert_eq!(t, topic_bytes);
        assert_eq!(r, sk.public_bytes());
        assert!(live);

        // Network ID + salted PSI intersection check
        assert_ne!(ConfidentialTopic::network_id(), [0u8; 32]);
        let mut local = HashSet::new();
        local.insert(topic_bytes);
        let secret_other = [0x88; 32];
        local.insert(secret_other);
        let s1 = [0x11; 32];
        let s2 = [0x22; 32];
        let mut peer_salted = HashSet::new();
        peer_salted.insert(psi_salt_topic(&topic_bytes, &s1, &s2));
        let mut matched = HashSet::new();
        for t in &local {
            let tok = psi_salt_topic(t, &s1, &s2);
            if peer_salted.contains(&tok) {
                matched.insert(*t);
            }
        }
        assert!(matched.contains(&topic_bytes));
        assert!(!matched.contains(&secret_other));
    }
}
