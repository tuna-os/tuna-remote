//! Session record schema: canonical CBOR events, Ed25519 signatures,
//! BLAKE3 hash chaining, and strict verification (`docs/protocol-sketch.md` §2).

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

/// All 15 session event types defined in `docs/protocol-sketch.md` §2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SessionEventType {
    #[serde(rename = "code.issued")]
    CodeIssued,
    #[serde(rename = "discovery.completed")]
    DiscoveryCompleted,
    #[serde(rename = "session.opened")]
    SessionOpened,
    #[serde(rename = "consent.view.requested")]
    ConsentViewRequested,
    #[serde(rename = "consent.view.granted")]
    ConsentViewGranted,
    #[serde(rename = "consent.view.denied")]
    ConsentViewDenied,
    #[serde(rename = "control.requested")]
    ControlRequested,
    #[serde(rename = "control.granted")]
    ControlGranted,
    #[serde(rename = "control.denied")]
    ControlDenied,
    #[serde(rename = "control.released")]
    ControlReleased,
    #[serde(rename = "chat.message")]
    ChatMessage,
    #[serde(rename = "media.started")]
    MediaStarted,
    #[serde(rename = "media.stopped")]
    MediaStopped,
    #[serde(rename = "session.ended")]
    SessionEnded,
    #[serde(rename = "session.revoked")]
    SessionRevoked,
}

impl SessionEventType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CodeIssued => "code.issued",
            Self::DiscoveryCompleted => "discovery.completed",
            Self::SessionOpened => "session.opened",
            Self::ConsentViewRequested => "consent.view.requested",
            Self::ConsentViewGranted => "consent.view.granted",
            Self::ConsentViewDenied => "consent.view.denied",
            Self::ControlRequested => "control.requested",
            Self::ControlGranted => "control.granted",
            Self::ControlDenied => "control.denied",
            Self::ControlReleased => "control.released",
            Self::ChatMessage => "chat.message",
            Self::MediaStarted => "media.started",
            Self::MediaStopped => "media.stopped",
            Self::SessionEnded => "session.ended",
            Self::SessionRevoked => "session.revoked",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlReleaseReason {
    #[serde(rename = "helper_done")]
    HelperDone,
    #[serde(rename = "sharer_revoked")]
    SharerRevoked,
    #[serde(rename = "timeout")]
    Timeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaMode {
    #[serde(rename = "view")]
    View,
    #[serde(rename = "control")]
    Control,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionEndReason {
    #[serde(rename = "sharer_ended")]
    SharerEnded,
    #[serde(rename = "helper_ended")]
    HelperEnded,
    #[serde(rename = "error")]
    Error,
}

/// Encrypted chat ciphertext envelope stored inside `chat.message` payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedChatBlob {
    /// HPKE KEM ephemeral encapsulation output.
    #[serde(with = "serde_bytes")]
    pub kem_output: Vec<u8>,
    /// ChaCha20-Poly1305 ciphertext of the UTF-8 chat text.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

/// Typed event payload matching `docs/protocol-sketch.md` §2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionEventPayload {
    CodeIssued {
        session_id: String,
        expires_at: u64,
    },
    DiscoveryCompleted {
        session_id: String,
        relay_used: bool,
    },
    SessionOpened {
        session_id: String,
        helper_endpoint: [u8; 32],
        sharer_endpoint: [u8; 32],
    },
    ConsentViewRequested {
        session_id: String,
    },
    ConsentViewGranted {
        session_id: String,
        /// Opaque portal session handle (never a restore token).
        portal_session: String,
    },
    ConsentViewDenied {
        session_id: String,
        reason: String,
    },
    ControlRequested {
        session_id: String,
    },
    ControlGranted {
        session_id: String,
    },
    ControlDenied {
        session_id: String,
    },
    ControlReleased {
        session_id: String,
        reason: ControlReleaseReason,
    },
    ChatMessage {
        encrypted: EncryptedChatBlob,
    },
    MediaStarted {
        session_id: String,
        mode: MediaMode,
    },
    MediaStopped {
        session_id: String,
        reason: String,
    },
    SessionEnded {
        session_id: String,
        reason: SessionEndReason,
    },
    SessionRevoked {
        session_id: String,
        reason: String,
    },
}

impl SessionEventPayload {
    pub fn event_type(&self) -> SessionEventType {
        match self {
            Self::CodeIssued { .. } => SessionEventType::CodeIssued,
            Self::DiscoveryCompleted { .. } => SessionEventType::DiscoveryCompleted,
            Self::SessionOpened { .. } => SessionEventType::SessionOpened,
            Self::ConsentViewRequested { .. } => SessionEventType::ConsentViewRequested,
            Self::ConsentViewGranted { .. } => SessionEventType::ConsentViewGranted,
            Self::ConsentViewDenied { .. } => SessionEventType::ConsentViewDenied,
            Self::ControlRequested { .. } => SessionEventType::ControlRequested,
            Self::ControlGranted { .. } => SessionEventType::ControlGranted,
            Self::ControlDenied { .. } => SessionEventType::ControlDenied,
            Self::ControlReleased { .. } => SessionEventType::ControlReleased,
            Self::ChatMessage { .. } => SessionEventType::ChatMessage,
            Self::MediaStarted { .. } => SessionEventType::MediaStarted,
            Self::MediaStopped { .. } => SessionEventType::MediaStopped,
            Self::SessionEnded { .. } => SessionEventType::SessionEnded,
            Self::SessionRevoked { .. } => SessionEventType::SessionRevoked,
        }
    }
}

/// Unsigned canonical body of a `SessionEvent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UnsignedEventBody {
    seq: u64,
    author: [u8; 32],
    session_id: String,
    ts: u64,
    event_type: SessionEventType,
    payload: SessionEventPayload,
    prev: Option<[u8; 32]>,
}

/// Signed, hash-chained session audit event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvent {
    pub seq: u64,
    pub author: [u8; 32],
    pub session_id: String,
    pub ts: u64,
    #[serde(rename = "type")]
    pub event_type: SessionEventType,
    pub payload: SessionEventPayload,
    pub prev: Option<[u8; 32]>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

impl SessionEvent {
    /// Deterministic canonical CBOR bytes of the unsigned body (used for signing).
    pub fn canonical_unsigned_bytes(&self) -> Result<Vec<u8>, RecordVerifyError> {
        let body = UnsignedEventBody {
            seq: self.seq,
            author: self.author,
            session_id: self.session_id.clone(),
            ts: self.ts,
            event_type: self.event_type,
            payload: self.payload.clone(),
            prev: self.prev,
        };
        encode_canonical_cbor(&body)
    }

    /// Deterministic canonical CBOR bytes of the full signed event (used for `prev` hashing).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, RecordVerifyError> {
        encode_canonical_cbor(self)
    }

    /// BLAKE3 hash of this full signed event.
    pub fn event_hash(&self) -> Result<[u8; 32], RecordVerifyError> {
        let bytes = self.canonical_bytes()?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}

/// Canonical CBOR encoder enforcing deterministic map-key ordering (RFC 8949 §4.2).
pub fn encode_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, RecordVerifyError> {
    let val = ciborium::value::Value::serialized(value)
        .map_err(|e| RecordVerifyError::Serialization(e.to_string()))?;
    let canonical = canonicalize_cbor_value(val)?;
    let mut out = Vec::new();
    ciborium::ser::into_writer(&canonical, &mut out)
        .map_err(|e| RecordVerifyError::Serialization(e.to_string()))?;
    Ok(out)
}

fn canonicalize_cbor_value(
    val: ciborium::value::Value,
) -> Result<ciborium::value::Value, RecordVerifyError> {
    use ciborium::value::Value;
    match val {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_cbor_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Map(entries) => {
            let mut encoded_entries = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_cbor_value(k)?;
                let cv = canonicalize_cbor_value(v)?;
                let mut k_bytes = Vec::new();
                ciborium::ser::into_writer(&ck, &mut k_bytes)
                    .map_err(|e| RecordVerifyError::Serialization(e.to_string()))?;
                encoded_entries.push((k_bytes, ck, cv));
            }
            // RFC 8949 deterministic CBOR ordering: length first, then lexicographical bytes.
            encoded_entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            Ok(Value::Map(
                encoded_entries
                    .into_iter()
                    .map(|(_, k, v)| (k, v))
                    .collect(),
            ))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(tag, Box::new(canonicalize_cbor_value(*inner)?))),
        other => Ok(other),
    }
}

/// Per-session Ed25519 identity keypair, discarded and zeroized when the session ends.
pub struct SessionIdentityKey {
    secret_bytes: [u8; 32],
    verifying: VerifyingKey,
}

impl SessionIdentityKey {
    /// Generate a fresh per-session Ed25519 signing keypair.
    pub fn generate() -> Self {
        let mut signing = SigningKey::generate(&mut OsRng);
        let verifying = signing.verifying_key();
        let secret_bytes = signing.to_bytes();
        signing = SigningKey::from_bytes(&[0u8; 32]);
        let _ = signing;
        Self {
            secret_bytes,
            verifying,
        }
    }

    pub fn from_bytes(secret_bytes: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&secret_bytes);
        let verifying = signing.verifying_key();
        Self {
            secret_bytes,
            verifying,
        }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.verifying.to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let signing = SigningKey::from_bytes(&self.secret_bytes);
        signing.sign(msg).to_bytes()
    }
}

impl Drop for SessionIdentityKey {
    fn drop(&mut self) {
        self.secret_bytes.zeroize();
    }
}

impl fmt::Debug for SessionIdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionIdentityKey")
            .field("public", &hex::encode(self.public_bytes()))
            .finish()
    }
}

/// Builder maintaining sequence and `prev` hash for a single author's session log.
pub struct SessionLogBuilder {
    session_id: String,
    public_key: [u8; 32],
    key: Option<SessionIdentityKey>,
    next_seq: u64,
    last_hash: Option<[u8; 32]>,
    unsent: Vec<SessionEvent>,
}

impl SessionLogBuilder {
    pub fn new(session_id: String, key: SessionIdentityKey) -> Self {
        let public_key = key.public_bytes();
        Self {
            session_id,
            public_key,
            key: Some(key),
            next_seq: 0,
            last_hash: None,
            unsent: Vec::new(),
        }
    }

    /// Events appended since the last call, for sending to the peer.
    pub fn take_unsent(&mut self) -> Vec<SessionEvent> {
        std::mem::take(&mut self.unsent)
    }

    pub fn author_public_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    /// Sequence number that the next appended event will get.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Discard and zeroize the per-session Ed25519 identity key on session end/revoke.
    pub fn discard_key(&mut self) {
        self.key = None;
    }

    pub fn is_key_discarded(&self) -> bool {
        self.key.is_none()
    }

    pub fn append(
        &mut self,
        ts: u64,
        payload: SessionEventPayload,
    ) -> Result<SessionEvent, RecordVerifyError> {
        let key = self.key.as_ref().ok_or(RecordVerifyError::KeyDiscarded)?;
        let event_type = payload.event_type();
        let mut event = SessionEvent {
            seq: self.next_seq,
            author: self.public_key,
            session_id: self.session_id.clone(),
            ts,
            event_type,
            payload,
            prev: self.last_hash,
            sig: Vec::new(),
        };
        let unsigned = event.canonical_unsigned_bytes()?;
        event.sig = key.sign(&unsigned).to_vec();
        self.last_hash = Some(event.event_hash()?);
        self.next_seq += 1;
        self.unsent.push(event.clone());
        Ok(event)
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RecordVerifyError {
    #[error("serialization failure: {0}")]
    Serialization(String),

    #[error("per-session identity key already discarded")]
    KeyDiscarded,

    #[error("invalid author public key")]
    InvalidAuthorKey,

    #[error("invalid signature format or verification failed at seq {seq}")]
    BadSignature { seq: u64 },

    #[error("event type mismatch at seq {seq}: header={header:?}, payload={payload:?}")]
    TypePayloadMismatch {
        seq: u64,
        header: SessionEventType,
        payload: SessionEventType,
    },

    #[error("session_id mismatch at seq {seq}: expected {expected}, got {got}")]
    SessionIdMismatch {
        seq: u64,
        expected: String,
        got: String,
    },

    #[error("sequence gap or reordering for author: expected seq {expected}, got {got}")]
    SequenceMismatch { expected: u64, got: u64 },

    #[error("broken prev hash chain at seq {seq}")]
    BrokenHashChain { seq: u64 },

    #[error("restore tokens are prohibited in v1 audit events")]
    RestoreTokenProhibited,
}

/// Verify a single event's signature, type/payload consistency, and restore-token prohibition.
pub fn verify_single_event(event: &SessionEvent) -> Result<(), RecordVerifyError> {
    if event.event_type != event.payload.event_type() {
        return Err(RecordVerifyError::TypePayloadMismatch {
            seq: event.seq,
            header: event.event_type,
            payload: event.payload.event_type(),
        });
    }
    if let SessionEventPayload::ConsentViewGranted { portal_session, .. } = &event.payload {
        if portal_session.contains("restore_token") || portal_session.is_empty() {
            return Err(RecordVerifyError::RestoreTokenProhibited);
        }
    }

    let vk =
        VerifyingKey::from_bytes(&event.author).map_err(|_| RecordVerifyError::InvalidAuthorKey)?;
    let sig_bytes: [u8; 64] = event
        .sig
        .as_slice()
        .try_into()
        .map_err(|_| RecordVerifyError::BadSignature { seq: event.seq })?;
    let sig = Signature::from_bytes(&sig_bytes);
    let unsigned = event.canonical_unsigned_bytes()?;
    vk.verify(&unsigned, &sig)
        .map_err(|_| RecordVerifyError::BadSignature { seq: event.seq })?;
    Ok(())
}

/// Verify an entire multi-author session log: signatures, per-author sequence numbers,
/// `prev` hash-chain continuity, and uniform `session_id`.
pub fn verify_event_chain(
    expected_session_id: &str,
    events: &[SessionEvent],
) -> Result<(), RecordVerifyError> {
    let mut author_state: HashMap<[u8; 32], (u64, [u8; 32])> = HashMap::new();

    for event in events {
        if event.session_id != expected_session_id {
            return Err(RecordVerifyError::SessionIdMismatch {
                seq: event.seq,
                expected: expected_session_id.to_owned(),
                got: event.session_id.clone(),
            });
        }
        verify_single_event(event)?;

        match author_state.get(&event.author) {
            None => {
                if event.seq != 0 {
                    return Err(RecordVerifyError::SequenceMismatch {
                        expected: 0,
                        got: event.seq,
                    });
                }
                if event.prev.is_some() {
                    return Err(RecordVerifyError::BrokenHashChain { seq: event.seq });
                }
            }
            Some((expected_seq, expected_prev)) => {
                if event.seq != *expected_seq {
                    return Err(RecordVerifyError::SequenceMismatch {
                        expected: *expected_seq,
                        got: event.seq,
                    });
                }
                if event.prev != Some(*expected_prev) {
                    return Err(RecordVerifyError::BrokenHashChain { seq: event.seq });
                }
            }
        }

        let hash = event.event_hash()?;
        author_state.insert(event.author, (event.seq + 1, hash));
    }

    Ok(())
}

/// Compare local and peer copies of a session log to detect silent deletion or equivocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogComparison {
    InSync,
    LocalBehind {
        author: [u8; 32],
        local_count: usize,
        peer_count: usize,
    },
    PeerBehind {
        author: [u8; 32],
        local_count: usize,
        peer_count: usize,
    },
    Diverged {
        author: [u8; 32],
        seq: u64,
    },
}

pub fn compare_peer_logs(
    session_id: &str,
    local: &[SessionEvent],
    peer: &[SessionEvent],
) -> Result<LogComparison, RecordVerifyError> {
    verify_event_chain(session_id, local)?;
    verify_event_chain(session_id, peer)?;

    let mut local_by_author: BTreeMap<[u8; 32], Vec<&SessionEvent>> = BTreeMap::new();
    let mut peer_by_author: BTreeMap<[u8; 32], Vec<&SessionEvent>> = BTreeMap::new();
    for ev in local {
        local_by_author.entry(ev.author).or_default().push(ev);
    }
    for ev in peer {
        peer_by_author.entry(ev.author).or_default().push(ev);
    }

    // A contradiction in any author's log outranks a length difference in another's,
    // so check every shared prefix before reporting who is behind.
    for (author, l_events) in &local_by_author {
        let p_events = peer_by_author.get(author).map(Vec::as_slice).unwrap_or(&[]);
        let shared = l_events.len().min(p_events.len());
        for i in 0..shared {
            if l_events[i].event_hash()? != p_events[i].event_hash()? {
                return Ok(LogComparison::Diverged {
                    author: *author,
                    seq: l_events[i].seq,
                });
            }
        }
    }
    // BTreeMap iterates authors in key order, so the reported author is deterministic.
    for (author, l_events) in &local_by_author {
        let p_events = peer_by_author.get(author).map(Vec::as_slice).unwrap_or(&[]);
        if l_events.len() < p_events.len() {
            return Ok(LogComparison::LocalBehind {
                author: *author,
                local_count: l_events.len(),
                peer_count: p_events.len(),
            });
        }
        if l_events.len() > p_events.len() {
            return Ok(LogComparison::PeerBehind {
                author: *author,
                local_count: l_events.len(),
                peer_count: p_events.len(),
            });
        }
    }
    for (author, p_events) in &peer_by_author {
        if !local_by_author.contains_key(author) {
            return Ok(LogComparison::LocalBehind {
                author: *author,
                local_count: 0,
                peer_count: p_events.len(),
            });
        }
    }

    Ok(LogComparison::InSync)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_log() -> (String, Vec<SessionEvent>) {
        let sid = "sr-TESTSESSION001".to_owned();
        let mut helper = SessionLogBuilder::new(sid.clone(), SessionIdentityKey::generate());
        let mut sharer = SessionLogBuilder::new(sid.clone(), SessionIdentityKey::generate());

        let e0 = helper
            .append(
                1000,
                SessionEventPayload::CodeIssued {
                    session_id: sid.clone(),
                    expires_at: 601_000,
                },
            )
            .unwrap();
        let s0 = sharer
            .append(
                2000,
                SessionEventPayload::DiscoveryCompleted {
                    session_id: sid.clone(),
                    relay_used: false,
                },
            )
            .unwrap();
        let e1 = helper
            .append(
                3000,
                SessionEventPayload::ConsentViewRequested {
                    session_id: sid.clone(),
                },
            )
            .unwrap();
        let s1 = sharer
            .append(
                4000,
                SessionEventPayload::ConsentViewGranted {
                    session_id: sid.clone(),
                    portal_session: "portal-handle-1".into(),
                },
            )
            .unwrap();
        let s2 = sharer
            .append(
                5000,
                SessionEventPayload::SessionRevoked {
                    session_id: sid.clone(),
                    reason: "sharer clicked end".into(),
                },
            )
            .unwrap();

        (sid, vec![e0, s0, e1, s1, s2])
    }

    #[test]
    fn valid_chain_verifies_and_all_15_event_types_serialize() {
        let (sid, events) = sample_log();
        verify_event_chain(&sid, &events).unwrap();

        // Confirm all 15 event type variants have distinct canonical names.
        let all = [
            SessionEventType::CodeIssued,
            SessionEventType::DiscoveryCompleted,
            SessionEventType::SessionOpened,
            SessionEventType::ConsentViewRequested,
            SessionEventType::ConsentViewGranted,
            SessionEventType::ConsentViewDenied,
            SessionEventType::ControlRequested,
            SessionEventType::ControlGranted,
            SessionEventType::ControlDenied,
            SessionEventType::ControlReleased,
            SessionEventType::ChatMessage,
            SessionEventType::MediaStarted,
            SessionEventType::MediaStopped,
            SessionEventType::SessionEnded,
            SessionEventType::SessionRevoked,
        ];
        let set: std::collections::HashSet<&str> = all.iter().map(|t| t.as_str()).collect();
        assert_eq!(set.len(), 15);
    }

    #[test]
    fn tamper_payload_is_caught_by_signature_verification() {
        let (sid, mut events) = sample_log();
        events[3].payload = SessionEventPayload::ConsentViewGranted {
            session_id: sid.clone(),
            portal_session: "tampered-handle".into(),
        };
        assert!(matches!(
            verify_event_chain(&sid, &events),
            Err(RecordVerifyError::BadSignature { seq: 1 })
        ));
    }

    #[test]
    fn reordered_events_are_caught() {
        let (sid, mut events) = sample_log();
        // Swap helper seq 0 and seq 1
        events.swap(0, 2);
        assert!(matches!(
            verify_event_chain(&sid, &events),
            Err(RecordVerifyError::SequenceMismatch {
                expected: 0,
                got: 1
            })
        ));
    }

    #[test]
    fn bad_signature_and_deleted_event_are_caught() {
        let (sid, mut events) = sample_log();
        events[0].sig[0] ^= 0xFF;
        assert!(matches!(
            verify_event_chain(&sid, &events),
            Err(RecordVerifyError::BadSignature { seq: 0 })
        ));

        let (sid2, mut events2) = sample_log();
        events2.remove(1); // Delete sharer seq 0
        assert!(matches!(
            verify_event_chain(&sid2, &events2),
            Err(RecordVerifyError::SequenceMismatch {
                expected: 0,
                got: 1
            })
        ));
    }

    #[test]
    fn peer_log_comparison_detects_missing_events() {
        let (sid, events) = sample_log();
        let truncated = events[..events.len() - 1].to_vec();
        assert!(matches!(
            compare_peer_logs(&sid, &truncated, &events).unwrap(),
            LogComparison::LocalBehind { .. }
        ));
        assert!(matches!(
            compare_peer_logs(&sid, &events, &truncated).unwrap(),
            LogComparison::PeerBehind { .. }
        ));
        assert!(matches!(
            compare_peer_logs(&sid, &events, &events).unwrap(),
            LogComparison::InSync
        ));
    }

    /// Author A: local has 2 events, peer has 1 (lengths differ, no conflict).
    /// Author B: both sides have a seq-0 event, but the events differ.
    fn two_author_logs(sid: &str) -> (Vec<SessionEvent>, Vec<SessionEvent>) {
        let ctl = |s: &str| SessionEventPayload::ControlRequested {
            session_id: s.to_owned(),
        };
        let mut a = SessionLogBuilder::new(sid.to_owned(), SessionIdentityKey::from_bytes([1; 32]));
        let a0 = a.append(1000, ctl(sid)).unwrap();
        let a1 = a.append(2000, ctl(sid)).unwrap();
        let b_key = [2u8; 32];
        let b_event = |ts| {
            let mut b =
                SessionLogBuilder::new(sid.to_owned(), SessionIdentityKey::from_bytes(b_key));
            b.append(ts, ctl(sid)).unwrap()
        };
        let local = vec![a0.clone(), a1, b_event(3000)];
        let peer = vec![a0, b_event(4000)];
        (local, peer)
    }

    #[test]
    fn compare_peer_logs_reports_divergence_of_any_author_regardless_of_order() {
        let sid = "sr-TWOAUTHORS";
        let (local, peer) = two_author_logs(sid);
        for _ in 0..50 {
            for (l, p) in [(&local, &peer), (&peer, &local)] {
                let cmp = compare_peer_logs(sid, l, p).unwrap();
                assert!(
                    matches!(cmp, LogComparison::Diverged { seq: 0, .. }),
                    "{cmp:?}"
                );
            }
        }
    }

    #[test]
    fn verifier_catches_session_mismatch_broken_chain_and_restore_tokens() {
        let (sid, mut events) = sample_log();

        // Session ID mismatch
        assert!(matches!(
            verify_event_chain("sr-DIFFERENT", &events),
            Err(RecordVerifyError::SessionIdMismatch { .. })
        ));

        // Type/payload mismatch
        events[0].event_type = SessionEventType::SessionRevoked;
        assert!(matches!(
            verify_event_chain(&sid, &events),
            Err(RecordVerifyError::TypePayloadMismatch { .. })
        ));

        // Restore token prohibition
        let mut builder = SessionLogBuilder::new(sid.clone(), SessionIdentityKey::generate());
        let bad_ev = builder
            .append(
                1000,
                SessionEventPayload::ConsentViewGranted {
                    session_id: sid.clone(),
                    portal_session: "restore_token=secret".into(),
                },
            )
            .unwrap();
        assert!(matches!(
            verify_single_event(&bad_ev),
            Err(RecordVerifyError::RestoreTokenProhibited)
        ));

        // Broken prev hash chain (valid signature over wrong prev)
        let k = SessionIdentityKey::generate();
        let mut b2 = SessionLogBuilder::new(
            sid.clone(),
            SessionIdentityKey::from_bytes(k.sign(b"x")[..32].try_into().unwrap()),
        );
        let e0 = b2
            .append(
                10,
                SessionEventPayload::ControlRequested {
                    session_id: sid.clone(),
                },
            )
            .unwrap();
        let mut e1 = SessionEvent {
            seq: 1,
            author: b2.author_public_bytes(),
            session_id: sid.clone(),
            ts: 20,
            event_type: SessionEventType::ControlDenied,
            payload: SessionEventPayload::ControlDenied {
                session_id: sid.clone(),
            },
            prev: Some([0xFF; 32]),
            sig: Vec::new(),
        };
        let unsigned = e1.canonical_unsigned_bytes().unwrap();
        let signer = SessionIdentityKey::from_bytes(k.sign(b"x")[..32].try_into().unwrap());
        e1.sig = signer.sign(&unsigned).to_vec();
        assert!(matches!(
            verify_event_chain(&sid, &[e0, e1]),
            Err(RecordVerifyError::BrokenHashChain { seq: 1 })
        ));
    }

    #[test]
    fn discarding_identity_key_prevents_signing_while_preserving_author_id() {
        let mut builder =
            SessionLogBuilder::new("sr-KEYDISC1".into(), SessionIdentityKey::generate());
        let author = builder.author_public_bytes();
        assert!(!builder.is_key_discarded());

        builder
            .append(
                100,
                SessionEventPayload::ControlDenied {
                    session_id: "sr-KEYDISC1".into(),
                },
            )
            .unwrap();

        builder.discard_key();
        assert!(builder.is_key_discarded());
        assert_eq!(builder.author_public_bytes(), author);
        assert!(matches!(
            builder.append(
                200,
                SessionEventPayload::SessionRevoked {
                    session_id: "sr-KEYDISC1".into(),
                    reason: "late".into(),
                },
            ),
            Err(RecordVerifyError::KeyDiscarded)
        ));
    }

    // ---- Mutation-testing pins (issue #104) ----

    fn control_payload(sid: &str) -> SessionEventPayload {
        SessionEventPayload::ControlRequested {
            session_id: sid.to_owned(),
        }
    }

    #[test]
    fn event_type_names_are_the_wire_names() {
        let all = [
            (SessionEventType::CodeIssued, "code.issued"),
            (SessionEventType::DiscoveryCompleted, "discovery.completed"),
            (SessionEventType::SessionOpened, "session.opened"),
            (
                SessionEventType::ConsentViewRequested,
                "consent.view.requested",
            ),
            (SessionEventType::ConsentViewGranted, "consent.view.granted"),
            (SessionEventType::ConsentViewDenied, "consent.view.denied"),
            (SessionEventType::ControlRequested, "control.requested"),
            (SessionEventType::ControlGranted, "control.granted"),
            (SessionEventType::ControlDenied, "control.denied"),
            (SessionEventType::ControlReleased, "control.released"),
            (SessionEventType::ChatMessage, "chat.message"),
            (SessionEventType::MediaStarted, "media.started"),
            (SessionEventType::MediaStopped, "media.stopped"),
            (SessionEventType::SessionEnded, "session.ended"),
            (SessionEventType::SessionRevoked, "session.revoked"),
        ];
        for (ty, name) in all {
            assert_eq!(ty.as_str(), name);
            let cbor = ciborium::value::Value::serialized(&ty).unwrap();
            assert_eq!(cbor, ciborium::value::Value::Text(name.to_owned()));
        }
    }

    #[test]
    fn canonical_cbor_sorts_map_keys_shortest_first_at_every_depth() {
        #[derive(Serialize)]
        struct Inner {
            zz: u8,
            a: u8,
        }
        #[derive(Serialize)]
        struct Outer {
            list: Vec<Inner>,
            b: u8,
        }
        let bytes = encode_canonical_cbor(&Outer {
            list: vec![Inner { zz: 2, a: 1 }],
            b: 9,
        })
        .unwrap();
        // {"b": 9, "list": [{"a": 1, "zz": 2}]}
        assert_eq!(
            bytes,
            [
                0xA2, 0x61, b'b', 0x09, 0x64, b'l', b'i', b's', b't', 0x81, 0xA2, 0x61, b'a', 0x01,
                0x62, b'z', b'z', 0x02
            ]
        );
    }

    #[test]
    fn event_bytes_and_hash_cover_the_signed_event() {
        let (_, events) = sample_log();
        let ev = &events[0];
        let unsigned = ev.canonical_unsigned_bytes().unwrap();
        let full = ev.canonical_bytes().unwrap();
        assert!(unsigned.len() > 32 && full.len() > unsigned.len());
        assert_ne!(unsigned, full);
        assert_eq!(ev.event_hash().unwrap(), *blake3::hash(&full).as_bytes());
        assert_ne!(ev.event_hash().unwrap(), events[1].event_hash().unwrap());
        // The signature is not part of the unsigned body but is part of the hash.
        let mut resigned = ev.clone();
        resigned.sig[0] ^= 1;
        assert_eq!(resigned.canonical_unsigned_bytes().unwrap(), unsigned);
        assert_ne!(resigned.event_hash().unwrap(), ev.event_hash().unwrap());
    }

    #[test]
    fn identity_key_exposes_its_real_public_key_and_signs_verifiably() {
        let secret = [7u8; 32];
        let key = SessionIdentityKey::from_bytes(secret);
        let expected = SigningKey::from_bytes(&secret).verifying_key();
        assert_eq!(key.public_bytes(), expected.to_bytes());
        assert!(format!("{key:?}").contains(&hex::encode(expected.to_bytes())));
        assert!(!format!("{key:?}").contains(&hex::encode(secret)));

        let sig = key.sign(b"message");
        assert_ne!(sig, [0u8; 64]);
        assert_ne!(sig, [1u8; 64]);
        expected
            .verify(b"message", &Signature::from_bytes(&sig))
            .unwrap();
        assert!(expected
            .verify(b"other", &Signature::from_bytes(&sig))
            .is_err());

        let a = SessionIdentityKey::generate();
        let b = SessionIdentityKey::generate();
        assert_ne!(a.public_bytes(), b.public_bytes());
        assert_ne!(a.public_bytes(), [0; 32]);
    }

    #[test]
    fn builder_tracks_sequence_unsent_events_and_author() {
        let key = SessionIdentityKey::from_bytes([9; 32]);
        let public = key.public_bytes();
        let mut b = SessionLogBuilder::new("sr-B".into(), key);
        assert_eq!(b.author_public_bytes(), public);
        assert_eq!(b.next_seq(), 0);
        assert!(b.take_unsent().is_empty());

        let e0 = b.append(1, control_payload("sr-B")).unwrap();
        assert_eq!((e0.seq, e0.prev, e0.author), (0, None, public));
        assert_eq!(b.next_seq(), 1);
        let e1 = b.append(2, control_payload("sr-B")).unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev, Some(e0.event_hash().unwrap()));
        assert_eq!(b.next_seq(), 2);

        assert_eq!(b.take_unsent(), vec![e0, e1]);
        assert!(b.take_unsent().is_empty());
        let e2 = b.append(3, control_payload("sr-B")).unwrap();
        assert_eq!(b.take_unsent(), vec![e2]);
        assert!(!b.is_key_discarded());
    }

    #[test]
    fn empty_portal_session_handle_is_prohibited() {
        let mut b = SessionLogBuilder::new("sr-E".into(), SessionIdentityKey::generate());
        let ev = b
            .append(
                1,
                SessionEventPayload::ConsentViewGranted {
                    session_id: "sr-E".into(),
                    portal_session: String::new(),
                },
            )
            .unwrap();
        assert_eq!(
            verify_single_event(&ev),
            Err(RecordVerifyError::RestoreTokenProhibited)
        );
    }

    #[test]
    fn first_event_of_an_author_must_start_the_chain() {
        let sid = "sr-FIRST";
        let mut b = SessionLogBuilder::new(sid.into(), SessionIdentityKey::from_bytes([5; 32]));
        let e0 = b.append(1, control_payload(sid)).unwrap();
        let e1 = b.append(2, control_payload(sid)).unwrap();
        // Dropping the first event leaves seq 1 as an author's first event.
        assert_eq!(
            verify_event_chain(sid, std::slice::from_ref(&e1)),
            Err(RecordVerifyError::SequenceMismatch {
                expected: 0,
                got: 1
            })
        );
        // A first event that claims a predecessor is a broken chain.
        let mut forged = e0.clone();
        forged.prev = Some([1; 32]);
        let key = SessionIdentityKey::from_bytes([5; 32]);
        forged.sig = key
            .sign(&forged.canonical_unsigned_bytes().unwrap())
            .to_vec();
        assert_eq!(
            verify_event_chain(sid, &[forged]),
            Err(RecordVerifyError::BrokenHashChain { seq: 0 })
        );
        // A repeated sequence number is a mismatch, a wrong prev a broken chain.
        assert_eq!(
            verify_event_chain(sid, &[e0.clone(), e0.clone()]),
            Err(RecordVerifyError::SequenceMismatch {
                expected: 1,
                got: 0
            })
        );
        let mut skewed = e1.clone();
        skewed.prev = Some(e1.event_hash().unwrap());
        skewed.sig = key
            .sign(&skewed.canonical_unsigned_bytes().unwrap())
            .to_vec();
        assert_eq!(
            verify_event_chain(sid, &[e0, skewed]),
            Err(RecordVerifyError::BrokenHashChain { seq: 1 })
        );
    }

    #[test]
    fn compare_peer_logs_reports_who_is_behind_with_counts() {
        let sid = "sr-CMP";
        let mut a = SessionLogBuilder::new(sid.into(), SessionIdentityKey::from_bytes([1; 32]));
        let a_events: Vec<_> = (0..3)
            .map(|i| a.append(i, control_payload(sid)).unwrap())
            .collect();
        let mut b = SessionLogBuilder::new(sid.into(), SessionIdentityKey::from_bytes([2; 32]));
        let b0 = b.append(9, control_payload(sid)).unwrap();
        let author_a = a_events[0].author;
        let author_b = b0.author;

        assert_eq!(
            compare_peer_logs(sid, &[], &[]).unwrap(),
            LogComparison::InSync
        );
        assert_eq!(
            compare_peer_logs(sid, &a_events[..1], &a_events[..3]).unwrap(),
            LogComparison::LocalBehind {
                author: author_a,
                local_count: 1,
                peer_count: 3
            }
        );
        assert_eq!(
            compare_peer_logs(sid, &a_events[..3], &a_events[..1]).unwrap(),
            LogComparison::PeerBehind {
                author: author_a,
                local_count: 3,
                peer_count: 1
            }
        );
        // The peer has an author we have never seen, in both directions of emptiness.
        assert_eq!(
            compare_peer_logs(sid, &[], std::slice::from_ref(&b0)).unwrap(),
            LogComparison::LocalBehind {
                author: author_b,
                local_count: 0,
                peer_count: 1
            }
        );
        let local = &a_events[..1];
        let peer = [a_events[0].clone(), b0.clone()];
        assert_eq!(
            compare_peer_logs(sid, local, &peer).unwrap(),
            LogComparison::LocalBehind {
                author: author_b,
                local_count: 0,
                peer_count: 1
            }
        );
        // We have an author the peer has not seen.
        assert_eq!(
            compare_peer_logs(sid, &peer, local).unwrap(),
            LogComparison::PeerBehind {
                author: author_b,
                local_count: 1,
                peer_count: 0
            }
        );
    }
}
