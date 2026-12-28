//! Pairing code generation, normalization, cryptographic derivation, invitation
//! encryption/decryption, and mutual session-key proof.
//!
//! Matches `docs/protocol-sketch.md` §1 byte-for-byte.

use std::collections::HashSet;
use std::fmt;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Domain prefix for all v1 pairing derivations.
pub const DOMAIN_V1: &str = "tuna-remote/v1";

/// 32-character Crockford base32 alphabet (excludes `I`, `L`, `O`, `U`).
pub const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Length of an unformatted pairing code in characters (40 bits entropy).
pub const PAIRING_CODE_LEN: usize = 8;

/// Pairing code lifetime in milliseconds (10 minutes).
pub const PAIRING_TTL_MS: u64 = 600_000;

/// Length of a pairing epoch in milliseconds (1 hour); see [`pairing_epoch`].
pub const PAIRING_EPOCH_MS: u64 = 3_600_000;

/// Maximum clock skew tolerated when validating `issued_at` against local wall clock (30 seconds).
pub const MAX_CLOCK_SKEW_MS: u64 = 30_000;

/// Attempt cap per topic on the receiving daemon (Q1 resolved).
pub const MAX_FAILED_ATTEMPTS_PER_TOPIC: u32 = 5;

/// Single user-facing error message for all invalid/expired/missing code failures (#3, #8).
pub const USER_FACING_CODE_ERROR: &str = "that code did not work";

/// Argon2id parameters (Q2 resolved).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (default: 64 MiB = 65536 KiB).
    pub memory_kib: u32,
    /// Time cost / iterations (default: 3).
    pub time_cost: u32,
    /// Parallelism / lanes (default: 4).
    pub parallelism: u32,
}

impl Argon2Params {
    /// Default parameters from `docs/protocol-sketch.md` §1 (64 MiB, t=3, p=4).
    pub const DEFAULT_MVP: Self = Self {
        memory_kib: 65_536,
        time_cost: 3,
        parallelism: 4,
    };

    /// Low-spec fallback parameters if slowest hardware exceeds 400 ms (32 MiB, t=3, p=2).
    pub const LOW_SPEC_FALLBACK: Self = Self {
        memory_kib: 32_768,
        time_cost: 3,
        parallelism: 2,
    };

    /// Fast parameters strictly for deterministic unit tests that do not test KDF cost.
    pub const TEST_FAST: Self = Self {
        memory_kib: 1_024,
        time_cost: 1,
        parallelism: 1,
    };
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self::DEFAULT_MVP
    }
}

/// Errors arising from pairing code parsing, derivation, invitation handling, or session proofs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PairingError {
    #[error("invalid pairing code length: expected {PAIRING_CODE_LEN} characters, got {0}")]
    InvalidCodeLength(usize),

    #[error("invalid character '{0}' in pairing code (Crockford base32 rejects I, L, O, U)")]
    InvalidCodeChar(char),

    #[error("argon2id key derivation failed: {0}")]
    KdfFailed(String),

    #[error("invitation encryption failed")]
    EncryptFailed,

    #[error("invitation decryption or authentication failed")]
    DecryptFailed,

    #[error("unsupported invitation version: {0}")]
    UnsupportedVersion(u8),

    #[error("malformed invitation payload")]
    MalformedInvitation,

    #[error("invitation has expired")]
    Expired,

    #[error("invitation has already been used")]
    AlreadyUsed,

    #[error("attempt limit exceeded for this topic")]
    AttemptLimitExceeded,

    #[error("session key proof verification failed")]
    SessionProofMismatch,
}

/// An 8-character Crockford base32 pairing code (40 bits entropy), zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PairingCode {
    raw: String,
}

impl PairingCode {
    /// Generate a fresh random 8-character Crockford base32 pairing code using OS CSPRNG.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 5];
        OsRng.fill_bytes(&mut bytes);
        Self::from_entropy_bytes(bytes)
    }

    /// Deterministic constructor from 5 entropy bytes (40 bits).
    pub fn from_entropy_bytes(bytes: [u8; 5]) -> Self {
        let mut val: u64 = 0;
        for b in bytes {
            val = (val << 8) | u64::from(b);
        }
        let mut chars = String::with_capacity(PAIRING_CODE_LEN);
        for shift in (0..PAIRING_CODE_LEN).rev() {
            let idx = ((val >> (shift * 5)) & 0x1F) as usize;
            chars.push(CROCKFORD_ALPHABET[idx] as char);
        }
        Self { raw: chars }
    }

    /// Parse and normalize user input: strips whitespace/hyphens, uppercases,
    /// and strictly rejects ambiguous `I`, `L`, `O`, `U` and non-Crockford symbols.
    pub fn parse(input: &str) -> Result<Self, PairingError> {
        let mut normalized = String::with_capacity(PAIRING_CODE_LEN);
        for ch in input.chars() {
            if ch == '-' || ch.is_ascii_whitespace() {
                continue;
            }
            let up = ch.to_ascii_uppercase();
            if !up.is_ascii() || !CROCKFORD_ALPHABET.contains(&(up as u8)) {
                return Err(PairingError::InvalidCodeChar(ch));
            }
            normalized.push(up);
        }
        if normalized.len() != PAIRING_CODE_LEN {
            return Err(PairingError::InvalidCodeLength(normalized.len()));
        }
        Ok(Self { raw: normalized })
    }

    /// Unformatted canonical 8-character uppercase string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Human-readable grouped format (`XXXX-XXXX`).
    pub fn formatted(&self) -> String {
        format!("{}-{}", &self.raw[..4], &self.raw[4..])
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingCode([REDACTED])")
    }
}

/// Derived pairing secrets computed identically by helper and sharer.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairingKeys {
    #[zeroize(skip)]
    pub topic: [u8; 32],
    pub enc_key: [u8; 32],
}

impl fmt::Debug for PairingKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingKeys")
            .field("topic", &hex::encode(self.topic))
            .field("enc_key", &"[REDACTED]")
            .finish()
    }
}

/// The hour a code belongs to: whole hours since the Unix epoch.
pub const fn pairing_epoch(unix_ms: u64) -> u64 {
    unix_ms / PAIRING_EPOCH_MS
}

/// The hours in which a code that is still valid at `now_ms` can have been issued, newest
/// first. This is one hour, or two around the turn of the hour.
pub fn pairing_epochs_at(now_ms: u64) -> Vec<u64> {
    let newest = pairing_epoch(now_ms.saturating_add(MAX_CLOCK_SKEW_MS));
    let oldest = pairing_epoch(now_ms.saturating_sub(PAIRING_TTL_MS));
    (oldest..=newest).rev().collect()
}

fn labelled_hash(label: &[u8], input: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_V1.as_bytes());
    hasher.update(label);
    hasher.update(input);
    *hasher.finalize().as_bytes()
}

/// `root = Argon2id(password = code, salt = BLAKE3(domain || "/pairing-salt/" || epoch))`
///
/// Everything that leaves this computer is derived from `root`, never from the code
/// itself. Peers in the discovery network can test guesses against the topic offline, and
/// the code has only 40 bits, so each guess must cost an Argon2id run. The hour in the
/// salt means that a table of all codes would be useless an hour later.
fn derive_root(
    code: &PairingCode,
    epoch: u64,
    params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, PairingError> {
    let salt = labelled_hash(b"/pairing-salt/", &epoch.to_be_bytes());
    let argon_params = Params::new(
        params.memory_kib,
        params.time_cost,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| PairingError::KdfFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(code.as_str().as_bytes(), &salt, out.as_mut())
        .map_err(|e| PairingError::KdfFailed(e.to_string()))?;
    Ok(out)
}

/// Derive `topic` and `enc_key` from a pairing code and the hour it was issued in
/// (see [`pairing_epoch`]).
pub fn derive_pairing_keys(
    code: &PairingCode,
    epoch: u64,
    params: Argon2Params,
) -> Result<PairingKeys, PairingError> {
    let root = derive_root(code, epoch, params)?;
    Ok(PairingKeys {
        topic: labelled_hash(b"/discovery/", root.as_ref()),
        enc_key: labelled_hash(b"/invitation-key/", root.as_ref()),
    })
}

/// Benchmark Argon2id key derivation latency on the current machine (Q2 helper).
pub fn benchmark_argon2id(params: Argon2Params) -> Result<Duration, PairingError> {
    let code = PairingCode::from_entropy_bytes([0x12, 0x34, 0x56, 0x78, 0x9A]);
    let start = Instant::now();
    let _ = derive_pairing_keys(&code, 0, params)?;
    Ok(start.elapsed())
}

/// Generate a fresh `sr-...` Crockford-base32 session identifier from 128 random bits.
pub fn generate_session_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    encode_session_id(&bytes)
}

/// Encode 16 random bytes into a `sr-...` session ID (26 Crockford base32 characters).
pub fn encode_session_id(bytes: &[u8; 16]) -> String {
    let mut val = u128::from_be_bytes(*bytes);
    let mut chars = ['0'; 26];
    for i in (0..26).rev() {
        chars[i] = CROCKFORD_ALPHABET[(val & 0x1F) as usize] as char;
        val >>= 5;
    }
    let body: String = chars.into_iter().collect();
    format!("sr-{body}")
}

/// Invitation payload encrypted inside the discovery blob (`docs/protocol-sketch.md` §1).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvitationPayload {
    pub version: u8,
    pub session_id: String,
    pub helper_endpoint: [u8; 32],
    pub helper_identity: [u8; 32],
    pub session_key: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
}

impl Drop for InvitationPayload {
    fn drop(&mut self) {
        self.session_key.zeroize();
    }
}

impl fmt::Debug for InvitationPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationPayload")
            .field("version", &self.version)
            .field("session_id", &self.session_id)
            .field("helper_endpoint", &hex::encode(self.helper_endpoint))
            .field("helper_identity", &hex::encode(self.helper_identity))
            .field("session_key", &"[REDACTED]")
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl InvitationPayload {
    /// Construct a v1 invitation payload with standard 10-minute TTL.
    pub fn new(
        session_id: String,
        helper_endpoint: [u8; 32],
        helper_identity: [u8; 32],
        session_key: [u8; 32],
        issued_at: u64,
    ) -> Self {
        Self {
            version: 1,
            session_id,
            helper_endpoint,
            helper_identity,
            session_key,
            issued_at,
            expires_at: issued_at.saturating_add(PAIRING_TTL_MS),
        }
    }
}

/// Encrypted invitation blob published under `topic`: `24-byte nonce || XChaCha20-Poly1305 ciphertext`.
pub fn encrypt_invitation(
    keys: &PairingKeys,
    invitation: &InvitationPayload,
) -> Result<Vec<u8>, PairingError> {
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    encrypt_invitation_with_nonce(keys, invitation, nonce_bytes)
}

/// Deterministic encryption variant for pinned test vectors.
pub fn encrypt_invitation_with_nonce(
    keys: &PairingKeys,
    invitation: &InvitationPayload,
    nonce_bytes: [u8; 24],
) -> Result<Vec<u8>, PairingError> {
    let mut plaintext = Zeroizing::new(Vec::new());
    ciborium::ser::into_writer(invitation, &mut *plaintext)
        .map_err(|_| PairingError::EncryptFailed)?;

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys.enc_key));
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), plaintext.as_slice())
        .map_err(|_| PairingError::EncryptFailed)?;

    let mut blob = Vec::with_capacity(24 + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Decrypt and validate an invitation blob (version, expiry, and single-use replay guard).
pub fn decrypt_invitation(
    keys: &PairingKeys,
    blob: &[u8],
    now_ms: u64,
    replay_guard: Option<&mut UsedInvitationTracker>,
) -> Result<InvitationPayload, PairingError> {
    if blob.len() < 24 + 16 {
        return Err(PairingError::DecryptFailed);
    }
    let (nonce_bytes, ciphertext) = blob.split_at(24);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys.enc_key));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(XNonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| PairingError::DecryptFailed)?,
    );

    let invitation: InvitationPayload = ciborium::de::from_reader(plaintext.as_slice())
        .map_err(|_| PairingError::MalformedInvitation)?;

    if invitation.version != 1 {
        return Err(PairingError::UnsupportedVersion(invitation.version));
    }
    if invitation.expires_at < invitation.issued_at
        || invitation.expires_at - invitation.issued_at > PAIRING_TTL_MS
        || invitation.session_id.is_empty()
    {
        return Err(PairingError::MalformedInvitation);
    }
    if now_ms > invitation.expires_at
        || now_ms.saturating_add(MAX_CLOCK_SKEW_MS) < invitation.issued_at
    {
        return Err(PairingError::Expired);
    }
    if let Some(guard) = replay_guard {
        guard.mark_used(&keys.topic, &invitation.session_id)?;
    }

    Ok(invitation)
}

/// Tracks consumed topics/sessions to enforce single-use pairing codes.
#[derive(Default, Debug)]
pub struct UsedInvitationTracker {
    used_topics: HashSet<[u8; 32]>,
    used_sessions: HashSet<String>,
}

impl UsedInvitationTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_used(&mut self, topic: &[u8; 32], session_id: &str) -> Result<(), PairingError> {
        if self.used_topics.contains(topic) || self.used_sessions.contains(session_id) {
            return Err(PairingError::AlreadyUsed);
        }
        self.used_topics.insert(*topic);
        self.used_sessions.insert(session_id.to_owned());
        Ok(())
    }

    /// Undo [`Self::mark_used`] for an invitation that led to no session.
    pub fn release(&mut self, topic: &[u8; 32], session_id: &str) {
        self.used_topics.remove(topic);
        self.used_sessions.remove(session_id);
    }

    pub fn is_topic_used(&self, topic: &[u8; 32]) -> bool {
        self.used_topics.contains(topic)
    }
}

/// Role in the session-key mutual authentication proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerRole {
    Helper,
    Sharer,
}

impl PeerRole {
    fn as_tag(self) -> &'static [u8] {
        match self {
            PeerRole::Helper => b"helper",
            PeerRole::Sharer => b"sharer",
        }
    }
}

/// `BLAKE3("tuna-remote/v1/session-proof" || session_key || own_role || peer_endpoint_id)`
pub fn compute_session_proof(
    session_key: &[u8; 32],
    prover_role: PeerRole,
    peer_endpoint_id: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_V1.as_bytes());
    hasher.update(b"/session-proof");
    hasher.update(session_key);
    hasher.update(prover_role.as_tag());
    hasher.update(peer_endpoint_id);
    *hasher.finalize().as_bytes()
}

/// Constant-time verification of a peer's session-key proof.
pub fn verify_session_proof(
    session_key: &[u8; 32],
    expected_prover_role: PeerRole,
    verifier_endpoint_id: &[u8; 32],
    received_proof: &[u8; 32],
) -> Result<(), PairingError> {
    let expected = compute_session_proof(session_key, expected_prover_role, verifier_endpoint_id);
    if bool::from(expected.ct_eq(received_proof)) {
        Ok(())
    } else {
        Err(PairingError::SessionProofMismatch)
    }
}

/// Per-topic failed attempt cap (Q1: 5 failed joins per topic).
#[derive(Debug, Default)]
pub struct AttemptLimiter {
    failures: std::collections::HashMap<[u8; 32], u32>,
}

impl AttemptLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_allowed(&self, topic: &[u8; 32]) -> Result<(), PairingError> {
        let count = self.failures.get(topic).copied().unwrap_or(0);
        if count >= MAX_FAILED_ATTEMPTS_PER_TOPIC {
            Err(PairingError::AttemptLimitExceeded)
        } else {
            Ok(())
        }
    }

    pub fn record_failure(&mut self, topic: &[u8; 32]) -> u32 {
        let entry = self.failures.entry(*topic).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    pub fn failure_count(&self, topic: &[u8; 32]) -> u32 {
        self.failures.get(topic).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The epoch of 1_700_000_000_000 ms, the time used in these tests.
    const EPOCH: u64 = pairing_epoch(1_700_000_000_000);

    #[test]
    fn crockford_parser_normalizes_and_rejects_ambiguous_chars() {
        let parsed = PairingCode::parse("7k3q-9f2m").expect("valid code");
        assert_eq!(parsed.as_str(), "7K3Q9F2M");
        assert_eq!(parsed.formatted(), "7K3Q-9F2M");

        let spaced = PairingCode::parse("  7K3Q 9F2M ").expect("whitespace allowed");
        assert_eq!(spaced.as_str(), "7K3Q9F2M");

        for bad in ['I', 'L', 'O', 'U', 'i', 'l', 'o', 'u'] {
            let input = format!("7K3Q9F2{bad}");
            assert!(matches!(
                PairingCode::parse(&input),
                Err(PairingError::InvalidCodeChar(_))
            ));
        }
        assert!(matches!(
            PairingCode::parse("7K3Q-9F2"),
            Err(PairingError::InvalidCodeLength(7))
        ));
    }

    #[test]
    fn pinned_pairing_derivation_test_vectors() {
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let keys = derive_pairing_keys(&code, EPOCH, Argon2Params::TEST_FAST).unwrap();
        assert_eq!(EPOCH, 472_222);
        assert_eq!(
            hex::encode(keys.topic),
            "8c21ad89d3c842f40c9b328c03a1fea26a817e7141f1f46e26f2b58e1f099330"
        );
        assert_eq!(
            hex::encode(keys.enc_key),
            "b2a684a465061bb2621ac5954538c12c0cc9cc40bc4a6eba69e15b07a2e333b0"
        );
    }

    /// The topic is visible to peers in the discovery network, who can test guesses
    /// against it. It must depend on the KDF cost, or the 40-bit code falls to a fast hash.
    #[test]
    fn topic_goes_through_the_slow_kdf_and_changes_every_hour() {
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let keys = derive_pairing_keys(&code, EPOCH, Argon2Params::TEST_FAST).unwrap();
        let costlier = Argon2Params {
            time_cost: Argon2Params::TEST_FAST.time_cost + 1,
            ..Argon2Params::TEST_FAST
        };
        let other_cost = derive_pairing_keys(&code, EPOCH, costlier).unwrap();
        assert_ne!(keys.topic, other_cost.topic);
        let next_hour = derive_pairing_keys(&code, EPOCH + 1, Argon2Params::TEST_FAST).unwrap();
        assert_ne!(keys.topic, next_hour.topic);
        assert_ne!(keys.enc_key, next_hour.enc_key);
        assert_ne!(keys.topic, keys.enc_key);
    }

    #[test]
    fn every_valid_code_is_covered_by_the_epochs_to_try() {
        let hour = EPOCH * PAIRING_EPOCH_MS;
        assert_eq!(pairing_epochs_at(hour + PAIRING_EPOCH_MS / 2), [EPOCH]);
        assert_eq!(pairing_epochs_at(hour + 1), [EPOCH, EPOCH - 1]);
        for now in (hour..hour + PAIRING_EPOCH_MS).step_by(10_000) {
            let epochs = pairing_epochs_at(now);
            assert!(epochs.len() <= 2);
            for issued in [now - PAIRING_TTL_MS, now, now + MAX_CLOCK_SKEW_MS] {
                assert!(epochs.contains(&pairing_epoch(issued)), "{now} {issued}");
            }
        }
    }

    #[test]
    fn invitation_roundtrip_expiry_and_single_use_rejection() {
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let keys = derive_pairing_keys(&code, EPOCH, Argon2Params::TEST_FAST).unwrap();
        let inv = InvitationPayload::new(
            encode_session_id(&[0xAB; 16]),
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
            1_700_000_000_000,
        );
        let blob = encrypt_invitation(&keys, &inv).unwrap();

        let mut tracker = UsedInvitationTracker::new();
        let decrypted =
            decrypt_invitation(&keys, &blob, 1_700_000_005_000, Some(&mut tracker)).unwrap();
        assert_eq!(decrypted.session_id, inv.session_id);
        assert_eq!(decrypted.session_key, [0x33; 32]);

        // Reused code rejected
        assert_eq!(
            decrypt_invitation(&keys, &blob, 1_700_000_010_000, Some(&mut tracker)),
            Err(PairingError::AlreadyUsed)
        );

        // Expired code rejected (> 10 minutes)
        assert_eq!(
            decrypt_invitation(&keys, &blob, 1_700_000_600_001, None),
            Err(PairingError::Expired)
        );

        // Wrong code fails authentication
        let wrong_code = PairingCode::parse("7K3Q-9F2N").unwrap();
        let wrong_keys = derive_pairing_keys(&wrong_code, EPOCH, Argon2Params::TEST_FAST).unwrap();
        assert_eq!(
            decrypt_invitation(&wrong_keys, &blob, 1_700_000_005_000, None),
            Err(PairingError::DecryptFailed)
        );
    }

    #[test]
    fn session_key_proof_bidirectional_and_topic_only_guesser_fails() {
        let session_key = [0x44; 32];
        let helper_ep = [0xAA; 32];
        let sharer_ep = [0xBB; 32];

        let helper_proof = compute_session_proof(&session_key, PeerRole::Helper, &sharer_ep);
        let sharer_proof = compute_session_proof(&session_key, PeerRole::Sharer, &helper_ep);

        verify_session_proof(&session_key, PeerRole::Helper, &sharer_ep, &helper_proof).unwrap();
        verify_session_proof(&session_key, PeerRole::Sharer, &helper_ep, &sharer_proof).unwrap();

        // Topic-only guesser without session_key cannot forge proof
        let guessed_key = [0x99; 32];
        let forged = compute_session_proof(&guessed_key, PeerRole::Sharer, &helper_ep);
        assert_eq!(
            verify_session_proof(&session_key, PeerRole::Sharer, &helper_ep, &forged),
            Err(PairingError::SessionProofMismatch)
        );
        // Role reflection fails
        assert_eq!(
            verify_session_proof(&session_key, PeerRole::Helper, &sharer_ep, &sharer_proof),
            Err(PairingError::SessionProofMismatch)
        );
    }

    #[test]
    fn attempt_limiter_blocks_after_five_failures() {
        let topic = [0x17; 32];
        let mut limiter = AttemptLimiter::new();
        for i in 1..=5 {
            limiter.check_allowed(&topic).unwrap();
            assert_eq!(limiter.record_failure(&topic), i);
        }
        assert_eq!(
            limiter.check_allowed(&topic),
            Err(PairingError::AttemptLimitExceeded)
        );
        assert_eq!(limiter.failure_count(&topic), 5);
    }

    #[test]
    fn code_generation_benchmark_and_blob_malformed_checks() {
        let generated = PairingCode::generate();
        assert_eq!(generated.as_str().len(), PAIRING_CODE_LEN);
        assert_eq!(
            PairingCode::parse(&generated.formatted()).unwrap(),
            generated
        );

        let sid = generate_session_id();
        assert!(sid.starts_with("sr-"));

        // Fast KDF benchmark smoke
        assert!(benchmark_argon2id(Argon2Params::TEST_FAST).is_ok());
        assert_eq!(Argon2Params::default(), Argon2Params::DEFAULT_MVP);

        // Reject unsupported invitation version
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let keys = derive_pairing_keys(&code, EPOCH, Argon2Params::TEST_FAST).unwrap();
        let mut inv = InvitationPayload::new(sid, [1; 32], [2; 32], [3; 32], 1_700_000_000_000);
        inv.version = 99;
        let blob = encrypt_invitation(&keys, &inv).unwrap();
        assert_eq!(
            decrypt_invitation(&keys, &blob, 1_700_000_001_000, None),
            Err(PairingError::UnsupportedVersion(99))
        );

        let mut tracker = UsedInvitationTracker::new();
        assert!(!tracker.is_topic_used(&keys.topic));
        tracker.mark_used(&keys.topic, "sr-1").unwrap();
        assert!(tracker.is_topic_used(&keys.topic));
    }

    #[test]
    fn tampered_or_truncated_invitation_blob_is_undecryptable() {
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let keys = derive_pairing_keys(&code, EPOCH, Argon2Params::TEST_FAST).unwrap();
        let inv = InvitationPayload::new(
            encode_session_id(&[0xAB; 16]),
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
            1_700_000_000_000,
        );
        let blob = encrypt_invitation(&keys, &inv).unwrap();
        let now = 1_700_000_001_000;

        let mut flipped = blob.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert_eq!(
            decrypt_invitation(&keys, &flipped, now, None),
            Err(PairingError::DecryptFailed)
        );

        let mut bad_nonce = blob.clone();
        bad_nonce[0] ^= 0x01;
        assert_eq!(
            decrypt_invitation(&keys, &bad_nonce, now, None),
            Err(PairingError::DecryptFailed)
        );

        assert_eq!(
            decrypt_invitation(&keys, &blob[..blob.len() - 1], now, None),
            Err(PairingError::DecryptFailed)
        );
        assert_eq!(
            decrypt_invitation(&keys, &[], now, None),
            Err(PairingError::DecryptFailed)
        );
    }

    // ---- Mutation-testing pins (issue #104) ----

    #[test]
    fn code_bytes_map_to_pinned_crockford_digits() {
        let code = |b: [u8; 5]| PairingCode::from_entropy_bytes(b);
        assert_eq!(code([0x12, 0x34, 0x56, 0x78, 0x9A]).as_str(), "28T5CY4T");
        assert_eq!(code([0; 5]).as_str(), "00000000");
        assert_eq!(code([0xFF; 5]).as_str(), "ZZZZZZZZ");
        // The lowest and highest of the 40 bits land in the last and first digit.
        assert_eq!(code([0, 0, 0, 0, 1]).as_str(), "00000001");
        assert_eq!(code([0x80, 0, 0, 0, 0]).as_str(), "G0000000");
    }

    #[test]
    fn session_ids_are_pinned_26_digit_crockford() {
        assert_eq!(encode_session_id(&[0; 16]), "sr-00000000000000000000000000");
        assert_eq!(
            encode_session_id(&[0xFF; 16]),
            "sr-7ZZZZZZZZZZZZZZZZZZZZZZZZZ"
        );
        let mut seq = [0u8; 16];
        for (i, b) in seq.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(encode_session_id(&seq), "sr-00041061050R3GG28A1C60T3GF");
        assert_eq!(generate_session_id().len(), 3 + 26);
    }

    #[test]
    fn benchmark_measures_a_real_derivation() {
        assert!(benchmark_argon2id(Argon2Params::TEST_FAST).unwrap() > Duration::ZERO);
    }

    #[test]
    fn debug_output_names_public_values_and_hides_secrets() {
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        let shown = format!("{code:?}");
        assert!(
            shown.contains("REDACTED") && !shown.contains("7K3Q"),
            "{shown}"
        );

        let keys = derive_pairing_keys(&code, EPOCH, Argon2Params::TEST_FAST).unwrap();
        let shown = format!("{keys:?}");
        assert!(shown.contains(&hex::encode(keys.topic)), "{shown}");
        assert!(shown.contains("REDACTED"), "{shown}");
        assert!(!shown.contains(&hex::encode(keys.enc_key)), "{shown}");

        let inv = InvitationPayload::new("sr-DBG".into(), [0x11; 32], [0x22; 32], [0x33; 32], 5);
        let shown = format!("{inv:?}");
        assert!(shown.contains("sr-DBG") && shown.contains(&hex::encode([0x11u8; 32])));
        assert!(shown.contains("REDACTED"), "{shown}");
        assert!(!shown.contains(&hex::encode([0x33u8; 32])), "{shown}");
    }

    fn keys_for_tests() -> PairingKeys {
        let code = PairingCode::parse("7K3Q-9F2M").unwrap();
        derive_pairing_keys(&code, EPOCH, Argon2Params::TEST_FAST).unwrap()
    }

    const T0: u64 = 1_700_000_000_000;

    fn blob_for(keys: &PairingKeys, mutate: impl FnOnce(&mut InvitationPayload)) -> Vec<u8> {
        let mut inv = InvitationPayload::new("sr-EDGE".into(), [1; 32], [2; 32], [3; 32], T0);
        mutate(&mut inv);
        encrypt_invitation(keys, &inv).unwrap()
    }

    #[test]
    fn invitation_with_empty_plaintext_is_malformed_not_undecryptable() {
        // 24-byte nonce + 16-byte tag is the shortest blob that can authenticate.
        let keys = keys_for_tests();
        let nonce = [7u8; 24];
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys.enc_key));
        let mut blob = nonce.to_vec();
        blob.extend(
            cipher
                .encrypt(XNonce::from_slice(&nonce), &b""[..])
                .unwrap(),
        );
        assert_eq!(blob.len(), 40);
        assert_eq!(
            decrypt_invitation(&keys, &blob, T0, None),
            Err(PairingError::MalformedInvitation)
        );
    }

    #[test]
    fn invitation_lifetime_bounds_are_exact() {
        let keys = keys_for_tests();
        let decrypt = |blob: &[u8]| decrypt_invitation(&keys, blob, T0, None);

        // Zero lifetime and the full TTL are both accepted.
        assert!(decrypt(&blob_for(&keys, |i| i.expires_at = i.issued_at)).is_ok());
        assert!(decrypt(&blob_for(&keys, |i| i.expires_at = T0 + PAIRING_TTL_MS)).is_ok());
        // One millisecond more than the TTL, or expiry before issue, is malformed.
        assert_eq!(
            decrypt(&blob_for(&keys, |i| i.expires_at = T0 + PAIRING_TTL_MS + 1)),
            Err(PairingError::MalformedInvitation)
        );
        assert_eq!(
            decrypt(&blob_for(&keys, |i| i.expires_at = T0 - 1)),
            Err(PairingError::MalformedInvitation)
        );
        // A long lifetime is malformed even when the end is far above the start.
        assert_eq!(
            decrypt(&blob_for(&keys, |i| i.expires_at = 3 * T0)),
            Err(PairingError::MalformedInvitation)
        );
        // An empty session id is malformed on its own.
        assert_eq!(
            decrypt(&blob_for(&keys, |i| i.session_id.clear())),
            Err(PairingError::MalformedInvitation)
        );
    }

    #[test]
    fn invitation_time_window_edges_are_exact() {
        let keys = keys_for_tests();
        let blob = blob_for(&keys, |_| {});
        let at = |now: u64| decrypt_invitation(&keys, &blob, now, None);

        // Valid through the last millisecond of the TTL, expired one later.
        assert!(at(T0 + PAIRING_TTL_MS).is_ok());
        assert_eq!(at(T0 + PAIRING_TTL_MS + 1), Err(PairingError::Expired));
        // A clock up to MAX_CLOCK_SKEW_MS behind the issuer is tolerated, more is not.
        assert!(at(T0 - MAX_CLOCK_SKEW_MS).is_ok());
        assert_eq!(at(T0 - MAX_CLOCK_SKEW_MS - 1), Err(PairingError::Expired));
        assert_eq!(at(0), Err(PairingError::Expired));
    }

    #[test]
    fn replay_guard_rejects_a_reused_topic_or_session_alone_and_release_reopens() {
        let (t1, t2) = ([1u8; 32], [2u8; 32]);
        let mut tracker = UsedInvitationTracker::new();
        tracker.mark_used(&t1, "sr-A").unwrap();
        assert_eq!(
            tracker.mark_used(&t1, "sr-B"),
            Err(PairingError::AlreadyUsed)
        );
        assert_eq!(
            tracker.mark_used(&t2, "sr-A"),
            Err(PairingError::AlreadyUsed)
        );
        tracker.mark_used(&t2, "sr-C").unwrap();

        tracker.release(&t1, "sr-A");
        assert!(!tracker.is_topic_used(&t1));
        assert!(tracker.is_topic_used(&t2));
        tracker.mark_used(&t1, "sr-A").unwrap();
    }

    #[test]
    fn decrypt_marks_the_invitation_used_only_on_success() {
        let keys = keys_for_tests();
        let blob = blob_for(&keys, |_| {});
        let mut tracker = UsedInvitationTracker::new();
        assert_eq!(
            decrypt_invitation(&keys, &blob, T0 + PAIRING_TTL_MS + 1, Some(&mut tracker)),
            Err(PairingError::Expired)
        );
        assert!(!tracker.is_topic_used(&keys.topic));
        decrypt_invitation(&keys, &blob, T0, Some(&mut tracker)).unwrap();
        assert!(tracker.is_topic_used(&keys.topic));
    }

    #[test]
    fn session_proof_is_bound_to_key_role_and_endpoint() {
        let (key, ep) = ([0x44u8; 32], [0xAAu8; 32]);
        let proof = compute_session_proof(&key, PeerRole::Helper, &ep);
        assert_ne!(proof, [0; 32]);
        assert_ne!(proof, [1; 32]);
        assert_ne!(proof, compute_session_proof(&key, PeerRole::Sharer, &ep));
        assert_ne!(
            proof,
            compute_session_proof(&key, PeerRole::Helper, &[0xBB; 32])
        );
        assert_ne!(
            proof,
            compute_session_proof(&[0x45; 32], PeerRole::Helper, &ep)
        );
        verify_session_proof(&key, PeerRole::Helper, &ep, &proof).unwrap();
        for wrong in [[0u8; 32], [1u8; 32]] {
            assert_eq!(
                verify_session_proof(&key, PeerRole::Helper, &ep, &wrong),
                Err(PairingError::SessionProofMismatch)
            );
        }
    }

    #[test]
    fn attempt_limiter_counts_per_topic() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let mut limiter = AttemptLimiter::new();
        assert_eq!(limiter.failure_count(&a), 0);
        for i in 1..MAX_FAILED_ATTEMPTS_PER_TOPIC {
            assert_eq!(limiter.record_failure(&a), i);
            assert_eq!(limiter.failure_count(&a), i);
            limiter.check_allowed(&a).unwrap();
        }
        assert_eq!(limiter.failure_count(&b), 0);
        assert_eq!(limiter.record_failure(&a), MAX_FAILED_ATTEMPTS_PER_TOPIC);
        assert_eq!(
            limiter.check_allowed(&a),
            Err(PairingError::AttemptLimitExceeded)
        );
        limiter.check_allowed(&b).unwrap();
    }

    #[test]
    fn blobs_shorter_than_nonce_plus_tag_are_rejected_without_panicking() {
        let keys = keys_for_tests();
        for len in 0..40 {
            assert_eq!(
                decrypt_invitation(&keys, &vec![0u8; len], T0, None),
                Err(PairingError::DecryptFailed),
                "len {len}"
            );
        }
    }
}
