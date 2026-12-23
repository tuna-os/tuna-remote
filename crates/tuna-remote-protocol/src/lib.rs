//! Session record schema, pairing derivation, control-channel messages,
//! audit events, and p2panda isolation boundary for Remote.
//!
//! No crate outside `tuna-remote-protocol` imports `p2panda-*` directly.

#![forbid(unsafe_code)]

pub mod pairing;
pub mod record;
pub mod signaling;
pub mod state;
pub mod wire;

#[cfg(feature = "p2panda")]
pub mod p2panda_boundary;

pub use pairing::{
    benchmark_argon2id, compute_session_proof, decrypt_invitation, derive_pairing_keys,
    encode_session_id, encrypt_invitation, encrypt_invitation_with_nonce, generate_session_id,
    is_session_id, pairing_epoch, pairing_epochs_at, security_code, verify_session_proof,
    Argon2Params, AttemptLimiter, InvitationPayload, PairingCode, PairingError, PairingKeys,
    PeerRole, UsedInvitationTracker, CROCKFORD_ALPHABET, DOMAIN_V1, MAX_CLOCK_SKEW_MS,
    MAX_FAILED_ATTEMPTS_PER_TOPIC, PAIRING_CODE_LEN, PAIRING_EPOCH_MS, PAIRING_TTL_MS,
    USER_FACING_CODE_ERROR,
};
pub use record::{
    compare_peer_logs, encode_canonical_cbor, verify_event_chain, verify_single_event,
    ControlReleaseReason, EncryptedChatBlob, LogComparison, MediaMode, RecordVerifyError,
    SessionEndReason, SessionEvent, SessionEventPayload, SessionEventType, SessionIdentityKey,
    SessionLogBuilder,
};
pub use signaling::{InMemoryGossip, SetupGossip, SetupMessage};
pub use state::{ConsentTriad, SessionState, SessionStateMachine, StateError};
pub use wire::{
    decode_control_frame, decode_video_frame, encode_control_frame, encode_video_frame,
    ControlMessage, HandshakeProofFrame, InputEvent, VideoFramePacket, WireError,
    DEFAULT_PUBLIC_RELAYS, MAX_CHAT_TEXT_BYTES, MAX_CONTROL_FRAME_BYTES, MAX_VIDEO_FRAME_BYTES,
    RELAY_CONSENT_NOTICE, TUNA_REMOTE_ALPN, V1_LIMITS_NOTICE,
};
