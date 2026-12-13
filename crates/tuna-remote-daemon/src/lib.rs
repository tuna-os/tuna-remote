//! Tuna Remote in-sandbox daemon: confidential discovery, iroh transport,
//! Wayland portal sessions, PipeWire/GStreamer media, libei input, 3-point
//! consent/revocation, and local SQLite audit log + encrypted chat.

#![forbid(unsafe_code)]

pub mod audit;
pub mod discovery;
pub mod media;
pub mod portal;
pub mod session;
pub mod transport;
pub mod tuna_desktop;

pub use audit::{
    AuditError, DEFAULT_RETENTION_DAYS, LocalAuditStore, StoredSessionSummary, decrypt_chat_event,
    encrypt_chat_payload,
};
pub use discovery::{DiscoveryError, DiscoveryService, InMemoryRendezvous, RendezvousBackend};
pub use media::{DecodedFrame, MediaError, select_h264_encoder_description, validate_untrusted_video_packet};
pub use portal::{AshpdPortalBackend, MockPortalBackend, PortalBackend, PortalError, PortalGrant};
pub use session::{DaemonSession, SessionError, now_unix_ms};
pub use transport::{AuthenticatedChannel, RelayPolicy, SessionEndpoint, TransportError};
pub use tuna_desktop::{DesktopCapabilities, DesktopFlavor, detect_desktop_flavor, probe_desktop_capabilities};
