//! Tuna Remote in-sandbox daemon: confidential discovery, iroh transport,
//! Wayland portal sessions, PipeWire/GStreamer media, libei input, 3-point
//! consent/revocation, and local SQLite audit log + encrypted chat.

#![forbid(unsafe_code)]

pub mod audit;
pub mod discovery;
pub mod eis_input;
pub mod media;
pub mod pacing;
pub mod portal;
pub mod session;
pub mod transport;
pub mod tuna_desktop;

pub use audit::{
    decrypt_chat_event, encrypt_chat_payload, AuditError, LocalAuditStore, StoredSessionSummary,
    DEFAULT_RETENTION_DAYS,
};
pub use discovery::{
    DiscoveryError, DiscoveryService, InMemoryRendezvous, P2pandaNetRendezvous, RendezvousBackend,
};
pub use media::{
    select_h264_decoder, select_h264_encoder_description, validate_untrusted_video_packet,
    DecodedFrame, MediaError,
};
pub use portal::{AshpdPortalBackend, MockPortalBackend, PortalBackend, PortalError, PortalGrant};
pub use session::{now_unix_ms, DaemonSession, SessionError};
pub use transport::{AuthenticatedChannel, RelayPolicy, SessionEndpoint, TransportError};
pub use tuna_desktop::{
    detect_desktop_flavor, probe_desktop_capabilities, DesktopCapabilities, DesktopFlavor,
};
pub use tuna_remote_protocol::p2panda_boundary::live::{
    bootstrap_from_sources, default_bootstrap, default_relays, parse_bootstrap_list,
    require_bootstrap, BootstrapAddr, BootstrapPeer, LiveNodeConfig, LiveRendezvousNode,
    BOOTSTRAP_ENV, DEFAULT_BOOTSTRAP_PEERS,
};
