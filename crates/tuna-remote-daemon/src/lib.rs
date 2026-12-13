//! Tuna Remote daemon: a systemd user service owning portal sessions,
//! PipeWire capture, libei input, the iroh endpoint, and the session
//! state machine.
//!
//! The daemon is a user service, not a Flatpak: it needs PipeWire,
//! D-Bus, and portal access the sandbox does not grant cleanly.
//! No implementation yet; the protocol sketch comes first.
//! See `docs/protocol-sketch.md` and `docs/security-model.md`.

#![forbid(unsafe_code)]
