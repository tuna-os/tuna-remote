//! Tuna Remote app: the GTK4/libadwaita helper and sharer UI.
//!
//! Talks to the daemon over D-Bus; owns no session state itself.
//! No implementation yet; the protocol sketch comes first.
//! See `docs/protocol-sketch.md` and `docs/security-model.md`.

#![forbid(unsafe_code)]
