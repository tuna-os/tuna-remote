//! Session record schema, pairing derivation, control-channel messages,
//! and audit events for Tuna Remote.
//!
//! This crate is the isolation boundary for the p2panda dependency: all
//! p2panda types live behind this crate's API, so swapping the sync layer
//! out is a contained change. See `docs/protocol-sketch.md` and
//! `docs/security-model.md`. No implementation yet; the sketch comes first.

#![forbid(unsafe_code)]
