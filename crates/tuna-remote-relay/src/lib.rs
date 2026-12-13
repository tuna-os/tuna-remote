//! Tuna Remote relay: an iroh relay plus discovery rendezvous,
//! deployable as a small server binary.
//!
//! Deferred: the first release uses iroh's public relays, and a
//! Tuna-hosted relay follows only if sessions need it. This crate
//! exists so the shape of that decision is visible in the tree.
//! No implementation yet. See `docs/security-model.md`.

#![forbid(unsafe_code)]
