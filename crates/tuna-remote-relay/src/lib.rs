//! Tuna Remote relay: an iroh relay plus discovery rendezvous,
//! deployable as a small server binary.
//!
//! Deferred: the first release uses iroh's public relays (`DEFAULT_PUBLIC_RELAYS`),
//! and a Tuna-hosted relay follows only if sessions need it.
//! See `docs/security-model.md`.

#![forbid(unsafe_code)]

use tuna_remote_protocol::{DEFAULT_PUBLIC_RELAYS, TUNA_REMOTE_ALPN};

/// Placeholder descriptor confirming the deferred relay policy matches the protocol crate.
pub fn deferred_relay_policy() -> (&'static [u8], &'static [&'static str]) {
    (TUNA_REMOTE_ALPN, DEFAULT_PUBLIC_RELAYS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_relay_policy_has_multiple_relays() {
        let (alpn, relays) = deferred_relay_policy();
        assert_eq!(alpn, b"tuna-remote/v1");
        assert!(relays.len() >= 2);
    }
}
