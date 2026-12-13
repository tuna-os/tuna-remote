# tuna-remote-protocol

Session record schema, pairing derivation, control-channel messages,
and audit events. This crate is the isolation boundary for the p2panda
dependency: all p2panda types live behind this crate's API, so swapping
the sync layer out is a contained change.

No implementation yet. See `docs/protocol-sketch.md`.
