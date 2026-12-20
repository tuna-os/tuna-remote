//! Setup-message signaling exchanged over gossip before the media (iroh QUIC)
//! connection opens (`docs/protocol-sketch.md` §3, issue #3).
//!
//! The transport is pluggable behind [`SetupGossip`]; [`InMemoryGossip`] is the
//! in-process implementation used by tests and local harnesses. A live
//! `p2panda-net` gossip implementation plugs in behind the same trait (#18).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::pairing::PeerRole;

/// A setup message sent before the media connection opens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SetupMessage {
    /// Connection offer: the sender's iroh endpoint id.
    Offer {
        from: PeerRole,
        endpoint_id: [u8; 32],
    },
    /// Capability announcement.
    Capabilities {
        from: PeerRole,
        pointer: bool,
        keyboard: bool,
        h264_codecs: Vec<String>,
    },
    /// Current consent state as seen by the sender.
    ConsentState {
        from: PeerRole,
        view: bool,
        control: bool,
    },
    /// Session-key proof (`compute_session_proof`). The session group opens only
    /// after this verifies.
    SessionProof { from: PeerRole, proof: [u8; 32] },
}

impl SetupMessage {
    /// The role that sent this message.
    pub fn sender(&self) -> PeerRole {
        match self {
            Self::Offer { from, .. }
            | Self::Capabilities { from, .. }
            | Self::ConsentState { from, .. }
            | Self::SessionProof { from, .. } => *from,
        }
    }
}

/// Pluggable gossip abstraction keyed by the (confidential) pairing topic.
pub trait SetupGossip: Send + Sync {
    /// Broadcast `msg` on `topic`; delivered to the *other* role only.
    fn publish(&self, topic: [u8; 32], msg: SetupMessage);
    /// Pop the next message addressed to `role` on `topic`, if any.
    fn poll(&self, topic: [u8; 32], role: PeerRole) -> Option<SetupMessage>;
}

type Queues = HashMap<([u8; 32], u8), VecDeque<SetupMessage>>;

/// In-process gossip: one FIFO queue per (topic, receiving role).
#[derive(Clone, Default)]
pub struct InMemoryGossip {
    queues: Arc<Mutex<Queues>>,
}

impl InMemoryGossip {
    pub fn new() -> Self {
        Self::default()
    }
}

fn role_idx(r: PeerRole) -> u8 {
    match r {
        PeerRole::Helper => 0,
        PeerRole::Sharer => 1,
    }
}

impl SetupGossip for InMemoryGossip {
    fn publish(&self, topic: [u8; 32], msg: SetupMessage) {
        let to = match msg.sender() {
            PeerRole::Helper => PeerRole::Sharer,
            PeerRole::Sharer => PeerRole::Helper,
        };
        self.queues
            .lock()
            .unwrap()
            .entry((topic, role_idx(to)))
            .or_default()
            .push_back(msg);
    }

    fn poll(&self, topic: [u8; 32], role: PeerRole) -> Option<SetupMessage> {
        self.queues
            .lock()
            .unwrap()
            .get_mut(&(topic, role_idx(role)))
            .and_then(VecDeque::pop_front)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_reach_only_the_other_role_in_order() {
        let g = InMemoryGossip::new();
        let t = [7u8; 32];
        g.publish(
            t,
            SetupMessage::Offer {
                from: PeerRole::Helper,
                endpoint_id: [1; 32],
            },
        );
        g.publish(
            t,
            SetupMessage::ConsentState {
                from: PeerRole::Helper,
                view: false,
                control: false,
            },
        );
        assert!(g.poll(t, PeerRole::Helper).is_none());
        assert!(g.poll([8; 32], PeerRole::Sharer).is_none());
        assert!(matches!(
            g.poll(t, PeerRole::Sharer),
            Some(SetupMessage::Offer { .. })
        ));
        assert!(matches!(
            g.poll(t, PeerRole::Sharer),
            Some(SetupMessage::ConsentState { .. })
        ));
        assert!(g.poll(t, PeerRole::Sharer).is_none());
    }
}
