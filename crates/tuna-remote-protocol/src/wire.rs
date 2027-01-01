//! Bounded wire messages, relay policy constants, and plain-language consent copy.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Hard upper bound for any serialized control or chat CBOR packet (64 KiB).
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;

/// Hard upper bound for a single encoded video frame packet (8 MiB).
pub const MAX_VIDEO_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Hard upper bound for a UTF-8 chat message in bytes.
pub const MAX_CHAT_TEXT_BYTES: usize = 4096;

/// ALPN identifier for Tuna Remote's iroh QUIC transport.
pub const TUNA_REMOTE_ALPN: &[u8] = b"tuna-remote/v1";

/// Default public iroh relays used in v1 (Q7: `>= 2` public relays for no single SPOF).
pub const DEFAULT_PUBLIC_RELAYS: &[&str] = &[
    "https://use1-1.relay.n0.iroh.link.",
    "https://usw1-1.relay.n0.iroh.link.",
    "https://euc1-1.relay.n0.iroh.link.",
    "https://aps1-1.relay.n0.iroh.link.",
];

/// Plain-language consent notice shown on both helper and sharer surfaces (`docs/security-model.md` §3).
pub const RELAY_CONSENT_NOTICE: &str =
    "Tuna Remote tries to connect your computers directly first. \
If your home router blocks a direct connection, encrypted traffic passes through a public relay \
server run by n0 (iroh). Nothing is sent until you start helping or sharing. From then until the \
session ends, Tuna Remote stays in contact with a relay, so that the other computer can find \
yours. The relay can see your internet address, that these temporary IDs \
connected, when, and how much data moved—it can never see your screen, mouse, keyboard, chat \
messages, or pairing code.";

/// Honest notice for v1 missing capabilities (`tuna-desktop#358` and planned LAN-only mode).
pub const V1_LIMITS_NOTICE: &str =
    "Screen sharing and mouse/keyboard control work only while your \
screen is unlocked. Clipboard sync, touch input, file transfer, and LAN-only mode are not \
included in this version.";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WireError {
    #[error("frame exceeds maximum allowed size ({len} > {max})")]
    FrameTooLarge { len: usize, max: usize },

    #[error("chat message exceeds maximum allowed length ({len} > {MAX_CHAT_TEXT_BYTES})")]
    ChatTooLong { len: usize },

    #[error("wire CBOR encode/decode error: {0}")]
    Codec(String),
}

/// Session-key proof frame exchanged immediately over QUIC before any stream opens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeProofFrame {
    pub version: u8,
    pub session_id: String,
    pub sender_endpoint: [u8; 32],
    pub sender_identity: [u8; 32],
    pub sender_x25519: [u8; 32],
    pub proof: [u8; 32],
}

/// Control-channel messages exchanged after mutual session-key authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    CapabilityAnnounce {
        pointer: bool,
        keyboard: bool,
        h264_codecs: Vec<String>,
        tuna_desktop_session: bool,
    },
    ViewRequest,
    ViewConsent {
        granted: bool,
        reason: String,
    },
    ControlRequest,
    ControlConsent {
        granted: bool,
    },
    ControlRelease {
        reason: String,
    },
    Input(InputEvent),
    ChatSync {
        event: crate::record::SessionEvent,
    },
    AuditSyncRequest,
    AuditSyncBatch {
        events: Vec<crate::record::SessionEvent>,
    },
    SessionEnd {
        revoked: bool,
        reason: String,
    },
}

/// Pointer + keyboard only input events (`docs/protocol-sketch.md` §4; touch/keysym excluded).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum InputEvent {
    PointerMotionAbsolute {
        /// Normalized coordinates in [0.0, 1.0].
        x_norm: f64,
        y_norm: f64,
    },
    PointerButton {
        /// Linux evdev button code (e.g. BTN_LEFT = 0x110).
        button: u32,
        pressed: bool,
    },
    /// Scroll distance in logical pixels; one mouse wheel notch is 10.
    PointerAxis {
        /// Positive scrolls right.
        dx: f64,
        /// Positive scrolls down.
        dy: f64,
    },
    KeyboardKey {
        /// Linux evdev keycode.
        keycode: u32,
        pressed: bool,
    },
}

impl Eq for InputEvent {}

/// Bounded H.264 encoded video frame packet sent over the unidirectional media stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoFramePacket {
    pub seq: u64,
    pub pts_us: u64,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
    #[serde(with = "serde_bytes")]
    pub h264_au: Vec<u8>,
}

/// Decode a `HandshakeProofFrame` from the bytes of a peer that has not proven anything yet.
pub fn decode_handshake_frame(bytes: &[u8]) -> Result<HandshakeProofFrame, WireError> {
    if bytes.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len: bytes.len(),
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }
    ciborium::de::from_reader(bytes).map_err(|e| WireError::Codec(e.to_string()))
}

/// Encode a `ControlMessage` with hard size bounds.
pub fn encode_control_frame(msg: &ControlMessage) -> Result<Vec<u8>, WireError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(msg, &mut buf).map_err(|e| WireError::Codec(e.to_string()))?;
    if buf.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len: buf.len(),
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }
    Ok(buf)
}

/// Decode a `ControlMessage` from untrusted peer bytes with strict allocation limits.
pub fn decode_control_frame(bytes: &[u8]) -> Result<ControlMessage, WireError> {
    if bytes.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len: bytes.len(),
            max: MAX_CONTROL_FRAME_BYTES,
        });
    }
    ciborium::de::from_reader(bytes).map_err(|e| WireError::Codec(e.to_string()))
}

/// Encode a `VideoFramePacket` with hard size bounds.
pub fn encode_video_frame(pkt: &VideoFramePacket) -> Result<Vec<u8>, WireError> {
    if pkt.h264_au.len() > MAX_VIDEO_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len: pkt.h264_au.len(),
            max: MAX_VIDEO_FRAME_BYTES,
        });
    }
    let mut buf = Vec::with_capacity(pkt.h264_au.len() + 64);
    ciborium::ser::into_writer(pkt, &mut buf).map_err(|e| WireError::Codec(e.to_string()))?;
    if buf.len() > MAX_VIDEO_FRAME_BYTES + 1024 {
        return Err(WireError::FrameTooLarge {
            len: buf.len(),
            max: MAX_VIDEO_FRAME_BYTES + 1024,
        });
    }
    Ok(buf)
}

/// Decode a `VideoFramePacket` from untrusted peer bytes with strict size bounds.
pub fn decode_video_frame(bytes: &[u8]) -> Result<VideoFramePacket, WireError> {
    if bytes.len() > MAX_VIDEO_FRAME_BYTES + 1024 {
        return Err(WireError::FrameTooLarge {
            len: bytes.len(),
            max: MAX_VIDEO_FRAME_BYTES + 1024,
        });
    }
    let pkt: VideoFramePacket =
        ciborium::de::from_reader(bytes).map_err(|e| WireError::Codec(e.to_string()))?;
    if pkt.h264_au.len() > MAX_VIDEO_FRAME_BYTES {
        return Err(WireError::FrameTooLarge {
            len: pkt.h264_au.len(),
            max: MAX_VIDEO_FRAME_BYTES,
        });
    }
    Ok(pkt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_untrusted_control_and_video_frames() {
        let oversized = vec![0u8; MAX_CONTROL_FRAME_BYTES + 1];
        assert!(matches!(
            decode_control_frame(&oversized),
            Err(WireError::FrameTooLarge { .. })
        ));

        let oversized_video = vec![0u8; MAX_VIDEO_FRAME_BYTES + 2048];
        assert!(matches!(
            decode_video_frame(&oversized_video),
            Err(WireError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn handshake_frame_decoder_is_bounded_and_rejects_malformed_input() {
        let frame = HandshakeProofFrame {
            version: 1,
            session_id: "sr-WIRE01".into(),
            sender_endpoint: [1; 32],
            sender_identity: [2; 32],
            sender_x25519: [3; 32],
            proof: [4; 32],
        };
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&frame, &mut encoded).unwrap();
        assert_eq!(decode_handshake_frame(&encoded).unwrap(), frame);

        assert!(matches!(
            decode_handshake_frame(&encoded[..encoded.len() - 1]),
            Err(WireError::Codec(_))
        ));
        assert!(matches!(
            decode_handshake_frame(&vec![0u8; MAX_CONTROL_FRAME_BYTES]),
            Err(WireError::Codec(_))
        ));
        assert!(matches!(
            decode_handshake_frame(&vec![0u8; MAX_CONTROL_FRAME_BYTES + 1]),
            Err(WireError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn input_roundtrip_and_relay_notice_is_plain_language() {
        let msg = ControlMessage::Input(InputEvent::KeyboardKey {
            keycode: 30,
            pressed: true,
        });
        let encoded = encode_control_frame(&msg).unwrap();
        let decoded = decode_control_frame(&encoded).unwrap();
        assert_eq!(msg, decoded);

        assert!(RELAY_CONSENT_NOTICE.contains("relay"));
        assert!(RELAY_CONSENT_NOTICE.contains("never see your screen"));
        assert!(V1_LIMITS_NOTICE.contains("unlocked"));
        assert!(DEFAULT_PUBLIC_RELAYS.len() >= 2);

        // Video packet roundtrip + oversized encoder check
        let pkt = VideoFramePacket {
            seq: 7,
            pts_us: 1000,
            width: 1280,
            height: 720,
            keyframe: true,
            h264_au: vec![0, 0, 0, 1, 0x65],
        };
        let encoded_pkt = encode_video_frame(&pkt).unwrap();
        assert_eq!(decode_video_frame(&encoded_pkt).unwrap(), pkt);

        let huge_pkt = VideoFramePacket {
            h264_au: vec![0u8; MAX_VIDEO_FRAME_BYTES + 1],
            ..pkt
        };
        assert!(matches!(
            encode_video_frame(&huge_pkt),
            Err(WireError::FrameTooLarge { .. })
        ));

        let huge_ctrl = ControlMessage::SessionEnd {
            revoked: false,
            reason: "x".repeat(MAX_CONTROL_FRAME_BYTES + 10),
        };
        assert!(matches!(
            encode_control_frame(&huge_ctrl),
            Err(WireError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn malformed_or_truncated_frames_are_rejected_not_panicked() {
        assert!(matches!(
            decode_control_frame(&[]),
            Err(WireError::Codec(_))
        ));
        assert!(matches!(
            decode_control_frame(&[0xff, 0xff, 0xff, 0xff]),
            Err(WireError::Codec(_))
        ));
        assert!(matches!(
            decode_video_frame(&[0xff, 0x00, 0x13]),
            Err(WireError::Codec(_))
        ));

        let msg = ControlMessage::Input(InputEvent::KeyboardKey {
            keycode: 30,
            pressed: true,
        });
        let encoded = encode_control_frame(&msg).unwrap();
        assert!(matches!(
            decode_control_frame(&encoded[..encoded.len() - 1]),
            Err(WireError::Codec(_))
        ));
    }

    // ---- Mutation-testing pins (issue #104) ----

    #[test]
    fn size_limits_are_pinned() {
        assert_eq!(MAX_CONTROL_FRAME_BYTES, 65_536);
        assert_eq!(MAX_VIDEO_FRAME_BYTES, 8_388_608);
    }

    /// A control message whose encoding is exactly `target` bytes long.
    fn control_message_encoding_to(target: usize) -> ControlMessage {
        let msg = |n: usize| ControlMessage::SessionEnd {
            revoked: false,
            reason: "x".repeat(n),
        };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&msg(60_000), &mut out).unwrap();
        let built = msg(target - (out.len() - 60_000));
        out.clear();
        ciborium::ser::into_writer(&built, &mut out).unwrap();
        assert_eq!(out.len(), target);
        built
    }

    #[test]
    fn control_frame_size_limit_is_inclusive_on_encode_and_decode() {
        let at_limit = control_message_encoding_to(MAX_CONTROL_FRAME_BYTES);
        let encoded = encode_control_frame(&at_limit).unwrap();
        assert_eq!(encoded.len(), MAX_CONTROL_FRAME_BYTES);
        assert_eq!(decode_control_frame(&encoded).unwrap(), at_limit);

        let over = control_message_encoding_to(MAX_CONTROL_FRAME_BYTES + 1);
        assert_eq!(
            encode_control_frame(&over),
            Err(WireError::FrameTooLarge {
                len: MAX_CONTROL_FRAME_BYTES + 1,
                max: MAX_CONTROL_FRAME_BYTES
            })
        );

        assert!(matches!(
            decode_control_frame(&vec![0u8; MAX_CONTROL_FRAME_BYTES]),
            Err(WireError::Codec(_))
        ));
        assert_eq!(
            decode_control_frame(&vec![0u8; MAX_CONTROL_FRAME_BYTES + 1]),
            Err(WireError::FrameTooLarge {
                len: MAX_CONTROL_FRAME_BYTES + 1,
                max: MAX_CONTROL_FRAME_BYTES
            })
        );
        assert_eq!(
            decode_handshake_frame(&vec![0u8; MAX_CONTROL_FRAME_BYTES + 1]),
            Err(WireError::FrameTooLarge {
                len: MAX_CONTROL_FRAME_BYTES + 1,
                max: MAX_CONTROL_FRAME_BYTES
            })
        );
    }

    #[test]
    fn video_frame_size_limits_are_inclusive_on_encode_and_decode() {
        let pkt = |n: usize| VideoFramePacket {
            seq: 1,
            pts_us: 2,
            width: 3,
            height: 4,
            keyframe: false,
            h264_au: vec![0xAB; n],
        };
        // The largest access unit is accepted and round-trips.
        let encoded = encode_video_frame(&pkt(MAX_VIDEO_FRAME_BYTES)).unwrap();
        assert_eq!(
            decode_video_frame(&encoded).unwrap(),
            pkt(MAX_VIDEO_FRAME_BYTES)
        );
        assert_eq!(
            encode_video_frame(&pkt(MAX_VIDEO_FRAME_BYTES + 1)),
            Err(WireError::FrameTooLarge {
                len: MAX_VIDEO_FRAME_BYTES + 1,
                max: MAX_VIDEO_FRAME_BYTES
            })
        );

        // The decoder allows 1 KiB of framing on top of the payload limit.
        let limit = MAX_VIDEO_FRAME_BYTES + 1024;
        assert!(matches!(
            decode_video_frame(&vec![0u8; limit]),
            Err(WireError::Codec(_))
        ));
        assert_eq!(
            decode_video_frame(&vec![0u8; limit + 1]),
            Err(WireError::FrameTooLarge {
                len: limit + 1,
                max: limit
            })
        );
    }

    #[test]
    fn video_decoder_rejects_oversized_access_unit() {
        let pkt = VideoFramePacket {
            seq: 1,
            pts_us: 2,
            width: 3,
            height: 4,
            keyframe: false,
            h264_au: vec![0xAB; MAX_VIDEO_FRAME_BYTES + 1],
        };
        // Serialize directly: the encoder would refuse to build this packet.
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&pkt, &mut encoded).unwrap();
        assert!(encoded.len() <= MAX_VIDEO_FRAME_BYTES + 1024);
        assert_eq!(
            decode_video_frame(&encoded),
            Err(WireError::FrameTooLarge {
                len: MAX_VIDEO_FRAME_BYTES + 1,
                max: MAX_VIDEO_FRAME_BYTES
            })
        );
    }
}
