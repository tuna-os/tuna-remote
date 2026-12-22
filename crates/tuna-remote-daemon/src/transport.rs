//! iroh v1.7.0 transport layer and public-relay policy (issue #4).
//!
//! - Fresh per-session iroh endpoint key (Q3 resolved: prevents relay correlation).
//! - Raced direct + relay connectivity with >= 2 public relays (Q7).
//! - Mutual `session_key` proof inside the QUIC connection before any media or
//!   control stream is accepted.

use std::str::FromStr;
use std::time::Duration;

use iroh::endpoint::{presets, Connection, RecvStream, SendStream};
pub use iroh::EndpointAddr;
use iroh::{Endpoint, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey};
use rand::rngs::OsRng;
use thiserror::Error;
use tuna_remote_protocol::{
    compute_session_proof, decode_control_frame, decode_video_frame, encode_control_frame,
    encode_video_frame, verify_session_proof, ControlMessage, HandshakeProofFrame, PeerRole,
    VideoFramePacket, DEFAULT_PUBLIC_RELAYS, MAX_CONTROL_FRAME_BYTES, MAX_VIDEO_FRAME_BYTES,
    TUNA_REMOTE_ALPN,
};

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("iroh endpoint bind failed: {0}")]
    Bind(String),

    #[error("invalid relay URL '{0}': {1}")]
    InvalidRelayUrl(String, String),

    #[error("connection failed: {0}")]
    Connect(String),

    #[error("incoming accept failed: {0}")]
    Accept(String),

    #[error("session-key mutual proof failed: {0}")]
    AuthFailed(String),

    #[error("stream I/O error: {0}")]
    StreamIo(String),

    #[error("wire framing error: {0}")]
    Wire(#[from] tuna_remote_protocol::WireError),
}

/// Relay selection mode for the session endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayPolicy {
    /// Production default (Q7): iroh raced direct + >= 2 public relays.
    PublicDefault,
    /// Explicit relay URL list (e.g. local relay in CI E2E harness).
    Custom(Vec<String>),
    /// Strictly local / no relay (for isolated unit/integration tests).
    Disabled,
}

/// Active iroh transport endpoint bound with a fresh per-session secret key.
pub struct SessionEndpoint {
    endpoint: Endpoint,
    secret_bytes: [u8; 32],
}

impl SessionEndpoint {
    /// Create a fresh per-session iroh endpoint (`Q3`: fresh key per session).
    pub async fn bind(policy: RelayPolicy) -> Result<Self, TransportError> {
        let mut secret_bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut secret_bytes);
        let secret = SecretKey::from_bytes(&secret_bytes);

        let relay_mode = match policy {
            RelayPolicy::PublicDefault => {
                let mut urls = Vec::with_capacity(DEFAULT_PUBLIC_RELAYS.len());
                for raw in DEFAULT_PUBLIC_RELAYS {
                    let parsed = RelayUrl::from_str(raw).map_err(|e| {
                        TransportError::InvalidRelayUrl((*raw).into(), e.to_string())
                    })?;
                    urls.push(parsed);
                }
                RelayMode::Custom(RelayMap::from_iter(urls))
            }
            RelayPolicy::Custom(raws) => {
                let mut urls = Vec::with_capacity(raws.len());
                for raw in raws {
                    let parsed = RelayUrl::from_str(&raw)
                        .map_err(|e| TransportError::InvalidRelayUrl(raw, e.to_string()))?;
                    urls.push(parsed);
                }
                RelayMode::Custom(RelayMap::from_iter(urls))
            }
            RelayPolicy::Disabled => RelayMode::Disabled,
        };

        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(secret)
            .alpns(vec![TUNA_REMOTE_ALPN.to_vec()])
            .relay_mode(relay_mode)
            .bind()
            .await
            .map_err(|e| TransportError::Bind(e.to_string()))?;

        Ok(Self {
            endpoint,
            secret_bytes,
        })
    }

    pub fn endpoint_id(&self) -> [u8; 32] {
        *self.endpoint.id().as_bytes()
    }

    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    pub fn inner(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Sharer side: connect to helper endpoint and run mutual `session_key` proof.
    /// Drops the QUIC connection immediately if the proof fails.
    pub async fn connect_and_authenticate(
        &self,
        helper_addr: EndpointAddr,
        session_id: &str,
        session_key: &[u8; 32],
        own_identity: [u8; 32],
        own_x25519: [u8; 32],
        expected_helper_endpoint: [u8; 32],
    ) -> Result<(AuthenticatedChannel, HandshakeProofFrame, bool), TransportError> {
        let conn = self
            .endpoint
            .connect(helper_addr, TUNA_REMOTE_ALPN)
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| TransportError::StreamIo(e.to_string()))?;

        let own_proof =
            compute_session_proof(session_key, PeerRole::Sharer, &expected_helper_endpoint);
        let frame = HandshakeProofFrame {
            version: 1,
            session_id: session_id.to_owned(),
            sender_endpoint: self.endpoint_id(),
            sender_identity: own_identity,
            sender_x25519: own_x25519,
            proof: own_proof,
        };
        write_cbor_framed(&mut send, &frame, MAX_CONTROL_FRAME_BYTES).await?;

        let peer_frame: HandshakeProofFrame =
            read_cbor_framed(&mut recv, MAX_CONTROL_FRAME_BYTES).await?;
        if peer_frame.session_id != session_id
            || peer_frame.sender_endpoint != expected_helper_endpoint
        {
            conn.close(1u32.into(), b"session mismatch");
            return Err(TransportError::AuthFailed(
                "session or endpoint mismatch".into(),
            ));
        }

        if verify_session_proof(
            session_key,
            PeerRole::Helper,
            &self.endpoint_id(),
            &peer_frame.proof,
        )
        .is_err()
        {
            conn.close(1u32.into(), b"invalid session proof");
            return Err(TransportError::AuthFailed(
                "peer failed session_key proof".into(),
            ));
        }

        let relay_used = connection_uses_relay(&conn);
        Ok((
            AuthenticatedChannel {
                conn,
                control_send: send,
                control_recv: recv,
                control_buf: Vec::new(),
            },
            peer_frame,
            relay_used,
        ))
    }

    /// Helper side: accept incoming QUIC connection and verify peer's `session_key` proof
    /// before allowing any media or control stream.
    pub async fn accept_and_authenticate(
        &self,
        session_id: &str,
        session_key: &[u8; 32],
        own_identity: [u8; 32],
        own_x25519: [u8; 32],
        timeout: Duration,
    ) -> Result<(AuthenticatedChannel, HandshakeProofFrame, bool), TransportError> {
        let incoming = tokio::time::timeout(timeout, self.endpoint.accept())
            .await
            .map_err(|_| TransportError::Accept("timed out waiting for peer".into()))?
            .ok_or_else(|| TransportError::Accept("endpoint closed".into()))?;

        let conn = incoming
            .await
            .map_err(|e| TransportError::Accept(e.to_string()))?;

        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| TransportError::StreamIo(e.to_string()))?;

        let peer_frame: HandshakeProofFrame =
            read_cbor_framed(&mut recv, MAX_CONTROL_FRAME_BYTES).await?;
        if peer_frame.version != 1 || peer_frame.session_id != session_id {
            conn.close(1u32.into(), b"session mismatch");
            return Err(TransportError::AuthFailed("session mismatch".into()));
        }

        if verify_session_proof(
            session_key,
            PeerRole::Sharer,
            &self.endpoint_id(),
            &peer_frame.proof,
        )
        .is_err()
        {
            conn.close(1u32.into(), b"invalid session proof");
            return Err(TransportError::AuthFailed(
                "sharer failed session_key proof".into(),
            ));
        }

        let own_proof =
            compute_session_proof(session_key, PeerRole::Helper, &peer_frame.sender_endpoint);
        let reply = HandshakeProofFrame {
            version: 1,
            session_id: session_id.to_owned(),
            sender_endpoint: self.endpoint_id(),
            sender_identity: own_identity,
            sender_x25519: own_x25519,
            proof: own_proof,
        };
        write_cbor_framed(&mut send, &reply, MAX_CONTROL_FRAME_BYTES).await?;

        let relay_used = connection_uses_relay(&conn);
        Ok((
            AuthenticatedChannel {
                conn,
                control_send: send,
                control_recv: recv,
                control_buf: Vec::new(),
            },
            peer_frame,
            relay_used,
        ))
    }

    pub fn close_and_zeroize(mut self) {
        use zeroize::Zeroize;
        self.secret_bytes.zeroize();
        let ep = self.endpoint;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                ep.close().await;
            });
        }
    }

    pub async fn close_and_zeroize_async(mut self) {
        use zeroize::Zeroize;
        self.secret_bytes.zeroize();
        self.endpoint.close().await;
    }
}

fn connection_uses_relay(conn: &Connection) -> bool {
    conn.paths().iter().any(|p| p.is_selected() && p.is_relay())
}

/// Build an `EndpointAddr` from a 32-byte `EndpointId` (useful when signaling carries relay hints).
pub fn endpoint_addr_from_bytes(id_bytes: [u8; 32]) -> Result<EndpointAddr, TransportError> {
    let id =
        EndpointId::from_bytes(&id_bytes).map_err(|e| TransportError::Connect(e.to_string()))?;
    Ok(EndpointAddr::new(id))
}

/// Authenticated QUIC channel carrying bounded CBOR control messages and H.264 media streams.
pub struct AuthenticatedChannel {
    conn: Connection,
    control_send: SendStream,
    control_recv: RecvStream,
    /// Partially received control frame bytes, kept so `recv_control` is cancel-safe.
    control_buf: Vec<u8>,
}

impl AuthenticatedChannel {
    pub async fn send_control(&mut self, msg: &ControlMessage) -> Result<(), TransportError> {
        let bytes = encode_control_frame(msg)?;
        write_length_prefixed(&mut self.control_send, &bytes, MAX_CONTROL_FRAME_BYTES).await
    }

    /// Receive one control frame. Cancel-safe: dropping the future (e.g. in a
    /// `select!` against UI commands) never loses or desynchronises partial frames.
    pub async fn recv_control(&mut self) -> Result<ControlMessage, TransportError> {
        loop {
            if self.control_buf.len() >= 4 {
                let len =
                    u32::from_be_bytes(self.control_buf[..4].try_into().expect("4 bytes")) as usize;
                if len > MAX_CONTROL_FRAME_BYTES {
                    return Err(TransportError::Wire(
                        tuna_remote_protocol::WireError::FrameTooLarge {
                            len,
                            max: MAX_CONTROL_FRAME_BYTES,
                        },
                    ));
                }
                if self.control_buf.len() >= 4 + len {
                    let frame: Vec<u8> = self.control_buf.drain(..4 + len).skip(4).collect();
                    return Ok(decode_control_frame(&frame)?);
                }
            }
            let mut chunk = [0u8; 4096];
            match self.control_recv.read(&mut chunk).await {
                Ok(Some(n)) => self.control_buf.extend_from_slice(&chunk[..n]),
                Ok(None) => return Err(TransportError::StreamIo("control stream closed".into())),
                Err(e) => return Err(TransportError::StreamIo(e.to_string())),
            }
        }
    }

    pub async fn open_media_sender(&self) -> Result<SendStream, TransportError> {
        self.conn
            .open_uni()
            .await
            .map_err(|e| TransportError::StreamIo(e.to_string()))
    }

    pub async fn accept_media_receiver(&self) -> Result<RecvStream, TransportError> {
        self.conn
            .accept_uni()
            .await
            .map_err(|e| TransportError::StreamIo(e.to_string()))
    }

    /// Accept incoming media streams in the background and forward each decoded
    /// packet to `tx`. Stops when the connection closes or `tx` is dropped.
    pub fn spawn_video_receiver(&self, tx: tokio::sync::mpsc::UnboundedSender<VideoFramePacket>) {
        let conn = self.conn.clone();
        drop(tokio::spawn(async move {
            while let Ok(mut rx) = conn.accept_uni().await {
                while let Ok(pkt) = Self::recv_video_packet(&mut rx).await {
                    if tx.send(pkt).is_err() {
                        return;
                    }
                }
            }
        }));
    }

    pub async fn send_video_packet(
        stream: &mut SendStream,
        pkt: &VideoFramePacket,
    ) -> Result<(), TransportError> {
        let bytes = encode_video_frame(pkt)?;
        write_length_prefixed(stream, &bytes, MAX_VIDEO_FRAME_BYTES + 1024).await
    }

    pub async fn recv_video_packet(
        stream: &mut RecvStream,
    ) -> Result<VideoFramePacket, TransportError> {
        let bytes = read_length_prefixed(stream, MAX_VIDEO_FRAME_BYTES + 1024).await?;
        Ok(decode_video_frame(&bytes)?)
    }

    pub fn close(&self, reason: &[u8]) {
        self.conn.close(0u32.into(), reason);
    }

    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }
}

async fn write_cbor_framed<T: serde::Serialize>(
    stream: &mut SendStream,
    val: &T,
    max_len: usize,
) -> Result<(), TransportError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(val, &mut buf)
        .map_err(|e| TransportError::StreamIo(e.to_string()))?;
    write_length_prefixed(stream, &buf, max_len).await
}

async fn read_cbor_framed<T: serde::de::DeserializeOwned>(
    stream: &mut RecvStream,
    max_len: usize,
) -> Result<T, TransportError> {
    let bytes = read_length_prefixed(stream, max_len).await?;
    ciborium::de::from_reader(bytes.as_slice()).map_err(|e| TransportError::StreamIo(e.to_string()))
}

async fn write_length_prefixed(
    stream: &mut SendStream,
    bytes: &[u8],
    max_len: usize,
) -> Result<(), TransportError> {
    if bytes.len() > max_len {
        return Err(TransportError::Wire(
            tuna_remote_protocol::WireError::FrameTooLarge {
                len: bytes.len(),
                max: max_len,
            },
        ));
    }
    let len_u32 = u32::try_from(bytes.len())
        .map_err(|_| TransportError::StreamIo("frame length overflow".into()))?;
    stream
        .write_all(&len_u32.to_be_bytes())
        .await
        .map_err(|e| TransportError::StreamIo(e.to_string()))?;
    stream
        .write_all(bytes)
        .await
        .map_err(|e| TransportError::StreamIo(e.to_string()))?;
    Ok(())
}

async fn read_length_prefixed(
    stream: &mut RecvStream,
    max_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| TransportError::StreamIo(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(TransportError::Wire(
            tuna_remote_protocol::WireError::FrameTooLarge { len, max: max_len },
        ));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| TransportError::StreamIo(e.to_string()))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_iroh_handshake_succeeds_and_bad_session_key_drops_connection() {
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let sharer = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let rogue = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();

        assert_ne!(helper.endpoint_id(), sharer.endpoint_id());

        let sid = "sr-TRANSPORT01";
        let real_key = [0x5Au8; 32];
        let rogue_key = [0x99u8; 32];
        let helper_addr = helper.addr();
        let helper_id = helper.endpoint_id();

        // Rogue with wrong session_key must fail proof and get dropped
        let accept_task = tokio::spawn({
            async move {
                let first = helper
                    .accept_and_authenticate(
                        sid,
                        &real_key,
                        [0x11; 32],
                        [0x12; 32],
                        Duration::from_secs(5),
                    )
                    .await;
                assert!(matches!(first, Err(TransportError::AuthFailed(_))));
                // Now accept real sharer
                let res = helper
                    .accept_and_authenticate(
                        sid,
                        &real_key,
                        [0x11; 32],
                        [0x12; 32],
                        Duration::from_secs(5),
                    )
                    .await
                    .unwrap();
                (helper, res)
            }
        });

        let rogue_res = rogue
            .connect_and_authenticate(
                helper_addr.clone(),
                sid,
                &rogue_key,
                [0x21; 32],
                [0x22; 32],
                helper_id,
            )
            .await;
        assert!(rogue_res.is_err());

        let (mut sharer_chan, _peer, _relay) = sharer
            .connect_and_authenticate(
                helper_addr,
                sid,
                &real_key,
                [0x31; 32],
                [0x32; 32],
                helper_id,
            )
            .await
            .unwrap();

        let (helper, (mut helper_chan, _peer2, _relay2)) = accept_task.await.unwrap();

        sharer_chan
            .send_control(&ControlMessage::ViewRequest)
            .await
            .unwrap();
        assert_eq!(
            helper_chan.recv_control().await.unwrap(),
            ControlMessage::ViewRequest
        );

        sharer_chan.close(b"test done");
        helper.close_and_zeroize();
        sharer.close_and_zeroize();
        rogue.close_and_zeroize();
    }

    /// Bind a relay-only endpoint (no IP transports, so no direct path can exist)
    /// that trusts the local test relay's self-signed certificate.
    async fn bind_relay_only(relays: &iroh::RelayMap) -> SessionEndpoint {
        let mut secret_bytes = [0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut secret_bytes);
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(SecretKey::from_bytes(&secret_bytes))
            .alpns(vec![TUNA_REMOTE_ALPN.to_vec()])
            .relay_mode(RelayMode::Custom(relays.clone()))
            .clear_ip_transports()
            .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
            .bind()
            .await
            .unwrap();
        SessionEndpoint {
            endpoint,
            secret_bytes,
        }
    }

    #[tokio::test]
    async fn handshake_completes_over_local_relay_when_direct_unavailable() {
        let (relay_map, relay_url, _server) = iroh::test_utils::run_relay_server().await.unwrap();
        let helper = bind_relay_only(&relay_map).await;
        let sharer = bind_relay_only(&relay_map).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            helper.inner().online().await;
            sharer.inner().online().await;
        })
        .await
        .expect("endpoints reach the local relay");

        // Address the helper by id + relay only: no direct addresses exist.
        let helper_id = helper.endpoint_id();
        let helper_addr = EndpointAddr::new(helper.inner().id()).with_relay_url(relay_url);

        let sid = "sr-TRANSPORT-RELAY";
        let key = [0x5Au8; 32];
        let accept = tokio::spawn(async move {
            let res = helper
                .accept_and_authenticate(sid, &key, [0x11; 32], [0x12; 32], Duration::from_secs(10))
                .await
                .unwrap();
            (helper, res)
        });

        let (mut sharer_chan, _peer, sharer_relay) = sharer
            .connect_and_authenticate(helper_addr, sid, &key, [0x31; 32], [0x32; 32], helper_id)
            .await
            .unwrap();
        let (helper, (mut helper_chan, _peer2, helper_relay)) = accept.await.unwrap();

        assert!(sharer_relay, "sharer connection must be relayed");
        assert!(helper_relay, "helper connection must be relayed");

        sharer_chan
            .send_control(&ControlMessage::ViewRequest)
            .await
            .unwrap();
        assert_eq!(
            helper_chan.recv_control().await.unwrap(),
            ControlMessage::ViewRequest
        );
        sharer_chan.close(b"test done");
        helper.close_and_zeroize();
        sharer.close_and_zeroize();
    }

    /// iroh moves its relays between releases. This fails when an iroh update does so.
    #[test]
    fn default_relays_are_the_production_relays_of_the_iroh_version_in_use() {
        let mut ours: Vec<RelayUrl> = DEFAULT_PUBLIC_RELAYS
            .iter()
            .map(|r| r.parse().unwrap())
            .collect();
        let mut theirs: Vec<RelayUrl> = iroh::defaults::prod::default_relay_map().urls();
        ours.sort();
        theirs.sort();
        assert_eq!(ours, theirs);
    }
}
