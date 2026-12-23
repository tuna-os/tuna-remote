//! iroh v1.7.0 transport layer and public-relay policy (issue #4).
//!
//! - Fresh per-session iroh endpoint key (Q3 resolved: prevents relay correlation).
//! - Raced direct + relay connectivity with >= 2 public relays (Q7).
//! - Mutual `session_key` proof inside the QUIC connection before any media or
//!   control stream is accepted.

use std::ops::Deref;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{
    presets, Connection, Incoming, IncomingAddr, QuicTransportConfig, RecvStream, SendStream,
};
pub use iroh::EndpointAddr;
use iroh::{Endpoint, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey};
use rand::rngs::OsRng;
use thiserror::Error;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinSet};
use tuna_remote_protocol::{
    compute_session_proof, decode_control_frame, decode_video_frame, encode_control_frame,
    encode_video_frame, verify_session_proof, ControlMessage, HandshakeProofFrame, PeerRole,
    VideoFramePacket, DEFAULT_PUBLIC_RELAYS, MAX_CONTROL_FRAME_BYTES,
    MAX_FAILED_ATTEMPTS_PER_TOPIC, MAX_VIDEO_FRAME_BYTES, TUNA_REMOTE_ALPN,
};
use zeroize::Zeroizing;

use crate::pacing::{FrameOnTheWay, FramePacer};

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

    #[error("a peer asked for another session")]
    OtherSession,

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

/// Time for one incoming connection to prove that it knows the session key.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Time for the proof itself, once the connection is up. The sharer sends it right away.
const PROOF_TIMEOUT: Duration = Duration::from_secs(3);

/// Incoming connections that may be in the handshake at the same time, in total and from
/// one peer. A new one takes the place of the oldest.
const MAX_PENDING_HANDSHAKES: usize = 16;
const MAX_PENDING_HANDSHAKES_PER_PEER: usize = 4;

/// Unread data that a peer may send on one stream. Larger than nearly every video frame,
/// so that a frame does not have to wait for the other side in between.
const STREAM_WINDOW: u32 = 640 * 1024;

/// Video frames that may be on their way at once, one stream each. The pacer stops the
/// capture when a frame takes longer than 200 ms, which is 12 frames at 60 per second. The
/// rest is for the start of a connection, when frames queue up.
const VIDEO_STREAMS: u32 = 32;

/// Unread data of a whole connection. This leaves room for the control stream even when
/// every video stream is full, so that nobody reading the video cannot block it.
const CONNECTION_WINDOW: u32 = (VIDEO_STREAMS + 1) * STREAM_WINDOW;

/// The same before the peer has proven itself, and for the sharer, who receives no video.
const CONTROL_ONLY_WINDOW: u32 = 256 * 1024;
const _: () = assert!(CONTROL_ONLY_WINDOW as usize > 2 * MAX_CONTROL_FRAME_BYTES);

/// What a peer may do at first: open the control stream and send little on it.
fn transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .stream_receive_window(STREAM_WINDOW.into())
        .receive_window(CONTROL_ONLY_WINDOW.into())
        .datagram_receive_buffer_size(None)
        .build()
}

/// Handshakes in progress, oldest first.
#[derive(Default)]
struct PendingHandshakes(Vec<(PeerAddr, AbortHandle)>);

/// What counts as one peer while its identity is unproven: an IPv4 address, an IPv6
/// network, or the endpoint ID that the relay reports.
type PeerAddr = Vec<u8>;

fn peer_addr(addr: IncomingAddr) -> PeerAddr {
    match addr {
        IncomingAddr::Ip(addr) => match addr.ip().to_canonical() {
            std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
            std::net::IpAddr::V6(ip) => ip.octets()[..8].to_vec(),
        },
        IncomingAddr::Relay { endpoint_id, .. } => endpoint_id.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}

impl PendingHandshakes {
    /// Abort the handshake whose place a new one from `peer` takes, if there are too many.
    fn make_room(&mut self, peer: &PeerAddr) {
        self.0.retain(|(_, task)| !task.is_finished());
        let same = |(other, _): &(PeerAddr, AbortHandle)| other == peer;
        let oldest = if self.0.iter().filter(|p| same(p)).count() >= MAX_PENDING_HANDSHAKES_PER_PEER
        {
            self.0.iter().position(same)
        } else if self.0.len() >= MAX_PENDING_HANDSHAKES {
            Some(0)
        } else {
            None
        };
        if let Some(i) = oldest {
            self.0.remove(i).1.abort();
        }
    }
}

/// An authenticated peer: the channel, the peer's proof frame, and whether a relay is used.
pub type Authenticated = (AuthenticatedChannel, HandshakeProofFrame, bool);

/// What the helper needs to answer a handshake.
#[derive(Clone)]
struct HelperSide {
    endpoint_id: [u8; 32],
    session_id: String,
    session_key: Zeroizing<[u8; 32]>,
    identity: [u8; 32],
    x25519: [u8; 32],
}

impl HelperSide {
    async fn authenticate(&self, incoming: Incoming) -> Result<Authenticated, TransportError> {
        let conn = incoming
            .await
            .map_err(|e| TransportError::Accept(e.to_string()))?;
        let first_frame = async {
            let (send, mut recv) = conn
                .accept_bi()
                .await
                .map_err(|e| TransportError::StreamIo(e.to_string()))?;
            let frame: HandshakeProofFrame =
                read_cbor_framed(&mut recv, MAX_CONTROL_FRAME_BYTES).await?;
            Ok::<_, TransportError>((send, recv, frame))
        };
        let (mut send, recv, peer_frame) = tokio::time::timeout(PROOF_TIMEOUT, first_frame)
            .await
            .map_err(|_| TransportError::Accept("the peer stayed silent".into()))??;
        if peer_frame.version != 1 || peer_frame.session_id != self.session_id {
            conn.close(1u32.into(), b"session mismatch");
            return Err(TransportError::OtherSession);
        }
        // QUIC has proven who is at the other end; the frame only claims it.
        if peer_frame.sender_endpoint != *conn.remote_id().as_bytes() {
            conn.close(1u32.into(), b"endpoint mismatch");
            return Err(TransportError::AuthFailed("endpoint mismatch".into()));
        }
        if verify_session_proof(
            &self.session_key,
            PeerRole::Sharer,
            &self.endpoint_id,
            &peer_frame.proof,
        )
        .is_err()
        {
            conn.close(1u32.into(), b"invalid session proof");
            return Err(TransportError::AuthFailed(
                "sharer failed session_key proof".into(),
            ));
        }

        let reply = HandshakeProofFrame {
            version: 1,
            session_id: self.session_id.clone(),
            sender_endpoint: self.endpoint_id,
            sender_identity: self.identity,
            sender_x25519: self.x25519,
            proof: compute_session_proof(
                &self.session_key,
                PeerRole::Helper,
                &peer_frame.sender_endpoint,
            ),
        };
        write_cbor_framed(&mut send, &reply, MAX_CONTROL_FRAME_BYTES).await?;
        conn.set_receive_window(CONNECTION_WINDOW.into());
        conn.set_max_concurrent_uni_streams(VIDEO_STREAMS.into());

        let relay_used = connection_uses_relay(&conn);
        Ok((
            AuthenticatedChannel::new(conn, send, recv),
            peer_frame,
            relay_used,
        ))
    }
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
            .transport_config(transport_config())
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
    ) -> Result<Authenticated, TransportError> {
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
            || *conn.remote_id().as_bytes() != expected_helper_endpoint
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
            AuthenticatedChannel::new(conn, send, recv),
            peer_frame,
            relay_used,
        ))
    }

    /// Helper side: accept one QUIC connection and verify the peer's `session_key` proof
    /// before allowing any media or control stream. `timeout` covers all of it.
    pub async fn accept_and_authenticate(
        &self,
        session_id: &str,
        session_key: &[u8; 32],
        own_identity: [u8; 32],
        own_x25519: [u8; 32],
        timeout: Duration,
    ) -> Result<Authenticated, TransportError> {
        let me = self.helper_side(session_id, session_key, own_identity, own_x25519);
        tokio::time::timeout(timeout, async {
            let incoming = self
                .endpoint
                .accept()
                .await
                .ok_or_else(|| TransportError::Accept("endpoint closed".into()))?;
            me.authenticate(incoming).await
        })
        .await
        .map_err(|_| TransportError::Accept("timed out waiting for peer".into()))?
    }

    /// Helper side: wait up to `timeout` for the sharer, whatever else connects meanwhile.
    ///
    /// The endpoint ID is no secret, so anybody may connect. Handshakes run side by side and
    /// each has its own time limit, and a new one is always taken on, if need be instead of
    /// the oldest: strangers who connect and stay silent do not keep the sharer out. Gives up after [`MAX_FAILED_ATTEMPTS_PER_TOPIC`] wrong proofs. Only
    /// a peer that names this session counts: the session ID comes from the invitation.
    pub async fn accept_sharer(
        &self,
        session_id: &str,
        session_key: &[u8; 32],
        own_identity: [u8; 32],
        own_x25519: [u8; 32],
        timeout: Duration,
    ) -> Result<Authenticated, TransportError> {
        let me = self.helper_side(session_id, session_key, own_identity, own_x25519);
        let deadline = tokio::time::Instant::now() + timeout;
        let mut handshakes = JoinSet::new();
        let mut pending = PendingHandshakes::default();
        let mut wrong_proofs = 0;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {
                    return Err(TransportError::Accept("timed out waiting for peer".into()));
                }
                incoming = self.endpoint.accept() => {
                    let incoming = incoming
                        .ok_or_else(|| TransportError::Accept("endpoint closed".into()))?;
                    let peer = peer_addr(incoming.remote_addr());
                    pending.make_room(&peer);
                    let me = me.clone();
                    let task = handshakes.spawn(async move {
                        tokio::time::timeout(HANDSHAKE_TIMEOUT, me.authenticate(incoming)).await
                    });
                    pending.0.push((peer, task));
                }
                Some(done) = handshakes.join_next() => match done {
                    Ok(Ok(Ok(peer))) => return Ok(peer),
                    Ok(Ok(Err(e @ TransportError::AuthFailed(_)))) => {
                        wrong_proofs += 1;
                        tracing::warn!(session_id, wrong_proofs, "rejected a connection: {e}");
                        if wrong_proofs >= MAX_FAILED_ATTEMPTS_PER_TOPIC {
                            return Err(TransportError::AuthFailed(
                                "too many failed attempts".into(),
                            ));
                        }
                    }
                    // Silent, broken, gone or for another session. That proves nothing
                    // about the code.
                    _ => {}
                },
            }
        }
    }

    fn helper_side(
        &self,
        session_id: &str,
        session_key: &[u8; 32],
        identity: [u8; 32],
        x25519: [u8; 32],
    ) -> HelperSide {
        HelperSide {
            endpoint_id: self.endpoint_id(),
            session_id: session_id.to_owned(),
            session_key: Zeroizing::new(*session_key),
            identity,
            x25519,
        }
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

/// Control frames that may wait for the peer to read them. A peer that lets this many pile
/// up has stopped reading, and sending fails.
const CONTROL_QUEUE_FRAMES: usize = 4096;

/// Video frames that may wait for the network before new ones are dropped.
const VIDEO_SEND_QUEUE_FRAMES: usize = 8;

/// Memory that received video frames may take up between the network and the decoder.
/// Must exceed the largest frame, or that frame could never be admitted.
const VIDEO_RECEIVE_BUDGET_KIB: u32 = 32 * 1024;
const _: () = assert!(VIDEO_RECEIVE_BUDGET_KIB as usize * 1024 > MAX_VIDEO_FRAME_BYTES + 1024);

/// Authenticated QUIC channel carrying bounded CBOR control messages and H.264 media streams.
///
/// Sending never waits for the peer: a peer that stops reading must not be able to hold up
/// the session loop, which also handles "End Session".
pub struct AuthenticatedChannel {
    conn: Connection,
    control_send: mpsc::Sender<Vec<u8>>,
    control_recv: RecvStream,
    /// Partially received control frame bytes, kept so `recv_control` is cancel-safe.
    control_buf: Vec<u8>,
}

/// A video frame from the peer. It counts against the receive budget until it is dropped,
/// so holding frames slows the sender down instead of using more memory.
#[derive(Debug)]
pub struct ReceivedVideoFrame {
    pkt: VideoFramePacket,
    _budget: OwnedSemaphorePermit,
}

impl Deref for ReceivedVideoFrame {
    type Target = VideoFramePacket;
    fn deref(&self) -> &VideoFramePacket {
        &self.pkt
    }
}

/// The encoded bytes, so that a decoder can take the frame without copying it and the
/// budget is held until the decoder is done.
impl AsRef<[u8]> for ReceivedVideoFrame {
    fn as_ref(&self) -> &[u8] {
        &self.pkt.h264_au
    }
}

/// Sends video from its own task. Dropping it stops sending at once, including frames
/// still in the queue.
pub struct VideoSender {
    tx: mpsc::Sender<(VideoFramePacket, FrameOnTheWay)>,
    pacer: Arc<FramePacer>,
    task: tokio::task::JoinHandle<()>,
    needs_keyframe: bool,
}

impl VideoSender {
    /// Queue a frame without waiting. When the network or the peer cannot keep up, frames
    /// are dropped until the next keyframe, because the ones between could not be decoded.
    /// Returns whether the frame was queued.
    pub fn send(&mut self, pkt: VideoFramePacket) -> bool {
        if self.needs_keyframe && !pkt.keyframe {
            return false;
        }
        let queued = self.tx.try_send((pkt, self.pacer.frame_sent())).is_ok();
        self.needs_keyframe = !queued;
        queued
    }

    /// Stop sending at once, including frames still in the queue.
    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for VideoSender {
    fn drop(&mut self) {
        self.stop();
    }
}

impl AuthenticatedChannel {
    fn new(conn: Connection, mut send: SendStream, control_recv: RecvStream) -> Self {
        let (control_send, mut queue) = mpsc::channel::<Vec<u8>>(CONTROL_QUEUE_FRAMES);
        drop(tokio::spawn(async move {
            while let Some(frame) = queue.recv().await {
                if write_length_prefixed(&mut send, &frame, MAX_CONTROL_FRAME_BYTES)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }));
        Self {
            conn,
            control_send,
            control_recv,
            control_buf: Vec::new(),
        }
    }

    /// Queue one control frame. Does not wait for the peer; fails when the connection is
    /// gone or the peer has stopped reading.
    pub async fn send_control(&mut self, msg: &ControlMessage) -> Result<(), TransportError> {
        let bytes = encode_control_frame(msg)?;
        if let Some(reason) = self.conn.close_reason() {
            return Err(TransportError::StreamIo(reason.to_string()));
        }
        self.control_send.try_send(bytes).map_err(|e| {
            TransportError::StreamIo(match e {
                mpsc::error::TrySendError::Full(_) => "the peer stopped reading".into(),
                mpsc::error::TrySendError::Closed(_) => "control stream closed".into(),
            })
        })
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
    ///
    /// Frames that the receiver still holds count against a fixed memory budget. When it
    /// is used up, nothing more is read and QUIC flow control stops the peer.
    pub fn spawn_video_receiver(&self, tx: mpsc::UnboundedSender<ReceivedVideoFrame>) {
        let conn = self.conn.clone();
        let budget = Arc::new(Semaphore::new(VIDEO_RECEIVE_BUDGET_KIB as usize));
        drop(tokio::spawn(async move {
            while let Ok(mut rx) = conn.accept_uni().await {
                while let Ok(pkt) = Self::recv_video_packet(&mut rx).await {
                    let kib = u32::try_from(pkt.h264_au.len() / 1024 + 1).unwrap_or(u32::MAX);
                    let permit = tokio::select! {
                        p = budget.clone().acquire_many_owned(kib) => p,
                        () = tx.closed() => return,
                    };
                    let Ok(_budget) = permit else { return };
                    if tx.send(ReceivedVideoFrame { pkt, _budget }).is_err() {
                        return;
                    }
                }
            }
        }));
    }

    /// Start a task that sends video frames, one QUIC stream per frame. `pacer` learns which
    /// frames the peer has not received yet.
    pub fn spawn_video_sender(&self, pacer: Arc<FramePacer>) -> VideoSender {
        let conn = self.conn.clone();
        let (tx, mut queue) =
            mpsc::channel::<(VideoFramePacket, FrameOnTheWay)>(VIDEO_SEND_QUEUE_FRAMES);
        let task = tokio::spawn(async move {
            let mut unacknowledged = JoinSet::new();
            while let Some((pkt, on_the_way)) = queue.recv().await {
                while unacknowledged.try_join_next().is_some() {}
                let Ok(mut stream) = conn.open_uni().await else {
                    return;
                };
                match Self::send_video_packet(&mut stream, &pkt).await {
                    Ok(()) => {
                        let _ = stream.finish();
                        unacknowledged.spawn(async move {
                            let _ = stream.stopped().await;
                            drop(on_the_way);
                        });
                    }
                    // This frame is too large to send; the connection is fine.
                    Err(TransportError::Wire(_)) => {}
                    Err(_) => return,
                }
            }
        });
        VideoSender {
            tx,
            pacer,
            task,
            needs_keyframe: false,
        }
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

    /// Two endpoints with an authenticated channel between them (helper's, sharer's).
    async fn connected_pair() -> (
        (SessionEndpoint, AuthenticatedChannel),
        (SessionEndpoint, AuthenticatedChannel),
    ) {
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let sharer = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let (addr, id, key) = (helper.addr(), helper.endpoint_id(), [0x5A; 32]);
        let (h, s) = tokio::join!(
            helper.accept_and_authenticate("sr-T", &key, [1; 32], [2; 32], Duration::from_secs(10)),
            sharer.connect_and_authenticate(addr, "sr-T", &key, [3; 32], [4; 32], id),
        );
        let (h, s) = (h.unwrap().0, s.unwrap().0);
        ((helper, h), (sharer, s))
    }

    fn frame(seq: u64, keyframe: bool, len: usize) -> VideoFramePacket {
        VideoFramePacket {
            seq,
            pts_us: seq,
            width: 640,
            height: 360,
            keyframe,
            h264_au: vec![0x65; len],
        }
    }

    #[tokio::test]
    async fn frames_the_receiver_holds_stay_within_the_memory_budget() {
        const FRAME: usize = 1024 * 1024;
        let ((_h, helper), (_s, sharer)) = connected_pair().await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        helper.spawn_video_receiver(tx);
        // A sender that ignores this program's own sending limits.
        let flood = tokio::spawn(async move {
            for seq in 0..200 {
                let mut stream = sharer.open_media_sender().await.unwrap();
                AuthenticatedChannel::send_video_packet(&mut stream, &frame(seq, true, FRAME))
                    .await
                    .unwrap();
                let _ = stream.finish();
            }
            sharer
        });
        // Hold every frame until no more arrive. The first one may take long on a busy machine.
        let first = tokio::time::timeout(Duration::from_secs(20), rx.recv());
        let mut held = vec![first.await.expect("video arrives").unwrap()];
        while let Ok(Some(f)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
            held.push(f);
        }
        assert!(
            held.len() * FRAME <= VIDEO_RECEIVE_BUDGET_KIB as usize * 1024,
            "holds {} MiB",
            held.len()
        );
        // Letting go of them lets the rest through.
        let mut total = held.len();
        drop(held);
        while total < 200 {
            tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("video resumes")
                .unwrap();
            total += 1;
        }
        flood.await.unwrap();
    }

    #[tokio::test]
    async fn video_sender_never_waits_and_resumes_with_a_keyframe() {
        let ((_h, helper), (_s, sharer)) = connected_pair().await;
        let mut video = sharer.spawn_video_sender(Arc::default());
        // Nobody reads. Every call returns at once, and after a dropped frame only a
        // keyframe is accepted again.
        let mut dropped = false;
        for seq in 0..500 {
            dropped |= !video.send(frame(seq, seq == 0, 64 * 1024));
            tokio::task::yield_now().await;
        }
        assert!(dropped, "the queue must be bounded");

        let (tx, mut rx) = mpsc::unbounded_channel();
        helper.spawn_video_receiver(tx);
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {}
        assert!(!video.send(frame(1000, false, 10)));
        assert!(video.send(frame(1001, true, 10)));
        assert!(video.send(frame(1002, false, 10)));
        assert_eq!(rx.recv().await.unwrap().seq, 1001);
        assert_eq!(rx.recv().await.unwrap().seq, 1002);
    }

    #[tokio::test]
    async fn the_capture_waits_while_the_peer_does_not_take_the_video() {
        let ((_h, helper), (_s, sharer)) = connected_pair().await;
        let pacer = Arc::<FramePacer>::default();
        let mut video = sharer.spawn_video_sender(pacer.clone());
        let wait = |pacer: &Arc<FramePacer>| {
            let pacer = pacer.clone();
            tokio::task::spawn_blocking(move || pacer.wait_for_room())
        };
        // Nobody reads, so what the connection does not hold stays on its way.
        for seq in 0..500 {
            video.send(frame(seq, true, 64 * 1024));
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let waiting = wait(&pacer);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());

        let (tx, mut rx) = mpsc::unbounded_channel();
        helper.spawn_video_receiver(tx);
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {}
        waiting.await.unwrap();
        // Everything has arrived: no wait, however much time passes.
        wait(&pacer).await.unwrap();
    }

    #[tokio::test]
    async fn control_messages_never_wait_for_a_peer_that_stopped_reading() {
        let ((_h, _helper), (_s, mut sharer)) = connected_pair().await;
        let big = ControlMessage::SessionEnd {
            revoked: false,
            reason: "x".repeat(16 * 1024),
        };
        let flood = async {
            for _ in 0..CONTROL_QUEUE_FRAMES * 2 {
                if let Err(e) = sharer.send_control(&big).await {
                    return e.to_string();
                }
            }
            String::new()
        };
        let e = tokio::time::timeout(Duration::from_secs(10), flood)
            .await
            .expect("send_control must not wait");
        assert!(e.contains("stopped reading"), "{e}");
    }

    const KEY: [u8; 32] = [0x5A; 32];
    const TEN: Duration = Duration::from_secs(10);

    async fn connect(
        from: &SessionEndpoint,
        to: &SessionEndpoint,
        key: &[u8; 32],
    ) -> Result<Authenticated, TransportError> {
        from.connect_and_authenticate(to.addr(), "sr-T", key, [3; 32], [4; 32], to.endpoint_id())
            .await
    }

    #[tokio::test]
    async fn strangers_who_connect_first_do_not_keep_the_sharer_out() {
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let stranger = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let sharer = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let accept = helper.accept_sharer("sr-T", &KEY, [1; 32], [2; 32], TEN);
        let others = async {
            // One stays silent, one sends a wrong proof, then the sharer arrives.
            let silent = stranger
                .inner()
                .connect(helper.addr(), TUNA_REMOTE_ALPN)
                .await
                .unwrap();
            assert!(connect(&stranger, &helper, &[0x99; 32]).await.is_err());
            let peer =
                tokio::time::timeout(Duration::from_secs(3), connect(&sharer, &helper, &KEY))
                    .await
                    .expect("not held up by the silent stranger")
                    .unwrap();
            (silent, peer)
        };
        let (accepted, (_silent, _peer)) = tokio::join!(accept, others);
        assert_eq!(accepted.unwrap().1.sender_endpoint, sharer.endpoint_id());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn many_silent_strangers_do_not_keep_the_sharer_out() {
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let stranger = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let sharer = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let accept = helper.accept_sharer("sr-T", &KEY, [1; 32], [2; 32], TEN);
        let others = async {
            let mut silent = JoinSet::new();
            for _ in 0..4 * MAX_PENDING_HANDSHAKES {
                let (from, to) = (stranger.inner().clone(), helper.addr());
                silent.spawn(async move {
                    let conn = from.connect(to, TUNA_REMOTE_ALPN).await;
                    tokio::time::sleep(TEN).await;
                    drop(conn);
                });
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            tokio::time::timeout(PROOF_TIMEOUT / 2, connect(&sharer, &helper, &KEY))
                .await
                .expect("not held up by the silent strangers")
                .unwrap()
        };
        let (accepted, _peer) = tokio::join!(accept, others);
        assert_eq!(accepted.unwrap().1.sender_endpoint, sharer.endpoint_id());
    }

    #[tokio::test]
    async fn a_new_handshake_takes_the_place_of_the_oldest() {
        let mut tasks = JoinSet::new();
        let mut pending = PendingHandshakes::default();
        let mut start = |pending: &mut PendingHandshakes, peer: u8| {
            pending.make_room(&vec![peer]);
            let task = tasks.spawn(std::future::pending::<()>());
            pending.0.push((vec![peer], task));
        };
        let peers = |p: &PendingHandshakes| p.0.iter().map(|(a, _)| a[0]).collect::<Vec<_>>();
        start(&mut pending, 1);
        // One peer competes with itself only.
        for _ in 0..10 {
            start(&mut pending, 2);
        }
        assert_eq!(peers(&pending), [1, 2, 2, 2, 2]);
        for peer in 3..=13 {
            start(&mut pending, peer);
        }
        assert_eq!(pending.0.len(), MAX_PENDING_HANDSHAKES);
        start(&mut pending, 14);
        assert_eq!(pending.0.len(), MAX_PENDING_HANDSHAKES);
        assert_eq!(peers(&pending)[..2], [2, 2]);
        // Those that are over take up no room.
        pending.0[0].1.abort();
        tokio::task::yield_now().await;
        assert!(pending.0[0].1.is_finished());
        start(&mut pending, 15);
        assert_eq!(pending.0.len(), MAX_PENDING_HANDSHAKES);
    }

    /// Bytes that `to` takes in when `from` sends all it can on streams that nobody reads.
    async fn unread_bytes(from: &Connection, to: &Connection) -> u64 {
        let mut streams = JoinSet::new();
        for i in 0..200 {
            let conn = from.clone();
            streams.spawn(async move {
                let mut stream = if i % 2 == 0 {
                    conn.open_uni().await.unwrap()
                } else {
                    conn.open_bi().await.unwrap().0
                };
                while stream.write_all(&[0; 16 * 1024]).await.is_ok() {}
            });
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
        to.stats().udp_rx.bytes
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_can_leave_only_so_much_unread() {
        // Before the proof.
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let stranger = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let (held, conn) = tokio::join!(
            async { helper.inner().accept().await.unwrap().await.unwrap() },
            stranger.inner().connect(helper.addr(), TUNA_REMOTE_ALPN)
        );
        let before = unread_bytes(&conn.unwrap(), &held).await;

        // In a session, from the helper, who has nothing but control messages to send,
        // and from the sharer.
        let ((_h, helper), (_s, sharer)) = connected_pair().await;
        let from_helper = unread_bytes(&helper.conn, &sharer.conn).await;
        let from_sharer = unread_bytes(&sharer.conn, &helper.conn).await;
        assert!(before <= 1_000_000, "{before}");
        assert!(from_helper <= 1_000_000, "{from_helper}");
        assert!(from_sharer <= 25_000_000, "{from_sharer}");

        // Unread video does not hold up the control stream.
        let mut control = (helper, sharer);
        control
            .1
            .send_control(&ControlMessage::ViewRequest)
            .await
            .unwrap();
        let got = tokio::time::timeout(TEN, control.0.recv_control()).await;
        assert_eq!(got.unwrap().unwrap(), ControlMessage::ViewRequest);
    }

    #[tokio::test]
    async fn waiting_for_the_sharer_stops_after_five_wrong_proofs() {
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let stranger = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let accept = helper.accept_sharer("sr-T", &KEY, [1; 32], [2; 32], TEN);
        let attempts = async {
            for _ in 0..MAX_FAILED_ATTEMPTS_PER_TOPIC {
                assert!(connect(&stranger, &helper, &[0x99; 32]).await.is_err());
            }
        };
        let (accepted, ()) = tokio::join!(accept, attempts);
        assert!(matches!(accepted, Err(TransportError::AuthFailed(_))));
    }

    #[tokio::test]
    async fn peers_that_do_not_know_the_session_do_not_use_up_the_attempts() {
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let stranger = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let sharer = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let accept = helper.accept_sharer("sr-T", &KEY, [1; 32], [2; 32], TEN);
        let others = async {
            let (addr, id) = (helper.addr(), helper.endpoint_id());
            for _ in 0..2 * MAX_FAILED_ATTEMPTS_PER_TOPIC {
                let r = stranger
                    .connect_and_authenticate(addr.clone(), "sr-X", &KEY, [3; 32], [4; 32], id)
                    .await;
                assert!(r.is_err());
            }
            connect(&sharer, &helper, &KEY).await.unwrap()
        };
        let (accepted, _peer) = tokio::join!(accept, others);
        assert_eq!(accepted.unwrap().1.sender_endpoint, sharer.endpoint_id());
    }

    #[tokio::test]
    async fn a_silent_connection_does_not_outlast_the_accept_timeout() {
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let stranger = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let _silent = tokio::join!(
            async {
                let half = Duration::from_millis(500);
                let r = helper.accept_and_authenticate("sr-T", &KEY, [1; 32], [2; 32], half);
                let r = tokio::time::timeout(TEN, r).await.expect("must time out");
                assert!(matches!(r, Err(TransportError::Accept(_))));
            },
            stranger.inner().connect(helper.addr(), TUNA_REMOTE_ALPN)
        );
    }

    #[tokio::test]
    async fn a_peer_cannot_claim_another_endpoint_even_with_the_session_key() {
        let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let liar = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
        let accept = helper.accept_and_authenticate("sr-T", &KEY, [1; 32], [2; 32], TEN);
        let lie = async {
            let conn = liar
                .inner()
                .connect(helper.addr(), TUNA_REMOTE_ALPN)
                .await
                .unwrap();
            let (mut send, recv) = conn.open_bi().await.unwrap();
            let frame = HandshakeProofFrame {
                version: 1,
                session_id: "sr-T".into(),
                sender_endpoint: [0xEE; 32],
                sender_identity: [3; 32],
                sender_x25519: [4; 32],
                proof: compute_session_proof(&KEY, PeerRole::Sharer, &helper.endpoint_id()),
            };
            write_cbor_framed(&mut send, &frame, MAX_CONTROL_FRAME_BYTES)
                .await
                .unwrap();
            (conn, send, recv)
        };
        let (accepted, _open) = tokio::join!(accept, lie);
        assert!(matches!(accepted, Err(TransportError::AuthFailed(m)) if m.contains("endpoint")));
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
