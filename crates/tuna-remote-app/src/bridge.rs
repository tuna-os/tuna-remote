//! Tokio-backed session bridge between the UI and live `DaemonSession`s (#20).
//!
//! The UI thread sends [`HelperCommand`] / [`SharerCommand`] values (button
//! clicks) and receives [`HelperEvent`] / [`SharerEvent`] values over unbounded
//! tokio channels, which can be awaited from a `glib::MainContext` future
//! without blocking the GTK main loop. Events are folded into
//! [`HelperUiModel`] / [`SharerUiModel`] with [`apply_helper_event`] /
//! [`apply_sharer_event`], so all consent and input gating stays in the models
//! and the daemon state machines. Kept free of GTK so it is testable headless.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tuna_remote_daemon::audit::{AuditError, LocalAuditStore};
use tuna_remote_daemon::discovery::{DiscoveryService, RendezvousBackend};
use tuna_remote_daemon::pacing::FramePacer;
use tuna_remote_daemon::portal::{PortalBackend, PortalError};
use tuna_remote_daemon::session::{now_unix_ms, DaemonSession, SessionError};
use tuna_remote_daemon::transport::{
    endpoint_addr_from_bytes, AuthenticatedChannel, EndpointAddr, ReceivedVideoFrame, RelayPolicy,
    SessionEndpoint, TransportError,
};
use tuna_remote_protocol::{
    security_code, Argon2Params, ControlMessage, ControlReleaseReason, InvitationPayload,
    PairingCode, SessionEndReason, SessionEvent, SessionEventType, SessionState, VideoFramePacket,
    PAIRING_TTL_MS, USER_FACING_CODE_ERROR,
};

use crate::controller::{HelperUiModel, SharerUiModel};
use tuna_remote_daemon::media::validate_untrusted_video_packet;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Direct address of the helper endpoint, shared in-process when relays and
/// address discovery are unavailable (tests, local harness, smoke mode).
pub type AddrHint = Arc<Mutex<Option<EndpointAddr>>>;

/// Everything a bridge needs to run one session.
pub struct BridgeDeps<P, B> {
    pub portal: Arc<P>,
    pub store: Arc<LocalAuditStore>,
    pub rendezvous: Arc<B>,
    pub kdf: Argon2Params,
    pub relay: RelayPolicy,
    /// `None` in production: the sharer dials the endpoint ID via relay/discovery.
    pub addr_hint: Option<AddrHint>,
}

impl<P, B> Clone for BridgeDeps<P, B> {
    fn clone(&self) -> Self {
        Self {
            portal: self.portal.clone(),
            store: self.store.clone(),
            rendezvous: self.rendezvous.clone(),
            kdf: self.kdf,
            relay: self.relay.clone(),
            addr_hint: self.addr_hint.clone(),
        }
    }
}

#[derive(Debug)]
pub enum HelperCommand {
    /// "Create Code".
    NewSession,
    /// "Request Control".
    RequestControl,
    SendChat(String),
    /// Pointer/keyboard event from the viewer; forwarded only while CONTROLLING.
    Input(tuna_remote_protocol::InputEvent),
    /// "End Session".
    End,
}

#[derive(Debug)]
pub enum HelperEvent {
    CodeIssued {
        session_id: String,
        code: PairingCode,
    },
    PeerConnected {
        /// Both sides see the same one, see [`security_code`].
        security_code: String,
    },
    ViewGranted,
    ViewDenied,
    /// A validated H.264 access unit from the sharer; only emitted once view
    /// consent was granted.
    Video(ReceivedVideoFrame),
    ControlResponse(bool),
    /// The sharer took control back; the screen stays shared.
    ControlStopped,
    Chat {
        text: String,
        ts_ms: u64,
    },
    Ended {
        revoked: bool,
        error: Option<String>,
    },
    Failed(String),
    /// Follows `Ended`: the other side's last log events have arrived, or will not.
    LogComplete,
}

#[derive(Debug)]
pub enum SharerCommand {
    /// "Connect" with the code the user typed.
    Connect(String),
    AllowView,
    DenyView,
    GrantControl,
    /// Answer to a request. Takes control back if the helper has it.
    DenyControl,
    /// "Stop Control": back to view-only.
    StopControl,
    SendChat(String),
    /// One captured H.264 access unit; sent only while VIEWING/CONTROLLING.
    SendVideo(VideoFramePacket),
    /// "End Session", or "Cancel" while the code is being looked up.
    Revoke,
}

/// Why view consent did not start; the session is ended in every case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewDenyKind {
    /// The sharer pressed "Decline" in the app.
    Declined,
    /// The system portal dialog was declined.
    PortalDenied,
    /// The screen is locked, so the portal refused to start a screencast.
    ScreenLocked,
    Other(String),
}

#[derive(Debug)]
pub enum SharerEvent {
    CodeRejected(String),
    /// The user gave up before the helper was found.
    Cancelled,
    PeerConnected {
        session_id: String,
        security_code: String,
    },
    ViewGranted,
    ViewDenied(ViewDenyKind),
    ControlRequested,
    ControlGranted,
    ControlDenied,
    ControlStopped,
    /// An input message crossed the wire from the helper (before the daemon's
    /// own gating). Lets tests verify the helper side withholds input.
    RemoteInputReceived,
    Chat {
        text: String,
        ts_ms: u64,
    },
    Ended {
        result: Result<(), String>,
    },
    Failed(String),
    /// Follows `Ended`: the other side's last log events have arrived, or will not.
    LogComplete,
}

/// Handle used by the UI to drive the helper-side session task.
pub struct HelperBridge {
    cmd: UnboundedSender<HelperCommand>,
}

impl HelperBridge {
    pub fn spawn<P, B>(
        rt: &tokio::runtime::Handle,
        deps: BridgeDeps<P, B>,
    ) -> (Self, UnboundedReceiver<HelperEvent>)
    where
        P: PortalBackend + 'static,
        B: RendezvousBackend + 'static,
    {
        let (cmd, cmd_rx) = unbounded_channel();
        let (ev_tx, ev_rx) = unbounded_channel();
        drop(rt.spawn(async move {
            let mut cmd_rx = cmd_rx;
            // One session at a time; after it ends the bridge accepts the next start/connect.
            loop {
                match helper_run(deps.clone(), &mut cmd_rx, &ev_tx).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        let _ = ev_tx.send(HelperEvent::Failed(e));
                        let _ = ev_tx.send(HelperEvent::Ended {
                            revoked: false,
                            error: None,
                        });
                    }
                }
            }
        }));
        (Self { cmd }, ev_rx)
    }

    pub fn send(&self, c: HelperCommand) {
        let _ = self.cmd.send(c);
    }
}

/// Handle used by the UI to drive the sharer-side session task.
pub struct SharerBridge {
    cmd: UnboundedSender<SharerCommand>,
}

impl SharerBridge {
    pub fn spawn<P, B>(
        rt: &tokio::runtime::Handle,
        deps: BridgeDeps<P, B>,
    ) -> (Self, UnboundedReceiver<SharerEvent>)
    where
        P: PortalBackend + 'static,
        B: RendezvousBackend + 'static,
    {
        let (cmd, cmd_rx) = unbounded_channel();
        let (ev_tx, ev_rx) = unbounded_channel();
        drop(rt.spawn(async move {
            let mut cmd_rx = cmd_rx;
            // Kept between sessions: it knows which codes are used up on this side.
            let mut disc = DiscoveryService::new(deps.rendezvous.clone(), deps.kdf);
            // One session at a time; after it ends the bridge accepts the next start/connect.
            loop {
                match sharer_run(deps.clone(), &mut disc, &mut cmd_rx, &ev_tx).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        let _ = ev_tx.send(SharerEvent::Failed(e));
                        let _ = ev_tx.send(SharerEvent::Ended { result: Ok(()) });
                    }
                }
            }
        }));
        (Self { cmd }, ev_rx)
    }

    pub fn send(&self, c: SharerCommand) {
        let _ = self.cmd.send(c);
    }
}

/// "Delete local copy": removes only this device's log, never the peer's.
pub fn delete_local_copy(store: &LocalAuditStore, session_id: &str) -> Result<bool, AuditError> {
    store.delete_local_session(session_id)
}

/// Peer messages that reach the UI may arrive at this rate, after an initial burst. No
/// person chats that fast, and the UI's event queue has no size limit of its own.
const PEER_EVENTS_PER_SEC: f64 = 50.0;
const PEER_EVENT_BURST: f64 = 200.0;

/// Token bucket for messages with which the peer makes this side queue UI events.
struct PeerEventLimit {
    tokens: f64,
    last: Instant,
}

impl PeerEventLimit {
    fn new() -> Self {
        Self {
            tokens: PEER_EVENT_BURST,
            last: Instant::now(),
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        let gained = now.duration_since(self.last).as_secs_f64() * PEER_EVENTS_PER_SEC;
        self.tokens = (self.tokens + gained).min(PEER_EVENT_BURST);
        self.last = now;
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }

    /// For messages that a well-behaved peer never sends in such numbers.
    fn check(&mut self) -> Result<(), String> {
        if self.allow(Instant::now()) {
            Ok(())
        } else {
            Err("The other side sent too many messages.".into())
        }
    }
}

/// How long the user is left alone after refusing or stopping control. Requests in that time
/// are declined without asking.
const CONTROL_COOLDOWN: Duration = Duration::from_secs(10);

/// Decides which of the helper's control requests reach the user: one at a time.
#[derive(Default)]
struct ControlRequests {
    asking: bool,
    quiet_until: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
enum ControlRequestAction {
    Ask,
    Decline,
    /// The user is being asked already; the answer will follow.
    Ignore,
}

impl ControlRequests {
    fn received(&mut self, now: Instant) -> ControlRequestAction {
        if self.asking {
            ControlRequestAction::Ignore
        } else if self.quiet_until.is_some_and(|t| now < t) {
            ControlRequestAction::Decline
        } else {
            self.asking = true;
            ControlRequestAction::Ask
        }
    }

    fn granted(&mut self) {
        self.asking = false;
    }

    fn refused(&mut self, now: Instant) {
        self.asking = false;
        self.quiet_until = Some(now + CONTROL_COOLDOWN);
    }
}

/// Send the peer what was added to this side's log, in order.
async fn send_log<P: PortalBackend>(
    sess: &mut DaemonSession<P>,
    chan: &mut AuthenticatedChannel,
) -> Result<(), String> {
    for event in sess.log_builder.take_unsent() {
        let msg = if event.event_type == SessionEventType::ChatMessage {
            ControlMessage::ChatSync { event }
        } else {
            ControlMessage::AuditSyncBatch {
                events: vec![event],
            }
        };
        chan.send_control(&msg).await.map_err(err)?;
    }
    Ok(())
}

/// Store log events from the peer. Each one counts against the message limit.
fn receive_log<P: PortalBackend>(
    sess: &mut DaemonSession<P>,
    limit: &mut PeerEventLimit,
    events: &[SessionEvent],
) -> Result<(), String> {
    for event in events {
        limit.check()?;
        sess.receive_peer_event(event).map_err(err)?;
    }
    Ok(())
}

/// Exchange the last log events and close the connection. Both sides send `SessionEnd`
/// after their last event; whoever has the other's hangs up.
///
/// Call this only after the local teardown: the peer decides how long it takes, up to two
/// seconds.
async fn say_goodbye<P: PortalBackend>(
    sess: &mut DaemonSession<P>,
    chan: &mut AuthenticatedChannel,
    limit: &mut PeerEventLimit,
    end: Goodbye,
) {
    let _ = send_log(sess, chan).await;
    let _ = chan.send_control(&end.message).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(msg) = chan.recv_control().await {
            let stored = match msg {
                ControlMessage::SessionEnd { .. } if !end.peer_ended_first => return,
                ControlMessage::AuditSyncBatch { events } => receive_log(sess, limit, &events),
                ControlMessage::ChatSync { event } => receive_log(sess, limit, &[event]),
                _ => Ok(()),
            };
            if stored.is_err() {
                return;
            }
        }
    })
    .await;
    chan.close(b"session ended");
}

/// The message with which this side ends the session.
struct Goodbye {
    message: ControlMessage,
    /// The peer has sent its `SessionEnd` already, so this one is the answer.
    peer_ended_first: bool,
}

impl Goodbye {
    fn new(revoked: bool, reason: &str) -> Self {
        Self {
            message: ControlMessage::SessionEnd {
                revoked,
                reason: reason.into(),
            },
            peer_ended_first: false,
        }
    }

    fn answer(revoked: bool) -> Self {
        Self {
            peer_ended_first: true,
            ..Self::new(revoked, "peer ended session")
        }
    }
}

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// [`security_code`] off the async threads: it is slow on purpose.
async fn compute_security_code(
    kdf: Argon2Params,
    session_key: [u8; 32],
    helper_endpoint: [u8; 32],
    sharer_endpoint: [u8; 32],
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        security_code(&session_key, &helper_endpoint, &sharer_endpoint, kdf)
    })
    .await
    .map_err(err)?
    .map_err(err)
}

async fn helper_run<P, B>(
    deps: BridgeDeps<P, B>,
    cmds: &mut UnboundedReceiver<HelperCommand>,
    ev: &UnboundedSender<HelperEvent>,
) -> Result<bool, String>
where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
{
    loop {
        match cmds.recv().await {
            Some(HelperCommand::NewSession) => break,
            Some(_) => {}
            None => return Ok(false),
        }
    }
    let ep = SessionEndpoint::bind(deps.relay.clone())
        .await
        .map_err(err)?;
    let (mut sess, code) =
        DaemonSession::new_helper(deps.portal, deps.store, PAIRING_TTL_MS).map_err(err)?;
    let own_id = sess.log_builder.author_public_bytes();
    let inv = InvitationPayload::new(
        sess.session_id.clone(),
        ep.endpoint_id(),
        own_id,
        *sess.session_key(),
        now_unix_ms(),
    );
    let disc = DiscoveryService::new(deps.rendezvous, deps.kdf);
    let topic = disc
        .publish_invitation(&code, &inv)
        .await
        .map_err(err)?
        .topic;
    if let Some(h) = &deps.addr_hint {
        *h.lock().expect("addr hint poisoned") = Some(ep.addr());
    }
    let _ = ev.send(HelperEvent::CodeIssued {
        session_id: sess.session_id.clone(),
        code,
    });

    let sid = sess.session_id.clone();
    let key = *sess.session_key();
    let x = sess.chat_cipher.own_public_bytes();
    let accepted = {
        let accept = ep.accept_sharer(&sid, &key, own_id, x, Duration::from_millis(PAIRING_TTL_MS));
        tokio::pin!(accept);
        loop {
            tokio::select! {
                r = &mut accept => break Some(r),
                c = cmds.recv() => match c {
                    Some(HelperCommand::End) | None => break None,
                    Some(_) => {}
                },
            }
        }
    };
    // The code is used up, whatever came of it.
    disc.withdraw_invitation(topic).await;
    let (accepted, reason) = match accepted {
        Some(Ok(peer)) => (Some(peer), SessionEndReason::HelperEnded),
        Some(Err(e)) => {
            let _ = ev.send(HelperEvent::Failed(match e {
                TransportError::Accept(_) => {
                    "Nobody connected in time. Start a new session to get a new code.".into()
                }
                TransportError::AuthFailed(_) => {
                    "Too many failed attempts to connect. Start a new session to get a new code."
                        .into()
                }
                e => err(e),
            }));
            (None, SessionEndReason::Error)
        }
        None => (None, SessionEndReason::HelperEnded),
    };
    let Some((chan, proof, _)) = accepted else {
        let res = sess.end_cleanly(reason).await;
        ep.close_and_zeroize_async().await;
        let _ = ev.send(HelperEvent::Ended {
            revoked: false,
            error: res.err().map(err),
        });
        return Ok(true);
    };
    sess.open_authenticated_group(
        &proof.sender_identity,
        &own_id,
        ep.endpoint_id(),
        proof.sender_endpoint,
        proof.sender_x25519,
        None,
    )
    .map_err(err)?;
    let mut chan = chan;
    let security_code =
        compute_security_code(deps.kdf, key, ep.endpoint_id(), proof.sender_endpoint).await?;
    let _ = ev.send(HelperEvent::PeerConnected { security_code });
    let (vtx, mut vrx) = unbounded_channel();
    chan.spawn_video_receiver(vtx);

    let mut limit = PeerEventLimit::new();
    let mut goodbye = None;
    let outcome: Result<(bool, Option<String>), String> = async { Ok(loop {
        send_log(&mut sess, &mut chan).await?;
tokio::select! {
            c = cmds.recv() => match c {
                Some(HelperCommand::End) | None => {
                    let error = sess.revoke("helper ended session").await.err().map(err);
                    goodbye = Some(Goodbye::new(true, "helper ended session"));
                    break (true, error);
                }
                Some(HelperCommand::RequestControl) => {
                    if sess.state_machine.state() == SessionState::Viewing {
                        chan.send_control(&ControlMessage::ControlRequest).await.map_err(err)?;
                    }
                }
                Some(HelperCommand::SendChat(text)) => {
                    // `send_log` delivers it.
sess.send_encrypted_chat(&text).map_err(err)?;
                }
                Some(HelperCommand::Input(e)) => {
                    if sess.state_machine.state() == SessionState::Controlling {
                        chan.send_control(&ControlMessage::Input(e)).await.map_err(err)?;
                    }
                }
                Some(HelperCommand::NewSession) => {}
            },
            Some(pkt) = vrx.recv() => {
                // Untrusted: drop unless the sharer consented and the packet is sane.
                if matches!(
                    sess.state_machine.state(),
                    SessionState::Viewing | SessionState::Controlling
                ) && validate_untrusted_video_packet(&pkt).is_ok()
                {
                    let _ = ev.send(HelperEvent::Video(pkt));
                }
            }
            msg = chan.recv_control() => match msg {
                Ok(ControlMessage::ViewConsent { granted: true, .. }) => {
                    sess.state_machine.grant_view().map_err(err)?;
                    let _ = ev.send(HelperEvent::ViewGranted);
                }
                Ok(ControlMessage::ViewConsent { granted: false, .. }) => {
                    limit.check()?;
                    let _ = ev.send(HelperEvent::ViewDenied);
                }
                Ok(ControlMessage::ControlConsent { granted }) => {
                    limit.check()?;
                    if granted {
                        sess.state_machine.grant_control().map_err(err)?;
                    }
                    let _ = ev.send(HelperEvent::ControlResponse(granted));
                }
                Ok(ControlMessage::ControlRelease { .. }) => {
                    limit.check()?;
                    sess.state_machine.release_control().map_err(err)?;
                    let _ = ev.send(HelperEvent::ControlStopped);
                }
                Ok(ControlMessage::ChatSync { event }) => {
                    receive_log(&mut sess, &mut limit, std::slice::from_ref(&event))?;
                    if let Ok(text) = sess.decrypt_received_chat(&event) {
                        let _ = ev.send(HelperEvent::Chat { text, ts_ms: now_unix_ms() });
                    }
                }
                Ok(ControlMessage::SessionEnd { revoked, .. }) => {
                    goodbye = Some(Goodbye::answer(revoked));
                    let r = if revoked {
                        sess.revoke("sharer revoked session").await
                    } else {
                        sess.end_cleanly(SessionEndReason::SharerEnded).await
                    };
                    break (revoked, r.err().map(err));
                }
                Ok(ControlMessage::AuditSyncBatch { events }) => {
                    receive_log(&mut sess, &mut limit, &events)?;
                }
                Ok(_) => {}
                Err(e) => {
 tracing::warn!("connection lost: {e}");
 return Err("The connection to the other person was lost.".into());
 }
            },
        }
    }) }
    .await;
    let (revoked, error) = match outcome {
        Ok(end) => end,
        Err(e) => {
            chan.close(b"session error");
            let ended = sess.end_cleanly(SessionEndReason::Error).await;
            let _ = ev.send(HelperEvent::Failed(e));
            (false, ended.err().map(err))
        }
    };
    let _ = ev.send(HelperEvent::Ended { revoked, error });
    if let Some(end) = goodbye {
        say_goodbye(&mut sess, &mut chan, &mut limit, end).await;
        let _ = ev.send(HelperEvent::LogComplete);
    }
    ep.close_and_zeroize_async().await;
    Ok(true)
}

trait CaptureSlotOps {
    async fn maybe_start<P: PortalBackend>(
        &mut self,
        portal: &P,
        node_id: Option<u32>,
        ev: &UnboundedSender<SharerEvent>,
    );
    async fn recv(&mut self) -> VideoFramePacket;
    fn stop(&mut self);
}

#[cfg(feature = "media-gst")]
mod capture_slot {
    use std::os::fd::OwnedFd;
    use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
    use tuna_remote_daemon::media::gst_pipeline::VideoCapturePipeline;
    use tuna_remote_daemon::media::MediaError;
    use tuna_remote_daemon::portal::PortalBackend;
    use tuna_remote_protocol::VideoFramePacket;

    use super::{CaptureSlotOps, SharerEvent};

    pub(super) struct CaptureSlot<F> {
        pipeline: Option<VideoCapturePipeline>,
        rx: Option<UnboundedReceiver<VideoFramePacket>>,
        starter: F,
    }

    impl<F> CaptureSlot<F> {
        pub(super) fn new(starter: F) -> Self {
            Self {
                pipeline: None,
                rx: None,
                starter,
            }
        }
    }

    impl<F> CaptureSlotOps for CaptureSlot<F>
    where
        F: FnMut(
            &OwnedFd,
            u32,
        )
            -> Result<(VideoCapturePipeline, UnboundedReceiver<VideoFramePacket>), MediaError>,
    {
        async fn maybe_start<P: PortalBackend>(
            &mut self,
            portal: &P,
            node_id: Option<u32>,
            ev: &UnboundedSender<SharerEvent>,
        ) {
            let Some(node_id) = node_id else {
                return;
            };
            let Some(pw_fd) = portal.take_pipewire_fd().await else {
                return;
            };
            match (self.starter)(&pw_fd, node_id) {
                Ok((cap, rx)) => {
                    self.pipeline = Some(cap);
                    self.rx = Some(rx);
                }
                Err(e) => {
                    let _ = ev.send(SharerEvent::Failed(format!(
                        "Screen capture unavailable: {e}"
                    )));
                }
            }
        }

        async fn recv(&mut self) -> VideoFramePacket {
            match &mut self.rx {
                Some(rx) => match rx.recv().await {
                    Some(pkt) => pkt,
                    None => {
                        self.rx = None;
                        std::future::pending().await
                    }
                },
                None => std::future::pending().await,
            }
        }

        fn stop(&mut self) {
            self.rx = None;
            self.pipeline = None;
        }
    }
}

#[cfg(not(feature = "media-gst"))]
mod capture_slot {
    use tokio::sync::mpsc::UnboundedSender;
    use tuna_remote_daemon::portal::PortalBackend;
    use tuna_remote_protocol::VideoFramePacket;

    use super::{CaptureSlotOps, SharerEvent};

    pub(super) struct CaptureSlot;

    impl CaptureSlot {
        pub(super) fn default_slot() -> Self {
            Self
        }
    }

    impl CaptureSlotOps for CaptureSlot {
        async fn maybe_start<P: PortalBackend>(
            &mut self,
            _portal: &P,
            _node_id: Option<u32>,
            _ev: &UnboundedSender<SharerEvent>,
        ) {
        }

        async fn recv(&mut self) -> VideoFramePacket {
            std::future::pending().await
        }

        fn stop(&mut self) {}
    }
}

/// An authenticated connection to the helper, before any consent.
struct HelperConnection<P: PortalBackend> {
    ep: SessionEndpoint,
    sess: DaemonSession<P>,
    chan: AuthenticatedChannel,
    security_code: String,
}

/// Sharer side: connect to the helper from the invitation and open the session group.
async fn connect_to_helper<P, B>(
    deps: &BridgeDeps<P, B>,
    invitation: &InvitationPayload,
) -> Result<HelperConnection<P>, String>
where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
{
    let ep = SessionEndpoint::bind(deps.relay.clone())
        .await
        .map_err(err)?;
    let mut sess = DaemonSession::new_sharer(
        invitation.session_id.clone(),
        invitation.session_key,
        false,
        deps.portal.clone(),
        deps.store.clone(),
    )
    .map_err(err)?;
    let own_id = sess.log_builder.author_public_bytes();
    let hinted = deps
        .addr_hint
        .as_ref()
        .and_then(|h| h.lock().expect("addr hint poisoned").clone());
    let helper_addr = match hinted {
        Some(a) => a,
        None => endpoint_addr_from_bytes(invitation.helper_endpoint).map_err(err)?,
    };
    let connect = ep.connect_and_authenticate(
        helper_addr,
        &sess.session_id,
        sess.session_key(),
        own_id,
        sess.chat_cipher.own_public_bytes(),
        invitation.helper_endpoint,
    );
    let (chan, proof, _) = tokio::time::timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| USER_FACING_CODE_ERROR.to_owned())?
        .map_err(err)?;
    if proof.sender_identity != invitation.helper_identity {
        chan.close(b"identity mismatch");
        return Err("The other computer is not the one that issued the code.".into());
    }
    sess.open_authenticated_group(
        &own_id,
        &proof.sender_identity,
        proof.sender_endpoint,
        ep.endpoint_id(),
        proof.sender_x25519,
        None,
    )
    .map_err(err)?;
    let security_code = compute_security_code(
        deps.kdf,
        invitation.session_key,
        proof.sender_endpoint,
        ep.endpoint_id(),
    )
    .await?;
    Ok(HelperConnection {
        security_code,
        ep,
        sess,
        chan,
    })
}

async fn sharer_run<P, B>(
    deps: BridgeDeps<P, B>,
    disc: &mut DiscoveryService<B>,
    cmds: &mut UnboundedReceiver<SharerCommand>,
    ev: &UnboundedSender<SharerEvent>,
) -> Result<bool, String>
where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
{
    let pacer = Arc::<FramePacer>::default();
    #[cfg(feature = "media-gst")]
    let capture = {
        let pacer = pacer.clone();
        capture_slot::CaptureSlot::new(move |fd: &std::os::fd::OwnedFd, node_id: u32| {
            tuna_remote_daemon::media::gst_pipeline::VideoCapturePipeline::start_pipewire(
                fd,
                node_id,
                pacer.clone(),
            )
        })
    };
    #[cfg(not(feature = "media-gst"))]
    let capture = capture_slot::CaptureSlot::default_slot();
    sharer_run_with_capture(deps, disc, cmds, ev, capture, pacer).await
}

async fn sharer_run_with_capture<P, B, C>(
    deps: BridgeDeps<P, B>,
    disc: &mut DiscoveryService<B>,
    cmds: &mut UnboundedReceiver<SharerCommand>,
    ev: &UnboundedSender<SharerEvent>,
    mut capture: C,
    pacer: Arc<FramePacer>,
) -> Result<bool, String>
where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
    C: CaptureSlotOps,
{
    // Retry on bad codes until one resolves.
    let (keys, invitation) = loop {
        match cmds.recv().await {
            Some(SharerCommand::Connect(raw)) => {
                let found = {
                    let lookup = disc.resolve_code(&raw, now_unix_ms());
                    tokio::pin!(lookup);
                    loop {
                        tokio::select! {
                            found = &mut lookup => break Some(found),
                            c = cmds.recv() => match c {
                                Some(SharerCommand::Revoke) => break None,
                                Some(_) => {}
                                None => return Ok(false),
                            },
                        }
                    }
                };
                match found {
                    // The helper chooses the session ID. Another session's would mix the logs.
                    Some(Ok((keys, inv)))
                        if !disc.is_retry(&keys, &inv)
                            && deps.store.has_session(&inv.session_id).unwrap_or(false) =>
                    {
                        let _ = ev.send(SharerEvent::CodeRejected(USER_FACING_CODE_ERROR.into()));
                    }
                    Some(Ok(found)) => break found,
                    Some(Err(_)) => {
                        let _ = ev.send(SharerEvent::CodeRejected(USER_FACING_CODE_ERROR.into()));
                    }
                    None => {
                        let _ = ev.send(SharerEvent::Cancelled);
                    }
                }
            }
            Some(_) => {}
            None => return Ok(false),
        }
    };
    let portal = deps.portal.clone();
    let connected = connect_to_helper(&deps, &invitation).await;
    if connected.is_err() {
        disc.connection_failed(&keys, &invitation);
    }
    let HelperConnection {
        ep,
        mut sess,
        mut chan,
        security_code,
    } = connected?;
    // An approval counts only once the user can see who is connected.
    let mut cancelled = false;
    while let Ok(c) = cmds.try_recv() {
        cancelled |= matches!(c, SharerCommand::Revoke);
    }
    let _ = ev.send(SharerEvent::PeerConnected {
        session_id: sess.session_id.clone(),
        security_code,
    });

    let mut video = chan.spawn_video_sender(pacer);
    let mut limit = PeerEventLimit::new();
    // Separate: moving the mouse is allowed to exceed the rate.
    let mut input_notices = PeerEventLimit::new();
    let mut requests = ControlRequests::default();
    // Set when the session ends in order: what to tell the helper, after the teardown.
    let mut goodbye = None;
    let outcome: Result<Result<(), String>, String> = async {
        // The system dialog, while it is open. Dropping it withdraws the question, so an
        // answer that comes after the end of the session has no effect.
        let mut dialog = None;
        Ok(loop {
        send_log(&mut sess, &mut chan).await?;
tokio::select! {
            // The user's commands go first: nothing may delay "End Session".
            biased;
            c = async {
                if cancelled { Some(SharerCommand::Revoke) } else { cmds.recv().await }
            } => match c {
                Some(SharerCommand::Revoke) | None => {
                    drop(dialog.take());
                    capture.stop();
                    video.stop();
                    let result = sess.revoke("sharer revoked session").await.map_err(err);
                    goodbye = Some(Goodbye::new(true, "sharer revoked session"));
                    break result;
                }
                Some(SharerCommand::AllowView) => {
                    if dialog.is_none() && sess.state_machine.state() == SessionState::Connected {
                        dialog = Some(portal.open_view_session(None));
                    }
                }
                Some(SharerCommand::DenyView) => {
                    drop(dialog.take());
                    let logged = sess.deny_view_consent("sharer declined").map_err(err);
                    let _ = ev.send(SharerEvent::ViewDenied(ViewDenyKind::Declined));
                    let ended = sess.end_cleanly(SessionEndReason::SharerEnded).await;
                    goodbye = Some(view_denied(&mut chan).await);
                    break logged.and(ended.map_err(err));
                }
                Some(SharerCommand::GrantControl)
                    if sess.state_machine.state() == SessionState::Controlling => {}
                Some(SharerCommand::GrantControl) => match sess.grant_control_consent().await {
                    Ok(()) => {
                        requests.granted();
                        chan.send_control(&ControlMessage::ControlConsent { granted: true })
                            .await.map_err(err)?;
                        let _ = ev.send(SharerEvent::ControlGranted);
                    }
                    Err(e) => {
                        requests.refused(Instant::now());
                        let _ = chan.send_control(&ControlMessage::ControlConsent { granted: false }).await;
                        let _ = ev.send(SharerEvent::Failed(err(e)));
                        let _ = ev.send(SharerEvent::ControlDenied);
                    }
                },
                // The user's last word counts, also when it crosses an earlier approval.
                Some(SharerCommand::StopControl | SharerCommand::DenyControl)
                    if sess.state_machine.state() == SessionState::Controlling =>
                {
                    requests.refused(Instant::now());
                    // If this fails, the session ends.
                    sess.release_control(ControlReleaseReason::SharerRevoked).await.map_err(err)?;
                    chan.send_control(&ControlMessage::ControlRelease {
                        reason: "sharer stopped control".into(),
                    }).await.map_err(err)?;
                    let _ = ev.send(SharerEvent::ControlStopped);
                    // Replaces the notification that the helper has control.
                    sess.notify_view_active().await;
                }
                Some(SharerCommand::StopControl) => {}
                Some(SharerCommand::DenyControl) => {
                    requests.refused(Instant::now());
                    sess.deny_control_consent().map_err(err)?;
                    chan.send_control(&ControlMessage::ControlConsent { granted: false })
                        .await.map_err(err)?;
                    let _ = ev.send(SharerEvent::ControlDenied);
                }
                Some(SharerCommand::SendChat(text)) => {
                    // `send_log` delivers it.
sess.send_encrypted_chat(&text).map_err(err)?;
                }
                Some(SharerCommand::SendVideo(pkt)) => {
                    if matches!(
                        sess.state_machine.state(),
                        SessionState::Viewing | SessionState::Controlling
                    ) {
                        video.send(pkt);
                    }
                }
                Some(SharerCommand::Connect(_)) => {}
            },
            answer = async {
                match dialog.as_mut() {
                    Some(answer) => answer.await,
                    None => std::future::pending().await,
                }
            } => {
                dialog = None;
                match sess.complete_view_consent(answer) {
                    Ok(grant) => {
                        chan.send_control(&ControlMessage::ViewConsent {
                            granted: true, reason: "approved".into(),
                        }).await.map_err(err)?;
                        let _ = ev.send(SharerEvent::ViewGranted);
                        capture.maybe_start(&*portal, grant.pipewire_node_id, ev).await;
                        sess.notify_view_active().await;
                    }
                    Err(e) => {
                        // `complete_view_consent` already logged `consent.view.denied`.
                        let kind = match &e {
                            SessionError::Portal(PortalError::ScreenLocked) => ViewDenyKind::ScreenLocked,
                            SessionError::Portal(PortalError::UserDenied) => ViewDenyKind::PortalDenied,
                            other => ViewDenyKind::Other(other.to_string()),
                        };
                        capture.stop();
                        video.stop();
                        let _ = ev.send(SharerEvent::ViewDenied(kind));
                        let ended = sess.end_cleanly(SessionEndReason::SharerEnded).await;
                        goodbye = Some(view_denied(&mut chan).await);
                        break ended.map_err(err);
                    }
                }
            }
            () = portal.session_ended(), if sess.portal_grant.is_some() => {
                capture.stop();
                let _ = ev.send(SharerEvent::Failed("Screen sharing was stopped by the desktop.".into()));
                video.stop();
                let result = sess.revoke("desktop ended screen sharing").await.map_err(err);
                goodbye = Some(Goodbye::new(true, "desktop ended screen sharing"));
                break result;
            }
            pkt = capture.recv() => {
                if matches!(
                    sess.state_machine.state(),
                    SessionState::Viewing | SessionState::Controlling
                ) {
                    video.send(pkt);
                }
            }
            msg = chan.recv_control() => match msg {
                Ok(ControlMessage::ControlRequest) => {
                    limit.check()?;
                    if sess.state_machine.state() == SessionState::Viewing {
                        match requests.received(Instant::now()) {
                            ControlRequestAction::Ask => {
                                let _ = ev.send(SharerEvent::ControlRequested);
                            }
                            ControlRequestAction::Decline => {
                                chan.send_control(&ControlMessage::ControlConsent { granted: false })
                                    .await.map_err(err)?;
                            }
                            ControlRequestAction::Ignore => {}
                        }
                    }
                }
                Ok(ControlMessage::ChatSync { event }) => {
                    receive_log(&mut sess, &mut limit, std::slice::from_ref(&event))?;
                    // It stays in the log, but nobody has agreed to talk before sharing.
                    if sess.state_machine.allows_media() {
                        if let Ok(text) = sess.decrypt_received_chat(&event) {
                            let _ = ev.send(SharerEvent::Chat { text, ts_ms: now_unix_ms() });
                        }
                    }
                }
                // Input is gated by the daemon itself (dropped unless CONTROLLING).
                Ok(ControlMessage::Input(e)) => {
                    // The helper can cause both events with every message.
                    let notify = input_notices.allow(Instant::now());
                    if notify {
                        let _ = ev.send(SharerEvent::RemoteInputReceived);
                    }
                    if let Err(e) = sess.handle_remote_input(e).await {
                        if notify {
                            let _ = ev.send(SharerEvent::Failed(format!("Remote control failed: {e}")));
                        }
                    }
                }
                Ok(ControlMessage::SessionEnd { .. }) => {
                    drop(dialog.take());
                    capture.stop();
                    video.stop();
                    goodbye = Some(Goodbye::answer(false));
                    break sess.end_cleanly(SessionEndReason::HelperEnded).await.map_err(err);
                }
                Ok(ControlMessage::AuditSyncBatch { events }) => {
                    receive_log(&mut sess, &mut limit, &events)?;
                }
                Ok(_) => {}
                Err(e) => {
 tracing::warn!("connection lost: {e}");
 return Err("The connection to the other person was lost.".into());
 }
            },
        }
    }) }
    .await;
    capture.stop();
    video.stop();
    let result = match outcome {
        Ok(result) => result,
        Err(e) => {
            let ended = sess.end_cleanly(SessionEndReason::Error).await;
            chan.close(b"session error");
            let _ = ev.send(SharerEvent::Failed(e));
            ended.map_err(err)
        }
    };
    let _ = ev.send(SharerEvent::Ended { result });
    if let Some(end) = goodbye {
        say_goodbye(&mut sess, &mut chan, &mut limit, end).await;
        let _ = ev.send(SharerEvent::LogComplete);
    }
    ep.close_and_zeroize_async().await;
    Ok(true)
}

/// Tell the helper that view was declined. Returns the message that ends the session.
async fn view_denied(chan: &mut AuthenticatedChannel) -> Goodbye {
    let _ = chan
        .send_control(&ControlMessage::ViewConsent {
            granted: false,
            reason: "declined".into(),
        })
        .await;
    Goodbye::new(false, "sharer declined screen sharing")
}

/// Fold a bridge event into the helper UI model.
pub fn apply_helper_event(m: &mut HelperUiModel, e: &HelperEvent) {
    match e {
        HelperEvent::CodeIssued { session_id, code } => m.on_code_issued(session_id, code),
        HelperEvent::PeerConnected { security_code } => m.on_peer_connected(security_code),
        HelperEvent::ViewGranted => m.state = SessionState::Viewing,
        HelperEvent::ViewDenied => {
            m.notice = Some("The other person declined to share their screen.".into());
        }
        // Frames go straight to the viewer; they do not change the model.
        HelperEvent::Video(_) => {}
        HelperEvent::ControlResponse(granted) => m.on_control_response(*granted),
        HelperEvent::ControlStopped => m.on_control_response(false),
        HelperEvent::Chat { text, ts_ms } => m.push_untrusted_chat("Sharer", text, *ts_ms),
        HelperEvent::Ended { revoked, error } => {
            m.state = SessionState::Ended { revoked: *revoked };
            m.creating = false;
            m.control_pending = false;
            if let Some(e) = error {
                m.notice = Some(format!(
                    "Session ended, but cleanup could not be verified ({e})."
                ));
            }
        }
        HelperEvent::Failed(msg) => m.notice = Some(msg.clone()),
        HelperEvent::LogComplete => {}
    }
}

/// Fold a bridge event into the sharer UI model.
pub fn apply_sharer_event(m: &mut SharerUiModel, e: &SharerEvent) {
    match e {
        SharerEvent::CodeRejected(msg) => {
            m.connecting = false;
            m.code_error = Some(msg.clone());
        }
        SharerEvent::Cancelled => m.connecting = false,
        SharerEvent::PeerConnected {
            session_id,
            security_code,
        } => {
            m.code_error = None;
            m.on_peer_connected(session_id, security_code);
        }
        SharerEvent::ViewGranted => {
            m.state = SessionState::Viewing;
            m.pending_view_prompt = false;
        }
        SharerEvent::ViewDenied(kind) => {
            m.pending_view_prompt = false;
            match kind {
                ViewDenyKind::ScreenLocked => m.on_locked_screen_blocked(),
                ViewDenyKind::PortalDenied => m.on_portal_denied(),
                ViewDenyKind::Declined => {
                    m.failure_notice =
                        Some("You declined screen sharing. The session has ended.".into())
                }
                ViewDenyKind::Other(e) => m.failure_notice = Some(e.clone()),
            }
            // Denial is a normal end, not a revocation.
            m.state = SessionState::Ended { revoked: false };
        }
        SharerEvent::ControlRequested => m.pending_control_prompt = true,
        SharerEvent::ControlGranted => {
            m.state = SessionState::Controlling;
            m.pending_control_prompt = false;
        }
        SharerEvent::ControlDenied => m.pending_control_prompt = false,
        SharerEvent::ControlStopped => {
            m.state = SessionState::Viewing;
            m.pending_control_prompt = false;
        }
        SharerEvent::RemoteInputReceived => {}
        SharerEvent::Chat { text, ts_ms } => m.push_untrusted_chat("Helper", text, *ts_ms),
        SharerEvent::Ended { result } => {
            m.connecting = false;
            if m.state == (SessionState::Ended { revoked: false }) {
                if let Err(e) = result {
                    m.failure_notice = Some(format!(
                        "Session ended, but cleanup could not be verified ({e})."
                    ));
                }
            } else {
                m.on_revoke_result(result.clone());
            }
        }
        SharerEvent::Failed(msg) => m.failure_notice = Some(msg.clone()),
        SharerEvent::LogComplete => {}
    }
}

#[cfg(test)]
mod control_request_tests {
    use super::*;

    #[test]
    fn a_refusal_silences_requests_for_a_while_and_an_approval_does_not() {
        use ControlRequestAction::{Ask, Decline, Ignore};
        let start = Instant::now();
        let mut requests = ControlRequests::default();
        assert_eq!(requests.received(start), Ask);
        assert_eq!(requests.received(start), Ignore);
        requests.granted();
        assert_eq!(requests.received(start), Ask);
        requests.refused(start);
        assert_eq!(requests.received(start), Decline);
        assert_eq!(requests.received(start + CONTROL_COOLDOWN), Ask);
    }
}

#[cfg(all(test, feature = "media-gst"))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use tuna_remote_daemon::discovery::InMemoryRendezvous;
    use tuna_remote_daemon::media::gst_pipeline::{init_gstreamer, VideoCapturePipeline};
    use tuna_remote_daemon::portal::MockPortalBackend;

    #[tokio::test]
    async fn captured_video_frames_reach_helper_only_after_view_consent() {
        use gstreamer::prelude::*;

        init_gstreamer().unwrap();
        // CI images may lack gst-plugins-base (appsrc/appsink); skip there.
        if gstreamer::ElementFactory::find("appsrc").is_none()
            || gstreamer::ElementFactory::find("appsink").is_none()
        {
            eprintln!("skipping: appsrc/appsink GStreamer elements unavailable");
            return;
        }
        let elem = gstreamer::parse::launch(
            "appsrc name=src is-live=true format=time ! video/x-h264,width=640,height=360 ! appsink name=sink sync=false",
        )
        .unwrap();
        let pipeline = elem.downcast::<gstreamer::Pipeline>().unwrap();
        let src = pipeline
            .by_name("src")
            .unwrap()
            .downcast::<gstreamer_app::AppSrc>()
            .unwrap();
        let sink = pipeline
            .by_name("sink")
            .unwrap()
            .downcast::<gstreamer_app::AppSink>()
            .unwrap();
        let caps = gstreamer::Caps::builder("video/x-h264")
            .field("width", 640i32)
            .field("height", 360i32)
            .build();
        src.set_caps(Some(&caps));

        let rv = Arc::new(InMemoryRendezvous::new());
        let hint = AddrHint::default();
        let hstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let sstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let sharer_portal = Arc::new(MockPortalBackend::new());
        let (sock, _peer) = UnixStream::pair().unwrap();
        sharer_portal.set_pipewire_fd(sock.into()).await;

        let rt = tokio::runtime::Handle::current();
        let (helper, mut hev) = HelperBridge::spawn(
            &rt,
            BridgeDeps {
                portal: Arc::new(MockPortalBackend::new()),
                store: hstore,
                rendezvous: rv.clone(),
                kdf: Argon2Params::TEST_FAST,
                relay: RelayPolicy::Disabled,
                addr_hint: Some(hint.clone()),
            },
        );

        let (cmd_tx, mut cmd_rx) = unbounded_channel();
        let (ev_tx, mut sev) = unbounded_channel();
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started_c = started.clone();
        let mut starter_opt = Some((pipeline.clone(), sink));
        let capture =
            capture_slot::CaptureSlot::new(move |_fd: &std::os::fd::OwnedFd, node_id: u32| {
                assert_eq!(node_id, 42);
                started_c.store(true, std::sync::atomic::Ordering::SeqCst);
                let (p, s) = starter_opt.take().expect("capture started once");
                VideoCapturePipeline::start_from_pipeline(p, &s, Default::default())
            });
        let sdeps = BridgeDeps {
            portal: sharer_portal,
            store: sstore,
            rendezvous: rv,
            kdf: Argon2Params::TEST_FAST,
            relay: RelayPolicy::Disabled,
            addr_hint: Some(hint),
        };
        let sharer_task = rt.spawn(async move {
            let mut disc = DiscoveryService::new(sdeps.rendezvous.clone(), sdeps.kdf);
            let _ = sharer_run_with_capture(
                sdeps,
                &mut disc,
                &mut cmd_rx,
                &ev_tx,
                capture,
                Default::default(),
            )
            .await;
        });

        helper.send(HelperCommand::NewSession);
        let HelperEvent::CodeIssued { code, .. } = hev.recv().await.unwrap() else {
            panic!("expected code")
        };
        let _ = cmd_tx.send(SharerCommand::Connect(code.formatted()));
        assert!(matches!(
            sev.recv().await.unwrap(),
            SharerEvent::PeerConnected { .. }
        ));
        assert!(matches!(
            hev.recv().await.unwrap(),
            HelperEvent::PeerConnected { .. }
        ));
        assert!(!started.load(std::sync::atomic::Ordering::SeqCst));

        let _ = cmd_tx.send(SharerCommand::AllowView);
        assert!(matches!(
            sev.recv().await.unwrap(),
            SharerEvent::ViewGranted
        ));
        assert!(matches!(
            hev.recv().await.unwrap(),
            HelperEvent::ViewGranted
        ));
        assert!(started.load(std::sync::atomic::Ordering::SeqCst));

        let mut buf = gstreamer::Buffer::from_slice(vec![0, 0, 0, 1, 0x65, 0x22]);
        buf.get_mut()
            .unwrap()
            .set_pts(gstreamer::ClockTime::from_useconds(42_000));
        src.push_buffer(buf).unwrap();

        let ev = tokio::time::timeout(Duration::from_secs(5), hev.recv())
            .await
            .unwrap()
            .unwrap();
        let HelperEvent::Video(pkt) = ev else {
            panic!("expected captured video packet, got {ev:?}")
        };
        assert_eq!(pkt.width, 640);
        assert_eq!(pkt.height, 360);
        assert_eq!(pkt.pts_us, 42_000);
        assert!(pkt.keyframe);
        assert_eq!(pkt.h264_au, vec![0, 0, 0, 1, 0x65, 0x22]);

        let _ = cmd_tx.send(SharerCommand::Revoke);
        assert!(matches!(
            sev.recv().await.unwrap(),
            SharerEvent::Ended { result: Ok(()) }
        ));
        assert!(matches!(
            hev.recv().await.unwrap(),
            HelperEvent::Ended { revoked: true, .. }
        ));
        let _ = sharer_task.await;

        let (_, cur, _) = pipeline.state(gstreamer::ClockTime::from_mseconds(500));
        assert_eq!(cur, gstreamer::State::Null);
    }
}
