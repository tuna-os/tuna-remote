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
use std::time::Duration;

use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use tuna_remote_daemon::audit::{AuditError, LocalAuditStore};
use tuna_remote_daemon::discovery::{DiscoveryService, RendezvousBackend};
use tuna_remote_daemon::portal::{PortalBackend, PortalError};
use tuna_remote_daemon::session::{now_unix_ms, DaemonSession, SessionError};
use tuna_remote_daemon::transport::{
    endpoint_addr_from_bytes, AuthenticatedChannel, EndpointAddr, RelayPolicy, SessionEndpoint,
};
use tuna_remote_protocol::{
    Argon2Params, ControlMessage, InvitationPayload, PairingCode, SessionEndReason, SessionState,
    VideoFramePacket, PAIRING_TTL_MS, USER_FACING_CODE_ERROR,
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
    /// "New Support Session".
    NewSession,
    /// "Request Mouse & Keyboard Control".
    RequestControl,
    SendChat(String),
    /// Pointer/keyboard event from the viewer; forwarded only while CONTROLLING.
    Input(tuna_remote_protocol::InputEvent),
    /// "End & Revoke Session".
    End,
}

#[derive(Debug)]
pub enum HelperEvent {
    CodeIssued {
        session_id: String,
        code: PairingCode,
    },
    PeerConnected,
    ViewGranted,
    ViewDenied,
    /// A validated H.264 access unit from the sharer; only emitted once view
    /// consent was granted.
    Video(VideoFramePacket),
    ControlResponse(bool),
    Chat {
        text: String,
        ts_ms: u64,
    },
    Ended {
        revoked: bool,
        error: Option<String>,
    },
    Failed(String),
}

#[derive(Debug)]
pub enum SharerCommand {
    /// "Connect" with the code the user typed.
    Connect(String),
    AllowView,
    DenyView,
    GrantControl,
    DenyControl,
    SendChat(String),
    /// One captured H.264 access unit; sent only while VIEWING/CONTROLLING.
    SendVideo(VideoFramePacket),
    /// "End & Revoke Session".
    Revoke,
}

/// Why view consent did not start; the session is ended in every case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewDenyKind {
    /// The sharer pressed "Don't share" in the app.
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
    PeerConnected {
        session_id: String,
        helper_endpoint: [u8; 32],
    },
    ViewGranted,
    ViewDenied(ViewDenyKind),
    ControlRequested,
    ControlGranted,
    ControlDenied,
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
            // One session at a time; after it ends the bridge accepts the next start/connect.
            loop {
                match sharer_run(deps.clone(), &mut cmd_rx, &ev_tx).await {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        let _ = ev_tx.send(SharerEvent::Failed(e));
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

/// After sending `SessionEnd`, wait briefly for the peer to hang up so it reads
/// the message before the connection is torn down, then close.
async fn close_after_peer_ack(chan: &mut AuthenticatedChannel) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while chan.recv_control().await.is_ok() {}
    })
    .await;
    chan.close(b"session revoked");
}

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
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
    DiscoveryService::new(deps.rendezvous, deps.kdf)
        .publish_invitation(&code, &inv)
        .await
        .map_err(err)?;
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
        let accept = ep.accept_and_authenticate(
            &sid,
            &key,
            own_id,
            x,
            Duration::from_millis(PAIRING_TTL_MS),
        );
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
    let Some(accepted) = accepted else {
        let res = sess.end_cleanly(SessionEndReason::HelperEnded).await;
        ep.close_and_zeroize_async().await;
        let _ = ev.send(HelperEvent::Ended {
            revoked: false,
            error: res.err().map(err),
        });
        return Ok(true);
    };
    let (chan, proof, _) = accepted.map_err(err)?;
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
    let _ = ev.send(HelperEvent::PeerConnected);
    let (vtx, mut vrx) = unbounded_channel();
    chan.spawn_video_receiver(vtx);

    let (revoked, error) = loop {
        tokio::select! {
            c = cmds.recv() => match c {
                Some(HelperCommand::End) | None => {
                    let _ = chan.send_control(&ControlMessage::SessionEnd {
                        revoked: true,
                        reason: "helper ended session".into(),
                    }).await;
                    close_after_peer_ack(&mut chan).await;
                    break (true, sess.revoke("helper ended session").await.err().map(err));
                }
                Some(HelperCommand::RequestControl) => {
                    if sess.state_machine.state() == SessionState::Viewing {
                        chan.send_control(&ControlMessage::ControlRequest).await.map_err(err)?;
                    }
                }
                Some(HelperCommand::SendChat(text)) => {
                    let e = sess.send_encrypted_chat(&text).map_err(err)?;
                    chan.send_control(&ControlMessage::ChatSync { event: e }).await.map_err(err)?;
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
                    let _ = ev.send(HelperEvent::ViewDenied);
                }
                Ok(ControlMessage::ControlConsent { granted }) => {
                    if granted {
                        sess.state_machine.grant_control().map_err(err)?;
                    }
                    let _ = ev.send(HelperEvent::ControlResponse(granted));
                }
                Ok(ControlMessage::ChatSync { event }) => {
                    if let Ok(text) = sess.decrypt_received_chat(&event) {
                        let _ = ev.send(HelperEvent::Chat { text, ts_ms: now_unix_ms() });
                    }
                }
                Ok(ControlMessage::SessionEnd { revoked, .. }) => {
                    chan.close(b"peer ended");
                    let r = if revoked {
                        sess.revoke("sharer revoked session").await
                    } else {
                        sess.end_cleanly(SessionEndReason::SharerEnded).await
                    };
                    break (revoked, r.err().map(err));
                }
                Ok(_) => {}
                Err(e) => {
                    let r = sess.end_cleanly(SessionEndReason::Error).await;
                    let _ = ev.send(HelperEvent::Failed(format!("Connection lost: {e}")));
                    break (false, r.err().map(err));
                }
            },
        }
    };
    ep.close_and_zeroize_async().await;
    let _ = ev.send(HelperEvent::Ended { revoked, error });
    Ok(true)
}

async fn send_video_over_channel(
    chan: &AuthenticatedChannel,
    pkt: &VideoFramePacket,
) -> Result<(), String> {
    let mut tx = chan.open_media_sender().await.map_err(err)?;
    AuthenticatedChannel::send_video_packet(&mut tx, pkt)
        .await
        .map_err(err)?;
    let _ = tx.finish();
    Ok(())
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

async fn sharer_run<P, B>(
    deps: BridgeDeps<P, B>,
    cmds: &mut UnboundedReceiver<SharerCommand>,
    ev: &UnboundedSender<SharerEvent>,
) -> Result<bool, String>
where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
{
    #[cfg(feature = "media-gst")]
    let capture = capture_slot::CaptureSlot::new(
        tuna_remote_daemon::media::gst_pipeline::VideoCapturePipeline::start_pipewire,
    );
    #[cfg(not(feature = "media-gst"))]
    let capture = capture_slot::CaptureSlot::default_slot();
    sharer_run_with_capture(deps, cmds, ev, capture).await
}

async fn sharer_run_with_capture<P, B, C>(
    deps: BridgeDeps<P, B>,
    cmds: &mut UnboundedReceiver<SharerCommand>,
    ev: &UnboundedSender<SharerEvent>,
    mut capture: C,
) -> Result<bool, String>
where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
    C: CaptureSlotOps,
{
    let mut disc = DiscoveryService::new(deps.rendezvous.clone(), deps.kdf);
    // Retry on bad codes until one resolves.
    let resolved = loop {
        match cmds.recv().await {
            Some(SharerCommand::Connect(raw)) => {
                match disc.resolve_code(&raw, now_unix_ms()).await {
                    Ok((_keys, inv)) => break inv,
                    Err(_) => {
                        let _ = ev.send(SharerEvent::CodeRejected(USER_FACING_CODE_ERROR.into()));
                    }
                }
            }
            Some(_) => {}
            None => return Ok(false),
        }
    };
    let ep = SessionEndpoint::bind(deps.relay.clone())
        .await
        .map_err(err)?;
    let portal = deps.portal.clone();
    let mut sess = DaemonSession::new_sharer(
        resolved.session_id.clone(),
        resolved.session_key,
        false,
        deps.portal,
        deps.store,
    )
    .map_err(err)?;
    let own_id = sess.log_builder.author_public_bytes();
    let hinted = deps
        .addr_hint
        .as_ref()
        .and_then(|h| h.lock().expect("addr hint poisoned").clone());
    let helper_addr = match hinted {
        Some(a) => a,
        None => endpoint_addr_from_bytes(resolved.helper_endpoint).map_err(err)?,
    };
    let connect = ep.connect_and_authenticate(
        helper_addr,
        &sess.session_id,
        sess.session_key(),
        own_id,
        sess.chat_cipher.own_public_bytes(),
        resolved.helper_endpoint,
    );
    let (chan, proof, _) = tokio::time::timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| USER_FACING_CODE_ERROR.to_owned())?
        .map_err(err)?;
    sess.open_authenticated_group(
        &own_id,
        &proof.sender_identity,
        proof.sender_endpoint,
        ep.endpoint_id(),
        proof.sender_x25519,
        None,
    )
    .map_err(err)?;
    let mut chan = chan;
    let _ = ev.send(SharerEvent::PeerConnected {
        session_id: sess.session_id.clone(),
        helper_endpoint: proof.sender_endpoint,
    });

    let result = loop {
        tokio::select! {
            c = cmds.recv() => match c {
                Some(SharerCommand::Revoke) | None => {
                    capture.stop();
                    break revoke_then_tell_helper(&mut sess, &mut chan, "sharer revoked session").await;
                }
                Some(SharerCommand::AllowView) => match sess.grant_view_consent(None).await {
                    Ok(grant) => {
                        chan.send_control(&ControlMessage::ViewConsent {
                            granted: true, reason: "approved".into(),
                        }).await.map_err(err)?;
                        let _ = ev.send(SharerEvent::ViewGranted);
                        capture.maybe_start(&*portal, grant.pipewire_node_id, ev).await;
                    }
                    Err(e) => {
                        // `grant_view_consent` already logged `consent.view.denied`.
                        let kind = match &e {
                            SessionError::Portal(PortalError::ScreenLocked) => ViewDenyKind::ScreenLocked,
                            SessionError::Portal(PortalError::UserDenied) => ViewDenyKind::PortalDenied,
                            other => ViewDenyKind::Other(other.to_string()),
                        };
                        capture.stop();
                        let _ = ev.send(SharerEvent::ViewDenied(kind));
                        break end_after_view_denied(&mut sess, &mut chan).await;
                    }
                },
                Some(SharerCommand::DenyView) => {
                    let logged = sess.deny_view_consent("sharer declined").map_err(err);
                    let _ = ev.send(SharerEvent::ViewDenied(ViewDenyKind::Declined));
                    let ended = end_after_view_denied(&mut sess, &mut chan).await;
                    break logged.and(ended);
                }
                Some(SharerCommand::GrantControl) => match sess.grant_control_consent().await {
                    Ok(()) => {
                        chan.send_control(&ControlMessage::ControlConsent { granted: true })
                            .await.map_err(err)?;
                        let _ = ev.send(SharerEvent::ControlGranted);
                    }
                    Err(e) => {
                        let _ = chan.send_control(&ControlMessage::ControlConsent { granted: false }).await;
                        let _ = ev.send(SharerEvent::Failed(err(e)));
                        let _ = ev.send(SharerEvent::ControlDenied);
                    }
                },
                Some(SharerCommand::DenyControl) => {
                    sess.deny_control_consent().map_err(err)?;
                    chan.send_control(&ControlMessage::ControlConsent { granted: false })
                        .await.map_err(err)?;
                    let _ = ev.send(SharerEvent::ControlDenied);
                }
                Some(SharerCommand::SendChat(text)) => {
                    let e = sess.send_encrypted_chat(&text).map_err(err)?;
                    chan.send_control(&ControlMessage::ChatSync { event: e }).await.map_err(err)?;
                }
                Some(SharerCommand::SendVideo(pkt)) => {
                    if matches!(
                        sess.state_machine.state(),
                        SessionState::Viewing | SessionState::Controlling
                    ) {
                        send_video_over_channel(&chan, &pkt).await?;
                    }
                }
                Some(SharerCommand::Connect(_)) => {}
            },
            () = portal.session_ended(), if sess.portal_grant.is_some() => {
                capture.stop();
                let _ = ev.send(SharerEvent::Failed("Screen sharing was stopped by the desktop.".into()));
                break revoke_then_tell_helper(&mut sess, &mut chan, "desktop ended screen sharing").await;
            }
            pkt = capture.recv() => {
                if matches!(
                    sess.state_machine.state(),
                    SessionState::Viewing | SessionState::Controlling
                ) {
                    send_video_over_channel(&chan, &pkt).await?;
                }
            }
            msg = chan.recv_control() => match msg {
                Ok(ControlMessage::ControlRequest) => {
                    if sess.state_machine.state() == SessionState::Viewing {
                        let _ = ev.send(SharerEvent::ControlRequested);
                    }
                }
                Ok(ControlMessage::ChatSync { event }) => {
                    if let Ok(text) = sess.decrypt_received_chat(&event) {
                        let _ = ev.send(SharerEvent::Chat { text, ts_ms: now_unix_ms() });
                    }
                }
                // Input is gated by the daemon itself (dropped unless CONTROLLING).
                Ok(ControlMessage::Input(e)) => {
                    let _ = ev.send(SharerEvent::RemoteInputReceived);
                    if let Err(e) = sess.handle_remote_input(e).await {
                        let _ = ev.send(SharerEvent::Failed(format!("Remote control failed: {e}")));
                    }
                }
                Ok(ControlMessage::SessionEnd { .. }) => {
                    capture.stop();
                    chan.close(b"peer ended");
                    break sess.end_cleanly(SessionEndReason::HelperEnded).await.map_err(err);
                }
                Ok(_) => {}
                Err(e) => {
                    capture.stop();
                    let _ = ev.send(SharerEvent::Failed(format!("Connection lost: {e}")));
                    break sess.end_cleanly(SessionEndReason::Error).await.map_err(err);
                }
            },
        }
    };
    ep.close_and_zeroize_async().await;
    let _ = ev.send(SharerEvent::Ended { result });
    Ok(true)
}

/// Close everything on this desktop first; an unresponsive helper must not delay that.
async fn revoke_then_tell_helper<P: PortalBackend>(
    sess: &mut DaemonSession<P>,
    chan: &mut AuthenticatedChannel,
    reason: &str,
) -> Result<(), String> {
    let result = sess.revoke(reason).await.map_err(err);
    let _ = chan
        .send_control(&ControlMessage::SessionEnd {
            revoked: true,
            reason: reason.into(),
        })
        .await;
    close_after_peer_ack(chan).await;
    result
}

/// Tell the helper view was declined, then close the session cleanly.
async fn end_after_view_denied<P: PortalBackend>(
    sess: &mut DaemonSession<P>,
    chan: &mut AuthenticatedChannel,
) -> Result<(), String> {
    let _ = chan
        .send_control(&ControlMessage::ViewConsent {
            granted: false,
            reason: "declined".into(),
        })
        .await;
    let _ = chan
        .send_control(&ControlMessage::SessionEnd {
            revoked: false,
            reason: "sharer declined screen sharing".into(),
        })
        .await;
    close_after_peer_ack(chan).await;
    sess.end_cleanly(SessionEndReason::SharerEnded)
        .await
        .map_err(err)
}

/// Fold a bridge event into the helper UI model.
pub fn apply_helper_event(m: &mut HelperUiModel, e: &HelperEvent) {
    match e {
        HelperEvent::CodeIssued { session_id, code } => m.on_code_issued(session_id.clone(), code),
        HelperEvent::PeerConnected => {
            m.state = SessionState::Connected;
            m.status_banner = Some("Connected — waiting for the sharer to approve viewing.".into());
        }
        HelperEvent::ViewGranted => {
            m.state = SessionState::Viewing;
            m.status_banner = Some("Connected — view-only.".into());
        }
        HelperEvent::ViewDenied => {
            m.status_banner = Some("The person declined screen sharing.".into());
        }
        // Frames go straight to the viewer; they do not change the model.
        HelperEvent::Video(_) => {}
        HelperEvent::ControlResponse(granted) => m.on_control_response(*granted),
        HelperEvent::Chat { text, ts_ms } => m.push_untrusted_chat("Sharer", text, *ts_ms),
        HelperEvent::Ended { revoked, error } => {
            m.state = SessionState::Ended { revoked: *revoked };
            m.control_pending = false;
            m.status_banner = Some(match error {
                Some(e) => format!("Session ended, but cleanup could not be verified ({e})."),
                None => "Session ended.".into(),
            });
        }
        HelperEvent::Failed(msg) => m.status_banner = Some(msg.clone()),
    }
}

/// Fold a bridge event into the sharer UI model.
pub fn apply_sharer_event(m: &mut SharerUiModel, e: &SharerEvent) {
    match e {
        SharerEvent::CodeRejected(msg) => m.code_error = Some(msg.clone()),
        SharerEvent::PeerConnected {
            session_id,
            helper_endpoint,
        } => {
            m.code_error = None;
            m.on_peer_connected(session_id, helper_endpoint, None);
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
        SharerEvent::RemoteInputReceived => {}
        SharerEvent::Chat { text, ts_ms } => m.push_untrusted_chat("Helper", text, *ts_ms),
        SharerEvent::Ended { result } => {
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
                VideoCapturePipeline::start_from_pipeline(p, &s)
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
            let _ = sharer_run_with_capture(sdeps, &mut cmd_rx, &ev_tx, capture).await;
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
            HelperEvent::PeerConnected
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
