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
use tuna_remote_daemon::portal::PortalBackend;
use tuna_remote_daemon::session::{now_unix_ms, DaemonSession};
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

#[derive(Debug)]
pub enum SharerEvent {
    CodeRejected(String),
    PeerConnected {
        session_id: String,
        helper_endpoint: [u8; 32],
    },
    ViewGranted,
    ViewDenied(String),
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

async fn sharer_run<P, B>(
    deps: BridgeDeps<P, B>,
    cmds: &mut UnboundedReceiver<SharerCommand>,
    ev: &UnboundedSender<SharerEvent>,
) -> Result<bool, String>
where
    P: PortalBackend + 'static,
    B: RendezvousBackend + 'static,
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
                    let _ = chan.send_control(&ControlMessage::SessionEnd {
                        revoked: true,
                        reason: "sharer revoked session".into(),
                    }).await;
                    close_after_peer_ack(&mut chan).await;
                    break sess.revoke("sharer revoked session").await.map_err(err);
                }
                Some(SharerCommand::AllowView) => match sess.grant_view_consent(None).await {
                    Ok(_) => {
                        chan.send_control(&ControlMessage::ViewConsent {
                            granted: true, reason: "approved".into(),
                        }).await.map_err(err)?;
                        let _ = ev.send(SharerEvent::ViewGranted);
                    }
                    Err(e) => {
                        let _ = chan.send_control(&ControlMessage::ViewConsent {
                            granted: false, reason: "declined".into(),
                        }).await;
                        let _ = ev.send(SharerEvent::ViewDenied(err(e)));
                    }
                },
                Some(SharerCommand::DenyView) => {
                    chan.send_control(&ControlMessage::ViewConsent {
                        granted: false, reason: "declined".into(),
                    }).await.map_err(err)?;
                    let _ = ev.send(SharerEvent::ViewDenied("You declined screen sharing.".into()));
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
                        let mut tx = chan.open_media_sender().await.map_err(err)?;
                        AuthenticatedChannel::send_video_packet(&mut tx, &pkt)
                            .await
                            .map_err(err)?;
                        let _ = tx.finish();
                    }
                }
                Some(SharerCommand::Connect(_)) => {}
            },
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
                    let _ = sess.handle_remote_input(e).await;
                }
                Ok(ControlMessage::SessionEnd { .. }) => {
                    chan.close(b"peer ended");
                    break sess.end_cleanly(SessionEndReason::HelperEnded).await.map_err(err);
                }
                Ok(_) => {}
                Err(e) => {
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
        SharerEvent::ViewDenied(msg) => {
            m.pending_view_prompt = false;
            m.failure_notice = Some(msg.clone());
        }
        SharerEvent::ControlRequested => m.pending_control_prompt = true,
        SharerEvent::ControlGranted => {
            m.state = SessionState::Controlling;
            m.pending_control_prompt = false;
        }
        SharerEvent::ControlDenied => m.pending_control_prompt = false,
        SharerEvent::RemoteInputReceived => {}
        SharerEvent::Chat { text, ts_ms } => m.push_untrusted_chat("Helper", text, *ts_ms),
        SharerEvent::Ended { result } => m.on_revoke_result(result.clone()),
        SharerEvent::Failed(msg) => m.failure_notice = Some(msg.clone()),
    }
}
