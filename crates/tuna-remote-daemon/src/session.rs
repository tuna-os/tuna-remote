//! In-process Tokio daemon session coordinator, 3-point consent enforcement,
//! and verifiable 5-step revocation (`docs/security-model.md` §4, issues #5, #6).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use tracing::{error, info, warn};
use tuna_remote_protocol::p2panda_boundary::{ChatGroupCipher, SessionAuthGroup};
use tuna_remote_protocol::{
    generate_session_id, ConsentTriad, ControlReleaseReason, InputEvent, MediaMode, PairingCode,
    SessionEndReason, SessionEvent, SessionEventPayload, SessionIdentityKey, SessionLogBuilder,
    SessionState, SessionStateMachine,
};
use zeroize::Zeroize;

use crate::audit::{decrypt_chat_event, encrypt_chat_payload, AuditError, LocalAuditStore};
use crate::portal::{PortalBackend, PortalError, PortalGrant};
use crate::transport::AuthenticatedChannel;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("state machine error: {0}")]
    State(#[from] tuna_remote_protocol::StateError),

    #[error("portal error: {0}")]
    Portal(#[from] PortalError),

    #[error("audit error: {0}")]
    Audit(#[from] AuditError),

    #[error("p2panda boundary error: {0}")]
    Boundary(#[from] tuna_remote_protocol::p2panda_boundary::BoundaryError),

    #[error("session-key proof did not verify; session group not opened")]
    SessionProofFailed,

    #[error("the other side's session log was refused: {0}")]
    PeerLog(String),

    #[error("revoke succeeded locally EXCEPT portal closure verification failed: {0}")]
    RevokeVerificationFailed(String),
}

/// Active daemon session owning the state machine, 3-point consent triad,
/// portal handle, audit log builder, encrypted chat cipher, and transport channel.
pub struct DaemonSession<P: PortalBackend> {
    pub session_id: String,
    pub state_machine: SessionStateMachine,
    pub portal: Arc<P>,
    pub portal_grant: Option<PortalGrant>,
    pub auth_group: Option<SessionAuthGroup>,
    pub log_builder: SessionLogBuilder,
    pub audit_store: Arc<LocalAuditStore>,
    pub chat_cipher: ChatGroupCipher,
    pub channel: Option<AuthenticatedChannel>,
    session_key: [u8; 32],
    dropped_input_attempts: u64,
    peer_log: Option<PeerLog>,
}

/// Disk space that the peer's part of one session record may take up.
const MAX_PEER_LOG_BYTES: usize = 32 * 1024 * 1024;

/// How far the peer's own log has been received. Its next event must continue from here.
struct PeerLog {
    identity: [u8; 32],
    next_seq: u64,
    last_hash: Option<[u8; 32]>,
    bytes: usize,
}

impl<P: PortalBackend> DaemonSession<P> {
    /// Initialize a helper session awaiting a sharer (`WAITING_FOR_SHARER`).
    pub fn new_helper(
        portal: Arc<P>,
        audit_store: Arc<LocalAuditStore>,
        ttl_ms: u64,
    ) -> Result<(Self, PairingCode), SessionError> {
        audit_store.prune_now()?;
        let code = PairingCode::generate();
        let session_id = generate_session_id();
        let mut session_key = [0u8; 32];
        OsRng.fill_bytes(&mut session_key);

        let identity = SessionIdentityKey::generate();
        let mut log_builder = SessionLogBuilder::new(session_id.clone(), identity);
        let chat_cipher = ChatGroupCipher::generate()?;

        let now = now_unix_ms();
        let ev = log_builder
            .append(
                now,
                SessionEventPayload::CodeIssued {
                    session_id: session_id.clone(),
                    expires_at: now.saturating_add(ttl_ms),
                },
            )
            .map_err(AuditError::Verify)?;
        audit_store.append_event(&ev)?;

        Ok((
            Self {
                session_id,
                state_machine: SessionStateMachine::new(SessionState::WaitingForSharer),
                portal,
                portal_grant: None,
                auth_group: None,
                log_builder,
                audit_store,
                chat_cipher,
                channel: None,
                session_key,
                dropped_input_attempts: 0,
                peer_log: None,
            },
            code,
        ))
    }

    /// Initialize a sharer session after confidential discovery succeeded (`DISCOVERED`).
    pub fn new_sharer(
        session_id: String,
        session_key: [u8; 32],
        relay_used: bool,
        portal: Arc<P>,
        audit_store: Arc<LocalAuditStore>,
    ) -> Result<Self, SessionError> {
        audit_store.prune_now()?;
        let identity = SessionIdentityKey::generate();
        let mut log_builder = SessionLogBuilder::new(session_id.clone(), identity);
        let chat_cipher = ChatGroupCipher::generate()?;

        let ev = log_builder
            .append(
                now_unix_ms(),
                SessionEventPayload::DiscoveryCompleted {
                    session_id: session_id.clone(),
                    relay_used,
                },
            )
            .map_err(AuditError::Verify)?;
        audit_store.append_event(&ev)?;

        Ok(Self {
            session_id,
            state_machine: SessionStateMachine::new(SessionState::Discovered),
            portal,
            portal_grant: None,
            auth_group: None,
            log_builder,
            audit_store,
            chat_cipher,
            channel: None,
            session_key,
            dropped_input_attempts: 0,
            peer_log: None,
        })
    }

    pub fn session_key(&self) -> &[u8; 32] {
        &self.session_key
    }

    pub fn dropped_input_attempts(&self) -> u64 {
        self.dropped_input_attempts
    }

    /// Open the session group only after the peer's session-key proof verifies.
    /// A bad proof leaves the session without a group and in its prior state.
    #[allow(clippy::too_many_arguments)]
    pub fn open_group_after_proof(
        &mut self,
        prover_role: tuna_remote_protocol::PeerRole,
        received_proof: &[u8; 32],
        own_endpoint_id: &[u8; 32],
        sharer_identity: &[u8; 32],
        helper_identity: &[u8; 32],
        helper_endpoint: [u8; 32],
        sharer_endpoint: [u8; 32],
        peer_chat_x25519: [u8; 32],
        channel: Option<AuthenticatedChannel>,
    ) -> Result<(), SessionError> {
        tuna_remote_protocol::verify_session_proof(
            &self.session_key,
            prover_role,
            own_endpoint_id,
            received_proof,
        )
        .map_err(|_| SessionError::SessionProofFailed)?;
        self.open_authenticated_group(
            sharer_identity,
            helper_identity,
            helper_endpoint,
            sharer_endpoint,
            peer_chat_x25519,
            channel,
        )
    }

    /// Complete QUIC handshake + open 2-member `p2panda-auth` session group (`CONNECTED`).
    pub fn open_authenticated_group(
        &mut self,
        sharer_identity: &[u8; 32],
        helper_identity: &[u8; 32],
        helper_endpoint: [u8; 32],
        sharer_endpoint: [u8; 32],
        peer_chat_x25519: [u8; 32],
        channel: Option<AuthenticatedChannel>,
    ) -> Result<(), SessionError> {
        self.state_machine.mark_connected()?;
        self.chat_cipher.set_peer_public_bytes(peer_chat_x25519)?;
        let group = SessionAuthGroup::open(sharer_identity, helper_identity)?;
        self.auth_group = Some(group);
        let own = self.log_builder.author_public_bytes();
        self.peer_log = Some(PeerLog {
            identity: if own == *helper_identity {
                *sharer_identity
            } else {
                *helper_identity
            },
            next_seq: 0,
            last_hash: None,
            bytes: 0,
        });
        self.channel = channel;

        let ev = self
            .log_builder
            .append(
                now_unix_ms(),
                SessionEventPayload::SessionOpened {
                    session_id: self.session_id.clone(),
                    helper_endpoint,
                    sharer_endpoint,
                },
            )
            .map_err(AuditError::Verify)?;
        self.audit_store.append_event(&ev)?;
        Ok(())
    }

    /// Sharer view-only consent: triggers compositor portal dialog (`PersistMode::DoNot`).
    /// On deny or locked screen, logs `consent.view.denied` and fails loudly.
    pub async fn grant_view_consent(
        &mut self,
        window_identifier: Option<&str>,
    ) -> Result<PortalGrant, SessionError> {
        let answer = self.portal.open_view_session(window_identifier).await;
        let grant = self.complete_view_consent(answer)?;
        self.notify_view_active().await;
        Ok(grant)
    }

    /// The second half of [`Self::grant_view_consent`], for a caller that waits for the
    /// portal dialog itself so that it can react to other things meanwhile.
    pub fn complete_view_consent(
        &mut self,
        answer: Result<PortalGrant, PortalError>,
    ) -> Result<PortalGrant, SessionError> {
        match answer {
            Ok(grant) => {
                self.state_machine.grant_view()?;
                let ev = self
                    .log_builder
                    .append(
                        now_unix_ms(),
                        SessionEventPayload::ConsentViewGranted {
                            session_id: self.session_id.clone(),
                            portal_session: grant.session_handle.clone(),
                        },
                    )
                    .map_err(AuditError::Verify)?;
                self.audit_store.append_event(&ev)?;

                let media_ev = self
                    .log_builder
                    .append(
                        now_unix_ms(),
                        SessionEventPayload::MediaStarted {
                            session_id: self.session_id.clone(),
                            mode: MediaMode::View,
                        },
                    )
                    .map_err(AuditError::Verify)?;
                self.audit_store.append_event(&media_ev)?;

                self.portal_grant = Some(grant.clone());
                Ok(grant)
            }
            Err(err) => {
                let reason = err.to_string();
                let ev = self
                    .log_builder
                    .append(
                        now_unix_ms(),
                        SessionEventPayload::ConsentViewDenied {
                            session_id: self.session_id.clone(),
                            reason,
                        },
                    )
                    .map_err(AuditError::Verify)?;
                self.audit_store.append_event(&ev)?;
                Err(SessionError::Portal(err))
            }
        }
    }

    /// Tell the user on the desktop that the screen is shared now.
    pub async fn notify_view_active(&self) {
        self.portal
            .notify(
                &self.session_id,
                "Screen sharing active",
                "Helper can see your screen (view-only). Click End Session anytime to stop.",
            )
            .await;
    }

    /// Sharer declines view consent in the app: logs `consent.view.denied`. The caller then ends the session.
    pub fn deny_view_consent(&mut self, reason: &str) -> Result<(), SessionError> {
        let ev = self
            .log_builder
            .append(
                now_unix_ms(),
                SessionEventPayload::ConsentViewDenied {
                    session_id: self.session_id.clone(),
                    reason: reason.to_owned(),
                },
            )
            .map_err(AuditError::Verify)?;
        self.audit_store.append_event(&ev)?;
        Ok(())
    }

    /// Second, distinct control escalation: opens `libei`, promotes `p2panda-auth` group
    /// permission to `Write`, and transitions daemon state to `CONTROLLING`.
    pub async fn grant_control_consent(&mut self) -> Result<(), SessionError> {
        if self.portal_grant.is_none() {
            return Err(SessionError::Portal(PortalError::Failed(
                "view consent must be granted before control".into(),
            )));
        }
        if self.state_machine.state() != SessionState::Viewing {
            self.state_machine.grant_control()?;
        }
        if self.auth_group.is_none() {
            return Err(SessionError::Portal(PortalError::Failed(
                "session auth group not open".into(),
            )));
        }

        // Open libei and promote the p2panda-auth group before committing CONTROLLING so a
        // portal or group failure leaves the session cleanly in VIEWING.
        self.portal.open_control_input().await?;
        if let Err(err) = self
            .auth_group
            .as_mut()
            .expect("checked auth_group is Some")
            .grant_control()
        {
            let _ = self.portal.close_control_input().await;
            return Err(err.into());
        }
        self.state_machine.grant_control()?;

        let ev = self
            .log_builder
            .append(
                now_unix_ms(),
                SessionEventPayload::ControlGranted {
                    session_id: self.session_id.clone(),
                },
            )
            .map_err(AuditError::Verify)?;
        self.audit_store.append_event(&ev)?;

        self.portal
            .notify(
                &self.session_id,
                "Remote control granted",
                "Helper can now use your mouse and keyboard.",
            )
            .await;
        Ok(())
    }

    /// Explicitly deny control request while keeping session in `VIEWING`.
    pub fn deny_control_consent(&mut self) -> Result<(), SessionError> {
        let ev = self
            .log_builder
            .append(
                now_unix_ms(),
                SessionEventPayload::ControlDenied {
                    session_id: self.session_id.clone(),
                },
            )
            .map_err(AuditError::Verify)?;
        self.audit_store.append_event(&ev)?;
        Ok(())
    }

    /// Release control back to view-only without ending the session (`control.released`).
    pub async fn release_control(
        &mut self,
        reason: ControlReleaseReason,
    ) -> Result<(), SessionError> {
        self.state_machine.release_control()?;
        if let Some(group) = self.auth_group.as_mut() {
            group.release_control()?;
        }
        self.portal.close_control_input().await?;
        let ev = self
            .log_builder
            .append(
                now_unix_ms(),
                SessionEventPayload::ControlReleased {
                    session_id: self.session_id.clone(),
                    reason,
                },
            )
            .map_err(AuditError::Verify)?;
        self.audit_store.append_event(&ev)?;
        Ok(())
    }

    /// Evaluate the 3-point consent triad (`docs/security-model.md` §4).
    pub fn consent_triad(&self) -> ConsentTriad {
        let portal_control_active = self.portal_grant.is_some();
        let group_control_granted = self
            .auth_group
            .as_ref()
            .is_some_and(SessionAuthGroup::helper_can_control);
        ConsentTriad {
            portal_control_active,
            group_control_granted,
            daemon_state: self.state_machine.state(),
        }
    }

    /// Handle an incoming remote input event.
    ///
    /// Enforces all 3 consent points: if any point disagrees, the event is dropped
    /// immediately (never queued) and logged.
    pub async fn handle_remote_input(&mut self, event: InputEvent) -> Result<bool, SessionError> {
        let triad = self.consent_triad();
        if !triad.is_control_allowed() {
            if self.count_dropped_input() {
                warn!(
                    session_id = %self.session_id,
                    state = ?triad.daemon_state,
                    portal_active = triad.portal_control_active,
                    group_control = triad.group_control_granted,
                    dropped = self.dropped_input_attempts,
                    "dropped remote input outside authorized CONTROLLING state"
                );
            }
            return Ok(false);
        }

        match self.portal.inject_input(event).await {
            Ok(()) => Ok(true),
            Err(
                e @ (PortalError::InputClosed
                | PortalError::InputNotReady
                | PortalError::InputRejected(_)),
            ) => {
                if self.count_dropped_input() {
                    warn!(
                        session_id = %self.session_id,
                        reason = %e,
                        dropped = self.dropped_input_attempts,
                        "dropped remote input"
                    );
                }
                Ok(false)
            }
            Err(e) => Err(SessionError::Portal(e)),
        }
    }

    /// Count a dropped input event. Returns whether to log it: the helper decides how many
    /// there are, so only the 1st, 2nd, 4th, 8th and so on get a line, with the total.
    fn count_dropped_input(&mut self) -> bool {
        self.dropped_input_attempts += 1;
        self.dropped_input_attempts.is_power_of_two()
    }

    /// Encrypt and append an in-session chat message.
    pub fn send_encrypted_chat(&mut self, plaintext: &str) -> Result<SessionEvent, SessionError> {
        let author = self.log_builder.author_public_bytes();
        let next_seq = self.log_builder.next_seq();
        let payload = encrypt_chat_payload(
            &self.chat_cipher,
            &self.session_id,
            &author,
            next_seq,
            plaintext,
        )?;
        let ev = self
            .log_builder
            .append(now_unix_ms(), payload)
            .map_err(AuditError::Verify)?;
        self.audit_store.append_event(&ev)?;
        Ok(ev)
    }

    /// Verify and store one event of the peer's log. It must be signed by the peer that this
    /// session was opened with, and continue its log without a gap.
    ///
    /// Works after the end of the session too: the peer's last event arrives then.
    pub fn receive_peer_event(&mut self, event: &SessionEvent) -> Result<(), SessionError> {
        let refuse = |why: &str| Err(SessionError::PeerLog(why.to_owned()));
        let Some(log) = self.peer_log.as_mut() else {
            return refuse("no session is open");
        };
        if event.author != log.identity || event.session_id != self.session_id {
            return refuse("an event is not from this session's peer");
        }
        if event.seq != log.next_seq || event.prev != log.last_hash {
            return refuse("an event is missing or was changed");
        }
        let hash = event.event_hash().map_err(AuditError::Verify)?;
        let size = tuna_remote_protocol::encode_canonical_cbor(event)
            .map_err(AuditError::Verify)?
            .len();
        if log.bytes + size > MAX_PEER_LOG_BYTES {
            return refuse("it is too large");
        }
        match self.audit_store.append_peer_event(event) {
            Err(AuditError::Verify(e)) => return refuse(&e.to_string()),
            other => other?,
        };
        log.next_seq += 1;
        log.last_hash = Some(hash);
        log.bytes += size;
        Ok(())
    }

    pub fn decrypt_received_chat(&self, event: &SessionEvent) -> Result<String, SessionError> {
        Ok(decrypt_chat_event(&self.chat_cipher, event)?)
    }

    /// Single-action revoke sequence (`docs/security-model.md` §4):
    /// 1. Close portal session + libei input sink
    /// 2. Drop iroh QUIC connection
    /// 3. Append `session.revoked` (or `session.ended`)
    /// 4. Zeroize `session_key`, ephemeral chat keys, and per-session identity key; revoke p2panda-auth group
    /// 5. Verify portal session closure — fail loudly if portal session survived!
    pub async fn revoke(&mut self, reason: &str) -> Result<(), SessionError> {
        info!(session_id = %self.session_id, "executing single-action session revoke");
        self.finish_session(
            true,
            b"session revoked",
            SessionEventPayload::SessionRevoked {
                session_id: self.session_id.clone(),
                reason: reason.to_owned(),
            },
        )
        .await?;

        self.portal
            .notify(
                &self.session_id,
                "Support session ended",
                "Screen sharing and control were closed.",
            )
            .await;

        Ok(())
    }

    /// Clean non-revoke end (`session.ended`). Still tears down portal, connection, keys, and verifies closure.
    pub async fn end_cleanly(&mut self, reason: SessionEndReason) -> Result<(), SessionError> {
        self.finish_session(
            false,
            b"session ended",
            SessionEventPayload::SessionEnded {
                session_id: self.session_id.clone(),
                reason,
            },
        )
        .await
    }

    fn teardown_local(&mut self, revoked: bool, close_reason: &[u8]) {
        self.state_machine.end(revoked);
        self.portal_grant = None;
        if let Some(group) = self.auth_group.as_mut() {
            let _ = group.revoke_helper();
        }
        if let Some(chan) = self.channel.take() {
            chan.close(close_reason);
        }
        self.session_key.zeroize();
        self.chat_cipher.zeroize_keys();
    }

    async fn finish_session(
        &mut self,
        revoked: bool,
        close_reason: &[u8],
        payload: SessionEventPayload,
    ) -> Result<(), SessionError> {
        // Perform all synchronous local teardown before any `.await` so cancelling or dropping
        // the task mid-revoke cannot leave the state machine, group, channel, or keys alive.
        self.teardown_local(revoked, close_reason);

        let audit_res = if self.log_builder.is_key_discarded() {
            Ok(())
        } else {
            let res = self
                .log_builder
                .append(now_unix_ms(), payload)
                .map_err(AuditError::Verify)
                .and_then(|ev| self.audit_store.append_event(&ev));
            self.log_builder.discard_key();
            res
        };

        struct RevokeDropGuard<'a, P: PortalBackend> {
            portal: &'a P,
            close_finished: bool,
        }
        impl<P: PortalBackend> Drop for RevokeDropGuard<'_, P> {
            fn drop(&mut self) {
                if !self.close_finished {
                    self.portal.close_on_drop();
                }
            }
        }

        let mut drop_guard = RevokeDropGuard {
            portal: &*self.portal,
            close_finished: false,
        };
        let close_res = self.portal.close_session().await;
        drop_guard.close_finished = true;

        if let Err(e) = close_res {
            error!(
                session_id = %self.session_id,
                error = %e,
                "portal close failed during session teardown"
            );
            return Err(SessionError::RevokeVerificationFailed(e.to_string()));
        }
        self.portal.verify_session_closed().await.map_err(|e| {
            error!(
                session_id = %self.session_id,
                error = %e,
                "portal closure verification failed after session teardown"
            );
            SessionError::RevokeVerificationFailed(e.to_string())
        })?;

        audit_res?;
        Ok(())
    }
}

impl<P: PortalBackend> Drop for DaemonSession<P> {
    fn drop(&mut self) {
        self.teardown_local(true, b"session dropped");
        self.log_builder.discard_key();
        self.portal.close_on_drop();
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portal::MockPortalBackend;

    #[test]
    fn every_new_session_deletes_logs_past_the_retention_period() {
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let portal = Arc::new(MockPortalBackend::new());
        let old_log = |sid: &str| {
            let expires_at = 0;
            let mut log = SessionLogBuilder::new(sid.into(), SessionIdentityKey::generate());
            let session_id = sid.to_owned();
            let payload = SessionEventPayload::CodeIssued {
                session_id,
                expires_at,
            };
            store
                .append_event(&log.append(0, payload).unwrap())
                .unwrap();
        };
        let stored = |sid: &str| !store.load_verified(sid).unwrap().is_empty();

        old_log("sr-OLD1");
        assert!(stored("sr-OLD1"));
        DaemonSession::new_helper(portal.clone(), store.clone(), 1_000).unwrap();
        assert!(!stored("sr-OLD1"));

        old_log("sr-OLD2");
        DaemonSession::new_sharer("sr-NEW".into(), [1; 32], false, portal, store.clone()).unwrap();
        assert!(!stored("sr-OLD2"));
        assert!(stored("sr-NEW"));
    }

    #[tokio::test]
    async fn three_point_consent_blocks_input_whenever_any_point_disagrees() {
        let portal = Arc::new(MockPortalBackend::new());
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let helper_id = SessionIdentityKey::generate().public_bytes();
        let mut session =
            DaemonSession::new_sharer("sr-3PT001".into(), [0x11; 32], false, portal.clone(), store)
                .unwrap();

        let sharer_id = session.log_builder.author_public_bytes();
        let peer_chat = ChatGroupCipher::generate().unwrap().own_public_bytes();
        session
            .open_authenticated_group(&sharer_id, &helper_id, [1; 32], [2; 32], peer_chat, None)
            .unwrap();

        let click = InputEvent::PointerButton {
            button: 0x110,
            pressed: true,
        };

        // 1. CONNECTED: input dropped
        assert!(!session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 0);

        // 2. VIEWING: input dropped
        session.grant_view_consent(None).await.unwrap();
        assert!(!session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 0);

        // 3. CONTROLLING with all 3 points agreeing: input delivered
        session.grant_control_consent().await.unwrap();
        assert!(session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 1);

        // Disable point #2 (p2panda-auth permission): input dropped even if state == Controlling
        // and portal_grant + libei are active.
        session
            .auth_group
            .as_mut()
            .unwrap()
            .release_control()
            .unwrap();
        assert!(!session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 1);

        // Re-enable point #2, then disable ONLY point #3 (daemon state machine != CONTROLLING):
        // input dropped even with portal_grant, libei input_open, and auth_group Write active.
        session
            .auth_group
            .as_mut()
            .unwrap()
            .grant_control()
            .unwrap();
        assert!(session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 2);

        session.state_machine.release_control().unwrap();
        assert_eq!(session.state_machine.state(), SessionState::Viewing);
        assert!(session.portal_grant.is_some());
        assert!(session.auth_group.as_ref().unwrap().helper_can_control());
        assert!(!session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 2);

        // Re-enable point #3, then disable ONLY point #1a (portal_grant cleared):
        // input dropped even with auth_group Write and state == Controlling.
        session.state_machine.grant_control().unwrap();
        assert!(session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 3);

        let saved_grant = session.portal_grant.take();
        assert!(session.auth_group.as_ref().unwrap().helper_can_control());
        assert_eq!(session.state_machine.state(), SessionState::Controlling);
        assert!(!session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 3);

        // Restore portal_grant, then disable ONLY point #1b (compositor/portal closes libei input):
        // input dropped at the portal boundary even if daemon triad looks active.
        session.portal_grant = saved_grant;
        portal.close_control_input().await.unwrap();
        assert!(!session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 3);
        assert!(session.dropped_input_attempts() >= 6);
    }

    #[tokio::test]
    async fn revoke_verifies_portal_closure_and_fails_loudly_if_portal_survives() {
        let portal = Arc::new(MockPortalBackend::new());
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let helper_id = SessionIdentityKey::generate().public_bytes();
        let mut session = DaemonSession::new_sharer(
            "sr-REV001".into(),
            [0x22; 32],
            false,
            portal.clone(),
            store.clone(),
        )
        .unwrap();
        let sharer_id = session.log_builder.author_public_bytes();
        let peer_chat = ChatGroupCipher::generate().unwrap().own_public_bytes();
        session
            .open_authenticated_group(&sharer_id, &helper_id, [1; 32], [2; 32], peer_chat, None)
            .unwrap();
        session.grant_view_consent(None).await.unwrap();
        session.grant_control_consent().await.unwrap();

        // Simulate portal session failing to close on verify
        portal.set_fail_verify_close(true);
        let err = session.revoke("user clicked end").await.unwrap_err();
        assert!(matches!(err, SessionError::RevokeVerificationFailed(_)));
        // Keys were still zeroized and state is Ended(revoked: true)
        assert_eq!(session.session_key(), &[0u8; 32]);
        assert!(session.state_machine.is_ended());

        // Audit log still recorded session.revoked
        let events = store.load_verified("sr-REV001").unwrap();
        assert!(matches!(
            events.last().unwrap().payload,
            SessionEventPayload::SessionRevoked { .. }
        ));
    }

    async fn connected_sharer(
        id: &str,
        portal: Arc<MockPortalBackend>,
    ) -> DaemonSession<MockPortalBackend> {
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let helper_id = SessionIdentityKey::generate().public_bytes();
        let mut session =
            DaemonSession::new_sharer(id.into(), [0x33; 32], false, portal, store).unwrap();
        let sharer_id = session.log_builder.author_public_bytes();
        let peer_chat = ChatGroupCipher::generate().unwrap().own_public_bytes();
        session
            .open_authenticated_group(&sharer_id, &helper_id, [1; 32], [2; 32], peer_chat, None)
            .unwrap();
        session
    }

    #[tokio::test]
    async fn control_requested_before_view_is_refused_and_input_stays_dropped() {
        let portal = Arc::new(MockPortalBackend::new());
        let mut session = connected_sharer("sr-CTL001", portal.clone()).await;
        let click = InputEvent::PointerButton {
            button: 0x110,
            pressed: true,
        };

        assert!(session.grant_control_consent().await.is_err());
        assert!(!session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 0);
        assert_eq!(session.dropped_input_attempts(), 1);
    }

    #[tokio::test]
    async fn input_is_dropped_after_control_release_and_after_revoke() {
        let portal = Arc::new(MockPortalBackend::new());
        let mut session = connected_sharer("sr-REV002", portal.clone()).await;
        let click = InputEvent::PointerButton {
            button: 0x110,
            pressed: true,
        };

        session.grant_view_consent(None).await.unwrap();
        session.grant_control_consent().await.unwrap();
        assert!(session.handle_remote_input(click).await.unwrap());

        // Back to VIEWING: control permission used again is dropped.
        session
            .release_control(ControlReleaseReason::HelperDone)
            .await
            .unwrap();
        assert!(!session.handle_remote_input(click).await.unwrap());

        // Re-grant, then revoke: the revoked permission must not inject anything.
        session.grant_control_consent().await.unwrap();
        session.revoke("user clicked end").await.unwrap();
        assert!(!session.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 1);
        assert!(session.dropped_input_attempts() >= 2);
    }

    #[tokio::test]
    async fn input_is_dropped_and_not_queued_in_every_non_controlling_state() {
        let click = InputEvent::PointerButton {
            button: 0x110,
            pressed: true,
        };

        // WAITING_FOR_SHARER (helper before any sharer has connected).
        let portal = Arc::new(MockPortalBackend::new());
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let (mut helper, _code) = DaemonSession::new_helper(portal.clone(), store, 60_000).unwrap();
        assert_eq!(helper.state_machine.state(), SessionState::WaitingForSharer);
        assert!(!helper.handle_remote_input(click).await.unwrap());
        assert_eq!(helper.dropped_input_attempts(), 1);
        assert_eq!(portal.injected_count().await, 0);

        // DISCOVERED.
        let portal = Arc::new(MockPortalBackend::new());
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let mut s =
            DaemonSession::new_sharer("sr-DSC001".into(), [0x44; 32], false, portal.clone(), store)
                .unwrap();
        assert_eq!(s.state_machine.state(), SessionState::Discovered);
        assert!(!s.handle_remote_input(click).await.unwrap());
        assert_eq!(s.dropped_input_attempts(), 1);

        // CONNECTED, VIEWING.
        let portal = Arc::new(MockPortalBackend::new());
        let mut s = connected_sharer("sr-ALL001", portal.clone()).await;
        assert_eq!(s.state_machine.state(), SessionState::Connected);
        assert!(!s.handle_remote_input(click).await.unwrap());
        s.grant_view_consent(None).await.unwrap();
        assert_eq!(s.state_machine.state(), SessionState::Viewing);
        assert!(!s.handle_remote_input(click).await.unwrap());
        assert_eq!(s.dropped_input_attempts(), 2);
        assert_eq!(portal.injected_count().await, 0);

        // Nothing was queued: entering CONTROLLING delivers only new input.
        s.grant_control_consent().await.unwrap();
        assert_eq!(s.state_machine.state(), SessionState::Controlling);
        assert_eq!(portal.injected_count().await, 0);
        assert!(s.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 1);
        assert_eq!(s.dropped_input_attempts(), 2);
    }

    #[tokio::test]
    async fn failed_control_input_open_keeps_session_in_viewing() {
        let portal = Arc::new(MockPortalBackend::new());
        let mut s = connected_sharer("sr-EISFAIL1", portal.clone()).await;
        s.grant_view_consent(None).await.unwrap();
        portal.set_fail_open_control(true);

        assert!(s.grant_control_consent().await.is_err());
        assert_eq!(s.state_machine.state(), SessionState::Viewing);
        assert!(!s.auth_group.as_ref().unwrap().helper_can_control());
        assert!(!s.consent_triad().is_control_allowed());

        let click = InputEvent::PointerButton {
            button: 0x110,
            pressed: true,
        };
        assert!(!s.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 0);
    }

    #[tokio::test]
    async fn revoke_discards_session_and_identity_keys() {
        let portal = Arc::new(MockPortalBackend::new());
        let mut s = connected_sharer("sr-KEYREV1", portal.clone()).await;
        s.grant_view_consent(None).await.unwrap();
        s.grant_control_consent().await.unwrap();

        s.revoke("user clicked end").await.unwrap();
        assert_eq!(s.session_key(), &[0u8; 32]);
        assert!(s.log_builder.is_key_discarded());
        assert!(s.channel.is_none());
        portal.verify_session_closed().await.unwrap();
    }

    #[tokio::test]
    async fn revoke_cancelled_mid_flight_still_tears_down_session_and_portal() {
        let portal = Arc::new(MockPortalBackend::new());
        let mut s = connected_sharer("sr-CANC01", portal.clone()).await;
        s.grant_view_consent(None).await.unwrap();
        s.grant_control_consent().await.unwrap();

        let (entered, _proceed) = portal.pause_next_close().await;
        tokio::select! {
            _ = s.revoke("cancelled mid-revoke") => unreachable!("close_session is paused"),
            _ = entered.notified() => {}
        }

        assert_eq!(portal.close_call_count(), 1);
        assert!(s.state_machine.is_ended());
        assert_eq!(s.session_key(), &[0u8; 32]);
        assert!(s.log_builder.is_key_discarded());
        assert!(s.portal_grant.is_none());
        portal.verify_session_closed().await.unwrap();

        let click = InputEvent::PointerButton {
            button: 0x110,
            pressed: true,
        };
        assert!(!s.handle_remote_input(click).await.unwrap());
        assert_eq!(portal.injected_count().await, 0);
    }

    #[tokio::test]
    async fn setup_messages_flow_before_media_and_group_opens_only_after_proof() {
        use tuna_remote_protocol::{
            compute_session_proof, InMemoryGossip, PeerRole, SetupGossip, SetupMessage,
        };
        let gossip = InMemoryGossip::new();
        let topic = [9u8; 32];
        let key = [0x44u8; 32];
        let helper_ep = [1u8; 32];
        let sharer_ep = [2u8; 32];

        let portal = Arc::new(MockPortalBackend::new());
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let mut sharer =
            DaemonSession::new_sharer("sr-SIG001".into(), key, false, portal, store).unwrap();
        let sharer_id = sharer.log_builder.author_public_bytes();
        let helper_id = SessionIdentityKey::generate().public_bytes();
        let peer_chat = ChatGroupCipher::generate().unwrap().own_public_bytes();

        // Helper signals offer, capabilities and consent state over gossip.
        gossip.publish(
            topic,
            SetupMessage::Offer {
                from: PeerRole::Helper,
                endpoint_id: helper_ep,
            },
        );
        gossip.publish(
            topic,
            SetupMessage::Capabilities {
                from: PeerRole::Helper,
                pointer: true,
                keyboard: true,
                h264_codecs: vec!["h264".into()],
            },
        );
        gossip.publish(
            topic,
            SetupMessage::ConsentState {
                from: PeerRole::Helper,
                view: false,
                control: false,
            },
        );
        // A bogus proof arrives first.
        gossip.publish(
            topic,
            SetupMessage::SessionProof {
                from: PeerRole::Helper,
                proof: [0; 32],
            },
        );
        gossip.publish(
            topic,
            SetupMessage::SessionProof {
                from: PeerRole::Helper,
                proof: compute_session_proof(&key, PeerRole::Helper, &sharer_ep),
            },
        );

        // Sharer consumes setup messages; no media channel, no group yet.
        assert!(matches!(
            gossip.poll(topic, PeerRole::Sharer),
            Some(SetupMessage::Offer { .. })
        ));
        assert!(matches!(
            gossip.poll(topic, PeerRole::Sharer),
            Some(SetupMessage::Capabilities { .. })
        ));
        assert!(matches!(
            gossip.poll(topic, PeerRole::Sharer),
            Some(SetupMessage::ConsentState { .. })
        ));
        assert!(sharer.channel.is_none());
        assert!(sharer.auth_group.is_none());

        let Some(SetupMessage::SessionProof { proof: bad, .. }) =
            gossip.poll(topic, PeerRole::Sharer)
        else {
            panic!("expected proof")
        };
        let err = sharer
            .open_group_after_proof(
                PeerRole::Helper,
                &bad,
                &sharer_ep,
                &sharer_id,
                &helper_id,
                helper_ep,
                sharer_ep,
                peer_chat,
                None,
            )
            .unwrap_err();
        assert!(matches!(err, SessionError::SessionProofFailed));
        assert!(sharer.auth_group.is_none());
        assert_eq!(sharer.state_machine.state(), SessionState::Discovered);

        let Some(SetupMessage::SessionProof { proof: good, .. }) =
            gossip.poll(topic, PeerRole::Sharer)
        else {
            panic!("expected proof")
        };
        sharer
            .open_group_after_proof(
                PeerRole::Helper,
                &good,
                &sharer_ep,
                &sharer_id,
                &helper_id,
                helper_ep,
                sharer_ep,
                peer_chat,
                None,
            )
            .unwrap();
        assert!(sharer.auth_group.is_some());
        assert_eq!(sharer.state_machine.state(), SessionState::Connected);
    }

    #[test]
    fn the_peers_log_cannot_grow_without_limit() {
        let sid = "sr-BIG";
        let portal = Arc::new(MockPortalBackend::new());
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let mut session =
            DaemonSession::new_sharer(sid.into(), [1; 32], false, portal, store).unwrap();
        let own = session.log_builder.author_public_bytes();
        let mut peer = SessionLogBuilder::new(sid.into(), SessionIdentityKey::generate());
        let chat = ChatGroupCipher::generate().unwrap().own_public_bytes();
        session
            .open_authenticated_group(
                &own,
                &peer.author_public_bytes(),
                [1; 32],
                [2; 32],
                chat,
                None,
            )
            .unwrap();
        let mut send = |bytes: usize| {
            let payload = SessionEventPayload::SessionRevoked {
                session_id: sid.into(),
                reason: "x".repeat(bytes),
            };
            session.receive_peer_event(&peer.append(0, payload).unwrap())
        };
        send(MAX_PEER_LOG_BYTES - 10_000).unwrap();
        send(1_000).unwrap();
        assert!(matches!(send(10_000), Err(SessionError::PeerLog(m)) if m.contains("too large")));
    }

    #[derive(Clone, Default)]
    struct LogLines(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for LogLines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_flood_of_refused_input_does_not_flood_the_log() {
        let log = LogLines::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
        let portal = Arc::new(MockPortalBackend::new());
        let mut session =
            DaemonSession::new_sharer("sr-FLOOD".into(), [1; 32], false, portal, store).unwrap();
        let key = InputEvent::KeyboardKey {
            keycode: 30,
            pressed: true,
        };
        for _ in 0..10_000 {
            assert!(!session.handle_remote_input(key).await.unwrap());
        }
        assert_eq!(session.dropped_input_attempts(), 10_000);
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let lines = text.lines().filter(|l| l.contains("dropped remote input"));
        // 1, 2, 4, ... 8192.
        assert_eq!(lines.count(), 14, "{text}");
    }
}
