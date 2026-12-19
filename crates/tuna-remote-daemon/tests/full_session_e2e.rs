//! Full two-daemon attended session integration test (#10, #11):
//! pairing -> PSI discovery -> iroh QUIC handshake -> session-key proof ->
//! p2panda-auth group -> view consent -> input gated in VIEWING -> control denied
//! -> control granted -> input delivered in CONTROLLING -> HPKE encrypted chat ->
//! single-action revoke -> portal closure verified -> both audit logs verified & synced.

use std::sync::Arc;
use std::time::Duration;

use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::discovery::{DiscoveryService, InMemoryRendezvous};
use tuna_remote_daemon::media::validate_untrusted_video_packet;
use tuna_remote_daemon::portal::{MockPortalBackend, PortalBackend, PortalError};
use tuna_remote_daemon::session::{now_unix_ms, DaemonSession, SessionError};
use tuna_remote_daemon::transport::{AuthenticatedChannel, RelayPolicy, SessionEndpoint};
use tuna_remote_protocol::{
    compare_peer_logs, Argon2Params, ControlMessage, InputEvent, InvitationPayload, LogComparison,
    SessionState, VideoFramePacket, USER_FACING_CODE_ERROR,
};

#[tokio::test]
async fn full_attended_two_daemon_session_with_three_point_consent_and_revoke() {
    let rendezvous = Arc::new(InMemoryRendezvous::new());
    let helper_disc = DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST);
    let mut sharer_disc = DiscoveryService::new(rendezvous.clone(), Argon2Params::TEST_FAST);

    let helper_portal = Arc::new(MockPortalBackend::new());
    let sharer_portal = Arc::new(MockPortalBackend::new());
    let helper_store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sharer_store = Arc::new(LocalAuditStore::open_in_memory().unwrap());

    let helper_ep = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
    let sharer_ep = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();

    // 1. Helper starts session and publishes encrypted invitation under PSI topic
    let (mut helper_sess, code) =
        DaemonSession::new_helper(helper_portal.clone(), helper_store.clone(), 600_000).unwrap();
    assert_eq!(
        helper_sess.state_machine.state(),
        SessionState::WaitingForSharer
    );

    let inv = InvitationPayload::new(
        helper_sess.session_id.clone(),
        helper_ep.endpoint_id(),
        helper_sess.log_builder.author_public_bytes(),
        *helper_sess.session_key(),
        now_unix_ms(),
    );
    helper_disc.publish_invitation(&code, &inv).await.unwrap();

    // Negative check: wrong code collapses to "that code did not work"
    let bad = sharer_disc
        .resolve_code("AAAA-BBBB", now_unix_ms())
        .await
        .unwrap_err();
    assert_eq!(bad.to_string(), USER_FACING_CODE_ERROR);

    // 2. Sharer enters code, resolves PSI discovery, decrypts invitation
    let (_keys, resolved) = sharer_disc
        .resolve_code(&code.formatted(), now_unix_ms())
        .await
        .unwrap();
    assert_eq!(resolved.session_id, helper_sess.session_id);

    let mut sharer_sess = DaemonSession::new_sharer(
        resolved.session_id.clone(),
        resolved.session_key,
        false,
        sharer_portal.clone(),
        sharer_store.clone(),
    )
    .unwrap();
    assert_eq!(sharer_sess.state_machine.state(), SessionState::Discovered);

    // 3. iroh QUIC handshake + bidirectional session_key proof
    let helper_addr = helper_ep.addr();
    let helper_id = helper_sess.session_id.clone();
    let helper_key = *helper_sess.session_key();
    let helper_identity = helper_sess.log_builder.author_public_bytes();
    let helper_x25519 = helper_sess.chat_cipher.own_public_bytes();

    let accept_fut = tokio::spawn(async move {
        let res = helper_ep
            .accept_and_authenticate(
                &helper_id,
                &helper_key,
                helper_identity,
                helper_x25519,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        (helper_ep, res)
    });

    let (sharer_chan, helper_proof, relay_used) = sharer_ep
        .connect_and_authenticate(
            helper_addr,
            &sharer_sess.session_id,
            sharer_sess.session_key(),
            sharer_sess.log_builder.author_public_bytes(),
            sharer_sess.chat_cipher.own_public_bytes(),
            resolved.helper_endpoint,
        )
        .await
        .unwrap();
    assert!(!relay_used);

    let (helper_ep, (helper_chan, sharer_proof, _)) = accept_fut.await.unwrap();

    // Open 2-member p2panda-auth group on both sides
    sharer_sess
        .open_authenticated_group(
            &sharer_sess.log_builder.author_public_bytes(),
            &helper_proof.sender_identity,
            helper_proof.sender_endpoint,
            sharer_ep.endpoint_id(),
            helper_proof.sender_x25519,
            Some(sharer_chan),
        )
        .unwrap();
    helper_sess
        .open_authenticated_group(
            &sharer_proof.sender_identity,
            &helper_sess.log_builder.author_public_bytes(),
            helper_proof.sender_endpoint,
            sharer_proof.sender_endpoint,
            sharer_proof.sender_x25519,
            Some(helper_chan),
        )
        .unwrap();

    // 4. View consent (first prompt)
    sharer_sess
        .channel
        .as_mut()
        .unwrap()
        .send_control(&ControlMessage::ViewConsent {
            granted: true,
            reason: "approved".into(),
        })
        .await
        .unwrap();
    let msg = helper_sess
        .channel
        .as_mut()
        .unwrap()
        .recv_control()
        .await
        .unwrap();
    assert!(matches!(
        msg,
        ControlMessage::ViewConsent { granted: true, .. }
    ));

    sharer_sess.grant_view_consent(None).await.unwrap();
    helper_sess.state_machine.grant_view().unwrap();

    // Video frame sent over QUIC uni stream and validated on helper side
    let mut media_tx = sharer_sess
        .channel
        .as_ref()
        .unwrap()
        .open_media_sender()
        .await
        .unwrap();
    let frame = VideoFramePacket {
        seq: 0,
        pts_us: 0,
        width: 1280,
        height: 720,
        keyframe: true,
        h264_au: vec![0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F],
    };
    AuthenticatedChannel::send_video_packet(&mut media_tx, &frame)
        .await
        .unwrap();
    let _ = media_tx.finish();

    let mut media_rx = helper_sess
        .channel
        .as_ref()
        .unwrap()
        .accept_media_receiver()
        .await
        .unwrap();
    let got_frame = AuthenticatedChannel::recv_video_packet(&mut media_rx)
        .await
        .unwrap();
    validate_untrusted_video_packet(&got_frame).unwrap();
    assert_eq!(got_frame.width, 1280);

    // 5. Input attempted in VIEWING must be dropped and logged
    let key_press = InputEvent::KeyboardKey {
        keycode: 30,
        pressed: true,
    };
    assert!(!sharer_sess.handle_remote_input(key_press).await.unwrap());
    assert_eq!(sharer_portal.injected_count().await, 0);

    // 6. Control request denied once -> stays VIEWING -> granted second time -> CONTROLLING
    sharer_sess.deny_control_consent().unwrap();
    assert_eq!(sharer_sess.state_machine.state(), SessionState::Viewing);

    sharer_sess.grant_control_consent().await.unwrap();
    assert!(sharer_sess.handle_remote_input(key_press).await.unwrap());
    assert_eq!(sharer_portal.injected_count().await, 1);

    // 7. Encrypted chat via p2panda-encryption HPKE
    let chat_ev = helper_sess
        .send_encrypted_chat("Checking your display scaling settings now.")
        .unwrap();
    helper_sess
        .channel
        .as_mut()
        .unwrap()
        .send_control(&ControlMessage::ChatSync {
            event: chat_ev.clone(),
        })
        .await
        .unwrap();
    let received = sharer_sess
        .channel
        .as_mut()
        .unwrap()
        .recv_control()
        .await
        .unwrap();
    let ControlMessage::ChatSync { event: remote_ev } = received else {
        panic!("expected ChatSync");
    };
    let plaintext = sharer_sess.decrypt_received_chat(&remote_ev).unwrap();
    assert_eq!(plaintext, "Checking your display scaling settings now.");

    // Sync helper's full log (seq 0..=2) to sharer before verifying chain
    let helper_events_pre_revoke = helper_store.load_verified(&helper_sess.session_id).unwrap();
    sharer_sess
        .channel
        .as_mut()
        .unwrap()
        .send_control(&ControlMessage::AuditSyncRequest)
        .await
        .unwrap();
    let _req = helper_sess
        .channel
        .as_mut()
        .unwrap()
        .recv_control()
        .await
        .unwrap();
    helper_sess
        .channel
        .as_mut()
        .unwrap()
        .send_control(&ControlMessage::AuditSyncBatch {
            events: helper_events_pre_revoke.clone(),
        })
        .await
        .unwrap();
    let ControlMessage::AuditSyncBatch {
        events: synced_batch,
    } = sharer_sess
        .channel
        .as_mut()
        .unwrap()
        .recv_control()
        .await
        .unwrap()
    else {
        panic!("expected AuditSyncBatch");
    };
    sharer_store
        .sync_peer_events(&sharer_sess.session_id, &synced_batch)
        .unwrap();

    // 8. Single-action revoke on sharer side -> verifies portal closure
    sharer_sess.revoke("session complete").await.unwrap();
    assert!(sharer_sess.state_machine.is_ended());
    assert_eq!(sharer_sess.session_key(), &[0u8; 32]);
    // Input after revoke must be dropped
    assert!(!sharer_sess.handle_remote_input(key_press).await.unwrap());
    assert_eq!(sharer_portal.injected_count().await, 1);

    // Verify full chain integrity and all expected consent/control/revoke event types on both sides
    let sharer_events = sharer_store.load_verified(&sharer_sess.session_id).unwrap();
    let helper_events = helper_store.load_verified(&helper_sess.session_id).unwrap();
    for expected in [
        tuna_remote_protocol::SessionEventType::DiscoveryCompleted,
        tuna_remote_protocol::SessionEventType::SessionOpened,
        tuna_remote_protocol::SessionEventType::ConsentViewGranted,
        tuna_remote_protocol::SessionEventType::MediaStarted,
        tuna_remote_protocol::SessionEventType::ControlDenied,
        tuna_remote_protocol::SessionEventType::ControlGranted,
        tuna_remote_protocol::SessionEventType::SessionRevoked,
    ] {
        assert!(
            sharer_events.iter().any(|e| e.event_type == expected),
            "missing expected sharer audit event {expected:?}"
        );
    }
    assert!(matches!(
        compare_peer_logs(&sharer_sess.session_id, &sharer_events, &helper_events).unwrap(),
        LogComparison::PeerBehind { .. }
    ));
    // Sync sharer's final log to helper and confirm InSync
    helper_store
        .sync_peer_events(&helper_sess.session_id, &sharer_events)
        .unwrap();
    let helper_final = helper_store.load_verified(&helper_sess.session_id).unwrap();
    assert!(matches!(
        compare_peer_logs(&sharer_sess.session_id, &sharer_events, &helper_final).unwrap(),
        LogComparison::InSync
    ));

    sharer_ep.close_and_zeroize();
    helper_ep.close_and_zeroize();
}

async fn open_connected_controlling_pair(
    sharer_portal: Arc<MockPortalBackend>,
) -> (
    SessionEndpoint,
    SessionEndpoint,
    DaemonSession<MockPortalBackend>,
    DaemonSession<MockPortalBackend>,
) {
    let helper_portal = Arc::new(MockPortalBackend::new());
    let helper_store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sharer_store = Arc::new(LocalAuditStore::open_in_memory().unwrap());

    let helper_ep = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
    let sharer_ep = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();

    let (mut helper_sess, _code) =
        DaemonSession::new_helper(helper_portal, helper_store, 600_000).unwrap();
    let mut sharer_sess = DaemonSession::new_sharer(
        helper_sess.session_id.clone(),
        *helper_sess.session_key(),
        false,
        sharer_portal,
        sharer_store,
    )
    .unwrap();

    let helper_addr = helper_ep.addr();
    let helper_id = helper_sess.session_id.clone();
    let helper_key = *helper_sess.session_key();
    let helper_identity = helper_sess.log_builder.author_public_bytes();
    let helper_x25519 = helper_sess.chat_cipher.own_public_bytes();
    let helper_ep_id = helper_ep.endpoint_id();

    let accept_fut = tokio::spawn(async move {
        let res = helper_ep
            .accept_and_authenticate(
                &helper_id,
                &helper_key,
                helper_identity,
                helper_x25519,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        (helper_ep, res)
    });

    let (sharer_chan, helper_proof, _) = sharer_ep
        .connect_and_authenticate(
            helper_addr,
            &sharer_sess.session_id,
            sharer_sess.session_key(),
            sharer_sess.log_builder.author_public_bytes(),
            sharer_sess.chat_cipher.own_public_bytes(),
            helper_ep_id,
        )
        .await
        .unwrap();

    let (helper_ep, (helper_chan, sharer_proof, _)) = accept_fut.await.unwrap();

    sharer_sess
        .open_authenticated_group(
            &sharer_sess.log_builder.author_public_bytes(),
            &helper_proof.sender_identity,
            helper_proof.sender_endpoint,
            sharer_ep.endpoint_id(),
            helper_proof.sender_x25519,
            Some(sharer_chan),
        )
        .unwrap();
    helper_sess
        .open_authenticated_group(
            &sharer_proof.sender_identity,
            &helper_sess.log_builder.author_public_bytes(),
            helper_proof.sender_endpoint,
            sharer_proof.sender_endpoint,
            sharer_proof.sender_x25519,
            Some(helper_chan),
        )
        .unwrap();

    sharer_sess.grant_view_consent(None).await.unwrap();
    helper_sess.state_machine.grant_view().unwrap();
    sharer_sess.grant_control_consent().await.unwrap();
    helper_sess.state_machine.grant_control().unwrap();

    (helper_ep, sharer_ep, helper_sess, sharer_sess)
}

#[tokio::test]
async fn drop_mid_revoke_leaves_no_active_portal_or_control() {
    let portal = Arc::new(MockPortalBackend::new());
    let (helper_ep, sharer_ep, mut helper_sess, mut sharer_sess) =
        open_connected_controlling_pair(portal.clone()).await;

    let click = InputEvent::PointerButton {
        button: 0x110,
        pressed: true,
    };
    assert!(sharer_sess.handle_remote_input(click).await.unwrap());
    assert_eq!(portal.injected_count().await, 1);

    // Pause close_session in flight so we can kill/abort the task running revoke()
    // without calling portal.close_session() ourselves.
    let (entered, _proceed) = portal.pause_next_close().await;
    let revoke_task = tokio::spawn(async move {
        let _ = sharer_sess.revoke("kill daemon mid-revoke").await;
    });

    entered.notified().await;
    revoke_task.abort();
    let join_err = revoke_task.await.unwrap_err();
    assert!(join_err.is_cancelled());
    assert_eq!(portal.close_call_count(), 1);

    // Verify (do not assume) no portal session, no libei input sink, and no QUIC connection survives.
    portal.verify_session_closed().await.unwrap();
    assert!(matches!(
        portal.inject_input(click).await,
        Err(PortalError::InputClosed)
    ));
    assert_eq!(portal.injected_count().await, 1);

    assert!(helper_sess
        .channel
        .as_mut()
        .unwrap()
        .recv_control()
        .await
        .is_err());
    assert!(helper_sess.channel.as_ref().unwrap().is_closed());

    sharer_ep.close_and_zeroize();
    helper_ep.close_and_zeroize();
}

#[tokio::test]
async fn fault_injected_portal_failure_during_revoke_drops_connection_keys_and_fails_loudly() {
    let portal = Arc::new(MockPortalBackend::new());
    let (helper_ep, sharer_ep, mut helper_sess, mut sharer_sess) =
        open_connected_controlling_pair(portal.clone()).await;

    let click = InputEvent::PointerButton {
        button: 0x110,
        pressed: true,
    };
    assert!(sharer_sess.handle_remote_input(click).await.unwrap());

    portal.set_fail_close_session(true);
    let err = sharer_sess
        .revoke("fault injected mid-revoke")
        .await
        .unwrap_err();
    assert!(matches!(err, SessionError::RevokeVerificationFailed(_)));

    // Even though portal close failed loudly, connection, state, keys, and input are dead.
    assert!(sharer_sess.state_machine.is_ended());
    assert_eq!(sharer_sess.session_key(), &[0u8; 32]);
    assert!(sharer_sess.log_builder.is_key_discarded());
    assert!(sharer_sess.channel.is_none());
    assert!(!sharer_sess.handle_remote_input(click).await.unwrap());
    assert_eq!(portal.injected_count().await, 1);
    assert!(helper_sess
        .channel
        .as_mut()
        .unwrap()
        .recv_control()
        .await
        .is_err());

    sharer_ep.close_and_zeroize();
    helper_ep.close_and_zeroize();
}

#[tokio::test]
async fn locked_screen_fails_loudly_and_never_opens_session() {
    let portal = Arc::new(MockPortalBackend::new());
    portal.set_locked(true);
    let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let helper_id = tuna_remote_protocol::SessionIdentityKey::generate().public_bytes();
    let mut sess = DaemonSession::new_sharer(
        "sr-LOCKED01".into(),
        [0x77; 32],
        false,
        portal,
        store.clone(),
    )
    .unwrap();
    let sharer_id = sess.log_builder.author_public_bytes();
    let peer_chat = tuna_remote_protocol::p2panda_boundary::ChatGroupCipher::generate()
        .unwrap()
        .own_public_bytes();
    sess.open_authenticated_group(&sharer_id, &helper_id, [1; 32], [2; 32], peer_chat, None)
        .unwrap();

    let err = sess.grant_view_consent(None).await.unwrap_err();
    assert!(matches!(
        err,
        SessionError::Portal(PortalError::ScreenLocked)
    ));
    assert_eq!(sess.state_machine.state(), SessionState::Connected);

    let events = store.load_verified("sr-LOCKED01").unwrap();
    assert!(events
        .iter()
        .any(|e| { e.event_type == tuna_remote_protocol::SessionEventType::ConsentViewDenied }));
}

#[tokio::test]
async fn portal_denied_fails_loudly_and_never_opens_session() {
    let portal = Arc::new(MockPortalBackend::new());
    portal.set_deny_view(true);
    let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let helper_id = tuna_remote_protocol::SessionIdentityKey::generate().public_bytes();
    let mut sess = DaemonSession::new_sharer(
        "sr-DENIED01".into(),
        [0x78; 32],
        false,
        portal,
        store.clone(),
    )
    .unwrap();
    let sharer_id = sess.log_builder.author_public_bytes();
    let peer_chat = tuna_remote_protocol::p2panda_boundary::ChatGroupCipher::generate()
        .unwrap()
        .own_public_bytes();
    sess.open_authenticated_group(&sharer_id, &helper_id, [1; 32], [2; 32], peer_chat, None)
        .unwrap();

    let err = sess.grant_view_consent(None).await.unwrap_err();
    assert!(matches!(err, SessionError::Portal(PortalError::UserDenied)));
    assert_eq!(sess.state_machine.state(), SessionState::Connected);

    let events = store.load_verified("sr-DENIED01").unwrap();
    assert!(events
        .iter()
        .any(|e| e.event_type == tuna_remote_protocol::SessionEventType::ConsentViewDenied));
}
