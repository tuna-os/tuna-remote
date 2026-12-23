//! Two in-process daemons driven only through the UI session bridge (#20):
//! pairing -> view consent -> control request/grant -> chat both ways -> revoke,
//! with the UI models updated purely from bridge events.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedReceiver;
use tuna_remote_app::bridge::{
    apply_helper_event, apply_sharer_event, delete_local_copy, AddrHint, BridgeDeps, HelperBridge,
    HelperCommand, HelperEvent, SharerBridge, SharerCommand, SharerEvent, ViewDenyKind,
};
use tuna_remote_app::{HelperUiModel, SharerUiModel};
use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::discovery::InMemoryRendezvous;
use tuna_remote_daemon::portal::MockPortalBackend;
use tuna_remote_daemon::transport::RelayPolicy;
use tuna_remote_protocol::{
    Argon2Params, PairingCode, SessionEventType, SessionState, USER_FACING_CODE_ERROR,
};

async fn next<T>(rx: &mut UnboundedReceiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), rx.recv())
        .await
        .expect("timed out waiting for bridge event")
        .expect("bridge closed")
}

fn deps(
    rv: &Arc<InMemoryRendezvous>,
    store: &Arc<LocalAuditStore>,
    hint: &AddrHint,
) -> BridgeDeps<MockPortalBackend, InMemoryRendezvous> {
    BridgeDeps {
        portal: Arc::new(MockPortalBackend::new()),
        store: store.clone(),
        rendezvous: rv.clone(),
        kdf: Argon2Params::TEST_FAST,
        relay: RelayPolicy::Disabled,
        addr_hint: Some(hint.clone()),
    }
}

#[tokio::test]
async fn pairing_control_chat_and_revoke_round_trip_through_bridge() {
    let rv = Arc::new(InMemoryRendezvous::new());
    let hint = AddrHint::default();
    let hstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let (helper, mut hev) = HelperBridge::spawn(
        &tokio::runtime::Handle::current(),
        deps(&rv, &hstore, &hint),
    );
    let (sharer, mut sev) = SharerBridge::spawn(
        &tokio::runtime::Handle::current(),
        deps(&rv, &sstore, &hint),
    );
    let mut hm = HelperUiModel::default();
    let mut sm = SharerUiModel::default();

    // A wrong code collapses to the generic message and the bridge stays usable.
    sharer.send(SharerCommand::Connect("AAAA-BBBB".into()));
    let ev = next(&mut sev).await;
    assert!(matches!(&ev, SharerEvent::CodeRejected(m) if m == USER_FACING_CODE_ERROR));
    apply_sharer_event(&mut sm, &ev);
    assert_eq!(sm.code_error.as_deref(), Some(USER_FACING_CODE_ERROR));

    // New Support Session
    helper.send(HelperCommand::NewSession);
    let ev = next(&mut hev).await;
    let HelperEvent::CodeIssued { code, .. } = &ev else {
        panic!("{ev:?}")
    };
    let code_text = code.formatted();
    apply_helper_event(&mut hm, &ev);
    assert_eq!(hm.state, SessionState::WaitingForSharer);

    // Connect
    sharer.send(SharerCommand::Connect(code_text));
    let ev = next(&mut sev).await;
    assert!(matches!(ev, SharerEvent::PeerConnected { .. }), "{ev:?}");
    apply_sharer_event(&mut sm, &ev);
    assert!(sm.pending_view_prompt);
    assert!(sm.identity_line.is_some());
    let ev = next(&mut hev).await;
    assert!(matches!(ev, HelperEvent::PeerConnected));
    apply_helper_event(&mut hm, &ev);

    // View consent
    sharer.send(SharerCommand::AllowView);
    let ev = next(&mut sev).await;
    assert!(matches!(ev, SharerEvent::ViewGranted));
    apply_sharer_event(&mut sm, &ev);
    let ev = next(&mut hev).await;
    assert!(matches!(ev, HelperEvent::ViewGranted));
    apply_helper_event(&mut hm, &ev);
    assert_eq!(hm.state, SessionState::Viewing);
    assert!(hm.can_request_control());
    assert!(!hm.can_send_input());

    // Request Mouse & Keyboard Control -> second consent -> granted
    hm.on_control_requested();
    helper.send(HelperCommand::RequestControl);
    let ev = next(&mut sev).await;
    assert!(matches!(ev, SharerEvent::ControlRequested));
    apply_sharer_event(&mut sm, &ev);
    assert!(sm.pending_control_prompt);
    sharer.send(SharerCommand::GrantControl);
    let ev = next(&mut sev).await;
    assert!(matches!(ev, SharerEvent::ControlGranted));
    apply_sharer_event(&mut sm, &ev);
    assert_eq!(sm.state, SessionState::Controlling);
    let ev = next(&mut hev).await;
    assert!(matches!(ev, HelperEvent::ControlResponse(true)));
    apply_helper_event(&mut hm, &ev);
    assert!(hm.can_send_input());

    // Encrypted chat both ways (untrusted text is sanitized by the models)
    helper.send(HelperCommand::SendChat("hello from helper".into()));
    let ev = next(&mut sev).await;
    assert!(matches!(&ev, SharerEvent::Chat { text, .. } if text == "hello from helper"));
    apply_sharer_event(&mut sm, &ev);
    assert_eq!(sm.chat.back().unwrap().text, "hello from helper");
    sharer.send(SharerCommand::SendChat("hello from sharer".into()));
    let ev = next(&mut hev).await;
    assert!(matches!(&ev, HelperEvent::Chat { text, .. } if text == "hello from sharer"));
    apply_helper_event(&mut hm, &ev);
    assert_eq!(hm.chat.back().unwrap().text, "hello from sharer");

    // End & Revoke Session on the sharer reaches both sides and disables input.
    sharer.send(SharerCommand::Revoke);
    let ev = next(&mut sev).await;
    assert!(
        matches!(&ev, SharerEvent::Ended { result: Ok(()) }),
        "{ev:?}"
    );
    apply_sharer_event(&mut sm, &ev);
    assert_eq!(sm.state, SessionState::Ended { revoked: true });
    let ev = next(&mut hev).await;
    assert!(
        matches!(ev, HelperEvent::Ended { revoked: true, .. }),
        "{ev:?}"
    );
    apply_helper_event(&mut hm, &ev);
    assert!(!hm.can_send_input());
    assert!(!hm.can_request_control());

    // Delete local copy removes only this device's log.
    let sid = hm.session_id.clone().unwrap();
    assert!(!hstore.load_verified(&sid).unwrap().is_empty());
    assert!(delete_local_copy(&hstore, &sid).unwrap());
    assert!(hstore.load_verified(&sid).unwrap().is_empty());
    assert!(!sstore.load_verified(&sid).unwrap().is_empty());
}

#[tokio::test]
async fn helper_input_reaches_sharer_portal_only_while_controlling() {
    use tuna_remote_protocol::InputEvent;

    let rv = Arc::new(InMemoryRendezvous::new());
    let hint = AddrHint::default();
    let hstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sharer_portal = MockPortalBackend::new();
    let mut sdeps = deps(&rv, &sstore, &hint);
    sdeps.portal = Arc::new(sharer_portal.clone());
    let rt = tokio::runtime::Handle::current();
    let (helper, mut hev) = HelperBridge::spawn(&rt, deps(&rv, &hstore, &hint));
    let (sharer, mut sev) = SharerBridge::spawn(&rt, sdeps);

    helper.send(HelperCommand::NewSession);
    let HelperEvent::CodeIssued { code, .. } = next(&mut hev).await else {
        panic!("expected code")
    };
    sharer.send(SharerCommand::Connect(code.formatted()));
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::PeerConnected { .. }
    ));
    assert!(matches!(next(&mut hev).await, HelperEvent::PeerConnected));
    sharer.send(SharerCommand::AllowView);
    assert!(matches!(next(&mut sev).await, SharerEvent::ViewGranted));
    assert!(matches!(next(&mut hev).await, HelperEvent::ViewGranted));

    let click = InputEvent::PointerButton {
        button: 0x110,
        pressed: true,
    };
    let release = InputEvent::PointerButton {
        button: 0x110,
        pressed: false,
    };
    let scroll = InputEvent::PointerAxis { dx: 0.0, dy: 10.0 };
    // View-only: the helper bridge must not even forward it.
    helper.send(HelperCommand::Input(click));
    helper.send(HelperCommand::Input(release));
    helper.send(HelperCommand::Input(scroll));
    helper.send(HelperCommand::SendChat("sync1".into()));
    // Control messages are ordered: the next sharer event being the chat (not
    // RemoteInputReceived) proves nothing was forwarded over the wire.
    assert!(matches!(next(&mut sev).await, SharerEvent::Chat { .. }));
    assert!(sharer_portal.injected_events.lock().await.is_empty());

    helper.send(HelperCommand::RequestControl);
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::ControlRequested
    ));
    sharer.send(SharerCommand::GrantControl);
    assert!(matches!(next(&mut sev).await, SharerEvent::ControlGranted));
    assert!(matches!(
        next(&mut hev).await,
        HelperEvent::ControlResponse(true)
    ));

    helper.send(HelperCommand::Input(click));
    helper.send(HelperCommand::Input(release));
    helper.send(HelperCommand::Input(scroll));
    helper.send(HelperCommand::SendChat("sync2".into()));
    for _ in 0..3 {
        assert!(matches!(
            next(&mut sev).await,
            SharerEvent::RemoteInputReceived
        ));
    }
    assert!(matches!(next(&mut sev).await, SharerEvent::Chat { .. }));
    // Delivered in order, and nothing withheld while viewing was queued.
    assert_eq!(
        *sharer_portal.injected_events.lock().await,
        vec![click, release, scroll]
    );

    sharer.send(SharerCommand::Revoke);
}

#[tokio::test]
async fn video_reaches_helper_only_after_view_consent() {
    use tuna_remote_protocol::VideoFramePacket;

    let rv = Arc::new(InMemoryRendezvous::new());
    let hint = AddrHint::default();
    let hstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let rt = tokio::runtime::Handle::current();
    let (helper, mut hev) = HelperBridge::spawn(&rt, deps(&rv, &hstore, &hint));
    let (sharer, mut sev) = SharerBridge::spawn(&rt, deps(&rv, &sstore, &hint));

    helper.send(HelperCommand::NewSession);
    let HelperEvent::CodeIssued { code, .. } = next(&mut hev).await else {
        panic!("expected code")
    };
    sharer.send(SharerCommand::Connect(code.formatted()));
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::PeerConnected { .. }
    ));
    assert!(matches!(next(&mut hev).await, HelperEvent::PeerConnected));

    let pkt = |seq| VideoFramePacket {
        seq,
        pts_us: 16_666,
        width: 640,
        height: 360,
        keyframe: true,
        h264_au: vec![0, 0, 0, 1, 0x65],
    };
    // Before view consent nothing may leave the sharer.
    sharer.send(SharerCommand::SendVideo(pkt(1)));
    sharer.send(SharerCommand::AllowView);
    assert!(matches!(next(&mut sev).await, SharerEvent::ViewGranted));
    assert!(matches!(next(&mut hev).await, HelperEvent::ViewGranted));

    sharer.send(SharerCommand::SendVideo(pkt(2)));
    let HelperEvent::Video(got) = next(&mut hev).await else {
        panic!("expected video")
    };
    assert_eq!(got.seq, 2, "pre-consent frame must have been withheld");

    sharer.send(SharerCommand::Revoke);
}

#[tokio::test]
async fn sharer_consumes_portal_pipewire_fd_on_allow_view_and_survives_capture_failure() {
    use std::os::unix::net::UnixStream;
    use tuna_remote_daemon::portal::PortalBackend;

    let rv = Arc::new(InMemoryRendezvous::new());
    let hint = AddrHint::default();
    let hstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sharer_portal = MockPortalBackend::new();
    let (sock, _peer) = UnixStream::pair().unwrap();
    sharer_portal.set_pipewire_fd(sock.into()).await;

    let mut sdeps = deps(&rv, &sstore, &hint);
    sdeps.portal = Arc::new(sharer_portal.clone());
    let rt = tokio::runtime::Handle::current();
    let (helper, mut hev) = HelperBridge::spawn(&rt, deps(&rv, &hstore, &hint));
    let (sharer, mut sev) = SharerBridge::spawn(&rt, sdeps);

    helper.send(HelperCommand::NewSession);
    let HelperEvent::CodeIssued { code, .. } = next(&mut hev).await else {
        panic!("expected code")
    };
    sharer.send(SharerCommand::Connect(code.formatted()));
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::PeerConnected { .. }
    ));
    assert!(matches!(next(&mut hev).await, HelperEvent::PeerConnected));

    sharer.send(SharerCommand::AllowView);
    assert!(matches!(next(&mut sev).await, SharerEvent::ViewGranted));
    assert!(matches!(next(&mut hev).await, HelperEvent::ViewGranted));

    // When media-gst is enabled, AllowView consumes the portal PipeWire FD; in
    // headless containers without pipewiresrc/x264enc it surfaces Failed
    // without breaking control, chat, or revoke.
    if cfg!(feature = "media-gst") {
        assert!(sharer_portal.take_pipewire_fd().await.is_none());
    }

    helper.send(HelperCommand::SendChat("still alive".into()));
    let mut got_chat = false;
    for _ in 0..3 {
        match next(&mut sev).await {
            SharerEvent::Chat { text, .. } => {
                assert_eq!(text, "still alive");
                got_chat = true;
                break;
            }
            SharerEvent::Failed(_) => {}
            other => panic!("unexpected sharer event: {other:?}"),
        }
    }
    assert!(got_chat);

    sharer.send(SharerCommand::Revoke);
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::Ended { result: Ok(()) }
    ));
    assert!(matches!(
        next(&mut hev).await,
        HelperEvent::Ended { revoked: true, .. }
    ));
}

/// Drive a pairing up to the sharer's view prompt, with a configurable sharer portal.
async fn pair_until_prompt(
    portal: MockPortalBackend,
) -> (
    SharerBridge,
    UnboundedReceiver<SharerEvent>,
    UnboundedReceiver<HelperEvent>,
    Arc<LocalAuditStore>,
    String,
    HelperBridge,
) {
    let rv = Arc::new(InMemoryRendezvous::new());
    let hint = AddrHint::default();
    let hstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let sstore = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let mut sdeps = deps(&rv, &sstore, &hint);
    sdeps.portal = Arc::new(portal);
    let rt = tokio::runtime::Handle::current();
    let (helper, mut hev) = HelperBridge::spawn(&rt, deps(&rv, &hstore, &hint));
    let (sharer, mut sev) = SharerBridge::spawn(&rt, sdeps);
    helper.send(HelperCommand::NewSession);
    let HelperEvent::CodeIssued { code, .. } = next(&mut hev).await else {
        panic!("expected code")
    };
    sharer.send(SharerCommand::Connect(code.formatted()));
    let SharerEvent::PeerConnected { session_id, .. } = next(&mut sev).await else {
        panic!("expected peer")
    };
    assert!(matches!(next(&mut hev).await, HelperEvent::PeerConnected));
    (sharer, sev, hev, sstore, session_id, helper)
}

async fn assert_denied_ends_both_sides(
    cmd: SharerCommand,
    portal: MockPortalBackend,
    expect: ViewDenyKind,
) -> SharerUiModel {
    let (sharer, mut sev, mut hev, sstore, sid, _helper) = pair_until_prompt(portal).await;
    sharer.send(cmd);
    let mut sm = SharerUiModel::default();
    let ev = next(&mut sev).await;
    assert!(
        matches!(&ev, SharerEvent::ViewDenied(k) if *k == expect),
        "{ev:?}"
    );
    apply_sharer_event(&mut sm, &ev);
    let ev = next(&mut sev).await;
    assert!(
        matches!(&ev, SharerEvent::Ended { result: Ok(()) }),
        "{ev:?}"
    );
    apply_sharer_event(&mut sm, &ev);
    assert_eq!(sm.state, SessionState::Ended { revoked: false });

    // Helper is told and its session closes too.
    let mut ended = false;
    for _ in 0..4 {
        if let HelperEvent::Ended { revoked, error } = next(&mut hev).await {
            assert!(!revoked && error.is_none());
            ended = true;
            break;
        }
    }
    assert!(ended, "helper session did not end");

    let events = sstore.load_verified(&sid).unwrap();
    assert!(events
        .iter()
        .any(|e| e.event_type == SessionEventType::ConsentViewDenied));
    assert!(events
        .iter()
        .any(|e| e.event_type == SessionEventType::SessionEnded));
    sm
}

#[tokio::test]
async fn deny_view_logs_consent_denied_and_ends_session_on_both_sides() {
    let sm = assert_denied_ends_both_sides(
        SharerCommand::DenyView,
        MockPortalBackend::new(),
        ViewDenyKind::Declined,
    )
    .await;
    assert!(sm.failure_notice.as_deref().unwrap().contains("declined"));
}

#[tokio::test]
async fn locked_screen_ends_session_and_surfaces_locked_notice() {
    let portal = MockPortalBackend::new();
    portal.set_locked(true);
    let sm =
        assert_denied_ends_both_sides(SharerCommand::AllowView, portal, ViewDenyKind::ScreenLocked)
            .await;
    assert!(sm.failure_notice.as_deref().unwrap().contains("locked"));
}

#[tokio::test]
async fn portal_denial_ends_session_and_surfaces_portal_notice() {
    let portal = MockPortalBackend::new();
    portal.set_deny_view(true);
    let sm =
        assert_denied_ends_both_sides(SharerCommand::AllowView, portal, ViewDenyKind::PortalDenied)
            .await;
    assert!(sm.failure_notice.as_deref().unwrap().contains("declined"));
}

#[tokio::test]
async fn stopping_from_the_desktop_revokes_and_tells_both_sides() {
    let portal = MockPortalBackend::new();
    let (sharer, mut sev, mut hev, sstore, sid, _helper) = pair_until_prompt(portal.clone()).await;
    sharer.send(SharerCommand::AllowView);
    assert!(matches!(next(&mut sev).await, SharerEvent::ViewGranted));
    assert!(matches!(next(&mut hev).await, HelperEvent::ViewGranted));

    portal.end_from_desktop();
    assert!(matches!(next(&mut sev).await, SharerEvent::Failed(m) if m.contains("desktop")));
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::Ended { result: Ok(()) }
    ));
    assert!(matches!(
        next(&mut hev).await,
        HelperEvent::Ended { revoked: true, .. }
    ));
    assert_eq!(portal.close_call_count(), 1);
    assert!(sstore
        .load_verified(&sid)
        .unwrap()
        .iter()
        .any(|e| e.event_type == SessionEventType::SessionRevoked));
}

/// `Ended` follows the reason at once, so it must not replace it on the screen.
#[test]
fn the_helper_still_sees_why_a_session_ended() {
    let ended = |error: Option<&str>| HelperEvent::Ended {
        revoked: false,
        error: error.map(Into::into),
    };
    let banner_after = |m: &mut HelperUiModel, events: &[HelperEvent]| {
        for e in events {
            apply_helper_event(m, e);
        }
        m.status_banner.clone().unwrap()
    };

    let mut m = HelperUiModel::default();
    let text = banner_after(&mut m, &[HelperEvent::ViewDenied, ended(None)]);
    assert!(text.contains("declined screen sharing"), "{text}");

    // The next session starts without the old reason.
    let code = PairingCode::generate();
    let issued = HelperEvent::CodeIssued {
        session_id: "s".into(),
        code,
    };
    assert_eq!(
        banner_after(&mut m, &[issued, ended(None)]),
        "Session ended."
    );

    let lost = HelperEvent::Failed("Connection lost: timed out".into());
    let text = banner_after(&mut HelperUiModel::default(), &[lost, ended(None)]);
    assert!(text.contains("Connection lost"), "{text}");

    // A failed cleanup matters more than the reason.
    let mut m = HelperUiModel::default();
    let text = banner_after(&mut m, &[HelperEvent::ViewDenied, ended(Some("x"))]);
    assert!(text.contains("could not be verified"), "{text}");
}

/// The page shows the failure first, so an old one would hide everything that follows.
#[test]
fn a_new_attempt_to_connect_forgets_the_last_failure() {
    let mut m = SharerUiModel::default();
    apply_sharer_event(&mut m, &SharerEvent::Failed("connection failed".into()));
    assert!(m.failure_notice.is_some());
    assert!(m.validate_code_input("7K3Q-9F2M").is_some());
    assert_eq!(m.failure_notice, None);
}
