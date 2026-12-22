//! A connected helper that misbehaves must not be able to delay or prevent the sharer's
//! "End & Revoke Session", nor make either side use memory without limit.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc::UnboundedReceiver;
use tuna_remote_app::bridge::{AddrHint, BridgeDeps, SharerBridge, SharerCommand, SharerEvent};
use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::discovery::{DiscoveryService, InMemoryRendezvous};
use tuna_remote_daemon::portal::MockPortalBackend;
use tuna_remote_daemon::session::now_unix_ms;
use tuna_remote_daemon::transport::{AuthenticatedChannel, RelayPolicy, SessionEndpoint};
use tuna_remote_protocol::{
    encode_session_id, Argon2Params, ControlMessage, InputEvent, InvitationPayload, PairingCode,
    SessionEventType, VideoFramePacket,
};

const KEY: [u8; 32] = [0x44; 32];
const HELPER_IDENTITY: [u8; 32] = [0x33; 32];

async fn next(rx: &mut UnboundedReceiver<SharerEvent>) -> SharerEvent {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("no event in time")
        .expect("bridge stopped")
}

/// A sharer that is viewing, connected to a helper that completed the handshake and then
/// does nothing: it never reads a message or a video stream.
async fn viewing_with_silent_helper() -> (
    SharerBridge,
    UnboundedReceiver<SharerEvent>,
    MockPortalBackend,
    (SessionEndpoint, AuthenticatedChannel),
    (Arc<LocalAuditStore>, String),
) {
    let rv = Arc::new(InMemoryRendezvous::new());
    let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
    let hint = AddrHint::default();
    *hint.lock().unwrap() = Some(helper.addr());
    let sid = encode_session_id(&[0x11; 16]);
    let code = PairingCode::parse("7K3Q-9F2M").unwrap();
    let inv = InvitationPayload::new(
        sid.clone(),
        helper.endpoint_id(),
        HELPER_IDENTITY,
        KEY,
        now_unix_ms(),
    );
    DiscoveryService::new(rv.clone(), Argon2Params::TEST_FAST)
        .publish_invitation(&code, &inv)
        .await
        .unwrap();

    let portal = MockPortalBackend::new();
    let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let (sharer, mut sev) = SharerBridge::spawn(
        &tokio::runtime::Handle::current(),
        BridgeDeps {
            portal: Arc::new(portal.clone()),
            store: store.clone(),
            rendezvous: rv,
            kdf: Argon2Params::TEST_FAST,
            relay: RelayPolicy::Disabled,
            addr_hint: Some(hint),
        },
    );
    sharer.send(SharerCommand::Connect(code.formatted()));
    let x25519 = tuna_remote_protocol::p2panda_boundary::ChatGroupCipher::generate()
        .unwrap()
        .own_public_bytes();
    let (chan, _, _) = helper
        .accept_and_authenticate(&sid, &KEY, HELPER_IDENTITY, x25519, Duration::from_secs(10))
        .await
        .unwrap();
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::PeerConnected { .. }
    ));
    sharer.send(SharerCommand::AllowView);
    assert!(matches!(next(&mut sev).await, SharerEvent::ViewGranted));
    (sharer, sev, portal, (helper, chan), (store, sid))
}

/// Time until the portal session is closed after "End & Revoke Session".
async fn revoke_and_time(sharer: &SharerBridge, portal: &MockPortalBackend) -> Duration {
    assert!(portal.view_open.load(Ordering::SeqCst));
    let start = Instant::now();
    sharer.send(SharerCommand::Revoke);
    while portal.view_open.load(Ordering::SeqCst) {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the portal session outlived the revoke"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    start.elapsed()
}

#[tokio::test]
async fn revoke_closes_the_portal_without_waiting_for_the_helper() {
    let (sharer, mut sev, portal, _helper, _log) = viewing_with_silent_helper().await;
    let took = revoke_and_time(&sharer, &portal).await;
    assert!(took < Duration::from_millis(500), "took {took:?}");
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::Ended { result: Ok(()) }
    ));
}

#[tokio::test]
async fn a_helper_that_stops_reading_video_cannot_block_revoke() {
    let (sharer, _sev, portal, _helper, _log) = viewing_with_silent_helper().await;
    // More frames than QUIC lets the sharer open streams for while none is read.
    for seq in 0..400 {
        sharer.send(SharerCommand::SendVideo(VideoFramePacket {
            seq,
            pts_us: seq,
            width: 640,
            height: 360,
            keyframe: true,
            h264_au: vec![0x65; 1024],
        }));
    }
    let took = revoke_and_time(&sharer, &portal).await;
    assert!(took < Duration::from_millis(1500), "took {took:?}");
}

#[tokio::test]
async fn a_message_flood_ends_the_session_completely() {
    let (_sharer, mut sev, portal, (_ep, mut chan), (store, sid)) =
        viewing_with_silent_helper().await;
    for _ in 0..2_000 {
        if chan
            .send_control(&ControlMessage::ControlRequest)
            .await
            .is_err()
        {
            break;
        }
    }
    let (mut requests, mut failed) = (0, false);
    loop {
        match next(&mut sev).await {
            SharerEvent::ControlRequested => requests += 1,
            SharerEvent::Failed(m) => {
                assert!(m.contains("too many messages"), "{m}");
                failed = true;
            }
            SharerEvent::Ended { result } => {
                assert_eq!(result, Ok(()));
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(failed);
    assert!(requests < 400, "{requests} events reached the UI");
    // An error is a full end: the portal is closed and the log says so.
    assert!(!portal.view_open.load(Ordering::SeqCst));
    assert!(store
        .load_verified(&sid)
        .unwrap()
        .iter()
        .any(|e| e.event_type == SessionEventType::SessionEnded));
}

#[tokio::test]
async fn fast_mouse_movement_does_not_use_up_the_message_limit() {
    let (sharer, mut sev, portal, (_ep, mut chan), _log) = viewing_with_silent_helper().await;
    sharer.send(SharerCommand::GrantControl);
    assert!(matches!(next(&mut sev).await, SharerEvent::ControlGranted));
    let click = InputEvent::PointerButton {
        button: 0x110,
        pressed: true,
    };
    for _ in 0..2_000 {
        chan.send_control(&ControlMessage::Input(click))
            .await
            .unwrap();
    }
    chan.send_control(&ControlMessage::ControlRequest)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while portal.injected_count().await < 2_000 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("every input event arrives");
    // The request after them was no violation: the session is still open.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(portal.view_open.load(Ordering::SeqCst));
}
