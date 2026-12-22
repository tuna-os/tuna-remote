//! A connected helper that misbehaves must not be able to delay or prevent the sharer's
//! "End & Revoke Session", nor make either side use memory without limit.

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{next, viewing_with_test_helper};
use tuna_remote_app::bridge::{SharerBridge, SharerCommand, SharerEvent};
use tuna_remote_daemon::portal::MockPortalBackend;
use tuna_remote_protocol::{ControlMessage, InputEvent, SessionEventType, VideoFramePacket};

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
    let mut t = viewing_with_test_helper().await;
    let took = revoke_and_time(&t.sharer, &t.portal).await;
    assert!(took < Duration::from_millis(500), "took {took:?}");
    assert!(matches!(
        next(&mut t.events).await,
        SharerEvent::Ended { result: Ok(()) }
    ));
}

#[tokio::test]
async fn a_helper_that_stops_reading_video_cannot_block_revoke() {
    let t = viewing_with_test_helper().await;
    // More frames than QUIC lets the sharer open streams for while none is read.
    for seq in 0..400 {
        t.sharer.send(SharerCommand::SendVideo(VideoFramePacket {
            seq,
            pts_us: seq,
            width: 640,
            height: 360,
            keyframe: true,
            h264_au: vec![0x65; 1024],
        }));
    }
    let took = revoke_and_time(&t.sharer, &t.portal).await;
    assert!(took < Duration::from_millis(1500), "took {took:?}");
}

#[tokio::test]
async fn a_message_flood_ends_the_session_completely() {
    let mut t = viewing_with_test_helper().await;
    for _ in 0..2_000 {
        if t.helper_chan
            .send_control(&ControlMessage::ControlRequest)
            .await
            .is_err()
        {
            break;
        }
    }
    let (mut requests, mut failed) = (0, false);
    loop {
        match next(&mut t.events).await {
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
    assert!(!t.portal.view_open.load(Ordering::SeqCst));
    assert!(t
        .store
        .load_verified(&t.session_id)
        .unwrap()
        .iter()
        .any(|e| e.event_type == SessionEventType::SessionEnded));
}

#[tokio::test]
async fn fast_mouse_movement_does_not_use_up_the_message_limit() {
    let mut t = viewing_with_test_helper().await;
    t.sharer.send(SharerCommand::GrantControl);
    assert!(matches!(
        next(&mut t.events).await,
        SharerEvent::ControlGranted
    ));
    let click = InputEvent::PointerButton {
        button: 0x110,
        pressed: true,
    };
    for _ in 0..2_000 {
        t.helper_chan
            .send_control(&ControlMessage::Input(click))
            .await
            .unwrap();
    }
    t.helper_chan
        .send_control(&ControlMessage::ControlRequest)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while t.portal.injected_count().await < 2_000 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("every input event arrives");
    // The request after them was no violation: the session is still open.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(t.portal.view_open.load(Ordering::SeqCst));
}
