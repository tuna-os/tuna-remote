//! The user's last answer counts, whatever the helper sends and whatever is still open.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::{connected_with_test_helper, next, viewing_with_test_helper, TestSession, HELPER_KEY};
use tokio::sync::Notify;
use tuna_remote_app::bridge::{SharerCommand, SharerEvent};
use tuna_remote_daemon::portal::{MockPortalBackend, PortalBackend, PortalError, PortalGrant};
use tuna_remote_daemon::session::now_unix_ms;
use tuna_remote_protocol::{
    ControlMessage, InputEvent, SessionEventPayload, SessionEventType, SessionIdentityKey,
    SessionLogBuilder,
};

const CLICK: InputEvent = InputEvent::PointerButton {
    button: 0x110,
    pressed: true,
};

fn logged<P>(t: &TestSession<P>, what: SessionEventType) -> bool {
    let log = t.store.load_verified(&t.session_id).unwrap();
    log.iter().any(|e| e.event_type == what)
}

/// The next message to the helper that is not part of the log.
async fn next_message<P>(t: &mut TestSession<P>) -> ControlMessage {
    let answer = async {
        loop {
            match t.helper_chan.recv_control().await.unwrap() {
                ControlMessage::AuditSyncBatch { .. } | ControlMessage::ChatSync { .. } => {}
                other => return other,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("a message")
}

async fn take_control_back(command: SharerCommand) {
    let mut t = viewing_with_test_helper().await;
    assert!(matches!(
        next_message(&mut t).await,
        ControlMessage::ViewConsent { granted: true, .. }
    ));
    // The user can approve again after stopping.
    let stop = [command, SharerCommand::StopControl];
    for (round, command) in stop.into_iter().enumerate() {
        t.sharer.send(SharerCommand::GrantControl);
        assert!(matches!(
            next(&mut t.events).await,
            SharerEvent::ControlGranted
        ));
        assert!(matches!(
            next_message(&mut t).await,
            ControlMessage::ControlConsent { granted: true }
        ));
        t.helper_chan
            .send_control(&ControlMessage::Input(CLICK))
            .await
            .unwrap();
        assert!(matches!(
            next(&mut t.events).await,
            SharerEvent::RemoteInputReceived
        ));

        t.sharer.send(command);
        assert!(matches!(
            next(&mut t.events).await,
            SharerEvent::ControlStopped
        ));
        assert!(matches!(
            next_message(&mut t).await,
            ControlMessage::ControlRelease { .. }
        ));
        assert!(!t.portal.input_open.load(Ordering::SeqCst));
        for _ in 0..5 {
            t.helper_chan
                .send_control(&ControlMessage::Input(CLICK))
                .await
                .unwrap();
            assert!(matches!(
                next(&mut t.events).await,
                SharerEvent::RemoteInputReceived
            ));
        }
        assert_eq!(t.portal.injected_count().await, round + 1);
    }
    assert!(logged(&t, SessionEventType::ControlReleased));
    assert!(t.portal.view_open.load(Ordering::SeqCst));
}

#[tokio::test]
async fn stopping_control_keeps_the_view_and_tells_the_helper() {
    take_control_back(SharerCommand::StopControl).await;
}

#[tokio::test]
async fn declining_control_takes_it_back_if_the_helper_has_it() {
    take_control_back(SharerCommand::DenyControl).await;
}

#[tokio::test]
async fn control_requests_ask_the_user_once_and_not_again_right_after_a_refusal() {
    let mut t = viewing_with_test_helper().await;
    assert!(matches!(
        next_message(&mut t).await,
        ControlMessage::ViewConsent { granted: true, .. }
    ));
    for _ in 0..20 {
        t.helper_chan
            .send_control(&ControlMessage::ControlRequest)
            .await
            .unwrap();
    }
    assert!(matches!(
        next(&mut t.events).await,
        SharerEvent::ControlRequested
    ));
    let quiet = Duration::from_millis(500);
    assert!(tokio::time::timeout(quiet, t.events.recv()).await.is_err());

    t.sharer.send(SharerCommand::DenyControl);
    assert!(matches!(
        next(&mut t.events).await,
        SharerEvent::ControlDenied
    ));
    t.helper_chan
        .send_control(&ControlMessage::ControlRequest)
        .await
        .unwrap();
    // One answer from the user, one without asking.
    for _ in 0..2 {
        assert!(matches!(
            next_message(&mut t).await,
            ControlMessage::ControlConsent { granted: false }
        ));
    }
    assert!(tokio::time::timeout(quiet, t.events.recv()).await.is_err());
}

#[tokio::test]
async fn chat_before_view_consent_is_logged_but_not_shown() {
    let mut t = connected_with_test_helper(MockPortalBackend::new()).await;
    let identity = SessionIdentityKey::from_bytes(HELPER_KEY);
    let mut log = SessionLogBuilder::new(t.session_id.clone(), identity);
    for text in ["early", "later"] {
        let encrypted = t
            .helper_chat
            .encrypt_chat(
                &t.session_id,
                &log.author_public_bytes(),
                log.next_seq(),
                text,
            )
            .unwrap();
        let event = log
            .append(
                now_unix_ms(),
                SessionEventPayload::ChatMessage { encrypted },
            )
            .unwrap();
        t.helper_chan
            .send_control(&ControlMessage::ChatSync { event })
            .await
            .unwrap();
        if text == "early" {
            let quiet = Duration::from_millis(500);
            assert!(tokio::time::timeout(quiet, t.events.recv()).await.is_err());
            assert!(logged(&t, SessionEventType::ChatMessage));
            t.sharer.send(SharerCommand::AllowView);
            assert!(matches!(
                next(&mut t.events).await,
                SharerEvent::ViewGranted
            ));
        }
    }
    assert!(matches!(next(&mut t.events).await, SharerEvent::Chat { text, .. } if text == "later"));
}

/// A portal whose dialog stays open until `answer`.
#[derive(Clone, Default)]
struct SlowDialog {
    inner: MockPortalBackend,
    open: Arc<AtomicBool>,
    answer: Arc<Notify>,
}

struct Closed(Arc<AtomicBool>);

impl Drop for Closed {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, PortalError>> + Send + 'a>>;

impl PortalBackend for SlowDialog {
    fn open_view_session<'a>(&'a self, window: Option<&'a str>) -> Answer<'a, PortalGrant> {
        Box::pin(async move {
            self.open.store(true, Ordering::SeqCst);
            let _closed = Closed(self.open.clone());
            self.answer.notified().await;
            self.inner.open_view_session(window).await
        })
    }
    fn open_control_input<'a>(&'a self) -> Answer<'a, ()> {
        self.inner.open_control_input()
    }
    fn close_control_input<'a>(&'a self) -> Answer<'a, ()> {
        self.inner.close_control_input()
    }
    fn inject_input<'a>(&'a self, event: InputEvent) -> Answer<'a, ()> {
        self.inner.inject_input(event)
    }
    fn close_session<'a>(&'a self) -> Answer<'a, ()> {
        self.inner.close_session()
    }
    fn verify_session_closed<'a>(&'a self) -> Answer<'a, ()> {
        self.inner.verify_session_closed()
    }
}

/// A session in which the user has just approved in the app and looks at the system dialog.
async fn with_open_dialog() -> TestSession<SlowDialog> {
    let t = connected_with_test_helper(SlowDialog::default()).await;
    t.sharer.send(SharerCommand::AllowView);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !t.portal.open.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the system dialog opens");
    t
}

/// The session has ended, and answering the dialog now changes nothing.
async fn assert_over(t: &mut TestSession<SlowDialog>) {
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(
            next(&mut t.events).await,
            SharerEvent::Ended { result: Ok(()) }
        ) {}
    });
    ended.await.expect("the end does not wait for the dialog");
    assert!(!t.portal.open.load(Ordering::SeqCst), "dialog still open");
    assert_eq!(t.portal.inner.close_call_count(), 1);
    t.portal.answer.notify_one();
    // Whatever still reaches the helper, an approval is not among it.
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while let Ok(message) = t.helper_chan.recv_control().await {
            let approved = matches!(message, ControlMessage::ViewConsent { granted: true, .. });
            assert!(!approved, "{message:?}");
        }
    })
    .await;
    assert!(!t.portal.inner.view_open.load(Ordering::SeqCst));
    assert!(!logged(t, SessionEventType::ConsentViewGranted));
}

#[tokio::test]
async fn ending_the_session_works_while_the_system_dialog_is_open() {
    let mut t = with_open_dialog().await;
    t.sharer.send(SharerCommand::Revoke);
    assert_over(&mut t).await;
    assert!(logged(&t, SessionEventType::SessionRevoked));
}

#[tokio::test]
async fn a_helper_that_leaves_closes_the_system_dialog() {
    let mut t = with_open_dialog().await;
    let bye = ControlMessage::SessionEnd {
        revoked: true,
        reason: "helper ended session".into(),
    };
    t.helper_chan.send_control(&bye).await.unwrap();
    assert_over(&mut t).await;

    let mut t = with_open_dialog().await;
    t.helper_chan.close(b"gone");
    assert_over(&mut t).await;
}

#[tokio::test]
async fn an_answer_in_time_still_starts_the_sharing() {
    let mut t = with_open_dialog().await;
    // A second approval opens no second dialog.
    t.sharer.send(SharerCommand::AllowView);
    t.portal.answer.notify_one();
    assert!(matches!(
        next(&mut t.events).await,
        SharerEvent::ViewGranted
    ));
    assert!(matches!(
        next_message(&mut t).await,
        ControlMessage::ViewConsent { granted: true, .. }
    ));
    assert!(!t.portal.open.load(Ordering::SeqCst));
}
