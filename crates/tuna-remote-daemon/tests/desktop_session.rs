//! Remote input and revocation against a simulated desktop (#58).

mod desktop;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use desktop::Desktop;
use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::portal::{AshpdPortalBackend, PortalBackend, PortalError};
use tuna_remote_daemon::session::{DaemonSession, SessionError};
use tuna_remote_protocol::p2panda_boundary::ChatGroupCipher;
use tuna_remote_protocol::{InputEvent, SessionIdentityKey, SessionState};

const KEYBOARD: u32 = 1;
const POINTER: u32 = 2;

const LEFT_DOWN: InputEvent = InputEvent::PointerButton {
    button: 0x110,
    pressed: true,
};
const A_DOWN: InputEvent = InputEvent::KeyboardKey {
    keycode: 30,
    pressed: true,
};

fn move_to(x_norm: f64, y_norm: f64) -> InputEvent {
    InputEvent::PointerMotionAbsolute { x_norm, y_norm }
}

fn portal(desktop: &Desktop) -> Arc<AshpdPortalBackend> {
    Arc::new(AshpdPortalBackend::with_connection(desktop.client.clone()))
}

/// A sharer session with a helper connected; nothing is shared yet.
fn session(portal: Arc<AshpdPortalBackend>) -> DaemonSession<AshpdPortalBackend> {
    let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let mut session =
        DaemonSession::new_sharer("sr-DESK01".into(), [7; 32], false, portal, store).unwrap();
    let own = session.log_builder.author_public_bytes();
    let helper = SessionIdentityKey::generate().public_bytes();
    let chat = ChatGroupCipher::generate().unwrap().own_public_bytes();
    session
        .open_authenticated_group(&own, &helper, [1; 32], [2; 32], chat, None)
        .unwrap();
    session
}

#[tokio::test]
async fn input_reaches_the_desktop_only_with_control_and_stops_at_revoke() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    let mut session = session(portal(&desktop));
    let grant = session.grant_view_consent(None).await.unwrap();
    assert!(desktop.session_exists(&grant.session_handle).await);

    // Viewing: no input, and no input connection either.
    assert!(!session.handle_remote_input(LEFT_DOWN).await.unwrap());
    assert_eq!(
        desktop.behaviour.input_connections.load(Ordering::SeqCst),
        0
    );

    session.grant_control_consent().await.unwrap();
    for event in [
        move_to(0.0, 0.0),
        move_to(0.5, 0.5),
        move_to(1.0, 1.0),
        LEFT_DOWN,
        InputEvent::PointerAxis { dx: 0.0, dy: 15.0 },
        A_DOWN,
    ] {
        assert!(
            session.handle_remote_input(event).await.unwrap(),
            "{event:?}"
        );
    }
    // Positions are inside the shared monitor, not the other one.
    let expected = [
        "move 1920 100",
        "move 2420 350",
        "move 2919 599",
        "button 0x110 Press",
        "scroll 0 15",
        "key 30 Press",
    ];
    assert_eq!(desktop.behaviour.wait_seen(expected.len()).await, expected);

    // Revoke returns Ok only because the desktop really closed the session. The key and
    // the button that the helper still held down are released.
    session.revoke("test").await.unwrap();
    assert!(!desktop.session_exists(&grant.session_handle).await);
    let seen = desktop.behaviour.seen();
    assert_eq!(
        seen[expected.len()..],
        ["key 30 Released", "button 0x110 Released"]
    );
    assert!(!session.handle_remote_input(LEFT_DOWN).await.unwrap());
    assert_eq!(desktop.behaviour.seen().len(), seen.len());
}

#[tokio::test]
async fn impossible_input_is_refused_and_never_reaches_the_desktop() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    let portal = portal(&desktop);
    portal.open_view_session(None).await.unwrap();
    portal.open_control_input().await.unwrap();
    for event in [
        move_to(f64::NAN, 0.5),
        move_to(0.5, f64::INFINITY),
        move_to(-0.01, 0.5),
        move_to(0.5, 1.01),
        InputEvent::PointerAxis {
            dx: f64::NAN,
            dy: 0.0,
        },
        InputEvent::PointerAxis { dx: 0.0, dy: 1e9 },
        InputEvent::PointerButton {
            button: 30,
            pressed: true,
        },
        InputEvent::KeyboardKey {
            keycode: 0,
            pressed: true,
        },
        InputEvent::KeyboardKey {
            keycode: 0x110,
            pressed: true,
        },
    ] {
        let result = portal.inject_input(event).await;
        assert!(
            matches!(result, Err(PortalError::InputRejected(_))),
            "{event:?}: {result:?}"
        );
    }
    portal.inject_input(A_DOWN).await.unwrap();
    assert_eq!(desktop.behaviour.wait_seen(1).await, ["key 30 Press"]);
}

#[tokio::test]
async fn only_the_devices_the_user_allowed_can_be_used() {
    let desktop = Desktop::start(POINTER).await;
    let portal = portal(&desktop);
    portal.open_view_session(None).await.unwrap();
    portal.open_control_input().await.unwrap();
    assert!(matches!(
        portal.inject_input(A_DOWN).await,
        Err(PortalError::InputRejected(_))
    ));
    portal.inject_input(LEFT_DOWN).await.unwrap();
}

#[tokio::test]
async fn control_fails_when_the_user_allowed_only_viewing() {
    let desktop = Desktop::start(0).await;
    let mut session = session(portal(&desktop));
    session.grant_view_consent(None).await.unwrap();
    assert!(matches!(
        session.grant_control_consent().await,
        Err(SessionError::Portal(PortalError::InteractionNotAllowed))
    ));
    assert_eq!(session.state_machine.state(), SessionState::Viewing);
    assert_eq!(
        desktop.behaviour.input_connections.load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn control_fails_when_the_desktop_offers_no_devices() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop
        .behaviour
        .offer_no_devices
        .store(true, Ordering::SeqCst);
    let mut session = session(portal(&desktop));
    session.grant_view_consent(None).await.unwrap();
    assert!(session.grant_control_consent().await.is_err());
    assert_eq!(session.state_machine.state(), SessionState::Viewing);
    assert!(!session.handle_remote_input(LEFT_DOWN).await.unwrap());
}

#[tokio::test]
async fn control_fails_when_the_pointer_cannot_reach_the_shared_screen() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop
        .behaviour
        .omit_shared_region
        .store(true, Ordering::SeqCst);
    let portal = portal(&desktop);
    portal.open_view_session(None).await.unwrap();
    // Not on the other monitor instead.
    assert!(portal.open_control_input().await.is_err());
    assert_eq!(
        portal.inject_input(LEFT_DOWN).await,
        Err(PortalError::InputClosed)
    );
}

#[tokio::test]
async fn input_is_an_error_while_the_desktop_pauses_it() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    let portal = portal(&desktop);
    portal.open_view_session(None).await.unwrap();
    portal.open_control_input().await.unwrap();
    portal.inject_input(move_to(0.0, 0.0)).await.unwrap();

    desktop
        .behaviour
        .pause_devices
        .store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        portal.inject_input(LEFT_DOWN).await,
        Err(PortalError::InputNotReady)
    );
    desktop
        .behaviour
        .pause_devices
        .store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    portal.inject_input(LEFT_DOWN).await.unwrap();
    assert_eq!(
        desktop.behaviour.wait_seen(2).await,
        ["move 1920 100", "button 0x110 Press"]
    );
}

#[tokio::test]
async fn releasing_control_keeps_the_view_and_closes_the_input() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    let portal = portal(&desktop);
    let grant = portal.open_view_session(None).await.unwrap();
    portal.open_control_input().await.unwrap();
    portal.inject_input(A_DOWN).await.unwrap();
    portal.close_control_input().await.unwrap();
    assert_eq!(
        portal.inject_input(A_DOWN).await,
        Err(PortalError::InputClosed)
    );
    assert_eq!(
        desktop.behaviour.wait_seen(2).await,
        ["key 30 Press", "key 30 Released"]
    );
    assert!(desktop.session_exists(&grant.session_handle).await);
}

#[tokio::test]
async fn revoke_fails_loudly_when_the_portal_keeps_the_session() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop.behaviour.ignore_close.store(true, Ordering::SeqCst);
    let mut session = session(portal(&desktop));
    session.grant_view_consent(None).await.unwrap();
    let result = session.revoke("test").await;
    assert!(
        matches!(result, Err(SessionError::RevokeVerificationFailed(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn revoke_fails_loudly_when_the_compositor_keeps_the_input_socket() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop
        .behaviour
        .keep_input_open
        .store(true, Ordering::SeqCst);
    let mut session = session(portal(&desktop));
    session.grant_view_consent(None).await.unwrap();
    session.grant_control_consent().await.unwrap();
    let result = session.revoke("test").await;
    assert!(
        matches!(&result, Err(SessionError::RevokeVerificationFailed(e)) if e.contains("input")),
        "{result:?}"
    );
}

#[tokio::test]
async fn stopping_from_the_desktop_ends_the_session() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    let portal = portal(&desktop);
    let mut session = session(portal.clone());
    let grant = session.grant_view_consent(None).await.unwrap();
    session.grant_control_consent().await.unwrap();

    let early = tokio::time::timeout(Duration::from_millis(300), portal.session_ended()).await;
    assert!(early.is_err(), "nobody has ended the session yet");

    desktop.stop_sharing(&grant.session_handle).await;
    tokio::time::timeout(Duration::from_secs(5), portal.session_ended())
        .await
        .expect("the backend notices");
    session
        .revoke("desktop ended screen sharing")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_portal_that_disappears_cannot_confirm_the_revoke() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    let portal = portal(&desktop);
    let mut session = session(portal.clone());
    session.grant_view_consent(None).await.unwrap();

    desktop
        .portal
        .release_name("org.freedesktop.portal.Desktop")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), portal.session_ended())
        .await
        .expect("the backend notices");
    assert!(matches!(
        session.revoke("test").await,
        Err(SessionError::RevokeVerificationFailed(_))
    ));
}

#[tokio::test]
async fn cancelling_the_dialog_leaves_no_session_behind() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop.behaviour.user_cancels.store(true, Ordering::SeqCst);
    let portal = portal(&desktop);
    assert_eq!(
        portal.open_view_session(None).await.unwrap_err(),
        PortalError::UserDenied
    );
    portal.close_session().await.unwrap();
    portal.verify_session_closed().await.unwrap();
}

/// End the session as the app does, then check that the portal kept nothing.
async fn assert_nothing_left(desktop: &Desktop, portal: &AshpdPortalBackend) {
    portal.close_session().await.unwrap();
    portal.verify_session_closed().await.unwrap();
    let created = desktop.behaviour.created_sessions.lock().unwrap().clone();
    for session in created {
        assert!(!desktop.session_exists(&session).await, "{session}");
    }
    desktop.behaviour.wait_no_monitors().await;
}

#[tokio::test]
async fn a_locked_screen_is_reported_without_showing_the_dialog() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop.offer_inhibit(Some(true)).await;
    let portal = portal(&desktop);
    assert_eq!(
        portal.open_view_session(None).await.unwrap_err(),
        PortalError::ScreenLocked
    );
    assert_eq!(desktop.behaviour.dialogs_shown.load(Ordering::SeqCst), 0);
    assert_nothing_left(&desktop, &portal).await;
}

#[tokio::test]
async fn locking_the_screen_while_the_dialog_is_open_stops_the_wait() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop.offer_inhibit(Some(false)).await;
    desktop
        .behaviour
        .leave_dialog_open
        .store(true, Ordering::SeqCst);
    let portal = portal(&desktop);
    let mut session = session(portal.clone());
    let lock = async {
        desktop.behaviour.wait_dialog().await;
        desktop.set_screen_locked(true).await;
    };
    let consent = tokio::time::timeout(Duration::from_secs(5), session.grant_view_consent(None));
    let (result, ()) = tokio::join!(consent, lock);
    let result = result.expect("the wait ends when the screen locks");
    assert!(
        matches!(result, Err(SessionError::Portal(PortalError::ScreenLocked))),
        "{result:?}"
    );
    // Not asked again.
    assert_eq!(desktop.behaviour.dialogs_shown.load(Ordering::SeqCst), 1);
    session.revoke("screen locked").await.unwrap();
    assert_nothing_left(&desktop, &portal).await;
}

#[tokio::test]
async fn an_unlocked_screen_can_be_shared_and_the_monitor_is_closed() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop.offer_inhibit(Some(false)).await;
    let portal = portal(&desktop);
    let grant = portal.open_view_session(None).await.unwrap();
    assert_eq!(desktop.behaviour.monitors_created.load(Ordering::SeqCst), 1);
    desktop.behaviour.wait_no_monitors().await;
    assert!(desktop.session_exists(&grant.session_handle).await);
    assert_nothing_left(&desktop, &portal).await;
}

#[tokio::test]
async fn consent_works_without_an_inhibit_monitor() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    let portal = portal(&desktop);
    portal.open_view_session(None).await.unwrap();
    assert_eq!(desktop.behaviour.monitors_created.load(Ordering::SeqCst), 0);
    assert_nothing_left(&desktop, &portal).await;
}

#[tokio::test]
async fn consent_works_when_the_inhibit_monitor_reports_nothing() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop.offer_inhibit(None).await;
    let portal = portal(&desktop);
    tokio::time::timeout(Duration::from_secs(5), portal.open_view_session(None))
        .await
        .expect("the missing state does not hold up the dialog")
        .unwrap();
    assert_eq!(desktop.behaviour.monitors_created.load(Ordering::SeqCst), 1);
    assert_nothing_left(&desktop, &portal).await;
}

#[tokio::test]
async fn giving_up_while_the_dialog_is_open_leaves_nothing_behind() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop.offer_inhibit(Some(false)).await;
    desktop
        .behaviour
        .leave_dialog_open
        .store(true, Ordering::SeqCst);
    let portal = portal(&desktop);
    tokio::select! {
        result = portal.open_view_session(None) => panic!("nobody answered: {result:?}"),
        () = desktop.behaviour.wait_dialog() => {}
    }
    assert_eq!(desktop.behaviour.monitors_created.load(Ordering::SeqCst), 1);
    desktop.behaviour.wait_no_monitors().await;
    assert_nothing_left(&desktop, &portal).await;
}

#[tokio::test]
async fn giving_up_while_the_session_is_created_leaves_nothing_behind() {
    let desktop = Desktop::start(KEYBOARD | POINTER).await;
    desktop
        .behaviour
        .slow_to_create
        .store(true, Ordering::SeqCst);
    let portal = portal(&desktop);
    let created = || {
        let sessions = desktop.behaviour.created_sessions.lock().unwrap();
        sessions.first().cloned()
    };
    tokio::select! {
        result = portal.open_view_session(None) => panic!("given up too late: {result:?}"),
        () = async {
            while created().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        } => {}
    }
    let session = created().unwrap();
    for _ in 0..500 {
        if !desktop.session_exists(&session).await {
            assert_eq!(desktop.behaviour.dialogs_shown.load(Ordering::SeqCst), 0);
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the portal session was left open");
}
