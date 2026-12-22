//! Both sides end up with the same signed record of the session, and neither side accepts
//! events that the other did not sign or that do not continue its log.

mod common;

use common::{next, viewing_with_test_helper};
use std::sync::Arc;
use std::time::Duration;
use tuna_remote_app::bridge::{
    AddrHint, BridgeDeps, HelperBridge, HelperCommand, HelperEvent, SharerBridge, SharerCommand,
    SharerEvent,
};
use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::discovery::InMemoryRendezvous;
use tuna_remote_daemon::portal::MockPortalBackend;
use tuna_remote_daemon::transport::RelayPolicy;
use tuna_remote_protocol::{
    Argon2Params, ControlMessage, SessionEvent, SessionEventPayload, SessionEventType,
    SessionIdentityKey, SessionLogBuilder,
};

/// One author's events in order. Both stores must hold the same for both authors.
fn by_author(events: &[SessionEvent], author: [u8; 32]) -> Vec<SessionEvent> {
    events
        .iter()
        .filter(|e| e.author == author)
        .cloned()
        .collect()
}

async fn run_session(sharer_ends: bool) {
    let rv = Arc::new(InMemoryRendezvous::new());
    let hint = AddrHint::default();
    let rt = tokio::runtime::Handle::current();
    let store = || Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let (hstore, sstore) = (store(), store());
    let deps = |store: &Arc<LocalAuditStore>| BridgeDeps {
        portal: Arc::new(MockPortalBackend::new()),
        store: store.clone(),
        rendezvous: rv.clone(),
        kdf: Argon2Params::TEST_FAST,
        relay: RelayPolicy::Disabled,
        addr_hint: Some(hint.clone()),
    };
    let (helper, mut hev) = HelperBridge::spawn(&rt, deps(&hstore));
    let (sharer, mut sev) = SharerBridge::spawn(&rt, deps(&sstore));

    helper.send(HelperCommand::NewSession);
    let HelperEvent::CodeIssued {
        code, session_id, ..
    } = next(&mut hev).await
    else {
        panic!("expected a code")
    };
    sharer.send(SharerCommand::Connect(code.formatted()));
    while !matches!(next(&mut sev).await, SharerEvent::PeerConnected { .. }) {}
    sharer.send(SharerCommand::AllowView);
    while !matches!(next(&mut hev).await, HelperEvent::ViewGranted) {}
    helper.send(HelperCommand::SendChat("from helper".into()));
    while !matches!(next(&mut sev).await, SharerEvent::Chat { .. }) {}
    sharer.send(SharerCommand::SendChat("from sharer".into()));
    while !matches!(next(&mut hev).await, HelperEvent::Chat { .. }) {}

    if sharer_ends {
        sharer.send(SharerCommand::Revoke);
    } else {
        helper.send(HelperCommand::End);
    }
    tokio::join!(
        async { while !matches!(next(&mut sev).await, SharerEvent::LogComplete) {} },
        async { while !matches!(next(&mut hev).await, HelperEvent::LogComplete) {} },
    );

    let (h, s) = (
        hstore.load_verified(&session_id).unwrap(),
        sstore.load_verified(&session_id).unwrap(),
    );
    let authors = [h[0].author, s[0].author];
    assert_ne!(authors[0], authors[1]);
    for author in authors {
        let (in_h, in_s) = (by_author(&h, author), by_author(&s, author));
        assert_eq!(in_h, in_s);
        for wanted in [
            SessionEventType::SessionOpened,
            SessionEventType::ChatMessage,
        ] {
            assert!(in_h.iter().any(|e| e.event_type == wanted), "{wanted:?}");
        }
        // The very last event has made it across as well.
        assert!(matches!(
            in_h.last().unwrap().event_type,
            SessionEventType::SessionRevoked | SessionEventType::SessionEnded
        ));
    }
}

#[tokio::test]
async fn both_sides_hold_the_whole_record_after_the_sharer_revokes() {
    run_session(true).await;
}

#[tokio::test]
async fn both_sides_hold_the_whole_record_after_the_helper_ends() {
    run_session(false).await;
}

/// What a dishonest helper sends as "its log", given the key it opened the session with.
async fn sharer_refuses(make: impl FnOnce(&str, [u8; 32]) -> Vec<SessionEvent>) {
    let mut t = viewing_with_test_helper().await;
    let before = t.store.load_verified(&t.session_id).unwrap().len();
    let events = make(&t.session_id, common::HELPER_KEY);
    let accepted = events.len() - 1;
    for event in events {
        t.helper_chan
            .send_control(&ControlMessage::AuditSyncBatch {
                events: vec![event],
            })
            .await
            .unwrap();
    }
    assert!(
        matches!(next(&mut t.events).await, SharerEvent::Failed(m) if m.contains("log was refused"))
    );
    assert!(matches!(
        next(&mut t.events).await,
        SharerEvent::Ended { result: Ok(()) }
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Still verifies: this side's own log plus the events before the bad one. (+1: ended)
    let after = t.store.load_verified(&t.session_id).unwrap();
    assert_eq!(after.len(), before + accepted + 1);
}

fn requests(sid: &str, key: [u8; 32], n: u64) -> Vec<SessionEvent> {
    let mut log = SessionLogBuilder::new(sid.into(), SessionIdentityKey::from_bytes(key));
    (0..n)
        .map(|i| {
            let payload = SessionEventPayload::ControlRequested {
                session_id: sid.into(),
            };
            log.append(i, payload).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn events_signed_by_a_stranger_are_refused() {
    sharer_refuses(|sid, _| requests(sid, [0x66; 32], 1)).await;
}

#[tokio::test]
async fn a_gap_in_the_peers_log_is_refused() {
    sharer_refuses(|sid, key| {
        let mut e = requests(sid, key, 3);
        e.remove(1);
        e
    })
    .await;
}

#[tokio::test]
async fn a_replayed_event_is_refused() {
    sharer_refuses(|sid, key| {
        let e = requests(sid, key, 1);
        vec![e[0].clone(), e[0].clone()]
    })
    .await;
}

#[tokio::test]
async fn a_changed_event_is_refused() {
    sharer_refuses(|sid, key| {
        let mut e = requests(sid, key, 2);
        e[1].ts += 1;
        e
    })
    .await;
}
