//! Pairing codes stop working once used, and neither side accepts the wrong peer.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedReceiver;
use tuna_remote_app::bridge::{
    AddrHint, BridgeDeps, HelperBridge, HelperCommand, HelperEvent, SharerBridge, SharerCommand,
    SharerEvent,
};
use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::discovery::{DiscoveryService, InMemoryRendezvous};
use tuna_remote_daemon::portal::MockPortalBackend;
use tuna_remote_daemon::session::now_unix_ms;
use tuna_remote_daemon::transport::{
    endpoint_addr_from_bytes, AuthenticatedChannel, RelayPolicy, SessionEndpoint,
};
use tuna_remote_protocol::{encode_session_id, Argon2Params, InvitationPayload, PairingCode};

async fn next<T>(rx: &mut UnboundedReceiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("no event in time")
        .expect("bridge stopped")
}

fn deps(
    rv: &Arc<InMemoryRendezvous>,
    hint: &AddrHint,
) -> BridgeDeps<MockPortalBackend, InMemoryRendezvous> {
    BridgeDeps {
        portal: Arc::new(MockPortalBackend::new()),
        store: Arc::new(LocalAuditStore::open_in_memory().unwrap()),
        rendezvous: rv.clone(),
        kdf: Argon2Params::TEST_FAST,
        relay: RelayPolicy::Disabled,
        addr_hint: Some(hint.clone()),
    }
}

/// Looks the code up as a computer that has not seen it before.
async fn lookup(rv: &Arc<InMemoryRendezvous>, code: &PairingCode) -> Option<InvitationPayload> {
    DiscoveryService::new(rv.clone(), Argon2Params::TEST_FAST)
        .resolve_code(&code.formatted(), now_unix_ms())
        .await
        .ok()
        .map(|(_, inv)| inv)
}

async fn issue_code(
    helper: &HelperBridge,
    hev: &mut UnboundedReceiver<HelperEvent>,
) -> PairingCode {
    helper.send(HelperCommand::NewSession);
    let HelperEvent::CodeIssued { code, .. } = next(hev).await else {
        panic!("expected a code")
    };
    code
}

#[tokio::test]
async fn a_code_is_withdrawn_once_the_sharer_is_connected() {
    let (rv, hint) = (Arc::new(InMemoryRendezvous::new()), AddrHint::default());
    let rt = tokio::runtime::Handle::current();
    let (helper, mut hev) = HelperBridge::spawn(&rt, deps(&rv, &hint));
    let (sharer, mut sev) = SharerBridge::spawn(&rt, deps(&rv, &hint));
    let code = issue_code(&helper, &mut hev).await;
    assert!(lookup(&rv, &code).await.is_some());

    sharer.send(SharerCommand::Connect(code.formatted()));
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::PeerConnected { .. }
    ));
    assert!(matches!(next(&mut hev).await, HelperEvent::PeerConnected));
    assert!(lookup(&rv, &code).await.is_none());
}

#[tokio::test]
async fn a_code_is_withdrawn_when_the_helper_cancels() {
    let (rv, hint) = (Arc::new(InMemoryRendezvous::new()), AddrHint::default());
    let (helper, mut hev) =
        HelperBridge::spawn(&tokio::runtime::Handle::current(), deps(&rv, &hint));
    let code = issue_code(&helper, &mut hev).await;
    helper.send(HelperCommand::End);
    assert!(matches!(next(&mut hev).await, HelperEvent::Ended { .. }));
    assert!(lookup(&rv, &code).await.is_none());
}

#[tokio::test]
async fn repeated_wrong_proofs_end_the_session_and_withdraw_the_code() {
    let (rv, hint) = (Arc::new(InMemoryRendezvous::new()), AddrHint::default());
    let (helper, mut hev) =
        HelperBridge::spawn(&tokio::runtime::Handle::current(), deps(&rv, &hint));
    let code = issue_code(&helper, &mut hev).await;
    let inv = lookup(&rv, &code).await.unwrap();
    let addr = hint.lock().unwrap().clone().unwrap();
    let stranger = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
    for _ in 0..5 {
        let r = stranger
            .connect_and_authenticate(
                addr.clone(),
                &inv.session_id,
                &[0x99; 32],
                [3; 32],
                [4; 32],
                inv.helper_endpoint,
            )
            .await;
        assert!(r.is_err());
    }
    assert!(
        matches!(next(&mut hev).await, HelperEvent::Failed(m) if m.contains("failed attempts"))
    );
    assert!(matches!(next(&mut hev).await, HelperEvent::Ended { .. }));
    assert!(lookup(&rv, &code).await.is_none());
    // The helper can start over.
    issue_code(&helper, &mut hev).await;
}

const CODE: &str = "7K3Q-9F2M";
const KEY: [u8; 32] = [0x44; 32];
const IDENTITY: [u8; 32] = [0x33; 32];

/// A sharer, and a helper controlled by the test that never withdraws its invitation.
async fn sharer_and_careless_helper() -> (
    SharerBridge,
    UnboundedReceiver<SharerEvent>,
    SessionEndpoint,
) {
    let (rv, hint) = (Arc::new(InMemoryRendezvous::new()), AddrHint::default());
    let ep = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
    *hint.lock().unwrap() = Some(ep.addr());
    let inv = InvitationPayload::new(
        encode_session_id(&[0x11; 16]),
        ep.endpoint_id(),
        IDENTITY,
        KEY,
        now_unix_ms(),
    );
    DiscoveryService::new(rv.clone(), Argon2Params::TEST_FAST)
        .publish_invitation(&PairingCode::parse(CODE).unwrap(), &inv)
        .await
        .unwrap();
    let (sharer, sev) = SharerBridge::spawn(&tokio::runtime::Handle::current(), deps(&rv, &hint));
    (sharer, sev, ep)
}

async fn accept_as(ep: &SessionEndpoint, identity: [u8; 32]) -> AuthenticatedChannel {
    let sid = encode_session_id(&[0x11; 16]);
    ep.accept_and_authenticate(&sid, &KEY, identity, [4; 32], Duration::from_secs(10))
        .await
        .unwrap()
        .0
}

#[tokio::test]
async fn the_sharer_refuses_a_helper_with_another_identity_than_the_invitation() {
    let (sharer, mut sev, ep) = sharer_and_careless_helper().await;
    // The code can be tried again after a failed connection, but not without end.
    for _ in 0..5 {
        sharer.send(SharerCommand::Connect(CODE.into()));
        let _chan = accept_as(&ep, [0x55; 32]).await;
        assert!(
            matches!(next(&mut sev).await, SharerEvent::Failed(m) if m.contains("not the one that issued"))
        );
    }
    sharer.send(SharerCommand::Connect(CODE.into()));
    assert!(matches!(next(&mut sev).await, SharerEvent::CodeRejected(_)));
}

#[tokio::test]
async fn the_sharer_does_not_use_a_code_twice_even_if_the_helper_leaves_it_published() {
    let (sharer, mut sev, ep) = sharer_and_careless_helper().await;
    sharer.send(SharerCommand::Connect(CODE.into()));
    let chan = accept_as(&ep, IDENTITY).await;
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::PeerConnected { .. }
    ));
    chan.close(b"gone");
    while !matches!(next(&mut sev).await, SharerEvent::Ended { .. }) {}
    sharer.send(SharerCommand::Connect(CODE.into()));
    assert!(matches!(next(&mut sev).await, SharerEvent::CodeRejected(_)));
}

/// The helper's address becomes public only after its code, so the first look may miss it.
#[tokio::test]
async fn the_sharer_waits_for_the_address_of_the_helper() {
    let rv = Arc::new(InMemoryRendezvous::new());
    let (published, seen) = (AddrHint::default(), AddrHint::default());
    let rt = tokio::runtime::Handle::current();
    let (helper, mut hev) = HelperBridge::spawn(&rt, deps(&rv, &published));
    let (sharer, mut sev) = SharerBridge::spawn(&rt, deps(&rv, &seen));
    let code = issue_code(&helper, &mut hev).await;

    // Known by its id only: a connection attempt fails without an address.
    let addr = published.lock().unwrap().clone().unwrap();
    *seen.lock().unwrap() = Some(endpoint_addr_from_bytes(*addr.id.as_bytes()).unwrap());
    sharer.send(SharerCommand::Connect(code.formatted()));
    let early = tokio::time::timeout(Duration::from_secs(8), sev.recv()).await;
    assert!(early.is_err(), "gave up early: {early:?}");

    *seen.lock().unwrap() = Some(addr);
    assert!(matches!(
        next(&mut sev).await,
        SharerEvent::PeerConnected { .. }
    ));
}
