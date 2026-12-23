//! A sharer bridge connected to a helper that the test controls message by message.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedReceiver;
use tuna_remote_app::bridge::{AddrHint, BridgeDeps, SharerBridge, SharerCommand, SharerEvent};
use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::discovery::{DiscoveryService, InMemoryRendezvous};
use tuna_remote_daemon::portal::{MockPortalBackend, PortalBackend};
use tuna_remote_daemon::session::now_unix_ms;
use tuna_remote_daemon::transport::{AuthenticatedChannel, RelayPolicy, SessionEndpoint};
use tuna_remote_protocol::p2panda_boundary::ChatGroupCipher;
use tuna_remote_protocol::{
    encode_session_id, Argon2Params, InvitationPayload, PairingCode, SessionIdentityKey,
};

const KEY: [u8; 32] = [0x44; 32];
/// Private identity key of the test's helper.
pub const HELPER_KEY: [u8; 32] = [0x33; 32];

pub async fn next<T>(rx: &mut UnboundedReceiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("no event in time")
        .expect("bridge stopped")
}

#[allow(dead_code)] // Not every test file uses every field.
pub struct TestSession<P = MockPortalBackend> {
    pub sharer: SharerBridge,
    pub events: UnboundedReceiver<SharerEvent>,
    pub portal: P,
    pub store: Arc<LocalAuditStore>,
    pub session_id: String,
    pub helper: SessionEndpoint,
    pub helper_chan: AuthenticatedChannel,
    pub helper_chat: ChatGroupCipher,
}

/// A sharer that is viewing, connected to a helper that completed the handshake and then
/// does nothing: it never reads a message or a video stream.
#[allow(dead_code)]
pub async fn viewing_with_test_helper() -> TestSession {
    let mut t = connected_with_test_helper(MockPortalBackend::new()).await;
    t.sharer.send(SharerCommand::AllowView);
    assert!(matches!(
        next(&mut t.events).await,
        SharerEvent::ViewGranted
    ));
    t
}

/// The same before the user has answered anything.
pub async fn connected_with_test_helper<P>(portal: P) -> TestSession<P>
where
    P: PortalBackend + Clone + 'static,
{
    let identity = SessionIdentityKey::from_bytes(HELPER_KEY).public_bytes();
    let rv = Arc::new(InMemoryRendezvous::new());
    let helper = SessionEndpoint::bind(RelayPolicy::Disabled).await.unwrap();
    let hint = AddrHint::default();
    *hint.lock().unwrap() = Some(helper.addr());
    let session_id = encode_session_id(&[0x11; 16]);
    let code = PairingCode::parse("7K3Q-9F2M").unwrap();
    let inv = InvitationPayload::new(
        session_id.clone(),
        helper.endpoint_id(),
        identity,
        KEY,
        now_unix_ms(),
    );
    DiscoveryService::new(rv.clone(), Argon2Params::TEST_FAST)
        .publish_invitation(&code, &inv)
        .await
        .unwrap();

    let store = Arc::new(LocalAuditStore::open_in_memory().unwrap());
    let (sharer, mut events) = SharerBridge::spawn(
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
    let mut helper_chat = ChatGroupCipher::generate().unwrap();
    let x25519 = helper_chat.own_public_bytes();
    let (helper_chan, proof, _) = helper
        .accept_and_authenticate(&session_id, &KEY, identity, x25519, Duration::from_secs(10))
        .await
        .unwrap();
    helper_chat
        .set_peer_public_bytes(proof.sender_x25519)
        .unwrap();
    assert!(matches!(
        next(&mut events).await,
        SharerEvent::PeerConnected { .. }
    ));
    TestSession {
        sharer,
        events,
        portal,
        store,
        session_id,
        helper,
        helper_chan,
        helper_chat,
    }
}
