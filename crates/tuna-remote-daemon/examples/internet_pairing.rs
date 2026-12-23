//! One role of the pairing check over the real internet; `.github/workflows/internet-pairing.yml`
//! runs each role on its own machine. See `docs/internet-pairing.md`.
//!
//! The helper publishes a pairing code; the sharer resolves it, dials the helper by its
//! endpoint ID alone, and both complete the authenticated session handshake. They know
//! only the code and the bootstrap node, and use the public relays.
//!
//! Usage: `internet_pairing <helper|sharer|code|relay>`
//!
//! `helper` and `sharer` read `TUNA_REMOTE_BOOTSTRAP` and `TUNA_REMOTE_PAIRING_CODE`.
//! `code` prints a new pairing code, and `relay` the first of the default public relays.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use tuna_remote_daemon::session::now_unix_ms;
use tuna_remote_daemon::transport::{endpoint_addr_from_bytes, RelayPolicy, SessionEndpoint};
use tuna_remote_daemon::{
    default_bootstrap, default_relays, require_bootstrap, DiscoveryService, LiveNodeConfig,
    LiveRendezvousNode, P2pandaNetRendezvous, TransportError,
};
use tuna_remote_protocol::{encode_session_id, Argon2Params, InvitationPayload, PairingCode};

const CODE_ENV: &str = "TUNA_REMOTE_PAIRING_CODE";
/// The machines may start minutes apart, so this is how long the sharer looks for the code.
const LOOKUP: Duration = Duration::from_secs(360);
/// The helper's address becomes public some seconds after the code.
const CONNECT: Duration = Duration::from_secs(60);
const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(500);
const ONLINE: Duration = Duration::from_secs(45);
/// How long the helper waits for the sharer: its lookup, its connection, and some reserve.
const ACCEPT: Duration = Duration::from_secs(450);
/// How long the helper stays connected, so that the sharer can finish.
const LINGER: Duration = Duration::from_secs(10);
/// A backstop for steps without a limit of their own.
const TOTAL: Duration = Duration::from_secs(540);

type Res<T> = Result<T, Box<dyn std::error::Error>>;

#[tokio::main]
async fn main() -> Res<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let role = std::env::args().nth(1).unwrap_or_default();
    match role.as_str() {
        "code" => println!("{}", PairingCode::generate().formatted()),
        "relay" => println!("{}", default_relays()[0]),
        "helper" => tokio::time::timeout(TOTAL, helper()).await??,
        "sharer" => tokio::time::timeout(TOTAL, sharer()).await??,
        _ => return Err("usage: internet_pairing <helper|sharer|code|relay>".into()),
    }
    Ok(())
}

/// The pairing code, and discovery with one rendezvous node for the whole run.
async fn setup() -> Res<(String, DiscoveryService<P2pandaNetRendezvous>)> {
    let code = std::env::var(CODE_ENV).map_err(|_| format!("{CODE_ENV} is not set"))?;
    let config = LiveNodeConfig {
        bootstrap: require_bootstrap(default_bootstrap()?)?,
        relays: default_relays(),
        ..LiveNodeConfig::default()
    };
    let node = LiveRendezvousNode::spawn(config).await?;
    let rendezvous = Arc::new(P2pandaNetRendezvous::new(node, LOOKUP));
    let discovery = DiscoveryService::new(rendezvous, Argon2Params::default());
    Ok((code, discovery))
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

async fn helper() -> Res<()> {
    let (code, discovery) = setup().await?;
    let ep = SessionEndpoint::bind(RelayPolicy::PublicDefault).await?;
    tokio::time::timeout(ONLINE, ep.inner().online())
        .await
        .map_err(|_| "no public relay could be reached")?;
    let sid = encode_session_id(&random::<16>());
    let (identity, key) = (random(), random());
    let inv = InvitationPayload::new(sid.clone(), ep.endpoint_id(), identity, key, now_unix_ms());
    discovery
        .publish_invitation(&PairingCode::parse(&code)?, &inv)
        .await?;
    println!("helper: code published");
    let (chan, _peer, relay_used) = ep
        .accept_sharer(&sid, &key, identity, random(), ACCEPT)
        .await?;
    println!("helper: authenticated, relay_used={relay_used}");
    tokio::time::sleep(LINGER).await;
    drop(chan);
    ep.close_and_zeroize_async().await;
    Ok(())
}

async fn sharer() -> Res<()> {
    let (code, mut discovery) = setup().await?;
    let started = Instant::now();
    // Unlike in the app, the code may be issued after the lookup starts, and a code from the
    // future is refused. So judge its age as of the end of the lookup: this accepts a code
    // issued from 4 minutes ago until then.
    let judged_at = now_unix_ms() + LOOKUP.as_millis() as u64;
    let (_keys, inv) = discovery.resolve_code(&code, judged_at).await?;
    println!("sharer: code resolved after {:?}", started.elapsed());

    let ep = SessionEndpoint::bind(RelayPolicy::PublicDefault).await?;
    let connect = async {
        loop {
            let connected = ep
                .connect_and_authenticate(
                    endpoint_addr_from_bytes(inv.helper_endpoint)?,
                    &inv.session_id,
                    &inv.session_key,
                    random(),
                    random(),
                    inv.helper_endpoint,
                )
                .await;
            match connected {
                // Nobody was reached. The address may not be public yet.
                Err(TransportError::Connect(e)) => println!("sharer: no connection yet: {e}"),
                other => break other,
            }
            tokio::time::sleep(CONNECT_RETRY_INTERVAL).await;
        }
    };
    let (chan, proof, relay_used) = tokio::time::timeout(CONNECT, connect)
        .await
        .map_err(|_| "the helper could not be reached by its endpoint ID")??;
    if proof.sender_identity != inv.helper_identity {
        return Err("the peer is not the one that issued the code".into());
    }
    println!("sharer: authenticated, relay_used={relay_used}");
    drop(chan);
    ep.close_and_zeroize_async().await;
    Ok(())
}
