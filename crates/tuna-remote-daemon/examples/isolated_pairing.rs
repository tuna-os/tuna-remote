//! One role of the isolated-network pairing check; run through
//! `scripts/isolated-pairing.sh`, which gives each role its own network namespace.
//!
//! `helper` and `sharer` can reach `hub` but not each other. `hub` runs a local iroh
//! relay and a node that the others use as their only bootstrap peer. The helper
//! publishes a pairing code; the sharer resolves it and completes the authenticated
//! session handshake.
//!
//! Usage: `isolated_pairing <hub|helper|sharer> <shared dir> <hub ip> <relay|no-relay>`

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointAddr;
use iroh_relay::server::{RelayConfig, Server, ServerConfig};
use tuna_remote_daemon::discovery::{DiscoveryService, P2pandaNetRendezvous};
use tuna_remote_daemon::session::now_unix_ms;
use tuna_remote_daemon::transport::{endpoint_addr_from_bytes, RelayPolicy, SessionEndpoint};
use tuna_remote_daemon::{BootstrapPeer, LiveNodeConfig, LiveRendezvousNode};
use tuna_remote_protocol::{encode_session_id, Argon2Params, InvitationPayload, PairingCode};

const RELAY_PORT: u16 = 3340;
const CODE: &str = "7K3Q-9F2M";
const SESSION_KEY: [u8; 32] = [0x44; 32];
const STEP: Duration = Duration::from_secs(45);

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Wait for a file written by another role.
async fn read_when_ready(path: &Path) -> Res<String> {
    for _ in 0..300 {
        if let Ok(s) = std::fs::read_to_string(path) {
            return Ok(s);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("{} did not appear", path.display()).into())
}

/// Write then rename, so a reader never sees half a file.
fn publish_file(path: &Path, text: &str) -> Res<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    Ok(std::fs::rename(tmp, path)?)
}

#[tokio::main]
async fn main() -> Res<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [role, dir, hub_ip, relay] = args.as_slice() else {
        return Err("usage: isolated_pairing <hub|helper|sharer> <dir> <hub ip> <mode>".into());
    };
    let dir = Path::new(dir);
    let hub_ip: Ipv4Addr = hub_ip.parse()?;
    let relay_url = format!("http://{hub_ip}:{RELAY_PORT}");
    let relays = match relay.as_str() {
        "relay" => vec![relay_url.clone()],
        "no-relay" => vec![],
        other => return Err(format!("unknown mode {other}").into()),
    };

    if role == "hub" {
        let mut config = ServerConfig::default();
        config.relay = Some(RelayConfig::new((Ipv4Addr::UNSPECIFIED, RELAY_PORT)));
        let _server = Server::spawn(config).await?;
        let node = LiveRendezvousNode::spawn(LiveNodeConfig {
            relays,
            ..LiveNodeConfig::default()
        })
        .await?;
        let port = node
            .bound_addrs()
            .await?
            .iter()
            .find(|a| a.is_ipv4())
            .ok_or("hub node has no IPv4 socket")?
            .port();
        let entry = format!("{}@{hub_ip}:{port}", hex::encode(node.node_id()));
        publish_file(&dir.join("bootstrap"), &entry)?;
        return std::future::pending().await;
    }

    let bootstrap: BootstrapPeer = read_when_ready(&dir.join("bootstrap")).await?.parse()?;
    assert_eq!(bootstrap.addr.ip(), SocketAddr::from((hub_ip, 0)).ip());
    let node = LiveRendezvousNode::spawn(LiveNodeConfig {
        bootstrap: vec![bootstrap],
        relays,
        ..LiveNodeConfig::default()
    })
    .await?;
    let rendezvous = Arc::new(P2pandaNetRendezvous::new(node, STEP));
    let mut discovery = DiscoveryService::new(rendezvous, Argon2Params::TEST_FAST);
    // The session leg always has the relay: this check is about the rendezvous.
    let ep = SessionEndpoint::bind(RelayPolicy::Custom(vec![relay_url.clone()])).await?;

    match role.as_str() {
        "helper" => {
            tokio::time::timeout(STEP, ep.inner().online()).await?;
            let sid = encode_session_id(&[0x11; 16]);
            let inv = InvitationPayload::new(
                sid.clone(),
                ep.endpoint_id(),
                [0x33; 32],
                SESSION_KEY,
                now_unix_ms(),
            );
            discovery
                .publish_invitation(&PairingCode::parse(CODE)?, &inv)
                .await?;
            let (_chan, _peer, relay_used) = ep
                .accept_and_authenticate(&sid, &SESSION_KEY, [0x33; 32], [0x34; 32], STEP * 2)
                .await?;
            println!("helper: authenticated, relay_used={relay_used}");
            publish_file(&dir.join("helper-ok"), "ok")?;
            // Hold the connection until the script has both results.
            std::future::pending::<()>().await;
        }
        "sharer" => {
            let started = std::time::Instant::now();
            let (_keys, inv) = discovery.resolve_code(CODE, now_unix_ms()).await?;
            println!("sharer: code resolved after {:?}", started.elapsed());
            let addr: EndpointAddr =
                endpoint_addr_from_bytes(inv.helper_endpoint)?.with_relay_url(relay_url.parse()?);
            let (_chan, _peer, relay_used) = tokio::time::timeout(
                STEP,
                ep.connect_and_authenticate(
                    addr,
                    &inv.session_id,
                    &inv.session_key,
                    [0x53; 32],
                    [0x54; 32],
                    inv.helper_endpoint,
                ),
            )
            .await??;
            println!("sharer: authenticated, relay_used={relay_used}");
            if !relay_used {
                return Err("the networks are isolated, so a direct path is impossible".into());
            }
            read_when_ready(&dir.join("helper-ok")).await?;
        }
        other => return Err(format!("unknown role {other}").into()),
    }
    Ok(())
}
