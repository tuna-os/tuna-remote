//! Live mode contacts nobody until the user issues or enters a code, and stops afterwards.
//!
//! The only test in this file: it looks at the sockets of the whole process.

use std::collections::BTreeSet;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh_relay::server::{RelayConfig, Server, ServerConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;
use tuna_remote_app::bridge::{
    HelperBridge, HelperCommand, HelperEvent, SharerBridge, SharerCommand, SharerEvent,
};
use tuna_remote_app::live::live_deps;
use tuna_remote_daemon::BootstrapPeer;
use tuna_remote_protocol::{Argon2Params, SessionIdentityKey};

/// Inodes of the TCP and UDP sockets that this process has open.
fn internet_sockets() -> BTreeSet<String> {
    let known: BTreeSet<String> = ["tcp", "tcp6", "udp", "udp6"]
        .iter()
        .filter_map(|t| std::fs::read_to_string(format!("/proc/self/net/{t}")).ok())
        .flat_map(|table| {
            let inode = |l: &str| l.split_whitespace().nth(9).map(str::to_owned);
            table.lines().skip(1).filter_map(inode).collect::<Vec<_>>()
        })
        .collect();
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
        .filter_map(|target| {
            let inode = target
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?;
            known.contains(inode).then(|| inode.to_owned())
        })
        .collect()
}

async fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("not within 30 seconds: {what}");
}

async fn next<T>(rx: &mut UnboundedReceiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), rx.recv())
        .await
        .expect("no event in time")
        .expect("bridge stopped")
}

#[tokio::test(flavor = "multi_thread")]
async fn live_mode_contacts_nobody_until_the_user_starts_pairing() {
    // A relay behind a door that counts who calls, and a bootstrap node that only counts.
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new(([127, 0, 0, 1], 0)));
    let server = Server::spawn(config).await.unwrap();
    let relay_addr = server.http_addr().unwrap();
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = UdpSocket::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", relay.local_addr().unwrap());
    let bootstrap = BootstrapPeer {
        node_id: SessionIdentityKey::from_bytes([7; 32]).public_bytes(),
        addr: node.local_addr().unwrap(),
    };
    let (relay_calls, node_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let before = internet_sockets();
    assert!(before.len() >= 3);
    tokio::spawn({
        let calls = relay_calls.clone();
        async move {
            while let Ok((mut conn, _)) = relay.accept().await {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut relay = TcpStream::connect(relay_addr).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut conn, &mut relay).await;
                });
            }
        }
    });
    std::thread::spawn({
        let calls = node_calls.clone();
        move || {
            while node.recv_from(&mut [0; 2048]).is_ok() {
                calls.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let calls = || {
        (
            relay_calls.load(Ordering::SeqCst),
            node_calls.load(Ordering::SeqCst),
        )
    };
    let called_since = |(relay, node): (usize, usize)| {
        let now = calls();
        now.0 > relay && now.1 > node
    };
    let only_ours = || internet_sockets() == before;

    // What the app does when it starts.
    let dir = std::env::temp_dir().join(format!("tuna-remote-quiet-{}", std::process::id()));
    let (mut hdeps, mut sdeps) = live_deps(vec![bootstrap], vec![url], &dir).unwrap();
    hdeps.kdf = Argon2Params::TEST_FAST;
    sdeps.kdf = Argon2Params::TEST_FAST;
    let rt = tokio::runtime::Handle::current();
    let (helper, mut hev) = HelperBridge::spawn(&rt, hdeps);
    let (sharer, mut sev) = SharerBridge::spawn(&rt, sdeps);
    // Not a code, so there is nothing to look up.
    sharer.send(SharerCommand::Connect("hello".into()));
    assert!(matches!(next(&mut sev).await, SharerEvent::CodeRejected(_)));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(only_ours(), "a socket was opened before pairing");
    assert_eq!(calls(), (0, 0));

    // Helping.
    helper.send(HelperCommand::NewSession);
    assert!(matches!(
        next(&mut hev).await,
        HelperEvent::CodeIssued { .. }
    ));
    wait_for("the helper calls the relay and the node", || {
        called_since((0, 0))
    })
    .await;
    helper.send(HelperCommand::End);
    assert!(matches!(next(&mut hev).await, HelperEvent::Ended { .. }));
    wait_for("the helper closes its sockets", only_ours).await;

    // Sharing, with a code that nobody issued.
    let quiet = calls();
    sharer.send(SharerCommand::Connect("7K3Q-9F2M".into()));
    wait_for("the sharer calls the relay and the node", || {
        called_since(quiet)
    })
    .await;
    assert!(matches!(next(&mut sev).await, SharerEvent::CodeRejected(_)));
    wait_for("the sharer closes its sockets", only_ours).await;
    let quiet = calls();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(calls(), quiet);
    std::fs::remove_dir_all(&dir).unwrap();
}
