//! `tuna-remote-bootstrap`: a rendezvous node with a stable id at a fixed port.
//! See `docs/bootstrap-node.md`.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use tokio::signal::unix::{signal, SignalKind};
use tuna_remote_protocol::p2panda_boundary::live::{
    default_bootstrap, default_relays, LiveNodeConfig, LiveRendezvousNode, BOOTSTRAP_ENV,
};
use tuna_remote_relay::{client_lines, load_or_create_key, parse_args, Options, USAGE};

async fn run(opts: Options) -> Result<(), Box<dyn std::error::Error>> {
    let mut terminate = signal(SignalKind::terminate())?;
    let key = load_or_create_key(&opts.key_file)?;
    let (port, relays) = (opts.port, opts.relays);
    let node = LiveRendezvousNode::spawn_with_key(
        LiveNodeConfig {
            port: Some(port),
            // Other bootstrap nodes, if the operator runs more than one.
            bootstrap: default_bootstrap()?,
            relays: if relays.is_empty() {
                default_relays()
            } else {
                relays.clone()
            },
            ..LiveNodeConfig::default()
        },
        &key,
    )
    .await?;
    drop(key);

    let id = hex::encode(node.node_id());
    println!("node id: {id}");
    for line in client_lines(BOOTSTRAP_ENV, &id, port, &relays) {
        println!("{line}");
    }

    tokio::select! {
        r = tokio::signal::ctrl_c() => r?,
        _ = terminate.recv() => {}
    }
    println!("stopping");
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let opts = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(opts).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tuna-remote-bootstrap: {e}");
            ExitCode::FAILURE
        }
    }
}
