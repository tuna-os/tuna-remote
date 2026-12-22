//! Drives the real portal backend against a real GNOME session; run through
//! `scripts/gnome-portal-session.sh`, which starts GNOME and answers its consent dialog.
//!
//! `check` shares the screen, captures it, takes control, sends input and revokes.
//! `hold` shares and takes control with Left Shift held down, then waits to be killed.
//! Given a line on stdin it starts a revoke, so that the kill can land in the middle.
//!
//! Every step prints one `PASS` or `FAIL` line; a failure ends the run with status 1.
//!
//! Usage: `gnome_portal <check|hold>`

use std::fmt::Display;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncBufReadExt;
use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::media::gst_pipeline::VideoCapturePipeline;
use tuna_remote_daemon::media::validate_untrusted_video_packet;
use tuna_remote_daemon::portal::{AshpdPortalBackend, PortalGrant};
use tuna_remote_daemon::session::DaemonSession;
use tuna_remote_protocol::p2panda_boundary::ChatGroupCipher;
use tuna_remote_protocol::{InputEvent, SessionIdentityKey};

/// How long a whole `check` may take, including the answer to the dialog.
const CHECK_TIMEOUT: Duration = Duration::from_secs(120);
const FRAME_TIMEOUT: Duration = Duration::from_secs(20);
/// Where the script expects the pointer, as a fraction of the shared monitor.
const TARGET: InputEvent = InputEvent::PointerMotionAbsolute {
    x_norm: 0.25,
    y_norm: 0.75,
};
const KEY_LEFTSHIFT: u32 = 42;

type Session = DaemonSession<AshpdPortalBackend>;

fn shift(pressed: bool) -> InputEvent {
    InputEvent::KeyboardKey {
        keycode: KEY_LEFTSHIFT,
        pressed,
    }
}

/// Print the outcome of one step; the message of a failure is already printed.
fn step<T, E: Display>(name: &str, result: Result<T, E>) -> Result<T, ()> {
    match result {
        Ok(value) => {
            println!("PASS {name}");
            Ok(value)
        }
        Err(e) => {
            println!("FAIL {name}: {e}");
            Err(())
        }
    }
}

/// A sharer session with a helper connected; nothing is shared yet.
fn sharer() -> Result<Session, Box<dyn std::error::Error>> {
    let store = Arc::new(LocalAuditStore::open_in_memory()?);
    let portal = Arc::new(AshpdPortalBackend::new());
    let mut session = DaemonSession::new_sharer("sr-GNOME1".into(), [7; 32], false, portal, store)?;
    let own = session.log_builder.author_public_bytes();
    let helper = SessionIdentityKey::generate().public_bytes();
    let chat = ChatGroupCipher::generate()?.own_public_bytes();
    session.open_authenticated_group(&own, &helper, [1; 32], [2; 32], chat, None)?;
    Ok(session)
}

/// Start capturing and wait for the first frame. Capture runs until the result is dropped.
async fn capture(session: &Session, grant: &PortalGrant) -> Result<VideoCapturePipeline, String> {
    let fd = session
        .portal
        .take_pipewire_fd()
        .await
        .ok_or("the portal gave no PipeWire connection")?;
    let node = grant.pipewire_node_id.ok_or("the portal gave no stream")?;
    let (pipeline, mut packets) =
        VideoCapturePipeline::start_pipewire(&fd, node).map_err(|e| e.to_string())?;
    let packet = tokio::time::timeout(FRAME_TIMEOUT, packets.recv())
        .await
        .map_err(|_| "no video frame in time")?
        .ok_or("the capture pipeline stopped")?;
    validate_untrusted_video_packet(&packet).map_err(|e| e.to_string())?;
    if !packet.h264_au.starts_with(&[0, 0, 1]) && !packet.h264_au.starts_with(&[0, 0, 0, 1]) {
        return Err("the packet is not an H.264 byte stream".into());
    }
    println!(
        "frame: {}x{}, {} bytes, keyframe: {}",
        packet.width,
        packet.height,
        packet.h264_au.len(),
        packet.keyframe
    );
    Ok(pipeline)
}

/// Send one event and require the given fate: delivered, or refused by the consent gate.
async fn send(session: &mut Session, event: InputEvent, delivered: bool) -> Result<(), String> {
    match session.handle_remote_input(event).await {
        Ok(got) if got == delivered => Ok(()),
        Ok(true) => Err(format!("{event:?} was delivered")),
        Ok(false) => Err(format!("{event:?} was dropped")),
        Err(e) => Err(e.to_string()),
    }
}

async fn check(session: &mut Session) -> Result<(), ()> {
    let grant = step("view consent", session.grant_view_consent(None).await)?;
    println!("session: {}", grant.session_handle);
    let video = step("video frame", capture(session, &grant).await)?;
    step(
        "input refused while viewing",
        send(session, TARGET, false).await,
    )?;
    step("control consent", session.grant_control_consent().await)?;
    step("pointer motion", send(session, TARGET, true).await)?;
    step("key press", send(session, shift(true), true).await)?;
    step("key release", send(session, shift(false), true).await)?;
    drop(video);
    step("revoke", session.revoke("gnome_portal check").await)?;
    step(
        "input refused after revoke",
        send(session, TARGET, false).await,
    )
}

async fn hold(session: &mut Session) -> Result<(), ()> {
    let grant = step("view consent", session.grant_view_consent(None).await)?;
    let _video = step("video frame", capture(session, &grant).await)?;
    step("control consent", session.grant_control_consent().await)?;
    step("key press", send(session, shift(true), true).await)?;
    println!("session: {}", grant.session_handle);
    println!("HOLDING");

    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    if !matches!(lines.next_line().await, Ok(Some(_))) {
        // No more input: only a signal ends this process.
        std::future::pending::<()>().await;
    }
    println!("REVOKING");
    let result = session.revoke("gnome_portal hold").await;
    // The caller promised to kill this process before the revoke could finish.
    step("revoke", result)?;
    println!("FAIL kill during revoke: the revoke finished first");
    Err(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let mode = std::env::args().nth(1).unwrap_or_default();
    let Ok(mut session) = step("session setup", sharer()) else {
        return ExitCode::FAILURE;
    };
    let result = match mode.as_str() {
        "check" => {
            let run = tokio::time::timeout(CHECK_TIMEOUT, check(&mut session)).await;
            run.unwrap_or_else(|_| step("check", Err("not finished in time")))
        }
        "hold" => hold(&mut session).await,
        _ => {
            eprintln!("usage: gnome_portal <check|hold>");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}
