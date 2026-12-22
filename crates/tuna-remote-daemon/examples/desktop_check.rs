//! Share, control and revoke against the real desktop portal, without a network.
//!
//! It opens the system dialog, captures the chosen screen, sends a fixed series of input
//! events, and revokes. `scripts/gnome-lab.sh` runs it in a headless GNOME session; on a
//! real desktop, run it by hand:
//!
//! ```sh
//! cargo run -p tuna-remote-daemon --features media-gst --example desktop_check
//! ```
//!
//! It moves your pointer, clicks in the middle of the shared screen and types `a`.
//! With `--wait-for-desktop` it instead waits until you stop sharing from the system menu,
//! or press Ctrl+C to revoke.
//! The captured H.264 goes to the file named by `CAPTURE_FILE`, if that is set.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tuna_remote_daemon::audit::LocalAuditStore;
use tuna_remote_daemon::media::gst_pipeline::VideoCapturePipeline;
use tuna_remote_daemon::portal::{AshpdPortalBackend, PortalBackend};
use tuna_remote_daemon::session::DaemonSession;
use tuna_remote_protocol::p2panda_boundary::ChatGroupCipher;
use tuna_remote_protocol::{InputEvent, SessionIdentityKey};

type Error = Box<dyn std::error::Error>;

const FRAMES: usize = 10;

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt::init();
    let wait_for_desktop = std::env::args().any(|a| a == "--wait-for-desktop");

    let portal = Arc::new(AshpdPortalBackend::new());
    let store = Arc::new(LocalAuditStore::open_in_memory()?);
    let mut session =
        DaemonSession::new_sharer("sr-CHECK1".into(), [7; 32], false, portal.clone(), store)?;
    let own = session.log_builder.author_public_bytes();
    let helper = SessionIdentityKey::generate().public_bytes();
    let chat = ChatGroupCipher::generate()?.own_public_bytes();
    session.open_authenticated_group(&own, &helper, [1; 32], [2; 32], chat, None)?;

    println!("view: answer the system dialog");
    let grant = session.grant_view_consent(None).await?;
    println!(
        "view: granted (pointer {}, keyboard {})",
        grant.pointer_granted, grant.keyboard_granted
    );
    let result = share(
        &mut session,
        &portal,
        grant.pipewire_node_id,
        wait_for_desktop,
    )
    .await;

    println!("revoke: starting");
    let started = Instant::now();
    let revoked = session.revoke("desktop check").await;
    println!("revoke: {revoked:?} after {:?}", started.elapsed());
    result?;
    revoked?;
    if session.handle_remote_input(key(true)).await? {
        return Err("input was accepted after the revoke".into());
    }
    println!("PASS");
    Ok(())
}

async fn share(
    session: &mut DaemonSession<AshpdPortalBackend>,
    portal: &AshpdPortalBackend,
    node: Option<u32>,
    wait_for_desktop: bool,
) -> Result<(), Error> {
    let node = node.ok_or("the portal returned no stream")?;
    let fd = portal.take_pipewire_fd().await.ok_or("no PipeWire fd")?;
    let (_capture, mut frames) =
        VideoCapturePipeline::start_pipewire(&fd, node, Default::default())?;
    if session.handle_remote_input(key(true)).await? {
        return Err("input was accepted before control was granted".into());
    }

    session.grant_control_consent().await?;
    println!("control: granted");
    let middle = InputEvent::PointerMotionAbsolute {
        x_norm: 0.5,
        y_norm: 0.5,
    };
    // Movement also makes a shared screen produce frames. A shared window whose content
    // does not change gives only the first few.
    let mut captured = 0;
    let mut video = Vec::new();
    let mut size = (0, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    while captured < FRAMES && Instant::now() < deadline {
        let x_norm = 0.25 + 0.01 * (captured % 50) as f64;
        let moved = InputEvent::PointerMotionAbsolute {
            x_norm,
            y_norm: 0.25,
        };
        if !session.handle_remote_input(moved).await? {
            return Err("the pointer did not move".into());
        }
        if let Ok(frame) = tokio::time::timeout(Duration::from_millis(100), frames.recv()).await {
            let frame = frame.ok_or("the capture stopped")?;
            size = (frame.width, frame.height);
            video.extend(frame.h264_au);
            captured += 1;
        }
    }
    println!("capture: {captured} frames of {}x{}", size.0, size.1);
    if let Some(path) = std::env::var_os("CAPTURE_FILE") {
        std::fs::write(path, video)?;
    }
    if captured == 0 {
        return Err("the capture gave no frames".into());
    }

    if wait_for_desktop {
        println!("desktop: stop sharing from the system menu");
        tokio::select! {
            () = portal.session_ended() => println!("desktop: ended the session"),
            pressed = tokio::signal::ctrl_c() => pressed?,
            () = tokio::time::sleep(Duration::from_secs(120)) => {
                return Err("the session did not end".into());
            }
        }
        return Ok(());
    }

    let button = |pressed| InputEvent::PointerButton {
        button: 0x110,
        pressed,
    };
    let scroll = InputEvent::PointerAxis { dx: 0.0, dy: 10.0 };
    for event in [middle, button(true), button(false), scroll, key(true)] {
        if !session.handle_remote_input(event).await? {
            return Err(format!("not accepted: {event:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The key stays down on purpose: the revoke must release it.
    println!("input: sent");
    Ok(())
}

fn key(pressed: bool) -> InputEvent {
    InputEvent::KeyboardKey {
        keycode: 30,
        pressed,
    }
}
