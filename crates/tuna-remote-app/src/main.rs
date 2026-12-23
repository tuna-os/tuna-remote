//! Remote Flatpak entrypoint (`org.tunaos.Remote`).
//!
//! Runs the daemon as an in-process multi-threaded Tokio runtime inside the
//! Flatpak sandbox so all desktop access goes through portals and exits cleanly
//! with the app.

#![forbid(unsafe_code)]

use std::path::PathBuf;

fn parse_smoke_dir() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--smoke-dir" {
            return args.next().map(PathBuf::from);
        }
    }
    None
}

fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let smoke_dir = parse_smoke_dir();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build Tokio daemon runtime");

    #[cfg(feature = "gtk-ui")]
    {
        let code = tuna_remote_app::gtk_ui::run_gtk_app(
            runtime.handle().clone(),
            smoke_dir,
            !tuna_remote_app::launch::demo_requested(std::env::args_os().skip(1)),
        );
        std::process::ExitCode::from(code as u8)
    }

    #[cfg(not(feature = "gtk-ui"))]
    {
        let _ = smoke_dir;
        let caps = runtime.block_on(tuna_remote_daemon::probe_desktop_capabilities());
        println!(
            "tuna-remote built without gtk-ui feature; desktop={:?} pointer={} keyboard={} touch={} clipboard={}",
            caps.flavor,
            caps.pointer_supported,
            caps.keyboard_supported,
            caps.touch_supported,
            caps.clipboard_supported
        );
        std::process::ExitCode::SUCCESS
    }
}
