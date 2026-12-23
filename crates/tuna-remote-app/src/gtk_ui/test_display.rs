//! A private Xvfb for each test that needs a display.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use super::*;

/// Set in the child process only: the number of the private X display.
const DISPLAY_VAR: &str = "TUNA_GTK_TEST_DISPLAY";

struct Xvfb(Child);

impl Drop for Xvfb {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run `check` with the number of a new X display.
///
/// GTK reads its display from the environment and stays on one thread, so `check` runs in a
/// child process, which is this test (`test_name`, its full path) started once more.
pub(super) fn run_with_display(test_name: &str, check: impl FnOnce(&str)) {
    if let Ok(display) = std::env::var(DISPLAY_VAR) {
        return check(&display);
    }

    let mut xvfb = match Command::new("Xvfb")
        .args(["-displayfd", "1", "-screen", "0", "800x800x24"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => Xvfb(child),
        // Never skip silently in CI, where this is the only check of the wiring.
        Err(e) if std::env::var_os("CI").is_none() => {
            eprintln!("skipped: cannot start Xvfb: {e}");
            return;
        }
        Err(e) => panic!("cannot start Xvfb: {e}"),
    };
    let mut display = String::new();
    BufReader::new(xvfb.0.stdout.take().unwrap())
        .read_line(&mut display)
        .unwrap();
    let display = display.trim();
    assert!(!display.is_empty(), "Xvfb exited without a display");

    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .env(DISPLAY_VAR, display)
        .env("DISPLAY", format!(":{display}"))
        .env("GDK_BACKEND", "x11")
        .env("GSK_RENDERER", "cairo")
        .env("GTK_A11Y", "none")
        .env("GSETTINGS_BACKEND", "memory")
        .env_remove("XAUTHORITY")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

pub(super) fn wait_until(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        pump_gtk_events(20);
    }
}
