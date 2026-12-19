//! Static audit: the daemon runs inside the Flatpak sandbox, so every desktop
//! access must go through portals (ashpd/reis). No uinput, system bus, or
//! direct PipeWire connection.

use std::fs;
use std::path::Path;

fn sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read_to_string(&p).unwrap(),
            )
        })
        .collect()
}

#[test]
fn no_direct_host_access_outside_portal_path() {
    // Strip comments so documentation may mention what is forbidden.
    let forbidden = [
        "uinput",
        "evdev",
        "/dev/",
        "Connection::system",
        "system_bus",
        "pipewire::",
        "pipewire_sys",
        "libspa",
    ];
    for (name, src) in sources() {
        for (n, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap();
            for pat in forbidden {
                assert!(
                    !code.contains(pat),
                    "{name}:{} uses forbidden direct host access `{pat}`",
                    n + 1
                );
            }
        }
    }
}

#[test]
fn zbus_is_only_used_on_the_session_bus_for_portal_names() {
    for (name, src) in sources() {
        for (n, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap();
            if code.contains("zbus::Connection::") {
                assert!(
                    code.contains("zbus::Connection::session"),
                    "{name}:{} zbus connection other than the session bus",
                    n + 1
                );
            }
        }
    }
    // Any bus name used must be a portal name (or a standard DBus interface).
    for (name, src) in sources() {
        for line in src.lines() {
            if let Some(i) = line.find("\"org.freedesktop.") {
                let rest = &line[i + 1..];
                let lit = rest.split('"').next().unwrap();
                assert!(
                    lit.starts_with("org.freedesktop.portal.")
                        || lit.starts_with("org.freedesktop.DBus."),
                    "{name}: non-portal D-Bus name `{lit}`"
                );
            }
        }
    }
}

#[test]
fn pipewire_capture_uses_portal_provided_fd() {
    for (name, src) in sources() {
        for line in src.lines() {
            if line.contains("pipewiresrc") && line.contains('"') {
                assert!(
                    line.contains("fd="),
                    "{name}: pipewiresrc must connect through the portal fd"
                );
            }
        }
    }
}

#[test]
fn manifest_has_no_direct_pipewire_or_uinput_crates() {
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    for dep in ["pipewire", "evdev", "uinput", "input-linux"] {
        assert!(
            !manifest.lines().any(|l| l.trim_start().starts_with(dep)),
            "daemon depends on `{dep}` directly"
        );
    }
}
