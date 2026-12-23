//! Support code for `tuna-remote-bootstrap`: the key file and the command line.
//!
//! A bootstrap node is the fixed address where a helper and a sharer find each other.
//! It is not an iroh relay: sessions use iroh's public relays
//! (`tuna_remote_protocol::DEFAULT_PUBLIC_RELAYS`), and a Tuna-hosted relay is still
//! deferred. See `docs/bootstrap-node.md` and `docs/security-model.md`.

#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Error)]
pub enum KeyError {
    #[error("cannot read or create key file {0}: {1}")]
    Io(PathBuf, std::io::Error),

    #[error("key file {0} is not a regular file")]
    NotAFile(PathBuf),

    #[error(
        "key file {0} can be read or changed by other users (mode {1:04o}); run: chmod 600 {0}"
    )]
    TooOpen(PathBuf, u32),

    #[error("key file {0} does not hold a key (64 hexadecimal characters); it was left unchanged")]
    Malformed(PathBuf),
}

/// Load the node key, creating it with mode 0600 if the file does not exist.
///
/// An existing file is never changed: whoever holds the key is the node, and losing it
/// breaks every client that was given the node id.
pub fn load_or_create_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let io = |e| KeyError::Io(path.to_owned(), e);
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut file) => {
            let mut key = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(key.as_mut());
            let mut text = hex::encode(key.as_ref());
            text.push('\n');
            let written = file
                .write_all(text.as_bytes())
                .and_then(|()| file.sync_all());
            text.zeroize();
            if let Err(e) = written {
                let _ = std::fs::remove_file(path);
                return Err(io(e));
            }
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = OpenOptions::new().read(true).open(path).map_err(io)?;
            // Checked on the open file, so it cannot be swapped in between.
            let meta = file.metadata().map_err(io)?;
            if !meta.is_file() {
                return Err(KeyError::NotAFile(path.to_owned()));
            }
            let mode = meta.mode() & 0o7777;
            if mode & 0o077 != 0 {
                return Err(KeyError::TooOpen(path.to_owned(), mode));
            }
            let mut text = Zeroizing::new(String::new());
            // One byte more than a key and its newline, so a longer file is noticed.
            file.take(66)
                .read_to_string(&mut text)
                .map_err(|_| KeyError::Malformed(path.to_owned()))?;
            let mut key = Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(text.trim_end(), key.as_mut())
                .map_err(|_| KeyError::Malformed(path.to_owned()))?;
            Ok(key)
        }
        Err(e) => Err(io(e)),
    }
}

pub const USAGE: &str = "\
Usage: tuna-remote-bootstrap --key-file <path> --port <udp port> [--relay <url>]...

  --key-file  the node's private key; created with mode 0600 if it does not exist
  --port      fixed UDP port; it must be reachable from the internet, unless clients
              are given the node's relay instead of its address
  --relay     iroh relay to use instead of the public ones; may be repeated";

#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub key_file: PathBuf,
    pub port: u16,
    /// Empty means the public relays.
    pub relays: Vec<String>,
}

/// The settings that clients can use to reach the node `id`, one per line.
///
/// With several relays the node picks its home relay itself, so only a single relay is an
/// address that clients can rely on.
pub fn client_lines(env: &str, id: &str, port: u16, relays: &[String]) -> Vec<String> {
    let mut lines = vec![format!("clients: {env}={id}@<public ip>:{port}")];
    if let [relay] = relays {
        lines.push(format!("clients, through the relay: {env}={id}@{relay}"));
    }
    lines
}

/// Parse the arguments after the program name.
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let (mut key_file, mut port, mut relays) = (None, None, Vec::new());
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--key-file" => key_file = Some(PathBuf::from(value()?)),
            "--port" => {
                port = match value()?.parse::<u16>() {
                    Ok(p) if p != 0 => Some(p),
                    _ => return Err("--port must be a number from 1 to 65535".into()),
                }
            }
            "--relay" => relays.push(value()?),
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    Ok(Options {
        key_file: key_file.ok_or("--key-file is required")?,
        port: port.ok_or("--port is required")?,
        relays,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A fresh private directory, removed on drop.
    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!("tuna-boot-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir(&d).unwrap();
            Self(d)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn key_is_created_private_and_reloads_to_the_same_value() {
        let dir = Dir::new("create");
        let path = dir.0.join("key");
        let first = load_or_create_key(&path).unwrap();
        assert_ne!(*first, [0u8; 32]);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        assert_eq!(*load_or_create_key(&path).unwrap(), *first);
        // A stricter mode is fine.
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o400)).unwrap();
        assert_eq!(*load_or_create_key(&path).unwrap(), *first);
    }

    #[test]
    fn a_key_others_can_read_is_refused() {
        let dir = Dir::new("mode");
        let path = dir.0.join("key");
        load_or_create_key(&path).unwrap();
        for mode in [0o640, 0o604, 0o620, 0o644, 0o666, 0o610] {
            std::fs::set_permissions(&path, PermissionsExt::from_mode(mode)).unwrap();
            assert!(
                matches!(load_or_create_key(&path), Err(KeyError::TooOpen(_, m)) if m == mode),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn a_malformed_key_is_refused_and_left_alone() {
        let dir = Dir::new("bad");
        let path = dir.0.join("key");
        for bad in ["", "abcd", &"zz".repeat(32), &"ab".repeat(33)] {
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, bad).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
            assert!(matches!(
                load_or_create_key(&path),
                Err(KeyError::Malformed(_))
            ));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
        }
        assert!(matches!(
            load_or_create_key(&dir.0.join("missing-dir/key")),
            Err(KeyError::Io(..))
        ));
        assert!(load_or_create_key(&dir.0).is_err());
    }

    #[test]
    fn the_relay_form_is_printed_only_for_a_single_relay() {
        let relays = ["https://a".to_string(), "https://b".to_string()];
        let direct = "clients: E=id@<public ip>:4433";
        assert_eq!(client_lines("E", "id", 4433, &[]), [direct]);
        assert_eq!(client_lines("E", "id", 4433, &relays), [direct]);
        assert_eq!(
            client_lines("E", "id", 4433, &relays[..1]),
            [direct, "clients, through the relay: E=id@https://a"]
        );
    }

    fn parse(args: &[&str]) -> Result<Options, String> {
        parse_args(args.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn arguments() {
        let o = parse(&["--key-file", "k", "--port", "4433"]).unwrap();
        assert_eq!((o.port, o.relays.len()), (4433, 0));
        let o = parse(&[
            "--relay",
            "https://a",
            "--relay",
            "https://b",
            "--key-file",
            "k",
            "--port",
            "1",
        ])
        .unwrap();
        assert_eq!(o.relays, ["https://a", "https://b"]);
        for bad in [
            &["--port", "1"][..],
            &["--key-file", "k"],
            &["--key-file", "k", "--port", "0"],
            &["--key-file", "k", "--port", "70000"],
            &["--key-file", "k", "--port"],
            &["--nope"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
