//! Launch-mode selection: `--live` / `TUNA_REMOTE_LIVE=1` opt into the production
//! portal, rendezvous and on-disk audit wiring. The default stays mock/in-memory.

use std::ffi::OsString;

/// Environment variable that enables live mode when set to `1`.
pub const LIVE_ENV: &str = "TUNA_REMOTE_LIVE";

/// True when `args` (excluding argv[0]) contain `--live`, or `env_value` is `1`.
pub fn live_requested<I>(args: I, env_value: Option<&str>) -> bool
where
    I: IntoIterator<Item = OsString>,
{
    env_value == Some("1") || args.into_iter().any(|a| a == "--live")
}

/// Live mode from the process arguments and environment.
pub fn live_from_process() -> bool {
    live_requested(
        std::env::args_os().skip(1),
        std::env::var(LIVE_ENV).ok().as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn default_is_not_live() {
        assert!(!live_requested(args(&[]), None));
        assert!(!live_requested(args(&["--smoke-dir", "/tmp/x"]), None));
        assert!(!live_requested(args(&[]), Some("0")));
        assert!(!live_requested(args(&[]), Some("")));
    }

    #[test]
    fn flag_or_env_enables_live() {
        assert!(live_requested(args(&["--live"]), None));
        assert!(live_requested(args(&["--smoke-dir", "d", "--live"]), None));
        assert!(live_requested(args(&[]), Some("1")));
    }
}
