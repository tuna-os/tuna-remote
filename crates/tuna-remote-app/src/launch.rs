//! Launch-mode selection. The app reaches other computers unless `--demo` asks for the
//! simulated desktop, the in-memory rendezvous and the in-memory session logs.

use std::ffi::OsString;

/// True when `args` (excluding argv[0]) contain `--demo`.
pub fn demo_requested<I>(args: I) -> bool
where
    I: IntoIterator<Item = OsString>,
{
    args.into_iter().any(|a| a == "--demo")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_the_flag_starts_the_demo() {
        assert!(!demo_requested(args(&[])));
        assert!(!demo_requested(args(&["--live"])));
        assert!(demo_requested(args(&["--demo"])));
    }
}
