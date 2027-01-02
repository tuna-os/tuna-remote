//! Feeds arbitrary input to the parser for configured bootstrap peers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tuna_remote_protocol::p2panda_boundary::live::parse_bootstrap_list;

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);
    let _ = parse_bootstrap_list(&input);
});
