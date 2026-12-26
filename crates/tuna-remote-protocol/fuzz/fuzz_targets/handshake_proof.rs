//! Feeds arbitrary bytes to the decoder of the frame a peer sends before it is authenticated.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tuna_remote_protocol::wire::decode_handshake_frame;

fuzz_target!(|data: &[u8]| {
    let _ = decode_handshake_frame(data);
});
