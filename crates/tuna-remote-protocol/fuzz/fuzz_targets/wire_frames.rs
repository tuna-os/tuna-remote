//! Feeds arbitrary bytes, as a peer could send them, to both wire decoders.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tuna_remote_protocol::wire::{decode_control_frame, decode_video_frame};

fuzz_target!(|data: &[u8]| {
    let _ = decode_control_frame(data);
    let _ = decode_video_frame(data);
});
