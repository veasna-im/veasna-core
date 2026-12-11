//! Any byte stream, decoded as frames, must fail cleanly and never over-allocate (§6.2).
#![no_main]
use libfuzzer_sys::fuzz_target;
use veasna_proto::frames;

fuzz_target!(|data: &[u8]| {
    let mut at = 0;
    while let Ok(Some((_, used))) = frames::decode(&data[at..]) {
        at += used;
    }
});
