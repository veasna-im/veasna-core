//! Any bytes, read as a contact card or link, must fail cleanly (PROTOCOL §3.1).
#![no_main]
use libfuzzer_sys::fuzz_target;
use veasna_proto::card;

fuzz_target!(|data: &[u8]| {
    let _ = card::parse(data, 1_767_225_600_000);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = card::parse_link(s, 1_767_225_600_000);
    }
});
