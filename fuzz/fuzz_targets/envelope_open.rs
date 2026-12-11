//! Any bytes, read as an envelope and opened, must fail cleanly (PROTOCOL §4.4).
#![no_main]
use libfuzzer_sys::fuzz_target;
use veasna_proto::envelope::Envelope;
use veasna_proto::identity::DeviceKeys;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(env) = Envelope::from_json(text) {
        let keys = DeviceKeys::from_secrets(&[2; 32], &[3; 32]);
        let _ = env.open(&keys, 1_767_225_600_000, &[]);
    }
});
