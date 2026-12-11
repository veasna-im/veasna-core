# Fuzzing

Milestone M1 is done when each target has run for an hour without a crash (ROADMAP.md).

```bash
cargo install cargo-fuzz          # needs nightly Rust
cargo +nightly fuzz run envelope_open -- -max_total_time=3600
cargo +nightly fuzz run card_parse    -- -max_total_time=3600
cargo +nightly fuzz run frame_decode  -- -max_total_time=3600
```

Add a crash input to `fuzz/artifacts/` only together with the fix and a unit test.
