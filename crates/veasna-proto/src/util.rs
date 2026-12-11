//! Small helpers shared by the modules. Internal: no PROTOCOL section.

use crate::{Error, Result};
use ed25519_dalek::{Signature, VerifyingKey};

/// Reads a fixed-size array at `at`.
pub(crate) fn arr<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&b[at..at + N]);
    out
}

pub(crate) fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(arr(b, at))
}

pub(crate) fn i64_at(b: &[u8], at: usize) -> i64 {
    i64::from_be_bytes(arr(b, at))
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(arr(b, at))
}

/// Strict Ed25519 verification (RFC 8032 cofactorless, canonical encodings, no weak keys).
pub(crate) fn verify_strict(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<()> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| Error::BadSignature)?;
    key.verify_strict(msg, &Signature::from_bytes(sig)).map_err(|_| Error::BadSignature)
}

/// Decodes lowercase or uppercase hex into exactly `N` bytes.
pub(crate) fn hex_n<const N: usize>(s: &str, what: &'static str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| Error::Malformed(what))?;
    Ok(out)
}
