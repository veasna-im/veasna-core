//! LAN beacon. PROTOCOL §6.3.

use crate::identity::{DAY_MS, PublicKey};
use crate::sha256;

/// Multicast group and port of the beacon.
pub const BEACON_ADDR: ([u8; 4], u16) = ([239, 255, 73, 77], 49737);
/// How often a device sends its beacon, in milliseconds.
pub const BEACON_EVERY_MS: u64 = 20_000;
/// Magic of a beacon packet.
pub const BEACON_MAGIC: &[u8; 4] = b"ICP1";

/// The UTC day number of a time.
pub fn utc_day(now_ms: i64) -> i64 {
    now_ms.div_euclid(DAY_MS)
}

/// The 16-byte tag of a device for one UTC day. Only someone who knows the key recognises it.
pub fn tag(device_sign_pub: &PublicKey, day: i64) -> [u8; 16] {
    let h = sha256(&[b"ImCloud-P2PBeacon-v1\0", device_sign_pub, &day.to_be_bytes()]);
    let mut t = [0u8; 16];
    t.copy_from_slice(&h[..16]);
    t
}

/// Builds the 22-byte beacon packet.
pub fn packet(device_sign_pub: &PublicKey, now_ms: i64, quic_port: u16) -> [u8; 22] {
    let mut p = [0u8; 22];
    p[..4].copy_from_slice(BEACON_MAGIC);
    p[4..20].copy_from_slice(&tag(device_sign_pub, utc_day(now_ms)));
    p[20..].copy_from_slice(&quic_port.to_be_bytes());
    p
}

/// Reads a beacon packet: `(tag, quic_port)`, or `None` if it isn't one.
pub fn parse(p: &[u8]) -> Option<([u8; 16], u16)> {
    if p.len() != 22 || &p[..4] != BEACON_MAGIC {
        return None;
    }
    let mut t = [0u8; 16];
    t.copy_from_slice(&p[4..20]);
    Some((t, u16::from_be_bytes([p[20], p[21]])))
}

/// True when `tag` belongs to the device, allowing one day of clock skew either way.
pub fn matches(tag_seen: &[u8; 16], device_sign_pub: &PublicKey, now_ms: i64) -> bool {
    let d = utc_day(now_ms);
    (d - 1..=d + 1).any(|day| &tag(device_sign_pub, day) == tag_seen)
}
