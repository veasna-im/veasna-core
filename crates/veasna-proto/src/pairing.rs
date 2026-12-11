//! The 8-digit pairing code: a SPAKE2 handshake that swaps contact cards. PROTOCOL §3.2.
//!
//! ```text
//! creator (shows the code)                 joiner (types it)
//! start(Creator) → msg ─────────────────→  start(Joiner) → msg
//!                 ←─────────────────────  msg
//! finish(their msg), seal(my card link) →  finish, seal
//! open(their sealed card)                  open
//! ```
//! A wrong secret makes `open` fail. The meeting point (a relay slot or the LAN) carries the
//! messages; it never sees the secret.

use crate::{Error, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

const DOMAIN: &str = "ImCloud-Pair-v1";
const MSG_VERSION: u8 = 0x01;
/// How long a code lives, in milliseconds.
pub const CODE_TTL_MS: i64 = 180_000;
/// Slots 990–999 meet on the local network.
pub const LAN_SLOTS: core::ops::RangeInclusive<u16> = 990..=999;

/// A pairing code `SSS NNNNN`: a meeting-point slot and a 5-digit secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Code {
    pub slot: u16,
    pub secret: u32,
}

impl Code {
    /// A new code for `slot` with a random secret.
    pub fn new(slot: u16) -> Self {
        Self { slot: slot % 1000, secret: OsRng.next_u32() % 100_000 }
    }

    /// Reads `SSS NNNNN` (spaces and dashes are ignored).
    pub fn parse(text: &str) -> Result<Self> {
        let d: String = text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
        if d.len() != 8 || !d.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Malformed("pairing code must be 8 digits"));
        }
        let slot = d[..3].parse().map_err(|_| Error::Malformed("slot"))?;
        let secret = d[3..].parse().map_err(|_| Error::Malformed("secret"))?;
        Ok(Self { slot, secret })
    }

    /// The code as people read it: `123 45678`.
    pub fn display(&self) -> String {
        format!("{:03} {:05}", self.slot, self.secret)
    }

    /// True when the slot means "meet on the local network".
    pub fn is_lan(&self) -> bool {
        LAN_SLOTS.contains(&self.slot)
    }
}

/// Where the two devices meet: its name in the binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// A relay with the `rendezvous` feature, named by its endpoint id (hex).
    Relay { endpoint_id_hex: String },
    /// The local network.
    Lan,
}

impl Place {
    /// `relay:<endpoint id hex>` or `lan`.
    pub fn binding(&self) -> String {
        match self {
            Place::Relay { endpoint_id_hex } => format!("relay:{}", endpoint_id_hex.to_ascii_lowercase()),
            Place::Lan => "lan".into(),
        }
    }
}

/// Which side of the handshake this device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Showed the code.
    Creator,
    /// Typed it.
    Joiner,
}

impl Role {
    fn label(self) -> &'static str {
        match self {
            Role::Creator => "creator",
            Role::Joiner => "joiner",
        }
    }
    fn other(self) -> Self {
        match self {
            Role::Creator => Role::Joiner,
            Role::Joiner => Role::Creator,
        }
    }
}

/// A 32-byte card key.
type CardKey = Zeroizing<[u8; 32]>;

/// One side of a running handshake.
pub struct Handshake {
    role: Role,
    binding: String,
    /// The HKDF info for a role's key: `<prefix><role>`.
    info_prefix: &'static str,
    /// §8 only: the 4-emoji check, once finished.
    sas: Option<[u8; 4]>,
    spake: Option<Spake2<Ed25519Group>>,
    /// `(own key, their key)` once finished.
    keys: Option<(CardKey, CardKey)>,
}

fn decode_msg(s: &str) -> Result<Vec<u8>> {
    let b = STANDARD.decode(s.trim()).map_err(|_| Error::Malformed("pairing message"))?;
    match b.split_first() {
        Some((&MSG_VERSION, rest)) => Ok(rest.to_vec()),
        Some(_) => Err(Error::Unsupported("pairing message version")),
        None => Err(Error::WrongLength),
    }
}

fn encode_msg(body: &[u8]) -> String {
    let mut b = Vec::with_capacity(1 + body.len());
    b.push(MSG_VERSION);
    b.extend_from_slice(body);
    STANDARD.encode(b)
}

impl Handshake {
    /// Starts the handshake: returns the state and the first message (base64) to send.
    pub fn start(role: Role, code: &Code, place: &Place) -> (Self, String) {
        let binding = format!("{DOMAIN}|{}|{:03}", place.binding(), code.slot);
        let pw = Zeroizing::new(format!("{:05}", code.secret));
        Self::start_raw(role, binding, pw.as_bytes(), "ImCloud-Pair-v1 card ")
    }

    /// Starts the §8 link handshake (`veasna-link-v1`) with the code's password.
    pub fn start_link(role: Role, slot: u16, password: &[u8], place: &Place) -> (Self, String) {
        let binding = format!("{}|{}|{slot:03}", crate::link::DOMAIN, place.binding());
        Self::start_raw(role, binding, password, "veasna-link-v1 ")
    }

    fn start_raw(role: Role, binding: String, password: &[u8], info_prefix: &'static str) -> (Self, String) {
        let id_a = format!("{binding}|creator");
        let id_b = format!("{binding}|joiner");
        let pw = Password::new(password);
        let (spake, msg) = match role {
            Role::Creator => Spake2::<Ed25519Group>::start_a(
                &pw,
                &Identity::new(id_a.as_bytes()),
                &Identity::new(id_b.as_bytes()),
            ),
            Role::Joiner => Spake2::<Ed25519Group>::start_b(
                &pw,
                &Identity::new(id_a.as_bytes()),
                &Identity::new(id_b.as_bytes()),
            ),
        };
        (Self { role, binding, info_prefix, sas: None, spake: Some(spake), keys: None }, encode_msg(&msg))
    }

    /// §8: the 4 emoji indexes (0–63) both devices show, once finished.
    pub fn sas(&self) -> Option<[u8; 4]> {
        self.sas
    }

    /// Takes the other side's first message and derives both card keys.
    pub fn finish(&mut self, theirs: &str) -> Result<()> {
        let spake = self.spake.take().ok_or(Error::Malformed("handshake already finished"))?;
        let k = Zeroizing::new(spake.finish(&decode_msg(theirs)?).map_err(|_| Error::DecryptFailed)?);
        let hk = Hkdf::<Sha256>::new(Some(self.binding.as_bytes()), &k);
        let derive = |r: Role| {
            let mut out = Zeroizing::new([0u8; 32]);
            let info = format!("{}{}", self.info_prefix, r.label());
            let _ = hk.expand(info.as_bytes(), out.as_mut());
            out
        };
        if self.info_prefix.starts_with("veasna-link") {
            self.sas = Some(crate::link::sas(&k));
        }
        self.keys = Some((derive(self.role), derive(self.role.other())));
        Ok(())
    }

    /// Seals this device's card link for the other side (second message, base64).
    pub fn seal(&self, card_link: &str) -> Result<String> {
        let (own, _) = self.keys.as_ref().ok_or(Error::Malformed("handshake not finished"))?;
        let ct = ChaCha20Poly1305::new(Key::from_slice(own.as_ref()))
            .encrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload { msg: card_link.as_bytes(), aad: self.binding.as_bytes() },
            )
            .map_err(|_| Error::DecryptFailed)?;
        Ok(encode_msg(&ct))
    }

    /// Opens the other side's sealed card link. Fails when the secret was wrong.
    pub fn open(&self, sealed: &str) -> Result<String> {
        let (_, theirs) = self.keys.as_ref().ok_or(Error::Malformed("handshake not finished"))?;
        let pt = ChaCha20Poly1305::new(Key::from_slice(theirs.as_ref()))
            .decrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload { msg: &decode_msg(sealed)?, aad: self.binding.as_bytes() },
            )
            .map_err(|_| Error::DecryptFailed)?;
        String::from_utf8(pt).map_err(|_| Error::Malformed("card link"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(
        creator_code: Code,
        joiner_code: Code,
        place_a: &Place,
        place_b: &Place,
    ) -> Result<(String, String)> {
        let (mut a, ma) = Handshake::start(Role::Creator, &creator_code, place_a);
        let (mut b, mb) = Handshake::start(Role::Joiner, &joiner_code, place_b);
        a.finish(&mb)?;
        b.finish(&ma)?;
        let (ca, cb) = (a.seal("veasna://contact/AAAA")?, b.seal("veasna://contact/BBBB")?);
        Ok((b.open(&ca)?, a.open(&cb)?))
    }

    #[test]
    fn same_code_swaps_cards() {
        let code = Code::parse("991 04217").expect("code");
        assert!(code.is_lan());
        assert_eq!(code.display(), "991 04217");
        let got = run(code, code, &Place::Lan, &Place::Lan).expect("pairs");
        assert_eq!(got, ("veasna://contact/AAAA".into(), "veasna://contact/BBBB".into()));
    }

    #[test]
    fn wrong_secret_or_place_fails() {
        let code = Code { slot: 120, secret: 12_345 };
        let relay = Place::Relay { endpoint_id_hex: "AB".repeat(32) };
        assert!(run(code, code, &relay, &relay).is_ok());
        assert!(run(code, Code { secret: 12_346, ..code }, &relay, &relay).is_err());
        assert!(run(code, code, &relay, &Place::Lan).is_err());
        assert!(Code::parse("12 345").is_err());
    }
}
