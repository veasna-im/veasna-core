//! Reputation records the apps read: the score stamp (PROTOCOL §2.7.2) and the level names
//! (§2.7.1). Signing and the ledger are the relays' side.

use crate::identity::PublicKey;
use crate::util::{arr, u32_at, u64_at, verify_strict};
use crate::{Error, Result};

pub const SCORE_MAGIC: &[u8] = b"veasna-score-v1";

/// A verified score stamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreStamp {
    pub subject: PublicKey,
    pub score: u32,
    pub level: u8,
    pub badges: u32,
    pub witnesses: u32,
    /// The `@@username` without the `@@`; empty when the person has none yet.
    pub name: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub relay: PublicKey,
    pub raw: Vec<u8>,
}

/// The level of a score (§2.7.1).
pub fn level_of(score: u32) -> u8 {
    match score {
        0..=99 => 0,
        100..=299 => 1,
        300..=499 => 2,
        500..=999 => 3,
        _ => 4,
    }
}

/// A level's name in plain words.
pub fn level_name(level: u8) -> &'static str {
    match level {
        0 => "New",
        1 => "Trusted",
        2 => "Established",
        3 => "Respected",
        _ => "Honoured",
    }
}

impl ScoreStamp {
    /// Checks the magic, exact length, that the level fits the score, that a relay in `relays`
    /// signed it (the endpoint keys of the current signed relay list) and the strict signature.
    /// With `now_ms`, an expired stamp is refused too.
    pub fn verify(b: &[u8], relays: &[PublicKey], now_ms: Option<u64>) -> Result<Self> {
        let m = SCORE_MAGIC.len();
        // magic, subject, score, level, badges, witnesses, name len: the fixed head.
        let head = m + 32 + 4 + 1 + 4 + 4;
        if b.len() < head + 1 || &b[..m] != SCORE_MAGIC {
            return Err(if b.len() < head + 1 { Error::WrongLength } else { Error::WrongMagic });
        }
        let name_len = b[head] as usize;
        let name_at = head + 1;
        let after = name_at + name_len;
        if b.len() != after + 8 + 8 + 32 + 64 {
            return Err(Error::WrongLength);
        }
        let name = std::str::from_utf8(&b[name_at..after]).map_err(|_| Error::Malformed("name"))?.to_string();
        let relay: PublicKey = arr(b, after + 16);
        if !relays.contains(&relay) {
            return Err(Error::UntrustedSigner);
        }
        let sig_at = after + 48;
        verify_strict(&relay, &b[..sig_at], &arr(b, sig_at))?;
        let score = u32_at(b, m + 32);
        let level = b[m + 36];
        if level != level_of(score) {
            return Err(Error::Malformed("level"));
        }
        let expires_at_ms = u64_at(b, after + 8);
        if now_ms.is_some_and(|now| expires_at_ms < now) {
            return Err(Error::Expired);
        }
        Ok(Self {
            subject: arr(b, m),
            score,
            level,
            badges: u32_at(b, m + 37),
            witnesses: u32_at(b, m + 41),
            name,
            issued_at_ms: u64_at(b, after),
            expires_at_ms,
            relay,
            raw: b.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_follow_the_score() {
        assert_eq!((level_of(99), level_of(100), level_of(299), level_of(300)), (0, 1, 1, 2));
        assert_eq!((level_of(999), level_of(1000)), (3, 4));
        assert_eq!(level_name(4), "Honoured");
    }
}
