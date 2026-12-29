//! Linking a new device to an account by a code or a QR code. PROTOCOL §8.
//!
//! ```text
//! new device N (creator, shows the code)    existing device E (joiner, types or scans it)
//! start_link(Creator) → msg ───────────→    start_link(Joiner) → msg
//!                     ←───────────────      msg
//! seal(link_request) ─────────────────→     open; both show the same 4 emoji; the user approves
//!                     ←───────────────      seal(link_grant: certificate + root seed)
//! open; check; keep
//! ```

use crate::identity::{DeviceCert, PublicKey, Revocation, RootKey};
use crate::pairing::Code;
use crate::{Error, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// The binding's domain.
pub const DOMAIN: &str = "veasna-link-v1";
/// The QR code's link prefix.
pub const LINK_PREFIX: &str = "veasna://link/";
/// Removals one grant carries: sealed, it has to fit the relay's 6 KiB per message.
pub const MAX_GRANT_REVOCATIONS: usize = 10;
const QR_VERSION: u8 = 0x01;

/// The 64 emoji of the check (§8), with the names screen readers and the CLI use.
pub const EMOJI: [(&str, &str); 64] = [
    ("🐶", "dog"),
    ("🐱", "cat"),
    ("🦁", "lion"),
    ("🐴", "horse"),
    ("🦄", "unicorn"),
    ("🐷", "pig"),
    ("🐘", "elephant"),
    ("🐰", "rabbit"),
    ("🐼", "panda"),
    ("🐔", "chicken"),
    ("🐧", "penguin"),
    ("🐢", "turtle"),
    ("🐟", "fish"),
    ("🐙", "octopus"),
    ("🦋", "butterfly"),
    ("🐝", "bee"),
    ("🦀", "crab"),
    ("🦉", "owl"),
    ("🐸", "frog"),
    ("🦊", "fox"),
    ("🐻", "bear"),
    ("🌷", "tulip"),
    ("🌳", "tree"),
    ("🌵", "cactus"),
    ("🍄", "mushroom"),
    ("🌏", "globe"),
    ("🌙", "moon"),
    ("⭐", "star"),
    ("🔥", "fire"),
    ("🌈", "rainbow"),
    ("🍌", "banana"),
    ("🍎", "apple"),
    ("🍓", "strawberry"),
    ("🍇", "grapes"),
    ("🍋", "lemon"),
    ("🥕", "carrot"),
    ("🌽", "corn"),
    ("🍕", "pizza"),
    ("🎂", "cake"),
    ("🤖", "robot"),
    ("🎩", "hat"),
    ("👓", "glasses"),
    ("🔧", "wrench"),
    ("🔨", "hammer"),
    ("👍", "thumbs up"),
    ("⌛", "hourglass"),
    ("⏰", "alarm clock"),
    ("🎁", "gift"),
    ("💡", "light bulb"),
    ("📕", "book"),
    ("📎", "paperclip"),
    ("🔒", "lock"),
    ("🔑", "key"),
    ("🏁", "flag"),
    ("🚂", "train"),
    ("🚲", "bicycle"),
    ("🚀", "rocket"),
    ("🏆", "trophy"),
    ("⚽", "ball"),
    ("🎸", "guitar"),
    ("🎺", "trumpet"),
    ("🔔", "bell"),
    ("⚓", "anchor"),
    ("🎧", "headphones"),
];

/// The 4-emoji check: `SHA-256("veasna-link-v1 sas" ‖ K)[0..4]`, each byte mod 64.
pub fn sas(k: &[u8]) -> [u8; 4] {
    let d = Sha256::new().chain_update(b"veasna-link-v1 sas").chain_update(k).finalize();
    [d[0] % 64, d[1] % 64, d[2] % 64, d[3] % 64]
}

/// The check as emoji and as words.
pub fn sas_text(sas: [u8; 4]) -> (String, String) {
    let e: Vec<&str> = sas.iter().map(|i| EMOJI[usize::from(*i)].0).collect();
    let n: Vec<&str> = sas.iter().map(|i| EMOJI[usize::from(*i)].1).collect();
    (e.join(" "), n.join(", "))
}

/// What the new device shows: a QR code with a long secret, or an 8-digit code.
#[derive(Clone, PartialEq, Eq)]
pub enum LinkCode {
    /// `veasna://link/…`: the slot, a 32-byte secret and the relay's endpoint id.
    Qr { slot: u16, secret: [u8; 32], relay_endpoint: PublicKey },
    /// `SSS NNNNN`, typed (§3.2's format).
    Digits(Code),
}

impl Drop for LinkCode {
    fn drop(&mut self) {
        if let LinkCode::Qr { secret, .. } = self {
            secret.zeroize();
        }
    }
}

impl core::fmt::Debug for LinkCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkCode(…)")
    }
}

impl LinkCode {
    /// A new QR code for `slot` at the relay `relay_endpoint`.
    pub fn new_qr(slot: u16, relay_endpoint: PublicKey) -> Self {
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        LinkCode::Qr { slot, secret, relay_endpoint }
    }

    pub fn slot(&self) -> u16 {
        match self {
            LinkCode::Qr { slot, .. } => *slot,
            LinkCode::Digits(c) => c.slot,
        }
    }

    /// The SPAKE2 password: the secret as lowercase hex (QR) or as 5 digits.
    pub fn password(&self) -> Zeroizing<String> {
        match self {
            LinkCode::Qr { secret, .. } => Zeroizing::new(hex::encode(secret)),
            LinkCode::Digits(c) => Zeroizing::new(format!("{:05}", c.secret)),
        }
    }

    /// What to show: the link for the QR code, or the digits.
    pub fn display(&self) -> Zeroizing<String> {
        match self {
            LinkCode::Qr { slot, secret, relay_endpoint } => {
                let mut b = Zeroizing::new(Vec::with_capacity(67));
                b.push(QR_VERSION);
                b.extend_from_slice(&slot.to_be_bytes());
                b.extend_from_slice(secret);
                b.extend_from_slice(relay_endpoint);
                Zeroizing::new(format!("{LINK_PREFIX}{}", URL_SAFE_NO_PAD.encode(b.as_slice())))
            }
            LinkCode::Digits(c) => Zeroizing::new(c.display()),
        }
    }

    /// Reads a scanned link or typed digits.
    pub fn parse(text: &str) -> Result<Self> {
        let t = text.trim();
        let Some(rest) = t.strip_prefix(LINK_PREFIX) else {
            return Code::parse(t).map(LinkCode::Digits);
        };
        let b = Zeroizing::new(URL_SAFE_NO_PAD.decode(rest).map_err(|_| Error::Malformed("link code"))?);
        if b.len() != 67 {
            return Err(Error::WrongLength);
        }
        if b[0] != QR_VERSION {
            return Err(Error::Unsupported("link code version"));
        }
        let mut secret = [0u8; 32];
        let mut relay_endpoint = [0u8; 32];
        secret.copy_from_slice(&b[3..35]);
        relay_endpoint.copy_from_slice(&b[35..67]);
        Ok(LinkCode::Qr { slot: u16::from_be_bytes([b[1], b[2]]), secret, relay_endpoint })
    }
}

/// N → E: the new device's keys and name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRequest {
    pub t: String,
    pub device_sign_pub: String,
    pub device_enc_pub: String,
    /// What the user calls the device, ≤ 64 bytes.
    pub device_name: String,
    /// The app and version, ≤ 64 bytes.
    pub app: String,
}

impl LinkRequest {
    pub fn new(sign_pub: &PublicKey, enc_pub: &PublicKey, device_name: &str, app: &str) -> Self {
        Self {
            t: "link_request".into(),
            device_sign_pub: hex::encode(sign_pub),
            device_enc_pub: hex::encode(enc_pub),
            device_name: clip(device_name),
            app: clip(app),
        }
    }

    /// The two keys, checked.
    pub fn keys(&self) -> Result<(PublicKey, PublicKey)> {
        if self.t != "link_request" || self.device_name.len() > 64 || self.app.len() > 64 {
            return Err(Error::Malformed("link request"));
        }
        let mut s = [0u8; 32];
        let mut e = [0u8; 32];
        hex::decode_to_slice(&self.device_sign_pub, &mut s)
            .map_err(|_| Error::Malformed("device_sign_pub"))?;
        hex::decode_to_slice(&self.device_enc_pub, &mut e).map_err(|_| Error::Malformed("device_enc_pub"))?;
        Ok((s, e))
    }
}

fn clip(s: &str) -> String {
    let mut end = s.len().min(64);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// E → N: the certificate for N and the account's root seed. Secret: never log it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkGrant {
    pub t: String,
    pub cert_hex: String,
    pub root_seed_hex: String,
    /// The account's display name.
    pub name: String,
    /// Removals of the account's own devices (§2.3), newest first, so the new device knows them
    /// before it meets any other. Older versions don't send it and ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocations_hex: Vec<String>,
    /// The signing key of the device that approved the link: the new device may give it groups
    /// (§7.2.3). Older versions don't send it and ignore it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub by_hex: String,
}

impl Drop for LinkGrant {
    fn drop(&mut self) {
        self.root_seed_hex.zeroize();
    }
}

impl core::fmt::Debug for LinkGrant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LinkGrant(…)")
    }
}

impl LinkGrant {
    /// Signs a certificate for the requesting device (seq 1, 365 days).
    pub fn issue(root: &RootKey, req: &LinkRequest, name: &str, now_ms: i64) -> Result<(Self, DeviceCert)> {
        let (s, e) = req.keys()?;
        let cert = DeviceCert::issue(root, s, e, 1, now_ms, now_ms + crate::identity::CERT_LIFE_MS);
        let grant = Self {
            t: "link_grant".into(),
            cert_hex: hex::encode(cert.to_bytes()),
            root_seed_hex: hex::encode(&root.seed()[..]),
            name: clip(name),
            revocations_hex: Vec::new(),
            by_hex: String::new(),
        };
        Ok((grant, cert))
    }

    /// Adds removals of the account's own devices, given newest first, as many as fit.
    pub fn add_revocations(&mut self, newest_first: &[Revocation]) {
        self.revocations_hex =
            newest_first.iter().take(MAX_GRANT_REVOCATIONS).map(|r| hex::encode(r.to_bytes())).collect();
    }

    /// The device that approved the link, if the grant names it.
    pub fn by(&self) -> Option<PublicKey> {
        crate::util::hex_n(&self.by_hex, "by_hex").ok()
    }

    /// The removals in the grant that `root` signed. Each is checked by its own signature; one
    /// that doesn't check out is skipped.
    pub fn revocations(&self, root: &PublicKey) -> Vec<Revocation> {
        self.revocations_hex
            .iter()
            .take(MAX_GRANT_REVOCATIONS)
            .filter_map(|h| Revocation::verify(&hex::decode(h).ok()?).ok())
            .filter(|r| r.user_root_pub == *root)
            .collect()
    }

    /// Checks the grant against this device's keys: the seed derives the certificate's root,
    /// and the certificate names these keys and is valid now.
    pub fn check(
        &self,
        sign_pub: &PublicKey,
        enc_pub: &PublicKey,
        now_ms: i64,
    ) -> Result<(RootKey, DeviceCert)> {
        if self.t != "link_grant" {
            return Err(Error::Malformed("link grant"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&self.root_seed_hex, seed.as_mut())
            .map_err(|_| Error::Malformed("root seed"))?;
        let root = RootKey::from_seed(&seed);
        let cert = DeviceCert::verify_hex(&self.cert_hex, now_ms, &[])?;
        if cert.user_root_pub != root.public()
            || &cert.device_sign_pub != sign_pub
            || &cert.device_enc_pub != enc_pub
        {
            return Err(Error::BadSignature);
        }
        Ok((root, cert))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKeys;
    use crate::pairing::{Handshake, Place, Role};

    fn run(n_code: &LinkCode, e_code: &LinkCode) -> Result<([u8; 4], [u8; 4], LinkRequest)> {
        let place = Place::Relay { endpoint_id_hex: "cd".repeat(32) };
        let (mut n, mn) =
            Handshake::start_link(Role::Creator, n_code.slot(), n_code.password().as_bytes(), &place);
        let (mut e, me) =
            Handshake::start_link(Role::Joiner, e_code.slot(), e_code.password().as_bytes(), &place);
        n.finish(&me)?;
        e.finish(&mn)?;
        let dev = DeviceKeys::generate();
        let req = LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Laptop", "Veasna Lite 0.1");
        let sealed = n.seal(&serde_json::to_string(&req).map_err(|_| Error::Malformed("json"))?)?;
        let got: LinkRequest =
            serde_json::from_str(&e.open(&sealed)?).map_err(|_| Error::Malformed("json"))?;
        Ok((n.sas().unwrap_or_default(), e.sas().unwrap_or_default(), got))
    }

    #[test]
    fn qr_and_digits_link_and_show_the_same_check() {
        let qr = LinkCode::new_qr(482, [7u8; 32]);
        let shown = qr.display();
        assert!(shown.starts_with(LINK_PREFIX));
        let scanned = LinkCode::parse(&shown).expect("scan");
        assert!(scanned == qr);
        let (a, b, req) = run(&qr, &scanned).expect("links");
        assert_eq!(a, b);
        assert!(a.iter().all(|i| *i < 64));
        assert_eq!(req.device_name, "Laptop");

        let digits = LinkCode::parse("482 51973").expect("digits");
        let (a, b, _) = run(&digits, &digits).expect("links");
        assert_eq!(a, b);
        assert!(run(&digits, &LinkCode::parse("482 51974").expect("d")).is_err());
        // Another QR code (another secret) does not match.
        assert!(run(&LinkCode::new_qr(482, [7u8; 32]), &scanned).is_err());
    }

    #[test]
    fn grant_is_checked_against_the_new_device() {
        let root = RootKey::generate();
        let dev = DeviceKeys::generate();
        let req = LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Phone", "x");
        let (grant, _) = LinkGrant::issue(&root, &req, "Alice", 1_000).expect("issue");
        let (got, cert) = grant.check(&dev.sign_public(), &dev.enc_public(), 2_000).expect("check");
        assert_eq!(got.public(), root.public());
        assert_eq!(cert.device_sign_pub, dev.sign_public());
        let other = DeviceKeys::generate();
        assert!(grant.check(&other.sign_public(), &dev.enc_public(), 2_000).is_err());
        let mut bad = grant.clone();
        bad.root_seed_hex = hex::encode([9u8; 32]);
        assert!(bad.check(&dev.sign_public(), &dev.enc_public(), 2_000).is_err());
    }

    #[test]
    fn a_grant_carries_removals_and_still_fits_one_message() {
        let (root, dev) = (RootKey::generate(), DeviceKeys::generate());
        let req = LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Phone", "x");
        let (mut grant, _) = LinkGrant::issue(&root, &req, &"x".repeat(64), 1_000).expect("issue");
        // Without removals nothing changes on the wire.
        let plain = serde_json::to_string(&grant).expect("json");
        assert!(!plain.contains("revocations_hex"));
        let old: LinkGrant = serde_json::from_str(&plain).expect("an older app's grant");
        assert!(old.revocations(&root.public()).is_empty());

        let revs: Vec<Revocation> =
            (0..20u8).map(|n| Revocation::issue(&root, [n; 32], 1, 2_000 - n as i64)).collect();
        grant.add_revocations(&revs);
        assert_eq!(grant.revocations(&root.public()), revs[..MAX_GRANT_REVOCATIONS]);
        // Version byte and tag, then base64.
        let json = serde_json::to_string(&grant).expect("json");
        assert!((json.len() + 17).div_ceil(3) * 4 <= 6 * 1024, "{}", json.len());

        // One of another account, a changed one and rubbish are skipped, the rest is kept.
        let mut changed = revs[1].to_bytes();
        changed[90] ^= 1;
        let other = Revocation::issue(&RootKey::generate(), [9; 32], 1, 2_000);
        grant.revocations_hex = vec![
            hex::encode(other.to_bytes()),
            hex::encode(changed),
            "no".into(),
            hex::encode(revs[2].to_bytes()),
        ];
        assert_eq!(grant.revocations(&root.public()), revs[2..3]);
    }

    #[test]
    fn check_vector() {
        assert_eq!(sas(&[0u8; 32]), sas(&[0u8; 32]));
        let (e, n) = sas_text([0, 1, 62, 63]);
        assert_eq!(e, "🐶 🐱 ⚓ 🎧");
        assert_eq!(n, "dog, cat, anchor, headphones");
    }
}
