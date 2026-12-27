//! Identity: keys, device certificates, revocations, derived ids and the 24-word phrase.
//!
//! PROTOCOL §2.1 (keys), §2.2 (device certificate), §2.3 (revocation), §2.5 (derived values).

use crate::util::{arr, i64_at, u64_at, verify_strict};
use crate::{Error, Result, sha256};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

/// A 32-byte Ed25519 or X25519 public key.
pub type PublicKey = [u8; 32];

/// Milliseconds in a day.
pub const DAY_MS: i64 = 86_400_000;

/// How long a new device certificate is valid (PROTOCOL §2.2).
pub const CERT_LIFE_MS: i64 = 365 * DAY_MS;

// ---------------------------------------------------------------------------------------------
// §2.1 Keys

/// The account's root key. It signs device certificates and revocations, nothing else.
/// PROTOCOL §2.1.
pub struct RootKey(SigningKey);

impl RootKey {
    /// Makes a new random root key.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    /// Rebuilds the root key from its 32-byte seed (the BIP-39 entropy).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// The 32-byte seed. Keep it encrypted at rest and never log it.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// The root public key: who this account is.
    pub fn public(&self) -> PublicKey {
        self.0.verifying_key().to_bytes()
    }

    /// The seed as a 24-word BIP-39 English phrase (PROTOCOL §2.1).
    /// The account-sync key (§7.1): an X25519 key every device of the account can derive from
    /// the root seed, so a device restored from the 24 words can open own-device notes sealed
    /// before it existed. Returned as device keys whose encryption half is that key (the signing
    /// half is derived too, and never used to sign).
    pub fn account_sync_keys(&self) -> DeviceKeys {
        let seed = self.seed();
        let mut enc = Zeroizing::new([0u8; 32]);
        let _ = hkdf::Hkdf::<sha2::Sha256>::new(None, seed.as_ref())
            .expand(b"ImCloud-AccountSync-X25519-v1\0", enc.as_mut());
        let unused_sign = Zeroizing::new(sha256(&[b"veasna-account-sync-unused-sign\0", enc.as_ref()]));
        DeviceKeys::from_secrets(&unused_sign, &enc)
    }

    pub fn phrase(&self) -> Zeroizing<String> {
        seed_to_phrase(&self.seed())
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

/// One device's own keys: a signing key (also its iroh endpoint key, §6.1) and an X25519
/// encryption key (§4.3). PROTOCOL §2.1.
pub struct DeviceKeys {
    sign: SigningKey,
    enc: StaticSecret,
}

impl DeviceKeys {
    /// Makes new random device keys.
    pub fn generate() -> Self {
        let mut sign = Zeroizing::new([0u8; 32]);
        let mut enc = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(sign.as_mut());
        OsRng.fill_bytes(enc.as_mut());
        Self::from_secrets(&sign, &enc)
    }

    /// Rebuilds device keys from the signing seed and the X25519 secret.
    pub fn from_secrets(sign_seed: &[u8; 32], enc_secret: &[u8; 32]) -> Self {
        Self { sign: SigningKey::from_bytes(sign_seed), enc: StaticSecret::from(*enc_secret) }
    }

    /// The signing seed, for storage in the encrypted database.
    pub fn sign_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.sign.to_bytes())
    }

    /// The X25519 secret, for storage in the encrypted database.
    pub fn enc_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.enc.to_bytes())
    }

    /// The device signing public key (= its iroh endpoint id).
    pub fn sign_public(&self) -> PublicKey {
        self.sign.verifying_key().to_bytes()
    }

    /// The device encryption public key.
    pub fn enc_public(&self) -> PublicKey {
        XPublic::from(&self.enc).to_bytes()
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.sign
    }

    pub(crate) fn enc_secret_ref(&self) -> &StaticSecret {
        &self.enc
    }
}

// ---------------------------------------------------------------------------------------------
// §2.2 Device certificate

/// Magic of a device certificate.
pub const CERT_MAGIC: &[u8; 16] = b"imcloud-dcert-v1";
/// Length of a device certificate.
pub const CERT_LEN: usize = 200;

/// A device certificate: the root key vouching for one device's keys. PROTOCOL §2.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    pub user_root_pub: PublicKey,
    pub device_sign_pub: PublicKey,
    pub device_enc_pub: PublicKey,
    /// ≥ 1. A higher seq for the same device replaces a lower one.
    pub seq: u64,
    pub issued_at_ms: i64,
    /// 0 means "never expires".
    pub expires_at_ms: i64,
    pub root_sig: [u8; 64],
}

impl DeviceCert {
    /// Signs a certificate for a device with the root key.
    pub fn issue(
        root: &RootKey,
        device_sign_pub: PublicKey,
        device_enc_pub: PublicKey,
        seq: u64,
        issued_at_ms: i64,
        expires_at_ms: i64,
    ) -> Self {
        let mut c = Self {
            user_root_pub: root.public(),
            device_sign_pub,
            device_enc_pub,
            seq,
            issued_at_ms,
            expires_at_ms,
            root_sig: [0; 64],
        };
        c.root_sig = root.sign(&c.to_bytes()[..136]);
        c
    }

    /// The 200-byte wire form.
    pub fn to_bytes(&self) -> [u8; CERT_LEN] {
        let mut b = [0u8; CERT_LEN];
        b[0..16].copy_from_slice(CERT_MAGIC);
        b[16..48].copy_from_slice(&self.user_root_pub);
        b[48..80].copy_from_slice(&self.device_sign_pub);
        b[80..112].copy_from_slice(&self.device_enc_pub);
        b[112..120].copy_from_slice(&self.seq.to_be_bytes());
        b[120..128].copy_from_slice(&self.issued_at_ms.to_be_bytes());
        b[128..136].copy_from_slice(&self.expires_at_ms.to_be_bytes());
        b[136..200].copy_from_slice(&self.root_sig);
        b
    }

    /// Checks length, magic and signature, in that order. Does **not** look at the clock or at
    /// revocations: use [`DeviceCert::verify`] for that.
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() != CERT_LEN {
            return Err(Error::WrongLength);
        }
        if &b[0..16] != CERT_MAGIC {
            return Err(Error::WrongMagic);
        }
        let c = Self {
            user_root_pub: arr(b, 16),
            device_sign_pub: arr(b, 48),
            device_enc_pub: arr(b, 80),
            seq: u64_at(b, 112),
            issued_at_ms: i64_at(b, 120),
            expires_at_ms: i64_at(b, 128),
            root_sig: arr(b, 136),
        };
        verify_strict(&c.user_root_pub, &b[..136], &c.root_sig)?;
        Ok(c)
    }

    /// Whether this certificate takes the place of `other` for the same device (PROTOCOL §2.2):
    /// the higher `seq`, then the later `issued_at_ms`, then the greater bytes. Every device
    /// picks the same one, whatever order they arrive in.
    pub fn replaces(&self, other: &Self) -> bool {
        self.user_root_pub == other.user_root_pub
            && self.device_sign_pub == other.device_sign_pub
            && (self.seq, self.issued_at_ms, self.to_bytes())
                > (other.seq, other.issued_at_ms, other.to_bytes())
    }

    /// The full check of PROTOCOL §2.2: length, magic, signature, expiry, then revocations.
    /// `revocations` are already-verified revocations known for this root.
    pub fn verify(b: &[u8], now_ms: i64, revocations: &[Revocation]) -> Result<Self> {
        let c = Self::parse(b)?;
        if c.expires_at_ms != 0 && now_ms > c.expires_at_ms {
            return Err(Error::Expired);
        }
        if revocations.iter().any(|r| r.revokes(&c)) {
            return Err(Error::Revoked);
        }
        Ok(c)
    }

    /// Parses a certificate from hex, as carried in JSON (`cert_hex`, `certs_hex`).
    pub fn verify_hex(hex_str: &str, now_ms: i64, revocations: &[Revocation]) -> Result<Self> {
        let b = hex::decode(hex_str).map_err(|_| Error::Malformed("certificate hex"))?;
        Self::verify(&b, now_ms, revocations)
    }
}

// ---------------------------------------------------------------------------------------------
// §2.3 Revocation

/// Magic of a device revocation.
pub const REVOCATION_MAGIC: &[u8; 16] = b"imcloud-drevk-v1";
/// Length of a device revocation.
pub const REVOCATION_LEN: usize = 160;

/// A device revocation. Sticky: it never expires and beats every certificate for the device.
/// PROTOCOL §2.3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub user_root_pub: PublicKey,
    pub revoked_device_sign_pub: PublicKey,
    pub rev_seq: u64,
    pub revoked_at_ms: i64,
    pub root_sig: [u8; 64],
}

impl Revocation {
    /// Signs a revocation of a device with the root key.
    pub fn issue(root: &RootKey, device_sign_pub: PublicKey, rev_seq: u64, at_ms: i64) -> Self {
        let mut r = Self {
            user_root_pub: root.public(),
            revoked_device_sign_pub: device_sign_pub,
            rev_seq,
            revoked_at_ms: at_ms,
            root_sig: [0; 64],
        };
        r.root_sig = root.sign(&r.to_bytes()[..96]);
        r
    }

    /// The 160-byte wire form.
    pub fn to_bytes(&self) -> [u8; REVOCATION_LEN] {
        let mut b = [0u8; REVOCATION_LEN];
        b[0..16].copy_from_slice(REVOCATION_MAGIC);
        b[16..48].copy_from_slice(&self.user_root_pub);
        b[48..80].copy_from_slice(&self.revoked_device_sign_pub);
        b[80..88].copy_from_slice(&self.rev_seq.to_be_bytes());
        b[88..96].copy_from_slice(&self.revoked_at_ms.to_be_bytes());
        b[96..160].copy_from_slice(&self.root_sig);
        b
    }

    /// Checks length, magic and signature.
    pub fn verify(b: &[u8]) -> Result<Self> {
        if b.len() != REVOCATION_LEN {
            return Err(Error::WrongLength);
        }
        if &b[0..16] != REVOCATION_MAGIC {
            return Err(Error::WrongMagic);
        }
        let r = Self {
            user_root_pub: arr(b, 16),
            revoked_device_sign_pub: arr(b, 48),
            rev_seq: u64_at(b, 80),
            revoked_at_ms: i64_at(b, 88),
            root_sig: arr(b, 96),
        };
        verify_strict(&r.user_root_pub, &b[..96], &r.root_sig)?;
        Ok(r)
    }

    /// True when this revocation applies to the certificate (same root, same device).
    pub fn revokes(&self, c: &DeviceCert) -> bool {
        self.user_root_pub == c.user_root_pub && self.revoked_device_sign_pub == c.device_sign_pub
    }
}

// ---------------------------------------------------------------------------------------------
// §2.5 Derived values

fn ordered<'a>(a: &'a PublicKey, b: &'a PublicKey) -> (&'a PublicKey, &'a PublicKey) {
    if a <= b { (a, b) } else { (b, a) }
}

fn groups(bytes: &[u8]) -> String {
    let h = hex::encode_upper(bytes);
    h.as_bytes().chunks(4).map(|c| core::str::from_utf8(c).unwrap_or_default()).collect::<Vec<_>>().join("-")
}

/// The conversation id of a 1:1 chat between two roots. PROTOCOL §2.5.
pub fn dm_conv_uid(a: &PublicKey, b: &PublicKey) -> [u8; 32] {
    let (lo, hi) = ordered(a, b);
    sha256(&[b"imcloud-dm-v1\0", lo, hi])
}

/// The mailbox tag of an account. PROTOCOL §2.5.
pub fn mailbox_tag(root: &PublicKey) -> [u8; 32] {
    sha256(&[b"imcloud-mailbox-v1\0", root])
}

/// The short id of a device encryption key, used to find one's own key wrap. PROTOCOL §2.5.
pub fn device_enc_id(enc_pub: &PublicKey) -> [u8; 8] {
    arr(&sha256(&[enc_pub]), 0)
}

/// The identity fingerprint shown to people, `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`. PROTOCOL §2.5.
pub fn identity_fingerprint(root: &PublicKey) -> String {
    groups(&sha256(&[root])[..12])
}

/// The safety number two people compare to rule out a man in the middle. PROTOCOL §2.5.
pub fn safety_number(a: &PublicKey, b: &PublicKey) -> String {
    let (lo, hi) = ordered(a, b);
    groups(&sha256(&[b"imcloud-safety-v1\0", lo, hi])[..16])
}

/// The local chat id that every device of an account gives a 1:1 chat. PROTOCOL §2.5.
pub fn local_dm_chat_id(conv_uid: &[u8; 32]) -> u64 {
    let d = sha256(&[b"imcloud-p2p-dm-v1\0", conv_uid]);
    1_200_000_000_000_000 + u64_at(&d, 0) % 100_000_000_000_000
}

// ---------------------------------------------------------------------------------------------
// §2.1 The 24-word phrase

/// The root seed as a 24-word BIP-39 English phrase: the seed is the entropy, with no
/// passphrase and no PBKDF2 stretching. PROTOCOL §2.1.
pub fn seed_to_phrase(seed: &[u8; 32]) -> Zeroizing<String> {
    // 32 bytes is always a valid BIP-39 entropy length, so this cannot fail.
    match bip39::Mnemonic::from_entropy(seed) {
        Ok(m) => Zeroizing::new(m.to_string()),
        Err(_) => Zeroizing::new(String::new()),
    }
}

/// Reads a 24-word phrase back into the root seed. Extra spaces and capitals are accepted.
pub fn phrase_to_seed(phrase: &str) -> Result<Zeroizing<[u8; 32]>> {
    let words =
        Zeroizing::new(phrase.split_whitespace().map(str::to_lowercase).collect::<Vec<_>>().join(" "));
    let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &words)
        .map_err(|_| Error::Malformed("24-word phrase"))?;
    let entropy = Zeroizing::new(m.to_entropy());
    if entropy.len() != 32 {
        return Err(Error::Malformed("phrase must have 24 words"));
    }
    Ok(Zeroizing::new(arr(&entropy, 0)))
}
