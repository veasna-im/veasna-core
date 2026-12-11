/// Why a protocol item was refused. Each variant says what went wrong in terms a caller can act
/// on: drop the item, ask the user, or update the app.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The item has the wrong size for its layout. Drop it.
    #[error("wrong length")]
    WrongLength,
    /// The item starts with the wrong magic bytes. Drop it.
    #[error("wrong magic")]
    WrongMagic,
    /// A signature or a public key did not verify. Drop it: it may be forged.
    #[error("bad signature")]
    BadSignature,
    /// The certificate or list has expired. Ask the peer for a fresh one.
    #[error("expired")]
    Expired,
    /// The device was revoked by its account. Never trust it again.
    #[error("revoked")]
    Revoked,
    /// The item is dated too far in the future. Check the clock, then retry.
    #[error("dated in the future")]
    FromTheFuture,
    /// A field is missing or malformed. Drop the item.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// The item is over a size limit of PROTOCOL.md §11. Drop it.
    #[error("too large")]
    TooLarge,
    /// The envelope has no key for this device. It was not meant for us.
    #[error("not addressed to this device")]
    NotForThisDevice,
    /// Decryption failed: wrong key, or the bytes were changed. Drop it.
    #[error("decryption failed")]
    DecryptFailed,
    /// Signed by a key this app does not trust. Drop it.
    #[error("untrusted signer")]
    UntrustedSigner,
    /// Older than (or the same as) what we already have. Keep the one we have.
    #[error("not newer than the one in use")]
    NotNewer,
    /// Valid, but uses a feature this version does not support. Update the app.
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, Error>;
