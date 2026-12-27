/// Why an engine call failed, named by what the caller can do about it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A protocol item was refused (bad signature, expired, malformed…). See the inner error.
    #[error("protocol: {0}")]
    Protocol(#[from] veasna_proto::Error),
    /// The database could not be opened or written. Check the key and the disk.
    #[error("database: {0}")]
    Store(#[from] rusqlite::Error),
    /// No account exists in this database yet: create or restore one.
    #[error("no account yet")]
    NoAccount,
    /// An account already exists in this database.
    #[error("an account already exists")]
    AccountExists,
    /// The person is not a contact (or not approved yet).
    #[error("not a contact")]
    NotAContact,
    /// The envelope is not allowed from this sender (PROTOCOL §4.4 step 4). Drop it.
    #[error("sender may not write here")]
    NotAllowed,
    /// The person is blocked.
    #[error("blocked")]
    Blocked,
    /// A name a person chose for themselves has emoji in it: ask for one without (PROTOCOL §4.6).
    #[error("names can't contain emoji")]
    EmojiInName,
    /// The input is not acceptable (empty text, too long, …).
    #[error("invalid input: {0}")]
    Invalid(&'static str),
}

/// Result type of the engine.
pub type Result<T> = core::result::Result<T, Error>;
