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
    /// Messages stored before an update are still being read, and one of them may count here. Nothing was
    /// done: try again later.
    #[error("older messages are still being read: try again later")]
    StillReading,
    /// The group came only from these own devices (signing keys, hex), and none of them is on this one's
    /// list: ask the person whether they are theirs ([`crate::Core::group_question`], PROTOCOL §7.2.4).
    #[error("this group came from a device to ask about first")]
    AskAboutDevices(Vec<String>),
    /// The same, and the person said no to all of them: nothing is sent there until another device of
    /// theirs or a member brings the group, or they say yes after all.
    #[error("only a device that isn't the person's gave this group")]
    GroupNotConfirmed,
    /// The input is not acceptable (empty text, too long, …).
    #[error("invalid input: {0}")]
    Invalid(&'static str),
}

/// Result type of the engine.
pub type Result<T> = core::result::Result<T, Error>;
