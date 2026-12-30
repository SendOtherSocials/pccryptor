use thiserror::Error;

/// Explicit error hierarchy for `PcCryptor` cryptographic, batch-engine, and I/O operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("password bytes are not valid UTF-8")]
    InvalidPasswordUtf8,

    #[error("unrecognized file signature: {found:02x?}")]
    InvalidMagic { found: [u8; 4] },

    #[error("unsupported {format} format version: {version}")]
    UnsupportedVersion { format: &'static str, version: u8 },

    #[error("invalid original size in header: {size}")]
    InvalidOriginalSize { size: i64 },

    #[error("truncated encrypted input: expected {expected_bytes} bytes, found {actual_bytes}")]
    TruncatedFile {
        expected_bytes: u64,
        actual_bytes: u64,
    },

    #[error("unexpected trailing data: expected {expected_bytes} bytes, found {actual_bytes}")]
    TrailingBytes {
        expected_bytes: u64,
        actual_bytes: u64,
    },

    #[error("authentication failed: wrong password or corrupted file")]
    AuthenticationFailed,

    #[error("unauthenticated legacy format '{format}' requires explicit opt-in")]
    LegacyFormatOptInRequired { format: &'static str },

    #[error("input and output paths refer to the same file or directory")]
    SameInputAndOutput,

    #[error("output path is located inside the input directory")]
    OutputInsideInput,

    #[error("symbolic link or reparse point is not allowed: {path}")]
    SymlinkRejected { path: String },

    #[error(
        "refusing to shred file with {link_count} NTFS hard links (external unselected hard link detected): {path}"
    )]
    ExternalHardlinkRejected { path: String, link_count: u32 },

    #[error("destination already exists (enable overwrite to replace): {path}")]
    DestinationExists { path: String },

    #[error("invalid destination type: {message}")]
    InvalidDestinationType { message: String },

    #[error("multiple input files resolve to the same destination path: {path}")]
    PathCollision { path: String },

    #[error("path is not a regular file")]
    NotARegularFile,

    #[error("input file grew past expected {expected_bytes} bytes during encryption")]
    InputFileModified { expected_bytes: u64 },

    #[error("invalid KDF parameters: {0}")]
    InvalidKdfParameters(&'static str),

    #[error("input buffer length {actual_bytes} is not a multiple of 128-byte Threefish-1024 block size")]
    InvalidBlockLength { actual_bytes: usize },

    #[error("file size arithmetic overflow")]
    SizeOverflow,

    #[error(
        "in-memory limit exceeded: file requires {size_bytes} bytes, limit is {limit_bytes} bytes"
    )]
    MemoryLimitExceeded { size_bytes: u64, limit_bytes: u64 },

    #[error("OS cryptographic RNG failure: {0}")]
    RngFailure(String),

    #[error("worker thread pool error: {0}")]
    ThreadPoolError(String),

    #[error("failed processing '{file}': {source}")]
    BatchFailed {
        file: String,
        #[source]
        source: Box<Self>,
    },

    #[error("operation cancelled by caller")]
    Cancelled,

    #[error("invalid {format} container: {reason}")]
    InvalidFormat {
        format: &'static str,
        reason: String,
    },

    #[error("unsupported post-quantum suite ID: 0x{suite_id:04x}")]
    UnsupportedSuite { suite_id: u16 },

    #[error("no matching private key found for recipient")]
    NoMatchingKey,

    #[error("scrypt work factor {work_factor} exceeds safe maximum {max_allowed}")]
    WorkFactorExceeded { work_factor: u32, max_allowed: u32 },

    #[error("ZIP archive error: {0}")]
    ZipArchiveError(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
