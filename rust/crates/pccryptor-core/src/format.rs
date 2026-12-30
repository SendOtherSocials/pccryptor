use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::io_util::{read_full_or_eof, AtomicTempFile, ZeroizingBufReader, ZeroizingBufWriter};
use crate::kdf::{
    derive_tfs1_key_cancellable, derive_tfs2_keys_cancellable, generate_salt, StreamingHmacSha256,
    StreamingSha256, HMAC_SHA256_LEN, SALT_LEN, TFS2_MAC_KEY_LEN,
};
use crate::secure_mem::LockedSecret;
use crate::threefish::{Threefish1024, THREEFISH_BLOCK_BYTES};

/// Magic bytes for frozen legacy `TFS1` format (`DEC-001`).
pub const MAGIC_TFS1: [u8; 4] = *b"TFS1";

/// Magic bytes for authenticated default `TFS2` format (`ADR-02`).
pub const MAGIC_TFS2: [u8; 4] = *b"TFS2";

/// Current `TFS2` format version byte.
pub const TFS2_VERSION_1: u8 = 0x01;

/// `TFS1` header length in bytes: `[4] magic + [32] salt + [8] BE int64 originalSize = 44`.
pub const TFS1_HEADER_LEN: usize = 44;

/// `TFS2` header length in bytes: `[4] magic + [1] version + [32] salt + [8] BE uint64 originalSize = 45`.
pub const TFS2_HEADER_LEN: usize = 45;

/// Frozen `TFS1` tail-block padding byte (`0x7F`).
pub const PAD_BYTE: u8 = 0x7F;

/// Streaming I/O buffer size (256 KiB) for high-throughput disk reads/writes.
pub const STREAM_BUF_BYTES: usize = 256 * 1024;

/// Streaming crypto chunk size (2 MiB, exact multiple of 128-byte Threefish-1024 blocks).
///
/// Keeps each chunk L3-resident across parallel Threefish-1024 and streaming `HMAC-SHA256` passes,
/// halves peak zeroized RAM per worker in multi-file batches, and caps small files via
/// `compute_chunk_capacity`.
const STREAM_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Anti-DSE stack scrubber clearing `8,192` bytes of caller stack when top-level format
/// encryption/decryption/verification routines exit (including error and cancellation paths).
#[inline(never)]
fn scrub_format_stack() {
    let mut scratch = Zeroizing::new([0u64; 1024]);
    let _ = core::hint::black_box(scratch.as_mut_ptr());
}

pub(crate) struct FormatStackScrubGuard;

impl Drop for FormatStackScrubGuard {
    fn drop(&mut self) {
        scrub_format_stack();
    }
}

/// Supported `PcCryptor` container formats (`ADR-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileFormat {
    /// Authenticated Encrypt-then-MAC (`Threefish-1024` + `HMAC-SHA256`) — DEFAULT for new backups.
    #[default]
    Tfs2,
    /// Legacy Java-compatible format (`Threefish-1024` without MAC) — opt-in legacy mode.
    Tfs1,
}

/// Parsed container header metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHeader {
    pub format: FileFormat,
    pub version: Option<u8>,
    pub salt: [u8; SALT_LEN],
    pub original_size: u64,
    pub raw_header_len: usize,
}

/// Result summary returned after decrypting a stream or file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecryptedSummary {
    pub format: FileFormat,
    pub original_size: u64,
}

/// Structural metadata inspected from an encrypted file header without requiring a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectedFile {
    pub format: FileFormat,
    pub version: Option<u8>,
    pub original_size: u64,
    pub file_size: u64,
    pub expected_file_size: u64,
    pub size_valid: bool,
    pub authenticated: bool,
}

/// Verification summary returned by [`verify_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationSummary {
    pub format: FileFormat,
    pub original_size: u64,
    pub mac_verified: bool,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct CancelFlags<'a> {
    pub(crate) cancel: Option<&'a AtomicBool>,
    pub(crate) abort: Option<&'a AtomicBool>,
}

impl<'a> CancelFlags<'a> {
    pub(crate) const fn single(cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            cancel,
            abort: None,
        }
    }

    pub(crate) const fn both(cancel: Option<&'a AtomicBool>, abort: &'a AtomicBool) -> Self {
        Self {
            cancel,
            abort: Some(abort),
        }
    }

    #[inline]
    pub(crate) fn check(self) -> Result<(), CryptoError> {
        if self.cancel.is_some_and(|flag| flag.load(Ordering::Acquire))
            || self.abort.is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(CryptoError::Cancelled);
        }
        Ok(())
    }
}

/// Returns `true` if `meta` describes a symbolic link or (on Windows) any reparse point such as
/// an NTFS directory junction.
#[must_use]
pub fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

struct Tfs2Pass2Mac {
    mac_key: LockedSecret<TFS2_MAC_KEY_LEN>,
    raw_header: [u8; TFS2_HEADER_LEN],
    stored_tag: [u8; HMAC_SHA256_LEN],
}

struct PreparedDecryption {
    cipher: Threefish1024,
    format: FileFormat,
    original_size: u64,
    tfs2_pass2_mac: Option<Tfs2Pass2Mac>,
}

/// Returns `true` when `path` carries an authenticated container filename extension
/// (`.tfs2`, `.ssp`, `.age`) that MUST NEVER silently downgrade to unauthenticated `TFS1`
/// (`CRT-03`).
#[must_use]
pub fn path_asserts_authenticated_container(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let ext = Path::new(name).extension().and_then(|e| e.to_str());
    ext.is_some_and(|e| {
        e.eq_ignore_ascii_case("tfs2")
            || e.eq_ignore_ascii_case("ssp")
            || e.eq_ignore_ascii_case("age")
    })
}

struct HashingWriter<W> {
    inner: W,
    hasher: StreamingSha256,
}

impl<W> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: StreamingSha256::new(),
        }
    }

    fn into_inner_and_digest(self) -> (W, [u8; HMAC_SHA256_LEN]) {
        let mut digest = [0u8; HMAC_SHA256_LEN];
        self.hasher.finalize_into(&mut digest);
        (self.inner, digest)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if let Some(written) = buf.get(..n) {
            self.hasher.update(written);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Computes the streaming SHA-256 digest of a regular non-symlink file on disk (`CRT-27`).
pub(crate) fn sha256_regular_file_checked(
    path: &Path,
    flags: CancelFlags<'_>,
) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
    flags.check()?;
    let (mut file, _len) = crate::io_util::open_regular_file_no_follow_with_share(path, true)?;
    let mut hasher = StreamingSha256::new();
    let mut buf = Zeroizing::new(vec![0u8; STREAM_BUF_BYTES]);
    loop {
        flags.check()?;
        let got = read_full_or_eof(&mut file, buf.as_mut_slice())?;
        if got == 0 {
            break;
        }
        if let Some(filled) = buf.get(..got) {
            hasher.update(filled);
        }
    }
    let mut digest = [0u8; HMAC_SHA256_LEN];
    hasher.finalize_into(&mut digest);
    Ok(digest)
}

/// Computes the exact ciphertext byte length for a plaintext of `original_size` bytes.
///
/// # Errors
/// Returns [`CryptoError::SizeOverflow`] if block rounding overflows `u64`.
pub fn expected_ciphertext_len(original_size: u64) -> Result<u64, CryptoError> {
    if original_size == 0 {
        return Ok(0);
    }
    let block = THREEFISH_BLOCK_BYTES as u64;
    let blocks = original_size
        .checked_sub(1)
        .ok_or(CryptoError::SizeOverflow)?
        / block
        + 1;
    blocks.checked_mul(block).ok_or(CryptoError::SizeOverflow)
}

/// Computes the total expected `TFS2` file length (header + ciphertext + 32-byte HMAC tag).
///
/// # Errors
/// Returns [`CryptoError::SizeOverflow`] on arithmetic overflow.
pub fn expected_tfs2_total_len(original_size: u64) -> Result<u64, CryptoError> {
    let ct_len = expected_ciphertext_len(original_size)?;
    (TFS2_HEADER_LEN as u64)
        .checked_add(ct_len)
        .and_then(|v| v.checked_add(HMAC_SHA256_LEN as u64))
        .ok_or(CryptoError::SizeOverflow)
}

/// Computes the total expected `TFS1` file length (header + ciphertext).
///
/// # Errors
/// Returns [`CryptoError::SizeOverflow`] on arithmetic overflow.
pub fn expected_tfs1_total_len(original_size: u64) -> Result<u64, CryptoError> {
    let ct_len = expected_ciphertext_len(original_size)?;
    (TFS1_HEADER_LEN as u64)
        .checked_add(ct_len)
        .ok_or(CryptoError::SizeOverflow)
}

/// Detects the container format and parses its header from the start of `reader`.
///
/// # Errors
/// Returns [`CryptoError::TruncatedFile`], [`CryptoError::InvalidMagic`],
/// [`CryptoError::UnsupportedVersion`], [`CryptoError::InvalidOriginalSize`], or [`CryptoError::Io`].
pub fn read_header<R: Read>(
    reader: &mut R,
) -> Result<(ParsedHeader, [u8; TFS2_HEADER_LEN]), CryptoError> {
    let mut magic = [0u8; 4];
    read_exact_checked(reader, &mut magic, 4)?;
    let mut raw_header = [0u8; TFS2_HEADER_LEN];
    raw_header[..4].copy_from_slice(&magic);

    if magic == MAGIC_TFS1 {
        let mut rest = [0u8; TFS1_HEADER_LEN - 4];
        read_exact_checked(reader, &mut rest, TFS1_HEADER_LEN as u64)?;
        raw_header[4..TFS1_HEADER_LEN].copy_from_slice(&rest);

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&rest[..SALT_LEN]);

        let mut size_bytes = [0u8; 8];
        size_bytes.copy_from_slice(&rest[SALT_LEN..SALT_LEN + 8]);
        let signed_size = i64::from_be_bytes(size_bytes);
        if signed_size < 0 {
            return Err(CryptoError::InvalidOriginalSize { size: signed_size });
        }

        let header = ParsedHeader {
            format: FileFormat::Tfs1,
            version: None,
            salt,
            original_size: signed_size.cast_unsigned(),
            raw_header_len: TFS1_HEADER_LEN,
        };
        Ok((header, raw_header))
    } else if magic == MAGIC_TFS2 {
        let mut rest = [0u8; TFS2_HEADER_LEN - 4];
        read_exact_checked(reader, &mut rest, TFS2_HEADER_LEN as u64)?;
        raw_header[4..TFS2_HEADER_LEN].copy_from_slice(&rest);

        let version = rest[0];
        if version != TFS2_VERSION_1 {
            return Err(CryptoError::UnsupportedVersion {
                format: "TFS2",
                version,
            });
        }

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&rest[1..=SALT_LEN]);

        let mut size_bytes = [0u8; 8];
        size_bytes.copy_from_slice(&rest[1 + SALT_LEN..1 + SALT_LEN + 8]);
        let original_size = u64::from_be_bytes(size_bytes);

        let header = ParsedHeader {
            format: FileFormat::Tfs2,
            version: Some(version),
            salt,
            original_size,
            raw_header_len: TFS2_HEADER_LEN,
        };
        Ok((header, raw_header))
    } else {
        Err(CryptoError::InvalidMagic { found: magic })
    }
}

/// Encrypts a plaintext stream into frozen legacy `TFS1` format with an explicit 32-byte salt.
///
/// Primarily intended for deterministic Golden KAT verification (`DEC-001`) and opt-in legacy mode.
///
/// # Errors
/// Returns [`CryptoError::Cancelled`], [`CryptoError::SizeOverflow`],
/// [`CryptoError::InvalidPasswordUtf8`], [`CryptoError::TruncatedFile`], or [`CryptoError::Io`].
pub fn encrypt_tfs1_stream_with_salt<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
    original_size: u64,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    let _scrub = FormatStackScrubGuard;
    encrypt_tfs1_stream_checked(
        reader,
        writer,
        password_utf8,
        salt,
        original_size,
        CancelFlags::single(cancel),
        on_progress,
    )
}

#[inline(never)]
fn encrypt_tfs1_stream_checked<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
    original_size: u64,
    flags: CancelFlags<'_>,
    mut on_progress: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    flags.check()?;
    let signed_size = i64::try_from(original_size).map_err(|_| CryptoError::SizeOverflow)?;
    let key128 = derive_tfs1_key_cancellable(password_utf8, salt, flags.cancel, flags.abort)?;
    let cipher = Threefish1024::new(key128.as_array());
    drop(key128);

    let mut header = [0u8; TFS1_HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC_TFS1);
    header[4..4 + SALT_LEN].copy_from_slice(salt);
    header[4 + SALT_LEN..TFS1_HEADER_LEN].copy_from_slice(&signed_size.to_be_bytes());
    writer.write_all(&header)?;

    let chunk_cap = compute_chunk_capacity(original_size)?;
    let mut chunk_buf = Zeroizing::new(vec![0u8; chunk_cap]);
    let mut processed = 0u64;
    let mut block_counter = 0u64;
    on_progress(0, original_size);
    flags.check()?;

    while processed < original_size {
        flags.check()?;
        let remaining = original_size - processed;
        let to_read = usize::try_from(remaining.min(chunk_cap as u64))
            .map_err(|_| CryptoError::SizeOverflow)?;
        let ct_len = usize::try_from(expected_ciphertext_len(to_read as u64)?)
            .map_err(|_| CryptoError::SizeOverflow)?;
        let Some(active) = chunk_buf.get_mut(..ct_len) else {
            return Err(CryptoError::SizeOverflow);
        };
        let (read_slot, pad_slot) = active.split_at_mut(to_read);
        let read_len = read_full_or_eof(reader, read_slot)?;
        if read_len != to_read {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: original_size,
                actual_bytes: processed + read_len as u64,
            });
        }
        pad_slot.fill(PAD_BYTE);

        cipher.encrypt_blocks_in_place(active, block_counter)?;
        writer.write_all(active)?;

        let blocks_done = (ct_len / THREEFISH_BLOCK_BYTES) as u64;
        block_counter = block_counter
            .checked_add(blocks_done)
            .ok_or(CryptoError::SizeOverflow)?;
        processed += to_read as u64;
        on_progress(processed, original_size);
        flags.check()?;
    }

    writer.flush()?;
    Ok(())
}

/// Encrypts a plaintext stream into authenticated `TFS2` format (Encrypt-then-MAC `HMAC-SHA256`)
/// using an explicit 32-byte salt.
///
/// # Errors
/// Returns [`CryptoError::Cancelled`], [`CryptoError::SizeOverflow`],
/// [`CryptoError::InvalidPasswordUtf8`], [`CryptoError::TruncatedFile`], or [`CryptoError::Io`].
pub fn encrypt_tfs2_stream_with_salt<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
    original_size: u64,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    let _scrub = FormatStackScrubGuard;
    encrypt_tfs2_stream_checked(
        reader,
        writer,
        password_utf8,
        salt,
        original_size,
        CancelFlags::single(cancel),
        on_progress,
    )
}

#[inline(never)]
fn encrypt_tfs2_stream_checked<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    password_utf8: &[u8],
    salt: &[u8; SALT_LEN],
    original_size: u64,
    flags: CancelFlags<'_>,
    mut on_progress: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    flags.check()?;
    let keys = derive_tfs2_keys_cancellable(password_utf8, salt, flags.cancel, flags.abort)?;
    let cipher = Threefish1024::new(keys.enc_key.as_array());
    let mut mac = StreamingHmacSha256::new(keys.mac_key.as_slice());
    drop(keys);

    let mut header = [0u8; TFS2_HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC_TFS2);
    header[4] = TFS2_VERSION_1;
    header[5..5 + SALT_LEN].copy_from_slice(salt);
    header[5 + SALT_LEN..TFS2_HEADER_LEN].copy_from_slice(&original_size.to_be_bytes());

    mac.update(&header);
    writer.write_all(&header)?;

    let chunk_cap = compute_chunk_capacity(original_size)?;
    let mut chunk_buf = Zeroizing::new(vec![0u8; chunk_cap]);
    let mut processed = 0u64;
    let mut block_counter = 0u64;
    on_progress(0, original_size);
    flags.check()?;

    while processed < original_size {
        flags.check()?;
        let remaining = original_size - processed;
        let to_read = usize::try_from(remaining.min(chunk_cap as u64))
            .map_err(|_| CryptoError::SizeOverflow)?;
        let ct_len = usize::try_from(expected_ciphertext_len(to_read as u64)?)
            .map_err(|_| CryptoError::SizeOverflow)?;
        let Some(active) = chunk_buf.get_mut(..ct_len) else {
            return Err(CryptoError::SizeOverflow);
        };
        let (read_slot, pad_slot) = active.split_at_mut(to_read);
        let read_len = read_full_or_eof(reader, read_slot)?;
        if read_len != to_read {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: original_size,
                actual_bytes: processed + read_len as u64,
            });
        }
        pad_slot.fill(PAD_BYTE);

        cipher.encrypt_blocks_in_place(active, block_counter)?;
        mac.update(active);
        writer.write_all(active)?;

        let blocks_done = (ct_len / THREEFISH_BLOCK_BYTES) as u64;
        block_counter = block_counter
            .checked_add(blocks_done)
            .ok_or(CryptoError::SizeOverflow)?;
        processed += to_read as u64;
        on_progress(processed, original_size);
        flags.check()?;
    }

    let tag = mac.finalize_tag();
    writer.write_all(&tag)?;
    writer.flush()?;
    Ok(())
}

/// Encrypts a plaintext stream using fresh CSPRNG salt in the selected format (`FileFormat::Tfs2` default).
///
/// # Errors
/// Returns [`CryptoError::RngFailure`] or any stream encryption error.
pub fn encrypt_stream<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    password_utf8: &[u8],
    original_size: u64,
    format: FileFormat,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    encrypt_stream_checked(
        reader,
        writer,
        password_utf8,
        original_size,
        format,
        CancelFlags::single(cancel),
        on_progress,
    )
}

fn encrypt_stream_checked<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    password_utf8: &[u8],
    original_size: u64,
    format: FileFormat,
    flags: CancelFlags<'_>,
    on_progress: F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    let salt = generate_salt()?;
    match format {
        FileFormat::Tfs2 => encrypt_tfs2_stream_checked(
            reader,
            writer,
            password_utf8,
            &salt,
            original_size,
            flags,
            on_progress,
        ),
        FileFormat::Tfs1 => encrypt_tfs1_stream_checked(
            reader,
            writer,
            password_utf8,
            &salt,
            original_size,
            flags,
            on_progress,
        ),
    }
}

/// Decrypts a seekable `TFS2` stream (fail-closed against unauthenticated legacy `TFS1`, `CRT-03`).
///
/// For `TFS2`, strictly enforces Encrypt-then-MAC: verifies the full-file `HMAC-SHA256` tag in
/// constant time **before** decrypting AND re-verifies exact Pass-2 ciphertext bytes (`CRT-04`).
/// To decrypt unauthenticated legacy `TFS1` streams, call [`decrypt_stream_auto_with_legacy`]
/// with `allow_legacy_tfs1 = true`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`, or header/size/authentication/
/// cancellation/I/O errors.
pub fn decrypt_stream_auto<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    password_utf8: &[u8],
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<DecryptedSummary, CryptoError>
where
    R: Read + Seek,
    W: Write,
    F: FnMut(u64, u64),
{
    decrypt_stream_auto_with_legacy(reader, writer, password_utf8, false, cancel, on_progress)
}

/// Decrypts a seekable `TFS2` or (when `allow_legacy_tfs1 == true`) legacy `TFS1` stream (`CRT-03`).
///
/// For `TFS2`, strictly enforces two-pass Encrypt-then-MAC verification (`CRT-04`): Pass 1 verifies
/// the full-file `HMAC-SHA256` tag before writing any byte, and Pass 2 re-authenticates the exact
/// ciphertext bytes decrypted before flushing `writer`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`] if `TFS1` is encountered while
/// `allow_legacy_tfs1 == false`, or header/size/authentication/cancellation/I/O errors.
pub fn decrypt_stream_auto_with_legacy<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    password_utf8: &[u8],
    allow_legacy_tfs1: bool,
    cancel: Option<&AtomicBool>,
    mut on_progress: F,
) -> Result<DecryptedSummary, CryptoError>
where
    R: Read + Seek,
    W: Write,
    F: FnMut(u64, u64),
{
    let _scrub = FormatStackScrubGuard;
    let flags = CancelFlags::single(cancel);
    let prepared = prepare_decryption(reader, password_utf8, allow_legacy_tfs1, None, flags)?;
    decrypt_blocks(
        reader,
        writer,
        &prepared.cipher,
        prepared.original_size,
        prepared.tfs2_pass2_mac,
        flags,
        &mut on_progress,
    )?;
    Ok(DecryptedSummary {
        format: prepared.format,
        original_size: prepared.original_size,
    })
}

/// Inspects an encrypted file's header and validates its expected byte length without needing a password.
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`], header parsing errors,
/// or I/O errors.
pub fn inspect_file(path: &Path) -> Result<InspectedFile, CryptoError> {
    let (mut file, file_size) = crate::io_util::open_regular_file_no_follow(path)?;
    let (header, _) = read_header(&mut file)?;
    let expected_file_size = match header.format {
        FileFormat::Tfs1 => expected_tfs1_total_len(header.original_size)?,
        FileFormat::Tfs2 => expected_tfs2_total_len(header.original_size)?,
    };

    Ok(InspectedFile {
        format: header.format,
        version: header.version,
        original_size: header.original_size,
        file_size,
        expected_file_size,
        size_valid: file_size == expected_file_size,
        authenticated: header.format == FileFormat::Tfs2,
    })
}

/// Verifies an authenticated `TFS2` file's header, size, and full `HMAC-SHA256` authentication tag
/// in constant time without writing any file to disk (fail-closed against legacy `TFS1`, `CRT-03`).
///
/// To verify unauthenticated legacy `TFS1` files, call [`verify_file_with_legacy`] with
/// `allow_legacy_tfs1 = true`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`,
/// [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`],
/// [`CryptoError::AuthenticationFailed`], header/size/cancellation, or I/O errors.
pub fn verify_file(
    input_path: &Path,
    password_utf8: &[u8],
    cancel: Option<&AtomicBool>,
) -> Result<VerificationSummary, CryptoError> {
    verify_file_with_legacy(input_path, password_utf8, false, cancel)
}

/// Verifies a `TFS2` or (when `allow_legacy_tfs1 == true`) legacy `TFS1` file (`CRT-03`).
///
/// Always fails closed if `input_path` asserts `.tfs2`/`.ssp`/`.age` while magic bytes are `TFS1`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`], [`CryptoError::InvalidFormat`],
/// [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`],
/// [`CryptoError::AuthenticationFailed`], header/size/cancellation, or I/O errors.
pub fn verify_file_with_legacy(
    input_path: &Path,
    password_utf8: &[u8],
    allow_legacy_tfs1: bool,
    cancel: Option<&AtomicBool>,
) -> Result<VerificationSummary, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    verify_file_checked(
        input_path,
        password_utf8,
        allow_legacy_tfs1,
        CancelFlags::single(cancel),
    )
}

#[inline(never)]
pub(crate) fn verify_file_checked(
    input_path: &Path,
    password_utf8: &[u8],
    allow_legacy_tfs1: bool,
    flags: CancelFlags<'_>,
) -> Result<VerificationSummary, CryptoError> {
    flags.check()?;
    let (in_file, _file_size) =
        crate::io_util::open_regular_file_no_follow_with_share(input_path, true)?;
    let mut reader = ZeroizingBufReader::with_capacity(STREAM_BUF_BYTES, in_file);
    let prepared = prepare_decryption(
        &mut reader,
        password_utf8,
        allow_legacy_tfs1,
        Some(input_path),
        flags,
    )?;
    Ok(VerificationSummary {
        format: prepared.format,
        original_size: prepared.original_size,
        mac_verified: prepared.format == FileFormat::Tfs2,
    })
}

/// Atomically encrypts `input_path` to `output_path` via a same-directory temporary file.
///
/// Rejects canonicalized `input_path == output_path`, symlinks/reparse points, non-regular files,
/// and input files that grow past their initial `original_size` mid-encryption. Uses 256 KiB
/// zeroizing I/O buffers and closes the input file handle before committing `FileRenameInfo`.
///
/// # Errors
/// Returns [`CryptoError::SameInputAndOutput`], [`CryptoError::SymlinkRejected`],
/// [`CryptoError::NotARegularFile`], [`CryptoError::InputFileModified`],
/// [`CryptoError::InvalidPasswordUtf8`], [`CryptoError::Cancelled`], or I/O errors.
pub fn encrypt_file_atomic<F>(
    input_path: &Path,
    output_path: &Path,
    password_utf8: &[u8],
    format: FileFormat,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<(), CryptoError>
where
    F: FnMut(u64, u64),
{
    let _scrub = FormatStackScrubGuard;
    let _ = encrypt_file_atomic_checked_with_hash(
        input_path,
        output_path,
        password_utf8,
        format,
        overwrite,
        CancelFlags::single(cancel),
        on_progress,
    )?;
    Ok(())
}

#[inline(never)]
pub(crate) fn encrypt_file_atomic_checked_with_hash<F>(
    input_path: &Path,
    output_path: &Path,
    password_utf8: &[u8],
    format: FileFormat,
    overwrite: bool,
    flags: CancelFlags<'_>,
    on_progress: F,
) -> Result<[u8; HMAC_SHA256_LEN], CryptoError>
where
    F: FnMut(u64, u64),
{
    flags.check()?;
    if core::str::from_utf8(password_utf8).is_err() {
        return Err(CryptoError::InvalidPasswordUtf8);
    }
    let _validated_len = validate_file_paths(input_path, output_path, overwrite)?;

    let (in_file, original_size) = crate::io_util::open_regular_file_no_follow(input_path)?;
    let mut reader = ZeroizingBufReader::with_capacity(STREAM_BUF_BYTES, in_file);

    let temp = AtomicTempFile::create_for_destination(output_path)?;
    let hashing_temp = HashingWriter::new(temp);
    let mut writer = ZeroizingBufWriter::with_capacity(STREAM_BUF_BYTES, hashing_temp);
    encrypt_stream_checked(
        &mut reader,
        &mut writer,
        password_utf8,
        original_size,
        format,
        flags,
        on_progress,
    )?;

    ensure_no_extra_input_bytes(&mut reader, original_size)?;
    drop(reader);

    let hashing_temp = writer.into_inner()?;
    let (temp, written_sha256) = hashing_temp.into_inner_and_digest();
    temp.commit(output_path, overwrite)?;
    Ok(written_sha256)
}

/// Atomically decrypts an authenticated `TFS2` `input_path` to `output_path` (fail-closed against
/// unauthenticated legacy `TFS1`, `CRT-03`).
///
/// Validates paths, header, file size, password, and full `HMAC-SHA256` tag in Pass 1 **before**
/// creating destination parent directories or `.tmp` files, holds `deny_write_delete = true` on
/// the input handle, and re-verifies exact Pass-2 ciphertext bytes via a second `HMAC-SHA256`
/// strictly before committing (`CRT-04`).
/// To decrypt legacy `TFS1` files, call [`decrypt_file_atomic_with_legacy`] with
/// `allow_legacy_tfs1 = true`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`,
/// [`CryptoError::SameInputAndOutput`], [`CryptoError::SymlinkRejected`],
/// [`CryptoError::NotARegularFile`], [`CryptoError::AuthenticationFailed`],
/// header/size/cancellation, or I/O errors.
pub fn decrypt_file_atomic<F>(
    input_path: &Path,
    output_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<DecryptedSummary, CryptoError>
where
    F: FnMut(u64, u64),
{
    decrypt_file_atomic_with_legacy(
        input_path,
        output_path,
        password_utf8,
        overwrite,
        false,
        cancel,
        on_progress,
    )
}

/// Atomically decrypts `TFS2` or (when `allow_legacy_tfs1 == true`) legacy `TFS1` (`CRT-03`, `CRT-04`).
///
/// Always fails closed if `input_path` asserts `.tfs2`/`.ssp`/`.age` while magic bytes are `TFS1`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`], [`CryptoError::InvalidFormat`],
/// [`CryptoError::SameInputAndOutput`], [`CryptoError::SymlinkRejected`],
/// [`CryptoError::NotARegularFile`], [`CryptoError::AuthenticationFailed`],
/// header/size/cancellation, or I/O errors.
pub fn decrypt_file_atomic_with_legacy<F>(
    input_path: &Path,
    output_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    allow_legacy_tfs1: bool,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<DecryptedSummary, CryptoError>
where
    F: FnMut(u64, u64),
{
    let _scrub = FormatStackScrubGuard;
    decrypt_file_atomic_checked(
        input_path,
        output_path,
        password_utf8,
        overwrite,
        allow_legacy_tfs1,
        CancelFlags::single(cancel),
        on_progress,
    )
}

#[inline(never)]
pub(crate) fn decrypt_file_atomic_checked<F>(
    input_path: &Path,
    output_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    allow_legacy_tfs1: bool,
    flags: CancelFlags<'_>,
    mut on_progress: F,
) -> Result<DecryptedSummary, CryptoError>
where
    F: FnMut(u64, u64),
{
    flags.check()?;
    let _input_len = validate_file_paths(input_path, output_path, overwrite)?;

    // CRT-04: Open source with `deny_write_delete = true` (`FILE_SHARE_READ` only) to block
    // concurrent writers/deleters between Pass 1 MAC verification and Pass 2 decryption.
    let (in_file, _handle_len) =
        crate::io_util::open_regular_file_no_follow_with_share(input_path, true)?;
    let mut reader = ZeroizingBufReader::with_capacity(STREAM_BUF_BYTES, in_file);

    // Phase 1: verify header, extension-vs-magic (`CRT-03`), exact length, KDF, and Pass-1 TFS2
    // HMAC-SHA256 BEFORE touching disk.
    let prepared = prepare_decryption(
        &mut reader,
        password_utf8,
        allow_legacy_tfs1,
        Some(input_path),
        flags,
    )?;

    // Phase 2: create destination directories + atomic temp file only after authentication passes,
    // and stream exact Pass-2 ciphertext bytes through a second `StreamingHmacSha256` verified
    // strictly BEFORE `AtomicTempFile::commit` (`CRT-04`).
    let temp = AtomicTempFile::create_for_destination(output_path)?;
    let mut writer = ZeroizingBufWriter::with_capacity(STREAM_BUF_BYTES, temp);
    decrypt_blocks(
        &mut reader,
        &mut writer,
        &prepared.cipher,
        prepared.original_size,
        prepared.tfs2_pass2_mac,
        flags,
        &mut on_progress,
    )?;

    drop(reader);

    let temp = writer.into_inner()?;
    temp.commit(output_path, overwrite)?;
    Ok(DecryptedSummary {
        format: prepared.format,
        original_size: prepared.original_size,
    })
}

#[inline(never)]
fn prepare_tfs1_decryption(
    header: &ParsedHeader,
    total_input_len: u64,
    password_utf8: &[u8],
    allow_legacy_tfs1: bool,
    path_hint: Option<&Path>,
    flags: CancelFlags<'_>,
) -> Result<PreparedDecryption, CryptoError> {
    // CRT-03: Never allow a file whose extension asserts an authenticated container
    // (`.tfs2`/`.ssp`/`.age`) to downgrade to unauthenticated `TFS1`, even with opt-in.
    if path_hint.is_some_and(path_asserts_authenticated_container) {
        return Err(CryptoError::InvalidFormat {
            format: "TFS1",
            reason: String::from(
                "extension asserts authenticated container (.tfs2/.ssp/.age) but magic bytes are unauthenticated TFS1",
            ),
        });
    }
    if !allow_legacy_tfs1 {
        return Err(CryptoError::LegacyFormatOptInRequired { format: "TFS1" });
    }
    let expected_total = expected_tfs1_total_len(header.original_size)?;
    if total_input_len < expected_total {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: expected_total,
            actual_bytes: total_input_len,
        });
    }
    if total_input_len > expected_total {
        return Err(CryptoError::TrailingBytes {
            expected_bytes: expected_total,
            actual_bytes: total_input_len,
        });
    }

    let key128 =
        derive_tfs1_key_cancellable(password_utf8, &header.salt, flags.cancel, flags.abort)?;
    let cipher = Threefish1024::new(key128.as_array());
    drop(key128);
    Ok(PreparedDecryption {
        cipher,
        format: FileFormat::Tfs1,
        original_size: header.original_size,
        tfs2_pass2_mac: None,
    })
}

#[inline(never)]
fn prepare_tfs2_decryption<R: Read + Seek>(
    reader: &mut R,
    start_pos: u64,
    header: &ParsedHeader,
    raw_header: [u8; TFS2_HEADER_LEN],
    total_input_len: u64,
    password_utf8: &[u8],
    flags: CancelFlags<'_>,
) -> Result<PreparedDecryption, CryptoError> {
    let expected_total = expected_tfs2_total_len(header.original_size)?;
    if total_input_len < expected_total {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: expected_total,
            actual_bytes: total_input_len,
        });
    }
    if total_input_len > expected_total {
        return Err(CryptoError::TrailingBytes {
            expected_bytes: expected_total,
            actual_bytes: total_input_len,
        });
    }

    let crate::kdf::Tfs2Keys { enc_key, mac_key } =
        derive_tfs2_keys_cancellable(password_utf8, &header.salt, flags.cancel, flags.abort)?;
    let ct_len = expected_ciphertext_len(header.original_size)?;

    // Pass 1 (Encrypt-then-MAC): verify full header + ciphertext HMAC before creating or
    // writing any output.
    let mut mac = StreamingHmacSha256::new(mac_key.as_slice());
    mac.update(&raw_header[..TFS2_HEADER_LEN]);

    let mut mac_buf = Zeroizing::new(vec![0u8; STREAM_BUF_BYTES]);
    let mut mac_remaining = ct_len;
    while mac_remaining > 0 {
        flags.check()?;
        let _ = crate::secure_mem::sweep_process_threads_dacl_if_dll_loaded();
        let want = usize::try_from(mac_remaining.min(mac_buf.len() as u64))
            .map_err(|_| CryptoError::SizeOverflow)?;
        let Some(slice) = mac_buf.get_mut(..want) else {
            return Err(CryptoError::SizeOverflow);
        };
        let got = read_full_or_eof(reader, slice)?;
        if got != want {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: expected_total,
                actual_bytes: TFS2_HEADER_LEN as u64 + (ct_len - mac_remaining) + got as u64,
            });
        }
        if let Some(filled) = mac_buf.get(..got) {
            mac.update(filled);
        }
        mac_remaining -= got as u64;
    }

    let mut stored_tag = [0u8; HMAC_SHA256_LEN];
    read_exact_checked(reader, &mut stored_tag, expected_total)?;
    mac.verify_tag(&stored_tag)?;

    // Seek back to start of ciphertext so Phase 2 decrypts from block 0.
    let ct_offset = start_pos
        .checked_add(TFS2_HEADER_LEN as u64)
        .ok_or(CryptoError::SizeOverflow)?;
    reader.seek(SeekFrom::Start(ct_offset))?;

    let cipher = Threefish1024::new(enc_key.as_array());
    drop(enc_key);
    Ok(PreparedDecryption {
        cipher,
        format: FileFormat::Tfs2,
        original_size: header.original_size,
        tfs2_pass2_mac: Some(Tfs2Pass2Mac {
            mac_key,
            raw_header,
            stored_tag,
        }),
    })
}

#[inline(never)]
fn prepare_decryption<R: Read + Seek>(
    reader: &mut R,
    password_utf8: &[u8],
    allow_legacy_tfs1: bool,
    path_hint: Option<&Path>,
    flags: CancelFlags<'_>,
) -> Result<PreparedDecryption, CryptoError> {
    flags.check()?;
    let start_pos = reader.stream_position()?;
    let end_pos = reader.seek(SeekFrom::End(0))?;
    let total_input_len = end_pos
        .checked_sub(start_pos)
        .ok_or(CryptoError::SizeOverflow)?;
    reader.seek(SeekFrom::Start(start_pos))?;

    let (header, raw_header) = read_header(reader)?;
    match header.format {
        FileFormat::Tfs1 => prepare_tfs1_decryption(
            &header,
            total_input_len,
            password_utf8,
            allow_legacy_tfs1,
            path_hint,
            flags,
        ),
        FileFormat::Tfs2 => prepare_tfs2_decryption(
            reader,
            start_pos,
            &header,
            raw_header,
            total_input_len,
            password_utf8,
            flags,
        ),
    }
}

fn validate_file_paths(
    input_path: &Path,
    output_path: &Path,
    overwrite: bool,
) -> Result<u64, CryptoError> {
    crate::engine::validate_file_output_path(output_path)?;
    crate::engine::validate_path_ancestors_no_symlinks(input_path)?;
    crate::engine::validate_path_ancestors_no_symlinks(output_path)?;
    let in_meta = fs::symlink_metadata(input_path)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: input_path.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }

    let canon_in = fs::canonicalize(input_path)?;
    if let Ok(canon_out) = fs::canonicalize(output_path) {
        if canon_in == canon_out {
            return Err(CryptoError::SameInputAndOutput);
        }
    }
    crate::vault_ops::reject_same_existing_file_identity(input_path, output_path)?;

    if let Ok(out_meta) = fs::symlink_metadata(output_path) {
        if is_reparse_or_symlink(&out_meta) {
            return Err(CryptoError::SymlinkRejected {
                path: output_path.display().to_string(),
            });
        }
        if out_meta.is_dir() {
            return Err(CryptoError::NotARegularFile);
        }
        if !overwrite {
            return Err(CryptoError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("destination file already exists: {}", output_path.display()),
            )));
        }
    }

    Ok(in_meta.len())
}

fn ensure_no_extra_input_bytes<R: Read>(
    reader: &mut R,
    expected_bytes: u64,
) -> Result<(), CryptoError> {
    let mut extra = Zeroizing::new([0u8; 1]);
    if read_full_or_eof(reader, extra.as_mut_slice())? > 0 {
        return Err(CryptoError::InputFileModified { expected_bytes });
    }
    Ok(())
}

fn compute_chunk_capacity(original_size: u64) -> Result<usize, CryptoError> {
    if original_size == 0 {
        return Ok(0);
    }
    let total_ct = expected_ciphertext_len(original_size)?;
    let cap_u64 = total_ct.min(STREAM_CHUNK_BYTES as u64);
    usize::try_from(cap_u64).map_err(|_| CryptoError::SizeOverflow)
}

fn decrypt_blocks<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    cipher: &Threefish1024,
    original_size: u64,
    tfs2_pass2_mac: Option<Tfs2Pass2Mac>,
    flags: CancelFlags<'_>,
    on_progress: &mut F,
) -> Result<(), CryptoError>
where
    R: Read,
    W: Write,
    F: FnMut(u64, u64),
{
    let mut pass2_mac = tfs2_pass2_mac.map(|p2| {
        let mut mac2 = StreamingHmacSha256::new(p2.mac_key.as_slice());
        mac2.update(&p2.raw_header[..TFS2_HEADER_LEN]);
        (mac2, p2.stored_tag)
    });

    let chunk_cap = compute_chunk_capacity(original_size)?;
    let mut chunk_buf = Zeroizing::new(vec![0u8; chunk_cap]);
    let mut written = 0u64;
    let mut block_counter = 0u64;
    on_progress(0, original_size);
    flags.check()?;

    while written < original_size {
        flags.check()?;
        let remaining_plain = original_size - written;
        let plain_to_write = usize::try_from(remaining_plain.min(chunk_cap as u64))
            .map_err(|_| CryptoError::SizeOverflow)?;
        let ct_to_read = usize::try_from(expected_ciphertext_len(plain_to_write as u64)?)
            .map_err(|_| CryptoError::SizeOverflow)?;
        let Some(active) = chunk_buf.get_mut(..ct_to_read) else {
            return Err(CryptoError::SizeOverflow);
        };

        let got = read_full_or_eof(reader, active)?;
        if got != ct_to_read {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: expected_ciphertext_len(original_size)?,
                actual_bytes: block_counter * THREEFISH_BLOCK_BYTES as u64 + got as u64,
            });
        }

        // CRT-04: Feed exact Pass-2 ciphertext bytes into the second HMAC-SHA256 strictly BEFORE
        // in-place Threefish decryption so any concurrent TOCTOU mutation is guaranteed caught.
        if let Some((ref mut mac2, _)) = pass2_mac {
            mac2.update(active);
        }

        cipher.decrypt_blocks_in_place(active, block_counter)?;

        let (plain_slice, _) = active.split_at(plain_to_write);
        writer.write_all(plain_slice)?;

        let blocks_done = (ct_to_read / THREEFISH_BLOCK_BYTES) as u64;
        block_counter = block_counter
            .checked_add(blocks_done)
            .ok_or(CryptoError::SizeOverflow)?;
        written += plain_to_write as u64;
        on_progress(written, original_size);
        flags.check()?;
    }

    // CRT-04: Verify exact Pass-2 MAC strictly BEFORE flushing / committing `AtomicTempFile`.
    if let Some((mac2, stored_tag)) = pass2_mac {
        mac2.verify_tag(&stored_tag)?;
    }

    writer.flush()?;
    Ok(())
}

fn read_exact_checked<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    expected_total: u64,
) -> Result<(), CryptoError> {
    let got = read_full_or_eof(reader, buf)?;
    if got < buf.len() {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: expected_total,
            actual_bytes: got as u64,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn ensure_no_extra_input_bytes_detects_growth() {
        let mut exact = Cursor::new(b"");
        ensure_no_extra_input_bytes(&mut exact, 128).expect("exact EOF must pass");

        let mut grown = Cursor::new(b"X");
        let err = ensure_no_extra_input_bytes(&mut grown, 128)
            .expect_err("extra byte past original_size must fail");
        assert!(matches!(
            err,
            CryptoError::InputFileModified {
                expected_bytes: 128
            }
        ));
    }

    #[test]
    fn crt03_legacy_tfs1_rejected_by_default_and_forged_tfs2_ext_always_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("plain.txt");
        let tfs1_legit = dir.path().join("legacy.tfs1");
        let tfs1_forged_tfs2 = dir.path().join("forged.tfs2");
        let out = dir.path().join("out.txt");
        fs::write(&src, b"CRT-03 legacy payload").expect("write src");

        encrypt_file_atomic(
            &src,
            &tfs1_legit,
            b"TestPass!123",
            FileFormat::Tfs1,
            true,
            None,
            |_, _| {},
        )
        .expect("encrypt tfs1");
        fs::copy(&tfs1_legit, &tfs1_forged_tfs2).expect("copy forged");

        // 1. Default fail-closed decrypt/verify MUST reject TFS1 without explicit opt-in.
        let err_dec =
            decrypt_file_atomic(&tfs1_legit, &out, b"TestPass!123", true, None, |_, _| {})
                .expect_err("default decrypt must reject TFS1");
        assert!(matches!(
            err_dec,
            CryptoError::LegacyFormatOptInRequired { format: "TFS1" }
        ));
        assert!(!out.exists(), "no output file on rejected TFS1");

        let err_ver = verify_file(&tfs1_legit, b"TestPass!123", None)
            .expect_err("default verify must reject TFS1");
        assert!(matches!(
            err_ver,
            CryptoError::LegacyFormatOptInRequired { format: "TFS1" }
        ));

        // 2. Explicit opt-in succeeds on honest `.tfs1` filename.
        let ok_ver = verify_file_with_legacy(&tfs1_legit, b"TestPass!123", true, None)
            .expect("opt-in verify must pass on .tfs1");
        assert_eq!(ok_ver.format, FileFormat::Tfs1);
        let ok_dec = decrypt_file_atomic_with_legacy(
            &tfs1_legit,
            &out,
            b"TestPass!123",
            true,
            true,
            None,
            |_, _| {},
        )
        .expect("opt-in decrypt must pass on .tfs1");
        assert_eq!(ok_dec.format, FileFormat::Tfs1);
        assert_eq!(fs::read(&out).expect("read out"), b"CRT-03 legacy payload");

        // 3. Forged `.tfs2` extension containing `TFS1` magic MUST FAIL CLOSED even with opt-in!
        let forged_out = dir.path().join("forged_out.txt");
        let err_forged = decrypt_file_atomic_with_legacy(
            &tfs1_forged_tfs2,
            &forged_out,
            b"TestPass!123",
            true,
            true,
            None,
            |_, _| {},
        )
        .expect_err("forged .tfs2 with TFS1 bytes must fail closed even with opt-in");
        assert!(matches!(err_forged, CryptoError::InvalidFormat { .. }));
        assert!(!forged_out.exists());
    }

    #[test]
    fn crt04_tfs2_pass2_toctou_mutation_rejected_before_commit() {
        struct MutatingPass2Stream {
            inner: Cursor<Vec<u8>>,
            seeks_to_ct: usize,
            mutated: bool,
        }

        impl Read for MutatingPass2Stream {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.inner.read(buf)
            }
        }

        impl Seek for MutatingPass2Stream {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                if pos == SeekFrom::Start(TFS2_HEADER_LEN as u64) {
                    self.seeks_to_ct += 1;
                    if !self.mutated {
                        self.mutated = true;
                        let data = self.inner.get_mut();
                        if let Some(byte) = data.get_mut(TFS2_HEADER_LEN) {
                            *byte ^= 0xFF;
                        }
                    }
                }
                self.inner.seek(pos)
            }
        }

        let mut encrypted = Vec::new();
        let plain = b"CRT-04 TFS2 Pass-2 TOCTOU Integrity Proof Payload!!";
        let salt = [0x42u8; SALT_LEN];
        encrypt_tfs2_stream_with_salt(
            &mut Cursor::new(plain.as_slice()),
            &mut encrypted,
            b"Pass2Toctou!99",
            &salt,
            plain.len() as u64,
            None,
            |_, _| {},
        )
        .expect("encrypt tfs2");

        let mut evil_stream = MutatingPass2Stream {
            inner: Cursor::new(encrypted),
            seeks_to_ct: 0,
            mutated: false,
        };
        let mut sink = Vec::new();
        let err = decrypt_stream_auto(
            &mut evil_stream,
            &mut sink,
            b"Pass2Toctou!99",
            None,
            |_, _| {},
        )
        .expect_err("Pass-2 ciphertext mutation MUST fail second HMAC verification");
        assert!(matches!(err, CryptoError::AuthenticationFailed));
        assert!(evil_stream.mutated);
    }
}
