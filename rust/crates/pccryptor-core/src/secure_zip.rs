use std::sync::atomic::{compiler_fence, Ordering};

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::io_util::ZeroizedPathKey;
use crate::secure_mem::LockedBytes;
use crate::viewer::ContentKind;

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

const MIN_EOCD_LEN: usize = 22;
const MAX_EOCD_SEARCH: usize = 65_535 + MIN_EOCD_LEN;
const MIN_CD_ENTRY_LEN: usize = 46;
const MIN_LFH_LEN: usize = 30;
const RATIO_MIN_UNCOMPRESSED_THRESHOLD: u64 = 1024 * 1024;

/// Default maximum number of entries permitted in an in-memory ZIP archive (`CR-003`).
pub const DEFAULT_ZIP_MAX_ENTRIES: usize = 2_048;
/// Default maximum decompressed size of any single ZIP entry (`64 MiB`, `CR-003`).
pub const DEFAULT_ZIP_MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum cumulative decompressed size across all entries (`128 MiB`, `CR-003`).
pub const DEFAULT_ZIP_MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
/// Default maximum decompressed-to-compressed ratio (`100:1`, `CR-003`).
pub const DEFAULT_ZIP_MAX_COMPRESSION_RATIO: u64 = 100;

/// Strict `CR-003` anti-zip-bomb and anti-zip-slip resource limits for in-memory ZIP parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_compression_ratio: u64,
    /// Optional trailing padding byte (e.g. `Some(0x7F)` for legacy `SendOtherSocials` TFS1 ZIPs).
    pub strip_trailing_byte: Option<u8>,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_ZIP_MAX_ENTRIES,
            max_entry_bytes: DEFAULT_ZIP_MAX_ENTRY_BYTES,
            max_total_bytes: DEFAULT_ZIP_MAX_TOTAL_BYTES,
            max_compression_ratio: DEFAULT_ZIP_MAX_COMPRESSION_RATIO,
            strip_trailing_byte: None,
        }
    }
}

/// Errors produced during `CR-003`-hardened in-memory ZIP parsing or decompression.
#[derive(Debug, Error)]
pub enum ZipError {
    #[error("invalid ZIP archive: End of Central Directory record not found")]
    MissingEocd,

    #[error("unsupported multi-disk or ZIP64 archive")]
    UnsupportedZipVariant,

    #[error("corrupted ZIP central directory or local header")]
    CorruptedStructure,

    #[error("ZIP archive exceeds maximum entry limit ({count} > {limit})")]
    TooManyEntries { count: usize, limit: usize },

    #[error("ZIP entry '{name}' exceeds single-entry decompressed limit ({size} > {limit} bytes)")]
    EntryTooLarge { name: String, size: u64, limit: u64 },

    #[error("ZIP archive exceeds cumulative decompressed size limit ({total} > {limit} bytes)")]
    TotalSizeExceeded { total: u64, limit: u64 },

    #[error("ZIP entry '{name}' rejected as potential zip-bomb (ratio {ratio}:1 > {limit}:1)")]
    CompressionRatioExceeded {
        name: String,
        ratio: u64,
        limit: u64,
    },

    #[error("ZIP entry path rejected by anti-zip-slip guard: '{raw_path}'")]
    UnsafePath { raw_path: String },

    #[error("ZIP entry '{name}' uses unsupported compression method {method}")]
    UnsupportedCompressionMethod { name: String, method: u16 },

    #[error("ZIP entry '{name}' is password-encrypted inside the ZIP container")]
    EncryptedEntryUnsupported { name: String },

    #[error("ZIP entry '{name}' uses weak legacy ZipCrypto and requires explicit opt-in")]
    WeakZipCryptoOptInRequired { name: String },

    #[error("password required for encrypted ZIP entry '{name}'")]
    PasswordRequired { name: String },

    #[error("wrong password or corrupted encrypted ZIP entry '{name}'")]
    WrongPassword { name: String },

    #[error("ZIP entry '{name}' rejected: symbolic links are forbidden")]
    SymlinkEntryRejected { name: String },

    #[error("ZIP I/O error: {0}")]
    Io(String),

    #[error("ZIP entry '{name}' failed CRC-32 integrity check")]
    CrcMismatch { name: String },

    #[error("ZIP entry '{name}' decompressed size mismatch (expected {expected}, got {actual})")]
    SizeMismatch {
        name: String,
        expected: u64,
        actual: u64,
    },

    #[error("ZIP entry not found: '{name}'")]
    EntryNotFound { name: String },

    #[error("ZIP decompression failed for '{name}': {reason}")]
    DecompressFailed { name: String, reason: String },

    #[error("ZIP creation failed: {0}")]
    BuildFailed(String),

    #[error("ZIP operation cancelled by user")]
    Cancelled,
}

impl Drop for ZipError {
    fn drop(&mut self) {
        match self {
            Self::MissingEocd
            | Self::UnsupportedZipVariant
            | Self::CorruptedStructure
            | Self::TooManyEntries { .. }
            | Self::TotalSizeExceeded { .. }
            | Self::Cancelled => {}
            Self::EntryTooLarge { name, .. }
            | Self::CompressionRatioExceeded { name, .. }
            | Self::UnsupportedCompressionMethod { name, .. }
            | Self::EncryptedEntryUnsupported { name }
            | Self::WeakZipCryptoOptInRequired { name }
            | Self::PasswordRequired { name }
            | Self::WrongPassword { name }
            | Self::SymlinkEntryRejected { name }
            | Self::CrcMismatch { name }
            | Self::SizeMismatch { name, .. }
            | Self::EntryNotFound { name } => {
                name.zeroize();
            }
            Self::UnsafePath { raw_path } => {
                raw_path.zeroize();
            }
            Self::DecompressFailed { name, reason } => {
                name.zeroize();
                reason.zeroize();
            }
            Self::BuildFailed(msg) | Self::Io(msg) => {
                msg.zeroize();
            }
        }
    }
}

/// Metadata for a single validated entry inside a [`SecureZipArchive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryMeta {
    pub name: String,
    pub is_dir: bool,
    pub compression_method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    local_header_offset: u64,
    flags: u16,
}

impl Drop for ZipEntryMeta {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

struct EocdInfo {
    entry_count: usize,
    cd_start: usize,
    cd_end: usize,
}

/// Zero-disk, `CR-003`-hardened in-memory ZIP archive reader borrowing decrypted RAM bytes.
pub struct SecureZipArchive<'a> {
    data: &'a [u8],
    limits: ZipLimits,
    entries: Vec<ZipEntryMeta>,
    total_uncompressed_bytes: u64,
}

impl Drop for SecureZipArchive<'_> {
    fn drop(&mut self) {
        for entry in &mut self.entries {
            entry.name.zeroize();
        }
    }
}

impl<'a> SecureZipArchive<'a> {
    /// Parses a ZIP archive strictly in memory, enforcing all `CR-003` anti-zip-bomb and
    /// anti-zip-slip invariants before any entry is decompressed.
    ///
    /// # Errors
    /// Returns [`ZipError`] if the archive structure is invalid, unsafe, or exceeds `limits`.
    pub fn parse(raw: &'a [u8], limits: ZipLimits) -> Result<Self, ZipError> {
        let data = limits
            .strip_trailing_byte
            .map_or(raw, |pad| strip_trailing_bytes(raw, pad));
        let eocd = parse_eocd(data, limits)?;

        let mut entries = Vec::with_capacity(eocd.entry_count);
        let mut cursor = eocd.cd_start;
        let mut cumulative_uncompressed = 0u64;
        let mut cumulative_compressed = 0u64;

        for _ in 0..eocd.entry_count {
            let (entry, next_cursor) = parse_cd_entry(
                data,
                cursor,
                eocd.cd_end,
                limits,
                &mut cumulative_uncompressed,
            )?;
            if !entry.is_dir {
                cumulative_compressed = cumulative_compressed.saturating_add(entry.compressed_size);
                // CRT-06: Enforce cumulative compression ratio once cumulative decompressed bytes
                // reach 1 MiB, blocking multi-entry sub-1 MiB zip-bombs.
                check_compression_ratio(
                    &entry.name,
                    cumulative_compressed,
                    cumulative_uncompressed,
                    limits.max_compression_ratio,
                )?;
            }
            entries.push(entry);
            cursor = next_cursor;
        }

        validate_non_overlapping_cd_spans(data, &entries, eocd.cd_start as u64)?;

        Ok(Self {
            data,
            limits,
            entries,
            total_uncompressed_bytes: cumulative_uncompressed,
        })
    }

    /// Returns metadata for all validated entries in archive order.
    #[must_use]
    pub fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    /// Returns total declared uncompressed size across all file entries.
    #[must_use]
    pub const fn total_uncompressed_bytes(&self) -> u64 {
        self.total_uncompressed_bytes
    }

    /// Detects whether this ZIP archive is an OOXML Office document (`.docx`, `.xlsx`, `.pptx`)
    /// based strictly on its internal required part paths, even if the outer filename was renamed.
    #[must_use]
    pub fn detect_ooxml_kind(&self) -> Option<ContentKind> {
        if self.find_entry_index("word/document.xml").is_some() {
            Some(ContentKind::OfficeDocx)
        } else if self.find_entry_index("xl/workbook.xml").is_some() {
            Some(ContentKind::OfficeXlsx)
        } else if self.find_entry_index("ppt/presentation.xml").is_some() {
            Some(ContentKind::OfficePptx)
        } else {
            None
        }
    }

    /// Finds an entry index by normalized forward-slash path with NTFS `$UpCase` case-folding
    /// fallback (`CRT8-M3`).
    #[must_use]
    pub fn find_entry_index(&self, target: &str) -> Option<usize> {
        let mut normalized = Zeroizing::new(String::with_capacity(target.len()));
        for ch in target.chars() {
            normalized.push(if ch == '\\' { '/' } else { ch });
        }
        let trimmed = normalized.trim_matches('/');
        if let Some(idx) = self
            .entries
            .iter()
            .position(|e| !e.is_dir && e.name.trim_end_matches('/') == trimmed)
        {
            return Some(idx);
        }
        let target_key = ZeroizedPathKey::from_ntfs_path(trimmed);
        self.entries.iter().position(|e| {
            !e.is_dir && ZeroizedPathKey::from_ntfs_path(e.name.trim_end_matches('/')) == target_key
        })
    }

    /// Extracts an entry by normalized path strictly into `VirtualLock`-backed [`LockedBytes`].
    ///
    /// # Errors
    /// Returns [`ZipError`] if the entry does not exist or fails integrity / `CR-003` checks.
    pub fn read_entry_by_name(&self, name: &str) -> Result<LockedBytes, ZipError> {
        let idx = self
            .find_entry_index(name)
            .ok_or_else(|| ZipError::EntryNotFound {
                name: name.to_owned(),
            })?;
        self.read_entry_bytes(idx)
    }

    /// Extracts entry `index` strictly into `VirtualLock`-backed [`LockedBytes`] (`0` bytes on
    /// disk), enforcing actual inflated byte count, compression ratio, and CRC-32 verification.
    ///
    /// # Errors
    /// Returns [`ZipError`] on corruption, unsupported method, zip-bomb expansion, or CRC mismatch.
    pub fn read_entry_bytes(&self, index: usize) -> Result<LockedBytes, ZipError> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| ZipError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        if entry.is_dir {
            return Ok(LockedBytes::new_zeroed(0));
        }
        if (entry.flags & 0x0001) != 0 {
            return Err(ZipError::EncryptedEntryUnsupported {
                name: entry.name.clone(),
            });
        }

        let compressed = locate_entry_payload(self.data, entry)?;
        let mut plain_buf = decompress_entry_payload(compressed, entry, self.limits)?;
        verify_decompressed_entry(&mut plain_buf, entry, self.limits)?;

        let locked = LockedBytes::from_slice(&plain_buf);
        plain_buf.zeroize();
        Ok(locked)
    }
}

fn parse_eocd(data: &[u8], limits: ZipLimits) -> Result<EocdInfo, ZipError> {
    let eocd_pos = find_eocd(data).ok_or(ZipError::MissingEocd)?;
    let disk_no = read_u16_le(data, eocd_pos + 4)?;
    let cd_disk = read_u16_le(data, eocd_pos + 6)?;
    let entries_on_disk = read_u16_le(data, eocd_pos + 8)?;
    let total_entries = read_u16_le(data, eocd_pos + 10)?;
    let cd_size = u64::from(read_u32_le(data, eocd_pos + 12)?);
    let cd_offset = u64::from(read_u32_le(data, eocd_pos + 16)?);

    if disk_no != 0
        || cd_disk != 0
        || entries_on_disk != total_entries
        || total_entries == u16::MAX
        || cd_size == u64::from(u32::MAX)
        || cd_offset == u64::from(u32::MAX)
    {
        return Err(ZipError::UnsupportedZipVariant);
    }

    let entry_count = usize::from(total_entries);
    if entry_count > limits.max_entries {
        return Err(ZipError::TooManyEntries {
            count: entry_count,
            limit: limits.max_entries,
        });
    }

    let cd_start = usize::try_from(cd_offset).map_err(|_| ZipError::CorruptedStructure)?;
    let cd_len = usize::try_from(cd_size).map_err(|_| ZipError::CorruptedStructure)?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .ok_or(ZipError::CorruptedStructure)?;
    if cd_end > eocd_pos || cd_end > data.len() {
        return Err(ZipError::CorruptedStructure);
    }

    Ok(EocdInfo {
        entry_count,
        cd_start,
        cd_end,
    })
}

fn parse_cd_entry(
    data: &[u8],
    cursor: usize,
    cd_end: usize,
    limits: ZipLimits,
    cumulative_uncompressed: &mut u64,
) -> Result<(ZipEntryMeta, usize), ZipError> {
    if cursor
        .checked_add(MIN_CD_ENTRY_LEN)
        .is_none_or(|end| end > cd_end)
    {
        return Err(ZipError::CorruptedStructure);
    }
    if read_u32_le(data, cursor)? != SIG_CENTRAL_DIR_HEADER {
        return Err(ZipError::CorruptedStructure);
    }

    let flags = read_u16_le(data, cursor + 8)?;
    let compression_method = read_u16_le(data, cursor + 10)?;
    let crc32 = read_u32_le(data, cursor + 16)?;
    let compressed_size = u64::from(read_u32_le(data, cursor + 20)?);
    let uncompressed_size = u64::from(read_u32_le(data, cursor + 24)?);
    let name_len = usize::from(read_u16_le(data, cursor + 28)?);
    let extra_len = usize::from(read_u16_le(data, cursor + 30)?);
    let comment_len = usize::from(read_u16_le(data, cursor + 32)?);
    let external_attrs = read_u32_le(data, cursor + 38)?;
    let local_header_offset = u64::from(read_u32_le(data, cursor + 42)?);

    if compressed_size == u64::from(u32::MAX)
        || uncompressed_size == u64::from(u32::MAX)
        || local_header_offset == u64::from(u32::MAX)
    {
        return Err(ZipError::UnsupportedZipVariant);
    }

    let name_start = cursor + MIN_CD_ENTRY_LEN;
    let name_end = name_start
        .checked_add(name_len)
        .ok_or(ZipError::CorruptedStructure)?;
    let next_cursor = name_end
        .checked_add(extra_len)
        .and_then(|v| v.checked_add(comment_len))
        .ok_or(ZipError::CorruptedStructure)?;
    if next_cursor > cd_end {
        return Err(ZipError::CorruptedStructure);
    }

    let raw_name_bytes = data
        .get(name_start..name_end)
        .ok_or(ZipError::CorruptedStructure)?;
    let raw_name = decode_zip_filename(raw_name_bytes, (flags & 0x0800) != 0);
    let (sanitized_raw, is_dir) = sanitize_zip_entry_path(&raw_name)?;
    let mut sanitized = Zeroizing::new(sanitized_raw);

    // Reject Windows reparse points (`0x0400`) and Unix symlinks/special device nodes regardless
    // of `version_made_by` host OS (`CR-003` / `EXT-27`).
    let unix_mode = (external_attrs >> 16) & 0o170_000;
    let is_win_reparse = (external_attrs & 0x0400) != 0;
    let is_unix_special = matches!(
        unix_mode,
        0o010_000 | 0o020_000 | 0o060_000 | 0o120_000 | 0o140_000
    );
    if is_win_reparse || is_unix_special {
        return Err(ZipError::SymlinkEntryRejected {
            name: sanitized.as_str().to_owned(),
        });
    }

    if !is_dir {
        enforce_entry_limits(
            &sanitized,
            compressed_size,
            uncompressed_size,
            limits,
            cumulative_uncompressed,
        )?;
    }

    let name = core::mem::take(&mut *sanitized);
    Ok((
        ZipEntryMeta {
            name,
            is_dir,
            compression_method,
            compressed_size,
            uncompressed_size,
            crc32,
            local_header_offset,
            flags,
        },
        next_cursor,
    ))
}

fn validate_non_overlapping_cd_spans(
    data: &[u8],
    entries: &[ZipEntryMeta],
    cd_offset: u64,
) -> Result<(), ZipError> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut spans: Vec<(u64, u64)> = Vec::with_capacity(entries.len());
    for entry in entries {
        let start = entry.local_header_offset;
        let lfh_off = usize::try_from(start).map_err(|_| ZipError::CorruptedStructure)?;
        if lfh_off
            .checked_add(MIN_LFH_LEN)
            .is_none_or(|end| end as u64 > cd_offset || end > data.len())
        {
            return Err(ZipError::CorruptedStructure);
        }
        if read_u32_le(data, lfh_off)? != SIG_LOCAL_FILE_HEADER {
            return Err(ZipError::CorruptedStructure);
        }
        let lfh_name_len = u64::from(read_u16_le(data, lfh_off + 26)?);
        let lfh_extra_len = u64::from(read_u16_le(data, lfh_off + 28)?);
        let exact_end = start
            .checked_add(MIN_LFH_LEN as u64)
            .and_then(|v| v.checked_add(lfh_name_len))
            .and_then(|v| v.checked_add(lfh_extra_len))
            .and_then(|v| v.checked_add(entry.compressed_size))
            .ok_or(ZipError::CorruptedStructure)?;
        if exact_end > cd_offset || exact_end > (data.len() as u64) {
            return Err(ZipError::CorruptedStructure);
        }
        spans.push((start, exact_end));
    }
    spans.sort_unstable();
    for pair in spans.windows(2) {
        let Some((&(_, prev_end), &(cur_start, _))) = pair.first().zip(pair.get(1)) else {
            continue;
        };
        if cur_start < prev_end {
            return Err(ZipError::CorruptedStructure);
        }
    }
    Ok(())
}

fn enforce_entry_limits(
    name: &str,
    compressed_size: u64,
    uncompressed_size: u64,
    limits: ZipLimits,
    cumulative_uncompressed: &mut u64,
) -> Result<(), ZipError> {
    if uncompressed_size > limits.max_entry_bytes {
        return Err(ZipError::EntryTooLarge {
            name: name.to_owned(),
            size: uncompressed_size,
            limit: limits.max_entry_bytes,
        });
    }
    *cumulative_uncompressed = cumulative_uncompressed
        .checked_add(uncompressed_size)
        .ok_or(ZipError::TotalSizeExceeded {
            total: u64::MAX,
            limit: limits.max_total_bytes,
        })?;
    if *cumulative_uncompressed > limits.max_total_bytes {
        return Err(ZipError::TotalSizeExceeded {
            total: *cumulative_uncompressed,
            limit: limits.max_total_bytes,
        });
    }
    check_compression_ratio(
        name,
        compressed_size,
        uncompressed_size,
        limits.max_compression_ratio,
    )
}

fn locate_entry_payload<'a>(data: &'a [u8], entry: &ZipEntryMeta) -> Result<&'a [u8], ZipError> {
    let lfh_off =
        usize::try_from(entry.local_header_offset).map_err(|_| ZipError::CorruptedStructure)?;
    if lfh_off
        .checked_add(MIN_LFH_LEN)
        .is_none_or(|end| end > data.len())
    {
        return Err(ZipError::CorruptedStructure);
    }
    if read_u32_le(data, lfh_off)? != SIG_LOCAL_FILE_HEADER {
        return Err(ZipError::CorruptedStructure);
    }

    let lfh_name_len = usize::from(read_u16_le(data, lfh_off + 26)?);
    let lfh_extra_len = usize::from(read_u16_le(data, lfh_off + 28)?);
    let data_start = lfh_off
        .checked_add(MIN_LFH_LEN)
        .and_then(|v| v.checked_add(lfh_name_len))
        .and_then(|v| v.checked_add(lfh_extra_len))
        .ok_or(ZipError::CorruptedStructure)?;
    let comp_len =
        usize::try_from(entry.compressed_size).map_err(|_| ZipError::CorruptedStructure)?;
    let data_end = data_start
        .checked_add(comp_len)
        .ok_or(ZipError::CorruptedStructure)?;
    data.get(data_start..data_end)
        .ok_or(ZipError::CorruptedStructure)
}

fn decompress_entry_payload(
    compressed: &[u8],
    entry: &ZipEntryMeta,
    limits: ZipLimits,
) -> Result<Zeroizing<Vec<u8>>, ZipError> {
    match entry.compression_method {
        METHOD_STORED => {
            if entry.compressed_size != entry.uncompressed_size {
                return Err(ZipError::SizeMismatch {
                    name: entry.name.clone(),
                    expected: entry.uncompressed_size,
                    actual: entry.compressed_size,
                });
            }
            if entry.uncompressed_size > limits.max_entry_bytes {
                return Err(ZipError::EntryTooLarge {
                    name: entry.name.clone(),
                    size: entry.uncompressed_size,
                    limit: limits.max_entry_bytes,
                });
            }
            Ok(Zeroizing::new(compressed.to_vec()))
        }
        METHOD_DEFLATE => inflate_bounded(
            compressed,
            &entry.name,
            entry.compressed_size,
            entry.uncompressed_size,
            limits,
        ),
        other => Err(ZipError::UnsupportedCompressionMethod {
            name: entry.name.clone(),
            method: other,
        }),
    }
}

fn verify_decompressed_entry(
    plain_buf: &mut Zeroizing<Vec<u8>>,
    entry: &ZipEntryMeta,
    limits: ZipLimits,
) -> Result<(), ZipError> {
    let actual_len = plain_buf.len() as u64;
    if actual_len != entry.uncompressed_size {
        plain_buf.zeroize();
        return Err(ZipError::SizeMismatch {
            name: entry.name.clone(),
            expected: entry.uncompressed_size,
            actual: actual_len,
        });
    }
    check_compression_ratio(
        &entry.name,
        entry.compressed_size,
        actual_len,
        limits.max_compression_ratio,
    )?;

    let computed_crc = crc32fast::hash(plain_buf);
    if computed_crc != entry.crc32 {
        plain_buf.zeroize();
        return Err(ZipError::CrcMismatch {
            name: entry.name.clone(),
        });
    }
    Ok(())
}

/// Validates and normalizes a ZIP entry path according to `CR-003` anti-zip-slip rules.
///
/// Returns `(normalized_path, is_directory)`.
///
/// # Errors
/// Returns [`ZipError::UnsafePath`] for absolute paths, drive prefixes, `..` traversal, NUL bytes,
/// or control characters.
pub fn sanitize_zip_entry_path(raw: &str) -> Result<(String, bool), ZipError> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ZipError::UnsafePath {
            raw_path: raw.to_owned(),
        });
    }
    let mut replaced = Zeroizing::new(String::with_capacity(raw.len()));
    for ch in raw.chars() {
        replaced.push(if ch == '\\' { '/' } else { ch });
    }
    if replaced.starts_with('/') || replaced.contains(':') {
        return Err(ZipError::UnsafePath {
            raw_path: raw.to_owned(),
        });
    }
    let is_dir = replaced.ends_with('/');
    let trimmed = replaced.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ZipError::UnsafePath {
            raw_path: raw.to_owned(),
        });
    }

    let mut clean_parts: Vec<&str> = Vec::new();
    let mut exact_len = usize::from(is_dir);
    for part in trimmed.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with('.')
            || part.ends_with(' ')
            || part
                .bytes()
                .any(|b| matches!(b, b'<' | b'>' | b'"' | b'|' | b'?' | b'*'))
        {
            return Err(ZipError::UnsafePath {
                raw_path: raw.to_owned(),
            });
        }
        let stem = part.split('.').next().unwrap_or("").trim_end_matches(' ');
        if is_windows_reserved_stem(stem) {
            return Err(ZipError::UnsafePath {
                raw_path: raw.to_owned(),
            });
        }
        if !clean_parts.is_empty() {
            exact_len = exact_len.saturating_add(1);
        }
        exact_len = exact_len.saturating_add(part.len());
        clean_parts.push(part);
    }

    let mut joined = String::with_capacity(exact_len);
    for (idx, part) in clean_parts.iter().enumerate() {
        if idx > 0 {
            joined.push('/');
        }
        joined.push_str(part);
    }
    if is_dir {
        joined.push('/');
    }
    Ok((joined, is_dir))
}

pub(crate) fn is_windows_reserved_stem_pub(stem: &str) -> bool {
    is_windows_reserved_stem(stem)
}

/// Returns `true` if `stem` matches a reserved Windows DOS/Win32 device name (`CRT-31`, `CRT6-L07`, `CRT7-L10`).
///
/// Covers `CON`/`PRN`/`AUX`/`NUL`/`CONIN$`/`CONOUT$`/`CLOCK$`, `COM0..COM9`, `LPT0..LPT9`, and
/// all 6 Microsoft Unicode superscript stems (`COM¹..³`, `LPT¹..³`).
#[must_use]
pub fn is_windows_reserved_stem(stem: &str) -> bool {
    // CRT-31 / CRT6-L07: Include `CONIN$`, `CONOUT$`, `CLOCK$` and Microsoft's 6 Unicode
    // superscript DOS device stems (`COM¹..³`, `LPT¹..³`) alongside classic DOS/Win32 devices.
    const RESERVED: [&str; 27] = [
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM0", "COM1", "COM2", "COM3",
        "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4",
        "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.iter().any(|r| stem.eq_ignore_ascii_case(r)) {
        return true;
    }
    if let Some((prefix, suffix)) = stem.split_at_checked(3) {
        if (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
            && matches!(suffix, "\u{00B9}" | "\u{00B2}" | "\u{00B3}")
        {
            return true;
        }
    }
    false
}

const ZEROIZING_SEGMENT_BYTES: usize = 64 * 1024;

pub(crate) struct SegmentedZeroizingBuffer {
    segments: Vec<Zeroizing<Vec<u8>>>,
    total_len: usize,
}

impl SegmentedZeroizingBuffer {
    pub(crate) const fn new() -> Self {
        Self {
            segments: Vec::new(),
            total_len: 0,
        }
    }

    pub(crate) const fn len(&self) -> usize {
        self.total_len
    }

    pub(crate) fn push_slice(&mut self, mut data: &[u8]) -> Result<(), ZipError> {
        while !data.is_empty() {
            let need_new = self
                .segments
                .last()
                .is_none_or(|seg| seg.len() >= ZEROIZING_SEGMENT_BYTES);
            if need_new {
                self.segments
                    .push(Zeroizing::new(Vec::with_capacity(ZEROIZING_SEGMENT_BYTES)));
            }
            let Some(seg) = self.segments.last_mut() else {
                return Err(ZipError::BuildFailed(String::from(
                    "segment allocation failed",
                )));
            };
            let avail = ZEROIZING_SEGMENT_BYTES.saturating_sub(seg.len());
            let take = avail.min(data.len());
            let (head, tail) = data.split_at(take);
            seg.extend_from_slice(head);
            self.total_len = self
                .total_len
                .checked_add(take)
                .ok_or_else(|| ZipError::BuildFailed(String::from("buffer size overflow")))?;
            data = tail;
        }
        Ok(())
    }

    pub(crate) fn into_exact_zeroizing(mut self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.total_len));
        for seg in &mut self.segments {
            out.extend_from_slice(seg);
            seg.zeroize();
        }
        self.segments.clear();
        self.total_len = 0;
        out
    }

    pub(crate) fn zeroize_all(&mut self) {
        for seg in &mut self.segments {
            seg.zeroize();
        }
        self.segments.clear();
        self.total_len = 0;
    }
}

impl Drop for SegmentedZeroizingBuffer {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

/// Static pre-compressed raw DEFLATE stream (`wbits=-15`) that expands to exactly `32,768` zero
/// bytes (`miniz_oxide` `TINFL_LZ_DICT_SIZE`), used by [`ScrubbingDecompress::drop`] to
/// deterministically overwrite the entire 32 KiB sliding dictionary before heap deallocation.
const ZERO_32K_RAW_DEFLATE: [u8; 46] = [
    237, 193, 1, 1, 0, 0, 0, 128, 144, 254, 175, 238, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 24,
];

/// RAII guard over `flate2::Decompress` (`miniz_oxide::InflateState`) that deterministically
/// scrubs the entire 32 KiB sliding dictionary ring buffer on ALL exit paths (`KB-06-R4-01`).
pub(crate) struct ScrubbingDecompress {
    pub(crate) inner: Decompress,
}

impl ScrubbingDecompress {
    pub(crate) fn new() -> Self {
        Self {
            inner: Decompress::new(false),
        }
    }
}

impl Drop for ScrubbingDecompress {
    fn drop(&mut self) {
        // 1. Reset internal InflateState (calls FullReset -> zeros dict[32768] + decomp).
        self.inner.reset(false);
        // 2. Actively decompress 32,768 zero bytes and observe output via `black_box` so LTO
        //    cannot dead-store-eliminate writes into the 32 KiB dictionary ring buffer.
        let mut scratch = Zeroizing::new([0u8; 4096]);
        let mut in_pos = 0usize;
        for _ in 0..32 {
            let before_in = self.inner.total_in();
            let before_out = self.inner.total_out();
            let rem = ZERO_32K_RAW_DEFLATE.get(in_pos..).unwrap_or(&[]);
            let res = self
                .inner
                .decompress(rem, scratch.as_mut_slice(), FlushDecompress::None);
            let consumed =
                usize::try_from(self.inner.total_in().saturating_sub(before_in)).unwrap_or(0);
            let produced =
                usize::try_from(self.inner.total_out().saturating_sub(before_out)).unwrap_or(0);
            in_pos = in_pos.saturating_add(consumed);
            if produced > 0 {
                if let Some(out) = scratch.get(..produced) {
                    std::hint::black_box(out);
                }
            }
            match res {
                Ok(Status::StreamEnd) | Err(_) => break,
                Ok(Status::Ok | Status::BufError) if consumed == 0 && produced == 0 => break,
                Ok(Status::Ok | Status::BufError) => {}
            }
        }
        // 3. Final reset + escape barrier + compiler fence before Box<InflateState> is freed.
        self.inner.reset(false);
        std::hint::black_box(&mut self.inner);
        compiler_fence(Ordering::SeqCst);
        scratch.zeroize();
    }
}

/// RAII guard over `flate2::Compress` (`miniz_oxide::CompressorOxide`) that deterministically
/// scrubs the entire 32 KiB lookbehind dictionary, 64 KiB LZ code buffer, and output staging
/// buffer on ALL exit paths (`KB-06-R4-01`).
pub(crate) struct ScrubbingCompress {
    pub(crate) inner: Compress,
}

impl ScrubbingCompress {
    pub(crate) fn new(level: Compression) -> Self {
        Self {
            inner: Compress::new(level, false),
        }
    }
}

impl Drop for ScrubbingCompress {
    fn drop(&mut self) {
        // 1. Reset CompressorOxide (zeros HashBuffers::dict, next, hash, lz.codes, local_buf).
        self.inner.reset();
        // 2. Actively compress > 33 KiB (9 * 4096 = 36,864 B > LZ_DICT_FULL_SIZE) of zero bytes
        //    and observe compressed output via `black_box` to defeat LTO dead-store elimination.
        let zeros = [0u8; 4096];
        let mut out = Zeroizing::new([0u8; 4096]);
        for iter in 0..10 {
            let is_last = iter == 9;
            let input: &[u8] = if is_last { &[] } else { &zeros };
            let flush = if is_last {
                FlushCompress::Finish
            } else {
                FlushCompress::None
            };
            let mut pos = 0usize;
            for _ in 0..8 {
                let before_in = self.inner.total_in();
                let before_out = self.inner.total_out();
                let rem = input.get(pos..).unwrap_or(&[]);
                let res = self.inner.compress(rem, out.as_mut_slice(), flush);
                let consumed =
                    usize::try_from(self.inner.total_in().saturating_sub(before_in)).unwrap_or(0);
                let produced =
                    usize::try_from(self.inner.total_out().saturating_sub(before_out)).unwrap_or(0);
                pos = pos.saturating_add(consumed);
                if produced > 0 {
                    if let Some(slice) = out.get(..produced) {
                        std::hint::black_box(slice);
                    }
                }
                match res {
                    Ok(Status::StreamEnd) | Err(_) => break,
                    Ok(Status::Ok | Status::BufError) => {
                        if (!is_last && pos >= input.len()) || (consumed == 0 && produced == 0) {
                            break;
                        }
                    }
                }
            }
        }
        // 3. Final reset + escape barrier + compiler fence before Box<CompressorOxide> is freed.
        self.inner.reset();
        std::hint::black_box(&mut self.inner);
        compiler_fence(Ordering::SeqCst);
        out.zeroize();
    }
}

struct PreparedZipEntry {
    name: Zeroizing<Vec<u8>>,
    method: u16,
    crc32: u32,
    payload: Zeroizing<Vec<u8>>,
    comp_len: u32,
    uncomp_len: u32,
}

impl Drop for PreparedZipEntry {
    fn drop(&mut self) {
        self.name.zeroize();
        self.payload.zeroize();
    }
}

struct CdBuildRecord {
    name: Zeroizing<Vec<u8>>,
    method: u16,
    crc32: u32,
    comp_len: u32,
    uncomp_len: u32,
    local_offset: u32,
}

impl Drop for CdBuildRecord {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

/// Builds a standard ZIP archive strictly in memory into [`Zeroizing<Vec<u8>>`].
///
/// Uses Deflate compression when `compress` is `true` (falling back to Store for tiny inputs).
/// Pre-computes exact output size so the output buffer NEVER reallocates while holding plaintext.
///
/// # Errors
/// Returns [`ZipError`] if any entry path violates `CR-003`, sizes exceed 32-bit standard ZIP
/// bounds, or Deflate encoding fails.
pub fn build_zip_in_memory(
    entries: &[(&str, &[u8])],
    compress: bool,
) -> Result<Zeroizing<Vec<u8>>, ZipError> {
    if entries.len() >= usize::from(u16::MAX) {
        return Err(ZipError::BuildFailed(String::from("too many ZIP entries")));
    }

    let mut prepared: Vec<PreparedZipEntry> = Vec::with_capacity(entries.len());
    let mut total_bytes: usize = MIN_EOCD_LEN;

    for &(raw_name, content) in entries {
        let (safe_name, is_dir) = sanitize_zip_entry_path(raw_name)?;
        if is_dir {
            continue;
        }
        let name_bytes = Zeroizing::new(safe_name.into_bytes());
        let _ = u16::try_from(name_bytes.len())
            .map_err(|_| ZipError::BuildFailed(String::from("entry name too long")))?;
        let uncomp_len = u32::try_from(content.len())
            .map_err(|_| ZipError::BuildFailed(String::from("entry exceeds 4 GiB")))?;
        let crc32 = crc32fast::hash(content);
        let (method, payload) = encode_entry_payload(content, compress)?;
        let comp_len = u32::try_from(payload.len())
            .map_err(|_| ZipError::BuildFailed(String::from("compressed entry exceeds 4 GiB")))?;

        let entry_total = MIN_LFH_LEN
            .checked_add(name_bytes.len())
            .and_then(|n| n.checked_add(payload.len()))
            .and_then(|n| n.checked_add(MIN_CD_ENTRY_LEN))
            .and_then(|n| n.checked_add(name_bytes.len()))
            .ok_or_else(|| ZipError::BuildFailed(String::from("archive exceeds memory bounds")))?;
        total_bytes = total_bytes
            .checked_add(entry_total)
            .ok_or_else(|| ZipError::BuildFailed(String::from("archive exceeds memory bounds")))?;

        prepared.push(PreparedZipEntry {
            name: name_bytes,
            method,
            crc32,
            payload,
            comp_len,
            uncomp_len,
        });
    }

    let mut out = Zeroizing::new(Vec::with_capacity(total_bytes));
    let mut cd_records = Vec::with_capacity(prepared.len());

    for mut entry in prepared {
        let local_offset = u32::try_from(out.len())
            .map_err(|_| ZipError::BuildFailed(String::from("archive exceeds 4 GiB")))?;
        let name_len_u16 = u16::try_from(entry.name.len())
            .map_err(|_| ZipError::BuildFailed(String::from("entry name too long")))?;
        out.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry.crc32.to_le_bytes());
        out.extend_from_slice(&entry.comp_len.to_le_bytes());
        out.extend_from_slice(&entry.uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len_u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry.name);
        out.extend_from_slice(&entry.payload);
        entry.payload.zeroize();

        let name_for_cd = Zeroizing::new(entry.name.to_vec());
        cd_records.push(CdBuildRecord {
            name: name_for_cd,
            method: entry.method,
            crc32: entry.crc32,
            comp_len: entry.comp_len,
            uncomp_len: entry.uncomp_len,
            local_offset,
        });
    }

    append_central_dir_and_eocd(&mut out, &cd_records)?;
    Ok(out)
}

pub(crate) fn encode_entry_payload(
    content: &[u8],
    compress: bool,
) -> Result<(u16, Zeroizing<Vec<u8>>), ZipError> {
    if compress && content.len() > 32 {
        let mut enc = ScrubbingCompress::new(Compression::default());
        let mut segments = SegmentedZeroizingBuffer::new();
        let mut out_chunk = Zeroizing::new([0u8; 16 * 1024]);
        let mut in_pos = 0usize;
        loop {
            let before_in = enc.inner.total_in();
            let before_out = enc.inner.total_out();
            let rem_in = content.get(in_pos..).unwrap_or(&[]);
            let flush = if rem_in.is_empty() {
                FlushCompress::Finish
            } else {
                FlushCompress::None
            };
            let status = enc
                .inner
                .compress(rem_in, out_chunk.as_mut_slice(), flush)
                .map_err(|e| ZipError::BuildFailed(e.to_string()))?;
            let consumed =
                usize::try_from(enc.inner.total_in().saturating_sub(before_in)).unwrap_or(0);
            let produced =
                usize::try_from(enc.inner.total_out().saturating_sub(before_out)).unwrap_or(0);
            in_pos = in_pos.saturating_add(consumed);
            if produced > 0 {
                if let Some(slice) = out_chunk.get(..produced) {
                    segments.push_slice(slice)?;
                }
            }
            match status {
                Status::StreamEnd => break,
                Status::Ok | Status::BufError => {
                    if consumed == 0 && produced == 0 && rem_in.is_empty() {
                        segments.zeroize_all();
                        return Err(ZipError::BuildFailed(String::from(
                            "stalled DEFLATE encoder",
                        )));
                    }
                }
            }
        }
        if segments.len() < content.len() {
            return Ok((METHOD_DEFLATE, segments.into_exact_zeroizing()));
        }
        segments.zeroize_all();
    }
    Ok((METHOD_STORED, Zeroizing::new(content.to_vec())))
}

fn append_central_dir_and_eocd(
    out: &mut Vec<u8>,
    cd_records: &[CdBuildRecord],
) -> Result<(), ZipError> {
    let cd_offset = u32::try_from(out.len())
        .map_err(|_| ZipError::BuildFailed(String::from("archive exceeds 4 GiB")))?;

    for rec in cd_records {
        let name_len_u16 = u16::try_from(rec.name.len())
            .map_err(|_| ZipError::BuildFailed(String::from("entry name too long")))?;
        out.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&rec.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&rec.crc32.to_le_bytes());
        out.extend_from_slice(&rec.comp_len.to_le_bytes());
        out.extend_from_slice(&rec.uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len_u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&rec.local_offset.to_le_bytes());
        out.extend_from_slice(&rec.name);
    }

    let cd_end = u32::try_from(out.len())
        .map_err(|_| ZipError::BuildFailed(String::from("archive exceeds 4 GiB")))?;
    let cd_size = cd_end.saturating_sub(cd_offset);
    let count_u16 = u16::try_from(cd_records.len())
        .map_err(|_| ZipError::BuildFailed(String::from("too many ZIP entries")))?;

    out.extend_from_slice(&SIG_EOCD.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count_u16.to_le_bytes());
    out.extend_from_slice(&count_u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(())
}

fn inflate_bounded(
    compressed: &[u8],
    entry_name: &str,
    compressed_size: u64,
    declared_uncompressed: u64,
    limits: ZipLimits,
) -> Result<Zeroizing<Vec<u8>>, ZipError> {
    let hard_cap = limits
        .max_entry_bytes
        .min(declared_uncompressed.saturating_add(1));
    let mut decoder = ScrubbingDecompress::new();
    let mut segments = SegmentedZeroizingBuffer::new();
    let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
    let mut in_pos = 0usize;

    loop {
        let before_in = decoder.inner.total_in();
        let before_out = decoder.inner.total_out();
        let rem_in = compressed.get(in_pos..).unwrap_or(&[]);
        let status = decoder
            .inner
            .decompress(rem_in, chunk.as_mut_slice(), FlushDecompress::None)
            .map_err(|e| ZipError::DecompressFailed {
                name: entry_name.to_owned(),
                reason: e.to_string(),
            })?;
        let consumed =
            usize::try_from(decoder.inner.total_in().saturating_sub(before_in)).unwrap_or(0);
        let produced =
            usize::try_from(decoder.inner.total_out().saturating_sub(before_out)).unwrap_or(0);
        in_pos = in_pos.saturating_add(consumed);

        if produced > 0 {
            let new_len = (segments.len() as u64).saturating_add(produced as u64);
            if new_len > limits.max_entry_bytes {
                segments.zeroize_all();
                return Err(ZipError::EntryTooLarge {
                    name: entry_name.to_owned(),
                    size: new_len,
                    limit: limits.max_entry_bytes,
                });
            }
            if new_len > hard_cap {
                segments.zeroize_all();
                return Err(ZipError::SizeMismatch {
                    name: entry_name.to_owned(),
                    expected: declared_uncompressed,
                    actual: new_len,
                });
            }
            check_compression_ratio(
                entry_name,
                compressed_size,
                new_len,
                limits.max_compression_ratio,
            )?;
            if let Some(slice) = chunk.get(..produced) {
                segments.push_slice(slice)?;
            }
        }
        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                if consumed == 0 && produced == 0 {
                    segments.zeroize_all();
                    return Err(ZipError::DecompressFailed {
                        name: entry_name.to_owned(),
                        reason: String::from("truncated or stalled DEFLATE stream"),
                    });
                }
            }
        }
    }
    Ok(segments.into_exact_zeroizing())
}

pub(crate) fn check_compression_ratio(
    entry_name: &str,
    compressed: u64,
    uncompressed: u64,
    max_ratio: u64,
) -> Result<(), ZipError> {
    if uncompressed == 0 || max_ratio == 0 {
        return Ok(());
    }
    if compressed == 0 {
        return Err(ZipError::CompressionRatioExceeded {
            name: entry_name.to_owned(),
            ratio: u64::MAX,
            limit: max_ratio,
        });
    }
    if uncompressed < RATIO_MIN_UNCOMPRESSED_THRESHOLD {
        return Ok(());
    }
    let ratio = uncompressed / compressed;
    if ratio > max_ratio {
        return Err(ZipError::CompressionRatioExceeded {
            name: entry_name.to_owned(),
            ratio,
            limit: max_ratio,
        });
    }
    Ok(())
}

const fn strip_trailing_bytes(mut data: &[u8], byte: u8) -> &[u8] {
    while let Some((&last, rest)) = data.split_last() {
        if last == byte {
            data = rest;
        } else {
            break;
        }
    }
    data
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < MIN_EOCD_LEN {
        return None;
    }
    let min_pos = data.len().saturating_sub(MAX_EOCD_SEARCH);
    let max_pos = data.len() - MIN_EOCD_LEN;
    for pos in (min_pos..=max_pos).rev() {
        if read_u32_le(data, pos).ok() == Some(SIG_EOCD) {
            let comment_len = usize::from(read_u16_le(data, pos + 20).ok()?);
            if pos + MIN_EOCD_LEN + comment_len == data.len() {
                return Some(pos);
            }
        }
    }
    None
}

pub(crate) fn decode_zip_filename(raw: &[u8], utf8_flag: bool) -> Zeroizing<String> {
    if utf8_flag {
        return Zeroizing::new(String::from_utf8_lossy(raw).into_owned());
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        return Zeroizing::new(s.to_owned());
    }
    let mut out = Zeroizing::new(String::with_capacity(raw.len().saturating_mul(2)));
    for &b in raw {
        out.push(if b < 0x80 {
            char::from(b)
        } else {
            cp866_to_char(b)
        });
    }
    out
}

const fn cp866_to_char(b: u8) -> char {
    match b {
        0x80..=0xAF => match char::from_u32(0x0410 + (b as u32 - 0x80)) {
            Some(c) => c,
            None => '\u{FFFD}',
        },
        0xE0..=0xEF => match char::from_u32(0x0440 + (b as u32 - 0xE0)) {
            Some(c) => c,
            None => '\u{FFFD}',
        },
        0xF0 => 'Ё',
        0xF1 => 'ё',
        _ => '\u{FFFD}',
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, ZipError> {
    let slice = data
        .get(off..off.checked_add(2).ok_or(ZipError::CorruptedStructure)?)
        .ok_or(ZipError::CorruptedStructure)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| ZipError::CorruptedStructure)?;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, ZipError> {
    let slice = data
        .get(off..off.checked_add(4).ok_or(ZipError::CorruptedStructure)?)
        .ok_or(ZipError::CorruptedStructure)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| ZipError::CorruptedStructure)?;
    Ok(u32::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_roundtrip_and_trailing_0x7f_strip_work_in_locked_ram() {
        let payload = "Секретный текст для проверки ZIP в RAM!".repeat(20);
        let zip_bytes = build_zip_in_memory(
            &[
                ("docs/secret.txt", payload.as_bytes()),
                ("tiny.bin", b"ABCD"),
            ],
            true,
        )
        .expect("build zip");

        let archive = SecureZipArchive::parse(&zip_bytes, ZipLimits::default()).expect("parse zip");
        assert_eq!(archive.entries().len(), 2);
        assert_eq!(archive.detect_ooxml_kind(), None);
        let extracted = archive
            .read_entry_by_name("docs/secret.txt")
            .expect("extract");
        assert_eq!(extracted.as_bytes(), payload.as_bytes());
        assert_eq!(
            archive
                .read_entry_by_name("tiny.bin")
                .expect("tiny")
                .as_bytes(),
            b"ABCD"
        );

        let mut padded = zip_bytes.to_vec();
        padded.extend_from_slice(&[0x7F; 53]);
        assert!(SecureZipArchive::parse(&padded, ZipLimits::default()).is_err());
        let limits_pad = ZipLimits {
            strip_trailing_byte: Some(0x7F),
            ..ZipLimits::default()
        };
        let archive2 = SecureZipArchive::parse(&padded, limits_pad).expect("parse padded zip");
        assert_eq!(
            archive2
                .read_entry_by_name("docs/secret.txt")
                .expect("extract padded")
                .as_bytes(),
            payload.as_bytes()
        );
    }

    #[test]
    fn cr003_rejects_zip_slip_and_zip_bomb() {
        for bad in [
            "../evil.txt",
            "a/../../evil.txt",
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "C:evil.txt",
            "dir/./file.txt",
            "bad\0name.txt",
        ] {
            assert!(
                matches!(
                    sanitize_zip_entry_path(bad),
                    Err(ZipError::UnsafePath { .. })
                ),
                "expected zip-slip rejection for {bad:?}"
            );
        }

        let bomb_plain = vec![0u8; 2 * 1024 * 1024];
        let bomb_zip = build_zip_in_memory(&[("bomb.bin", &bomb_plain)], true).expect("build bomb");
        let parsed = SecureZipArchive::parse(&bomb_zip, ZipLimits::default());
        assert!(
            matches!(parsed, Err(ZipError::CompressionRatioExceeded { .. })),
            "expected zip-bomb rejection, got err={:?}",
            parsed.err()
        );

        let strict_limits = ZipLimits {
            max_entry_bytes: 128,
            ..ZipLimits::default()
        };
        let big = vec![0x42u8; 512];
        let big_zip = build_zip_in_memory(&[("big.bin", &big)], false).expect("build big");
        assert!(matches!(
            SecureZipArchive::parse(&big_zip, strict_limits),
            Err(ZipError::EntryTooLarge { .. })
        ));
    }

    #[test]
    fn kb06_05_cr003_rejects_windows_reserved_names_trailing_dot_space_and_illegal_chars() {
        for bad in [
            "CON",
            "con.txt",
            "nested/NUL.bin",
            "PRN",
            "AUX.log",
            "COM1",
            "nested/com9.dat",
            "LPT1",
            "lpt9.txt",
            "dir/trailing_dot.",
            "dir/trailing_space ",
            "dir/bad<char.txt",
            "dir/bad>char.txt",
            "dir/bad\"char.txt",
            "dir/bad|char.txt",
            "dir/bad?char.txt",
            "dir/bad*char.txt",
        ] {
            assert!(
                matches!(
                    sanitize_zip_entry_path(bad),
                    Err(ZipError::UnsafePath { .. })
                ),
                "expected KB-06-05 Windows path rejection for {bad:?}"
            );
        }
        // Legitimate names containing reserved prefixes as substrings must still pass.
        assert!(sanitize_zip_entry_path("docs/console_log.txt").is_ok());
        assert!(sanitize_zip_entry_path("docs/com10_notes.txt").is_ok());
    }

    #[test]
    fn kb06_04_inflate_over_1_mib_chunked_zeroizing_and_exact_zip_build_roundtrip() {
        // 1.5 MiB moderately compressible payload (ratio well under 100x CR-003 limit).
        let mut payload = vec![0u8; 1_572_864];
        let mut state: u32 = 0x1357_9BDF;
        for (i, b) in payload.iter_mut().enumerate() {
            if i % 64 < 32 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (state >> 24) as u8;
            } else {
                *b = b'A';
            }
        }
        let zip_bytes = build_zip_in_memory(
            &[("large/blob.bin", &payload), ("meta/note.txt", b"ok")],
            true,
        )
        .expect("build >1MiB zip");
        let archive =
            SecureZipArchive::parse(&zip_bytes, ZipLimits::default()).expect("parse >1MiB zip");
        let extracted = archive
            .read_entry_by_name("large/blob.bin")
            .expect("inflate >1MiB entry");
        assert_eq!(extracted.as_bytes(), payload.as_slice());
    }

    #[test]
    fn kb06_r3_02_sanitize_zip_entry_path_dir_backslash_and_archive_drop() {
        let (norm, is_dir) =
            sanitize_zip_entry_path(r"secret_dir\sub_folder\").expect("normalize backslash dir");
        assert_eq!(norm, "secret_dir/sub_folder/");
        assert!(is_dir);

        let zip_bytes = build_zip_in_memory(
            &[("folder_secret/inner_canary_998877.txt", b"payload")],
            true,
        )
        .expect("build zip");
        let archive = SecureZipArchive::parse(&zip_bytes, ZipLimits::default()).expect("parse zip");
        assert_eq!(archive.entries().len(), 1);
        assert_eq!(
            archive.find_entry_index(r"folder_secret\inner_canary_998877.txt"),
            Some(0)
        );
        drop(archive);
    }

    #[test]
    fn kb06_r4_01_deflate_scrub_guards_zero_32k_stream_and_error_paths() {
        // 1. Verify ZERO_32K_RAW_DEFLATE expands to exactly 32,768 zero bytes.
        let inflated = inflate_bounded(
            &ZERO_32K_RAW_DEFLATE,
            "zero32k.bin",
            ZERO_32K_RAW_DEFLATE.len() as u64,
            32_768,
            ZipLimits::default(),
        )
        .expect("inflate ZERO_32K_RAW_DEFLATE");
        assert_eq!(inflated.len(), 32_768);
        assert!(inflated.iter().all(|&b| b == 0));

        // 2. Verify compress + decompress round-trip of DEFLATE-compressed XML-like payload
        //    and truncated-stream error-path cleanup.
        let mut xml_payload = Zeroizing::new(Vec::new());
        for i in 0..120 {
            xml_payload.extend_from_slice(
                format!("<w:t>CANARY_DEFLATE_SCRUB_{i:04}_SECRET_DATA</w:t>").as_bytes(),
            );
        }
        let zip_bytes = build_zip_in_memory(&[("word/document.xml", xml_payload.as_slice())], true)
            .expect("build deflated zip");
        let archive = SecureZipArchive::parse(&zip_bytes, ZipLimits::default()).expect("parse zip");
        let extracted = archive
            .read_entry_by_name("word/document.xml")
            .expect("inflate document.xml");
        assert_eq!(extracted.as_bytes(), xml_payload.as_slice());

        // Truncated DEFLATE stream must fail cleanly (and Drop scrubs InflateState).
        let trunc = inflate_bounded(
            &ZERO_32K_RAW_DEFLATE[..8],
            "trunc.bin",
            8,
            32_768,
            ZipLimits::default(),
        );
        assert!(matches!(trunc, Err(ZipError::DecompressFailed { .. })));
    }

    #[test]
    fn ext27_secure_zip_rejects_windows_reparse_host_os_zero_symlink_and_fifo() {
        let base_zip = build_zip_in_memory(&[("link_target.txt", b"hello")], false)
            .expect("build base store zip");
        // Locate Central Directory header signature `PK\x01\x02`.
        let cd_pos = base_zip
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("find CD header");

        for (label, host_os, ext_attrs) in [
            ("win_reparse", 0u8, 0x0400u32),
            ("host_os_0_unix_symlink", 0u8, 0o120_777u32 << 16),
            ("unix_fifo", 3u8, 0o010_644u32 << 16),
        ] {
            let mut mutated = base_zip.clone();
            mutated[cd_pos + 4] = 20;
            mutated[cd_pos + 5] = host_os;
            mutated[cd_pos + 38..cd_pos + 42].copy_from_slice(&ext_attrs.to_le_bytes());
            let err = SecureZipArchive::parse(&mutated, ZipLimits::default())
                .err()
                .unwrap_or_else(|| panic!("{label}: expected SymlinkEntryRejected"));
            assert!(
                matches!(err, ZipError::SymlinkEntryRejected { .. }),
                "{label}: expected SymlinkEntryRejected, got {err:?}"
            );
        }
    }

    #[test]
    fn ext_final_04_secure_zip_rejects_overlapping_and_duplicate_cd_spans() {
        // Build a valid 2-entry ZIP and point the second CD entry's local_header_offset to 0
        // (overlapping entry 0) — must fail closed with CorruptedStructure (`EXT-FINAL-04`).
        let base_zip = build_zip_in_memory(
            &[
                ("a.txt", b"payload_one_0123456789"),
                ("b.txt", b"payload_two_9876543210"),
            ],
            false,
        )
        .expect("build 2-entry zip");
        let cd_positions: Vec<usize> = base_zip
            .windows(4)
            .enumerate()
            .filter_map(|(i, w)| (w == b"PK\x01\x02").then_some(i))
            .collect();
        assert_eq!(cd_positions.len(), 2);

        let mut dup_offset_zip = base_zip.clone();
        let second_cd = cd_positions[1];
        dup_offset_zip[second_cd + 42..second_cd + 46].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            matches!(
                SecureZipArchive::parse(&dup_offset_zip, ZipLimits::default()),
                Err(ZipError::CorruptedStructure)
            ),
            "duplicate local_header_offset = 0 must be rejected"
        );

        // Also test a span extending past cd_start.
        let mut oob_span_zip = base_zip.clone();
        let bad_offset = u32::try_from(cd_positions[0].saturating_sub(10)).expect("u32");
        oob_span_zip[second_cd + 42..second_cd + 46].copy_from_slice(&bad_offset.to_le_bytes());
        assert!(
            matches!(
                SecureZipArchive::parse(&oob_span_zip, ZipLimits::default()),
                Err(ZipError::CorruptedStructure)
            ),
            "CD entry span extending past cd_start must be rejected"
        );

        // Also test an LFH extra_len inflation on entry 0 causing exact span overlap into entry 1 (`KB-12-06`).
        let mut extra_overlap_zip = base_zip;
        extra_overlap_zip[28..30].copy_from_slice(&4u16.to_le_bytes());
        assert!(
            matches!(
                SecureZipArchive::parse(&extra_overlap_zip, ZipLimits::default()),
                Err(ZipError::CorruptedStructure)
            ),
            "LFH extra_len expanding entry 0 past entry 1 start must be rejected"
        );
    }
}
