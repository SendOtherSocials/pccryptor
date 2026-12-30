use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use flate2::{FlushDecompress, Status};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;
use crate::format::{expected_ciphertext_len, FileFormat, FormatStackScrubGuard};
use crate::io_util::{read_full_or_eof, ZeroizedPathKey};
use crate::secure_mem::LockedBytes;
use crate::secure_zip::{
    check_compression_ratio, decode_zip_filename, sanitize_zip_entry_path, ScrubbingDecompress,
    SegmentedZeroizingBuffer, ZipError,
};
use crate::threefish::{Threefish1024, THREEFISH_BLOCK_BYTES};
use crate::viewer::{
    prepare_viewer_cipher, ContentKind, SecureRandomAccessReader,
    DEFAULT_RANDOM_ACCESS_WINDOW_BYTES, MAX_RANDOM_ACCESS_WINDOW_BYTES,
};

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_EOCD_LOCATOR: u32 = 0x0706_4b50;
const SIG_ZIP64_EOCD_RECORD: u32 = 0x0606_4b50;

const EXTRA_ID_ZIP64: u16 = 0x0001;
const EXTRA_ID_WINZIP_AES: u16 = 0x9901;

/// ZIP compression method: uncompressed `Store`.
pub const ZIP_METHOD_STORED: u16 = 0;
/// ZIP compression method: raw `Deflate`.
pub const ZIP_METHOD_DEFLATE: u16 = 8;
/// ZIP compression method: `WinZip` AES container wrapper (`AE-1` / `AE-2`).
pub const ZIP_METHOD_WINZIP_AES: u16 = 99;

const MIN_EOCD_LEN: usize = 22;
const MAX_EOCD_SEARCH: usize = 65_535 + MIN_EOCD_LEN;
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_MIN_LEN: usize = 56;
const MIN_CD_ENTRY_LEN: usize = 46;
const MIN_LFH_LEN: usize = 30;
const TRAILING_STRIP_PROBE_BYTES: usize = 512;

/// Default maximum number of entries in a seekable streaming ZIP/ZIP64 archive (`CR-003`).
pub const DEFAULT_STREAM_ZIP_MAX_ENTRIES: usize = 32_768;
/// Default maximum Central Directory byte size loaded into `Zeroizing` RAM (`32 MiB`, `CR-003`).
pub const DEFAULT_STREAM_ZIP_MAX_CENTRAL_DIR_BYTES: u64 = 32 * 1024 * 1024;
/// Default maximum uncompressed size when extracting an entry into `LockedBytes` RAM (`128 MiB`).
pub const DEFAULT_STREAM_ZIP_MAX_EXTRACT_ENTRY_BYTES: u64 = 128 * 1024 * 1024;
/// Default sanity cap (`64 GiB`) for declared uncompressed size of a streaming Store entry.
pub const DEFAULT_STREAM_ZIP_MAX_DECLARED_ENTRY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Default maximum decompression ratio (`100:1`) for entries `>= 1 MiB` (`CR-003`).
pub const DEFAULT_STREAM_ZIP_MAX_COMPRESSION_RATIO: u64 = 100;

/// Persistent Russian warning shown when inspecting an entry encrypted with legacy `ZipCrypto`.
pub const WEAK_ZIPCRYPTO_BANNER_RU: &str = "Внимание: запись внутри ZIP зашифрована устаревшим слабым алгоритмом ZipCrypto (только для чтения). Рекомендуется пересохранить данные в защищённый контейнер TFS2.";

/// Strict `CR-003` resource bounds for [`StreamingZipArchive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamingZipLimits {
    pub max_entries: usize,
    pub max_central_dir_bytes: u64,
    pub max_extract_entry_bytes: u64,
    pub max_declared_entry_bytes: u64,
    pub max_compression_ratio: u64,
    /// Optional trailing padding byte (e.g. `Some(0x7F)` for legacy `SendOtherSocials` TFS1 ZIPs).
    pub strip_trailing_byte: Option<u8>,
    /// Explicit opt-in to decrypt weak legacy PKWARE `ZipCrypto` entries (`CRT-14`).
    /// Strictly `false` by default (fail-closed).
    pub allow_weak_zipcrypto: bool,
}

impl Default for StreamingZipLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_STREAM_ZIP_MAX_ENTRIES,
            max_central_dir_bytes: DEFAULT_STREAM_ZIP_MAX_CENTRAL_DIR_BYTES,
            max_extract_entry_bytes: DEFAULT_STREAM_ZIP_MAX_EXTRACT_ENTRY_BYTES,
            max_declared_entry_bytes: DEFAULT_STREAM_ZIP_MAX_DECLARED_ENTRY_BYTES,
            max_compression_ratio: DEFAULT_STREAM_ZIP_MAX_COMPRESSION_RATIO,
            strip_trailing_byte: None,
            allow_weak_zipcrypto: false,
        }
    }
}

/// Encryption scheme of an individual ZIP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipEncryptionKind {
    /// Entry is not password-encrypted at the ZIP layer.
    None,
    /// `WinZip` AES (`AE-1` or `AE-2`, `128`/`192`/`256`-bit key, `PBKDF2-HMAC-SHA1`, `HMAC-SHA1-80`).
    WinZipAes { key_bits: u16, ae_version: u16 },
    /// Legacy PKWARE traditional `ZipCrypto` (read-only with explicit weak-cipher UI banner).
    LegacyZipCrypto,
}

impl ZipEncryptionKind {
    /// Returns `true` when the entry requires an archive-level password to read.
    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns `true` when the entry uses weak legacy `ZipCrypto`.
    #[must_use]
    pub const fn is_weak_legacy(self) -> bool {
        matches!(self, Self::LegacyZipCrypto)
    }
}

/// Validated metadata for a single entry inside a [`StreamingZipArchive`].
///
/// The entry path is kept inside `Zeroizing<String>` so decrypted archive filenames are
/// deterministically scrubbed on drop (`KB-06-R3-02` / `BLK-07`).
#[derive(Clone, PartialEq, Eq)]
pub struct StreamingZipEntry {
    pub name: Zeroizing<String>,
    pub is_dir: bool,
    /// Effective compression method (`0` Store, `8` Deflate) after unwrapping `WinZip` AES `99`.
    pub compression_method: u16,
    /// Raw method recorded in the Central Directory (`0`, `8`, or `99`).
    pub raw_compression_method: u16,
    pub encryption: ZipEncryptionKind,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub local_header_offset: u64,
    pub flags: u16,
    pub dos_time: u16,
    pub dos_date: u16,
    pub modified_unix_secs: Option<i64>,
    pub is_zip64: bool,
}

impl StreamingZipEntry {
    /// Returns `true` when this entry can be streamed directly via [`SecureSubRangeReader`]
    /// without loading the entire file into RAM (unencrypted `Store` entry).
    #[must_use]
    pub const fn is_direct_streamable_store(&self) -> bool {
        !self.is_dir
            && matches!(self.encryption, ZipEncryptionKind::None)
            && self.compression_method == ZIP_METHOD_STORED
            && self.compressed_size == self.uncompressed_size
    }
}

impl fmt::Debug for StreamingZipEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingZipEntry")
            .field("name", &"[REDACTED]")
            .field("is_dir", &self.is_dir)
            .field("compression_method", &self.compression_method)
            .field("encryption", &self.encryption)
            .field("compressed_size", &self.compressed_size)
            .field("uncompressed_size", &self.uncompressed_size)
            .field("is_zip64", &self.is_zip64)
            .finish_non_exhaustive()
    }
}

/// Bounded zero-copy sub-range reader (`Read + Seek`) over `[base_offset .. base_offset + len]`
/// of an underlying seekable stream (`SecureRandomAccessReader`, [`SecureSeekSource`], etc.).
///
/// Enables direct streaming playback of uncompressed (`Store`) video/audio entries inside
/// multi-GB `TFS2`/`TFS1` `ZIP`/`ZIP64` vaults with `<= 2 MiB` `VirtualLock` sliding window,
/// `0` full-file RAM decode, and `0` disk bytes.
pub struct SecureSubRangeReader<R> {
    inner: R,
    base_offset: u64,
    len: u64,
    pos: u64,
    wiped: bool,
}

impl<R> SecureSubRangeReader<R> {
    /// Creates a bounded sub-range reader spanning `[base_offset .. base_offset + len]`.
    #[must_use]
    pub const fn new(inner: R, base_offset: u64, len: u64) -> Self {
        Self {
            inner,
            base_offset,
            len,
            pos: 0,
            wiped: false,
        }
    }

    /// Returns the total byte length of the sub-range.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// Returns `true` if the sub-range length is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the starting byte offset in the underlying stream.
    #[must_use]
    pub const fn base_offset(&self) -> u64 {
        self.base_offset
    }

    /// Returns a shared reference to the underlying stream.
    #[must_use]
    pub const fn inner_ref(&self) -> &R {
        &self.inner
    }

    /// Consumes the wrapper and returns the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Marks the reader wiped and runs `wipe_inner` on the underlying stream.
    pub fn wipe_with<F: FnOnce(&mut R)>(&mut self, wipe_inner: F) {
        self.wiped = true;
        self.pos = 0;
        wipe_inner(&mut self.inner);
    }
}

impl SecureSubRangeReader<SecureRandomAccessReader> {
    /// Immediately scrubs the underlying `SecureRandomAccessReader` sliding window and disables reads.
    pub fn wipe(&mut self) {
        self.wipe_with(SecureRandomAccessReader::wipe);
    }

    /// Reports whether the underlying sliding plaintext window is locked via Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_window_locked(&self) -> bool {
        self.inner.is_window_locked()
    }
}

impl SecureSubRangeReader<SecureSeekSource> {
    /// Immediately wipes the underlying [`SecureSeekSource`] and disables all further reads.
    pub fn wipe(&mut self) {
        self.wipe_with(SecureSeekSource::wipe);
    }

    /// Reports whether the underlying source is backed by `VirtualLock`-ed RAM.
    #[must_use]
    pub fn is_virtual_locked(&self) -> bool {
        self.inner.is_virtual_locked()
    }

    /// Reports whether the underlying source streams via bounded `SecureRandomAccessReader`.
    #[must_use]
    pub fn is_streaming_random_access(&self) -> bool {
        self.inner.is_streaming_random_access()
    }
}

impl<R: Read + Seek> Read for SecureSubRangeReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.wiped {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "secure sub-range reader has been wiped",
            ));
        }
        if out.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        let abs_pos = self.base_offset.checked_add(self.pos).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "sub-range offset overflow")
        })?;
        self.inner.seek(SeekFrom::Start(abs_pos))?;

        let rem = self.len.saturating_sub(self.pos);
        let cap = usize::try_from(rem.min(out.len() as u64)).unwrap_or(0);
        let Some(dst) = out.get_mut(..cap) else {
            return Ok(0);
        };
        let got = self.inner.read(dst)?;
        self.pos = self.pos.saturating_add(got as u64);
        Ok(got)
    }
}

impl<R: Seek> Seek for SecureSubRangeReader<R> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        if self.wiped {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "secure sub-range reader has been wiped",
            ));
        }
        let target: i128 = match style {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(delta) => i128::from(self.len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of sub-range stream",
            ));
        }
        let new_pos = u64::try_from(target)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek position overflow"))?;
        self.pos = new_pos;
        Ok(self.pos)
    }
}

impl<R> fmt::Debug for SecureSubRangeReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureSubRangeReader")
            .field("base_offset", &self.base_offset)
            .field("len", &self.len)
            .field("pos", &self.pos)
            .field("wiped", &self.wiped)
            .finish_non_exhaustive()
    }
}

/// Zero-copy seekable `TFS2` (post-MAC) / `TFS1` decryptor over any [`SecureSeekSource`] (e.g.
/// [`SecureSubRangeReader`] for a `Store`-packed nested `inner.zip.tfs2` inside `outer.zip.tfs2`).
///
/// Authenticates the full `TFS2` `HMAC-SHA256` before returning `Ok(Self)` and decrypts blocks on
/// demand through a bounded (`256 KiB`) `VirtualLock`-backed sliding window with `0` full-file RAM
/// duplication and `0` disk bytes (`BLK-08C` nested encrypted containers).
pub struct SecureTfsStreamReader {
    inner: SecureSeekSource,
    cipher: Threefish1024,
    format: FileFormat,
    authenticated: bool,
    ciphertext_offset: u64,
    original_size: u64,
    pos: u64,
    window: LockedBytes,
    window_start_block: u64,
    window_valid_bytes: usize,
    wiped: bool,
}

impl SecureTfsStreamReader {
    /// Opens an authenticated `TFS2` stream over `inner` with the default `256 KiB` locked sliding
    /// window (fail-closed against unauthenticated legacy `TFS1`, `CRT-03`).
    ///
    /// # Errors
    /// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`,
    /// [`CryptoError::AuthenticationFailed`] on wrong password or tampered `TFS2` bytes,
    /// [`CryptoError::Cancelled`], or header/size/I/O errors.
    pub fn open(
        inner: SecureSeekSource,
        password_utf8: &[u8],
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        Self::open_with_window_and_legacy(
            inner,
            password_utf8,
            DEFAULT_RANDOM_ACCESS_WINDOW_BYTES,
            false,
            cancel,
        )
    }

    /// Opens a `TFS2` or (when `allow_legacy_tfs1 == true`) legacy `TFS1` stream over `inner`
    /// with the default `256 KiB` locked sliding window (`CRT-03`).
    ///
    /// # Errors
    /// Returns [`CryptoError::LegacyFormatOptInRequired`],
    /// [`CryptoError::AuthenticationFailed`], [`CryptoError::Cancelled`], or header/size/I/O errors.
    pub fn open_with_legacy(
        inner: SecureSeekSource,
        password_utf8: &[u8],
        allow_legacy_tfs1: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        Self::open_with_window_and_legacy(
            inner,
            password_utf8,
            DEFAULT_RANDOM_ACCESS_WINDOW_BYTES,
            allow_legacy_tfs1,
            cancel,
        )
    }

    /// Opens an authenticated `TFS2` stream with a custom sliding window size (fail-closed against
    /// unauthenticated legacy `TFS1`, `CRT-03`).
    ///
    /// # Errors
    /// Returns [`CryptoError::LegacyFormatOptInRequired`],
    /// [`CryptoError::AuthenticationFailed`], [`CryptoError::Cancelled`], or format/I/O errors.
    pub fn open_with_window(
        inner: SecureSeekSource,
        password_utf8: &[u8],
        window_bytes: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        Self::open_with_window_and_legacy(inner, password_utf8, window_bytes, false, cancel)
    }

    /// Opens a `TFS2` or (when `allow_legacy_tfs1 == true`) legacy `TFS1` stream with a custom
    /// sliding window size (clamped to `128..=MAX_RANDOM_ACCESS_WINDOW_BYTES`, `CRT-03`).
    ///
    /// # Errors
    /// Returns [`CryptoError::LegacyFormatOptInRequired`],
    /// [`CryptoError::AuthenticationFailed`], [`CryptoError::Cancelled`], or format/I/O errors.
    pub fn open_with_window_and_legacy(
        mut inner: SecureSeekSource,
        password_utf8: &[u8],
        window_bytes: usize,
        allow_legacy_tfs1: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        let _scrub = FormatStackScrubGuard;
        inner.seek(SeekFrom::Start(0))?;
        let total_len = inner.len();
        let prepared = prepare_viewer_cipher(
            &mut inner,
            total_len,
            password_utf8,
            allow_legacy_tfs1,
            None,
            cancel,
        )?;

        let clamped = window_bytes.clamp(THREEFISH_BLOCK_BYTES, MAX_RANDOM_ACCESS_WINDOW_BYTES);
        let aligned = (clamped / THREEFISH_BLOCK_BYTES).max(1) * THREEFISH_BLOCK_BYTES;
        let window = LockedBytes::new_zeroed(aligned);

        Ok(Self {
            inner,
            cipher: prepared.cipher,
            format: prepared.header.format,
            authenticated: prepared.authenticated,
            ciphertext_offset: prepared.ciphertext_offset,
            original_size: prepared.header.original_size,
            pos: 0,
            window,
            window_start_block: 0,
            window_valid_bytes: 0,
            wiped: false,
        })
    }

    /// Creates an independent [`SecureTfsStreamReader`] cloning the verified key schedule into a
    /// fresh `VirtualLock` page and cloning the underlying [`SecureSeekSource`] without re-running
    /// PBKDF2.
    ///
    /// # Errors
    /// Returns [`CryptoError::Cancelled`] if already wiped, or inner source clone errors.
    pub fn try_clone_reader(&self) -> Result<Self, CryptoError> {
        if self.wiped {
            return Err(CryptoError::Cancelled);
        }
        let cloned_inner = self.inner.try_clone()?;
        let window = LockedBytes::new_zeroed(self.window.len().max(THREEFISH_BLOCK_BYTES));
        Ok(Self {
            inner: cloned_inner,
            cipher: self.cipher.clone_locked(),
            format: self.format,
            authenticated: self.authenticated,
            ciphertext_offset: self.ciphertext_offset,
            original_size: self.original_size,
            pos: 0,
            window,
            window_start_block: 0,
            window_valid_bytes: 0,
            wiped: false,
        })
    }

    /// Returns the decrypted container format (`TFS2` or `TFS1`).
    #[must_use]
    pub const fn format(&self) -> FileFormat {
        self.format
    }

    /// Returns `true` when `TFS2` `HMAC-SHA256` was verified on open.
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Returns the original unencrypted payload byte length.
    #[must_use]
    pub const fn original_size(&self) -> u64 {
        self.original_size
    }

    /// Reports whether the sliding plaintext window holds Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_window_locked(&self) -> bool {
        self.window.is_locked()
    }

    /// Immediately scrubs the sliding window and underlying stream and disables all further reads.
    pub fn wipe(&mut self) {
        self.window.zeroize_in_place();
        self.window_valid_bytes = 0;
        self.window_start_block = 0;
        self.wiped = true;
        self.inner.wipe();
    }

    fn fill_window_at_block(&mut self, block_idx: u64) -> io::Result<()> {
        let _scrub = FormatStackScrubGuard;
        let ct_len = expected_ciphertext_len(self.original_size)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let byte_off = block_idx
            .checked_mul(THREEFISH_BLOCK_BYTES as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "block offset overflow"))?;
        if byte_off >= ct_len {
            self.window.zeroize_in_place();
            self.window_start_block = block_idx;
            self.window_valid_bytes = 0;
            return Ok(());
        }

        let avail_ct = ct_len - byte_off;
        let to_read = usize::try_from(avail_ct.min(self.window.len() as u64))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "window length overflow"))?;
        let aligned_read = (to_read / THREEFISH_BLOCK_BYTES) * THREEFISH_BLOCK_BYTES;
        if aligned_read == 0 {
            self.window.zeroize_in_place();
            self.window_start_block = block_idx;
            self.window_valid_bytes = 0;
            return Ok(());
        }

        let inner_offset = self
            .ciphertext_offset
            .checked_add(byte_off)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stream offset overflow"))?;
        self.inner.seek(SeekFrom::Start(inner_offset))?;

        self.window.zeroize_in_place();
        let Some(target) = self.window.as_mut_bytes().get_mut(..aligned_read) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "window slice out of bounds",
            ));
        };
        let got = read_full_or_eof(&mut self.inner, target)?;
        if got != aligned_read {
            self.window.zeroize_in_place();
            self.window_valid_bytes = 0;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "encrypted stream truncated during random-access read",
            ));
        }

        self.cipher
            .decrypt_blocks_in_place(target, block_idx)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        let plain_avail = self.original_size.saturating_sub(byte_off);
        let valid_plain = usize::try_from(plain_avail.min(aligned_read as u64)).unwrap_or(0);
        if valid_plain < aligned_read {
            if let Some(pad_tail) = self
                .window
                .as_mut_bytes()
                .get_mut(valid_plain..aligned_read)
            {
                pad_tail.zeroize();
            }
        }
        self.window_start_block = block_idx;
        self.window_valid_bytes = valid_plain;
        Ok(())
    }
}

impl Drop for SecureTfsStreamReader {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Read for SecureTfsStreamReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.wiped {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "secure TFS stream reader has been wiped",
            ));
        }
        if out.is_empty() || self.pos >= self.original_size {
            return Ok(0);
        }

        let mut total_copied = 0usize;
        while total_copied < out.len() && self.pos < self.original_size {
            let win_start = self
                .window_start_block
                .saturating_mul(THREEFISH_BLOCK_BYTES as u64);
            let win_end = win_start.saturating_add(self.window_valid_bytes as u64);

            if self.window_valid_bytes == 0 || self.pos < win_start || self.pos >= win_end {
                let target_block = self.pos / (THREEFISH_BLOCK_BYTES as u64);
                self.fill_window_at_block(target_block)?;
                if self.window_valid_bytes == 0 {
                    break;
                }
            }

            let cur_win_start = self
                .window_start_block
                .saturating_mul(THREEFISH_BLOCK_BYTES as u64);
            let offset_in_win =
                usize::try_from(self.pos.saturating_sub(cur_win_start)).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "window offset overflow")
                })?;
            let avail_in_win = self.window_valid_bytes.saturating_sub(offset_in_win);
            if avail_in_win == 0 {
                break;
            }
            let remaining_out = out.len().saturating_sub(total_copied);
            let remaining_file =
                usize::try_from(self.original_size.saturating_sub(self.pos)).unwrap_or(usize::MAX);
            let take = avail_in_win.min(remaining_out).min(remaining_file);
            if take == 0 {
                break;
            }

            if let (Some(src), Some(dst)) = (
                self.window
                    .as_bytes()
                    .get(offset_in_win..offset_in_win + take),
                out.get_mut(total_copied..total_copied + take),
            ) {
                dst.copy_from_slice(src);
                self.pos = self.pos.saturating_add(take as u64);
                total_copied += take;
            } else {
                break;
            }
        }
        Ok(total_copied)
    }
}

impl Seek for SecureTfsStreamReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        if self.wiped {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "secure TFS stream reader has been wiped",
            ));
        }
        let new_pos = compute_seek_target(self.original_size, self.pos, style)?;
        self.pos = new_pos;
        Ok(new_pos)
    }
}

impl fmt::Debug for SecureTfsStreamReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureTfsStreamReader")
            .field("format", &self.format)
            .field("authenticated", &self.authenticated)
            .field("original_size", &self.original_size)
            .field("pos", &self.pos)
            .field("window_locked", &self.window.is_locked())
            .field("wiped", &self.wiped)
            .finish_non_exhaustive()
    }
}

/// Unified seekable stream source (`Read + Seek + Send`) backing universal archive readers and
/// direct `MediaPlayerSession` (`IMFByteStream`) Store streaming.
pub enum SecureSeekSource {
    /// Seekable `TFS2` (post-MAC) or `TFS1` decryptor with `<= 2 MiB` `VirtualLock` sliding window.
    RandomAccess(SecureRandomAccessReader),
    /// Seekable nested `TFS2` (post-MAC) or `TFS1` decryptor over another [`SecureSeekSource`]
    /// (zero-copy `Store` nested encrypted containers, `BLK-08C`).
    TfsStream(Box<SecureTfsStreamReader>),
    /// Bounded `VirtualLock`-backed decrypted payload (`SendOtherSocials TFS1`, `.ssp`, `.age`, nested).
    LockedMemory {
        data: Arc<LockedBytes>,
        pos: u64,
        wiped: bool,
    },
    /// Opt-in plain (unencrypted) regular file on disk (`0` disk extraction, symlink-rejected).
    PlainFile {
        path: PathBuf,
        file: File,
        len: u64,
        pos: u64,
        wiped: bool,
    },
    /// Nested direct-streaming Store sub-range over another [`SecureSeekSource`].
    SubRange(Box<SecureSubRangeReader<Self>>),
}

impl SecureSeekSource {
    /// Wraps a `SecureRandomAccessReader` (`TFS2` or `TFS1`).
    #[must_use]
    pub const fn from_random_access(reader: SecureRandomAccessReader) -> Self {
        Self::RandomAccess(reader)
    }

    /// Wraps a nested seekable [`SecureTfsStreamReader`] (`TFS2` or `TFS1` over a seekable stream).
    #[must_use]
    pub fn from_tfs_stream(reader: SecureTfsStreamReader) -> Self {
        Self::TfsStream(Box::new(reader))
    }

    /// Wraps page-isolated `VirtualLock`-backed [`LockedBytes`].
    #[must_use]
    pub fn from_locked_bytes(data: LockedBytes) -> Self {
        Self::LockedMemory {
            data: Arc::new(data),
            pos: 0,
            wiped: false,
        }
    }

    /// Wraps a shared `Arc<LockedBytes>` with an independent stream cursor.
    #[must_use]
    pub const fn from_shared_locked(data: Arc<LockedBytes>) -> Self {
        Self::LockedMemory {
            data,
            pos: 0,
            wiped: false,
        }
    }

    /// Opens an opt-in plain (unencrypted) regular file on disk, rejecting symlinks/reparse points.
    ///
    /// # Errors
    /// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`], or [`CryptoError::Io`].
    pub fn open_plain_file(path: &Path) -> Result<Self, CryptoError> {
        let (file, len) = crate::io_util::open_regular_file_no_follow(path)?;
        Ok(Self::PlainFile {
            path: path.to_path_buf(),
            file,
            len,
            pos: 0,
            wiped: false,
        })
    }

    /// Returns total logical stream length in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        match self {
            Self::RandomAccess(r) => r.original_size(),
            Self::TfsStream(r) => r.original_size(),
            Self::LockedMemory { data, .. } => data.len() as u64,
            Self::PlainFile { len, .. } => *len,
            Self::SubRange(sr) => sr.len(),
        }
    }

    /// Returns `true` when the logical stream is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reports whether this source is backed by `VirtualLock` memory (`LockedBytes` or locked window).
    #[must_use]
    pub fn is_virtual_locked(&self) -> bool {
        match self {
            Self::RandomAccess(r) => r.is_window_locked(),
            Self::TfsStream(r) => r.is_window_locked(),
            Self::LockedMemory { data, .. } => data.is_locked(),
            Self::PlainFile { .. } => false,
            Self::SubRange(sr) => sr.inner_ref().is_virtual_locked(),
        }
    }

    /// Reports whether this source streams on demand from disk via `SecureRandomAccessReader`.
    #[must_use]
    pub fn is_streaming_random_access(&self) -> bool {
        match self {
            Self::RandomAccess(_) | Self::TfsStream(_) => true,
            Self::LockedMemory { .. } | Self::PlainFile { .. } => false,
            Self::SubRange(sr) => sr.inner_ref().is_streaming_random_access(),
        }
    }

    /// Creates a thread-independent clone of this seekable source (own OS file handle & cursor,
    /// cloned `VirtualLock` key schedule for `RandomAccess`, shared `Arc<LockedBytes>` for RAM).
    ///
    /// # Errors
    /// Returns [`CryptoError::Cancelled`] if already wiped, or I/O/symlink errors on reopen.
    pub fn try_clone(&self) -> Result<Self, CryptoError> {
        match self {
            Self::RandomAccess(r) => Ok(Self::RandomAccess(
                r.try_clone_reader(DEFAULT_RANDOM_ACCESS_WINDOW_BYTES)?,
            )),
            Self::TfsStream(r) => Ok(Self::TfsStream(Box::new(r.try_clone_reader()?))),
            Self::LockedMemory { data, wiped, .. } => {
                if *wiped {
                    return Err(CryptoError::Cancelled);
                }
                Ok(Self::LockedMemory {
                    data: Arc::clone(data),
                    pos: 0,
                    wiped: false,
                })
            }
            Self::PlainFile {
                path, len, wiped, ..
            } => {
                if *wiped {
                    return Err(CryptoError::Cancelled);
                }
                let cloned = Self::open_plain_file(path)?;
                if cloned.len() != *len {
                    return Err(CryptoError::InputFileModified {
                        expected_bytes: *len,
                    });
                }
                Ok(cloned)
            }
            Self::SubRange(sr) => {
                if sr.wiped {
                    return Err(CryptoError::Cancelled);
                }
                let cloned_inner = sr.inner_ref().try_clone()?;
                Ok(Self::SubRange(Box::new(SecureSubRangeReader::new(
                    cloned_inner,
                    sr.base_offset(),
                    sr.len(),
                ))))
            }
        }
    }

    /// Creates a thread-independent [`SecureSubRangeReader<Self>`] spanning `[base..base+len]`.
    ///
    /// # Errors
    /// Returns [`CryptoError`] if the sub-range is out of bounds or cloning fails.
    pub fn open_subrange(
        &self,
        base_offset: u64,
        len: u64,
    ) -> Result<SecureSubRangeReader<Self>, CryptoError> {
        let end = base_offset
            .checked_add(len)
            .ok_or(CryptoError::SizeOverflow)?;
        if end > self.len() {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: end,
                actual_bytes: self.len(),
            });
        }
        let cloned = self.try_clone()?;
        Ok(SecureSubRangeReader::new(cloned, base_offset, len))
    }

    /// Immediately zeroes all owned plaintext buffers and disables further reads.
    pub fn wipe(&mut self) {
        match self {
            Self::RandomAccess(r) => r.wipe(),
            Self::TfsStream(r) => r.wipe(),
            Self::LockedMemory { data, pos, wiped } => {
                *wiped = true;
                *pos = 0;
                if let Some(exclusive) = Arc::get_mut(data) {
                    exclusive.zeroize_in_place();
                }
                *data = Arc::new(LockedBytes::new_zeroed(0));
            }
            Self::PlainFile { pos, wiped, .. } => {
                *wiped = true;
                *pos = 0;
            }
            Self::SubRange(sr) => sr.wipe(),
        }
    }
}

impl Drop for SecureSeekSource {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Read for SecureSeekSource {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::RandomAccess(r) => r.read(out),
            Self::TfsStream(r) => r.read(out),
            Self::LockedMemory { data, pos, wiped } => {
                if *wiped {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "secure memory source has been wiped",
                    ));
                }
                let cur = usize::try_from(*pos).unwrap_or(data.len());
                if cur >= data.len() || out.is_empty() {
                    return Ok(0);
                }
                let take = (data.len() - cur).min(out.len());
                if let (Some(src), Some(dst)) =
                    (data.as_bytes().get(cur..cur + take), out.get_mut(..take))
                {
                    dst.copy_from_slice(src);
                    *pos = pos.saturating_add(take as u64);
                    Ok(take)
                } else {
                    Ok(0)
                }
            }
            Self::PlainFile {
                file,
                len,
                pos,
                wiped,
                ..
            } => {
                if *wiped {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "plain file source has been wiped",
                    ));
                }
                if out.is_empty() || *pos >= *len {
                    return Ok(0);
                }
                let rem = (*len).saturating_sub(*pos);
                let cap = usize::try_from(rem.min(out.len() as u64)).unwrap_or(0);
                let Some(dst) = out.get_mut(..cap) else {
                    return Ok(0);
                };
                let got = file.read(dst)?;
                *pos = pos.saturating_add(got as u64);
                Ok(got)
            }
            Self::SubRange(sr) => sr.read(out),
        }
    }
}

impl Seek for SecureSeekSource {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        match self {
            Self::RandomAccess(r) => r.seek(style),
            Self::TfsStream(r) => r.seek(style),
            Self::LockedMemory { data, pos, wiped } => {
                if *wiped {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "secure memory source has been wiped",
                    ));
                }
                let total = data.len() as u64;
                let target = compute_seek_target(total, *pos, style)?;
                *pos = target;
                Ok(target)
            }
            Self::PlainFile {
                file,
                len,
                pos,
                wiped,
                ..
            } => {
                if *wiped {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "plain file source has been wiped",
                    ));
                }
                let target = compute_seek_target(*len, *pos, style)?;
                file.seek(SeekFrom::Start(target))?;
                *pos = target;
                Ok(target)
            }
            Self::SubRange(sr) => sr.seek(style),
        }
    }
}

fn compute_seek_target(len: u64, pos: u64, style: SeekFrom) -> io::Result<u64> {
    let target: i128 = match style {
        SeekFrom::Start(n) => i128::from(n),
        SeekFrom::End(delta) => i128::from(len) + i128::from(delta),
        SeekFrom::Current(delta) => i128::from(pos) + i128::from(delta),
    };
    if target < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot seek before start of stream",
        ));
    }
    u64::try_from(target)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek position overflow"))
}

struct StreamEocdInfo {
    entry_count: usize,
    cd_offset: u64,
    cd_size: u64,
    is_zip64: bool,
}

/// Seekable, zero-trace streaming `ZIP` & `ZIP64` archive reader (`BLK-07A`).
///
/// Reads ONLY EOCD / ZIP64-EOCD + Central Directory into `Zeroizing` RAM regardless of total
/// archive size (eliminating the `256 MiB` whole-archive ceiling for encrypted `TFS2`/`TFS1`
/// archives), decompresses ONLY clicked entries on demand, supports `WinZip` `AES-128/192/256` and
/// legacy `ZipCrypto` (read-only), and exposes [`SecureSubRangeReader`] for direct Store media
/// playback.
pub struct StreamingZipArchive<R: Read + Seek> {
    reader: R,
    effective_len: u64,
    cd_offset: u64,
    sorted_lfh_offsets: Vec<u64>,
    limits: StreamingZipLimits,
    entries: Vec<StreamingZipEntry>,
    is_zip64: bool,
}

impl<R: Read + Seek> StreamingZipArchive<R> {
    /// Opens a `ZIP` or `ZIP64` archive from any seekable stream (`SecureRandomAccessReader`,
    /// [`SecureSeekSource`], `Cursor`, `File`), loading ONLY EOCD + Central Directory into
    /// `Zeroizing` RAM while enforcing all `CR-003` anti-zip-slip and anti-zip-bomb guards.
    ///
    /// # Errors
    /// Returns [`ZipError`] if the archive is malformed, unsafe, or exceeds `limits`.
    pub fn open(mut reader: R, limits: StreamingZipLimits) -> Result<Self, ZipError> {
        let raw_len = reader
            .seek(SeekFrom::End(0))
            .map_err(|e| ZipError::Io(e.to_string()))?;
        let effective_len =
            compute_effective_len(&mut reader, raw_len, limits.strip_trailing_byte)?;
        let eocd = read_stream_eocd(&mut reader, effective_len, limits)?;

        let cd_len_usize =
            usize::try_from(eocd.cd_size).map_err(|_| ZipError::CorruptedStructure)?;
        let mut cd_buf = Zeroizing::new(vec![0u8; cd_len_usize]);
        reader
            .seek(SeekFrom::Start(eocd.cd_offset))
            .map_err(|e| ZipError::Io(e.to_string()))?;
        read_exact_zip(&mut reader, cd_buf.as_mut_slice())?;

        let mut entries = Vec::with_capacity(eocd.entry_count.min(4_096));
        let mut cursor = 0usize;
        let mut any_zip64 = eocd.is_zip64;
        let mut cum_comp_uncompressed = 0u64;
        let mut cum_comp_compressed = 0u64;
        for _ in 0..eocd.entry_count {
            let (entry, next_cursor) =
                parse_stream_cd_entry(&cd_buf, cursor, cd_buf.len(), limits)?;
            if entry.is_zip64 {
                any_zip64 = true;
            }
            // CRT-06: Enforce cumulative compression ratio across compressed entries once
            // cumulative decompressed bytes reach 1 MiB, blocking multi-entry sub-1 MiB bombs.
            if !entry.is_dir && entry.compression_method != ZIP_METHOD_STORED {
                cum_comp_uncompressed =
                    cum_comp_uncompressed.saturating_add(entry.uncompressed_size);
                let eff_comp =
                    effective_compressed_for_ratio(entry.compressed_size, entry.encryption);
                cum_comp_compressed = cum_comp_compressed.saturating_add(eff_comp);
                check_compression_ratio(
                    entry.name.as_str(),
                    cum_comp_compressed,
                    cum_comp_uncompressed,
                    limits.max_compression_ratio,
                )?;
            }
            entries.push(entry);
            cursor = next_cursor;
        }
        cd_buf.zeroize();

        // CRT-06: Validate exact non-overlapping Local File Header spans
        // (`30 + lfh_name_len + lfh_extra_len + compressed_size <= cd_offset`) in sorted offset
        // order and retain `sorted_lfh_offsets` + `cd_offset` for O(log N) bounds checks.
        let sorted_lfh_offsets =
            validate_non_overlapping_cd_spans(&mut reader, &entries, eocd.cd_offset)?;

        Ok(Self {
            reader,
            effective_len,
            cd_offset: eocd.cd_offset,
            sorted_lfh_offsets,
            limits,
            entries,
            is_zip64: any_zip64,
        })
    }

    /// Returns metadata for all validated entries in archive order.
    #[must_use]
    pub fn entries(&self) -> &[StreamingZipEntry] {
        &self.entries
    }

    /// Returns `true` when the archive uses ZIP64 structures.
    #[must_use]
    pub const fn is_zip64(&self) -> bool {
        self.is_zip64
    }

    /// Returns the effective ZIP archive byte length (after optional trailing-pad stripping).
    #[must_use]
    pub const fn effective_len(&self) -> u64 {
        self.effective_len
    }

    /// Updates the explicit opt-in flag for decrypting weak legacy PKWARE `ZipCrypto` entries (`CRT-14`).
    pub const fn set_allow_weak_zipcrypto(&mut self, allow: bool) {
        self.limits.allow_weak_zipcrypto = allow;
    }

    /// Detects OOXML Office container kind (`.docx`/`.xlsx`/`.pptx`) from Central Directory names.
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
            .position(|e| !e.is_dir && e.name.as_str().trim_end_matches('/') == trimmed)
        {
            return Some(idx);
        }
        let target_key = ZeroizedPathKey::from_ntfs_path(trimmed);
        self.entries.iter().position(|e| {
            !e.is_dir
                && ZeroizedPathKey::from_ntfs_path(e.name.as_str().trim_end_matches('/'))
                    == target_key
        })
    }

    /// Locates the exact byte range `(data_start, compressed_size)` of an entry's payload in the
    /// underlying stream after validating its Local File Header.
    ///
    /// # Errors
    /// Returns [`ZipError`] if the index is invalid or Local File Header is malformed/out of bounds.
    pub fn locate_entry_data_range(&mut self, index: usize) -> Result<(u64, u64), ZipError> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| ZipError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        let lfh_off = entry.local_header_offset;
        let comp_size = entry.compressed_size;
        let data_start = read_lfh_data_offset(&mut self.reader, lfh_off, self.cd_offset)?;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or(ZipError::CorruptedStructure)?;
        // CRT-06: Enforce `data_end <= next_lfh_offset && data_end <= self.cd_offset`.
        let next_bound = match self.sorted_lfh_offsets.binary_search(&lfh_off) {
            Ok(pos) => self
                .sorted_lfh_offsets
                .get(pos.saturating_add(1))
                .copied()
                .unwrap_or(self.cd_offset),
            Err(_) => return Err(ZipError::CorruptedStructure),
        };
        if data_end > next_bound || data_end > self.cd_offset || data_end > self.effective_len {
            return Err(ZipError::CorruptedStructure);
        }
        Ok((data_start, comp_size))
    }

    /// Reads raw (still-compressed / still-encrypted) payload bytes of `index` into `writer`
    /// in bounded 64 KiB `Zeroizing` chunks (used for lossless atomic `TFS2` `.zip` updates).
    ///
    /// # Errors
    /// Returns [`ZipError`] on out-of-bounds offset or I/O failure.
    pub fn copy_raw_entry_payload<W: io::Write>(
        &mut self,
        index: usize,
        writer: &mut W,
    ) -> Result<u64, ZipError> {
        let (data_start, comp_size) = self.locate_entry_data_range(index)?;
        self.reader
            .seek(SeekFrom::Start(data_start))
            .map_err(|e| ZipError::Io(e.to_string()))?;
        let mut chunk = Zeroizing::new(vec![0u8; 64 * 1024]);
        let mut remaining = comp_size;
        while remaining > 0 {
            let want = usize::try_from(remaining.min(chunk.len() as u64)).unwrap_or(0);
            let Some(slot) = chunk.get_mut(..want) else {
                return Err(ZipError::CorruptedStructure);
            };
            read_exact_zip(&mut self.reader, slot)?;
            writer
                .write_all(slot)
                .map_err(|e| ZipError::Io(e.to_string()))?;
            remaining -= want as u64;
        }
        Ok(comp_size)
    }

    /// Extracts entry `index` strictly into `VirtualLock`-backed [`LockedBytes`] (`0` disk bytes),
    /// supporting Store, Deflate, `WinZip` AES-128/192/256, and legacy `ZipCrypto` (read-only).
    ///
    /// # Errors
    /// Returns [`ZipError`] on missing password, wrong password/MAC, `CR-003` violation, or CRC error.
    pub fn read_entry_bytes(
        &mut self,
        index: usize,
        password_utf8: Option<&[u8]>,
    ) -> Result<LockedBytes, ZipError> {
        self.read_entry_bytes_cancellable(index, password_utf8, None)
    }

    /// Streams entry `index` directly into `writer` (bounded RAM, zero full-entry buffering for
    /// Store/Deflate) while verifying uncompressed size and CRC-32 (used for single-file atomic
    /// disk extraction and constant-time integrity audit).
    ///
    /// # Errors
    /// Returns [`ZipError`] on password/corruption/ratio/CRC/I/O errors.
    pub fn stream_entry_to_writer<W: io::Write>(
        &mut self,
        index: usize,
        password_utf8: Option<&[u8]>,
        writer: &mut W,
    ) -> Result<u64, ZipError> {
        self.stream_entry_to_writer_cancellable(index, password_utf8, writer, None)
    }

    /// Cancellable variant of [`Self::stream_entry_to_writer`] polling `cancel` every 32–64 KiB
    /// (`EXT-02`).
    ///
    /// # Errors
    /// Returns [`ZipError::Cancelled`] on cancellation or [`ZipError`] on password/corruption/CRC/I/O errors.
    pub fn stream_entry_to_writer_cancellable<W: io::Write>(
        &mut self,
        index: usize,
        password_utf8: Option<&[u8]>,
        writer: &mut W,
        cancel: Option<&AtomicBool>,
    ) -> Result<u64, ZipError> {
        check_zip_cancel(cancel)?;
        let entry = self
            .entries
            .get(index)
            .cloned()
            .ok_or_else(|| ZipError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        if entry.is_dir {
            return Ok(0);
        }
        if entry.encryption.is_encrypted() {
            let locked = self.read_entry_bytes_cancellable(index, password_utf8, cancel)?;
            writer.write_all(locked.as_bytes()).map_err(|e| {
                if check_zip_cancel(cancel).is_err() {
                    ZipError::Cancelled
                } else {
                    ZipError::Io(e.to_string())
                }
            })?;
            return Ok(locked.len() as u64);
        }

        let (data_start, comp_size) = self.locate_entry_data_range(index)?;
        self.reader
            .seek(SeekFrom::Start(data_start))
            .map_err(|e| ZipError::Io(e.to_string()))?;

        match entry.compression_method {
            ZIP_METHOD_STORED => {
                if comp_size != entry.uncompressed_size {
                    return Err(ZipError::SizeMismatch {
                        name: entry.name.as_str().to_owned(),
                        expected: entry.uncompressed_size,
                        actual: comp_size,
                    });
                }
                let mut hasher = crc32fast::Hasher::new();
                let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
                let mut remaining = comp_size;
                while remaining > 0 {
                    check_zip_cancel(cancel)?;
                    let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(0);
                    let Some(slot) = buf.get_mut(..want) else {
                        return Err(ZipError::CorruptedStructure);
                    };
                    read_exact_zip(&mut self.reader, slot)?;
                    hasher.update(slot);
                    writer.write_all(slot).map_err(|e| {
                        if check_zip_cancel(cancel).is_err() {
                            ZipError::Cancelled
                        } else {
                            ZipError::Io(e.to_string())
                        }
                    })?;
                    remaining -= want as u64;
                }
                if hasher.finalize() != entry.crc32 {
                    return Err(ZipError::CrcMismatch {
                        name: entry.name.as_str().to_owned(),
                    });
                }
                Ok(entry.uncompressed_size)
            }
            ZIP_METHOD_DEFLATE => stream_inflate_to_writer(
                &mut self.reader,
                comp_size,
                &entry,
                self.limits,
                writer,
                cancel,
            ),
            other => Err(ZipError::UnsupportedCompressionMethod {
                name: entry.name.as_str().to_owned(),
                method: other,
            }),
        }
    }

    fn decrypt_entry_stream(
        &self,
        mut raw_payload: Zeroizing<Vec<u8>>,
        entry: &StreamingZipEntry,
        password_utf8: Option<&[u8]>,
    ) -> Result<(Zeroizing<Vec<u8>>, bool), ZipError> {
        match entry.encryption {
            ZipEncryptionKind::None => Ok((raw_payload, true)),
            ZipEncryptionKind::WinZipAes {
                key_bits,
                ae_version,
            } => {
                let pw = password_utf8.ok_or_else(|| ZipError::PasswordRequired {
                    name: entry.name.as_str().to_owned(),
                })?;
                let plain_comp =
                    decrypt_winzip_aes(raw_payload.as_slice(), pw, key_bits, entry.name.as_str())?;
                raw_payload.zeroize();
                Ok((plain_comp, ae_version == 1))
            }
            ZipEncryptionKind::LegacyZipCrypto => {
                // CRT-14: Weak PKWARE ZipCrypto requires explicit opt-in (`allow_weak_zipcrypto`).
                if !self.limits.allow_weak_zipcrypto {
                    raw_payload.zeroize();
                    return Err(ZipError::WeakZipCryptoOptInRequired {
                        name: entry.name.as_str().to_owned(),
                    });
                }
                let pw = password_utf8.ok_or_else(|| ZipError::PasswordRequired {
                    name: entry.name.as_str().to_owned(),
                })?;
                let plain_comp = decrypt_zipcrypto(raw_payload.as_slice(), pw, entry)?;
                raw_payload.zeroize();
                Ok((plain_comp, true))
            }
        }
    }

    /// Cancellable variant of [`Self::read_entry_bytes`] polling `cancel` before decryption and
    /// throughout decompression (`EXT-FINAL-07`).
    ///
    /// # Errors
    /// Returns [`ZipError::Cancelled`] on cancellation or [`ZipError`] on password/corruption/CRC errors.
    pub fn read_entry_bytes_cancellable(
        &mut self,
        index: usize,
        password_utf8: Option<&[u8]>,
        cancel: Option<&AtomicBool>,
    ) -> Result<LockedBytes, ZipError> {
        check_zip_cancel(cancel)?;
        let _scrub = FormatStackScrubGuard;
        let entry = self
            .entries
            .get(index)
            .cloned()
            .ok_or_else(|| ZipError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        if entry.is_dir {
            return Ok(LockedBytes::new_zeroed(0));
        }
        if entry.uncompressed_size > self.limits.max_extract_entry_bytes {
            return Err(ZipError::EntryTooLarge {
                name: entry.name.as_str().to_owned(),
                size: entry.uncompressed_size,
                limit: self.limits.max_extract_entry_bytes,
            });
        }
        let max_raw_cap = self.limits.max_extract_entry_bytes.saturating_add(4_096);
        if entry.compressed_size > max_raw_cap {
            return Err(ZipError::EntryTooLarge {
                name: entry.name.as_str().to_owned(),
                size: entry.compressed_size,
                limit: max_raw_cap,
            });
        }

        let (data_start, comp_size) = self.locate_entry_data_range(index)?;
        let comp_len = usize::try_from(comp_size).map_err(|_| ZipError::CorruptedStructure)?;
        let mut raw_payload = Zeroizing::new(vec![0u8; comp_len]);
        self.reader
            .seek(SeekFrom::Start(data_start))
            .map_err(|e| ZipError::Io(e.to_string()))?;
        read_exact_zip_cancellable(&mut self.reader, raw_payload.as_mut_slice(), cancel)?;

        check_zip_cancel(cancel)?;
        let (decrypted_stream, verify_crc) =
            self.decrypt_entry_stream(raw_payload, &entry, password_utf8)?;

        check_zip_cancel(cancel)?;
        let mut inflated =
            decompress_stream_payload(&decrypted_stream, &entry, self.limits, cancel)?;
        drop(decrypted_stream);

        let actual_len = inflated.len() as u64;
        if actual_len != entry.uncompressed_size {
            inflated.zeroize();
            return Err(if entry.encryption.is_weak_legacy() {
                ZipError::WrongPassword {
                    name: entry.name.as_str().to_owned(),
                }
            } else {
                ZipError::SizeMismatch {
                    name: entry.name.as_str().to_owned(),
                    expected: entry.uncompressed_size,
                    actual: actual_len,
                }
            });
        }
        if verify_crc && crc32fast::hash(&inflated) != entry.crc32 {
            inflated.zeroize();
            return Err(if entry.encryption.is_weak_legacy() {
                ZipError::WrongPassword {
                    name: entry.name.as_str().to_owned(),
                }
            } else {
                ZipError::CrcMismatch {
                    name: entry.name.as_str().to_owned(),
                }
            });
        }

        let locked = LockedBytes::from_slice(&inflated);
        inflated.zeroize();
        Ok(locked)
    }

    /// Verifies CRC-32 and structural integrity of all non-encrypted entries without writing any
    /// bytes to disk (`0` disk writes, bounded RAM even on multi-GB ZIP64 vaults).
    ///
    /// Returns `(verified_ok_count, skipped_encrypted_count)`.
    ///
    /// # Errors
    /// Returns the first [`ZipError`] encountered on corrupted structure, zip-bomb, or CRC mismatch.
    pub fn verify_all_unencrypted_entries(&mut self) -> Result<(usize, usize), ZipError> {
        self.verify_all_entries_with_passwords_cancellable(&[], None)
    }

    /// Verifies integrity (`CRC-32`, `WinZip` AES `HMAC-SHA1-80` + deflate, legacy `ZipCrypto`) of
    /// all entries using optional candidate `passwords` with `0` bytes written to disk (`KB-07-02`).
    ///
    /// When `passwords` is empty, encrypted entries are counted in `skipped_encrypted_count` so
    /// callers can classify the archive as needing a key instead of returning false `OK`.
    /// When at least one candidate password is provided, every encrypted entry MUST pass
    /// authentication and decompression with at least one password or the first error is returned.
    ///
    /// # Errors
    /// Returns [`ZipError`] on corrupted structure, zip-bomb, MAC/password failure, or CRC mismatch.
    pub fn verify_all_entries_with_passwords(
        &mut self,
        passwords: &[&[u8]],
    ) -> Result<(usize, usize), ZipError> {
        self.verify_all_entries_with_passwords_cancellable(passwords, None)
    }

    /// Cancellable variant of [`Self::verify_all_entries_with_passwords`] polling `cancel` between
    /// entries and every 32–64 KiB of streaming decompression (`EXT-02`).
    ///
    /// # Errors
    /// Returns [`ZipError::Cancelled`] on cancellation or [`ZipError`] on structural/MAC/CRC error.
    pub fn verify_all_entries_with_passwords_cancellable(
        &mut self,
        passwords: &[&[u8]],
        cancel: Option<&AtomicBool>,
    ) -> Result<(usize, usize), ZipError> {
        check_zip_cancel(cancel)?;
        let mut sink = io::sink();
        let mut verified = 0usize;
        let mut encrypted_skipped = 0usize;
        let mut total_verified_bytes = 0u64;
        // Enforce bounded cumulative decompressed work across all verified entries (`KB-11-11`),
        // preventing multi-entry zip-bomb DoS when verifying untrusted archives.
        let cumulative_cap = self.limits.max_extract_entry_bytes.saturating_mul(16);
        let count = self.entries.len();
        for idx in 0..count {
            check_zip_cancel(cancel)?;
            let Some((
                is_dir,
                encrypted,
                compression_method,
                compressed_size,
                uncompressed_size,
                name,
            )) = self.entries.get(idx).map(|e| {
                (
                    e.is_dir,
                    e.encryption.is_encrypted(),
                    e.compression_method,
                    e.compressed_size,
                    e.uncompressed_size,
                    e.name.as_str().to_owned(),
                )
            })
            else {
                break;
            };
            if is_dir {
                continue;
            }
            // Verified 1:1 unencrypted Store entries (`method == 0 && compressed == uncompressed`)
            // have zero decompression amplification and stream in O(64 KiB) RAM (`EXT-FINAL-26`).
            let is_one_to_one_store = !encrypted
                && compression_method == ZIP_METHOD_STORED
                && compressed_size == uncompressed_size;
            if !is_one_to_one_store {
                let next_total = total_verified_bytes.checked_add(uncompressed_size).ok_or(
                    ZipError::TotalSizeExceeded {
                        total: u64::MAX,
                        limit: cumulative_cap,
                    },
                )?;
                if next_total > cumulative_cap {
                    return Err(ZipError::TotalSizeExceeded {
                        total: next_total,
                        limit: cumulative_cap,
                    });
                }
                total_verified_bytes = next_total;
            }
            if !encrypted {
                self.stream_entry_to_writer_cancellable(idx, None, &mut sink, cancel)?;
                verified += 1;
                continue;
            }
            let non_empty: Vec<&[u8]> = passwords
                .iter()
                .copied()
                .filter(|pw| !pw.is_empty())
                .collect();
            if non_empty.is_empty() {
                encrypted_skipped += 1;
                continue;
            }
            let mut matched = false;
            let mut last_auth_err: Option<ZipError> = None;
            for pw in non_empty {
                check_zip_cancel(cancel)?;
                match self.read_entry_bytes_cancellable(idx, Some(pw), cancel) {
                    Ok(mut locked) => {
                        locked.zeroize_in_place();
                        matched = true;
                        break;
                    }
                    Err(
                        err @ (ZipError::WrongPassword { .. } | ZipError::PasswordRequired { .. }),
                    ) => {
                        last_auth_err = Some(err);
                    }
                    Err(err) => return Err(err),
                }
            }
            if !matched {
                return Err(last_auth_err.unwrap_or(ZipError::WrongPassword { name }));
            }
            verified += 1;
        }
        Ok((verified, encrypted_skipped))
    }

    /// Extracts an entry by normalized path into `VirtualLock`-backed [`LockedBytes`].
    ///
    /// # Errors
    /// Returns [`ZipError`] if not found or extraction fails.
    pub fn read_entry_by_name(
        &mut self,
        name: &str,
        password_utf8: Option<&[u8]>,
    ) -> Result<LockedBytes, ZipError> {
        let idx = self
            .find_entry_index(name)
            .ok_or_else(|| ZipError::EntryNotFound {
                name: name.to_owned(),
            })?;
        self.read_entry_bytes(idx, password_utf8)
    }

    /// Consumes the archive and returns the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Borrows the underlying seekable stream.
    #[must_use]
    pub const fn reader_ref(&self) -> &R {
        &self.reader
    }
}

impl StreamingZipArchive<SecureSeekSource> {
    /// Opens a direct zero-copy [`SecureSubRangeReader<SecureSeekSource>`] for an uncompressed
    /// (`Store`, unencrypted) entry — enabling direct `MediaPlayerSession` (`IMFByteStream`)
    /// streaming of multi-GB video/audio inside `TFS2`/`TFS1` `ZIP`/`ZIP64` vaults with `<= 2 MiB`
    /// `VirtualLock` sliding window and `0` full-file RAM decode.
    ///
    /// # Errors
    /// Returns [`ZipError`] if the entry is missing, compressed, encrypted, or corrupt.
    pub fn open_store_subrange(
        &mut self,
        index: usize,
    ) -> Result<SecureSubRangeReader<SecureSeekSource>, ZipError> {
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| ZipError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        if !entry.is_direct_streamable_store() {
            return Err(ZipError::UnsupportedCompressionMethod {
                name: entry.name.as_str().to_owned(),
                method: entry.raw_compression_method,
            });
        }
        let uncomp_size = entry.uncompressed_size;
        let (data_start, comp_size) = self.locate_entry_data_range(index)?;
        if comp_size != uncomp_size {
            return Err(ZipError::CorruptedStructure);
        }
        self.reader
            .open_subrange(data_start, uncomp_size)
            .map_err(|e| ZipError::Io(e.to_string()))
    }

    /// Deterministically zeroes all Central Directory entry names and wipes the underlying
    /// [`SecureSeekSource`] (Threefish-1024 key schedule, sliding window, or `LockedBytes`)
    /// (`KB-07-04`).
    pub fn wipe(&mut self) {
        for e in &mut self.entries {
            e.name.zeroize();
        }
        self.entries.clear();
        self.effective_len = 0;
        self.reader.wipe();
    }
}

fn compute_effective_len<R: Read + Seek>(
    reader: &mut R,
    raw_len: u64,
    strip_trailing_byte: Option<u8>,
) -> Result<u64, ZipError> {
    let Some(pad) = strip_trailing_byte else {
        return Ok(raw_len);
    };
    if raw_len == 0 {
        return Ok(0);
    }
    let probe_len = usize::try_from(raw_len.min(TRAILING_STRIP_PROBE_BYTES as u64)).unwrap_or(0);
    let start = raw_len.saturating_sub(probe_len as u64);
    reader
        .seek(SeekFrom::Start(start))
        .map_err(|e| ZipError::Io(e.to_string()))?;
    let mut tail = Zeroizing::new(vec![0u8; probe_len]);
    read_exact_zip(reader, tail.as_mut_slice())?;
    let mut trimmed = probe_len;
    while trimmed > 0 && tail.get(trimmed - 1) == Some(&pad) {
        trimmed -= 1;
    }
    Ok(start.saturating_add(trimmed as u64))
}

fn read_stream_eocd<R: Read + Seek>(
    reader: &mut R,
    effective_len: u64,
    limits: StreamingZipLimits,
) -> Result<StreamEocdInfo, ZipError> {
    if effective_len < MIN_EOCD_LEN as u64 {
        return Err(ZipError::MissingEocd);
    }
    let search_span =
        usize::try_from(effective_len.min((MAX_EOCD_SEARCH + ZIP64_LOCATOR_LEN) as u64))
            .unwrap_or(MAX_EOCD_SEARCH + ZIP64_LOCATOR_LEN);
    let window_start = effective_len.saturating_sub(search_span as u64);
    reader
        .seek(SeekFrom::Start(window_start))
        .map_err(|e| ZipError::Io(e.to_string()))?;
    let mut tail = Zeroizing::new(vec![0u8; search_span]);
    read_exact_zip(reader, tail.as_mut_slice())?;

    let eocd_rel = find_eocd_in_tail(&tail).ok_or(ZipError::MissingEocd)?;
    let eocd_abs = window_start.saturating_add(eocd_rel as u64);

    let disk_no = u16_le(&tail, eocd_rel + 4)?;
    let cd_disk = u16_le(&tail, eocd_rel + 6)?;
    let entries_on_disk = u16_le(&tail, eocd_rel + 8)?;
    let total_entries_16 = u16_le(&tail, eocd_rel + 10)?;
    let cd_size_32 = u32_le(&tail, eocd_rel + 12)?;
    let cd_offset_32 = u32_le(&tail, eocd_rel + 16)?;

    let needs_zip64 = disk_no == u16::MAX
        || cd_disk == u16::MAX
        || entries_on_disk == u16::MAX
        || total_entries_16 == u16::MAX
        || cd_size_32 == u32::MAX
        || cd_offset_32 == u32::MAX;

    let has_locator = eocd_rel >= ZIP64_LOCATOR_LEN
        && u32_le(&tail, eocd_rel - ZIP64_LOCATOR_LEN).ok() == Some(SIG_ZIP64_EOCD_LOCATOR);

    let (entry_count_u64, cd_size, cd_offset, is_zip64) = if has_locator {
        let loc_off = eocd_rel - ZIP64_LOCATOR_LEN;
        let z64_disk = u32_le(&tail, loc_off + 4)?;
        let z64_eocd_offset = u64_le(&tail, loc_off + 8)?;
        let total_disks = u32_le(&tail, loc_off + 16)?;
        if z64_disk != 0 || total_disks > 1 {
            return Err(ZipError::UnsupportedZipVariant);
        }
        read_zip64_eocd_record(reader, z64_eocd_offset, eocd_abs)?
    } else if needs_zip64 {
        return Err(ZipError::CorruptedStructure);
    } else {
        if disk_no != 0 || cd_disk != 0 || entries_on_disk != total_entries_16 {
            return Err(ZipError::UnsupportedZipVariant);
        }
        (
            u64::from(total_entries_16),
            u64::from(cd_size_32),
            u64::from(cd_offset_32),
            false,
        )
    };

    let entry_count = usize::try_from(entry_count_u64).map_err(|_| ZipError::TooManyEntries {
        count: usize::MAX,
        limit: limits.max_entries,
    })?;
    if entry_count > limits.max_entries {
        return Err(ZipError::TooManyEntries {
            count: entry_count,
            limit: limits.max_entries,
        });
    }
    if cd_size > limits.max_central_dir_bytes {
        return Err(ZipError::TotalSizeExceeded {
            total: cd_size,
            limit: limits.max_central_dir_bytes,
        });
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or(ZipError::CorruptedStructure)?;
    if cd_end > eocd_abs || cd_end > effective_len {
        return Err(ZipError::CorruptedStructure);
    }

    Ok(StreamEocdInfo {
        entry_count,
        cd_offset,
        cd_size,
        is_zip64,
    })
}

fn read_zip64_eocd_record<R: Read + Seek>(
    reader: &mut R,
    z64_eocd_offset: u64,
    eocd_abs: u64,
) -> Result<(u64, u64, u64, bool), ZipError> {
    let rec_end = z64_eocd_offset
        .checked_add(ZIP64_EOCD_MIN_LEN as u64)
        .ok_or(ZipError::CorruptedStructure)?;
    if rec_end > eocd_abs {
        return Err(ZipError::CorruptedStructure);
    }
    reader
        .seek(SeekFrom::Start(z64_eocd_offset))
        .map_err(|e| ZipError::Io(e.to_string()))?;
    let mut rec = Zeroizing::new([0u8; ZIP64_EOCD_MIN_LEN]);
    read_exact_zip(reader, rec.as_mut_slice())?;
    let rec_s = rec.as_slice();
    if u32_le(rec_s, 0)? != SIG_ZIP64_EOCD_RECORD {
        return Err(ZipError::CorruptedStructure);
    }
    let rec_size = u64_le(rec_s, 4)?;
    if rec_size < 44 {
        return Err(ZipError::CorruptedStructure);
    }
    let disk_no = u32_le(rec_s, 16)?;
    let cd_disk = u32_le(rec_s, 20)?;
    let entries_on_disk = u64_le(rec_s, 24)?;
    let total_entries = u64_le(rec_s, 32)?;
    let cd_size = u64_le(rec_s, 40)?;
    let cd_offset = u64_le(rec_s, 48)?;
    if disk_no != 0 || cd_disk != 0 || entries_on_disk != total_entries {
        return Err(ZipError::UnsupportedZipVariant);
    }
    Ok((total_entries, cd_size, cd_offset, true))
}

fn resolve_stream_encryption(
    entry_name: &str,
    raw_method: u16,
    flags: u16,
    parsed_extra: &ParsedExtraFields,
) -> Result<(ZipEncryptionKind, u16), ZipError> {
    // CRT-14: Reject PKWARE Strong Encryption (bit 6 = 0x0040) fail-closed instead of
    // misclassifying it as traditional ZipCrypto.
    if (flags & 0x0040) != 0 {
        return Err(ZipError::EncryptedEntryUnsupported {
            name: entry_name.to_owned(),
        });
    }
    if raw_method == ZIP_METHOD_WINZIP_AES {
        let Some(aes_info) = parsed_extra.winzip_aes else {
            return Err(ZipError::CorruptedStructure);
        };
        Ok((
            ZipEncryptionKind::WinZipAes {
                key_bits: aes_info.key_bits,
                ae_version: aes_info.ae_version,
            },
            aes_info.actual_method,
        ))
    } else if (flags & 0x0001) != 0 {
        Ok((ZipEncryptionKind::LegacyZipCrypto, raw_method))
    } else {
        Ok((ZipEncryptionKind::None, raw_method))
    }
}

fn parse_stream_cd_entry(
    data: &[u8],
    cursor: usize,
    cd_end: usize,
    limits: StreamingZipLimits,
) -> Result<(StreamingZipEntry, usize), ZipError> {
    if cursor
        .checked_add(MIN_CD_ENTRY_LEN)
        .is_none_or(|end| end > cd_end)
        || u32_le(data, cursor)? != SIG_CENTRAL_DIR_HEADER
    {
        return Err(ZipError::CorruptedStructure);
    }

    let flags = u16_le(data, cursor + 8)?;
    let raw_method = u16_le(data, cursor + 10)?;
    let dos_time = u16_le(data, cursor + 12)?;
    let dos_date = u16_le(data, cursor + 14)?;
    let crc32 = u32_le(data, cursor + 16)?;
    let comp_32 = u32_le(data, cursor + 20)?;
    let uncomp_32 = u32_le(data, cursor + 24)?;
    let name_len = usize::from(u16_le(data, cursor + 28)?);
    let extra_len = usize::from(u16_le(data, cursor + 30)?);
    let comment_len = usize::from(u16_le(data, cursor + 32)?);
    let disk_start_16 = u16_le(data, cursor + 34)?;
    let external_attrs = u32_le(data, cursor + 38)?;
    let lh_off_32 = u32_le(data, cursor + 42)?;

    let name_start = cursor + MIN_CD_ENTRY_LEN;
    let name_end = name_start
        .checked_add(name_len)
        .ok_or(ZipError::CorruptedStructure)?;
    let extra_end = name_end
        .checked_add(extra_len)
        .ok_or(ZipError::CorruptedStructure)?;
    let next_cursor = extra_end
        .checked_add(comment_len)
        .ok_or(ZipError::CorruptedStructure)?;
    if next_cursor > cd_end {
        return Err(ZipError::CorruptedStructure);
    }

    let raw_name_bytes = data
        .get(name_start..name_end)
        .ok_or(ZipError::CorruptedStructure)?;
    let raw_name = decode_zip_filename(raw_name_bytes, (flags & 0x0800) != 0);
    let (sanitized_raw, is_dir) = sanitize_zip_entry_path(&raw_name)?;
    let name = Zeroizing::new(sanitized_raw);

    // Reject Windows reparse points (`0x0400`) and Unix symlinks/FIFOs/devices/sockets regardless
    // of `version_made_by` host OS (`CR-003` / `EXT-27`).
    let unix_mode = (external_attrs >> 16) & 0o170_000;
    let is_win_reparse = (external_attrs & 0x0400) != 0;
    let is_unix_special = matches!(
        unix_mode,
        0o010_000 | 0o020_000 | 0o060_000 | 0o120_000 | 0o140_000
    );
    if is_win_reparse || is_unix_special {
        return Err(ZipError::SymlinkEntryRejected {
            name: name.as_str().to_owned(),
        });
    }

    let extra_slice = data
        .get(name_end..extra_end)
        .ok_or(ZipError::CorruptedStructure)?;
    let parsed_extra =
        parse_extra_fields(extra_slice, uncomp_32, comp_32, lh_off_32, disk_start_16)?;
    if parsed_extra.disk_start != 0 {
        return Err(ZipError::UnsupportedZipVariant);
    }

    let (encryption, compression_method) =
        resolve_stream_encryption(name.as_str(), raw_method, flags, &parsed_extra)?;

    if !is_dir {
        if parsed_extra.uncompressed_size > limits.max_declared_entry_bytes {
            return Err(ZipError::EntryTooLarge {
                name: name.as_str().to_owned(),
                size: parsed_extra.uncompressed_size,
                limit: limits.max_declared_entry_bytes,
            });
        }
        let eff_comp = effective_compressed_for_ratio(parsed_extra.compressed_size, encryption);
        check_compression_ratio(
            &name,
            eff_comp,
            parsed_extra.uncompressed_size,
            limits.max_compression_ratio,
        )?;
    }

    Ok((
        StreamingZipEntry {
            name,
            is_dir,
            compression_method,
            raw_compression_method: raw_method,
            encryption,
            compressed_size: parsed_extra.compressed_size,
            uncompressed_size: parsed_extra.uncompressed_size,
            crc32,
            local_header_offset: parsed_extra.local_header_offset,
            flags,
            dos_time,
            dos_date,
            modified_unix_secs: dos_datetime_to_unix(dos_date, dos_time),
            is_zip64: parsed_extra.is_zip64,
        },
        next_cursor,
    ))
}

const fn effective_compressed_for_ratio(raw_comp: u64, enc: ZipEncryptionKind) -> u64 {
    match enc {
        ZipEncryptionKind::None => raw_comp,
        ZipEncryptionKind::LegacyZipCrypto => raw_comp.saturating_sub(12),
        ZipEncryptionKind::WinZipAes { key_bits, .. } => {
            let salt_len = (key_bits / 16) as u64;
            raw_comp.saturating_sub(salt_len + 2 + 10)
        }
    }
}

#[derive(Clone, Copy)]
struct WinZipAesExtra {
    ae_version: u16,
    key_bits: u16,
    actual_method: u16,
}

struct ParsedExtraFields {
    uncompressed_size: u64,
    compressed_size: u64,
    local_header_offset: u64,
    disk_start: u32,
    is_zip64: bool,
    winzip_aes: Option<WinZipAesExtra>,
}

fn parse_extra_fields(
    extra: &[u8],
    uncomp_32: u32,
    comp_32: u32,
    lh_off_32: u32,
    disk_start_16: u16,
) -> Result<ParsedExtraFields, ZipError> {
    let need_uncomp = uncomp_32 == u32::MAX;
    let need_comp = comp_32 == u32::MAX;
    let need_lh = lh_off_32 == u32::MAX;
    let need_disk = disk_start_16 == u16::MAX;

    let mut out = ParsedExtraFields {
        uncompressed_size: u64::from(uncomp_32),
        compressed_size: u64::from(comp_32),
        local_header_offset: u64::from(lh_off_32),
        disk_start: u32::from(disk_start_16),
        is_zip64: false,
        winzip_aes: None,
    };
    let mut resolved_zip64 = !(need_uncomp || need_comp || need_lh || need_disk);

    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16_le(extra, pos)?;
        let field_len = usize::from(u16_le(extra, pos + 2)?);
        let body_start = pos + 4;
        let body_end = body_start
            .checked_add(field_len)
            .ok_or(ZipError::CorruptedStructure)?;
        if body_end > extra.len() {
            return Err(ZipError::CorruptedStructure);
        }
        let body = extra
            .get(body_start..body_end)
            .ok_or(ZipError::CorruptedStructure)?;

        if header_id == EXTRA_ID_ZIP64 {
            out.is_zip64 = true;
            let mut zpos = 0usize;
            if need_uncomp {
                out.uncompressed_size = u64_le(body, zpos)?;
                zpos += 8;
            }
            if need_comp {
                out.compressed_size = u64_le(body, zpos)?;
                zpos += 8;
            }
            if need_lh {
                out.local_header_offset = u64_le(body, zpos)?;
                zpos += 8;
            }
            if need_disk {
                out.disk_start = u32_le(body, zpos)?;
            }
            resolved_zip64 = true;
        } else if header_id == EXTRA_ID_WINZIP_AES && body.len() >= 7 {
            let ae_version = u16_le(body, 0)?;
            let vendor = body.get(2..4).unwrap_or(&[]);
            let strength = *body.get(4).ok_or(ZipError::CorruptedStructure)?;
            let actual_method = u16_le(body, 5)?;
            if vendor == b"AE" && (ae_version == 1 || ae_version == 2) {
                let key_bits = match strength {
                    1 => 128,
                    2 => 192,
                    3 => 256,
                    _ => return Err(ZipError::CorruptedStructure),
                };
                out.winzip_aes = Some(WinZipAesExtra {
                    ae_version,
                    key_bits,
                    actual_method,
                });
            }
        }
        pos = body_end;
    }

    if !resolved_zip64 {
        return Err(ZipError::CorruptedStructure);
    }
    Ok(out)
}

fn read_lfh_data_offset<R: Read + Seek>(
    reader: &mut R,
    lfh_off: u64,
    effective_len: u64,
) -> Result<u64, ZipError> {
    if lfh_off
        .checked_add(MIN_LFH_LEN as u64)
        .is_none_or(|end| end > effective_len)
    {
        return Err(ZipError::CorruptedStructure);
    }
    reader
        .seek(SeekFrom::Start(lfh_off))
        .map_err(|e| ZipError::Io(e.to_string()))?;
    let mut lfh = Zeroizing::new([0u8; MIN_LFH_LEN]);
    read_exact_zip(reader, lfh.as_mut_slice())?;
    let lfh_s = lfh.as_slice();
    if u32_le(lfh_s, 0)? != SIG_LOCAL_FILE_HEADER {
        return Err(ZipError::CorruptedStructure);
    }
    let name_len = u64::from(u16_le(lfh_s, 26)?);
    let extra_len = u64::from(u16_le(lfh_s, 28)?);
    lfh_off
        .checked_add(MIN_LFH_LEN as u64)
        .and_then(|v| v.checked_add(name_len))
        .and_then(|v| v.checked_add(extra_len))
        .ok_or(ZipError::CorruptedStructure)
}

fn check_zip_cancel(cancel: Option<&AtomicBool>) -> Result<(), ZipError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(ZipError::Cancelled);
    }
    Ok(())
}

fn read_exact_zip_cancellable<R: Read>(
    reader: &mut R,
    dst: &mut [u8],
    cancel: Option<&AtomicBool>,
) -> Result<(), ZipError> {
    const CHUNK: usize = 64 * 1024;
    for slice in dst.chunks_mut(CHUNK) {
        check_zip_cancel(cancel)?;
        read_exact_zip(reader, slice)?;
    }
    Ok(())
}

fn validate_non_overlapping_cd_spans<R: Read + Seek>(
    reader: &mut R,
    entries: &[StreamingZipEntry],
    cd_offset: u64,
) -> Result<Vec<u64>, ZipError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    // Sort by ascending LFH offset FIRST so exact LFH reads scan sequentially through
    // `SecureRandomAccessReader`'s sliding window (cache-friendly AND exact, `CRT-06`).
    let mut order: Vec<(u64, u64)> = Vec::with_capacity(entries.len());
    for entry in entries {
        order.push((entry.local_header_offset, entry.compressed_size));
    }
    order.sort_unstable();

    let mut sorted_offsets = Vec::with_capacity(order.len());
    let mut prev_end: Option<u64> = None;
    for &(start, comp_size) in &order {
        if let Some(pe) = prev_end {
            if start < pe {
                return Err(ZipError::CorruptedStructure);
            }
        }
        let data_start = read_lfh_data_offset(reader, start, cd_offset)?;
        let exact_end = data_start
            .checked_add(comp_size)
            .ok_or(ZipError::CorruptedStructure)?;
        if exact_end > cd_offset {
            return Err(ZipError::CorruptedStructure);
        }
        prev_end = Some(exact_end);
        sorted_offsets.push(start);
    }
    Ok(sorted_offsets)
}

fn decompress_stream_payload(
    compressed: &[u8],
    entry: &StreamingZipEntry,
    limits: StreamingZipLimits,
    cancel: Option<&AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, ZipError> {
    check_zip_cancel(cancel)?;
    match entry.compression_method {
        ZIP_METHOD_STORED => {
            let actual_comp = compressed.len() as u64;
            if actual_comp != entry.uncompressed_size {
                return Err(if entry.encryption.is_weak_legacy() {
                    ZipError::WrongPassword {
                        name: entry.name.as_str().to_owned(),
                    }
                } else {
                    ZipError::SizeMismatch {
                        name: entry.name.as_str().to_owned(),
                        expected: entry.uncompressed_size,
                        actual: actual_comp,
                    }
                });
            }
            Ok(Zeroizing::new(compressed.to_vec()))
        }
        ZIP_METHOD_DEFLATE => inflate_stream_bounded(
            compressed,
            &entry.name,
            compressed.len() as u64,
            entry.uncompressed_size,
            limits,
            entry.encryption.is_weak_legacy(),
            cancel,
        ),
        other => Err(ZipError::UnsupportedCompressionMethod {
            name: entry.name.as_str().to_owned(),
            method: other,
        }),
    }
}

fn inflate_stream_bounded(
    compressed: &[u8],
    entry_name: &str,
    compressed_size: u64,
    declared_uncompressed: u64,
    limits: StreamingZipLimits,
    weak_zipcrypto: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, ZipError> {
    let hard_cap = limits
        .max_extract_entry_bytes
        .min(declared_uncompressed.saturating_add(1));
    let mut decoder = ScrubbingDecompress::new();
    let mut segments = SegmentedZeroizingBuffer::new();
    let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
    let mut in_pos = 0usize;

    loop {
        if check_zip_cancel(cancel).is_err() {
            segments.zeroize_all();
            return Err(ZipError::Cancelled);
        }
        let before_in = decoder.inner.total_in();
        let before_out = decoder.inner.total_out();
        let rem_in = compressed.get(in_pos..).unwrap_or(&[]);
        let status = decoder
            .inner
            .decompress(rem_in, chunk.as_mut_slice(), FlushDecompress::None)
            .map_err(|e| {
                if weak_zipcrypto {
                    ZipError::WrongPassword {
                        name: entry_name.to_owned(),
                    }
                } else {
                    ZipError::DecompressFailed {
                        name: entry_name.to_owned(),
                        reason: e.to_string(),
                    }
                }
            })?;
        let consumed =
            usize::try_from(decoder.inner.total_in().saturating_sub(before_in)).unwrap_or(0);
        let produced =
            usize::try_from(decoder.inner.total_out().saturating_sub(before_out)).unwrap_or(0);
        in_pos = in_pos.saturating_add(consumed);

        if produced > 0 {
            let new_len = (segments.len() as u64).saturating_add(produced as u64);
            if new_len > limits.max_extract_entry_bytes {
                segments.zeroize_all();
                return Err(ZipError::EntryTooLarge {
                    name: entry_name.to_owned(),
                    size: new_len,
                    limit: limits.max_extract_entry_bytes,
                });
            }
            if new_len > hard_cap {
                segments.zeroize_all();
                return Err(if weak_zipcrypto {
                    ZipError::WrongPassword {
                        name: entry_name.to_owned(),
                    }
                } else {
                    ZipError::SizeMismatch {
                        name: entry_name.to_owned(),
                        expected: declared_uncompressed,
                        actual: new_len,
                    }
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
                    return Err(if weak_zipcrypto {
                        ZipError::WrongPassword {
                            name: entry_name.to_owned(),
                        }
                    } else {
                        ZipError::DecompressFailed {
                            name: entry_name.to_owned(),
                            reason: String::from("truncated or stalled DEFLATE stream"),
                        }
                    });
                }
            }
        }
    }
    Ok(segments.into_exact_zeroizing())
}

fn stream_inflate_to_writer<R: Read, W: io::Write>(
    reader: &mut R,
    comp_size: u64,
    entry: &StreamingZipEntry,
    limits: StreamingZipLimits,
    writer: &mut W,
    cancel: Option<&AtomicBool>,
) -> Result<u64, ZipError> {
    let mut decoder = ScrubbingDecompress::new();
    let mut in_buf = Zeroizing::new(vec![0u8; 32 * 1024]);
    let mut out_buf = Zeroizing::new(vec![0u8; 32 * 1024]);
    let mut hasher = crc32fast::Hasher::new();

    let mut comp_remaining = comp_size;
    let mut in_pos = 0usize;
    let mut in_len = 0usize;
    let mut total_out = 0u64;

    loop {
        check_zip_cancel(cancel)?;
        if in_pos >= in_len && comp_remaining > 0 {
            let want = usize::try_from(comp_remaining.min(in_buf.len() as u64)).unwrap_or(0);
            let Some(slot) = in_buf.get_mut(..want) else {
                return Err(ZipError::CorruptedStructure);
            };
            read_exact_zip(reader, slot)?;
            comp_remaining -= want as u64;
            in_pos = 0;
            in_len = want;
        }

        let before_in = decoder.inner.total_in();
        let before_out = decoder.inner.total_out();
        let rem_in = in_buf.get(in_pos..in_len).unwrap_or(&[]);
        let status = decoder
            .inner
            .decompress(rem_in, out_buf.as_mut_slice(), FlushDecompress::None)
            .map_err(|e| ZipError::DecompressFailed {
                name: entry.name.as_str().to_owned(),
                reason: e.to_string(),
            })?;
        let consumed =
            usize::try_from(decoder.inner.total_in().saturating_sub(before_in)).unwrap_or(0);
        let produced =
            usize::try_from(decoder.inner.total_out().saturating_sub(before_out)).unwrap_or(0);
        in_pos = in_pos.saturating_add(consumed);

        if produced > 0 {
            total_out = total_out.saturating_add(produced as u64);
            if total_out > entry.uncompressed_size {
                return Err(ZipError::SizeMismatch {
                    name: entry.name.as_str().to_owned(),
                    expected: entry.uncompressed_size,
                    actual: total_out,
                });
            }
            check_compression_ratio(
                &entry.name,
                comp_size,
                total_out,
                limits.max_compression_ratio,
            )?;
            if let Some(slice) = out_buf.get(..produced) {
                hasher.update(slice);
                writer.write_all(slice).map_err(|e| {
                    if check_zip_cancel(cancel).is_err() {
                        ZipError::Cancelled
                    } else {
                        ZipError::Io(e.to_string())
                    }
                })?;
            }
        }
        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                if consumed == 0 && produced == 0 && comp_remaining == 0 {
                    return Err(ZipError::DecompressFailed {
                        name: entry.name.as_str().to_owned(),
                        reason: String::from("truncated or stalled DEFLATE stream"),
                    });
                }
            }
        }
    }

    if total_out != entry.uncompressed_size {
        return Err(ZipError::SizeMismatch {
            name: entry.name.as_str().to_owned(),
            expected: entry.uncompressed_size,
            actual: total_out,
        });
    }
    if hasher.finalize() != entry.crc32 {
        return Err(ZipError::CrcMismatch {
            name: entry.name.as_str().to_owned(),
        });
    }
    Ok(total_out)
}

// ---------------------------------------------------------------------------
// WinZip AES-128/192/256 (AE-1 / AE-2) + Pure-Rust Zeroizing SHA-1/PBKDF2/HMAC
// ---------------------------------------------------------------------------

const WINZIP_PBKDF2_ITERS: u32 = 1_000;
const WINZIP_AUTH_CODE_LEN: usize = 10;

fn decrypt_winzip_aes(
    raw: &[u8],
    password_utf8: &[u8],
    key_bits: u16,
    entry_name: &str,
) -> Result<Zeroizing<Vec<u8>>, ZipError> {
    let (salt_len, key_len) = match key_bits {
        128 => (8usize, 16usize),
        192 => (12usize, 24usize),
        256 => (16usize, 32usize),
        _ => return Err(ZipError::CorruptedStructure),
    };
    let min_len = salt_len + 2 + WINZIP_AUTH_CODE_LEN;
    if raw.len() < min_len {
        return Err(ZipError::CorruptedStructure);
    }

    let salt = raw.get(..salt_len).ok_or(ZipError::CorruptedStructure)?;
    let stored_pvv = raw
        .get(salt_len..salt_len + 2)
        .ok_or(ZipError::CorruptedStructure)?;
    let ct_end = raw.len() - WINZIP_AUTH_CODE_LEN;
    let ciphertext = raw
        .get(salt_len + 2..ct_end)
        .ok_or(ZipError::CorruptedStructure)?;
    let stored_auth = raw.get(ct_end..).ok_or(ZipError::CorruptedStructure)?;

    let derived = pbkdf2_hmac_sha1(password_utf8, salt, WINZIP_PBKDF2_ITERS, key_len * 2 + 2);
    let enc_key = derived.get(..key_len).ok_or(ZipError::CorruptedStructure)?;
    let mac_key = derived
        .get(key_len..key_len * 2)
        .ok_or(ZipError::CorruptedStructure)?;
    let expected_pvv = derived
        .get(key_len * 2..key_len * 2 + 2)
        .ok_or(ZipError::CorruptedStructure)?;

    if !bool::from(expected_pvv.ct_eq(stored_pvv)) {
        return Err(ZipError::WrongPassword {
            name: entry_name.to_owned(),
        });
    }

    // Encrypt-then-MAC: verify full 80-bit HMAC-SHA1 over ciphertext before decrypting.
    let computed_mac = Zeroizing::new(hmac_sha1(mac_key, ciphertext));
    let computed_auth = computed_mac
        .get(..WINZIP_AUTH_CODE_LEN)
        .ok_or(ZipError::CorruptedStructure)?;
    if !bool::from(computed_auth.ct_eq(stored_auth)) {
        return Err(ZipError::WrongPassword {
            name: entry_name.to_owned(),
        });
    }

    let mut plain = Zeroizing::new(ciphertext.to_vec());
    aes_ctr_le_xor_in_place(enc_key, &mut plain)?;
    Ok(plain)
}

fn aes_ctr_le_xor_in_place(key: &[u8], data: &mut [u8]) -> Result<(), ZipError> {
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key).map_err(|_| ZipError::CorruptedStructure)?;
            apply_aes_ctr_le(data, |blk| {
                cipher.encrypt_block(aes::Block::from_mut_slice(blk));
            });
            Ok(())
        }
        24 => {
            let cipher = Aes192::new_from_slice(key).map_err(|_| ZipError::CorruptedStructure)?;
            apply_aes_ctr_le(data, |blk| {
                cipher.encrypt_block(aes::Block::from_mut_slice(blk));
            });
            Ok(())
        }
        32 => {
            let cipher = Aes256::new_from_slice(key).map_err(|_| ZipError::CorruptedStructure)?;
            apply_aes_ctr_le(data, |blk| {
                cipher.encrypt_block(aes::Block::from_mut_slice(blk));
            });
            Ok(())
        }
        _ => Err(ZipError::CorruptedStructure),
    }
}

fn apply_aes_ctr_le<F: FnMut(&mut [u8; 16])>(data: &mut [u8], mut encrypt_block: F) {
    let mut counter: u128 = 1;
    let mut ks = Zeroizing::new([0u8; 16]);
    for chunk in data.chunks_mut(16) {
        ks.copy_from_slice(&counter.to_le_bytes());
        encrypt_block(&mut ks);
        for (b, &k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
        counter = counter.wrapping_add(1);
    }
    ks.zeroize();
}

/// Pure-Rust, zeroize-on-drop FIPS 180-4 SHA-1 used strictly for `WinZip` AES (`PBKDF2-HMAC-SHA1`
/// and `HMAC-SHA1-80`) read compatibility.
#[derive(Zeroize, ZeroizeOnDrop)]
struct Sha1State {
    h: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha1State {
    const fn new() -> Self {
        Self {
            h: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self
            .total_bits
            .wrapping_add((data.len() as u64).wrapping_mul(8));
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..self.buf_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
                self.buf_len += take;
                data = data.get(take..).unwrap_or(&[]);
            }
            if self.buf_len == 64 {
                compress_sha1_block(&mut self.h, &self.buf);
                self.buf.zeroize();
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for chunk in chunks {
            compress_sha1_block(&mut self.h, chunk);
        }
        if !rem.is_empty() {
            if let Some(dst) = self.buf.get_mut(..rem.len()) {
                dst.copy_from_slice(rem);
                self.buf_len = rem.len();
            }
        }
    }

    fn finalize_into(&mut self, out: &mut [u8; 20]) {
        let bit_len = self.total_bits;
        if let Some(slot) = self.buf.get_mut(self.buf_len) {
            *slot = 0x80;
            self.buf_len += 1;
        }
        if self.buf_len > 56 {
            if let Some(tail) = self.buf.get_mut(self.buf_len..) {
                tail.fill(0);
            }
            compress_sha1_block(&mut self.h, &self.buf);
            self.buf.zeroize();
            self.buf_len = 0;
        }
        if let Some(zeros) = self.buf.get_mut(self.buf_len..56) {
            zeros.fill(0);
        }
        if let Some(len_slot) = self.buf.get_mut(56..64) {
            len_slot.copy_from_slice(&bit_len.to_be_bytes());
        }
        compress_sha1_block(&mut self.h, &self.buf);

        for (i, &word) in self.h.iter().enumerate() {
            if let Some(slot) = out.get_mut(i * 4..i * 4 + 4) {
                slot.copy_from_slice(&word.to_be_bytes());
            }
        }
        self.h.zeroize();
        self.buf.zeroize();
        self.buf_len = 0;
        self.total_bits = 0;
    }
}

fn compress_sha1_block(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut sched = Zeroizing::new([0u32; 80]);
    for (idx, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        if let Some(slot) = sched.get_mut(idx) {
            *slot = u32::from_be_bytes(*chunk);
        }
    }
    for idx in 16..80 {
        let val = sched.get(idx - 3).copied().unwrap_or(0)
            ^ sched.get(idx - 8).copied().unwrap_or(0)
            ^ sched.get(idx - 14).copied().unwrap_or(0)
            ^ sched.get(idx - 16).copied().unwrap_or(0);
        if let Some(slot) = sched.get_mut(idx) {
            *slot = val.rotate_left(1);
        }
    }

    let [mut va, mut vb, mut vc, mut vd, mut ve] = *state;
    for (round, &word) in sched.iter().enumerate() {
        let (mix, rconst) = match round {
            0..=19 => ((vb & vc) | ((!vb) & vd), 0x5A82_7999u32),
            20..=39 => (vb ^ vc ^ vd, 0x6ED9_EBA1u32),
            40..=59 => ((vb & vc) | (vb & vd) | (vc & vd), 0x8F1B_BCDC),
            _ => (vb ^ vc ^ vd, 0xCA62_C1D6),
        };
        let temp = va
            .rotate_left(5)
            .wrapping_add(mix)
            .wrapping_add(ve)
            .wrapping_add(rconst)
            .wrapping_add(word);
        ve = vd;
        vd = vc;
        vc = vb.rotate_left(30);
        vb = va;
        va = temp;
    }

    state[0] = state[0].wrapping_add(va);
    state[1] = state[1].wrapping_add(vb);
    state[2] = state[2].wrapping_add(vc);
    state[3] = state[3].wrapping_add(vd);
    state[4] = state[4].wrapping_add(ve);
}

fn sha1_digest_into(data: &[u8], out: &mut [u8; 20]) {
    let mut s = Sha1State::new();
    s.update(data);
    s.finalize_into(out);
}

fn hmac_sha1_into(key: &[u8], data: &[u8], out: &mut [u8; 20]) {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let mut hashed = Zeroizing::new([0u8; 20]);
        sha1_digest_into(key, &mut hashed);
        if let Some(dst) = key_block.get_mut(..20) {
            dst.copy_from_slice(hashed.as_slice());
        }
    } else if let Some(slot) = key_block.get_mut(..key.len()) {
        slot.copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5Cu8; 64]);
    for i in 0..64 {
        if let (Some(k), Some(ip), Some(op)) = (key_block.get(i), ipad.get_mut(i), opad.get_mut(i))
        {
            *ip ^= *k;
            *op ^= *k;
        }
    }

    let mut inner = Sha1State::new();
    inner.update(ipad.as_slice());
    inner.update(data);
    let mut inner_hash = Zeroizing::new([0u8; 20]);
    inner.finalize_into(&mut inner_hash);

    let mut outer = Sha1State::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash.as_slice());
    outer.finalize_into(out);
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    hmac_sha1_into(key, data, &mut out);
    out
}

fn pbkdf2_hmac_sha1(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Zeroizing<Vec<u8>> {
    let mut dk = Zeroizing::new(vec![0u8; out_len]);
    let mut block_idx = 1u32;
    let mut offset = 0usize;

    let mut salt_block = Zeroizing::new(Vec::with_capacity(salt.len() + 4));
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&[0u8; 4]);

    let mut u = Zeroizing::new([0u8; 20]);
    let mut u_next = Zeroizing::new([0u8; 20]);
    let mut t = Zeroizing::new([0u8; 20]);

    while offset < out_len {
        if let Some(tail) = salt_block.get_mut(salt.len()..salt.len() + 4) {
            tail.copy_from_slice(&block_idx.to_be_bytes());
        }
        hmac_sha1_into(password, &salt_block, &mut u);
        t.copy_from_slice(u.as_slice());
        for _ in 1..iterations {
            hmac_sha1_into(password, u.as_slice(), &mut u_next);
            u.copy_from_slice(u_next.as_slice());
            for (tb, &ub) in t.iter_mut().zip(u.iter()) {
                *tb ^= ub;
            }
        }
        let take = (out_len - offset).min(20);
        if let (Some(dst), Some(src)) = (dk.get_mut(offset..offset + take), t.get(..take)) {
            dst.copy_from_slice(src);
        }
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }
    dk
}

// ---------------------------------------------------------------------------
// Legacy PKWARE ZipCrypto (Read-Only, Zeroizing state)
// ---------------------------------------------------------------------------

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZipCryptoState {
    keys: [u32; 3],
}

impl ZipCryptoState {
    fn new(password: &[u8]) -> Self {
        let mut st = Self {
            keys: [0x1234_5678, 0x2345_6789, 0x3456_7890],
        };
        for &b in password {
            st.update(b);
        }
        st
    }

    #[inline]
    const fn crc32_byte(crc: u32, byte: u8) -> u32 {
        // CRT-30: Branchless constant-time CRC-32 update to eliminate secret-dependent branches.
        let mut val = (crc ^ (byte as u32)) & 0xFF;
        let mut bit = 0u8;
        while bit < 8 {
            let mask = (val & 1).wrapping_neg();
            val = (val >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        (crc >> 8) ^ val
    }

    #[inline]
    const fn update(&mut self, plain_byte: u8) {
        self.keys[0] = Self::crc32_byte(self.keys[0], plain_byte);
        self.keys[1] = self.keys[1]
            .wrapping_add(self.keys[0] & 0xFF)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        let [_, _, _, top_byte] = self.keys[1].to_le_bytes();
        self.keys[2] = Self::crc32_byte(self.keys[2], top_byte);
    }

    #[inline]
    const fn keystream_byte(&self) -> u8 {
        let temp = (self.keys[2] & 0xFFFF) | 2;
        let [_, byte1, _, _] = temp.wrapping_mul(temp ^ 1).to_le_bytes();
        byte1
    }

    #[inline]
    const fn decrypt_byte(&mut self, cipher_byte: u8) -> u8 {
        let plain = cipher_byte ^ self.keystream_byte();
        self.update(plain);
        plain
    }
}

fn decrypt_zipcrypto(
    raw: &[u8],
    password_utf8: &[u8],
    entry: &StreamingZipEntry,
) -> Result<Zeroizing<Vec<u8>>, ZipError> {
    if raw.len() < 12 {
        return Err(ZipError::CorruptedStructure);
    }
    let mut state = ZipCryptoState::new(password_utf8);
    let mut header = Zeroizing::new([0u8; 12]);
    for (dst, &c) in header.iter_mut().zip(raw.iter().take(12)) {
        *dst = state.decrypt_byte(c);
    }
    let expected_check = if (entry.flags & 0x0008) != 0 {
        let [_, hi] = entry.dos_time.to_le_bytes();
        hi
    } else {
        let [_, _, _, hi] = entry.crc32.to_le_bytes();
        hi
    };
    // CRT-30: Constant-time comparison of ZipCrypto check byte.
    let actual_check = header.get(11).copied().unwrap_or(0);
    if !bool::from(actual_check.ct_eq(&expected_check)) {
        return Err(ZipError::WrongPassword {
            name: entry.name.as_str().to_owned(),
        });
    }

    let body = raw.get(12..).ok_or(ZipError::CorruptedStructure)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(body.len()));
    for &c in body {
        plain.push(state.decrypt_byte(c));
    }
    Ok(plain)
}

// ---------------------------------------------------------------------------
// Helpers: DOS timestamps, EOCD scan, LE readers
// ---------------------------------------------------------------------------

/// Converts a DOS date/time pair from ZIP headers to a Unix UTC timestamp (seconds).
#[must_use]
pub fn dos_datetime_to_unix(dos_date: u16, dos_time: u16) -> Option<i64> {
    if dos_date == 0 && dos_time == 0 {
        return None;
    }
    let sec = i64::from((dos_time & 0x1F) * 2);
    let min = i64::from((dos_time >> 5) & 0x3F);
    let hour = i64::from((dos_time >> 11) & 0x1F);
    let day = i64::from(dos_date & 0x1F);
    let month = i64::from((dos_date >> 5) & 0x0F);
    let year = 1980 + i64::from((dos_date >> 9) & 0x7F);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// Converts a Unix timestamp (seconds) into a DOS `(dos_date, dos_time)` pair for ZIP creation.
#[must_use]
pub fn unix_to_dos_datetime(unix_secs: i64) -> (u16, u16) {
    if unix_secs < 315_532_800 {
        // 1980-01-01 00:00:00 UTC
        return ((1 << 5) | 1, 0);
    }
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let dos_year = u16::try_from((year - 1980).clamp(0, 127)).unwrap_or(0);
    let dos_month = u16::try_from(month.clamp(1, 12)).unwrap_or(1);
    let dos_day = u16::try_from(day.clamp(1, 31)).unwrap_or(1);
    let hour = u16::try_from((rem / 3_600).clamp(0, 23)).unwrap_or(0);
    let min = u16::try_from(((rem % 3_600) / 60).clamp(0, 59)).unwrap_or(0);
    let sec = u16::try_from(((rem % 60) / 2).clamp(0, 29)).unwrap_or(0);
    let dos_date = (dos_year << 9) | (dos_month << 5) | dos_day;
    let dos_time = (hour << 11) | (min << 5) | sec;
    (dos_date, dos_time)
}

const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

fn find_eocd_in_tail(data: &[u8]) -> Option<usize> {
    if data.len() < MIN_EOCD_LEN {
        return None;
    }
    let min_pos = data.len().saturating_sub(MAX_EOCD_SEARCH);
    let max_pos = data.len() - MIN_EOCD_LEN;
    for pos in (min_pos..=max_pos).rev() {
        if u32_le(data, pos).ok() == Some(SIG_EOCD) {
            let comment_len = usize::from(u16_le(data, pos + 20).ok()?);
            if pos + MIN_EOCD_LEN + comment_len == data.len() {
                return Some(pos);
            }
        }
    }
    None
}

fn read_exact_zip<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), ZipError> {
    let got = read_full_or_eof(reader, buf).map_err(|e| ZipError::Io(e.to_string()))?;
    if got != buf.len() {
        return Err(ZipError::CorruptedStructure);
    }
    Ok(())
}

fn u16_le(data: &[u8], off: usize) -> Result<u16, ZipError> {
    let slice = data
        .get(off..off.checked_add(2).ok_or(ZipError::CorruptedStructure)?)
        .ok_or(ZipError::CorruptedStructure)?;
    let arr: [u8; 2] = slice.try_into().map_err(|_| ZipError::CorruptedStructure)?;
    Ok(u16::from_le_bytes(arr))
}

fn u32_le(data: &[u8], off: usize) -> Result<u32, ZipError> {
    let slice = data
        .get(off..off.checked_add(4).ok_or(ZipError::CorruptedStructure)?)
        .ok_or(ZipError::CorruptedStructure)?;
    let arr: [u8; 4] = slice.try_into().map_err(|_| ZipError::CorruptedStructure)?;
    Ok(u32::from_le_bytes(arr))
}

fn u64_le(data: &[u8], off: usize) -> Result<u64, ZipError> {
    let slice = data
        .get(off..off.checked_add(8).ok_or(ZipError::CorruptedStructure)?)
        .ok_or(ZipError::CorruptedStructure)?;
    let arr: [u8; 8] = slice.try_into().map_err(|_| ZipError::CorruptedStructure)?;
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;
    use tempfile::tempdir;

    use crate::secure_zip::encode_entry_payload;
    use crate::viewer::encrypt_bytes_to_tfs2_atomic;

    pub(crate) fn build_winzip_aes_zip(
        name: &str,
        plaintext: &[u8],
        password: &[u8],
        key_bits: u16,
        ae_version: u16,
        compress: bool,
    ) -> Vec<u8> {
        let (actual_method, comp_bytes) =
            encode_entry_payload(plaintext, compress).expect("encode");
        let (salt_len, key_len, strength_byte): (usize, usize, u8) = match key_bits {
            128 => (8, 16, 1),
            192 => (12, 24, 2),
            256 => (16, 32, 3),
            _ => unreachable!(),
        };
        let salt: Vec<u8> = (0..salt_len).map(|i| (0xA0 + i) as u8).collect();
        let dk = pbkdf2_hmac_sha1(password, &salt, WINZIP_PBKDF2_ITERS, key_len * 2 + 2);
        let enc_key = &dk[..key_len];
        let mac_key = &dk[key_len..key_len * 2];
        let pvv = &dk[key_len * 2..key_len * 2 + 2];

        let mut ct = comp_bytes.to_vec();
        aes_ctr_le_xor_in_place(enc_key, &mut ct).expect("aes ctr");
        let auth_full = hmac_sha1(mac_key, &ct);
        let auth10 = &auth_full[..WINZIP_AUTH_CODE_LEN];

        let mut payload = Vec::new();
        payload.extend_from_slice(&salt);
        payload.extend_from_slice(pvv);
        payload.extend_from_slice(&ct);
        payload.extend_from_slice(auth10);

        let mut extra = Vec::new();
        extra.extend_from_slice(&EXTRA_ID_WINZIP_AES.to_le_bytes());
        extra.extend_from_slice(&7u16.to_le_bytes());
        extra.extend_from_slice(&ae_version.to_le_bytes());
        extra.extend_from_slice(b"AE");
        extra.push(strength_byte);
        extra.extend_from_slice(&actual_method.to_le_bytes());

        let crc32 = if ae_version == 1 {
            crc32fast::hash(plaintext)
        } else {
            0
        };
        let name_b = name.as_bytes();
        let mut out = Vec::new();
        // LFH
        out.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        out.extend_from_slice(&51u16.to_le_bytes());
        out.extend_from_slice(&0x0801u16.to_le_bytes());
        out.extend_from_slice(&ZIP_METHOD_WINZIP_AES.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(&extra);
        out.extend_from_slice(&payload);

        let cd_offset = out.len() as u32;
        out.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
        out.extend_from_slice(&51u16.to_le_bytes());
        out.extend_from_slice(&51u16.to_le_bytes());
        out.extend_from_slice(&0x0801u16.to_le_bytes());
        out.extend_from_slice(&ZIP_METHOD_WINZIP_AES.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(&extra);
        let cd_size = (out.len() as u32) - cd_offset;

        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn build_legacy_zipcrypto_zip(name: &str, plaintext: &[u8], password: &[u8]) -> Vec<u8> {
        let crc32 = crc32fast::hash(plaintext);
        let (method, comp) = encode_entry_payload(plaintext, true).expect("encode");
        let mut st = ZipCryptoState::new(password);
        let mut enc = Vec::with_capacity(12 + comp.len());
        let mut header = [
            0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0,
        ];
        header[11] = (crc32 >> 24) as u8;
        for &p in &header {
            let c = p ^ st.keystream_byte();
            st.update(p);
            enc.push(c);
        }
        for &p in comp.as_slice() {
            let c = p ^ st.keystream_byte();
            st.update(p);
            enc.push(c);
        }

        let name_b = name.as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0801u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(&enc);

        let cd_offset = out.len() as u32;
        out.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0801u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc32.to_le_bytes());
        out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name_b);
        let cd_size = (out.len() as u32) - cd_offset;

        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn build_forced_zip64(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd_entries: Vec<(Vec<u8>, u32, u64, u64)> = Vec::new();
        for &(name, data) in entries {
            let lfh_offset = out.len() as u64;
            let crc32 = crc32fast::hash(data);
            let name_b = name.as_bytes();
            let mut z64_lfh = Vec::new();
            z64_lfh.extend_from_slice(&EXTRA_ID_ZIP64.to_le_bytes());
            z64_lfh.extend_from_slice(&16u16.to_le_bytes());
            z64_lfh.extend_from_slice(&(data.len() as u64).to_le_bytes());
            z64_lfh.extend_from_slice(&(data.len() as u64).to_le_bytes());

            out.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc32.to_le_bytes());
            out.extend_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            out.extend_from_slice(&(z64_lfh.len() as u16).to_le_bytes());
            out.extend_from_slice(name_b);
            out.extend_from_slice(&z64_lfh);
            out.extend_from_slice(data);
            cd_entries.push((name_b.to_vec(), crc32, data.len() as u64, lfh_offset));
        }

        let cd_offset = out.len() as u64;
        for (name_b, crc32, len, lfh_offset) in &cd_entries {
            let mut z64_cd = Vec::new();
            z64_cd.extend_from_slice(&EXTRA_ID_ZIP64.to_le_bytes());
            z64_cd.extend_from_slice(&24u16.to_le_bytes());
            z64_cd.extend_from_slice(&len.to_le_bytes());
            z64_cd.extend_from_slice(&len.to_le_bytes());
            z64_cd.extend_from_slice(&lfh_offset.to_le_bytes());

            out.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc32.to_le_bytes());
            out.extend_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            out.extend_from_slice(&(z64_cd.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&u32::MAX.to_le_bytes());
            out.extend_from_slice(name_b);
            out.extend_from_slice(&z64_cd);
        }
        let cd_size = (out.len() as u64) - cd_offset;
        let z64_eocd_offset = out.len() as u64;
        let count = cd_entries.len() as u64;

        // ZIP64 EOCD record (56 bytes)
        out.extend_from_slice(&SIG_ZIP64_EOCD_RECORD.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&45u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());

        // ZIP64 EOCD locator (20 bytes)
        out.extend_from_slice(&SIG_ZIP64_EOCD_LOCATOR.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&z64_eocd_offset.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());

        // Standard EOCD with ZIP64 sentinels
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn sha1_hmac_pbkdf2_match_rfc_kat_vectors() {
        let sha1_hex = |data: &[u8]| {
            let mut st = Sha1State::new();
            st.update(data);
            let mut out = [0u8; 20];
            st.finalize_into(&mut out);
            hex::encode(out)
        };
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        // RFC 2202 test case 2
        assert_eq!(
            hex::encode(hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // RFC 6070 PBKDF2-HMAC-SHA1(c=2, dkLen=20)
        assert_eq!(
            hex::encode(pbkdf2_hmac_sha1(b"password", b"salt", 2, 20).as_slice()),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
    }

    #[test]
    fn streaming_zip64_over_tfs2_random_access_and_direct_store_subrange() {
        let dir = tempdir().expect("tempdir");
        let media_bytes: Vec<u8> = (0..131_077usize)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8)
            .collect();
        let note_bytes = b"Secret ZIP64 note inside TFS2 vault\n\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82!";
        let z64 = build_forced_zip64(&[
            ("media/clip.mp4", &media_bytes),
            ("docs/passwords.txt", note_bytes),
        ]);

        let tfs2_path = dir.path().join("vault.zip.tfs2");
        let pw = b"VaultMaster-2026!";
        encrypt_bytes_to_tfs2_atomic(&z64, &tfs2_path, pw, false, None).expect("encrypt tfs2");

        let ra = SecureRandomAccessReader::open(&tfs2_path, pw, None).expect("open ra");
        let source = SecureSeekSource::from_random_access(ra);
        let mut archive =
            StreamingZipArchive::open(source, StreamingZipLimits::default()).expect("open zip64");
        assert!(archive.is_zip64());
        assert_eq!(archive.entries().len(), 2);
        assert!(archive.entries()[0].is_direct_streamable_store());

        // Verify direct Store subrange streaming without full-file RAM decode.
        let mut sub = archive.open_store_subrange(0).expect("open store subrange");
        assert_eq!(sub.len(), media_bytes.len() as u64);
        assert!(sub.is_streaming_random_access());

        let mut head = [0u8; 64];
        sub.read_exact(&mut head).expect("read head");
        assert_eq!(&head, &media_bytes[..64]);

        sub.seek(SeekFrom::Start(90_000)).expect("seek mid");
        let mut mid = vec![0u8; 4_096];
        sub.read_exact(&mut mid).expect("read mid");
        assert_eq!(&mid, &media_bytes[90_000..94_096]);

        sub.seek(SeekFrom::End(-32)).expect("seek tail");
        let mut tail = [0u8; 32];
        sub.read_exact(&mut tail).expect("read tail");
        assert_eq!(&tail, &media_bytes[media_bytes.len() - 32..]);

        // Simultaneously read the second entry from `archive` without pointer collision!
        let note = archive
            .read_entry_by_name("docs/passwords.txt", None)
            .expect("read note");
        assert_eq!(note.as_bytes(), note_bytes);

        // Verify full integrity audit passes with 0 disk writes.
        let (ok_cnt, enc_cnt) = archive
            .verify_all_unencrypted_entries()
            .expect("verify zip64");
        assert_eq!((ok_cnt, enc_cnt), (2, 0));

        sub.wipe();
        let mut dummy = [0u8; 4];
        assert!(sub.read(&mut dummy).is_err());
    }

    #[test]
    fn winzip_aes_128_192_256_and_legacy_zipcrypto_roundtrip_plus_wrong_password() {
        let secret = "WinZip AES & ZipCrypto secret payload — секретный тест!".repeat(12);
        let pw = b"ArchiveInnerPass#99";

        for key_bits in [128u16, 192, 256] {
            for ae_ver in [1u16, 2] {
                let raw = build_winzip_aes_zip(
                    "vault/secret.txt",
                    secret.as_bytes(),
                    pw,
                    key_bits,
                    ae_ver,
                    true,
                );
                let mut z = StreamingZipArchive::open(
                    Cursor::new(raw.clone()),
                    StreamingZipLimits::default(),
                )
                .expect("open winzip aes");
                assert_eq!(
                    z.entries()[0].encryption,
                    ZipEncryptionKind::WinZipAes {
                        key_bits,
                        ae_version: ae_ver
                    }
                );
                assert!(matches!(
                    z.read_entry_bytes(0, None),
                    Err(ZipError::PasswordRequired { .. })
                ));
                assert!(matches!(
                    z.read_entry_bytes(0, Some(b"wrong-pass")),
                    Err(ZipError::WrongPassword { .. })
                ));
                let dec = z.read_entry_bytes(0, Some(pw)).expect("decrypt winzip aes");
                assert_eq!(dec.as_bytes(), secret.as_bytes());

                // Tamper 1 bit in auth tag -> must reject before exposing plaintext.
                let mut tampered = raw;
                let entry_off = z.locate_entry_data_range(0).expect("range");
                let tamper_pos = (entry_off.0 + entry_off.1 - 1) as usize;
                tampered[tamper_pos] ^= 0x01;
                let mut z_bad =
                    StreamingZipArchive::open(Cursor::new(tampered), StreamingZipLimits::default())
                        .expect("open tampered");
                assert!(matches!(
                    z_bad.read_entry_bytes(0, Some(pw)),
                    Err(ZipError::WrongPassword { .. })
                ));
            }
        }

        // Legacy ZipCrypto read-only + fail-closed opt-in (`CRT-14`) + wrong-password rejection.
        let zc_raw = build_legacy_zipcrypto_zip("legacy/passwords.txt", secret.as_bytes(), pw);
        let mut zc_default =
            StreamingZipArchive::open(Cursor::new(zc_raw.clone()), StreamingZipLimits::default())
                .expect("open zipcrypto default");
        assert_eq!(
            zc_default.entries()[0].encryption,
            ZipEncryptionKind::LegacyZipCrypto
        );
        assert!(zc_default.entries()[0].encryption.is_weak_legacy());
        assert!(matches!(
            zc_default.read_entry_bytes(0, Some(pw)),
            Err(ZipError::WeakZipCryptoOptInRequired { .. })
        ));

        let mut zc = StreamingZipArchive::open(
            Cursor::new(zc_raw),
            StreamingZipLimits {
                allow_weak_zipcrypto: true,
                ..StreamingZipLimits::default()
            },
        )
        .expect("open zipcrypto opt-in");
        assert!(matches!(
            zc.read_entry_bytes(0, None),
            Err(ZipError::PasswordRequired { .. })
        ));
        assert!(matches!(
            zc.read_entry_bytes(0, Some(b"wrong-pass")),
            Err(ZipError::WrongPassword { .. })
        ));
        let dec_zc = zc.read_entry_bytes(0, Some(pw)).expect("decrypt zipcrypto");
        assert_eq!(dec_zc.as_bytes(), secret.as_bytes());
    }

    #[test]
    fn dos_datetime_roundtrip() {
        // 2026-12-24 14:30:20 UTC
        let (d, t) = unix_to_dos_datetime(1_798_122_620);
        let back = dos_datetime_to_unix(d, t).expect("dos->unix");
        assert_eq!(back, 1_798_122_620);
    }

    #[test]
    fn streaming_zip64_over_512mib_proves_bounded_ram_and_no_256mib_ceiling() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;

        // Synthesize a sparse >512 MiB virtual ZIP64 archive (more than 2x the old 256 MiB
        // whole-archive ceiling) containing:
        //   0: media/huge_video.mp4 (512 MiB Store entry, procedurally generated on read)
        //   1: docs/secrets.txt     (small Deflate entry placed past the 512 MiB offset)
        const HUGE_MEDIA_LEN: u64 = 512 * 1024 * 1024;
        const MEDIA_NAME: &[u8] = b"media/huge_video.mp4";
        const NOTE_NAME: &[u8] = b"docs/secrets.txt";
        const NOTE_PLAIN: &[u8] =
            b"Bounded-RAM ZIP64 >512MiB secret \xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82!";

        fn media_byte_at(offset: u64) -> u8 {
            ((offset.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8
        }

        // LFH #0 (at offset 0)
        let mut lfh0 = Vec::new();
        let mut z64_lfh0 = Vec::new();
        z64_lfh0.extend_from_slice(&EXTRA_ID_ZIP64.to_le_bytes());
        z64_lfh0.extend_from_slice(&16u16.to_le_bytes());
        z64_lfh0.extend_from_slice(&HUGE_MEDIA_LEN.to_le_bytes());
        z64_lfh0.extend_from_slice(&HUGE_MEDIA_LEN.to_le_bytes());

        lfh0.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        lfh0.extend_from_slice(&45u16.to_le_bytes());
        lfh0.extend_from_slice(&0x0800u16.to_le_bytes());
        lfh0.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        lfh0.extend_from_slice(&0u16.to_le_bytes());
        lfh0.extend_from_slice(&0u16.to_le_bytes());
        lfh0.extend_from_slice(&0u32.to_le_bytes());
        lfh0.extend_from_slice(&u32::MAX.to_le_bytes());
        lfh0.extend_from_slice(&u32::MAX.to_le_bytes());
        lfh0.extend_from_slice(&(MEDIA_NAME.len() as u16).to_le_bytes());
        lfh0.extend_from_slice(&(z64_lfh0.len() as u16).to_le_bytes());
        lfh0.extend_from_slice(MEDIA_NAME);
        lfh0.extend_from_slice(&z64_lfh0);

        let media_data_start = lfh0.len() as u64;
        let lfh1_offset = media_data_start + HUGE_MEDIA_LEN;

        // Tail region starting at lfh1_offset: LFH #1 + note payload + CD + ZIP64 EOCD + Locator + EOCD
        let (note_method, note_comp) = encode_entry_payload(NOTE_PLAIN, true).expect("encode note");
        let note_crc = crc32fast::hash(NOTE_PLAIN);
        let mut tail = Vec::new();
        tail.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        tail.extend_from_slice(&45u16.to_le_bytes());
        tail.extend_from_slice(&0x0800u16.to_le_bytes());
        tail.extend_from_slice(&note_method.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&note_crc.to_le_bytes());
        tail.extend_from_slice(&(note_comp.len() as u32).to_le_bytes());
        tail.extend_from_slice(&(NOTE_PLAIN.len() as u32).to_le_bytes());
        tail.extend_from_slice(&(NOTE_NAME.len() as u16).to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(NOTE_NAME);
        tail.extend_from_slice(&note_comp);

        let cd_offset = lfh1_offset + (tail.len() as u64);
        let cd_start_in_tail = tail.len();

        // CD entry #0 (512 MiB Store media with ZIP64 extra)
        let mut z64_cd0 = Vec::new();
        z64_cd0.extend_from_slice(&EXTRA_ID_ZIP64.to_le_bytes());
        z64_cd0.extend_from_slice(&24u16.to_le_bytes());
        z64_cd0.extend_from_slice(&HUGE_MEDIA_LEN.to_le_bytes());
        z64_cd0.extend_from_slice(&HUGE_MEDIA_LEN.to_le_bytes());
        z64_cd0.extend_from_slice(&0u64.to_le_bytes());

        tail.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
        tail.extend_from_slice(&45u16.to_le_bytes());
        tail.extend_from_slice(&45u16.to_le_bytes());
        tail.extend_from_slice(&0x0800u16.to_le_bytes());
        tail.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&u32::MAX.to_le_bytes());
        tail.extend_from_slice(&u32::MAX.to_le_bytes());
        tail.extend_from_slice(&(MEDIA_NAME.len() as u16).to_le_bytes());
        tail.extend_from_slice(&(z64_cd0.len() as u16).to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&u32::MAX.to_le_bytes());
        tail.extend_from_slice(MEDIA_NAME);
        tail.extend_from_slice(&z64_cd0);

        // CD entry #1 (note placed past 512 MiB offset with ZIP64 LFH offset)
        let mut z64_cd1 = Vec::new();
        z64_cd1.extend_from_slice(&EXTRA_ID_ZIP64.to_le_bytes());
        z64_cd1.extend_from_slice(&8u16.to_le_bytes());
        z64_cd1.extend_from_slice(&lfh1_offset.to_le_bytes());

        tail.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
        tail.extend_from_slice(&45u16.to_le_bytes());
        tail.extend_from_slice(&45u16.to_le_bytes());
        tail.extend_from_slice(&0x0800u16.to_le_bytes());
        tail.extend_from_slice(&note_method.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&note_crc.to_le_bytes());
        tail.extend_from_slice(&(note_comp.len() as u32).to_le_bytes());
        tail.extend_from_slice(&(NOTE_PLAIN.len() as u32).to_le_bytes());
        tail.extend_from_slice(&(NOTE_NAME.len() as u16).to_le_bytes());
        tail.extend_from_slice(&(z64_cd1.len() as u16).to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&u32::MAX.to_le_bytes());
        tail.extend_from_slice(NOTE_NAME);
        tail.extend_from_slice(&z64_cd1);

        let cd_size = (tail.len() - cd_start_in_tail) as u64;
        let z64_eocd_offset = lfh1_offset + (tail.len() as u64);

        // ZIP64 EOCD record (56 bytes)
        tail.extend_from_slice(&SIG_ZIP64_EOCD_RECORD.to_le_bytes());
        tail.extend_from_slice(&44u64.to_le_bytes());
        tail.extend_from_slice(&45u16.to_le_bytes());
        tail.extend_from_slice(&45u16.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&2u64.to_le_bytes());
        tail.extend_from_slice(&2u64.to_le_bytes());
        tail.extend_from_slice(&cd_size.to_le_bytes());
        tail.extend_from_slice(&cd_offset.to_le_bytes());

        // ZIP64 EOCD locator (20 bytes)
        tail.extend_from_slice(&SIG_ZIP64_EOCD_LOCATOR.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&z64_eocd_offset.to_le_bytes());
        tail.extend_from_slice(&1u32.to_le_bytes());

        // Standard EOCD with ZIP64 sentinels
        tail.extend_from_slice(&SIG_EOCD.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());
        tail.extend_from_slice(&u16::MAX.to_le_bytes());
        tail.extend_from_slice(&u16::MAX.to_le_bytes());
        tail.extend_from_slice(&u32::MAX.to_le_bytes());
        tail.extend_from_slice(&u32::MAX.to_le_bytes());
        tail.extend_from_slice(&0u16.to_le_bytes());

        #[derive(Clone)]
        struct SparseVirtualZip64 {
            lfh0: Arc<Vec<u8>>,
            media_start: u64,
            tail_start: u64,
            tail: Arc<Vec<u8>>,
            total_len: u64,
            pos: u64,
            bytes_read: Arc<AtomicU64>,
        }

        impl Read for SparseVirtualZip64 {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.total_len || buf.is_empty() {
                    return Ok(0);
                }
                let avail = (self.total_len - self.pos).min(buf.len() as u64) as usize;
                for (i, dst) in buf[..avail].iter_mut().enumerate() {
                    let abs = self.pos + (i as u64);
                    *dst = if abs < self.media_start {
                        self.lfh0[abs as usize]
                    } else if abs < self.tail_start {
                        media_byte_at(abs - self.media_start)
                    } else {
                        self.tail[(abs - self.tail_start) as usize]
                    };
                }
                self.pos += avail as u64;
                self.bytes_read.fetch_add(avail as u64, Ordering::Relaxed);
                Ok(avail)
            }
        }

        impl Seek for SparseVirtualZip64 {
            fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
                let target: i128 = match style {
                    SeekFrom::Start(n) => i128::from(n),
                    SeekFrom::End(d) => i128::from(self.total_len) + i128::from(d),
                    SeekFrom::Current(d) => i128::from(self.pos) + i128::from(d),
                };
                if target < 0 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
                }
                self.pos = u64::try_from(target).unwrap_or(u64::MAX);
                Ok(self.pos)
            }
        }

        let bytes_read = Arc::new(AtomicU64::new(0));
        let source = SparseVirtualZip64 {
            lfh0: Arc::new(lfh0),
            media_start: media_data_start,
            tail_start: lfh1_offset,
            tail: Arc::new(tail),
            total_len: lfh1_offset + (cd_size + 76 + 22 + (cd_start_in_tail as u64)),
            pos: 0,
            bytes_read: Arc::clone(&bytes_read),
        };
        let mut sub_source = source.clone();

        let mut archive = StreamingZipArchive::open(source, StreamingZipLimits::default())
            .expect("open 512MiB zip64");
        assert!(archive.is_zip64());
        assert_eq!(archive.entries().len(), 2);
        assert_eq!(archive.entries()[0].uncompressed_size, HUGE_MEDIA_LEN);
        assert!(archive.entries()[0].is_direct_streamable_store());

        // Proves ONLY the EOCD tail window (~64 KiB) + ZIP64 EOCD + Central Directory were touched
        // on open (< 128 KiB read out of > 512 MiB archive — zero 256 MiB whole-archive RAM ceiling!).
        let read_after_open = bytes_read.load(Ordering::Relaxed);
        assert!(
            read_after_open < 128 * 1024,
            "expected bounded metadata read < 128 KiB, got {read_after_open} bytes"
        );

        // Read the small Deflate entry located past the 512 MiB offset.
        let note = archive
            .read_entry_by_name("docs/secrets.txt", None)
            .expect("read note past 512 MiB");
        assert_eq!(note.as_bytes(), NOTE_PLAIN);

        // Stream a 4 KiB slice at offset 500 MiB inside the 512 MiB Store media entry.
        let (data_start, data_len) = archive
            .locate_entry_data_range(0)
            .expect("locate 512 MiB media range");
        assert_eq!(data_len, HUGE_MEDIA_LEN);
        sub_source.pos = 0;
        let mut sub = SecureSubRangeReader::new(sub_source, data_start, data_len);
        let seek_pos = 500 * 1024 * 1024;
        sub.seek(SeekFrom::Start(seek_pos)).expect("seek 500 MiB");
        let mut slice = [0u8; 4096];
        sub.read_exact(&mut slice).expect("read 4 KiB at 500 MiB");
        for (i, &b) in slice.iter().enumerate() {
            assert_eq!(b, media_byte_at(seek_pos + (i as u64)));
        }

        let total_read = bytes_read.load(Ordering::Relaxed);
        assert!(
            total_read < 128 * 1024,
            "total I/O across open + 512MiB seek + note extract must stay < 128 KiB, got {total_read}"
        );
    }

    #[test]
    fn streaming_zip_wipe_clears_entries_and_disables_source() {
        let raw =
            crate::secure_zip::build_zip_in_memory(&[("secret/key.txt", b"TOP_SECRET")], true)
                .expect("zip");
        let mut zip = StreamingZipArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&raw)),
            StreamingZipLimits::default(),
        )
        .expect("open zip");
        assert_eq!(zip.entries().len(), 1);
        assert!(zip.effective_len() > 0);

        zip.wipe();
        assert!(zip.entries().is_empty());
        assert_eq!(zip.effective_len(), 0);
        let mut probe = [0u8; 4];
        let mut src = zip.into_inner();
        assert!(
            src.read(&mut probe).is_err(),
            "wiped SecureSeekSource must reject subsequent reads"
        );
    }

    #[test]
    fn ext02_overlapping_cd_spans_rejected_and_verify_is_cancellable() {
        // 1. Construct a ZIP bomb with two Central Directory entries pointing to the exact same
        //    local_header_offset = 0 (`EXT-02`). `StreamingZipArchive::open` MUST reject it.
        let payload = b"OVERLAPPING_CD_BOMB_PAYLOAD";
        let crc = crc32fast::hash(payload);
        let name1 = b"a.txt";
        let name2 = b"b.txt";
        let mut raw = Vec::new();
        raw.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
        raw.extend_from_slice(&20u16.to_le_bytes());
        raw.extend_from_slice(&0x0800u16.to_le_bytes());
        raw.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&crc.to_le_bytes());
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        raw.extend_from_slice(&(name1.len() as u16).to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(name1);
        raw.extend_from_slice(payload);

        let cd_off = raw.len() as u32;
        for name in [name1.as_slice(), name2.as_slice()] {
            raw.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
            raw.extend_from_slice(&20u16.to_le_bytes());
            raw.extend_from_slice(&20u16.to_le_bytes());
            raw.extend_from_slice(&0x0800u16.to_le_bytes());
            raw.extend_from_slice(&ZIP_METHOD_STORED.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&crc.to_le_bytes());
            raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            raw.extend_from_slice(&(name.len() as u16).to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes()); // BOTH point to offset 0!
            raw.extend_from_slice(name);
        }
        let cd_size = (raw.len() as u32) - cd_off;
        raw.extend_from_slice(&SIG_EOCD.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&2u16.to_le_bytes());
        raw.extend_from_slice(&2u16.to_le_bytes());
        raw.extend_from_slice(&cd_size.to_le_bytes());
        raw.extend_from_slice(&cd_off.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());

        let open_err = match StreamingZipArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&raw)),
            StreamingZipLimits::default(),
        ) {
            Ok(_) => panic!("overlapping CD payload spans must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(open_err, ZipError::CorruptedStructure));

        // 2. Verify cooperative cancellation stops `verify_all_entries_with_passwords_cancellable`.
        let valid_zip =
            crate::secure_zip::build_zip_in_memory(&[("doc.bin", &[0x55u8; 131_072])], true)
                .expect("build valid zip");
        let mut zip = StreamingZipArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&valid_zip)),
            StreamingZipLimits::default(),
        )
        .expect("open valid zip");
        let cancel = AtomicBool::new(true);
        let cancel_err = zip
            .verify_all_entries_with_passwords_cancellable(&[], Some(&cancel))
            .expect_err("pre-cancelled verify must return ZipError::Cancelled");
        assert!(matches!(cancel_err, ZipError::Cancelled));
    }

    #[test]
    fn ext27_streaming_zip_rejects_windows_reparse_host_os_zero_symlink_and_fifo() {
        let base_zip = crate::secure_zip::build_zip_in_memory(&[("link.txt", b"payload")], false)
            .expect("build store zip");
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
            let err = StreamingZipArchive::open(
                SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&mutated)),
                StreamingZipLimits::default(),
            )
            .err()
            .unwrap_or_else(|| panic!("{label}: expected SymlinkEntryRejected"));
            assert!(
                matches!(err, ZipError::SymlinkEntryRejected { .. }),
                "{label}: expected SymlinkEntryRejected, got {err:?}"
            );
        }
    }

    #[test]
    fn ext_final_26_verify_exempts_verified_1to1_store_entries_from_decompression_cap() {
        // Use a tiny `max_extract_entry_bytes = 1024` (cumulative cap = 16 KiB).
        // A 32 KiB 1:1 unencrypted Store entry exceeds the 16 KiB decompression cap yet has
        // zero decompression amplification -> MUST verify cleanly (`EXT-FINAL-26`).
        let payload = vec![0x3Cu8; 32 * 1024];
        let store_zip =
            crate::secure_zip::build_zip_in_memory(&[("big_store.bin", &payload)], false)
                .expect("build store zip");
        let limits = StreamingZipLimits {
            max_extract_entry_bytes: 1024,
            ..StreamingZipLimits::default()
        };
        let mut zip = StreamingZipArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&store_zip)),
            limits,
        )
        .expect("open store zip");
        let (verified, skipped) = zip
            .verify_all_entries_with_passwords_cancellable(&[], None)
            .expect("1:1 Store entry must be exempt from decompression-amplification cap");
        assert_eq!(verified, 1);
        assert_eq!(skipped, 0);

        // By contrast, a 32 KiB DEFLATE entry MUST still trip TotalSizeExceeded under the same 16 KiB cap.
        let deflate_zip =
            crate::secure_zip::build_zip_in_memory(&[("big_deflate.bin", &payload)], true)
                .expect("build deflate zip");
        let mut dzip = StreamingZipArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&deflate_zip)),
            limits,
        )
        .expect("open deflate zip");
        let err = dzip
            .verify_all_entries_with_passwords_cancellable(&[], None)
            .expect_err("DEFLATE entry exceeding cumulative decompression cap must fail closed");
        assert!(matches!(err, ZipError::TotalSizeExceeded { .. }));
    }

    #[cfg(windows)]
    #[test]
    fn ext_final_05_open_plain_file_rejects_ancestor_ntfs_junction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real_dir = dir.path().join("real_dir");
        std::fs::create_dir(&real_dir).expect("mkdir real");
        let plain = real_dir.join("sample.zip");
        std::fs::write(
            &plain,
            b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        )
        .expect("write");

        let junc_dir = dir.path().join("junc_dir");
        let ok = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junc_dir.to_str().expect("utf8"),
                real_dir.to_str().expect("utf8"),
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        if !ok {
            return;
        }

        let err = SecureSeekSource::open_plain_file(&junc_dir.join("sample.zip"))
            .err()
            .expect("ancestor NTFS junction must fail closed");
        assert!(matches!(err, CryptoError::SymlinkRejected { .. }));
        let _ = std::fs::remove_dir(&junc_dir);
    }

    #[test]
    fn crt10_l13_weak_zipcrypto_banner_uses_grammatical_russian() {
        assert!(
            WEAK_ZIPCRYPTO_BANNER_RU.contains("только для чтения"),
            "CRT10-L13 banner must use 'только для чтения': {WEAK_ZIPCRYPTO_BANNER_RU}"
        );
        assert!(
            !WEAK_ZIPCRYPTO_BANNER_RU.contains("только чтение"),
            "CRT10-L13 banner must not contain ungrammatical 'только чтение': {WEAK_ZIPCRYPTO_BANNER_RU}"
        );
    }
}
