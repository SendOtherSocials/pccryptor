use std::fmt;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::format::{
    encrypt_tfs1_stream_with_salt, encrypt_tfs2_stream_with_salt, expected_ciphertext_len,
    expected_tfs1_total_len, expected_tfs2_total_len, is_reparse_or_symlink,
    path_asserts_authenticated_container, read_header, FileFormat, FormatStackScrubGuard,
    ParsedHeader, TFS1_HEADER_LEN, TFS2_HEADER_LEN,
};
use crate::io_util::{read_full_or_eof, AtomicTempFile, ZeroizingBufWriter};
use crate::kdf::{
    derive_tfs1_key_cancellable, derive_tfs2_keys_cancellable, generate_salt, StreamingHmacSha256,
    HMAC_SHA256_LEN, TFS2_MAC_KEY_LEN,
};
use crate::secure_mem::{LockedBytes, LockedSecret};
use crate::secure_zip::{SecureZipArchive, ZipLimits};
use crate::threefish::{Threefish1024, THREEFISH_BLOCK_BYTES};

/// Default upper bound (256 MiB) for full in-memory viewer decryption (`decrypt_to_zeroizing_vec`).
pub const DEFAULT_VIEWER_MAX_RAM_BYTES: usize = 256 * 1024 * 1024;
/// Maximum bounded plaintext sliding window (2 MiB) for [`SecureRandomAccessReader`].
pub const MAX_RANDOM_ACCESS_WINDOW_BYTES: usize = 2 * 1024 * 1024;
/// Default sliding window (256 KiB) for [`SecureRandomAccessReader`] (multiple of 128 bytes).
pub const DEFAULT_RANDOM_ACCESS_WINDOW_BYTES: usize = 256 * 1024;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const SNIFF_HEADER_BYTES: usize = 512;

/// Detected logical content category of a decrypted file for in-memory Secure Viewer routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    Text,
    Image,
    Pdf,
    OfficeDocx,
    OfficeXlsx,
    OfficePptx,
    ZipArchive,
    SevenZArchive,
    TarArchive,
    RarArchive,
    Video,
    Audio,
    BinaryUnknown,
}

impl ContentKind {
    /// Returns a concise localized label describing the content category for the viewer status bar.
    #[must_use]
    pub const fn label_for_lang(self, lang: crate::i18n::Lang) -> &'static str {
        crate::i18n::content_kind_label(self, lang)
    }

    /// Returns a concise Russian label describing the content category for the viewer status bar.
    #[must_use]
    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Text => "Текст",
            Self::Image => "Изображение",
            Self::Pdf => "PDF-документ",
            Self::OfficeDocx => "Документ DOCX",
            Self::OfficeXlsx => "Таблица XLSX",
            Self::OfficePptx => "Презентация PPTX",
            Self::ZipArchive => "ZIP-архив",
            Self::SevenZArchive => "7Z-архив",
            Self::TarArchive => "TAR-архив",
            Self::RarArchive => "RAR-архив (проприетарный)",
            Self::Video => "Видео",
            Self::Audio => "Аудио",
            Self::BinaryUnknown => "Двоичный файл",
        }
    }

    /// Returns `true` for supported archive formats browsable inside the Zero-Trace RAM Explorer.
    #[must_use]
    pub const fn is_browsable_archive(self) -> bool {
        matches!(
            self,
            Self::ZipArchive | Self::SevenZArchive | Self::TarArchive
        )
    }
}

/// Detected outer encrypted container format for unified inspection and Secure Viewer routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerKind {
    /// Authenticated `PcCryptor` `TFS2` (`Threefish-1024` + `HMAC-SHA256`).
    Tfs2,
    /// Legacy `PcCryptor` `TFS1` (`44B` header, unauthenticated).
    Tfs1,
    /// Legacy `SendOtherSocials` `TFS1` (`36B` header + ZIP + `0x7F` tail padding, unauthenticated).
    SosTfs1,
    /// Post-Quantum `SendOtherSocials` `.ssp` (`SSP1 v1`/`v2`, `ML-KEM` + `AES-256-GCM`).
    Ssp1,
    /// External standard `.age` (`age-encryption.org/v1`, binary or ASCII armor).
    Age,
}

impl ContainerKind {
    /// Returns a concise localized format label for UI status bars and dialogs.
    #[must_use]
    pub const fn label_for_lang(self, lang: crate::i18n::Lang) -> &'static str {
        crate::i18n::container_kind_label(self, lang)
    }

    /// Returns a concise Russian format label for UI status bars and dialogs.
    #[must_use]
    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::Tfs2 => "TFS2 (HMAC-SHA256)",
            Self::Tfs1 => "TFS1 (устаревший, без MAC)",
            Self::SosTfs1 => "SendOtherSocials TFS1 (ZIP, без MAC)",
            Self::Ssp1 => "Post-Quantum SSP1 (.ssp)",
            Self::Age => "age-encryption.org/v1 (.age)",
        }
    }

    /// Returns `true` for authenticated container formats that verify integrity before display.
    #[must_use]
    pub const fn is_authenticated_format(self) -> bool {
        matches!(self, Self::Tfs2 | Self::Ssp1 | Self::Age)
    }
}

/// Detects an encrypted container kind (`TFS2`, `PcCryptor` `TFS1`, `SendOtherSocials` `TFS1`,
/// `SSP1`, or `age` binary/ASCII armor) strictly from its leading header bytes and total byte length.
///
/// Validates binary header framing (`TFS2` version + block-aligned length `>= 77`, `TFS1` exact
/// `total_len % 128 == 44` vs `SosTfs1` `total_len % 128 == 36 && >= 164`, `SSP1` binary version
/// `0x01`/`0x02` + `total_len >= 61`, and canonical `age` prefix/PEM armor) so plain text files
/// whose contents happen to begin with ASCII `"TFS2"`, `"TFS1"`, or `"SSP1"` are never
/// misclassified as encrypted containers.
#[must_use]
pub fn detect_container_kind_from_bytes(head: &[u8], total_len: u64) -> Option<ContainerKind> {
    let magic = *head.first_chunk::<4>()?;
    if magic == *b"TFS2" {
        let min_tfs2 = (TFS2_HEADER_LEN + HMAC_SHA256_LEN) as u64;
        if head.get(4).copied() == Some(crate::format::TFS2_VERSION_1)
            && total_len >= min_tfs2
            && (total_len - min_tfs2).is_multiple_of(THREEFISH_BLOCK_BYTES as u64)
        {
            return Some(ContainerKind::Tfs2);
        }
        return None;
    }
    if magic == *b"TFS1" {
        let blk = THREEFISH_BLOCK_BYTES as u64;
        if total_len >= 36 + blk && total_len % blk == 36 {
            return Some(ContainerKind::SosTfs1);
        }
        if total_len >= (TFS1_HEADER_LEN as u64) && total_len % blk == (TFS1_HEADER_LEN as u64) {
            return Some(ContainerKind::Tfs1);
        }
        return None;
    }
    if magic == *b"SSP1" {
        if matches!(
            head.get(4).copied(),
            Some(crate::sos_ssp1::SSP1_VERSION_1 | crate::sos_ssp1::SSP1_VERSION_2)
        ) && total_len >= 61
        {
            return Some(ContainerKind::Ssp1);
        }
        return None;
    }
    if head.starts_with(b"age-encryption.org/v1\n")
        || head.starts_with(b"age-encryption.org/v1\r\n")
    {
        return Some(ContainerKind::Age);
    }
    let trimmed = head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head);
    let ws_skipped = trimmed
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .and_then(|pos| trimmed.get(pos..))
        .unwrap_or(&[]);
    if ws_skipped.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
        return Some(ContainerKind::Age);
    }
    None
}

/// Classifies a disk file's encrypted container kind strictly from its leading header bytes and
/// total byte length (`KB-11-01`).
///
/// Mirrors [`detect_container_kind`] without opening a Win32 DOS path when the caller already
/// read the file header via [`crate::io_util::ZeroizingDirEntry::read_prefix`].
#[must_use]
pub fn detect_container_kind_disk_prefix(head: &[u8], total_len: u64) -> Option<ContainerKind> {
    if let Some(strict) = detect_container_kind_from_bytes(head, total_len) {
        return Some(strict);
    }
    let magic = *head.first_chunk::<4>()?;
    if magic == *b"TFS2" {
        return Some(ContainerKind::Tfs2);
    }
    if magic == *b"TFS1" {
        if total_len >= 36 && total_len % (THREEFISH_BLOCK_BYTES as u64) == 36 {
            return Some(ContainerKind::SosTfs1);
        }
        return Some(ContainerKind::Tfs1);
    }
    if magic == *b"SSP1" {
        return Some(ContainerKind::Ssp1);
    }
    None
}

/// Heuristically classifies an encrypted container kind from filename suffixes alone (`.tfs2`,
/// `.tfs1`, `.enc`, `.ssp`, `.age`) for UI badge hints when bytes have not yet been extracted.
///
/// Cryptographic unwrapping MUST always verify real magic bytes via
/// [`detect_container_kind_from_bytes`] rather than trusting suffixes alone.
#[must_use]
pub fn detect_container_kind_from_name(name: &str) -> Option<ContainerKind> {
    let trimmed = name.trim_end_matches(['/', '\\']);
    if ends_with_ascii_ci(trimmed, ".tfs1.enc") || ends_with_ascii_ci(trimmed, ".tfs1") {
        Some(ContainerKind::Tfs1)
    } else if ends_with_ascii_ci(trimmed, ".tfs2") || ends_with_ascii_ci(trimmed, ".enc") {
        Some(ContainerKind::Tfs2)
    } else if ends_with_ascii_ci(trimmed, ".ssp") {
        Some(ContainerKind::Ssp1)
    } else if ends_with_ascii_ci(trimmed, ".age") {
        Some(ContainerKind::Age)
    } else {
        None
    }
}

/// Classifies an archive entry's bytes as an encrypted container or plain payload (`KB-08-01`).
///
/// Fails closed with an explicit [`CryptoError`] whenever the filename carries an encrypted
/// container suffix (`.tfs2`/`.tfs1`/`.enc`/`.ssp`/`.age`) yet the bytes fail strict
/// header/framing validation. Plain files without encrypted suffixes (e.g. `notes.txt` starting
/// with ASCII `"TFS2"` or `"SSP1"`) still return `Ok(None)` cleanly without false positives.
///
/// # Errors
/// Returns [`CryptoError::TruncatedFile`], [`CryptoError::UnsupportedVersion`],
/// [`CryptoError::InvalidFormat`], or [`CryptoError::InvalidMagic`] when a suffixed encrypted
/// container is corrupted, version-tampered, or truncated.
pub fn classify_container_bytes_for_entry(
    entry_name: &str,
    head: &[u8],
    total_len: u64,
) -> Result<Option<ContainerKind>, CryptoError> {
    if let Some(kind) = detect_container_kind_from_bytes(head, total_len) {
        // CRT-03: Never allow an entry whose filename asserts an authenticated container
        // (`.tfs2`/`.ssp`/`.age`) to downgrade to unauthenticated `TFS1`/`SosTfs1`.
        if matches!(kind, ContainerKind::Tfs1 | ContainerKind::SosTfs1)
            && path_asserts_authenticated_container(Path::new(entry_name))
        {
            return Err(CryptoError::InvalidFormat {
                format: "TFS1",
                reason: String::from(
                    "entry extension asserts authenticated container (.tfs2/.ssp/.age) but magic bytes are unauthenticated TFS1",
                ),
            });
        }
        return Ok(Some(kind));
    }
    let Some(expected) = detect_container_kind_from_name(entry_name) else {
        return Ok(None);
    };
    let Some(magic_ref) = head.first_chunk::<4>() else {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: 4,
            actual_bytes: total_len,
        });
    };
    let magic = *magic_ref;
    if magic == *b"TFS2" {
        if let Some(ver) = head.get(4).copied() {
            if ver != crate::format::TFS2_VERSION_1 {
                return Err(CryptoError::UnsupportedVersion {
                    format: "TFS2",
                    version: ver,
                });
            }
        }
        let min_tfs2 = (TFS2_HEADER_LEN + HMAC_SHA256_LEN) as u64;
        if total_len < min_tfs2 {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: min_tfs2,
                actual_bytes: total_len,
            });
        }
        return Err(CryptoError::InvalidFormat {
            format: "TFS2",
            reason: format!("corrupted or truncated TFS2 container size ({total_len} bytes)"),
        });
    }
    if magic == *b"TFS1" {
        let min_tfs1 = TFS1_HEADER_LEN as u64;
        if total_len < min_tfs1 {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: min_tfs1,
                actual_bytes: total_len,
            });
        }
        return Err(CryptoError::InvalidFormat {
            format: "TFS1",
            reason: format!("corrupted or truncated TFS1 container size ({total_len} bytes)"),
        });
    }
    if magic == *b"SSP1" {
        if let Some(ver) = head.get(4).copied() {
            if !matches!(
                ver,
                crate::sos_ssp1::SSP1_VERSION_1 | crate::sos_ssp1::SSP1_VERSION_2
            ) {
                return Err(CryptoError::UnsupportedVersion {
                    format: "SSP1",
                    version: ver,
                });
            }
        }
        return Err(CryptoError::TruncatedFile {
            expected_bytes: 61,
            actual_bytes: total_len,
        });
    }
    if expected == ContainerKind::Age {
        return Err(CryptoError::InvalidFormat {
            format: "age",
            reason: String::from("corrupted or unsupported age-encryption.org/v1 header"),
        });
    }
    Err(CryptoError::InvalidMagic { found: magic })
}

/// Detects the outer encrypted container kind (`TFS2`, `PcCryptor` `TFS1`, `SendOtherSocials`
/// `TFS1`, `SSP1`, or `age` binary/ASCII armor) without requiring a password or key.
///
/// Uses collision-free modular sizing for `"TFS1"` (`size % 128 == 36` -> `SosTfs1` vs
/// `size % 128 == 44` -> `Tfs1`).
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`],
/// [`CryptoError::InvalidMagic`], [`CryptoError::TruncatedFile`], or [`CryptoError::Io`].
pub fn detect_container_kind(path: &Path) -> Result<ContainerKind, CryptoError> {
    let (mut file, total_len) = open_regular_encrypted_file(path)?;
    let mut probe = [0u8; 64];
    let got = read_full_or_eof(&mut file, &mut probe)?;
    let head = probe.get(..got).unwrap_or(&[]);
    let Some(magic_ref) = head.first_chunk::<4>() else {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: 4,
            actual_bytes: total_len,
        });
    };
    detect_container_kind_disk_prefix(head, total_len)
        .ok_or(CryptoError::InvalidMagic { found: *magic_ref })
}

/// Decrypted file payload stored strictly in page-isolated, `VirtualLock`-backed zeroizing RAM.
///
/// Zero bytes are ever written to disk. On [`Drop`] (or [`Self::zeroize_now`]), the underlying
/// [`LockedBytes`] buffer is scrubbed with anti-DSE zeroization before `VirtualUnlock` +
/// `VirtualFree`.
pub struct DecryptedMemory {
    data: LockedBytes,
    format: FileFormat,
    container_kind: ContainerKind,
    authenticated: bool,
    original_size: u64,
    content_kind: ContentKind,
    embedded_filename: Option<Zeroizing<String>>,
}

impl DecryptedMemory {
    /// Constructs a [`DecryptedMemory`] wrapper from an already-decrypted `VirtualLock`-backed
    /// [`LockedBytes`] buffer (used by `SendOtherSocials` `TFS1`, `.ssp`, and `.age` decryptors).
    #[must_use]
    pub fn from_locked_parts(
        data: LockedBytes,
        container_kind: ContainerKind,
        authenticated: bool,
        embedded_filename: Option<Zeroizing<String>>,
        path_hint: &Path,
    ) -> Self {
        let effective_path: &Path = embedded_filename
            .as_deref()
            .map_or(path_hint, |s| Path::new(s.as_str()));
        let content_kind = detect_content_kind_full(effective_path, data.as_bytes());
        let original_size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let format = match container_kind {
            ContainerKind::Tfs1 | ContainerKind::SosTfs1 => FileFormat::Tfs1,
            ContainerKind::Tfs2 | ContainerKind::Ssp1 | ContainerKind::Age => FileFormat::Tfs2,
        };
        Self {
            data,
            format,
            container_kind,
            authenticated,
            original_size,
            content_kind,
            embedded_filename,
        }
    }

    /// Returns the decrypted plaintext bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.data.as_bytes()
    }

    /// Returns the decrypted byte length.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` when the decrypted payload is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the source container format (`TFS2` or `TFS1`).
    #[must_use]
    pub const fn format(&self) -> FileFormat {
        self.format
    }

    /// Returns the exact outer container kind (`TFS2`, `TFS1`, `SosTfs1`, `Ssp1`, or `Age`).
    #[must_use]
    pub const fn container_kind(&self) -> ContainerKind {
        self.container_kind
    }

    /// Returns an optional authenticated embedded filename (e.g. from an `.ssp` `META` frame).
    #[must_use]
    pub fn embedded_filename(&self) -> Option<&str> {
        self.embedded_filename.as_deref().map(String::as_str)
    }

    /// Returns `true` when cryptographic authentication (`TFS2` `HMAC-SHA256`) was verified
    /// before exposing any plaintext byte; `false` for unauthenticated legacy `TFS1`.
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Returns the original unencrypted byte size recorded in the container header.
    #[must_use]
    pub const fn original_size(&self) -> u64 {
        self.original_size
    }

    /// Reports whether Win32 `VirtualLock` succeeded for the decrypted plaintext pages.
    #[must_use]
    pub const fn is_virtual_locked(&self) -> bool {
        self.data.is_locked()
    }

    /// Returns the detected logical content kind (filename + magic-byte sniffing).
    #[must_use]
    pub const fn content_kind(&self) -> ContentKind {
        self.content_kind
    }

    /// Consumes this wrapper and returns the underlying `VirtualLock`-backed [`LockedBytes`]
    /// without making any intermediate copy, immediately scrubbing any embedded filename.
    #[must_use]
    pub fn into_locked_bytes(mut self) -> LockedBytes {
        let out = core::mem::replace(&mut self.data, LockedBytes::new_zeroed(0));
        if let Some(ref mut name) = self.embedded_filename {
            name.zeroize();
            name.clear();
        }
        self.embedded_filename = None;
        out
    }

    /// Consumes this wrapper and returns `(LockedBytes, Option<Zeroizing<String>>)` without
    /// duplicating the locked plaintext pages.
    #[must_use]
    pub fn into_locked_parts(mut self) -> (LockedBytes, Option<Zeroizing<String>>) {
        let out = core::mem::replace(&mut self.data, LockedBytes::new_zeroed(0));
        let name = self.embedded_filename.take();
        (out, name)
    }

    /// Immediately overwrites all plaintext bytes and embedded filename in place with zeros.
    pub fn zeroize_now(&mut self) {
        self.data.zeroize_in_place();
        if let Some(ref mut name) = self.embedded_filename {
            name.zeroize();
            name.clear();
        }
        self.embedded_filename = None;
    }
}

impl Drop for DecryptedMemory {
    fn drop(&mut self) {
        self.zeroize_now();
    }
}

impl fmt::Debug for DecryptedMemory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedMemory")
            .field("len", &self.data.len())
            .field("format", &self.format)
            .field("authenticated", &self.authenticated)
            .field("virtual_locked", &self.data.is_locked())
            .field("content_kind", &self.content_kind)
            .field("data", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Strips outer encrypted container suffixes (`.enc`, `.tfs1`, `.tfs2`, `.ssp`, `.age`) to
/// reconstruct a human-readable original display filename without touching disk.
#[must_use]
pub fn original_display_name(path: &Path) -> String {
    if let Some(s) = path.file_name().and_then(|n| n.to_str()) {
        let stripped = strip_encrypted_suffixes(s);
        return if stripped.is_empty() {
            s.to_owned()
        } else {
            stripped.to_owned()
        };
    }
    let raw_name = Zeroizing::new(path.file_name().map_or_else(
        || String::from("file"),
        |n| n.to_string_lossy().into_owned(),
    ));
    let stripped = strip_encrypted_suffixes(&raw_name);
    if stripped.is_empty() {
        raw_name.as_str().to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Classifies decrypted file content using both stripped original extension and magic-byte
/// sniffing on the decrypted RAM header (never relying on extension alone).
#[must_use]
pub fn detect_content_kind(path: &Path, decrypted_header: &[u8]) -> ContentKind {
    // Borrow UTF-8 filename directly with zero heap allocation so decrypted inner ZIP/SSP1
    // filenames never leave unzeroized heap copies during classification (`KB-06-R3-02`).
    let owned_fallback: Option<Zeroizing<String>> = path.file_name().and_then(|n| {
        if n.to_str().is_some() {
            None
        } else {
            Some(Zeroizing::new(n.to_string_lossy().into_owned()))
        }
    });
    let raw_name: &str = path
        .file_name()
        .and_then(|n| n.to_str())
        .or_else(|| owned_fallback.as_deref().map(String::as_str))
        .unwrap_or("");
    let stripped = strip_encrypted_suffixes(raw_name);
    let ext = Path::new(stripped)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| Zeroizing::new(e.to_ascii_lowercase()));
    let ext_ref = ext.as_deref().map_or("", String::as_str);

    if let Some(magic_kind) = sniff_magic_bytes(decrypted_header, stripped, ext_ref) {
        return magic_kind;
    }

    if is_tar_compound_filename(stripped) {
        return ContentKind::TarArchive;
    }

    if let Some(ext_kind) = classify_extension(ext_ref) {
        return ext_kind;
    }

    if looks_like_text(decrypted_header) {
        return ContentKind::Text;
    }

    ContentKind::BinaryUnknown
}

/// Classifies full decrypted bytes using filename, magic bytes, and ZIP central-directory
/// inspection so renamed OOXML containers (`.docx`/`.xlsx`/`.pptx`) are detected reliably.
#[must_use]
pub fn detect_content_kind_full(path: &Path, full_bytes: &[u8]) -> ContentKind {
    let sniff_len = full_bytes.len().min(SNIFF_HEADER_BYTES);
    let header_sample = full_bytes.get(..sniff_len).unwrap_or(&[]);
    let initial = detect_content_kind(path, header_sample);
    if initial == ContentKind::ZipArchive {
        if let Ok(archive) = SecureZipArchive::parse(full_bytes, ZipLimits::default()) {
            if let Some(ooxml) = archive.detect_ooxml_kind() {
                return ooxml;
            }
        }
    }
    initial
}

/// Classifies audio/video content strictly from leading decrypted magic bytes (`KB-08-04`).
///
/// Never falls back to filename extensions, ensuring wrong-password unauthenticated `TFS1` media
/// streams are rejected before handing random bytes to Media Foundation.
#[must_use]
pub fn sniff_media_magic_kind(decrypted_header: &[u8], stripped_name: &str) -> Option<ContentKind> {
    let ext = Path::new(stripped_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| Zeroizing::new(e.to_ascii_lowercase()));
    let ext_ref = ext.as_deref().map_or("", String::as_str);
    sniff_magic_bytes(decrypted_header, stripped_name, ext_ref)
        .filter(|k| matches!(k, ContentKind::Audio | ContentKind::Video))
}

/// Strips outer encrypted container extensions (`.enc`, `.tfs2`, `.tfs1`, `.ssp`, `.age`)
/// without allocating on the heap.
#[must_use]
pub fn strip_outer_encrypted_suffixes(name: &str) -> &str {
    strip_encrypted_suffixes(name)
}

fn strip_encrypted_suffixes(name: &str) -> &str {
    let mut current = name;
    loop {
        let ext = Path::new(current).extension().and_then(|e| e.to_str());
        let suffix_len = match ext {
            Some(e) if e.eq_ignore_ascii_case("enc") => 4,
            Some(e) if e.eq_ignore_ascii_case("tfs2") || e.eq_ignore_ascii_case("tfs1") => 5,
            Some(e) if e.eq_ignore_ascii_case("ssp") || e.eq_ignore_ascii_case("age") => 4,
            _ => 0,
        };
        if suffix_len == 0 {
            return current;
        }
        match current.get(..current.len().saturating_sub(suffix_len)) {
            Some(trimmed) if !trimmed.is_empty() => current = trimmed,
            _ => return current,
        }
    }
}

fn ends_with_ascii_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.get(s.len() - suffix.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn is_tar_compound_filename(name: &str) -> bool {
    ends_with_ascii_ci(name, ".tar")
        || ends_with_ascii_ci(name, ".tar.gz")
        || ends_with_ascii_ci(name, ".tgz")
        || ends_with_ascii_ci(name, ".tar.bz2")
        || ends_with_ascii_ci(name, ".tbz2")
        || ends_with_ascii_ci(name, ".tar.xz")
        || ends_with_ascii_ci(name, ".txz")
        || ends_with_ascii_ci(name, ".tar.zst")
        || ends_with_ascii_ci(name, ".tzst")
}

fn sniff_magic_bytes(header: &[u8], stripped_name: &str, ext: &str) -> Option<ContentKind> {
    // Honest .rar boundary: detect RAR4/RAR5 magic strictly regardless of extension.
    if header.starts_with(b"Rar!\x1A\x07\x00") || header.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return Some(ContentKind::RarArchive);
    }
    if header.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(ContentKind::SevenZArchive);
    }
    if header.starts_with(b"%PDF-") {
        return Some(ContentKind::Pdf);
    }
    if header.starts_with(b"\x89PNG\r\n\x1a\n")
        || header.starts_with(&[0xFF, 0xD8, 0xFF])
        || header.starts_with(b"GIF87a")
        || header.starts_with(b"GIF89a")
        || header.starts_with(b"BM")
        || header.starts_with(b"II*\x00")
        || header.starts_with(b"MM\x00*")
        || header.starts_with(&[0x00, 0x00, 0x01, 0x00])
    {
        return Some(ContentKind::Image);
    }
    if header.starts_with(b"RIFF") {
        if let Some(tag) = header.get(8..12) {
            if tag == b"WEBP" {
                return Some(ContentKind::Image);
            }
            if tag == b"AVI " {
                return Some(ContentKind::Video);
            }
            if tag == b"WAVE" {
                return Some(ContentKind::Audio);
            }
        }
    }
    if header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
    {
        return Some(match ext {
            "docx" => ContentKind::OfficeDocx,
            "xlsx" => ContentKind::OfficeXlsx,
            "pptx" => ContentKind::OfficePptx,
            _ => ContentKind::ZipArchive,
        });
    }
    if header.get(257..262) == Some(b"ustar") {
        return Some(ContentKind::TarArchive);
    }
    if (header.starts_with(&[0x1F, 0x8B])
        || header.starts_with(b"BZh")
        || header.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
        || header.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]))
        && is_tar_compound_filename(stripped_name)
    {
        return Some(ContentKind::TarArchive);
    }
    if header.get(4..8) == Some(b"ftyp") {
        if matches!(ext, "m4a" | "aac") || header.get(8..12) == Some(b"M4A ") {
            return Some(ContentKind::Audio);
        }
        return Some(ContentKind::Video);
    }
    if header.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some(ContentKind::Video);
    }
    if header.starts_with(b"fLaC")
        || header.starts_with(b"OggS")
        || header.starts_with(b"ID3")
        || matches!(
            header.get(..2),
            Some(&[0xFF, 0xFB | 0xF3 | 0xF2 | 0xF1 | 0xF9])
        )
    {
        return Some(ContentKind::Audio);
    }
    if header.starts_with(&[0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11]) {
        return Some(if ext == "wma" {
            ContentKind::Audio
        } else {
            ContentKind::Video
        });
    }
    None
}

fn classify_extension(ext: &str) -> Option<ContentKind> {
    match ext {
        "txt" | "md" | "markdown" | "json" | "csv" | "tsv" | "ini" | "xml" | "log" | "yaml"
        | "yml" | "toml" | "sql" | "conf" | "cfg" | "env" | "rs" | "py" | "js" | "ts" | "jsx"
        | "tsx" | "java" | "kt" | "c" | "cpp" | "cc" | "h" | "hpp" | "cs" | "go" | "html"
        | "htm" | "css" | "sh" | "ps1" | "bat" | "cmd" | "properties" | "gitignore" => {
            Some(ContentKind::Text)
        }
        "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif" | "tif" | "tiff" | "ico" => {
            Some(ContentKind::Image)
        }
        "pdf" => Some(ContentKind::Pdf),
        "docx" => Some(ContentKind::OfficeDocx),
        "xlsx" => Some(ContentKind::OfficeXlsx),
        "pptx" => Some(ContentKind::OfficePptx),
        "zip" => Some(ContentKind::ZipArchive),
        "7z" => Some(ContentKind::SevenZArchive),
        "tar" | "tgz" | "tbz2" | "txz" | "tzst" => Some(ContentKind::TarArchive),
        "rar" => Some(ContentKind::RarArchive),
        "mp4" | "m4v" | "mov" | "webm" | "mkv" | "avi" | "wmv" => Some(ContentKind::Video),
        "mp3" | "wav" | "flac" | "m4a" | "aac" | "ogg" | "wma" => Some(ContentKind::Audio),
        _ => None,
    }
}

fn looks_like_text(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return true;
    }
    if sample.starts_with(&[0xEF, 0xBB, 0xBF])
        || sample.starts_with(&[0xFF, 0xFE])
        || sample.starts_with(&[0xFE, 0xFF])
    {
        return true;
    }
    let check_len = sample.len().min(SNIFF_HEADER_BYTES);
    let Some(slice) = sample.get(..check_len) else {
        return false;
    };
    if slice.contains(&0) {
        return false;
    }
    let mut control_count = 0usize;
    for &b in slice {
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C) {
            control_count += 1;
        }
    }
    control_count.saturating_mul(20) <= slice.len()
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<(), CryptoError> {
    if let Some(flag) = cancel {
        if flag.load(Ordering::Relaxed) {
            return Err(CryptoError::Cancelled);
        }
    }
    Ok(())
}

fn open_regular_encrypted_file(path: &Path) -> Result<(File, u64), CryptoError> {
    crate::io_util::open_regular_file_no_follow_with_share(path, true)
}

pub(crate) struct PreparedViewerCipher {
    pub(crate) cipher: Threefish1024,
    pub(crate) header: ParsedHeader,
    pub(crate) ciphertext_offset: u64,
    pub(crate) authenticated: bool,
    pub(crate) tfs2_pass2_mac: Option<(
        LockedSecret<TFS2_MAC_KEY_LEN>,
        [u8; TFS2_HEADER_LEN],
        [u8; HMAC_SHA256_LEN],
    )>,
}

pub(crate) fn prepare_viewer_cipher<R: Read + Seek>(
    reader: &mut R,
    total_len: u64,
    password_utf8: &[u8],
    allow_legacy_tfs1: bool,
    path_hint: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Result<PreparedViewerCipher, CryptoError> {
    check_cancel(cancel)?;
    let (header, raw_header) = read_header(reader)?;

    match header.format {
        FileFormat::Tfs1 => {
            // CRT-03: Always reject forged `.tfs2`/`.ssp`/`.age` extension containing TFS1 magic.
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
            validate_exact_len(total_len, expected_total)?;
            let key128 = derive_tfs1_key_cancellable(password_utf8, &header.salt, cancel, None)?;
            let cipher = Threefish1024::new(key128.as_array());
            drop(key128);
            Ok(PreparedViewerCipher {
                cipher,
                header,
                ciphertext_offset: TFS1_HEADER_LEN as u64,
                authenticated: false,
                tfs2_pass2_mac: None,
            })
        }
        FileFormat::Tfs2 => {
            let expected_total = expected_tfs2_total_len(header.original_size)?;
            validate_exact_len(total_len, expected_total)?;
            let keys = derive_tfs2_keys_cancellable(password_utf8, &header.salt, cancel, None)?;
            let ct_len = expected_ciphertext_len(header.original_size)?;

            // Authenticate-before-decrypt: verify full header + ciphertext HMAC-SHA256 strictly
            // before allocating plaintext RAM or decrypting a single block.
            let stored_tag = verify_tfs2_mac(
                reader,
                &raw_header,
                ct_len,
                expected_total,
                keys.mac_key.as_slice(),
                cancel,
            )?;

            reader.seek(SeekFrom::Start(TFS2_HEADER_LEN as u64))?;
            let cipher = Threefish1024::new(keys.enc_key.as_array());
            let mut pass2_mac_key = LockedSecret::<TFS2_MAC_KEY_LEN>::new_zeroed();
            pass2_mac_key
                .as_mut_slice()
                .copy_from_slice(keys.mac_key.as_slice());
            drop(keys);
            Ok(PreparedViewerCipher {
                cipher,
                header,
                ciphertext_offset: TFS2_HEADER_LEN as u64,
                authenticated: true,
                tfs2_pass2_mac: Some((pass2_mac_key, raw_header, stored_tag)),
            })
        }
    }
}

pub(crate) fn verify_tfs2_mac<R: Read + Seek>(
    reader: &mut R,
    raw_header: &[u8; TFS2_HEADER_LEN],
    ct_len: u64,
    expected_total: u64,
    mac_key: &[u8],
    cancel: Option<&AtomicBool>,
) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
    reader.seek(SeekFrom::Start(TFS2_HEADER_LEN as u64))?;
    let mut mac = StreamingHmacSha256::new(mac_key);
    mac.update(&raw_header[..TFS2_HEADER_LEN]);

    let mut mac_buf = Zeroizing::new(vec![0u8; STREAM_CHUNK_BYTES]);
    let mut remaining = ct_len;
    while remaining > 0 {
        check_cancel(cancel)?;
        let want = usize::try_from(remaining.min(mac_buf.len() as u64))
            .map_err(|_| CryptoError::SizeOverflow)?;
        let Some(slice) = mac_buf.get_mut(..want) else {
            return Err(CryptoError::SizeOverflow);
        };
        let got = read_full_or_eof(reader, slice)?;
        if got != want {
            return Err(CryptoError::TruncatedFile {
                expected_bytes: expected_total,
                actual_bytes: TFS2_HEADER_LEN as u64 + (ct_len - remaining) + got as u64,
            });
        }
        if let Some(filled) = mac_buf.get(..got) {
            mac.update(filled);
        }
        remaining -= got as u64;
    }

    let mut stored_tag = [0u8; HMAC_SHA256_LEN];
    let got_tag = read_full_or_eof(reader, &mut stored_tag)?;
    if got_tag != HMAC_SHA256_LEN {
        stored_tag.zeroize();
        return Err(CryptoError::TruncatedFile {
            expected_bytes: expected_total,
            actual_bytes: TFS2_HEADER_LEN as u64 + ct_len + got_tag as u64,
        });
    }
    if let Err(err) = mac.verify_tag(&stored_tag) {
        stored_tag.zeroize();
        return Err(err);
    }
    Ok(stored_tag)
}

const fn validate_exact_len(actual: u64, expected: u64) -> Result<(), CryptoError> {
    if actual < expected {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: expected,
            actual_bytes: actual,
        });
    }
    if actual > expected {
        return Err(CryptoError::TrailingBytes {
            expected_bytes: expected,
            actual_bytes: actual,
        });
    }
    Ok(())
}

/// Decrypts an authenticated file (`TFS2` / `.age`) directly into locked zeroizing RAM (`CRT-03`).
///
/// Writes `0` bytes to disk and fails closed against unauthenticated legacy `TFS1`/`SosTfs1`.
/// For `TFS2`, full header + ciphertext `HMAC-SHA256` authentication completes strictly BEFORE
/// allocating plaintext memory or decrypting a single byte.
/// To open unauthenticated legacy `TFS1`/`SosTfs1`, call [`decrypt_to_zeroizing_vec_with_legacy`]
/// with `allow_legacy_tfs1 = true`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`/`SosTfs1`,
/// [`CryptoError::AuthenticationFailed`] on wrong password or tampered `TFS2` bytes,
/// [`CryptoError::MemoryLimitExceeded`] when `original_size > max_ram_bytes`,
/// [`CryptoError::SymlinkRejected`], [`CryptoError::Cancelled`], or header/I/O errors.
pub fn decrypt_to_zeroizing_vec(
    path: &Path,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    decrypt_to_zeroizing_vec_with_legacy(path, password_utf8, max_ram_bytes, false, cancel)
}

/// Decrypts an encrypted file directly into `VirtualLock`-backed zeroizing RAM, optionally
/// permitting unauthenticated legacy `TFS1`/`SosTfs1` when `allow_legacy_tfs1 == true` (`CRT-03`).
///
/// Always fails closed if `path` asserts `.tfs2`/`.ssp`/`.age` while magic bytes are `TFS1`/`SosTfs1`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`], [`CryptoError::InvalidFormat`],
/// [`CryptoError::AuthenticationFailed`], [`CryptoError::MemoryLimitExceeded`],
/// [`CryptoError::SymlinkRejected`], [`CryptoError::Cancelled`], or header/I/O errors.
pub fn decrypt_to_zeroizing_vec_with_legacy(
    path: &Path,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    allow_legacy_tfs1: bool,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    match detect_container_kind(path)? {
        ContainerKind::SosTfs1 => {
            if path_asserts_authenticated_container(path) {
                return Err(CryptoError::InvalidFormat {
                    format: "SosTfs1",
                    reason: String::from(
                        "extension asserts authenticated container (.tfs2/.ssp/.age) but magic bytes are unauthenticated TFS1",
                    ),
                });
            }
            if !allow_legacy_tfs1 {
                return Err(CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" });
            }
            return crate::sos_tfs1::decrypt_sos_tfs1_to_memory(
                path,
                password_utf8,
                max_ram_bytes,
                cancel,
            );
        }
        ContainerKind::Age => {
            return decrypt_age_auto_to_memory(path, password_utf8, max_ram_bytes, cancel);
        }
        ContainerKind::Ssp1 => {
            return Err(CryptoError::NoMatchingKey);
        }
        ContainerKind::Tfs2 | ContainerKind::Tfs1 => {}
    }

    decrypt_tfs_to_zeroizing_vec(
        path,
        password_utf8,
        max_ram_bytes,
        allow_legacy_tfs1,
        cancel,
    )
}

fn decrypt_age_auto_to_memory(
    path: &Path,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    if let Ok(s) = core::str::from_utf8(password_utf8) {
        if s.trim().starts_with("AGE-SECRET-KEY-1") {
            let id = crate::age_format::AgeX25519Identity::parse(s)?;
            let ids = [&id];
            let creds = crate::age_format::AgeDecryptCredentials::identities(&ids);
            return crate::age_format::decrypt_age_to_memory(path, &creds, max_ram_bytes, cancel);
        }
    }
    let creds = crate::age_format::AgeDecryptCredentials::passphrase(password_utf8);
    crate::age_format::decrypt_age_to_memory(path, &creds, max_ram_bytes, cancel)
}

/// Decrypts an in-memory `TFS2` container byte slice strictly into `VirtualLock`-backed
/// [`DecryptedMemory`] (`0` disk bytes; fail-closed against unauthenticated `TFS1`, `CRT-03`).
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`,
/// [`CryptoError::AuthenticationFailed`], [`CryptoError::MemoryLimitExceeded`],
/// [`CryptoError::Cancelled`], or header/size errors.
pub fn decrypt_tfs_bytes_to_memory(
    raw: &[u8],
    name_hint: &str,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    decrypt_tfs_bytes_to_memory_with_legacy(
        raw,
        name_hint,
        password_utf8,
        max_ram_bytes,
        false,
        cancel,
    )
}

/// Decrypts an in-memory `TFS2` or (when `allow_legacy_tfs1 == true`) legacy `TFS1` container
/// byte slice strictly into `VirtualLock`-backed [`DecryptedMemory`] (`0` disk bytes, `CRT-03`).
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`], [`CryptoError::InvalidFormat`],
/// [`CryptoError::AuthenticationFailed`], [`CryptoError::MemoryLimitExceeded`],
/// [`CryptoError::Cancelled`], or header/size errors.
pub fn decrypt_tfs_bytes_to_memory_with_legacy(
    raw: &[u8],
    name_hint: &str,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    allow_legacy_tfs1: bool,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    let total_len = u64::try_from(raw.len()).map_err(|_| CryptoError::SizeOverflow)?;
    let mut cursor = Cursor::new(raw);
    decrypt_tfs_reader_to_memory(
        &mut cursor,
        total_len,
        Path::new(name_hint),
        password_utf8,
        max_ram_bytes,
        allow_legacy_tfs1,
        cancel,
    )
}

/// Decrypts any supported authenticated in-memory container (`TFS2`, `SSP1`, `.age`) directly into
/// `VirtualLock`-backed [`DecryptedMemory`] (`0` disk bytes; fail-closed against unauthenticated
/// `TFS1`/`SosTfs1`, `CRT-03`).
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`/`SosTfs1`,
/// [`CryptoError::InvalidMagic`], [`CryptoError::TruncatedFile`], [`CryptoError::NoMatchingKey`],
/// [`CryptoError::AuthenticationFailed`], [`CryptoError::MemoryLimitExceeded`],
/// [`CryptoError::Cancelled`], or format errors.
pub fn decrypt_container_bytes_to_memory(
    raw: &[u8],
    name_hint: &str,
    password_utf8: Option<&[u8]>,
    pq_vault: Option<&crate::sos_ssp1::PqVault>,
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    decrypt_container_bytes_to_memory_with_legacy(
        raw,
        name_hint,
        password_utf8,
        pq_vault,
        max_ram_bytes,
        false,
        cancel,
    )
}

/// Decrypts any supported in-memory container (`TFS2`, `SSP1`, `.age`, and when
/// `allow_legacy_tfs1 == true` legacy `TFS1`/`SosTfs1`) directly into `VirtualLock`-backed
/// [`DecryptedMemory`] (`0` disk bytes, `CRT-03`).
///
/// Always fails closed if `name_hint` asserts `.tfs2`/`.ssp`/`.age` while bytes are `TFS1`/`SosTfs1`.
///
/// # Errors
/// Returns [`CryptoError::LegacyFormatOptInRequired`], [`CryptoError::InvalidFormat`],
/// [`CryptoError::InvalidMagic`], [`CryptoError::TruncatedFile`], [`CryptoError::NoMatchingKey`],
/// [`CryptoError::AuthenticationFailed`], [`CryptoError::MemoryLimitExceeded`],
/// [`CryptoError::Cancelled`], or format errors.
pub fn decrypt_container_bytes_to_memory_with_legacy(
    raw: &[u8],
    name_hint: &str,
    password_utf8: Option<&[u8]>,
    pq_vault: Option<&crate::sos_ssp1::PqVault>,
    max_ram_bytes: usize,
    allow_legacy_tfs1: bool,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    let total_len = u64::try_from(raw.len()).map_err(|_| CryptoError::SizeOverflow)?;
    let head = raw.get(..raw.len().min(64)).unwrap_or(&[]);
    let Some(magic_ref) = head.first_chunk::<4>() else {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: 4,
            actual_bytes: total_len,
        });
    };
    let kind = classify_container_bytes_for_entry(name_hint, head, total_len)?
        .ok_or(CryptoError::InvalidMagic { found: *magic_ref })?;

    match kind {
        ContainerKind::Tfs2 | ContainerKind::Tfs1 => {
            if kind == ContainerKind::Tfs1 && !allow_legacy_tfs1 {
                return Err(CryptoError::LegacyFormatOptInRequired { format: "TFS1" });
            }
            let pw = password_utf8.ok_or(CryptoError::NoMatchingKey)?;
            decrypt_tfs_bytes_to_memory_with_legacy(
                raw,
                name_hint,
                pw,
                max_ram_bytes,
                allow_legacy_tfs1,
                cancel,
            )
        }
        ContainerKind::SosTfs1 => {
            if !allow_legacy_tfs1 {
                return Err(CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" });
            }
            let pw = password_utf8.ok_or(CryptoError::NoMatchingKey)?;
            crate::sos_tfs1::decrypt_sos_tfs1_bytes_to_memory(
                raw,
                name_hint,
                pw,
                max_ram_bytes,
                cancel,
            )
        }
        ContainerKind::Ssp1 => {
            let vault = pq_vault.ok_or(CryptoError::NoMatchingKey)?;
            let keys = vault.own_keypairs();
            let (mem, _meta) = crate::sos_ssp1::decrypt_ssp1_bytes_to_memory(
                raw,
                name_hint,
                &keys,
                max_ram_bytes,
                cancel,
            )?;
            Ok(mem)
        }
        ContainerKind::Age => {
            let secret = password_utf8.ok_or(CryptoError::NoMatchingKey)?;
            crate::age_format::decrypt_age_auto_bytes_to_memory(
                raw,
                name_hint,
                secret,
                max_ram_bytes,
                cancel,
            )
        }
    }
}

fn decrypt_tfs_to_zeroizing_vec(
    path: &Path,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    allow_legacy_tfs1: bool,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    let (mut file, total_len) = open_regular_encrypted_file(path)?;
    decrypt_tfs_reader_to_memory(
        &mut file,
        total_len,
        path,
        password_utf8,
        max_ram_bytes,
        allow_legacy_tfs1,
        cancel,
    )
}

fn precheck_tfs_reader_for_memory<R: Read + Seek>(
    reader: &mut R,
    total_len: u64,
    path: &Path,
    max_ram_bytes: usize,
    allow_legacy_tfs1: bool,
) -> Result<(), CryptoError> {
    // Check size cap & CRT-03 policy immediately after reading header so huge media files or
    // disallowed legacy TFS1 files fail fast before KDF.
    let (peek_header, _) = read_header(reader)?;
    if peek_header.format == FileFormat::Tfs1 {
        if path_asserts_authenticated_container(path) {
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
    }
    let limit_u64 = u64::try_from(max_ram_bytes).map_err(|_| CryptoError::SizeOverflow)?;
    if peek_header.original_size > limit_u64 {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: peek_header.original_size,
            limit_bytes: limit_u64,
        });
    }
    // CRT3-L1: Fail fast before KDF if `total_len` already exceeds the maximum valid container
    // length for `max_ram_bytes` (prevents Read-1 `original_size = 0` header-swap KDF/RAM DoS).
    let max_container_len = match peek_header.format {
        FileFormat::Tfs1 => expected_tfs1_total_len(limit_u64).ok(),
        FileFormat::Tfs2 => expected_tfs2_total_len(limit_u64).ok(),
    };
    if let Some(max_total) = max_container_len {
        if total_len > max_total {
            return Err(CryptoError::MemoryLimitExceeded {
                size_bytes: total_len,
                limit_bytes: limit_u64,
            });
        }
    }
    reader.seek(SeekFrom::Start(0))?;
    Ok(())
}

fn decrypt_tfs_ciphertext_to_locked<R: Read>(
    reader: &mut R,
    total_len: u64,
    prepared: &PreparedViewerCipher,
    orig_len: usize,
    ct_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<LockedBytes, CryptoError> {
    let mut locked = LockedBytes::new_zeroed(orig_len);
    // CRT3-L2: Stage decrypted 64 KiB chunks strictly inside `VirtualLock`-backed `LockedBytes`
    // (never unlocked pageable heap `Vec<u8>`).
    let mut chunk_buf = LockedBytes::new_zeroed(STREAM_CHUNK_BYTES);
    let mut ct_remaining = ct_len;
    let mut out_offset = 0usize;
    let mut block_counter = 0u64;
    // CRT2-M1: Compute a second streaming HMAC-SHA256 over the exact Pass-2 ciphertext bytes
    // before decrypting each chunk so SMB/external mutation between Pass 1 and Pass 2 fails
    // closed and zeroizes `locked` before any plaintext is returned.
    let mut pass2_mac = prepared
        .tfs2_pass2_mac
        .as_ref()
        .map(|(mac_key, raw_hdr, _)| {
            let mut m = StreamingHmacSha256::new(mac_key.as_slice());
            m.update(raw_hdr);
            m
        });

    while ct_remaining > 0 {
        if let Err(err) = check_cancel(cancel) {
            chunk_buf.zeroize_in_place();
            locked.zeroize_in_place();
            return Err(err);
        }
        let want = usize::try_from(ct_remaining.min(chunk_buf.len() as u64))
            .map_err(|_| CryptoError::SizeOverflow)?;
        let Some(slice) = chunk_buf.as_mut_bytes().get_mut(..want) else {
            chunk_buf.zeroize_in_place();
            locked.zeroize_in_place();
            return Err(CryptoError::SizeOverflow);
        };
        let got = match read_full_or_eof(reader, slice) {
            Ok(n) => n,
            Err(err) => {
                chunk_buf.zeroize_in_place();
                locked.zeroize_in_place();
                return Err(err.into());
            }
        };
        if got != want || got % THREEFISH_BLOCK_BYTES != 0 {
            chunk_buf.zeroize_in_place();
            locked.zeroize_in_place();
            return Err(CryptoError::TruncatedFile {
                expected_bytes: total_len,
                actual_bytes: prepared.ciphertext_offset + (ct_len - ct_remaining) + got as u64,
            });
        }

        if let Some(ref mut mac2) = pass2_mac {
            mac2.update(slice);
        }

        if let Err(err) = prepared
            .cipher
            .decrypt_blocks_in_place(slice, block_counter)
        {
            chunk_buf.zeroize_in_place();
            locked.zeroize_in_place();
            return Err(err);
        }

        let blocks = (got / THREEFISH_BLOCK_BYTES) as u64;
        let Some(next_counter) = block_counter.checked_add(blocks) else {
            chunk_buf.zeroize_in_place();
            locked.zeroize_in_place();
            return Err(CryptoError::SizeOverflow);
        };
        block_counter = next_counter;
        ct_remaining -= got as u64;

        let plain_need = orig_len.saturating_sub(out_offset);
        let copy_len = plain_need.min(got);
        if copy_len > 0 {
            if let (Some(src), Some(dst)) = (
                slice.get(..copy_len),
                locked
                    .as_mut_bytes()
                    .get_mut(out_offset..out_offset + copy_len),
            ) {
                dst.copy_from_slice(src);
                out_offset += copy_len;
            } else {
                chunk_buf.zeroize_in_place();
                locked.zeroize_in_place();
                return Err(CryptoError::SizeOverflow);
            }
        }
        slice.zeroize();
    }
    chunk_buf.zeroize_in_place();

    if let (Some(mac2), Some((_, _, stored_tag))) = (pass2_mac, prepared.tfs2_pass2_mac.as_ref()) {
        if let Err(err) = mac2.verify_tag(stored_tag) {
            locked.zeroize_in_place();
            return Err(err);
        }
    }

    Ok(locked)
}

fn decrypt_tfs_reader_to_memory<R: Read + Seek>(
    reader: &mut R,
    total_len: u64,
    path: &Path,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    allow_legacy_tfs1: bool,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    precheck_tfs_reader_for_memory(reader, total_len, path, max_ram_bytes, allow_legacy_tfs1)?;

    let prepared = prepare_viewer_cipher(
        reader,
        total_len,
        password_utf8,
        allow_legacy_tfs1,
        Some(path),
        cancel,
    )?;
    // CRT3-L1: Re-validate `original_size <= max_ram_bytes` on the Read-2 header strictly before
    // allocating `LockedBytes` (defends against Read-1/Read-2 header-swap TOCTOU).
    let limit_u64 = u64::try_from(max_ram_bytes).map_err(|_| CryptoError::SizeOverflow)?;
    if prepared.header.original_size > limit_u64 {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: prepared.header.original_size,
            limit_bytes: limit_u64,
        });
    }
    let orig_len =
        usize::try_from(prepared.header.original_size).map_err(|_| CryptoError::SizeOverflow)?;
    let ct_len = expected_ciphertext_len(prepared.header.original_size)?;

    reader.seek(SeekFrom::Start(prepared.ciphertext_offset))?;
    let locked =
        decrypt_tfs_ciphertext_to_locked(reader, total_len, &prepared, orig_len, ct_len, cancel)?;

    let content_kind = detect_content_kind_full(path, locked.as_bytes());
    let container_kind = match prepared.header.format {
        FileFormat::Tfs2 => ContainerKind::Tfs2,
        FileFormat::Tfs1 => ContainerKind::Tfs1,
    };

    Ok(DecryptedMemory {
        data: locked,
        format: prepared.header.format,
        container_kind,
        authenticated: prepared.authenticated,
        original_size: prepared.header.original_size,
        content_kind,
        embedded_filename: None,
    })
}

/// Random-access streaming decryptor (`Read + Seek`) over 128-byte `Threefish-1024` counter-tweak
/// blocks with a bounded (`<= 2 MiB`) `VirtualLock`-backed sliding plaintext window.
///
/// Enables instant seekable playback/inspection of large encrypted files without loading the full
/// file into RAM and with zero temporary files on disk.
pub struct SecureRandomAccessReader {
    source_path: PathBuf,
    file: File,
    file_identity: Option<(u32, u32, u32)>,
    cipher: Threefish1024,
    format: FileFormat,
    authenticated: bool,
    ciphertext_offset: u64,
    original_size: u64,
    expected_file_len: u64,
    pos: u64,
    window: LockedBytes,
    window_start_block: u64,
    window_valid_bytes: usize,
    wiped: bool,
}

impl SecureRandomAccessReader {
    /// Opens an authenticated `TFS2` file with the default 256 KiB locked sliding window
    /// (fail-closed against unauthenticated legacy `TFS1`, `CRT-03`).
    ///
    /// For `TFS2`, authenticates the entire file via `HMAC-SHA256` before returning `Ok(Self)`.
    /// To open unauthenticated legacy `TFS1`, call [`Self::open_with_legacy`].
    ///
    /// # Errors
    /// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`,
    /// [`CryptoError::AuthenticationFailed`] on wrong password or tampered `TFS2` file,
    /// [`CryptoError::SymlinkRejected`], [`CryptoError::Cancelled`], or header/I/O errors.
    pub fn open(
        path: &Path,
        password_utf8: &[u8],
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        Self::open_with_window_and_legacy(
            path,
            password_utf8,
            DEFAULT_RANDOM_ACCESS_WINDOW_BYTES,
            false,
            cancel,
        )
    }

    /// Opens a `TFS2` or (when `allow_legacy_tfs1 == true`) legacy `TFS1` file with the default
    /// 256 KiB locked sliding window (`CRT-03`).
    ///
    /// # Errors
    /// Returns [`CryptoError::LegacyFormatOptInRequired`], [`CryptoError::InvalidFormat`],
    /// [`CryptoError::AuthenticationFailed`], [`CryptoError::SymlinkRejected`],
    /// [`CryptoError::Cancelled`], or header/I/O errors.
    pub fn open_with_legacy(
        path: &Path,
        password_utf8: &[u8],
        allow_legacy_tfs1: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        Self::open_with_window_and_legacy(
            path,
            password_utf8,
            DEFAULT_RANDOM_ACCESS_WINDOW_BYTES,
            allow_legacy_tfs1,
            cancel,
        )
    }

    /// Opens an authenticated `TFS2` file with a custom sliding window size (fail-closed against
    /// unauthenticated legacy `TFS1`, `CRT-03`).
    ///
    /// # Errors
    /// Returns [`CryptoError::LegacyFormatOptInRequired`] on `TFS1`,
    /// [`CryptoError::AuthenticationFailed`] on wrong password or tampered `TFS2` file,
    /// [`CryptoError::SymlinkRejected`], [`CryptoError::Cancelled`], or header/I/O errors.
    pub fn open_with_window(
        path: &Path,
        password_utf8: &[u8],
        window_bytes: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        Self::open_with_window_and_legacy(path, password_utf8, window_bytes, false, cancel)
    }

    /// Opens a `TFS2` or (when `allow_legacy_tfs1 == true`) legacy `TFS1` file with a custom
    /// sliding window size (clamped to `128..=MAX_RANDOM_ACCESS_WINDOW_BYTES`, `CRT-03`).
    ///
    /// # Errors
    /// Returns [`CryptoError::LegacyFormatOptInRequired`], [`CryptoError::InvalidFormat`],
    /// [`CryptoError::AuthenticationFailed`], [`CryptoError::SymlinkRejected`],
    /// [`CryptoError::Cancelled`], or header/I/O errors.
    pub fn open_with_window_and_legacy(
        path: &Path,
        password_utf8: &[u8],
        window_bytes: usize,
        allow_legacy_tfs1: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, CryptoError> {
        let _scrub = FormatStackScrubGuard;
        let (mut file, total_len) = open_regular_encrypted_file(path)?;
        let file_identity = crate::io_util::file_handle_identity(&file)?;
        let prepared = prepare_viewer_cipher(
            &mut file,
            total_len,
            password_utf8,
            allow_legacy_tfs1,
            Some(path),
            cancel,
        )?;

        let clamped = window_bytes.clamp(THREEFISH_BLOCK_BYTES, MAX_RANDOM_ACCESS_WINDOW_BYTES);
        let aligned = (clamped / THREEFISH_BLOCK_BYTES).max(1) * THREEFISH_BLOCK_BYTES;
        let window = LockedBytes::new_zeroed(aligned);

        Ok(Self {
            source_path: path.to_path_buf(),
            file,
            file_identity,
            cipher: prepared.cipher,
            format: prepared.header.format,
            authenticated: prepared.authenticated,
            ciphertext_offset: prepared.ciphertext_offset,
            original_size: prepared.header.original_size,
            expected_file_len: total_len,
            pos: 0,
            window,
            window_start_block: 0,
            window_valid_bytes: 0,
            wiped: false,
        })
    }

    /// Returns the underlying encrypted file path on disk.
    #[must_use]
    pub fn source_path(&self) -> &Path {
        &self.source_path
    }

    /// Creates an independent [`SecureRandomAccessReader`] sharing the already-verified key
    /// schedule (cloned directly into a fresh page-isolated `VirtualLock` buffer) with its own OS
    /// file handle and bounded `VirtualLock` sliding window, enabling safe concurrent streaming
    /// (e.g. `SecureSubRangeReader` for Store media inside an open streaming ZIP64 archive)
    /// without re-running PBKDF2 or racing on Windows file pointers.
    ///
    /// # Errors
    /// Returns [`CryptoError::Cancelled`] if this reader was already wiped, or symlink/size/I/O
    /// errors if the backing file changed or became inaccessible.
    pub fn try_clone_reader(&self, window_bytes: usize) -> Result<Self, CryptoError> {
        if self.wiped {
            return Err(CryptoError::Cancelled);
        }
        let (file, total_len) = open_regular_encrypted_file(&self.source_path)?;
        validate_exact_len(total_len, self.expected_file_len)?;
        let cloned_identity = crate::io_util::file_handle_identity(&file)?;
        if self.file_identity != cloned_identity {
            drop(file);
            return Err(CryptoError::InputFileModified {
                expected_bytes: self.expected_file_len,
            });
        }
        let clamped = window_bytes.clamp(THREEFISH_BLOCK_BYTES, MAX_RANDOM_ACCESS_WINDOW_BYTES);
        let aligned = (clamped / THREEFISH_BLOCK_BYTES).max(1) * THREEFISH_BLOCK_BYTES;
        let window = LockedBytes::new_zeroed(aligned);
        Ok(Self {
            source_path: self.source_path.clone(),
            file,
            file_identity: cloned_identity,
            cipher: self.cipher.clone_locked(),
            format: self.format,
            authenticated: self.authenticated,
            ciphertext_offset: self.ciphertext_offset,
            original_size: self.original_size,
            expected_file_len: self.expected_file_len,
            pos: 0,
            window,
            window_start_block: 0,
            window_valid_bytes: 0,
            wiped: false,
        })
    }

    /// Returns the container format (`TFS2` or `TFS1`).
    #[must_use]
    pub const fn format(&self) -> FileFormat {
        self.format
    }

    /// Returns `true` when `TFS2` `HMAC-SHA256` was verified on open.
    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Returns the original plaintext size in bytes.
    #[must_use]
    pub const fn original_size(&self) -> u64 {
        self.original_size
    }

    /// Reports whether the sliding plaintext cache is locked in RAM via Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_window_locked(&self) -> bool {
        self.window.is_locked()
    }

    /// Returns the byte capacity of the bounded sliding window.
    #[must_use]
    pub const fn window_capacity(&self) -> usize {
        self.window.len()
    }

    /// Immediately zeroes the sliding plaintext window and disables further reads.
    pub fn wipe(&mut self) {
        self.window.zeroize_in_place();
        self.window_valid_bytes = 0;
        self.window_start_block = 0;
        self.wiped = true;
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

        let file_offset = self
            .ciphertext_offset
            .checked_add(byte_off)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "file offset overflow"))?;
        self.file.seek(SeekFrom::Start(file_offset))?;

        self.window.zeroize_in_place();
        let Some(target) = self.window.as_mut_bytes().get_mut(..aligned_read) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "window slice out of bounds",
            ));
        };
        let got = read_full_or_eof(&mut self.file, target)?;
        if got != aligned_read {
            self.window.zeroize_in_place();
            self.window_valid_bytes = 0;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "encrypted file truncated during random-access read",
            ));
        }

        self.cipher
            .decrypt_blocks_in_place(target, block_idx)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        let plain_avail = self.original_size.saturating_sub(byte_off);
        let valid_plain = usize::try_from(plain_avail.min(aligned_read as u64)).unwrap_or(0);
        // Scrub any 0x7F padding bytes beyond `original_size` so padding never lingers in RAM.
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

impl Read for SecureRandomAccessReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.wiped {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "secure reader has been wiped",
            ));
        }
        if out.is_empty() || self.pos >= self.original_size {
            return Ok(0);
        }

        let mut total_copied = 0usize;
        while total_copied < out.len() && self.pos < self.original_size {
            let win_start_byte = self
                .window_start_block
                .saturating_mul(THREEFISH_BLOCK_BYTES as u64);
            let win_end_byte = win_start_byte.saturating_add(self.window_valid_bytes as u64);

            if self.window_valid_bytes == 0 || self.pos < win_start_byte || self.pos >= win_end_byte
            {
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

impl Seek for SecureRandomAccessReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        if self.wiped {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "secure reader has been wiped",
            ));
        }
        let target: i128 = match style {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(delta) => i128::from(self.original_size) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek before start of decrypted stream",
            ));
        }
        let new_pos = u64::try_from(target)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek position overflow"))?;
        self.pos = new_pos;
        Ok(self.pos)
    }
}

impl fmt::Debug for SecureRandomAccessReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureRandomAccessReader")
            .field("format", &self.format)
            .field("authenticated", &self.authenticated)
            .field("original_size", &self.original_size)
            .field("pos", &self.pos)
            .field("window_capacity", &self.window.len())
            .field("window_locked", &self.window.is_locked())
            .field("wiped", &self.wiped)
            .finish_non_exhaustive()
    }
}

fn validate_atomic_save_dest(dest_path: &Path, overwrite: bool) -> Result<(), CryptoError> {
    crate::engine::validate_file_output_path(dest_path)?;
    crate::engine::validate_dest_ancestors_no_symlinks(dest_path)?;
    if let Ok(meta) = fs::symlink_metadata(dest_path) {
        if is_reparse_or_symlink(&meta) {
            return Err(CryptoError::SymlinkRejected {
                path: dest_path.display().to_string(),
            });
        }
        if meta.is_dir() {
            return Err(CryptoError::InvalidDestinationType {
                message: format!(
                    "destination path is an existing directory: {}",
                    dest_path.display()
                ),
            });
        }
        if !overwrite {
            return Err(CryptoError::DestinationExists {
                path: dest_path.display().to_string(),
            });
        }
    }
    Ok(())
}

/// Atomically encrypts plaintext bytes from RAM into an authenticated `TFS2` file on disk.
///
/// Uses [`AtomicTempFile`] (`FILE_DISPOSITION_INFO` + `flush` + `sync_all` + `MoveFileExW`) so
/// `0` plaintext bytes ever touch SSD/disk and `dest_path` stays untouched on error or cancel.
///
/// # Errors
/// Returns [`CryptoError::DestinationExists`], [`CryptoError::SymlinkRejected`],
/// [`CryptoError::Cancelled`], [`CryptoError::RngFailure`], or I/O errors.
pub fn encrypt_bytes_to_tfs2_atomic(
    plaintext: &[u8],
    dest_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    encrypt_bytes_atomic_impl(
        plaintext,
        dest_path,
        password_utf8,
        FileFormat::Tfs2,
        overwrite,
        cancel,
    )
}

/// Atomically encrypts plaintext bytes directly from RAM into legacy `TFS1` format (explicit
/// opt-in compatibility path when the user consciously chooses to preserve `TFS1`).
///
/// # Errors
/// Returns [`CryptoError::DestinationExists`], [`CryptoError::SymlinkRejected`],
/// [`CryptoError::Cancelled`], [`CryptoError::RngFailure`], or I/O errors.
pub fn encrypt_bytes_to_tfs1_atomic(
    plaintext: &[u8],
    dest_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    encrypt_bytes_atomic_impl(
        plaintext,
        dest_path,
        password_utf8,
        FileFormat::Tfs1,
        overwrite,
        cancel,
    )
}

fn encrypt_bytes_atomic_impl(
    plaintext: &[u8],
    dest_path: &Path,
    password_utf8: &[u8],
    format: FileFormat,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    validate_atomic_save_dest(dest_path, overwrite)?;

    let salt = generate_salt()?;
    let orig_size = u64::try_from(plaintext.len()).map_err(|_| CryptoError::SizeOverflow)?;
    let mut temp = AtomicTempFile::create_for_destination(dest_path)?;
    let mut cursor = Cursor::new(plaintext);

    let written = match format {
        FileFormat::Tfs2 => expected_tfs2_total_len(orig_size)?,
        FileFormat::Tfs1 => expected_tfs1_total_len(orig_size)?,
    };
    {
        let mut writer = ZeroizingBufWriter::with_capacity(STREAM_CHUNK_BYTES, temp.file_mut()?);
        match format {
            FileFormat::Tfs2 => encrypt_tfs2_stream_with_salt(
                &mut cursor,
                &mut writer,
                password_utf8,
                &salt,
                orig_size,
                cancel,
                |_, _| {},
            )?,
            FileFormat::Tfs1 => encrypt_tfs1_stream_with_salt(
                &mut cursor,
                &mut writer,
                password_utf8,
                &salt,
                orig_size,
                cancel,
                |_, _| {},
            )?,
        }
        writer.flush()?;
        let _ = writer.into_inner()?;
    };

    check_cancel(cancel)?;
    temp.commit(dest_path, overwrite)?;
    Ok(written)
}

/// Lists sibling encrypted files (`TFS2` / `TFS1` with valid headers and sizes) in the parent
/// directory of `path` for deterministic Prev/Next folder navigation in the Secure Viewer.
///
/// Symlinks/reparse points and directories are strictly skipped.
///
/// # Errors
/// Returns [`CryptoError::Io`] if the parent directory cannot be read.
pub fn list_sibling_encrypted_files(path: &Path) -> Result<Vec<PathBuf>, CryptoError> {
    crate::engine::validate_path_ancestors_no_symlinks(path)?;
    let Some(parent) = path.parent() else {
        return Ok(vec![path.to_path_buf()]);
    };
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let dir_meta = fs::symlink_metadata(dir)?;
    if is_reparse_or_symlink(&dir_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: dir.display().to_string(),
        });
    }

    let mut items: Vec<PathBuf> = Vec::new();
    let mut probe = Zeroizing::new([0u8; 64]);
    crate::io_util::read_dir_zeroizing(dir, |entry| {
        if entry.is_reparse_point || !entry.is_file {
            return true;
        }
        probe.zeroize();
        let got = entry.read_prefix(probe.as_mut_slice());
        let head = probe.get(..got).unwrap_or(&[]);
        let mut tfs_size_valid = false;
        if matches!(head.first_chunk::<4>(), Some(b"TFS1" | b"TFS2")) {
            let mut cur = std::io::Cursor::new(head);
            if let Ok((hdr, _)) = crate::format::read_header(&mut cur) {
                let expected = match hdr.format {
                    FileFormat::Tfs1 => crate::format::expected_tfs1_total_len(hdr.original_size),
                    FileFormat::Tfs2 => crate::format::expected_tfs2_total_len(hdr.original_size),
                };
                tfs_size_valid = expected.is_ok_and(|exp| exp == entry.size_bytes);
            }
        }
        if tfs_size_valid
            || matches!(
                detect_container_kind_disk_prefix(head, entry.size_bytes),
                Some(ContainerKind::SosTfs1 | ContainerKind::Ssp1 | ContainerKind::Age)
            )
        {
            items.push(entry.join_path(dir));
        }
        true
    })?;
    probe.zeroize();

    items.sort_by(|a, b| {
        let a_key = a
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().to_ascii_lowercase());
        let b_key = b
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().to_ascii_lowercase());
        a_key.cmp(&b_key).then_with(|| a.cmp(b))
    });

    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn tfs2_ram_decrypt_and_atomic_save_roundtrip_plus_tamper_rejection() {
        let dir = tempdir().expect("tempdir");
        let enc_path = dir.path().join("notes.txt.enc");
        let plaintext = b"Secret note line 1\n\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82 \xD0\xBC\xD0\xB8\xD1\x80!\n";
        let pw = b"correct-horse-battery-staple";

        let written = encrypt_bytes_to_tfs2_atomic(plaintext, &enc_path, pw, false, None)
            .expect("atomic tfs2 save");
        assert_eq!(
            written,
            expected_tfs2_total_len(plaintext.len() as u64).unwrap()
        );

        // Overwrite=false must reject existing file without altering it.
        let err = encrypt_bytes_to_tfs2_atomic(b"other", &enc_path, pw, false, None)
            .expect_err("overwrite=false must fail");
        assert!(matches!(err, CryptoError::DestinationExists { .. }));

        // Decrypt directly to VirtualLock-backed RAM.
        let mut mem = decrypt_to_zeroizing_vec(&enc_path, pw, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
            .expect("decrypt to ram");
        assert_eq!(mem.format(), FileFormat::Tfs2);
        assert!(mem.is_authenticated());
        assert_eq!(mem.content_kind(), ContentKind::Text);
        assert_eq!(mem.as_bytes(), plaintext);
        mem.zeroize_now();
        assert!(mem.as_bytes().iter().all(|&b| b == 0));

        // Wrong password must fail authentication before exposing any byte.
        let wrong = decrypt_to_zeroizing_vec(
            &enc_path,
            b"wrong-password",
            DEFAULT_VIEWER_MAX_RAM_BYTES,
            None,
        )
        .expect_err("wrong password");
        assert!(matches!(wrong, CryptoError::AuthenticationFailed));

        // 1-bit tamper in ciphertext must fail authentication.
        let mut raw = fs::read(&enc_path).expect("read enc");
        raw[TFS2_HEADER_LEN] ^= 0x01;
        let tampered_path = dir.path().join("tampered.txt.enc");
        fs::write(&tampered_path, &raw).expect("write tampered");
        let tamper_err =
            decrypt_to_zeroizing_vec(&tampered_path, pw, DEFAULT_VIEWER_MAX_RAM_BYTES, None)
                .expect_err("tamper must fail");
        assert!(matches!(tamper_err, CryptoError::AuthenticationFailed));
    }

    #[test]
    fn ram_cap_and_tfs1_unauthenticated_flag_are_enforced() {
        let dir = tempdir().expect("tempdir");
        let tfs1_path = dir.path().join("legacy.log.tfs1");
        let data = vec![b'A'; 4096];
        let pw = b"legacy-pass";

        encrypt_bytes_to_tfs1_atomic(&data, &tfs1_path, pw, false, None).expect("save tfs1");

        // CRT-03: Default decrypt_to_zeroizing_vec rejects unauthenticated TFS1 without opt-in.
        let optin_err = decrypt_to_zeroizing_vec(&tfs1_path, pw, 8192, None)
            .expect_err("default decrypt must reject TFS1");
        assert!(matches!(
            optin_err,
            CryptoError::LegacyFormatOptInRequired { format: "TFS1" }
        ));

        // Cap below original_size must fail fast before allocation/KDF even with legacy opt-in.
        let cap_err = decrypt_to_zeroizing_vec_with_legacy(&tfs1_path, pw, 1024, true, None)
            .expect_err("cap must be enforced");
        assert!(matches!(
            cap_err,
            CryptoError::MemoryLimitExceeded {
                size_bytes: 4096,
                limit_bytes: 1024
            }
        ));

        let mem = decrypt_to_zeroizing_vec_with_legacy(&tfs1_path, pw, 8192, true, None)
            .expect("tfs1 decrypt");
        assert_eq!(mem.format(), FileFormat::Tfs1);
        assert!(!mem.is_authenticated());
        assert_eq!(mem.content_kind(), ContentKind::Text);
        assert_eq!(mem.as_bytes(), data.as_slice());
    }

    #[test]
    fn random_access_reader_matches_plaintext_across_arbitrary_seeks() {
        let dir = tempdir().expect("tempdir");
        // Unaligned size spanning >10 Threefish-1024 blocks (128B each).
        let plaintext: Vec<u8> = (0..3517usize)
            .map(|i| ((i * 73 + 19) & 0xFF) as u8)
            .collect();
        let pw = b"seek-password";

        for (name, is_tfs2) in [("media.mp4.enc", true), ("legacy.bin.tfs1", false)] {
            let path = dir.path().join(name);
            if is_tfs2 {
                encrypt_bytes_to_tfs2_atomic(&plaintext, &path, pw, false, None).expect("tfs2");
            } else {
                encrypt_bytes_to_tfs1_atomic(&plaintext, &path, pw, false, None).expect("tfs1");
            }

            // Use small 384-byte window (3 blocks) to stress sliding-window reloads.
            if !is_tfs2 {
                let rej = SecureRandomAccessReader::open_with_window(&path, pw, 384, None)
                    .expect_err("default open_with_window must reject legacy TFS1");
                assert!(matches!(
                    rej,
                    CryptoError::LegacyFormatOptInRequired { format: "TFS1" }
                ));
            }
            let mut reader = SecureRandomAccessReader::open_with_window_and_legacy(
                &path, pw, 384, !is_tfs2, None,
            )
            .expect("open");
            assert_eq!(reader.is_authenticated(), is_tfs2);
            assert_eq!(reader.original_size(), plaintext.len() as u64);
            assert_eq!(reader.window_capacity(), 384);

            // Full sequential read.
            let mut full = Vec::new();
            reader.read_to_end(&mut full).expect("read_to_end");
            assert_eq!(full, plaintext);

            // Forward, backward, cross-block, tail, and End-relative seeks.
            let probes = [
                (0usize, 13usize),
                (127, 5),
                (128, 256),
                (1000, 777),
                (3500, 50),
                (511, 130),
                (0, 3517),
            ];
            for (offset, len) in probes {
                let pos = reader.seek(SeekFrom::Start(offset as u64)).expect("seek");
                assert_eq!(pos, offset as u64);
                let mut buf = vec![0u8; len];
                let got = read_full_or_eof(&mut reader, &mut buf).expect("read probe");
                let expected_end = (offset + len).min(plaintext.len());
                assert_eq!(got, expected_end - offset);
                assert_eq!(&buf[..got], &plaintext[offset..expected_end]);
            }

            // SeekFrom::End(-25)
            let tail_pos = reader.seek(SeekFrom::End(-25)).expect("seek end");
            assert_eq!(tail_pos, (plaintext.len() - 25) as u64);
            let mut tail = vec![0u8; 25];
            reader.read_exact(&mut tail).expect("read tail");
            assert_eq!(tail, &plaintext[plaintext.len() - 25..]);

            // Seek before 0 must error.
            assert!(reader.seek(SeekFrom::Start(0)).is_ok());
            assert!(reader.seek(SeekFrom::Current(-1)).is_err());

            // Wipe must reject subsequent reads.
            reader.wipe();
            let mut dummy = [0u8; 8];
            assert!(reader.read(&mut dummy).is_err());
        }

        // Wrong password on TFS2 must reject on open.
        let tfs2_path = dir.path().join("media.mp4.enc");
        let err = SecureRandomAccessReader::open(&tfs2_path, b"bad-pass", None)
            .expect_err("wrong pass must fail open");
        assert!(matches!(err, CryptoError::AuthenticationFailed));
    }

    #[test]
    fn content_detection_and_sibling_listing_work() {
        assert_eq!(
            original_display_name(Path::new("C:\\Vault\\passwords.txt.tfs2.enc")),
            "passwords.txt"
        );
        assert_eq!(
            detect_content_kind(Path::new("pic.bin.enc"), b"\x89PNG\r\n\x1a\n1234"),
            ContentKind::Image
        );
        assert_eq!(
            detect_content_kind(Path::new("doc.enc"), b"%PDF-1.7\n"),
            ContentKind::Pdf
        );
        assert_eq!(
            detect_content_kind(Path::new("report.docx.enc"), b"PK\x03\x04rest"),
            ContentKind::OfficeDocx
        );
        assert_eq!(
            detect_content_kind(Path::new("clip.mp4.enc"), b"\x00\x00\x00\x18ftypisom"),
            ContentKind::Video
        );
        assert_eq!(
            detect_content_kind(Path::new("song.m4a.enc"), b"\x00\x00\x00\x20ftypM4A "),
            ContentKind::Audio
        );
        assert_eq!(
            detect_content_kind(Path::new("readme.md.enc"), b"# Heading\nBody"),
            ContentKind::Text
        );

        let dir = tempdir().expect("tempdir");
        let a = dir.path().join("b_second.txt.enc");
        let b = dir.path().join("A_first.txt.enc");
        let plain = dir.path().join("not_encrypted.txt");
        encrypt_bytes_to_tfs2_atomic(b"2", &a, b"pw", false, None).expect("a");
        encrypt_bytes_to_tfs2_atomic(b"1", &b, b"pw", false, None).expect("b");
        fs::write(&plain, b"plain").expect("plain");

        let siblings = list_sibling_encrypted_files(&a).expect("siblings");
        assert_eq!(siblings, vec![b, a]);
    }

    #[test]
    fn decrypt_container_bytes_to_memory_covers_all_five_formats_and_rejects_tampered_tfs2() {
        let dir = tempdir().expect("tempdir");
        let pw = b"ViewerAllFormats#2026";
        let secret = b"ALL_FIVE_FORMATS_RAM_SECRET_2026";

        // 1. TFS2 + tampered TFS2
        let tfs2_path = dir.path().join("note.txt.tfs2");
        encrypt_bytes_to_tfs2_atomic(secret, &tfs2_path, pw, false, None).expect("enc tfs2");
        let mut tfs2_raw = fs::read(&tfs2_path).expect("read tfs2");
        let m_tfs2 = decrypt_container_bytes_to_memory(
            &tfs2_raw,
            "note.txt.tfs2",
            Some(pw),
            None,
            1024 * 1024,
            None,
        )
        .expect("dec tfs2");
        assert_eq!(m_tfs2.container_kind(), ContainerKind::Tfs2);
        assert!(m_tfs2.is_authenticated());
        assert_eq!(m_tfs2.as_bytes(), secret);
        assert_eq!(m_tfs2.content_kind(), ContentKind::Text);

        let flip = tfs2_raw.len() - 40;
        tfs2_raw[flip] ^= 0x01;
        let bad = decrypt_container_bytes_to_memory(
            &tfs2_raw,
            "note.txt.tfs2",
            Some(pw),
            None,
            1024 * 1024,
            None,
        );
        assert!(matches!(bad, Err(CryptoError::AuthenticationFailed)));

        // 2. PcCryptor TFS1 (fail-closed by default, opt-in decrypts)
        let tfs1_path = dir.path().join("legacy.txt.tfs1");
        encrypt_bytes_to_tfs1_atomic(secret, &tfs1_path, pw, false, None).expect("enc tfs1");
        let tfs1_raw = fs::read(&tfs1_path).expect("read tfs1");
        assert!(matches!(
            decrypt_container_bytes_to_memory(
                &tfs1_raw,
                "legacy.txt.tfs1",
                Some(pw),
                None,
                1024 * 1024,
                None,
            ),
            Err(CryptoError::LegacyFormatOptInRequired { format: "TFS1" })
        ));
        let m_tfs1 = decrypt_container_bytes_to_memory_with_legacy(
            &tfs1_raw,
            "legacy.txt.tfs1",
            Some(pw),
            None,
            1024 * 1024,
            true,
            None,
        )
        .expect("dec tfs1");
        assert_eq!(m_tfs1.container_kind(), ContainerKind::Tfs1);
        assert!(!m_tfs1.is_authenticated());
        assert_eq!(m_tfs1.as_bytes(), secret);

        // 3. SendOtherSocials TFS1 (fail-closed by default, opt-in decrypts)
        let plain_sos = dir.path().join("sos_doc.txt");
        fs::write(&plain_sos, secret).expect("write plain sos");
        let sos_path = dir.path().join("sos_doc.zip");
        crate::encrypt_file_to_sos_tfs1_compat_atomic(&plain_sos, &sos_path, pw, true, None)
            .expect("enc sos");
        let sos_raw = fs::read(&sos_path).expect("read sos");
        assert!(matches!(
            decrypt_container_bytes_to_memory(
                &sos_raw,
                "sos_doc.zip",
                Some(pw),
                None,
                1024 * 1024,
                None,
            ),
            Err(CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" })
        ));
        let m_sos = decrypt_container_bytes_to_memory_with_legacy(
            &sos_raw,
            "sos_doc.zip",
            Some(pw),
            None,
            1024 * 1024,
            true,
            None,
        )
        .expect("dec sos");
        assert_eq!(m_sos.container_kind(), ContainerKind::SosTfs1);
        assert!(!m_sos.is_authenticated());
        assert!(m_sos.as_bytes().starts_with(b"PK\x03\x04"));

        // 4. SSP1 PQ-B (both chunked file AND single-shot text!)
        let kp = crate::PqKeyPair::generate(crate::PqSuite::PqB).expect("keygen");
        let card = kp.public_card().clone();
        let mut vault = crate::PqVault::default();
        vault.own_keys.push(crate::VaultOwnKey {
            alias: String::from("ViewerPQ"),
            created_at_epoch_ms: 1_798_122_620_000,
            keypair: kp,
        });
        let ssp_file = dir.path().join("doc.ssp");
        let ssp_opts = crate::Ssp1EncryptOptions {
            recipients: &[&card],
            content_type: crate::CONTENT_TYPE_FILE,
            include_recipient_hint: true,
            filename: "sos_doc.txt",
            mime_type: "text/plain",
            overwrite: true,
        };
        crate::encrypt_ssp1_file_atomic(&plain_sos, &ssp_file, &ssp_opts, None)
            .expect("enc ssp file");
        let ssp_file_raw = fs::read(&ssp_file).expect("read ssp file");
        let m_ssp_file = decrypt_container_bytes_to_memory(
            &ssp_file_raw,
            "doc.ssp",
            None,
            Some(&vault),
            1024 * 1024,
            None,
        )
        .expect("dec ssp file");
        assert_eq!(m_ssp_file.container_kind(), ContainerKind::Ssp1);
        assert!(m_ssp_file.is_authenticated());
        assert_eq!(m_ssp_file.as_bytes(), secret);
        assert_eq!(m_ssp_file.embedded_filename(), Some("sos_doc.txt"));

        let ssp_text_raw = crate::encrypt_ssp1_text(
            &card,
            "PQ_SINGLE_SHOT_NOTE_TEXT",
            crate::CONTENT_TYPE_TEXT,
            true,
            0,
        )
        .expect("enc ssp text");
        let m_ssp_text = decrypt_container_bytes_to_memory(
            &ssp_text_raw,
            "chat.ssp",
            None,
            Some(&vault),
            1024 * 1024,
            None,
        )
        .expect("dec ssp text");
        assert_eq!(m_ssp_text.container_kind(), ContainerKind::Ssp1);
        assert_eq!(m_ssp_text.as_bytes(), b"PQ_SINGLE_SHOT_NOTE_TEXT");

        // 5. .age (passphrase + X25519 ASCII armor)
        let age_pw_raw = crate::encrypt_age_bytes(
            secret,
            &crate::AgeEncryptTarget::Passphrase {
                passphrase: pw,
                work_factor: crate::MIN_AGE_SCRYPT_WORK_FACTOR,
            },
            false,
        )
        .expect("enc age pw");
        let m_age_pw = decrypt_container_bytes_to_memory(
            &age_pw_raw,
            "memo.txt.age",
            Some(pw),
            None,
            1024 * 1024,
            None,
        )
        .expect("dec age pw");
        assert_eq!(m_age_pw.container_kind(), ContainerKind::Age);
        assert!(m_age_pw.is_authenticated());
        assert_eq!(m_age_pw.as_bytes(), secret);

        let id = crate::AgeX25519Identity::generate().expect("age id");
        let rec = id.to_recipient();
        let id_str = id.to_bech32_zeroizing();
        let age_x_raw =
            crate::encrypt_age_bytes(secret, &crate::AgeEncryptTarget::X25519(&[rec]), true)
                .expect("enc age x25519");
        let m_age_x = decrypt_container_bytes_to_memory(
            &age_x_raw,
            "x_memo.txt.age",
            Some(id_str.as_bytes()),
            None,
            1024 * 1024,
            None,
        )
        .expect("dec age x25519");
        assert_eq!(m_age_x.container_kind(), ContainerKind::Age);
        assert_eq!(m_age_x.as_bytes(), secret);

        // Plain ASCII text starting with magic-like prefixes MUST NOT false-positive!
        for plain_text in [
            b"SSP1_PQB_NESTED_ARCHIVE_OK".as_slice(),
            b"TFS2 specification notes and examples for cloud backup",
            b"TFS1 legacy documentation file",
        ] {
            assert_eq!(
                detect_container_kind_from_bytes(plain_text, plain_text.len() as u64),
                None,
                "plain text starting with container prefix must not false-positive"
            );
            assert_eq!(
                classify_container_bytes_for_entry(
                    "plain_notes.txt",
                    plain_text,
                    plain_text.len() as u64
                )
                .expect("plain txt must succeed as None"),
                None
            );
        }

        // KB-08-01: suffixed encrypted containers with version flips, truncation, or bad headers
        // MUST fail closed with an explicit CryptoError instead of returning Ok(None)!
        let mut ver_flipped = tfs2_raw.clone();
        ver_flipped[4] = 0x02;
        assert!(matches!(
            classify_container_bytes_for_entry(
                "01_corrupt_ver.txt.tfs2",
                &ver_flipped[..64.min(ver_flipped.len())],
                ver_flipped.len() as u64,
            ),
            Err(CryptoError::UnsupportedVersion {
                format: "TFS2",
                version: 2
            })
        ));
        let trunc_tfs2 = &tfs2_raw[..tfs2_raw.len() - 1];
        assert!(matches!(
            classify_container_bytes_for_entry(
                "02_trunc.txt.tfs2",
                &trunc_tfs2[..64.min(trunc_tfs2.len())],
                trunc_tfs2.len() as u64,
            ),
            Err(CryptoError::InvalidFormat { format: "TFS2", .. })
        ));
        assert!(matches!(
            classify_container_bytes_for_entry("03_tiny.txt.tfs2", b"TFS2\x01short", 10),
            Err(CryptoError::TruncatedFile { .. })
        ));
        assert!(matches!(
            classify_container_bytes_for_entry(
                "04_corrupt_hdr.txt.age",
                b"age-encryption.org/v99\nbad",
                26,
            ),
            Err(CryptoError::InvalidFormat { format: "age", .. })
        ));
        assert!(matches!(
            classify_container_bytes_for_entry(
                "05_corrupt_ver.ssp",
                b"SSP1\x09rest_of_bad_ssp_container_payload_bytes_here_1234567890123456",
                65,
            ),
            Err(CryptoError::UnsupportedVersion {
                format: "SSP1",
                version: 9
            })
        ));
        assert!(matches!(
            classify_container_bytes_for_entry("06_bad_magic.enc", b"XXXXraw_garbage", 15),
            Err(CryptoError::InvalidMagic {
                found: [b'X', b'X', b'X', b'X']
            })
        ));

        // KB-08-04: sniff_media_magic_kind verifies actual audio/video signatures only.
        assert_eq!(
            sniff_media_magic_kind(b"RIFF\x24\x00\x00\x00WAVEfmt ", "song.wav"),
            Some(ContentKind::Audio)
        );
        assert_eq!(
            sniff_media_magic_kind(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00", "clip.mp4"),
            Some(ContentKind::Video)
        );
        assert_eq!(
            sniff_media_magic_kind(
                b"\x91\x4F\x22\xA8\xDE\xAD\xBE\xEF\x13\x37\x01\x02",
                "song.wav"
            ),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn ext09_viewer_rejects_ntfs_junction_ancestors_for_open_save_and_siblings() {
        let dir = tempdir().expect("tempdir");
        let real_dir = dir.path().join("real_vault");
        fs::create_dir(&real_dir).expect("mkdir real");
        let enc = real_dir.join("note.txt.tfs2");
        let pw = b"ext09-junction-pw";
        encrypt_bytes_to_tfs2_atomic(b"SECRET", &enc, pw, true, None).expect("encrypt");

        let junc_dir = dir.path().join("junc_vault");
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

        let junc_file = junc_dir.join("note.txt.tfs2");
        assert!(matches!(
            decrypt_to_zeroizing_vec(&junc_file, pw, 1024 * 1024, None),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            SecureRandomAccessReader::open(&junc_file, pw, None),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            encrypt_bytes_to_tfs2_atomic(b"NEW", &junc_dir.join("new.tfs2"), pw, true, None),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        assert!(matches!(
            list_sibling_encrypted_files(&junc_file),
            Err(CryptoError::SymlinkRejected { .. })
        ));
        let _ = fs::remove_dir(&junc_dir);
    }

    #[cfg(windows)]
    #[test]
    fn ext_final_27_random_access_denies_write_delete_and_verifies_file_identity() {
        let dir = tempdir().expect("tempdir");
        let f1 = dir.path().join("vault_a.tfs2");
        let f2 = dir.path().join("vault_b.tfs2");
        let pw = b"ext-final-27-identity-pw";
        encrypt_bytes_to_tfs2_atomic(b"PAYLOAD_ALPHA_16", &f1, pw, true, None).expect("enc 1");
        encrypt_bytes_to_tfs2_atomic(b"PAYLOAD_BRAVO_16", &f2, pw, true, None).expect("enc 2");
        assert_eq!(
            fs::metadata(&f1).expect("m1").len(),
            fs::metadata(&f2).expect("m2").len()
        );

        let mut ra = SecureRandomAccessReader::open(&f1, pw, None).expect("open ra");
        // Concurrent write or delete must be rejected while `FILE_SHARE_READ` handle is held.
        assert!(
            fs::OpenOptions::new().write(true).open(&f1).is_err(),
            "FILE_SHARE_READ must block concurrent writers"
        );
        assert!(
            fs::remove_file(&f1).is_err(),
            "FILE_SHARE_READ must block concurrent delete/swap"
        );
        // Same-identity clone succeeds.
        let cloned = ra
            .try_clone_reader(DEFAULT_RANDOM_ACCESS_WINDOW_BYTES)
            .expect("same-identity clone must succeed");
        drop(cloned);

        // Pointing `source_path` at a distinct NTFS file of identical byte length must fail closed
        // on `(volume_serial, file_index)` identity mismatch.
        ra.source_path = f2;
        let err = ra
            .try_clone_reader(DEFAULT_RANDOM_ACCESS_WINDOW_BYTES)
            .expect_err("swapped file identity must fail closed");
        assert!(matches!(err, CryptoError::InputFileModified { .. }));
    }

    #[test]
    fn crt2_m1_decrypt_tfs_reader_to_memory_rejects_pass2_ciphertext_mutation() {
        struct MutatingPass2Reader {
            data: Vec<u8>,
            pos: usize,
            ciphertext_read_passes: usize,
            mutated: bool,
        }

        impl Read for MutatingPass2Reader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos == TFS2_HEADER_LEN {
                    self.ciphertext_read_passes += 1;
                    // Pass 1 is `verify_tfs2_mac`; Pass 2 is decryption inside
                    // `decrypt_tfs_reader_to_memory`. Mutate ciphertext strictly on Pass 2.
                    if self.ciphertext_read_passes == 2 && !self.mutated {
                        self.data[TFS2_HEADER_LEN + 7] ^= 0x80;
                        self.mutated = true;
                    }
                }
                let avail = self.data.len().saturating_sub(self.pos);
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        impl Seek for MutatingPass2Reader {
            fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
                let next = match style {
                    SeekFrom::Start(p) => i64::try_from(p).unwrap_or(i64::MAX),
                    SeekFrom::Current(d) => i64::try_from(self.pos).unwrap_or(0) + d,
                    SeekFrom::End(d) => i64::try_from(self.data.len()).unwrap_or(0) + d,
                };
                if next < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "negative seek position",
                    ));
                }
                self.pos = usize::try_from(next).unwrap_or(usize::MAX);
                Ok(u64::try_from(self.pos).unwrap_or(u64::MAX))
            }
        }

        let dir = tempdir().expect("tempdir");
        let tfs2_path = dir.path().join("pass2_guard.txt.tfs2");
        let pw = b"Crt2M1Pass2MacGuard#2026";
        let payload = b"SENSITIVE_VIEWER_PLAINTEXT_MUST_NOT_LEAK_ON_PASS2_MUTATION";
        encrypt_bytes_to_tfs2_atomic(payload, &tfs2_path, pw, true, None).expect("encrypt tfs2");
        let raw = fs::read(&tfs2_path).expect("read tfs2");
        let total_len = u64::try_from(raw.len()).expect("len u64");

        // Control: unmutated reader decrypts cleanly as authenticated.
        let mut clean_cursor = Cursor::new(raw.as_slice());
        let ok = decrypt_tfs_reader_to_memory(
            &mut clean_cursor,
            total_len,
            &tfs2_path,
            pw,
            DEFAULT_VIEWER_MAX_RAM_BYTES,
            false,
            None,
        )
        .expect("clean Pass 1 + Pass 2 must succeed");
        assert!(ok.is_authenticated());
        assert_eq!(ok.as_bytes(), payload);

        // Attack: ciphertext mutates strictly between Pass 1 MAC verify and Pass 2 decrypt.
        let mut mutating = MutatingPass2Reader {
            data: raw,
            pos: 0,
            ciphertext_read_passes: 0,
            mutated: false,
        };
        let err = decrypt_tfs_reader_to_memory(
            &mut mutating,
            total_len,
            &tfs2_path,
            pw,
            DEFAULT_VIEWER_MAX_RAM_BYTES,
            false,
            None,
        )
        .expect_err("Pass-2 ciphertext mutation MUST fail closed");
        assert!(
            mutating.mutated,
            "test harness must have injected Pass-2 mutation"
        );
        assert!(
            matches!(err, CryptoError::AuthenticationFailed),
            "expected AuthenticationFailed on Pass-2 mutation, got: {err:?}"
        );
    }

    #[test]
    fn crt3_l1_decrypt_tfs_reader_to_memory_rejects_read2_header_swap_over_max_ram() {
        struct MutatingHeaderReader {
            read1_data: Vec<u8>,
            real_data: Vec<u8>,
            pos: usize,
            header_reads: usize,
        }

        impl Read for MutatingHeaderReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos == 0 {
                    self.header_reads += 1;
                }
                let src = if self.header_reads <= 1 {
                    &self.read1_data
                } else {
                    &self.real_data
                };
                let avail = src.len().saturating_sub(self.pos);
                let n = avail.min(buf.len());
                buf[..n].copy_from_slice(&src[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        impl Seek for MutatingHeaderReader {
            fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
                let len = self.real_data.len();
                let next = match style {
                    SeekFrom::Start(p) => i64::try_from(p).unwrap_or(i64::MAX),
                    SeekFrom::Current(d) => i64::try_from(self.pos).unwrap_or(0) + d,
                    SeekFrom::End(d) => i64::try_from(len).unwrap_or(0) + d,
                };
                if next < 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "negative seek position",
                    ));
                }
                self.pos = usize::try_from(next).unwrap_or(usize::MAX);
                Ok(u64::try_from(self.pos).unwrap_or(u64::MAX))
            }
        }

        let dir = tempdir().expect("tempdir");
        let pw = b"Crt3L1HeaderSwapGuard#2026";

        // 1. Same-128B-block header swap (`original_size = 96`, `max_ram_bytes = 64`):
        //    `total_len == expected_tfs2_total_len(64) == 205`, so Read-1 `total_len` precheck
        //    passes when Read-1 spoofs `original_size = 0`; Read-2 re-check after
        //    `prepare_viewer_cipher` MUST reject with `MemoryLimitExceeded { 96, 64 }`.
        let small_path = dir.path().join("same_block_swap.txt.tfs2");
        let small_payload = vec![b'A'; 96];
        encrypt_bytes_to_tfs2_atomic(&small_payload, &small_path, pw, true, None)
            .expect("encrypt 96B tfs2");
        let real_small = fs::read(&small_path).expect("read 96B tfs2");
        let small_total = u64::try_from(real_small.len()).expect("len u64");
        let mut spoofed_small = real_small.clone();
        spoofed_small[37..TFS2_HEADER_LEN].copy_from_slice(&0u64.to_be_bytes());

        let mut reader_same_block = MutatingHeaderReader {
            read1_data: spoofed_small,
            real_data: real_small.clone(),
            pos: 0,
            header_reads: 0,
        };
        let err_read2 = decrypt_tfs_reader_to_memory(
            &mut reader_same_block,
            small_total,
            &small_path,
            pw,
            64,
            false,
            None,
        )
        .expect_err("Read-2 header swap exceeding max_ram_bytes MUST fail closed");
        assert!(
            reader_same_block.header_reads >= 2,
            "Read-2 header re-check must be directly exercised (header_reads={})",
            reader_same_block.header_reads
        );
        assert!(
            matches!(
                err_read2,
                CryptoError::MemoryLimitExceeded {
                    size_bytes: 96,
                    limit_bytes: 64
                }
            ),
            "expected MemoryLimitExceeded(96, 64), got: {err_read2:?}"
        );

        // Control: exact limit `max_ram_bytes = 96` decrypts cleanly via `LockedBytes` staging.
        let mut clean_cur = Cursor::new(real_small.as_slice());
        let ok = decrypt_tfs_reader_to_memory(
            &mut clean_cur,
            small_total,
            &small_path,
            pw,
            96,
            false,
            None,
        )
        .expect("exact-limit TFS2 must decrypt cleanly");
        assert_eq!(ok.as_bytes(), small_payload.as_slice());

        // 2. Multi-block oversized container (`original_size = 200`, `max_ram_bytes = 64`):
        //    Read-1 spoofs `original_size = 0`, yet `total_len = 333 > expected_tfs2_total_len(64) = 205`,
        //    so `precheck_tfs_reader_for_memory` MUST fail fast BEFORE KDF / Read 2.
        let big_path = dir.path().join("multi_block_swap.txt.tfs2");
        let big_payload = vec![b'B'; 200];
        encrypt_bytes_to_tfs2_atomic(&big_payload, &big_path, pw, true, None)
            .expect("encrypt 200B tfs2");
        let real_big = fs::read(&big_path).expect("read 200B tfs2");
        let big_total = u64::try_from(real_big.len()).expect("len u64");
        let mut spoofed_big = real_big.clone();
        spoofed_big[37..TFS2_HEADER_LEN].copy_from_slice(&0u64.to_be_bytes());

        let mut reader_multi_block = MutatingHeaderReader {
            read1_data: spoofed_big,
            real_data: real_big,
            pos: 0,
            header_reads: 0,
        };
        let err_precheck = decrypt_tfs_reader_to_memory(
            &mut reader_multi_block,
            big_total,
            &big_path,
            pw,
            64,
            false,
            None,
        )
        .expect_err("oversized container total_len MUST fail fast before KDF");
        assert_eq!(
            reader_multi_block.header_reads, 1,
            "multi-block total_len precheck must fail before Read 2 / KDF"
        );
        assert!(
            matches!(
                err_precheck,
                CryptoError::MemoryLimitExceeded {
                    size_bytes,
                    limit_bytes: 64
                } if size_bytes == big_total
            ),
            "expected MemoryLimitExceeded({big_total}, 64), got: {err_precheck:?}"
        );
    }
}
