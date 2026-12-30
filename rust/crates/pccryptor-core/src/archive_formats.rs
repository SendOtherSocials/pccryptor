use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bzip2_rs::DecoderReader as Bz2DecoderReader;
use flate2::read::GzDecoder;
use lzma_rust2::XzReader;
use ruzstd::decoding::StreamingDecoder as ZstdStreamingDecoder;
use sevenz_rust2::{
    ArchiveReader as SevenZReader, BlockDecoder as SevenZBlockDecoder, Password as SevenZPassword,
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::engine::validate_dest_ancestors_no_symlinks;
use crate::error::CryptoError;
use crate::format::{is_reparse_or_symlink, FormatStackScrubGuard};
use crate::io_util::{read_full_or_eof, AtomicTempFile, ZeroizedPathKey, ZeroizingBufWriter};
use crate::secure_mem::LockedBytes;
use crate::secure_zip::{sanitize_zip_entry_path, ZipError};
use crate::sos_ssp1::PqVault;
use crate::sos_tfs1::SOS_TFS1_PAD_BYTE;
use crate::streaming_zip::{
    SecureSeekSource, SecureSubRangeReader, SecureTfsStreamReader, StreamingZipArchive,
    StreamingZipLimits, DEFAULT_STREAM_ZIP_MAX_CENTRAL_DIR_BYTES,
    DEFAULT_STREAM_ZIP_MAX_COMPRESSION_RATIO, DEFAULT_STREAM_ZIP_MAX_DECLARED_ENTRY_BYTES,
    DEFAULT_STREAM_ZIP_MAX_ENTRIES, DEFAULT_STREAM_ZIP_MAX_EXTRACT_ENTRY_BYTES,
    WEAK_ZIPCRYPTO_BANNER_RU,
};
use crate::viewer::{
    classify_container_bytes_for_entry, decrypt_container_bytes_to_memory_with_legacy,
    detect_content_kind, strip_outer_encrypted_suffixes, ContainerKind, ContentKind,
};

/// Maximum permitted archive nesting depth (`0` = root archive, `1..=3` = nested archives; `4` rejected).
pub const MAX_ARCHIVE_NESTING_DEPTH: usize = 3;
/// Default shared cumulative RAM budget (`256 MiB`) across a nested archive stack (`CR-003`).
pub const DEFAULT_ARCHIVE_CUMULATIVE_RAM_BUDGET: u64 = 256 * 1024 * 1024;
/// Default maximum cumulative decompressed stream bytes for sequential `.tar.*` / `.7z` archives (`256 MiB`).
pub const DEFAULT_ARCHIVE_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum single-entry in-RAM extraction size (`128 MiB`).
pub const DEFAULT_ARCHIVE_MAX_ENTRY_BYTES: u64 = DEFAULT_STREAM_ZIP_MAX_EXTRACT_ENTRY_BYTES;
/// Default maximum decoder working memory (`128 MiB` = `131_072 KiB`) for `.7z` / `.xz` / `.zst`.
pub const DEFAULT_ARCHIVE_DECODER_MEM_KB: usize = 128 * 1024;

const TAR_BLOCK_LEN: usize = 512;
const RATIO_CHECK_MIN_BYTES: u64 = 1024 * 1024;
const PREVERIFY_EXTRACT_RAM_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
const WINDOWS_ATTR_REPARSE_POINT: u32 = 0x0000_0400;
const UNIX_FILE_TYPE_MASK: u32 = 0o170_000;
const UNIX_SYMLINK_MODE: u32 = 0o120_000;
const NT_EPOCH_TO_UNIX_SECS: i64 = 11_644_473_600;

/// Persistent Russian banner displayed whenever inspecting an unencrypted (plain) archive in RAM.
pub const PLAIN_ARCHIVE_BANNER_RU: &str =
    "Открытый архив без внешнего шифрования PcCryptor — просмотр в RAM, 0 байт на диске";

/// Honest Russian notice displayed whenever `.rar` (`Rar!\x1A\x07`) is encountered.
pub const RAR_UNSUPPORTED_NOTICE_RU: &str = "Формат .rar является проприетарным и не поддерживается в PcCryptor (несвободный код unrar и внешние архиваторы не используются). Рекомендуется использовать .zip (ZIP64), .7z или .tar.*.";

/// Supported universal archive container formats plus the honest `.rar` rejection marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Zip,
    SevenZ,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    RarUnsupported,
}

impl ArchiveFormat {
    /// Short badge text rendered in Explorer file lists and status bars.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::SevenZ => "7Z",
            Self::Tar => "TAR",
            Self::TarGz => "TAR.GZ",
            Self::TarBz2 => "TAR.BZ2",
            Self::TarXz => "TAR.XZ",
            Self::TarZst => "TAR.ZST",
            Self::RarUnsupported => "RAR",
        }
    }

    /// Returns `true` for all TAR variants (`.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`).
    #[must_use]
    pub const fn is_tar_family(self) -> bool {
        matches!(
            self,
            Self::Tar | Self::TarGz | Self::TarBz2 | Self::TarXz | Self::TarZst
        )
    }
}

/// Detects archive format by magic bytes first, falling back to stripped filename extensions.
///
/// Always detects RAR4 (`Rar!\x1A\x07\x00`) and RAR5 (`Rar!\x1A\x07\x01\x00`) magic bytes
/// regardless of filename extension. Excludes OOXML documents (`.docx`/`.xlsx`/`.pptx`).
#[must_use]
pub fn detect_archive_format(name_hint: &str, header: &[u8]) -> Option<ArchiveFormat> {
    let stripped = strip_outer_encrypted_suffixes(name_hint);
    let ext_lower = Path::new(stripped)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| Zeroizing::new(e.to_ascii_lowercase()));
    let ext = ext_lower.as_deref().map_or("", String::as_str);

    if header.starts_with(b"Rar!\x1A\x07\x00") || header.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return Some(ArchiveFormat::RarUnsupported);
    }
    if header.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(ArchiveFormat::SevenZ);
    }
    if header.starts_with(b"PK\x03\x04")
        || header.starts_with(b"PK\x05\x06")
        || header.starts_with(b"PK\x07\x08")
    {
        if matches!(ext, "docx" | "xlsx" | "pptx") {
            return None;
        }
        return Some(ArchiveFormat::Zip);
    }
    let is_tar_name = ends_with_ci(stripped, ".tar")
        || ends_with_ci(stripped, ".tar.gz")
        || ext == "tgz"
        || ends_with_ci(stripped, ".tar.bz2")
        || ext == "tbz2"
        || ends_with_ci(stripped, ".tar.xz")
        || ext == "txz"
        || ends_with_ci(stripped, ".tar.zst")
        || ext == "tzst";
    if is_tar_name {
        if header.starts_with(&[0x1F, 0x8B]) {
            return Some(ArchiveFormat::TarGz);
        }
        if header.starts_with(b"BZh") {
            return Some(ArchiveFormat::TarBz2);
        }
        if header.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
            return Some(ArchiveFormat::TarXz);
        }
        if header.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
            return Some(ArchiveFormat::TarZst);
        }
    }
    if header.get(257..262) == Some(b"ustar") {
        return Some(ArchiveFormat::Tar);
    }

    if ends_with_ci(stripped, ".tar.gz") || ext == "tgz" {
        return Some(ArchiveFormat::TarGz);
    }
    if ends_with_ci(stripped, ".tar.bz2") || ext == "tbz2" {
        return Some(ArchiveFormat::TarBz2);
    }
    if ends_with_ci(stripped, ".tar.xz") || ext == "txz" {
        return Some(ArchiveFormat::TarXz);
    }
    if ends_with_ci(stripped, ".tar.zst") || ext == "tzst" {
        return Some(ArchiveFormat::TarZst);
    }
    match ext {
        "zip" => Some(ArchiveFormat::Zip),
        "7z" => Some(ArchiveFormat::SevenZ),
        "tar" => Some(ArchiveFormat::Tar),
        "rar" => Some(ArchiveFormat::RarUnsupported),
        _ => None,
    }
}

fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.get(s.len() - suffix.len()..)
            .is_some_and(|t| t.eq_ignore_ascii_case(suffix))
}

/// Outer security envelope classification for an opened [`UniversalArchive`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveOpenMode {
    /// Opened from an encrypted `PcCryptor` or `SendOtherSocials` outer container.
    EncryptedOuter(ContainerKind),
    /// Opt-in inspection of a plain (unencrypted) archive in `WDA`-protected RAM (`0` disk bytes).
    PlainOptIn,
}

impl ArchiveOpenMode {
    /// Returns `true` when inspecting an unencrypted plain archive (requires persistent banner).
    #[must_use]
    pub const fn is_plain_unencrypted(self) -> bool {
        matches!(self, Self::PlainOptIn)
    }

    /// Returns an optional persistent banner for unencrypted or unauthenticated envelopes in `lang`.
    #[must_use]
    pub const fn persistent_banner(self, lang: crate::i18n::Lang) -> Option<&'static str> {
        crate::i18n::archive_open_mode_banner(self, lang)
    }

    /// Returns an optional persistent Russian banner for unencrypted or unauthenticated envelopes.
    #[must_use]
    pub const fn persistent_banner_ru(self) -> Option<&'static str> {
        match self {
            Self::PlainOptIn => Some(PLAIN_ARCHIVE_BANNER_RU),
            Self::EncryptedOuter(ContainerKind::Tfs1 | ContainerKind::SosTfs1) => {
                Some("Устаревший формат TFS1 без MAC-проверки целостности — только просмотр в RAM")
            }
            Self::EncryptedOuter(
                ContainerKind::Tfs2 | ContainerKind::Ssp1 | ContainerKind::Age,
            ) => None,
        }
    }
}

/// Errors produced by the Universal Zero-Trace Streaming Archive Engine (`BLK-07A`).
#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("proprietary .rar archive format is unsupported")]
    RarUnsupported,

    #[error("password required to open or decrypt archive")]
    PasswordRequired,

    #[error("wrong archive password or corrupted encrypted data")]
    WrongPassword,

    #[error("nested archive depth exceeds maximum allowed limit ({max_depth})")]
    NestingDepthExceeded { max_depth: usize },

    #[error("cumulative in-RAM archive budget exceeded ({requested} > {remaining} remaining of {limit} bytes)")]
    RamBudgetExceeded {
        requested: u64,
        remaining: u64,
        limit: u64,
    },

    #[error("archive entry '{name}' rejected ({kind} entries are forbidden)")]
    SymlinkOrDeviceRejected { name: String, kind: &'static str },

    #[error("archive entry path rejected by anti-zip-slip guard: '{raw_path}'")]
    UnsafePath { raw_path: String },

    #[error("archive exceeds maximum entry limit ({count} > {limit})")]
    TooManyEntries { count: usize, limit: usize },

    #[error("archive entry '{name}' exceeds single-entry limit ({size} > {limit} bytes)")]
    EntryTooLarge { name: String, size: u64, limit: u64 },

    #[error("archive exceeds cumulative decompressed size limit ({total} > {limit} bytes)")]
    TotalSizeExceeded { total: u64, limit: u64 },

    #[error("archive entry '{name}' rejected as decompression bomb (ratio {ratio}:1 > {limit}:1)")]
    CompressionRatioExceeded {
        name: String,
        ratio: u64,
        limit: u64,
    },

    #[error("unsupported archive format or codec: {reason}")]
    UnsupportedMethod { reason: String },

    #[error("corrupted archive structure: {reason}")]
    CorruptedArchive { reason: String },

    #[error("archive entry not found: '{name}'")]
    EntryNotFound { name: String },

    #[error("archive exceeds safe in-RAM rewrite size limit ({size} > {limit} bytes)")]
    ArchiveTooLargeForRewrite { size: u64, limit: u64 },

    #[error("{0}")]
    Zip(#[from] ZipError),

    #[error("{0}")]
    Crypto(#[from] CryptoError),

    #[error("I/O error: {0}")]
    Io(String),
}

impl Drop for ArchiveError {
    fn drop(&mut self) {
        match self {
            Self::SymlinkOrDeviceRejected { name, .. }
            | Self::EntryTooLarge { name, .. }
            | Self::CompressionRatioExceeded { name, .. }
            | Self::EntryNotFound { name } => name.zeroize(),
            Self::UnsafePath { raw_path } => raw_path.zeroize(),
            Self::UnsupportedMethod { reason } | Self::CorruptedArchive { reason } => {
                reason.zeroize();
            }
            Self::Io(msg) => msg.zeroize(),
            Self::RarUnsupported
            | Self::PasswordRequired
            | Self::WrongPassword
            | Self::NestingDepthExceeded { .. }
            | Self::RamBudgetExceeded { .. }
            | Self::TooManyEntries { .. }
            | Self::TotalSizeExceeded { .. }
            | Self::ArchiveTooLargeForRewrite { .. }
            | Self::Zip(_)
            | Self::Crypto(_) => {}
        }
    }
}

impl ArchiveError {
    /// Returns a clear, user-facing error description in `lang` without leaking secrets or stack traces.
    #[must_use]
    pub fn message_for_lang(&self, lang: crate::i18n::Lang) -> Zeroizing<String> {
        crate::i18n::format_archive_error(self, lang)
    }

    /// Returns a clear, user-facing Russian error description without leaking secrets or stack traces.
    #[must_use]
    pub fn message_ru(&self) -> Zeroizing<String> {
        let s = match self {
            Self::RarUnsupported => String::from(RAR_UNSUPPORTED_NOTICE_RU),
            Self::PasswordRequired | Self::Zip(ZipError::PasswordRequired { .. }) => {
                String::from("Для открытия или чтения этого архива требуется пароль.")
            }
            Self::WrongPassword
            | Self::Zip(ZipError::WrongPassword { .. })
            | Self::Crypto(CryptoError::AuthenticationFailed) => {
                String::from("Неверный пароль или повреждённые данные архива.")
            }
            Self::NestingDepthExceeded { max_depth } => format!(
                "Превышена максимальная глубина вложенности архивов (допускается не более {max_depth} уровней)."
            ),
            Self::RamBudgetExceeded { limit, .. } => format!(
                "Превышен общий лимит защищённой RAM ({} МиБ) для открытых архивов.",
                limit / (1024 * 1024)
            ),
            Self::SymlinkOrDeviceRejected { kind, .. } => format!(
                "Запись архива заблокирована политикой безопасности (запрещённый тип: {}).",
                localize_blocked_entry_kind_ru(kind)
            ),
            Self::Zip(ZipError::SymlinkEntryRejected { .. }) => {
                String::from("Символическая ссылка внутри архива заблокирована политикой безопасности.")
            }
            Self::UnsafePath { .. } | Self::Zip(ZipError::UnsafePath { .. }) => {
                String::from("Небезопасный путь внутри архива заблокирован защитой от zip-slip.")
            }
            Self::TooManyEntries { limit, .. } | Self::Zip(ZipError::TooManyEntries { limit, .. }) => {
                format!("Слишком много записей в архиве (лимит безопасности: {limit}).")
            }
            Self::EntryTooLarge { limit, .. } | Self::Zip(ZipError::EntryTooLarge { limit, .. }) => {
                format!(
                    "Файл внутри архива превышает лимит безопасного чтения в RAM ({} МиБ).",
                    limit / (1024 * 1024)
                )
            }
            Self::TotalSizeExceeded { limit, .. }
            | Self::Zip(ZipError::TotalSizeExceeded { limit, .. }) => format!(
                "Суммарный распакованный объём архива превышает лимит безопасности ({} МиБ).",
                limit / (1024 * 1024)
            ),
            Self::CompressionRatioExceeded { limit, .. }
            | Self::Zip(ZipError::CompressionRatioExceeded { limit, .. }) => format!(
                "Обнаружена аномальная степень сжатия (защита от zip-bomb, лимит {limit}:1)."
            ),
            Self::ArchiveTooLargeForRewrite { limit, .. } => format!(
                "Архив превышает безопасный предел атомарного обновления в RAM ({} МиБ).",
                limit / (1024 * 1024)
            ),
            Self::UnsupportedMethod { reason } => {
                String::from(localize_unsupported_method_ru(reason))
            }
            Self::Zip(ZipError::UnsupportedCompressionMethod { method, .. }) => {
                format!("Неподдерживаемый метод сжатия ZIP ({method}).")
            }
            Self::CorruptedArchive { .. }
            | Self::Zip(
                ZipError::CorruptedStructure
                | ZipError::MissingEocd
                | ZipError::CrcMismatch { .. }
                | ZipError::SizeMismatch { .. }
                | ZipError::DecompressFailed { .. },
            ) => String::from("Архив повреждён или имеет некорректную структуру."),
            Self::EntryNotFound { .. } | Self::Zip(ZipError::EntryNotFound { .. }) => {
                String::from("Выбранный файл не найден в архиве.")
            }
            Self::Zip(ZipError::Cancelled) => {
                String::from("Операция с архивом отменена пользователем.")
            }
            Self::Zip(ZipError::UnsupportedZipVariant) => {
                String::from("Неподдерживаемый многотомный или нестандартный ZIP-архив.")
            }
            Self::Zip(ZipError::EncryptedEntryUnsupported { .. }) => String::from(
                "Зашифрованная запись внутри ZIP не поддерживается в данном режиме.",
            ),
            Self::Zip(ZipError::WeakZipCryptoOptInRequired { .. }) => String::from(
                "Запись внутри ZIP использует устаревшее шифрование ZipCrypto и требует явного подтверждения.",
            ),
            Self::Zip(ZipError::BuildFailed(_)) => {
                String::from("Не удалось собрать ZIP-архив.")
            }
            Self::Zip(ZipError::Io(msg)) => {
                format!(
                    "Ошибка ввода-вывода ZIP-архива: {}",
                    localize_io_error_text_ru(msg)
                )
            }
            Self::Crypto(crypto_err) => localize_nested_crypto_error_ru(crypto_err),
            Self::Io(msg) => {
                format!("Ошибка ввода-вывода архива: {}", localize_io_error_text_ru(msg))
            }
        };
        Zeroizing::new(s)
    }
}

fn localize_blocked_entry_kind_ru(kind: &str) -> &'static str {
    let lower = kind.to_ascii_lowercase();
    if lower.contains("symlink") || lower.contains("symbolic") {
        "символическая ссылка"
    } else if lower.contains("hardlink") || lower.contains("hard") || lower.contains("link") {
        "жёсткая ссылка"
    } else if lower.contains("reparse") || lower.contains("junction") {
        "точка соединения NTFS"
    } else if lower.contains("fifo") || lower.contains("pipe") {
        "именованный канал"
    } else if lower.contains("char") || lower.contains("block") || lower.contains("device") {
        "специальное устройство"
    } else {
        "запрещённый тип объекта"
    }
}

fn localize_unsupported_method_ru(reason: &str) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("directory") {
        "Нельзя извлечь папку как отдельный файл."
    } else if lower.contains("rar") {
        RAR_UNSUPPORTED_NOTICE_RU
    } else if lower.contains("zipcrypto") {
        "Устаревшее шифрование ZipCrypto требует явного подтверждения."
    } else if lower.contains("atomic") && lower.contains("tfs2") {
        "Атомарное обновление ZIP поддерживается только для аутентифицированных контейнеров TFS2."
    } else if lower.contains("unknown") && lower.contains("archive format") {
        "Неизвестный или неподдерживаемый формат архива."
    } else if lower.contains("encrypted") || lower.contains("aes") {
        "Неподдерживаемый способ шифрования записи архива."
    } else if lower.contains("stream") || lower.contains("seek") {
        "Потоковый доступ для данного метода сжатия не поддерживается."
    } else {
        "Неподдерживаемый метод сжатия или формат архива."
    }
}

/// Maps known core English `CryptoError::InvalidFormat.reason` payloads into Russian (`CRT9-L17`).
///
/// Returns `None` for empty or internal/unknown reasons so callers omit `": "` and never leak raw
/// English tails into GUI banners.
#[must_use]
pub fn localize_crypto_format_reason_ru(reason: &str) -> Option<&'static str> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("extension")
        && (lower.contains("tfs1") || lower.contains("forged") || lower.contains("mismatch"))
    {
        Some("расширение файла не соответствует фактической сигнатуре контейнера (возможна подмена формата).")
    } else if lower.contains("missing recipient") || lower.contains("no recipient") {
        Some("не указан публичный ключ получателя.")
    } else if lower.contains("recipient") && lower.contains("limit") {
        Some("превышено допустимое число получателей.")
    } else if lower.contains("utf-8") || lower.contains("utf8") {
        Some("файл ключа или метаданных содержит некорректную кодировку UTF-8.")
    } else if lower.contains("armor") {
        Some("повреждена текстовая оболочка ASCII Armor.")
    } else if lower.contains("trust state") {
        Some("некорректный статус доверия контакта.")
    } else if lower.contains("header") || lower.contains("stanza") || lower.contains("mac") {
        Some("повреждён или усечён заголовок контейнера.")
    } else if lower.contains("truncat") || lower.contains("eof") || lower.contains("payload") {
        Some("контейнер обрезан или повреждён.")
    } else if lower.contains("base64") || lower.contains("bech32") || lower.contains("hex") {
        Some("некорректная кодировка ключа или заголовка.")
    } else if lower.contains("version") {
        Some("неподдерживаемая версия формата.")
    } else if lower.contains("signature") || lower.contains("magic") {
        Some("неверная сигнатура формата.")
    } else if lower.contains("suite") || lower.contains("ml-kem") || lower.contains("key") {
        Some("некорректные параметры ключа или криптонабора.")
    } else {
        None
    }
}

/// Maps `CryptoError::ZipArchiveError` string payloads into clean Russian (`CRT9-L17`).
#[must_use]
pub fn localize_zip_archive_error_text_ru(msg: &str) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("zip-slip") || lower.contains("unsafe") || lower.contains("path") {
        "небезопасный путь внутри архива заблокирован защитой от zip-slip."
    } else if lower.contains("symlink") || lower.contains("symbolic") {
        "символическая ссылка внутри архива отклонена."
    } else if lower.contains("zip-bomb") || lower.contains("ratio") {
        "обнаружена аномальная степень сжатия (защита от zip-bomb)."
    } else if lower.contains("too many entries") || lower.contains("entry limit") {
        "превышен лимит числа записей в архиве."
    } else if lower.contains("single-entry") || lower.contains("entry") && lower.contains("limit") {
        "файл внутри архива превышает лимит безопасного чтения в RAM."
    } else if lower.contains("cumulative") || lower.contains("total") && lower.contains("limit") {
        "суммарный распакованный объём архива превышает лимит безопасности."
    } else if lower.contains("crc") {
        "не совпала контрольная сумма CRC-32 записи архива."
    } else if lower.contains("wrong password") {
        "неверный пароль или повреждённая зашифрованная запись архива."
    } else if lower.contains("password required") || lower.contains("password-encrypted") {
        "для чтения зашифрованной записи архива требуется пароль."
    } else if lower.contains("zipcrypto") {
        "запись использует устаревшее шифрование ZipCrypto и требует явного подтверждения."
    } else if lower.contains("unsupported compression") || lower.contains("multi-disk") {
        "неподдерживаемый метод сжатия или формат ZIP-архива."
    } else if lower.contains("cancel") {
        "операция с архивом отменена пользователем."
    } else if lower.contains("not found") {
        "выбранная запись не найдена в архиве."
    } else {
        "архив повреждён или имеет некорректную структуру."
    }
}

/// Maps raw English `io::Error` strings into clean Russian without leaking OS English text (`CRT9-L17`, `CRT15-S3-01`).
#[must_use]
pub fn localize_io_error_text_ru(msg: &str) -> &'static str {
    crate::i18n::localize_io_error_text(msg, crate::i18n::Lang::Ru)
}

fn localize_nested_crypto_error_ru(err: &CryptoError) -> String {
    match err {
        CryptoError::InvalidPasswordUtf8 => {
            String::from("Пароль содержит недопустимую последовательность символов UTF-8.")
        }
        CryptoError::InvalidMagic { .. } => String::from(
            "Вложенный зашифрованный контейнер повреждён (неверная сигнатура формата).",
        ),
        CryptoError::UnsupportedVersion { format, version } => format!(
            "Вложенный контейнер {format} повреждён или имеет неподдерживаемую версию (v{version})."
        ),
        CryptoError::InvalidOriginalSize { .. }
        | CryptoError::TruncatedFile { .. }
        | CryptoError::TrailingBytes { .. }
        | CryptoError::SizeOverflow => {
            String::from("Вложенный зашифрованный контейнер повреждён или обрезан.")
        }
        CryptoError::AuthenticationFailed => {
            String::from("Неверный пароль или повреждённые данные контейнера.")
        }
        CryptoError::LegacyFormatOptInRequired { format } => format!(
            "Устаревший формат {format} без проверки целостности MAC требует явного подтверждения."
        ),
        CryptoError::SameInputAndOutput => String::from("Исходный и целевой пути совпадают."),
        CryptoError::OutputInsideInput => {
            String::from("Путь назначения находится внутри исходной папки.")
        }
        CryptoError::SymlinkRejected { .. } => {
            String::from("Символическая ссылка или точка соединения NTFS отклонена.")
        }
        CryptoError::ExternalHardlinkRejected { .. } => {
            String::from("Исходный файл имеет сторонние жёсткие ссылки NTFS и не был изменён.")
        }
        CryptoError::DestinationExists { .. } => {
            String::from("Файл назначения уже существует (включите перезапись для замены).")
        }
        CryptoError::InvalidDestinationType { .. } => {
            String::from("Указан некорректный путь назначения.")
        }
        CryptoError::PathCollision { .. } => {
            String::from("Конфликт имён: несколько записей указывают на один путь.")
        }
        CryptoError::NotARegularFile => {
            String::from("Выбранный объект не является обычным файлом.")
        }
        CryptoError::InputFileModified { .. } => {
            String::from("Исходный файл изменился во время обработки.")
        }
        CryptoError::InvalidKdfParameters(_) | CryptoError::InvalidBlockLength { .. } => {
            String::from("Внутренняя ошибка параметров шифрования.")
        }
        CryptoError::MemoryLimitExceeded { limit_bytes, .. } => format!(
            "Вложенный контейнер превышает лимит безопасного чтения в RAM ({} МиБ).",
            limit_bytes / (1024 * 1024)
        ),
        CryptoError::RngFailure(_) => String::from("Ошибка системного генератора случайных чисел."),
        CryptoError::ThreadPoolError(_) => {
            String::from("Не удалось запустить рабочие потоки обработки.")
        }
        CryptoError::BatchFailed { source, .. } => localize_nested_crypto_error_ru(source),
        CryptoError::Cancelled => String::from("Операция отменена пользователем."),
        CryptoError::InvalidFormat { format, reason } => localize_crypto_format_reason_ru(reason)
            .map_or_else(
                || format!("Вложенный контейнер {format} повреждён или имеет некорректный формат."),
                |ru| format!("Вложенный контейнер {format} повреждён: {ru}"),
            ),
        CryptoError::UnsupportedSuite { suite_id } => {
            format!("Неподдерживаемый постквантовый криптонабор (0x{suite_id:04x}).")
        }
        CryptoError::NoMatchingKey => {
            String::from("Нет подходящего ключа или пароля для вложенного контейнера.")
        }
        CryptoError::WorkFactorExceeded {
            work_factor,
            max_allowed,
        } => format!(
            "Параметр стойкости scrypt ({work_factor}) превышает безопасный лимит ({max_allowed})."
        ),
        CryptoError::ZipArchiveError(msg) => format!(
            "Ошибка проверки или распаковки ZIP-архива: {}",
            localize_zip_archive_error_text_ru(msg)
        ),
        CryptoError::Io(io_err) => {
            format!(
                "Ошибка ввода-вывода архива: {}",
                localize_io_error_text_ru(&io_err.to_string())
            )
        }
    }
}

/// Strict `CR-003` resource caps applied uniformly across `ZIP`/`ZIP64`, `.7z`, `.tar.*`, and nested archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_compression_ratio: u64,
    pub max_central_dir_bytes: u64,
    pub max_declared_entry_bytes: u64,
    pub max_decoder_mem_kb: usize,
    pub max_nesting_depth: usize,
    pub strip_trailing_zip_byte: Option<u8>,
    /// Explicit opt-in to decrypt weak legacy PKWARE `ZipCrypto` entries (`CRT-14`).
    /// Strictly `false` by default (fail-closed).
    pub allow_weak_zipcrypto: bool,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_STREAM_ZIP_MAX_ENTRIES,
            max_entry_bytes: DEFAULT_ARCHIVE_MAX_ENTRY_BYTES,
            max_total_bytes: DEFAULT_ARCHIVE_MAX_TOTAL_BYTES,
            max_compression_ratio: DEFAULT_STREAM_ZIP_MAX_COMPRESSION_RATIO,
            max_central_dir_bytes: DEFAULT_STREAM_ZIP_MAX_CENTRAL_DIR_BYTES,
            max_declared_entry_bytes: DEFAULT_STREAM_ZIP_MAX_DECLARED_ENTRY_BYTES,
            max_decoder_mem_kb: DEFAULT_ARCHIVE_DECODER_MEM_KB,
            max_nesting_depth: MAX_ARCHIVE_NESTING_DEPTH,
            strip_trailing_zip_byte: None,
            allow_weak_zipcrypto: false,
        }
    }
}

impl ArchiveLimits {
    #[must_use]
    pub const fn to_streaming_zip_limits(self) -> StreamingZipLimits {
        StreamingZipLimits {
            max_entries: self.max_entries,
            max_central_dir_bytes: self.max_central_dir_bytes,
            max_extract_entry_bytes: self.max_entry_bytes,
            max_declared_entry_bytes: self.max_declared_entry_bytes,
            max_compression_ratio: self.max_compression_ratio,
            strip_trailing_byte: self.strip_trailing_zip_byte,
            allow_weak_zipcrypto: self.allow_weak_zipcrypto,
        }
    }
}

/// Shared cumulative RAM budget enforced across nested archive frames (`<= 3` deep, `CR-003`).
#[derive(Debug)]
pub struct ArchiveRamBudget {
    limit: u64,
    used: AtomicU64,
}

impl ArchiveRamBudget {
    /// Creates a new shared cumulative RAM budget with the given byte cap.
    #[must_use]
    pub const fn new(limit_bytes: u64) -> Self {
        Self {
            limit: limit_bytes,
            used: AtomicU64::new(0),
        }
    }

    /// Creates a budget with [`DEFAULT_ARCHIVE_CUMULATIVE_RAM_BUDGET`] (`256 MiB`).
    #[must_use]
    pub const fn default_budget() -> Self {
        Self::new(DEFAULT_ARCHIVE_CUMULATIVE_RAM_BUDGET)
    }

    /// Returns total budget cap in bytes.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Returns currently reserved bytes across all live archive levels.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    /// Returns remaining available bytes in the budget.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used())
    }

    /// Atomically reserves `bytes` from the shared budget, returning an RAII [`RamBudgetLease`].
    ///
    /// # Errors
    /// Returns [`ArchiveError::RamBudgetExceeded`] if reserving `bytes` would exceed `self.limit`.
    pub fn try_reserve(self: &Arc<Self>, bytes: u64) -> Result<RamBudgetLease, ArchiveError> {
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(bytes);
            let Some(new_total) = next else {
                return Err(ArchiveError::RamBudgetExceeded {
                    requested: bytes,
                    remaining: self.limit.saturating_sub(cur),
                    limit: self.limit,
                });
            };
            if new_total > self.limit {
                return Err(ArchiveError::RamBudgetExceeded {
                    requested: bytes,
                    remaining: self.limit.saturating_sub(cur),
                    limit: self.limit,
                });
            }
            match self.used.compare_exchange_weak(
                cur,
                new_total,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(RamBudgetLease {
                        budget: Arc::clone(self),
                        reserved: bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

/// RAII RAM quota lease; automatically returns reserved bytes to [`ArchiveRamBudget`] on drop.
#[derive(Debug)]
pub struct RamBudgetLease {
    budget: Arc<ArchiveRamBudget>,
    reserved: u64,
}

impl RamBudgetLease {
    /// Returns the number of bytes reserved by this lease.
    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved
    }
}

impl Drop for RamBudgetLease {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.budget.used.fetch_sub(self.reserved, Ordering::AcqRel);
            self.reserved = 0;
        }
    }
}

/// Entry-level inner encryption status inside an archive (`ZIP` AES / legacy `ZipCrypto`, `.7z` AES).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArchiveEntryEncryption {
    #[default]
    None,
    Strong,
    WeakLegacy,
}

impl ArchiveEntryEncryption {
    /// Returns `true` when the entry requires an inner archive password.
    #[must_use]
    pub const fn is_encrypted(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns `true` when the entry uses legacy PKWARE `ZipCrypto` (weak cipher banner required).
    #[must_use]
    pub const fn is_weak_legacy(self) -> bool {
        matches!(self, Self::WeakLegacy)
    }
}

/// Normalized, `Zeroizing`-backed metadata for a single validated entry inside any archive format.
#[derive(Clone, PartialEq, Eq)]
pub struct ArchiveEntryInfo {
    pub index: usize,
    pub path: Zeroizing<String>,
    pub is_dir: bool,
    pub uncompressed_size: u64,
    pub compressed_size: u64,
    pub modified_unix_secs: Option<i64>,
    pub encryption: ArchiveEntryEncryption,
    pub direct_streamable: bool,
    pub content_kind_hint: ContentKind,
}

impl fmt::Debug for ArchiveEntryInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveEntryInfo")
            .field("index", &self.index)
            .field("path", &"[REDACTED]")
            .field("is_dir", &self.is_dir)
            .field("uncompressed_size", &self.uncompressed_size)
            .field("encryption", &self.encryption)
            .field("direct_streamable", &self.direct_streamable)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// ArchiveTree: Hierarchical virtual folder tree, natural sorting, in-RAM search
// ---------------------------------------------------------------------------

/// Explorer type filter shared across disk folders and virtual archive trees (`BLK-07A`/`07B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileTypeFilter {
    #[default]
    All,
    Text,
    Photos,
    Documents,
    Media,
    Archives,
}

impl FileTypeFilter {
    /// Concise localized UI chip label.
    #[must_use]
    pub const fn label_for_lang(self, lang: crate::i18n::Lang) -> &'static str {
        crate::i18n::file_type_filter_label(self, lang)
    }

    /// Concise Russian UI chip label.
    #[must_use]
    pub const fn label_ru(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Text => "Текст",
            Self::Photos => "Фото",
            Self::Documents => "Документы",
            Self::Media => "Медиа",
            Self::Archives => "Архивы",
        }
    }

    /// Returns `true` if a file with `kind` satisfies this filter.
    #[must_use]
    pub const fn matches_kind(self, kind: ContentKind) -> bool {
        match self {
            Self::All => true,
            Self::Text => matches!(kind, ContentKind::Text),
            Self::Photos => matches!(kind, ContentKind::Image),
            Self::Documents => matches!(
                kind,
                ContentKind::Pdf
                    | ContentKind::OfficeDocx
                    | ContentKind::OfficeXlsx
                    | ContentKind::OfficePptx
            ),
            Self::Media => matches!(kind, ContentKind::Video | ContentKind::Audio),
            Self::Archives => matches!(
                kind,
                ContentKind::ZipArchive
                    | ContentKind::SevenZArchive
                    | ContentKind::TarArchive
                    | ContentKind::RarArchive
            ),
        }
    }
}

/// Explorer column sort keys (`BLK-07A` / `BLK-07B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortColumn {
    #[default]
    Name,
    Size,
    Modified,
    Format,
}

/// Single row returned by [`ArchiveTree::list_dir`] or [`ArchiveTree::search`].
#[derive(Clone, PartialEq, Eq)]
pub struct ArchiveTreeItem {
    /// Full normalized path inside the archive (without trailing slash for dirs).
    pub full_path: Zeroizing<String>,
    /// Basename shown in the current folder row.
    pub display_name: Zeroizing<String>,
    pub is_dir: bool,
    /// Backend entry index (`Some(idx)` for files; `None` for synthesized/virtual directories).
    pub entry_index: Option<usize>,
    pub uncompressed_size: u64,
    pub modified_unix_secs: Option<i64>,
    pub encryption: ArchiveEntryEncryption,
    pub direct_streamable: bool,
    pub content_kind_hint: ContentKind,
}

impl fmt::Debug for ArchiveTreeItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveTreeItem")
            .field("display_name", &"[REDACTED]")
            .field("is_dir", &self.is_dir)
            .field("entry_index", &self.entry_index)
            .field("uncompressed_size", &self.uncompressed_size)
            .finish_non_exhaustive()
    }
}

/// Deterministic natural ordering (`file2.txt` < `file10.txt`, case-insensitive Unicode-aware
/// comparison with exact tie-break).
#[must_use]
pub fn natural_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.chars().peekable();
    let mut ib = b.chars().peekable();

    loop {
        match (ia.peek().copied(), ib.peek().copied()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(ca), Some(cb)) if ca.is_ascii_digit() && cb.is_ascii_digit() => {
                let mut na = 0u128;
                let mut len_a = 0usize;
                while let Some(d) = ia.peek().copied().filter(char::is_ascii_digit) {
                    let _ = ia.next();
                    na = na
                        .saturating_mul(10)
                        .saturating_add(u128::from((d as u8) - b'0'));
                    len_a += 1;
                }
                let mut nb = 0u128;
                let mut len_b = 0usize;
                while let Some(d) = ib.peek().copied().filter(char::is_ascii_digit) {
                    let _ = ib.next();
                    nb = nb
                        .saturating_mul(10)
                        .saturating_add(u128::from((d as u8) - b'0'));
                    len_b += 1;
                }
                match na.cmp(&nb).then_with(|| len_a.cmp(&len_b)) {
                    std::cmp::Ordering::Equal => {}
                    non_eq => return non_eq,
                }
            }
            (Some(ca), Some(cb)) => {
                let _ = ia.next();
                let _ = ib.next();
                let la = ca.to_lowercase();
                let lb = cb.to_lowercase();
                match la.cmp(lb) {
                    std::cmp::Ordering::Equal => {}
                    non_eq => return non_eq,
                }
            }
        }
    }
}

/// `Zeroizing<String>` map/set key for [`ArchiveTree`] so decrypted virtual directory prefixes are
/// deterministically scrubbed on duplicate insertion, `clear_and_zeroize`, and `Drop` (`KB-09-R4-01`).
#[derive(Clone, PartialEq, Eq)]
struct ZeroizingPathKey(Zeroizing<String>);

impl ZeroizingPathKey {
    fn new(path: &str) -> Self {
        Self(Zeroizing::new(path.to_owned()))
    }
}

impl PartialOrd for ZeroizingPathKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ZeroizingPathKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.as_str().cmp(other.0.as_str())
    }
}

impl std::borrow::Borrow<str> for ZeroizingPathKey {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

/// Navigable hierarchical virtual folder tree & fast in-RAM search index over archive entries.
///
/// All directory and file names (including all internal map keys) are stored in `Zeroizing<String>`
/// and deterministically scrubbed on `clear_and_zeroize` and `Drop`.
pub struct ArchiveTree {
    /// All virtual directories (excluding root `""`), sorted naturally.
    directories: Vec<Zeroizing<String>>,
    /// Direct child directories for each directory prefix (`""` = root).
    dir_children: BTreeMap<ZeroizingPathKey, Vec<Zeroizing<String>>>,
    /// Direct child files for each directory prefix (`""` = root).
    file_children: BTreeMap<ZeroizingPathKey, Vec<ArchiveTreeItem>>,
    /// Flat list of all file items for fast recursive in-RAM search.
    all_files: Vec<ArchiveTreeItem>,
}

impl Drop for ArchiveTree {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl ArchiveTree {
    /// Builds a navigable virtual folder tree from flat validated archive entries, auto-synthesizing
    /// missing intermediate directories and storing all names in `Zeroizing<String>`.
    #[must_use]
    pub fn build(entries: &[ArchiveEntryInfo]) -> Self {
        let mut dir_set: BTreeSet<ZeroizingPathKey> = BTreeSet::new();
        let mut all_files: Vec<ArchiveTreeItem> = Vec::new();

        for entry in entries {
            let trimmed = entry.path.as_str().trim_end_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            // Synthesize every ancestor directory.
            let mut slash_pos = 0usize;
            while let Some(rel_idx) = trimmed.get(slash_pos..).and_then(|s| s.find('/')) {
                let end = slash_pos + rel_idx;
                if let Some(parent) = trimmed.get(..end) {
                    if !parent.is_empty() && !dir_set.contains(parent) {
                        dir_set.insert(ZeroizingPathKey::new(parent));
                    }
                }
                slash_pos = end + 1;
            }

            if entry.is_dir {
                if !dir_set.contains(trimmed) {
                    dir_set.insert(ZeroizingPathKey::new(trimmed));
                }
            } else {
                let display_name = trimmed.rsplit('/').next().unwrap_or(trimmed);
                all_files.push(ArchiveTreeItem {
                    full_path: Zeroizing::new(trimmed.to_owned()),
                    display_name: Zeroizing::new(display_name.to_owned()),
                    is_dir: false,
                    entry_index: Some(entry.index),
                    uncompressed_size: entry.uncompressed_size,
                    modified_unix_secs: entry.modified_unix_secs,
                    encryption: entry.encryption,
                    direct_streamable: entry.direct_streamable,
                    content_kind_hint: entry.content_kind_hint,
                });
            }
        }

        let mut directories: Vec<Zeroizing<String>> = dir_set
            .iter()
            .map(|d| Zeroizing::new(d.0.as_str().to_owned()))
            .collect();
        directories.sort_by(|a, b| natural_cmp(a, b));

        let mut dir_children: BTreeMap<ZeroizingPathKey, Vec<Zeroizing<String>>> = BTreeMap::new();
        for dir in &directories {
            let parent = dir.rsplit_once('/').map_or("", |(p, _)| p);
            let child = Zeroizing::new(dir.as_str().to_owned());
            if let Some(bucket) = dir_children.get_mut(parent) {
                bucket.push(child);
            } else {
                dir_children.insert(ZeroizingPathKey::new(parent), vec![child]);
            }
        }
        for children in dir_children.values_mut() {
            children.sort_by(|a, b| {
                let na = a.rsplit('/').next().unwrap_or(a);
                let nb = b.rsplit('/').next().unwrap_or(b);
                natural_cmp(na, nb)
            });
        }

        let mut file_children: BTreeMap<ZeroizingPathKey, Vec<ArchiveTreeItem>> = BTreeMap::new();
        for item in &all_files {
            let parent = item.full_path.rsplit_once('/').map_or("", |(p, _)| p);
            if let Some(bucket) = file_children.get_mut(parent) {
                bucket.push(item.clone());
            } else {
                file_children.insert(ZeroizingPathKey::new(parent), vec![item.clone()]);
            }
        }
        for files in file_children.values_mut() {
            files.sort_by(|a, b| natural_cmp(&a.display_name, &b.display_name));
        }
        all_files.sort_by(|a, b| natural_cmp(&a.full_path, &b.full_path));

        for mut d in dir_set {
            d.0.zeroize();
        }

        Self {
            directories,
            dir_children,
            file_children,
            all_files,
        }
    }

    /// Returns total number of files in the archive tree.
    #[must_use]
    pub const fn file_count(&self) -> usize {
        self.all_files.len()
    }

    /// Returns all virtual directories sorted naturally (for Explorer left-pane tree).
    #[must_use]
    pub fn all_directories(&self) -> &[Zeroizing<String>] {
        &self.directories
    }

    /// Lists direct children (directories first, then files) inside virtual folder `dir_path`
    /// (`""` for archive root), sorted deterministically by `sort_by` & `descending`.
    #[must_use]
    pub fn list_dir(
        &self,
        dir_path: &str,
        sort_by: SortColumn,
        descending: bool,
    ) -> Vec<ArchiveTreeItem> {
        let norm = dir_path.trim_matches('/');
        let mut dirs: Vec<ArchiveTreeItem> =
            self.dir_children.get(norm).map_or_default(|children| {
                children
                    .iter()
                    .map(|full| {
                        let base = full.rsplit('/').next().unwrap_or(full);
                        ArchiveTreeItem {
                            full_path: Zeroizing::new(full.as_str().to_owned()),
                            display_name: Zeroizing::new(base.to_owned()),
                            is_dir: true,
                            entry_index: None,
                            uncompressed_size: 0,
                            modified_unix_secs: None,
                            encryption: ArchiveEntryEncryption::None,
                            direct_streamable: false,
                            content_kind_hint: ContentKind::BinaryUnknown,
                        }
                    })
                    .collect()
            });

        let mut files: Vec<ArchiveTreeItem> =
            self.file_children.get(norm).cloned().unwrap_or_default();

        sort_tree_items(&mut dirs, SortColumn::Name, descending);
        sort_tree_items(&mut files, sort_by, descending);
        dirs.extend(files);
        dirs
    }

    /// Instant in-RAM search and type filter across `base_dir` (current folder or all nested
    /// subdirectories when `recursive == true`). Matching is case-insensitive including Cyrillic.
    #[must_use]
    pub fn search(
        &self,
        base_dir: &str,
        query: &str,
        recursive: bool,
        type_filter: FileTypeFilter,
        sort_by: SortColumn,
        descending: bool,
    ) -> Vec<ArchiveTreeItem> {
        let norm_base = base_dir.trim_matches('/');
        let query_lower = Zeroizing::new(query.trim().to_lowercase());
        let mut results: Vec<ArchiveTreeItem> = Vec::new();

        if query_lower.is_empty() && type_filter == FileTypeFilter::All && !recursive {
            return self.list_dir(norm_base, sort_by, descending);
        }

        if type_filter == FileTypeFilter::All {
            for dir in &self.directories {
                let in_scope = if norm_base.is_empty() {
                    recursive || !dir.contains('/')
                } else if recursive {
                    is_strict_descendant(dir, norm_base)
                } else {
                    parent_dir(dir) == norm_base
                };
                if !in_scope {
                    continue;
                }
                let base = dir.rsplit('/').next().unwrap_or(dir);
                let hay = Zeroizing::new(if recursive {
                    dir.to_lowercase()
                } else {
                    base.to_lowercase()
                });
                if query_lower.is_empty() || hay.contains(query_lower.as_str()) {
                    results.push(ArchiveTreeItem {
                        full_path: Zeroizing::new(dir.as_str().to_owned()),
                        display_name: Zeroizing::new(base.to_owned()),
                        is_dir: true,
                        entry_index: None,
                        uncompressed_size: 0,
                        modified_unix_secs: None,
                        encryption: ArchiveEntryEncryption::None,
                        direct_streamable: false,
                        content_kind_hint: ContentKind::BinaryUnknown,
                    });
                }
            }
        }

        let mut matched_files: Vec<ArchiveTreeItem> = Vec::new();
        for item in &self.all_files {
            if !type_filter.matches_kind(item.content_kind_hint) {
                continue;
            }
            let in_scope = if norm_base.is_empty() {
                recursive || !item.full_path.contains('/')
            } else if recursive {
                is_strict_descendant(&item.full_path, norm_base)
            } else {
                parent_dir(&item.full_path) == norm_base
            };
            if !in_scope {
                continue;
            }
            if !query_lower.is_empty() {
                let hay = Zeroizing::new(if recursive {
                    item.full_path.to_lowercase()
                } else {
                    item.display_name.to_lowercase()
                });
                if !hay.contains(query_lower.as_str()) {
                    continue;
                }
            }
            matched_files.push(item.clone());
        }

        sort_tree_items(&mut results, SortColumn::Name, descending);
        sort_tree_items(&mut matched_files, sort_by, descending);
        results.extend(matched_files);
        results
    }

    /// Deterministically zeroizes all stored paths and names.
    pub fn clear_and_zeroize(&mut self) {
        for d in &mut self.directories {
            d.zeroize();
        }
        self.directories.clear();
        for children in self.dir_children.values_mut() {
            for c in children {
                c.zeroize();
            }
        }
        self.dir_children.clear();
        for files in self.file_children.values_mut() {
            for f in files {
                f.full_path.zeroize();
                f.display_name.zeroize();
            }
        }
        self.file_children.clear();
        for f in &mut self.all_files {
            f.full_path.zeroize();
            f.display_name.zeroize();
        }
        self.all_files.clear();
    }
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(p, _)| p)
}

fn is_strict_descendant(path: &str, base: &str) -> bool {
    path.strip_prefix(base)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn sort_tree_items(items: &mut [ArchiveTreeItem], sort_by: SortColumn, descending: bool) {
    items.sort_by(|a, b| {
        let ord = match sort_by {
            SortColumn::Name => natural_cmp(&a.display_name, &b.display_name),
            SortColumn::Size => a
                .uncompressed_size
                .cmp(&b.uncompressed_size)
                .then_with(|| natural_cmp(&a.display_name, &b.display_name)),
            SortColumn::Modified => a
                .modified_unix_secs
                .cmp(&b.modified_unix_secs)
                .then_with(|| natural_cmp(&a.display_name, &b.display_name)),
            SortColumn::Format => a
                .content_kind_hint
                .label_ru()
                .cmp(b.content_kind_hint.label_ru())
                .then_with(|| natural_cmp(&a.display_name, &b.display_name)),
        };
        if descending {
            ord.reverse()
        } else {
            ord
        }
    });
}

// ---------------------------------------------------------------------------
// Hardened Pure-Rust TAR / TAR.GZ / TAR.BZ2 / TAR.XZ / TAR.ZST Reader
// ---------------------------------------------------------------------------

struct TarEntryMeta {
    info: ArchiveEntryInfo,
    data_offset: u64,
}

struct TarArchive {
    format: ArchiveFormat,
    source: SecureSeekSource,
    limits: ArchiveLimits,
    entries: Vec<TarEntryMeta>,
}

struct CountingReader<R> {
    inner: R,
    bytes_read: Arc<AtomicU64>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let cap = buf.len().min(64 * 1024);
        let Some(chunk) = buf.get_mut(..cap) else {
            return Ok(0);
        };
        let n = self.inner.read(chunk)?;
        self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

struct BoundedStreamDecoder<'a, R> {
    inner: R,
    compressed_read: Arc<AtomicU64>,
    decompressed_total: u64,
    max_total_bytes: u64,
    max_ratio: u64,
    cancel: Option<&'a AtomicBool>,
    limit_error: Option<ArchiveError>,
}

impl<'a, R: Read> BoundedStreamDecoder<'a, R> {
    const fn new(
        inner: R,
        compressed_read: Arc<AtomicU64>,
        max_total_bytes: u64,
        max_ratio: u64,
        cancel: Option<&'a AtomicBool>,
    ) -> Self {
        Self {
            inner,
            compressed_read,
            decompressed_total: 0,
            max_total_bytes,
            max_ratio,
            cancel,
            limit_error: None,
        }
    }

    const fn take_limit_error(&mut self) -> Option<ArchiveError> {
        self.limit_error.take()
    }
}

impl<R: Read> Read for BoundedStreamDecoder<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.limit_error.is_some() {
            return Err(io::Error::other("archive resource limit exceeded"));
        }
        if self.cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            self.limit_error = Some(ArchiveError::Crypto(CryptoError::Cancelled));
            return Err(io::Error::other("cancelled"));
        }
        let cap = buf.len().min(64 * 1024);
        let Some(chunk) = buf.get_mut(..cap) else {
            return Ok(0);
        };
        let n = self.inner.read(chunk)?;
        if n == 0 {
            return Ok(0);
        }
        self.decompressed_total = self.decompressed_total.saturating_add(n as u64);
        if self.decompressed_total > self.max_total_bytes {
            self.limit_error = Some(ArchiveError::TotalSizeExceeded {
                total: self.decompressed_total,
                limit: self.max_total_bytes,
            });
            return Err(io::Error::other("archive cumulative size limit exceeded"));
        }
        if self.max_ratio > 0 && self.decompressed_total >= RATIO_CHECK_MIN_BYTES {
            let comp = self.compressed_read.load(Ordering::Relaxed).max(1);
            let ratio = self.decompressed_total / comp;
            if ratio > self.max_ratio {
                self.limit_error = Some(ArchiveError::CompressionRatioExceeded {
                    name: String::from("<tar-stream>"),
                    ratio,
                    limit: self.max_ratio,
                });
                return Err(io::Error::other("archive decompression bomb rejected"));
            }
        }
        Ok(n)
    }
}

fn open_tar_decompressed_stream(
    format: ArchiveFormat,
    mut source: SecureSeekSource,
    limits: ArchiveLimits,
    cancel: Option<&AtomicBool>,
) -> Result<BoundedStreamDecoder<'_, Box<dyn Read>>, ArchiveError> {
    check_archive_cancel(cancel)?;
    source
        .seek(SeekFrom::Start(0))
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    let counter = Arc::new(AtomicU64::new(0));
    let counting = CountingReader {
        inner: source,
        bytes_read: Arc::clone(&counter),
    };
    let mem_kb_u32 = u32::try_from(limits.max_decoder_mem_kb).unwrap_or(u32::MAX);
    let max_zstd_win = (limits.max_decoder_mem_kb as u64)
        .saturating_mul(1024)
        .min(64 * 1024 * 1024);

    let boxed: Box<dyn Read> = match format {
        ArchiveFormat::Tar => Box::new(counting),
        ArchiveFormat::TarGz => Box::new(GzDecoder::new(counting)),
        ArchiveFormat::TarBz2 => Box::new(Bz2DecoderReader::new(counting)),
        ArchiveFormat::TarXz => Box::new(XzReader::new_mem_limit(counting, true, mem_kb_u32)),
        ArchiveFormat::TarZst => {
            let dec = ZstdStreamingDecoder::new_with_max_window_size(counting, max_zstd_win)
                .map_err(|e| {
                    let msg = e.to_string();
                    if msg.to_ascii_lowercase().contains("(os error ") {
                        ArchiveError::Io(msg)
                    } else {
                        ArchiveError::CorruptedArchive { reason: msg }
                    }
                })?;
            Box::new(dec)
        }
        _ => {
            return Err(ArchiveError::UnsupportedMethod {
                reason: String::from("not a TAR format"),
            });
        }
    };

    let ratio_limit = if format == ArchiveFormat::Tar {
        0
    } else {
        limits.max_compression_ratio
    };
    Ok(BoundedStreamDecoder::new(
        boxed,
        counter,
        limits.max_total_bytes,
        ratio_limit,
        cancel,
    ))
}

impl TarArchive {
    fn open(
        format: ArchiveFormat,
        source: SecureSeekSource,
        limits: ArchiveLimits,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, ArchiveError> {
        check_archive_cancel(cancel)?;
        let cloned = source.try_clone()?;
        let mut stream = open_tar_decompressed_stream(format, cloned, limits, cancel)?;
        let entries = index_tar_stream(&mut stream, format, limits)?;
        Ok(Self {
            format,
            source,
            limits,
            entries,
        })
    }

    fn entries(&self) -> Vec<ArchiveEntryInfo> {
        self.entries.iter().map(|e| e.info.clone()).collect()
    }

    fn read_entry_bytes(
        &mut self,
        index: usize,
        cancel: Option<&AtomicBool>,
    ) -> Result<LockedBytes, ArchiveError> {
        check_archive_cancel(cancel)?;
        let meta = self
            .entries
            .get(index)
            .ok_or_else(|| ArchiveError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        if meta.info.is_dir {
            return Ok(LockedBytes::new_zeroed(0));
        }
        let size = meta.info.uncompressed_size;
        if size > self.limits.max_entry_bytes {
            return Err(ArchiveError::EntryTooLarge {
                name: meta.info.path.as_str().to_owned(),
                size,
                limit: self.limits.max_entry_bytes,
            });
        }
        let size_usize = usize::try_from(size).map_err(|_| ArchiveError::CorruptedArchive {
            reason: String::from("TAR entry size overflow"),
        })?;
        let data_offset = meta.data_offset;

        if self.format == ArchiveFormat::Tar {
            self.source
                .seek(SeekFrom::Start(data_offset))
                .map_err(|e| ArchiveError::Io(e.to_string()))?;
            let mut locked = LockedBytes::new_zeroed(size_usize);
            let mut filled = 0usize;
            while filled < size_usize {
                if check_archive_cancel(cancel).is_err() {
                    locked.zeroize_in_place();
                    return Err(ArchiveError::Crypto(CryptoError::Cancelled));
                }
                let end = filled.saturating_add(64 * 1024).min(size_usize);
                let Some(slot) = locked.as_mut_bytes().get_mut(filled..end) else {
                    locked.zeroize_in_place();
                    return Err(ArchiveError::CorruptedArchive {
                        reason: String::from("TAR slice bounds overflow"),
                    });
                };
                let got = read_full_or_eof(&mut self.source, slot)
                    .map_err(|e| ArchiveError::Io(e.to_string()))?;
                if got == 0 {
                    break;
                }
                filled = filled.saturating_add(got);
            }
            if filled != size_usize {
                locked.zeroize_in_place();
                return Err(ArchiveError::CorruptedArchive {
                    reason: String::from("truncated TAR entry payload"),
                });
            }
            return Ok(locked);
        }

        let cloned = self.source.try_clone()?;
        let mut stream = open_tar_decompressed_stream(self.format, cloned, self.limits, cancel)?;
        skip_exact_zeroizing(&mut stream, data_offset)?;
        read_tar_stream_entry_chunked(&mut stream, size_usize, cancel)
    }

    fn open_store_subrange(
        &self,
        index: usize,
    ) -> Result<SecureSubRangeReader<SecureSeekSource>, ArchiveError> {
        if self.format != ArchiveFormat::Tar {
            return Err(ArchiveError::UnsupportedMethod {
                reason: String::from("compressed TAR stream is not directly seekable"),
            });
        }
        let meta = self
            .entries
            .get(index)
            .ok_or_else(|| ArchiveError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        if meta.info.is_dir {
            return Err(ArchiveError::UnsupportedMethod {
                reason: String::from("cannot stream directory entry"),
            });
        }
        Ok(self
            .source
            .open_subrange(meta.data_offset, meta.info.uncompressed_size)?)
    }

    fn verify_integrity(&self, cancel: Option<&AtomicBool>) -> Result<usize, ArchiveError> {
        check_archive_cancel(cancel)?;
        let cloned = self.source.try_clone()?;
        let mut stream = open_tar_decompressed_stream(self.format, cloned, self.limits, cancel)?;
        let indexed = index_tar_stream(&mut stream, self.format, self.limits)?;
        Ok(indexed.iter().filter(|e| !e.info.is_dir).count())
    }

    fn wipe(&mut self) {
        self.source.wipe();
        for e in &mut self.entries {
            e.info.path.zeroize();
        }
        self.entries.clear();
    }
}

struct TarPendingMeta {
    pax_global_path: Option<Zeroizing<String>>,
    pax_next_path: Option<Zeroizing<String>>,
    pax_next_size: Option<u64>,
    pax_next_mtime: Option<i64>,
    gnu_long_name: Option<Zeroizing<String>>,
}

impl TarPendingMeta {
    const fn new() -> Self {
        Self {
            pax_global_path: None,
            pax_next_path: None,
            pax_next_size: None,
            pax_next_mtime: None,
            gnu_long_name: None,
        }
    }
}

fn map_tar_io_err(e: &io::Error) -> ArchiveError {
    if e.raw_os_error().is_some() {
        ArchiveError::Io(e.to_string())
    } else {
        ArchiveError::CorruptedArchive {
            reason: e.to_string(),
        }
    }
}

fn read_tar_extended_header<R: Read>(
    stream: &mut BoundedStreamDecoder<'_, R>,
    typeflag: u8,
    entry_size: u64,
    padded_size: u64,
    pending: &mut TarPendingMeta,
) -> Result<(), ArchiveError> {
    if entry_size > 256 * 1024 {
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("oversized TAR metadata header"),
        });
    }
    let len_usize = usize::try_from(entry_size).unwrap_or(0);
    let mut meta_buf = Zeroizing::new(vec![0u8; len_usize]);
    let r = read_full_or_eof(stream, meta_buf.as_mut_slice());
    if let Some(lim_err) = stream.take_limit_error() {
        return Err(lim_err);
    }
    if r.map_err(|e| map_tar_io_err(&e))? != len_usize {
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("truncated TAR extended header"),
        });
    }
    let pad_rem = padded_size.saturating_sub(entry_size);
    if pad_rem > 0 {
        skip_exact_zeroizing(stream, pad_rem)?;
    }

    if typeflag == b'L' {
        let nul_end = meta_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(meta_buf.len());
        let slice = meta_buf.get(..nul_end).unwrap_or(&[]);
        pending.gnu_long_name = Some(Zeroizing::new(String::from_utf8_lossy(slice).into_owned()));
    } else if typeflag == b'K' {
        // GNU long linkname metadata header: payload skipped and scrubbed without disturbing
        // pending PAX/GNU attributes for the upcoming entry (`KB-12-06`).
    } else {
        parse_pax_records(
            &meta_buf,
            typeflag == b'g',
            &mut pending.pax_global_path,
            &mut pending.pax_next_path,
            &mut pending.pax_next_size,
            &mut pending.pax_next_mtime,
        );
    }
    Ok(())
}

fn read_tar_stream_entry_chunked<R: Read>(
    stream: &mut BoundedStreamDecoder<'_, R>,
    size_usize: usize,
    cancel: Option<&AtomicBool>,
) -> Result<LockedBytes, ArchiveError> {
    let mut locked = LockedBytes::new_zeroed(size_usize);
    let mut filled = 0usize;
    while filled < size_usize {
        if check_archive_cancel(cancel).is_err() {
            locked.zeroize_in_place();
            return Err(ArchiveError::Crypto(CryptoError::Cancelled));
        }
        let end = filled.saturating_add(64 * 1024).min(size_usize);
        let Some(slot) = locked.as_mut_bytes().get_mut(filled..end) else {
            locked.zeroize_in_place();
            return Err(ArchiveError::CorruptedArchive {
                reason: String::from("TAR slice bounds overflow"),
            });
        };
        let read_res = read_full_or_eof(stream, slot);
        if let Some(lim_err) = stream.take_limit_error() {
            locked.zeroize_in_place();
            return Err(lim_err);
        }
        let got = read_res.map_err(|e| ArchiveError::Io(e.to_string()))?;
        if got == 0 {
            break;
        }
        filled = filled.saturating_add(got);
    }
    if filled != size_usize {
        locked.zeroize_in_place();
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("truncated compressed TAR entry payload"),
        });
    }
    Ok(locked)
}

fn classify_tar_typeflag(typeflag: u8, raw_name: &str) -> Result<bool, ArchiveError> {
    match typeflag {
        b'1' => Err(ArchiveError::SymlinkOrDeviceRejected {
            name: raw_name.to_owned(),
            kind: "hardlink",
        }),
        b'2' => Err(ArchiveError::SymlinkOrDeviceRejected {
            name: raw_name.to_owned(),
            kind: "symlink",
        }),
        b'3' | b'4' => Err(ArchiveError::SymlinkOrDeviceRejected {
            name: raw_name.to_owned(),
            kind: "device-node",
        }),
        b'6' => Err(ArchiveError::SymlinkOrDeviceRejected {
            name: raw_name.to_owned(),
            kind: "fifo",
        }),
        b'0' | b'\0' | b'5' => Ok(true),
        _ => Ok(false),
    }
}

struct TarParsedHeader {
    typeflag: u8,
    entry_size: u64,
    mtime: Option<i64>,
    padded_size: u64,
}

fn parse_tar_header_core(
    header: &[u8; TAR_BLOCK_LEN],
    pending: &mut TarPendingMeta,
) -> Result<TarParsedHeader, ArchiveError> {
    if !verify_tar_checksum(header) {
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("invalid TAR header checksum"),
        });
    }
    let typeflag = header.get(156).copied().unwrap_or(0);
    let size_field = header
        .get(124..136)
        .ok_or_else(|| ArchiveError::CorruptedArchive {
            reason: String::from("missing TAR size field"),
        })?;
    let mtime_field = header
        .get(136..148)
        .ok_or_else(|| ArchiveError::CorruptedArchive {
            reason: String::from("missing TAR mtime field"),
        })?;
    let parsed_size = parse_tar_number(size_field)?;
    let parsed_mtime = parse_tar_number(mtime_field)
        .ok()
        .and_then(|v| i64::try_from(v).ok())
        .filter(|&v| v > 0);
    // Preserve pending PAX `size`/`mtime` across extended metadata headers (`L`/`K`/`x`/`X`/`g`)
    // so a PAX `x` header followed by a GNU `L`/`K` or Solaris `X` header still applies to the
    // real entry (`EXT-FINAL-24`, `KB-12-06`).
    let is_meta_header = matches!(typeflag, b'L' | b'K' | b'x' | b'X' | b'g');
    let entry_size = if is_meta_header {
        parsed_size
    } else {
        pending.pax_next_size.take().unwrap_or(parsed_size)
    };
    let mtime = if is_meta_header {
        parsed_mtime
    } else {
        pending.pax_next_mtime.take().or(parsed_mtime)
    };
    let padded_size = round_up_tar_block(entry_size)?;
    Ok(TarParsedHeader {
        typeflag,
        entry_size,
        mtime,
        padded_size,
    })
}

fn build_validated_tar_entry(
    raw_name: &str,
    hdr: &TarParsedHeader,
    data_offset: u64,
    idx: usize,
    format: ArchiveFormat,
    limits: ArchiveLimits,
) -> Result<TarEntryMeta, ArchiveError> {
    let clean_input = strip_tar_leading_dot_slash(raw_name);
    let (sanitized, path_is_dir) =
        sanitize_zip_entry_path(clean_input).map_err(|_| ArchiveError::UnsafePath {
            raw_path: raw_name.to_owned(),
        })?;
    let is_dir = hdr.typeflag == b'5' || path_is_dir;
    if !is_dir && hdr.entry_size > limits.max_entry_bytes {
        return Err(ArchiveError::EntryTooLarge {
            name: sanitized,
            size: hdr.entry_size,
            limit: limits.max_entry_bytes,
        });
    }
    let trimmed_path = sanitized.trim_end_matches('/');
    let kind_hint = if is_dir {
        ContentKind::BinaryUnknown
    } else {
        detect_content_kind(Path::new(trimmed_path), &[])
    };
    Ok(TarEntryMeta {
        info: ArchiveEntryInfo {
            index: idx,
            path: Zeroizing::new(sanitized),
            is_dir,
            uncompressed_size: if is_dir { 0 } else { hdr.entry_size },
            compressed_size: if is_dir { 0 } else { hdr.entry_size },
            modified_unix_secs: hdr.mtime,
            encryption: ArchiveEntryEncryption::None,
            direct_streamable: !is_dir && format == ArchiveFormat::Tar,
            content_kind_hint: kind_hint,
        },
        data_offset,
    })
}

fn index_tar_stream<R: Read>(
    stream: &mut BoundedStreamDecoder<'_, R>,
    format: ArchiveFormat,
    limits: ArchiveLimits,
) -> Result<Vec<TarEntryMeta>, ArchiveError> {
    let mut header = Zeroizing::new([0u8; TAR_BLOCK_LEN]);
    let mut entries: Vec<TarEntryMeta> = Vec::new();
    let mut stream_pos = 0u64;
    let mut pending = TarPendingMeta::new();
    let mut zero_blocks = 0u8;

    loop {
        let got = read_full_or_eof(stream, header.as_mut_slice());
        if let Some(lim_err) = stream.take_limit_error() {
            return Err(lim_err);
        }
        let got = got.map_err(|e| map_tar_io_err(&e))?;
        if got == 0 {
            break;
        }
        if got != TAR_BLOCK_LEN {
            return Err(ArchiveError::CorruptedArchive {
                reason: String::from("truncated 512-byte TAR header block"),
            });
        }
        stream_pos = stream_pos.saturating_add(TAR_BLOCK_LEN as u64);

        if header.iter().all(|&b| b == 0) {
            zero_blocks = zero_blocks.saturating_add(1);
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;

        let parsed = parse_tar_header_core(&header, &mut pending)?;
        let data_offset = stream_pos;

        if matches!(parsed.typeflag, b'L' | b'K' | b'x' | b'X' | b'g') {
            read_tar_extended_header(
                stream,
                parsed.typeflag,
                parsed.entry_size,
                parsed.padded_size,
                &mut pending,
            )?;
            stream_pos = stream_pos.saturating_add(parsed.padded_size);
            continue;
        }

        let raw_name = build_tar_raw_name(
            &header,
            pending.gnu_long_name.take(),
            pending
                .pax_next_path
                .take()
                .or_else(|| pending.pax_global_path.clone()),
        );

        if !classify_tar_typeflag(parsed.typeflag, raw_name.as_str())? {
            if parsed.padded_size > 0 {
                skip_exact_zeroizing(stream, parsed.padded_size)?;
                stream_pos = stream_pos.saturating_add(parsed.padded_size);
            }
            continue;
        }

        if entries.len() >= limits.max_entries {
            return Err(ArchiveError::TooManyEntries {
                count: entries.len() + 1,
                limit: limits.max_entries,
            });
        }

        let entry = build_validated_tar_entry(
            raw_name.as_str(),
            &parsed,
            data_offset,
            entries.len(),
            format,
            limits,
        )?;
        if parsed.padded_size > 0 {
            skip_exact_zeroizing(stream, parsed.padded_size)?;
            stream_pos = stream_pos.saturating_add(parsed.padded_size);
        }
        entries.push(entry);
    }

    Ok(entries)
}

fn strip_tar_leading_dot_slash(raw: &str) -> &str {
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s
}

fn build_tar_raw_name(
    header: &[u8; TAR_BLOCK_LEN],
    gnu_long: Option<Zeroizing<String>>,
    pax_path: Option<Zeroizing<String>>,
) -> Zeroizing<String> {
    if let Some(p) = pax_path {
        return p;
    }
    if let Some(g) = gnu_long {
        return g;
    }
    let name_raw = header.get(..100).unwrap_or(&[]);
    let name_len = name_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_raw.len());
    let name_str = String::from_utf8_lossy(name_raw.get(..name_len).unwrap_or(&[]));

    let prefix_raw = header.get(345..500).unwrap_or(&[]);
    let prefix_len = prefix_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(prefix_raw.len());
    let prefix_str = String::from_utf8_lossy(prefix_raw.get(..prefix_len).unwrap_or(&[]));

    if prefix_str.is_empty() {
        Zeroizing::new(name_str.into_owned())
    } else {
        let mut full = Zeroizing::new(String::with_capacity(prefix_str.len() + 1 + name_str.len()));
        full.push_str(&prefix_str);
        full.push('/');
        full.push_str(&name_str);
        full
    }
}

fn verify_tar_checksum(header: &[u8; TAR_BLOCK_LEN]) -> bool {
    let Ok(stored) = parse_tar_number(&header[148..156]) else {
        return false;
    };
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (idx, &b) in header.iter().enumerate() {
        let effective = if (148..156).contains(&idx) { b' ' } else { b };
        unsigned_sum = unsigned_sum.saturating_add(u64::from(effective));
        signed_sum = signed_sum.saturating_add(i64::from(effective.cast_signed()));
    }
    stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum.cast_unsigned())
}

fn parse_tar_number(field: &[u8]) -> Result<u64, ArchiveError> {
    if let Some(&first) = field.first() {
        // GNU base-256 big-endian binary encoding when high bit is set (`EXT-28`: reject negative
        // values and check top 8 bits before shifting so >64-bit values never wrap modulo 2^64).
        if (first & 0x80) != 0 {
            if (first & 0x40) != 0 {
                return Err(ArchiveError::CorruptedArchive {
                    reason: String::from("negative TAR base-256 integer"),
                });
            }
            let mut val = u64::from(first & 0x7F);
            for &b in field.get(1..).unwrap_or(&[]) {
                if (val >> 56) != 0 {
                    return Err(ArchiveError::CorruptedArchive {
                        reason: String::from("TAR base-256 integer overflow"),
                    });
                }
                val = (val << 8) | u64::from(b);
            }
            return Ok(val);
        }
    }
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let s = core::str::from_utf8(&trimmed)
        .map_err(|_| ArchiveError::CorruptedArchive {
            reason: String::from("non-UTF8 TAR octal field"),
        })?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| ArchiveError::CorruptedArchive {
        reason: String::from("invalid TAR octal field"),
    })
}

fn round_up_tar_block(size: u64) -> Result<u64, ArchiveError> {
    let rem = size % (TAR_BLOCK_LEN as u64);
    if rem == 0 {
        Ok(size)
    } else {
        size.checked_add((TAR_BLOCK_LEN as u64) - rem)
            .ok_or_else(|| ArchiveError::CorruptedArchive {
                reason: String::from("TAR entry block size overflow"),
            })
    }
}

fn parse_pax_records(
    buf: &[u8],
    is_global: bool,
    global_path: &mut Option<Zeroizing<String>>,
    next_path: &mut Option<Zeroizing<String>>,
    next_size: &mut Option<u64>,
    next_mtime: &mut Option<i64>,
) {
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(rest) = buf.get(pos..) else {
            break;
        };
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = core::str::from_utf8(rest.get(..sp).unwrap_or(&[])).unwrap_or("");
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos.checked_add(rec_len).is_none_or(|e| e > buf.len()) {
            break;
        }
        let body = rest.get(sp + 1..rec_len.saturating_sub(1)).unwrap_or(&[]);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = body.get(..eq).unwrap_or(&[]);
            let val = body.get(eq + 1..).unwrap_or(&[]);
            if key == b"path" {
                let s = Zeroizing::new(String::from_utf8_lossy(val).into_owned());
                if is_global {
                    *global_path = Some(s);
                } else {
                    *next_path = Some(s);
                }
            } else if !is_global && key == b"size" {
                if let Ok(n) = core::str::from_utf8(val).unwrap_or("").parse::<u64>() {
                    *next_size = Some(n);
                }
            } else if !is_global && key == b"mtime" {
                let sec_part = core::str::from_utf8(val)
                    .unwrap_or("")
                    .split('.')
                    .next()
                    .unwrap_or("");
                if let Ok(sec) = sec_part.parse::<i64>() {
                    *next_mtime = Some(sec);
                }
            }
        }
        pos += rec_len;
    }
}

fn skip_exact_zeroizing<R: Read>(
    stream: &mut BoundedStreamDecoder<'_, R>,
    mut to_skip: u64,
) -> Result<(), ArchiveError> {
    let mut scratch = Zeroizing::new(vec![0u8; 32 * 1024]);
    while to_skip > 0 {
        let want = usize::try_from(to_skip.min(scratch.len() as u64)).unwrap_or(0);
        let Some(slot) = scratch.get_mut(..want) else {
            break;
        };
        let res = read_full_or_eof(stream, slot);
        if let Some(lim_err) = stream.take_limit_error() {
            return Err(lim_err);
        }
        let got = res.map_err(|e| map_tar_io_err(&e))?;
        if got != want {
            return Err(ArchiveError::CorruptedArchive {
                reason: String::from("unexpected EOF while skipping TAR stream"),
            });
        }
        to_skip -= got as u64;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Hardened Pure-Rust `.7z` Backend (`sevenz-rust2 0.30.0`)
// ---------------------------------------------------------------------------

struct SevenZEntryMap {
    info: ArchiveEntryInfo,
    raw_file_index: usize,
    block_index: Option<usize>,
}

struct SevenZArchive {
    source: SecureSeekSource,
    password_utf8: Option<Zeroizing<Vec<u8>>>,
    limits: ArchiveLimits,
    archive: sevenz_rust2::Archive,
    entries: Vec<SevenZEntryMap>,
}

impl Drop for SevenZArchive {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn reject_if_sevenz_has_stream_or_size(
    file: &sevenz_rust2::ArchiveEntry,
    reason: &'static str,
) -> Result<(), ArchiveError> {
    // CRT4-L1: Check strictly `file.has_stream() || file.size() > 0`. Upstream
    // `sevenz-rust2` intentionally assigns `file_block_index = Some(block)` to empty
    // non-streamed directories interleaved inside a solid block, while `BlockDecoder`
    // never reads from the block stream when `!file.has_stream()`.
    if file.has_stream() || file.size() > 0 {
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from(reason),
        });
    }
    Ok(())
}

fn make_sevenz_entry_map(
    archive: &sevenz_rust2::Archive,
    file_idx: usize,
    file: &sevenz_rust2::ArchiveEntry,
    sanitized: String,
    is_dir: bool,
    size: u64,
    out_idx: usize,
) -> SevenZEntryMap {
    let modified_unix_secs = if file.has_last_modified_date {
        nt_time_to_unix_secs(u64::from(file.last_modified_date()))
    } else {
        None
    };
    let trimmed_path = sanitized.trim_end_matches('/');
    let kind_hint = if is_dir {
        ContentKind::BinaryUnknown
    } else {
        detect_content_kind(Path::new(trimmed_path), &[])
    };
    let encryption = if archive.is_file_encrypted(file_idx) {
        ArchiveEntryEncryption::Strong
    } else {
        ArchiveEntryEncryption::None
    };
    let block_index = if is_dir || !file.has_stream() {
        None
    } else {
        archive
            .stream_map
            .file_block_index
            .get(file_idx)
            .copied()
            .flatten()
    };

    SevenZEntryMap {
        info: ArchiveEntryInfo {
            index: out_idx,
            path: Zeroizing::new(sanitized),
            is_dir,
            uncompressed_size: size,
            compressed_size: file.compressed_size,
            modified_unix_secs,
            encryption,
            direct_streamable: false,
            content_kind_hint: kind_hint,
        },
        raw_file_index: file_idx,
        block_index,
    }
}

fn build_sevenz_entries(
    archive: &sevenz_rust2::Archive,
    limits: ArchiveLimits,
) -> Result<Vec<SevenZEntryMap>, ArchiveError> {
    if archive.files.len() > limits.max_entries {
        return Err(ArchiveError::TooManyEntries {
            count: archive.files.len(),
            limit: limits.max_entries,
        });
    }

    let mut cumulative = 0u64;
    let mut cumulative_packed = 0u64;
    let mut counted_blocks: BTreeSet<usize> = BTreeSet::new();
    let mut entries = Vec::with_capacity(archive.files.len().min(4_096));
    for (file_idx, file) in archive.files.iter().enumerate() {
        if file.is_anti_item() {
            // CRT3-M1 / CRT4-L1: Anti-items must never carry stream data or non-zero size.
            reject_if_sevenz_has_stream_or_size(
                file,
                "7z anti-item entry unexpectedly carries stream data or non-zero size",
            )?;
            continue;
        }
        if is_sevenz_symlink(file) {
            return Err(ArchiveError::SymlinkOrDeviceRejected {
                name: file.name().to_owned(),
                kind: "symlink",
            });
        }
        let raw_name = file.name();
        if raw_name.is_empty() {
            // CRT3-M1 / CRT4-L1: Unnamed entries must never carry stream data or non-zero size.
            reject_if_sevenz_has_stream_or_size(
                file,
                "7z unnamed entry unexpectedly carries stream data or non-zero size",
            )?;
            continue;
        }
        let (sanitized, path_is_dir) =
            sanitize_zip_entry_path(raw_name).map_err(|_| ArchiveError::UnsafePath {
                raw_path: raw_name.to_owned(),
            })?;
        let is_dir = file.is_directory() || path_is_dir;
        if is_dir {
            // CRT3-M1 / CRT4-L1: Directory / trailing-slash entries must never carry stream data or size.
            reject_if_sevenz_has_stream_or_size(
                file,
                "7z directory entry unexpectedly carries stream data or non-zero size",
            )?;
        }
        let size = if is_dir { 0 } else { file.size() };

        if !is_dir {
            let block_idx = if file.has_stream() {
                archive
                    .stream_map
                    .file_block_index
                    .get(file_idx)
                    .copied()
                    .flatten()
            } else {
                None
            };
            if let Some(bidx) = block_idx {
                if counted_blocks.insert(bidx) {
                    let bpack = estimate_sevenz_block_pack_size(archive, file_idx);
                    cumulative_packed = cumulative_packed.saturating_add(bpack);
                }
            }
            validate_sevenz_entry_limits(
                archive,
                file_idx,
                &sanitized,
                size,
                &mut cumulative,
                cumulative_packed,
                limits,
            )?;
        }

        let out_idx = entries.len();
        entries.push(make_sevenz_entry_map(
            archive, file_idx, file, sanitized, is_dir, size, out_idx,
        ));
    }
    Ok(entries)
}

fn validate_sevenz_entry_limits(
    archive: &sevenz_rust2::Archive,
    file_idx: usize,
    sanitized: &str,
    size: u64,
    cumulative: &mut u64,
    cumulative_packed: u64,
    limits: ArchiveLimits,
) -> Result<(), ArchiveError> {
    if size > limits.max_entry_bytes {
        return Err(ArchiveError::EntryTooLarge {
            name: sanitized.to_owned(),
            size,
            limit: limits.max_entry_bytes,
        });
    }
    *cumulative = cumulative.saturating_add(size);
    if *cumulative > limits.max_total_bytes {
        return Err(ArchiveError::TotalSizeExceeded {
            total: *cumulative,
            limit: limits.max_total_bytes,
        });
    }
    if limits.max_compression_ratio > 0 {
        if size >= RATIO_CHECK_MIN_BYTES {
            let comp = estimate_sevenz_block_pack_size(archive, file_idx).max(1);
            let ratio = size / comp;
            if ratio > limits.max_compression_ratio {
                return Err(ArchiveError::CompressionRatioExceeded {
                    name: sanitized.to_owned(),
                    ratio,
                    limit: limits.max_compression_ratio,
                });
            }
        }
        // CRT-06: Enforce cumulative compression ratio across sub-1 MiB entries once cumulative
        // decompressed size reaches 1 MiB.
        if *cumulative >= RATIO_CHECK_MIN_BYTES {
            let cum_ratio = *cumulative / cumulative_packed.max(1);
            if cum_ratio > limits.max_compression_ratio {
                return Err(ArchiveError::CompressionRatioExceeded {
                    name: sanitized.to_owned(),
                    ratio: cum_ratio,
                    limit: limits.max_compression_ratio,
                });
            }
        }
    }
    Ok(())
}

fn read_sevenz_target_stream(
    reader: &mut dyn Read,
    scratch: &mut [u8],
    target_name: &str,
    target_size: u64,
    max_entry: u64,
    block_decompressed_total: &mut u64,
    cancel: Option<&AtomicBool>,
) -> Result<Result<LockedBytes, ArchiveError>, sevenz_rust2::Error> {
    if check_archive_cancel(cancel).is_err() {
        return Ok(Err(ArchiveError::Crypto(CryptoError::Cancelled)));
    }
    let len_usize = usize::try_from(target_size).map_err(|_| {
        sevenz_rust2::Error::Other(std::borrow::Cow::Borrowed("entry size overflow"))
    })?;
    let mut locked = LockedBytes::new_zeroed(len_usize);
    let mut written = 0usize;
    loop {
        if check_archive_cancel(cancel).is_err() {
            locked.zeroize_in_place();
            return Ok(Err(ArchiveError::Crypto(CryptoError::Cancelled)));
        }
        let n = reader.read(scratch)?;
        if n == 0 {
            break;
        }
        *block_decompressed_total = block_decompressed_total.saturating_add(n as u64);
        let new_written = written.saturating_add(n);
        if (new_written as u64) > max_entry {
            locked.zeroize_in_place();
            return Ok(Err(ArchiveError::EntryTooLarge {
                name: target_name.to_owned(),
                size: new_written as u64,
                limit: max_entry,
            }));
        }
        if let (Some(src), Some(dst)) = (
            scratch.get(..n),
            locked.as_mut_bytes().get_mut(written..new_written),
        ) {
            dst.copy_from_slice(src);
            written = new_written;
        } else {
            locked.zeroize_in_place();
            return Ok(Err(ArchiveError::CorruptedArchive {
                reason: String::from("7z entry exceeded declared size"),
            }));
        }
    }
    if written != len_usize {
        locked.zeroize_in_place();
        return Ok(Err(ArchiveError::CorruptedArchive {
            reason: String::from("truncated 7z entry stream"),
        }));
    }
    Ok(Ok(locked))
}

fn discard_sevenz_stream(
    reader: &mut dyn Read,
    scratch: &mut [u8],
    max_total: u64,
    block_decompressed_total: &mut u64,
    cancel: Option<&AtomicBool>,
) -> Result<Option<ArchiveError>, sevenz_rust2::Error> {
    loop {
        if check_archive_cancel(cancel).is_err() {
            return Ok(Some(ArchiveError::Crypto(CryptoError::Cancelled)));
        }
        let n = reader.read(scratch)?;
        if n == 0 {
            break;
        }
        *block_decompressed_total = block_decompressed_total.saturating_add(n as u64);
        if *block_decompressed_total > max_total {
            return Ok(Some(ArchiveError::TotalSizeExceeded {
                total: *block_decompressed_total,
                limit: max_total,
            }));
        }
    }
    Ok(None)
}

fn validate_sevenz_pack_bounds(
    archive: &sevenz_rust2::Archive,
    source_len: u64,
) -> Result<(), ArchiveError> {
    // CRT2-M4: Verify declared `32 + pack_pos + sum(pack_sizes) <= source_len` so a tiny `.7z`
    // cannot spoof inflated `PackInfo.pack_sizes` to bypass `max_compression_ratio` bomb guards.
    const SEVENZ_SIGNATURE_HEADER_LEN: u64 = 32;
    let pack_end = SEVENZ_SIGNATURE_HEADER_LEN
        .checked_add(archive.pack_pos())
        .and_then(|start| {
            archive
                .pack_sizes()
                .iter()
                .try_fold(start, |acc, &sz| acc.checked_add(sz))
        });
    match pack_end {
        Some(end) if end <= source_len => Ok(()),
        _ => Err(ArchiveError::CorruptedArchive {
            reason: String::from(
                "7z PackInfo declared packed byte range exceeds archive file length",
            ),
        }),
    }
}

impl SevenZArchive {
    fn open(
        mut source: SecureSeekSource,
        password_utf8: Option<&[u8]>,
        limits: ArchiveLimits,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, ArchiveError> {
        let _scrub = FormatStackScrubGuard;
        check_archive_cancel(cancel)?;
        let source_len = source
            .seek(SeekFrom::End(0))
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        source
            .seek(SeekFrom::Start(0))
            .map_err(|e| ArchiveError::Io(e.to_string()))?;

        let sz_pw = make_sevenz_password(password_utf8)?;
        let reader = SevenZReader::new_with_memory_limit(source, sz_pw, limits.max_decoder_mem_kb)
            .map_err(|e| map_sevenz_error(e, password_utf8.is_some()))?;
        check_archive_cancel(cancel)?;

        let archive = reader.archive().clone();
        let source = reader.into_inner();
        validate_sevenz_pack_bounds(&archive, source_len)?;
        let entries = build_sevenz_entries(&archive, limits)?;

        Ok(Self {
            source,
            password_utf8: password_utf8.map(|p| Zeroizing::new(p.to_vec())),
            limits,
            archive,
            entries,
        })
    }

    fn entries(&self) -> Vec<ArchiveEntryInfo> {
        self.entries.iter().map(|e| e.info.clone()).collect()
    }

    fn read_entry_bytes(
        &mut self,
        index: usize,
        override_password: Option<&[u8]>,
        cancel: Option<&AtomicBool>,
    ) -> Result<LockedBytes, ArchiveError> {
        let _scrub = FormatStackScrubGuard;
        check_archive_cancel(cancel)?;
        let map = self
            .entries
            .get(index)
            .ok_or_else(|| ArchiveError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        if map.info.is_dir || map.info.uncompressed_size == 0 {
            return Ok(LockedBytes::new_zeroed(0));
        }
        let target_size = map.info.uncompressed_size;
        if target_size > self.limits.max_entry_bytes {
            return Err(ArchiveError::EntryTooLarge {
                name: map.info.path.as_str().to_owned(),
                size: target_size,
                limit: self.limits.max_entry_bytes,
            });
        }

        let effective_pw =
            override_password.or_else(|| self.password_utf8.as_deref().map(Vec::as_slice));
        if map.info.encryption.is_encrypted() && effective_pw.is_none() {
            return Err(ArchiveError::PasswordRequired);
        }
        let Some(block_idx) = map.block_index else {
            return Ok(LockedBytes::new_zeroed(0));
        };
        let target_file_idx = map.raw_file_index;
        let target_entry_ref =
            self.archive
                .files
                .get(target_file_idx)
                .ok_or_else(|| ArchiveError::EntryNotFound {
                    name: format!("#{index}"),
                })?;
        let target_entry_ptr: *const sevenz_rust2::ArchiveEntry =
            core::ptr::from_ref(target_entry_ref);
        let target_name = Zeroizing::new(target_entry_ref.name().to_owned());
        let max_entry = self.limits.max_entry_bytes;
        let max_total = self.limits.max_total_bytes;

        let sz_pw = make_sevenz_password(effective_pw)?;
        let decoder = SevenZBlockDecoder::new_with_memory_limit(
            1,
            self.limits.max_decoder_mem_kb,
            block_idx,
            &self.archive,
            &sz_pw,
            &mut self.source,
        );

        let mut extracted: Option<LockedBytes> = None;
        let mut block_decompressed_total = 0u64;
        let mut limit_err: Option<ArchiveError> = None;
        let mut scratch = Zeroizing::new(vec![0u8; 32 * 1024]);

        let res = decoder.for_each_entries(&mut |entry, reader| {
            if check_archive_cancel(cancel).is_err() {
                limit_err = Some(ArchiveError::Crypto(CryptoError::Cancelled));
                return Ok(false);
            }
            // CRT-31: Identify the exact target entry by its `&ArchiveEntry` identity in
            // `self.archive.files[raw_file_index]` rather than by filename/size alone.
            let is_target = core::ptr::eq(core::ptr::from_ref(entry), target_entry_ptr)
                && !entry.is_directory();
            if is_target {
                match read_sevenz_target_stream(
                    reader,
                    scratch.as_mut_slice(),
                    target_name.as_str(),
                    target_size,
                    max_entry,
                    &mut block_decompressed_total,
                    cancel,
                )? {
                    Ok(locked) => extracted = Some(locked),
                    Err(err) => limit_err = Some(err),
                }
                Ok(false)
            } else {
                if let Some(err) = discard_sevenz_stream(
                    reader,
                    scratch.as_mut_slice(),
                    max_total,
                    &mut block_decompressed_total,
                    cancel,
                )? {
                    limit_err = Some(err);
                    return Ok(false);
                }
                Ok(true)
            }
        });
        scratch.zeroize();

        if let Some(err) = limit_err {
            return Err(err);
        }
        res.map_err(|e| map_sevenz_error(e, effective_pw.is_some()))?;
        extracted.ok_or_else(|| ArchiveError::EntryNotFound {
            name: target_name.as_str().to_owned(),
        })
    }

    fn verify_block_single_pass(
        &mut self,
        block_idx: usize,
        password_utf8: Option<&[u8]>,
        prior_total: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<u64, ArchiveError> {
        check_archive_cancel(cancel)?;
        let max_total = self.limits.max_total_bytes;
        let max_entry = self.limits.max_entry_bytes;
        let sz_pw = make_sevenz_password(password_utf8)?;
        let decoder = SevenZBlockDecoder::new_with_memory_limit(
            1,
            self.limits.max_decoder_mem_kb,
            block_idx,
            &self.archive,
            &sz_pw,
            &mut self.source,
        );

        let mut block_decompressed = 0u64;
        let mut abort_err: Option<ArchiveError> = None;
        let mut scratch = Zeroizing::new(vec![0u8; 32 * 1024]);

        let res = decoder.for_each_entries(&mut |entry, reader| {
            if check_archive_cancel(cancel).is_err() {
                abort_err = Some(ArchiveError::Crypto(CryptoError::Cancelled));
                return Ok(false);
            }
            if entry.is_directory() {
                return Ok(true);
            }
            let expected_size = entry.size();
            let mut entry_bytes = 0u64;
            loop {
                if check_archive_cancel(cancel).is_err() {
                    abort_err = Some(ArchiveError::Crypto(CryptoError::Cancelled));
                    return Ok(false);
                }
                let n = reader.read(scratch.as_mut_slice())?;
                if n == 0 {
                    break;
                }
                entry_bytes = entry_bytes.saturating_add(n as u64);
                block_decompressed = block_decompressed.saturating_add(n as u64);
                if entry_bytes > max_entry {
                    abort_err = Some(ArchiveError::EntryTooLarge {
                        name: entry.name().to_owned(),
                        size: entry_bytes,
                        limit: max_entry,
                    });
                    return Ok(false);
                }
                let cumulative = prior_total.saturating_add(block_decompressed);
                if cumulative > max_total {
                    abort_err = Some(ArchiveError::TotalSizeExceeded {
                        total: cumulative,
                        limit: max_total,
                    });
                    return Ok(false);
                }
            }
            if entry_bytes != expected_size {
                abort_err = Some(ArchiveError::CorruptedArchive {
                    reason: String::from("truncated or mismatched 7z entry stream"),
                });
                return Ok(false);
            }
            Ok(true)
        });
        scratch.zeroize();

        if let Some(err) = abort_err {
            return Err(err);
        }
        res.map_err(|e| map_sevenz_error(e, password_utf8.is_some()))?;
        Ok(block_decompressed)
    }

    /// Single-pass `O(N)` per solid block integrity verification with cumulative byte cap and
    /// cooperative `cancel` polling (`EXT-02`).
    fn verify_integrity_with_passwords(
        &mut self,
        passwords: &[&[u8]],
        cancel: Option<&AtomicBool>,
    ) -> Result<(usize, usize), ArchiveError> {
        let _scrub = FormatStackScrubGuard;
        check_archive_cancel(cancel)?;
        let non_empty: Vec<&[u8]> = passwords
            .iter()
            .copied()
            .filter(|pw| !pw.is_empty())
            .collect();

        // Group non-directory entries by solid block so each solid block is decoded AT MOST ONCE.
        let mut ok_count = 0usize;
        let mut skipped_encrypted = 0usize;
        let mut blocks: BTreeMap<usize, (usize, bool)> = BTreeMap::new();
        for entry in &self.entries {
            if entry.info.is_dir {
                continue;
            }
            if let Some(block_idx) = entry.block_index {
                let slot = blocks.entry(block_idx).or_insert((0, false));
                slot.0 = slot.0.saturating_add(1);
                if entry.info.encryption.is_encrypted() {
                    slot.1 = true;
                }
            } else {
                // Empty 0-byte regular file without a pack block.
                ok_count = ok_count.saturating_add(1);
            }
        }

        let mut cumulative_decompressed = 0u64;
        for (block_idx, (file_count, is_encrypted)) in blocks {
            check_archive_cancel(cancel)?;
            if !is_encrypted {
                let block_bytes = self.verify_block_single_pass(
                    block_idx,
                    None,
                    cumulative_decompressed,
                    cancel,
                )?;
                cumulative_decompressed = cumulative_decompressed.saturating_add(block_bytes);
                ok_count = ok_count.saturating_add(file_count);
                continue;
            }

            if self.password_utf8.is_none() && non_empty.is_empty() {
                skipped_encrypted = skipped_encrypted.saturating_add(file_count);
                continue;
            }

            let mut matched_bytes: Option<u64> = None;
            let mut last_auth_err: Option<ArchiveError> = None;
            if let Some(open_pw) = self.password_utf8.clone() {
                match self.verify_block_single_pass(
                    block_idx,
                    Some(open_pw.as_slice()),
                    cumulative_decompressed,
                    cancel,
                ) {
                    Ok(bytes) => matched_bytes = Some(bytes),
                    Err(err @ (ArchiveError::PasswordRequired | ArchiveError::WrongPassword)) => {
                        last_auth_err = Some(err);
                    }
                    Err(err) => return Err(err),
                }
            }
            if matched_bytes.is_none() {
                for &pw in &non_empty {
                    check_archive_cancel(cancel)?;
                    match self.verify_block_single_pass(
                        block_idx,
                        Some(pw),
                        cumulative_decompressed,
                        cancel,
                    ) {
                        Ok(bytes) => {
                            matched_bytes = Some(bytes);
                            break;
                        }
                        Err(
                            err @ (ArchiveError::PasswordRequired | ArchiveError::WrongPassword),
                        ) => {
                            last_auth_err = Some(err);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            let Some(block_bytes) = matched_bytes else {
                return Err(last_auth_err.unwrap_or(ArchiveError::WrongPassword));
            };
            cumulative_decompressed = cumulative_decompressed.saturating_add(block_bytes);
            ok_count = ok_count.saturating_add(file_count);
        }

        Ok((ok_count, skipped_encrypted))
    }

    fn wipe(&mut self) {
        self.source.wipe();
        if let Some(ref mut pw) = self.password_utf8 {
            pw.zeroize();
        }
        self.password_utf8 = None;
        for e in &mut self.entries {
            e.info.path.zeroize();
        }
        self.entries.clear();
        for f in &mut self.archive.files {
            f.name.zeroize();
        }
        self.archive.files.clear();
    }
}

fn make_sevenz_password(password_utf8: Option<&[u8]>) -> Result<SevenZPassword, ArchiveError> {
    match password_utf8 {
        None => Ok(SevenZPassword::empty()),
        Some(bytes) => {
            let s = core::str::from_utf8(bytes)
                .map_err(|_| ArchiveError::Crypto(CryptoError::InvalidPasswordUtf8))?;
            Ok(SevenZPassword::new(s))
        }
    }
}

fn is_sevenz_symlink(entry: &sevenz_rust2::ArchiveEntry) -> bool {
    if !entry.has_windows_attributes {
        return false;
    }
    let attrs = entry.windows_attributes();
    let win_reparse = (attrs & WINDOWS_ATTR_REPARSE_POINT) != 0;
    let unix_mode = (attrs >> 16) & UNIX_FILE_TYPE_MASK;
    // Reject symlinks AND Unix FIFO/char/block/socket device nodes (`CR-003` / `EXT-FINAL-25`).
    let is_unix_special = matches!(
        unix_mode,
        0o010_000 | 0o020_000 | 0o060_000 | UNIX_SYMLINK_MODE | 0o140_000
    );
    win_reparse || is_unix_special
}

fn estimate_sevenz_block_pack_size(archive: &sevenz_rust2::Archive, file_idx: usize) -> u64 {
    let Some(block_idx) = archive
        .stream_map
        .file_block_index
        .get(file_idx)
        .copied()
        .flatten()
    else {
        return 1;
    };
    let Some(&first_pack) = archive
        .stream_map
        .block_first_pack_stream_index()
        .get(block_idx)
    else {
        return 1;
    };
    let next_pack = archive
        .stream_map
        .block_first_pack_stream_index()
        .get(block_idx + 1)
        .copied()
        .unwrap_or_else(|| archive.pack_sizes().len());
    archive
        .pack_sizes()
        .get(first_pack..next_pack)
        .map_or(1, |slice| slice.iter().copied().sum::<u64>())
}

fn nt_time_to_unix_secs(nt_ticks: u64) -> Option<i64> {
    if nt_ticks == 0 {
        return None;
    }
    let secs = i64::try_from(nt_ticks / 10_000_000).ok()?;
    let unix = secs.checked_sub(NT_EPOCH_TO_UNIX_SECS)?;
    if unix >= 0 {
        Some(unix)
    } else {
        None
    }
}

fn map_sevenz_error(err: sevenz_rust2::Error, had_password: bool) -> ArchiveError {
    match err {
        sevenz_rust2::Error::PasswordRequired | sevenz_rust2::Error::MaybeBadPassword(_) => {
            if had_password {
                ArchiveError::WrongPassword
            } else {
                ArchiveError::PasswordRequired
            }
        }
        sevenz_rust2::Error::EntryLimitExceeded { max, actual } => ArchiveError::TooManyEntries {
            count: actual,
            limit: max,
        },
        sevenz_rust2::Error::TotalSizeLimitExceeded { max, actual } => {
            ArchiveError::TotalSizeExceeded {
                total: actual,
                limit: max,
            }
        }
        sevenz_rust2::Error::MaxMemLimited { max_kb, actaul_kb } => {
            ArchiveError::TotalSizeExceeded {
                total: (actaul_kb as u64).saturating_mul(1024),
                limit: (max_kb as u64).saturating_mul(1024),
            }
        }
        sevenz_rust2::Error::UnsupportedCompressionMethod(m) => {
            ArchiveError::UnsupportedMethod { reason: m }
        }
        sevenz_rust2::Error::Unsupported(s) => ArchiveError::UnsupportedMethod {
            reason: s.into_owned(),
        },
        sevenz_rust2::Error::Io(io_err, _) => ArchiveError::Io(io_err.to_string()),
        sevenz_rust2::Error::ChecksumVerificationFailed if had_password => {
            ArchiveError::WrongPassword
        }
        other => {
            let msg = other.to_string();
            if msg.to_ascii_lowercase().contains("(os error ") {
                ArchiveError::Io(msg)
            } else {
                ArchiveError::CorruptedArchive { reason: msg }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Unified UniversalArchive & Bounded NestedArchiveStack (depth <= 3)
// ---------------------------------------------------------------------------

enum ArchiveBackend {
    Zip(StreamingZipArchive<SecureSeekSource>),
    SevenZ(Box<SevenZArchive>),
    Tar(TarArchive),
}

/// Summary returned by [`UniversalArchive::verify_integrity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveIntegrityReport {
    pub format: ArchiveFormat,
    pub verified_entries: usize,
    pub skipped_encrypted_entries: usize,
}

/// Unified zero-trace streaming archive handle covering `ZIP`/`ZIP64`, `.7z`, `.tar`, `.tar.gz`,
/// `.tar.bz2`, `.tar.xz`, and `.tar.zst` with `ArchiveTree` & shared [`ArchiveRamBudget`].
pub struct UniversalArchive {
    format: ArchiveFormat,
    open_mode: ArchiveOpenMode,
    limits: ArchiveLimits,
    backend: ArchiveBackend,
    entries: Vec<ArchiveEntryInfo>,
    tree: ArchiveTree,
    ram_budget: Arc<ArchiveRamBudget>,
    frame_lease: Option<RamBudgetLease>,
}

impl Drop for UniversalArchive {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl UniversalArchive {
    /// Opens any supported archive (`ZIP`/`ZIP64`, `.7z`, `.tar.*`) from a [`SecureSeekSource`],
    /// rejecting `.rar` honestly (`ArchiveError::RarUnsupported`) and enforcing all `CR-003` limits.
    ///
    /// # Errors
    /// Returns [`ArchiveError`] on `.rar`, missing/wrong password, `CR-003` violation, or corruption.
    pub fn open(
        source: SecureSeekSource,
        name_hint: &str,
        password_utf8: Option<&[u8]>,
        open_mode: ArchiveOpenMode,
        limits: ArchiveLimits,
        ram_budget: Arc<ArchiveRamBudget>,
        frame_lease: Option<RamBudgetLease>,
    ) -> Result<Self, ArchiveError> {
        let mut archive = Self::open_cancellable(
            source,
            name_hint,
            password_utf8,
            open_mode,
            limits,
            ram_budget,
            None,
        )?;
        archive.set_frame_lease(frame_lease);
        Ok(archive)
    }

    /// Cancellable variant of [`Self::open`] propagating `cancel` into sequential TAR stream
    /// decompression and indexing (`KB-11-11`).
    ///
    /// # Errors
    /// Returns [`ArchiveError`] on `.rar`, cancellation, missing/wrong password, `CR-003` violation,
    /// or corruption.
    pub fn open_cancellable(
        mut source: SecureSeekSource,
        name_hint: &str,
        password_utf8: Option<&[u8]>,
        open_mode: ArchiveOpenMode,
        limits: ArchiveLimits,
        ram_budget: Arc<ArchiveRamBudget>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, ArchiveError> {
        let frame_lease: Option<RamBudgetLease> = None;
        check_archive_cancel(cancel)?;
        source
            .seek(SeekFrom::Start(0))
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        let mut sniff = Zeroizing::new([0u8; 512]);
        let got = read_full_or_eof(&mut source, sniff.as_mut_slice())
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        let head = sniff.get(..got).unwrap_or(&[]);
        let format = detect_archive_format(name_hint, head).ok_or_else(|| {
            ArchiveError::UnsupportedMethod {
                reason: String::from("unknown or unsupported archive format"),
            }
        })?;
        sniff.zeroize();

        if format == ArchiveFormat::RarUnsupported {
            return Err(ArchiveError::RarUnsupported);
        }

        source
            .seek(SeekFrom::Start(0))
            .map_err(|e| ArchiveError::Io(e.to_string()))?;

        let (backend, entries) = match format {
            ArchiveFormat::Zip => {
                let zip = StreamingZipArchive::open(source, limits.to_streaming_zip_limits())?;
                let entries: Vec<ArchiveEntryInfo> = zip
                    .entries()
                    .iter()
                    .enumerate()
                    .map(|(idx, e)| {
                        let trimmed = e.name.as_str().trim_end_matches('/');
                        let hint = if e.is_dir {
                            ContentKind::BinaryUnknown
                        } else {
                            detect_content_kind(Path::new(trimmed), &[])
                        };
                        let encryption = if e.encryption.is_weak_legacy() {
                            ArchiveEntryEncryption::WeakLegacy
                        } else if e.encryption.is_encrypted() {
                            ArchiveEntryEncryption::Strong
                        } else {
                            ArchiveEntryEncryption::None
                        };
                        ArchiveEntryInfo {
                            index: idx,
                            path: Zeroizing::new(e.name.as_str().to_owned()),
                            is_dir: e.is_dir,
                            uncompressed_size: e.uncompressed_size,
                            compressed_size: e.compressed_size,
                            modified_unix_secs: e.modified_unix_secs,
                            encryption,
                            direct_streamable: e.is_direct_streamable_store(),
                            content_kind_hint: hint,
                        }
                    })
                    .collect();
                (ArchiveBackend::Zip(zip), entries)
            }
            ArchiveFormat::SevenZ => {
                let sz = SevenZArchive::open(source, password_utf8, limits, cancel)?;
                let entries = sz.entries();
                (ArchiveBackend::SevenZ(Box::new(sz)), entries)
            }
            ArchiveFormat::Tar
            | ArchiveFormat::TarGz
            | ArchiveFormat::TarBz2
            | ArchiveFormat::TarXz
            | ArchiveFormat::TarZst => {
                let tar = TarArchive::open(format, source, limits, cancel)?;
                let entries = tar.entries();
                (ArchiveBackend::Tar(tar), entries)
            }
            ArchiveFormat::RarUnsupported => return Err(ArchiveError::RarUnsupported),
        };

        let tree = ArchiveTree::build(&entries);
        Ok(Self {
            format,
            open_mode,
            limits,
            backend,
            entries,
            tree,
            ram_budget,
            frame_lease,
        })
    }

    /// Returns the detected archive format.
    #[must_use]
    pub const fn format(&self) -> ArchiveFormat {
        self.format
    }

    /// Returns the outer security envelope (`EncryptedOuter` or `PlainOptIn`).
    #[must_use]
    pub const fn open_mode(&self) -> ArchiveOpenMode {
        self.open_mode
    }

    /// Returns `true` when the underlying ZIP archive uses ZIP64 structures.
    #[must_use]
    pub const fn is_zip64(&self) -> bool {
        match &self.backend {
            ArchiveBackend::Zip(z) => z.is_zip64(),
            ArchiveBackend::SevenZ(_) | ArchiveBackend::Tar(_) => false,
        }
    }

    /// Returns all validated archive entries.
    #[must_use]
    pub fn entries(&self) -> &[ArchiveEntryInfo] {
        &self.entries
    }

    /// Returns the navigable hierarchical [`ArchiveTree`].
    #[must_use]
    pub const fn tree(&self) -> &ArchiveTree {
        &self.tree
    }

    /// Returns the shared cumulative [`ArchiveRamBudget`].
    #[must_use]
    pub const fn ram_budget(&self) -> &Arc<ArchiveRamBudget> {
        &self.ram_budget
    }

    /// Updates the explicit opt-in flag for weak legacy PKWARE `ZipCrypto` entries (`CRT-14`).
    pub const fn set_allow_weak_zipcrypto(&mut self, allow: bool) {
        self.limits.allow_weak_zipcrypto = allow;
        if let ArchiveBackend::Zip(ref mut z) = self.backend {
            z.set_allow_weak_zipcrypto(allow);
        }
    }

    /// Returns `true` if any non-directory entry uses weak legacy PKWARE `ZipCrypto` (`CRT2-M2`).
    #[must_use]
    pub fn has_weak_zipcrypto_entries(&self) -> bool {
        self.entries
            .iter()
            .any(|e| !e.is_dir && e.encryption.is_weak_legacy())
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
            .position(|e| !e.is_dir && e.path.as_str().trim_end_matches('/') == trimmed)
        {
            return Some(idx);
        }
        let target_key = ZeroizedPathKey::from_ntfs_path(trimmed);
        self.entries.iter().position(|e| {
            !e.is_dir
                && ZeroizedPathKey::from_ntfs_path(e.path.as_str().trim_end_matches('/'))
                    == target_key
        })
    }

    /// Returns `true` if creating a new file at `target` would collide under NTFS `$UpCase`
    /// semantics with any existing file, directory, or ancestor/descendant prefix (`CRT8-M3`).
    #[must_use]
    pub fn has_file_path_collision(&self, target: &str) -> bool {
        let mut normalized = Zeroizing::new(String::with_capacity(target.len()));
        for ch in target.chars() {
            normalized.push(if ch == '\\' { '/' } else { ch });
        }
        let trimmed = normalized.trim_matches('/');
        if trimmed.is_empty() {
            return true;
        }
        let target_key = ZeroizedPathKey::from_ntfs_path(trimmed);
        let target_prefix = target_key.with_trailing_slash();
        self.entries.iter().any(|e| {
            let entry_key = ZeroizedPathKey::from_ntfs_path(e.path.as_str().trim_end_matches('/'));
            if entry_key == target_key || entry_key.starts_with_key(&target_prefix) {
                return true;
            }
            if !e.is_dir {
                let entry_prefix = entry_key.with_trailing_slash();
                if target_key.starts_with_key(&entry_prefix) {
                    return true;
                }
            }
            false
        })
    }

    /// Extracts entry `index` strictly into `VirtualLock`-backed [`LockedBytes`] (`0` disk bytes),
    /// enforcing the shared cumulative [`ArchiveRamBudget`] and returning an optional weak-cipher
    /// Russian warning banner (for legacy `ZipCrypto`).
    ///
    /// # Errors
    /// Returns [`ArchiveError`] on password/budget/corruption/`CR-003` errors.
    pub fn extract_entry_locked(
        &mut self,
        index: usize,
        entry_password_utf8: Option<&[u8]>,
    ) -> Result<(LockedBytes, Option<&'static str>), ArchiveError> {
        self.extract_entry_locked_cancellable(index, entry_password_utf8, None)
    }

    /// Cancellable variant of [`Self::extract_entry_locked`] threading `cancel` into ZIP, `.7z`,
    /// and TAR decompression/read loops (`EXT-FINAL-07`).
    ///
    /// # Errors
    /// Returns [`ArchiveError::Crypto(CryptoError::Cancelled)`] on cancellation or [`ArchiveError`]
    /// on password/budget/corruption/`CR-003` errors.
    pub fn extract_entry_locked_cancellable(
        &mut self,
        index: usize,
        entry_password_utf8: Option<&[u8]>,
        cancel: Option<&AtomicBool>,
    ) -> Result<(LockedBytes, Option<&'static str>), ArchiveError> {
        check_archive_cancel(cancel)?;
        let entry = self
            .entries
            .get(index)
            .ok_or_else(|| ArchiveError::EntryNotFound {
                name: format!("#{index}"),
            })?;
        let weak_banner = if entry.encryption.is_weak_legacy() {
            // CRT-14: Fail closed on weak legacy ZipCrypto unless caller explicitly opted in.
            if !self.limits.allow_weak_zipcrypto {
                return Err(ArchiveError::Zip(ZipError::WeakZipCryptoOptInRequired {
                    name: entry.path.as_str().to_owned(),
                }));
            }
            Some(WEAK_ZIPCRYPTO_BANNER_RU)
        } else {
            None
        };
        let _lease = self.ram_budget.try_reserve(entry.uncompressed_size)?;

        let bytes = match &mut self.backend {
            ArchiveBackend::Zip(z) => {
                z.read_entry_bytes_cancellable(index, entry_password_utf8, cancel)?
            }
            ArchiveBackend::SevenZ(sz) => {
                sz.read_entry_bytes(index, entry_password_utf8, cancel)?
            }
            ArchiveBackend::Tar(tar) => tar.read_entry_bytes(index, cancel)?,
        };
        Ok((bytes, weak_banner))
    }

    /// Opens a zero-copy direct streaming [`SecureSubRangeReader<SecureSeekSource>`] for an
    /// uncompressed (`Store`) entry inside a seekable `ZIP`/`ZIP64` or plain `.tar` archive.
    ///
    /// # Errors
    /// Returns [`ArchiveError`] if the entry is compressed, encrypted, or not seekable.
    pub fn open_store_subrange(
        &mut self,
        index: usize,
    ) -> Result<SecureSubRangeReader<SecureSeekSource>, ArchiveError> {
        match &mut self.backend {
            ArchiveBackend::Zip(z) => Ok(z.open_store_subrange(index)?),
            ArchiveBackend::Tar(tar) => tar.open_store_subrange(index),
            ArchiveBackend::SevenZ(_) => Err(ArchiveError::UnsupportedMethod {
                reason: String::from(".7z solid blocks require bounded in-RAM extraction"),
            }),
        }
    }

    /// Extracts a single user-confirmed entry atomically to `dest_path` via [`AtomicTempFile`]
    /// (`FILE_DISPOSITION_INFO` + `flush` + `sync_all` + `MoveFileExW`), enforcing `CR-003`
    /// symlink/ancestor/overwrite checks and authenticating BEFORE creating any parent directories
    /// or temp files on disk (`KB-07-04`).
    ///
    /// # Errors
    /// Returns [`ArchiveError`] if destination exists (`!overwrite`), symlink/ancestor rejected,
    /// password/MAC/CRC check fails, or extraction fails.
    pub fn extract_entry_to_disk_atomic(
        &mut self,
        index: usize,
        entry_password_utf8: Option<&[u8]>,
        dest_path: &Path,
        overwrite: bool,
    ) -> Result<u64, ArchiveError> {
        self.extract_entry_to_disk_atomic_cancellable(
            index,
            entry_password_utf8,
            dest_path,
            overwrite,
            None,
        )
        .map(|(written, _)| written)
    }

    /// Cancellable variant of [`Self::extract_entry_to_disk_atomic`] (`EXT-R5-03`, `CRT2-M2`).
    ///
    /// Checks `cancel` upfront, after authenticated RAM decryption/decompression, between `64 KiB`
    /// disk write chunks, and before atomic `MoveFileExW` commit — dropping and deleting `.tmp`
    /// atomically on cancellation. Returns `(written_bytes, optional_weak_zipcrypto_banner)`.
    ///
    /// # Errors
    /// Returns [`ArchiveError::Crypto(CryptoError::Cancelled)`] on cooperative cancellation, or
    /// any [`ArchiveError`] from validation/decryption/decompression/I/O.
    pub fn extract_entry_to_disk_atomic_cancellable(
        &mut self,
        index: usize,
        entry_password_utf8: Option<&[u8]>,
        dest_path: &Path,
        overwrite: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<(u64, Option<&'static str>), ArchiveError> {
        check_archive_cancel(cancel)?;
        crate::engine::validate_file_output_path(dest_path)?;
        validate_dest_ancestors_no_symlinks(dest_path)?;
        validate_extract_dest_leaf(dest_path, overwrite)?;

        let (is_dir, is_encrypted, uncomp_size) = {
            let entry = self
                .entries
                .get(index)
                .ok_or_else(|| ArchiveError::EntryNotFound {
                    name: format!("#{index}"),
                })?;
            (
                entry.is_dir,
                entry.encryption.is_encrypted(),
                entry.uncompressed_size,
            )
        };
        if is_dir {
            return Err(ArchiveError::UnsupportedMethod {
                reason: String::from("cannot extract a directory entry as a single file"),
            });
        }

        let stream_large_unenc_zip = matches!(self.backend, ArchiveBackend::Zip(_))
            && !is_encrypted
            && uncomp_size > PREVERIFY_EXTRACT_RAM_THRESHOLD_BYTES;

        if !stream_large_unenc_zip {
            check_archive_cancel(cancel)?;
            // Authenticate, decrypt, decompress, and verify CRC/MAC/CR-003 strictly in locked RAM
            // BEFORE creating any parent directories or temp files on disk (`KB-07-04`).
            let (mut locked, weak_banner) =
                self.extract_entry_locked_cancellable(index, entry_password_utf8, cancel)?;
            if check_archive_cancel(cancel).is_err() {
                locked.zeroize_in_place();
                return Err(ArchiveError::Crypto(CryptoError::Cancelled));
            }
            let mut temp = AtomicTempFile::create_for_destination(dest_path)
                .map_err(|e| ArchiveError::Io(e.to_string()))?;
            let write_res = write_chunks_cancellable(&mut temp, locked.as_bytes(), cancel);
            let written = locked.len() as u64;
            locked.zeroize_in_place();
            write_res?;
            check_archive_cancel(cancel)?;
            temp.commit(dest_path, overwrite)
                .map_err(|e| ArchiveError::Io(e.to_string()))?;
            return Ok((written, weak_banner));
        }

        // Large (> 16 MiB) unencrypted ZIP entry: validate LFH + range before creating any dirs,
        // stream in O(64 KiB) RAM, and roll back any newly-created empty parent dirs on failure.
        check_archive_cancel(cancel)?;
        if let ArchiveBackend::Zip(z) = &mut self.backend {
            let _ = z.locate_entry_data_range(index)?;
        }
        let missing_parents = collect_missing_parent_dirs(dest_path);
        let stream_res =
            self.stream_unenc_zip_to_disk_atomic_cancellable(index, dest_path, overwrite, cancel);
        if stream_res.is_err() {
            cleanup_empty_dirs(&missing_parents);
        }
        stream_res.map(|written| (written, None))
    }

    fn stream_unenc_zip_to_disk_atomic_cancellable(
        &mut self,
        index: usize,
        dest_path: &Path,
        overwrite: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<u64, ArchiveError> {
        check_archive_cancel(cancel)?;
        let mut temp = AtomicTempFile::create_for_destination(dest_path)
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        let written = if let ArchiveBackend::Zip(z) = &mut self.backend {
            let buf_writer = ZeroizingBufWriter::with_capacity(
                64 * 1024,
                temp.file_mut()
                    .map_err(|e| ArchiveError::Io(e.to_string()))?,
            );
            let mut writer = CancellableWriter {
                inner: buf_writer,
                cancel,
            };
            let stream_res = z.stream_entry_to_writer_cancellable(index, None, &mut writer, cancel);
            if check_archive_cancel(cancel).is_err() {
                return Err(ArchiveError::Crypto(CryptoError::Cancelled));
            }
            let n = match stream_res {
                Ok(n) => n,
                Err(ZipError::Cancelled) => {
                    return Err(ArchiveError::Crypto(CryptoError::Cancelled));
                }
                Err(err) => return Err(ArchiveError::Zip(err)),
            };
            writer.flush().map_err(|e| {
                if check_archive_cancel(cancel).is_err() {
                    ArchiveError::Crypto(CryptoError::Cancelled)
                } else {
                    ArchiveError::Io(e.to_string())
                }
            })?;
            let _ = writer
                .inner
                .into_inner()
                .map_err(|e| ArchiveError::Io(e.to_string()))?;
            n
        } else {
            0
        };
        check_archive_cancel(cancel)?;
        temp.commit(dest_path, overwrite)
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        Ok(written)
    }

    /// Verifies archive integrity (`CRC-32` / `WinZip` AES HMAC / codec checksums) with `0` bytes
    /// written to disk (`KB-07-02`).
    ///
    /// # Errors
    /// Returns [`ArchiveError`] on first corrupted, unauthenticated, or bomb-violating entry.
    pub fn verify_integrity(
        &mut self,
        password_utf8: Option<&[u8]>,
    ) -> Result<ArchiveIntegrityReport, ArchiveError> {
        match password_utf8 {
            Some(pw) => self.verify_integrity_with_passwords(&[pw], None),
            None => self.verify_integrity_with_passwords(&[], None),
        }
    }

    /// Verifies archive integrity across all entries using candidate `passwords` with `0` bytes
    /// written to disk and cooperative `cancel` polling (`KB-07-02`, `EXT-02`).
    ///
    /// # Errors
    /// Returns [`ArchiveError`] on first corrupted, unauthenticated, cancelled, or bomb-violating entry.
    pub fn verify_integrity_with_passwords(
        &mut self,
        passwords: &[&[u8]],
        cancel: Option<&AtomicBool>,
    ) -> Result<ArchiveIntegrityReport, ArchiveError> {
        check_archive_cancel(cancel)?;
        let (verified_entries, skipped_encrypted_entries) = match &mut self.backend {
            ArchiveBackend::Zip(z) => {
                match z.verify_all_entries_with_passwords_cancellable(passwords, cancel) {
                    Ok(pair) => pair,
                    Err(ZipError::Cancelled) => {
                        return Err(ArchiveError::Crypto(CryptoError::Cancelled));
                    }
                    Err(err) => return Err(ArchiveError::Zip(err)),
                }
            }
            ArchiveBackend::SevenZ(sz) => sz.verify_integrity_with_passwords(passwords, cancel)?,
            ArchiveBackend::Tar(tar) => (tar.verify_integrity(cancel)?, 0),
        };
        Ok(ArchiveIntegrityReport {
            format: self.format,
            verified_entries,
            skipped_encrypted_entries,
        })
    }

    /// Attaches an RAII RAM quota lease to this opened archive frame.
    pub(crate) fn set_frame_lease(&mut self, lease: Option<RamBudgetLease>) {
        self.frame_lease = lease;
    }

    /// Deterministically zeroes all archive entries, tree names, passwords, and underlying buffers.
    pub fn wipe(&mut self) {
        self.tree.clear_and_zeroize();
        for e in &mut self.entries {
            e.path.zeroize();
        }
        self.entries.clear();
        match &mut self.backend {
            ArchiveBackend::Zip(z) => z.wipe(),
            ArchiveBackend::SevenZ(sz) => sz.wipe(),
            ArchiveBackend::Tar(tar) => tar.wipe(),
        }
        self.frame_lease = None;
    }
}

fn check_archive_cancel(cancel: Option<&AtomicBool>) -> Result<(), ArchiveError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(ArchiveError::Crypto(CryptoError::Cancelled));
    }
    Ok(())
}

fn write_chunks_cancellable<W: Write>(
    writer: &mut W,
    data: &[u8],
    cancel: Option<&AtomicBool>,
) -> Result<(), ArchiveError> {
    const CHUNK: usize = 64 * 1024;
    for chunk in data.chunks(CHUNK) {
        check_archive_cancel(cancel)?;
        writer
            .write_all(chunk)
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
    }
    Ok(())
}

struct CancellableWriter<'a, W> {
    inner: W,
    cancel: Option<&'a AtomicBool>,
}

impl<W: Write> Write for CancellableWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Err(io::Error::other("cancelled"));
        }
        self.inner.flush()
    }
}

fn validate_extract_dest_leaf(dest_path: &Path, overwrite: bool) -> Result<(), ArchiveError> {
    match std::fs::symlink_metadata(dest_path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                return Err(ArchiveError::Crypto(CryptoError::SymlinkRejected {
                    path: dest_path.display().to_string(),
                }));
            }
            if meta.is_dir() {
                return Err(ArchiveError::Crypto(CryptoError::InvalidDestinationType {
                    message: String::from("destination path is a directory"),
                }));
            }
            if !overwrite {
                return Err(ArchiveError::Crypto(CryptoError::DestinationExists {
                    path: dest_path.display().to_string(),
                }));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ArchiveError::Io(e.to_string())),
    }
}

fn collect_missing_parent_dirs(dest_path: &Path) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    let mut cur = dest_path.parent();
    while let Some(p) = cur {
        if p.as_os_str().is_empty() || p.exists() {
            break;
        }
        missing.push(p.to_path_buf());
        cur = p.parent();
    }
    missing
}

fn cleanup_empty_dirs(dirs_deepest_first: &[PathBuf]) {
    for dir in dirs_deepest_first {
        let _ = std::fs::remove_dir(dir);
    }
}

/// Single navigation frame in a [`NestedArchiveStack`].
pub struct NestedArchiveFrame {
    /// Display segment for Explorer breadcrumbs (kept in `Zeroizing<String>`).
    pub label: Zeroizing<String>,
    /// Current virtual folder inside this archive (`""` = archive root).
    pub current_dir: Zeroizing<String>,
    pub archive: UniversalArchive,
}

impl Drop for NestedArchiveFrame {
    fn drop(&mut self) {
        self.label.zeroize();
        self.current_dir.zeroize();
        self.archive.wipe();
    }
}

/// Credentials supplied to [`NestedArchiveStack::push_nested_with_credentials`] and
/// [`NestedArchiveStack::push_unwrapped_archive`] for transparent nested encrypted container
/// unwrapping (`BLK-08C`).
pub struct NestedContainerCredentials<'a> {
    /// Ordered candidate passwords / `.age` `AGE-SECRET-KEY-1...` identities to try.
    pub passwords: &'a [&'a [u8]],
    /// Optional unlocked `SendOtherSocials` PQ vault for nested `.ssp` (`SSP1 v1`/`v2`) entries.
    pub pq_vault: Option<&'a PqVault>,
    /// Optional cancellation flag.
    pub cancel: Option<&'a AtomicBool>,
    /// Explicit opt-in to unwrap unauthenticated legacy `TFS1`/`SosTfs1` nested containers (`CRT-03`).
    pub allow_legacy_tfs1: bool,
}

/// Outcome returned when [`NestedArchiveStack::push_nested_with_credentials`] pushes a child
/// archive onto the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedPushResult {
    /// Encrypted container layer unwrapped before opening the inner archive (`None` for plain nested archives).
    pub unwrapped_container: Option<ContainerKind>,
    /// `true` when zero-copy [`SecureTfsStreamReader`] / [`SecureSubRangeReader`] streaming was used.
    pub zero_copy_streamed: bool,
}

/// Bounded nested-archive navigation stack (`depth <= MAX_ARCHIVE_NESTING_DEPTH = 3`) sharing a
/// single cumulative [`ArchiveRamBudget`] and wiping child RAM completely on `pop()`.
pub struct NestedArchiveStack {
    frames: Vec<NestedArchiveFrame>,
    ram_budget: Arc<ArchiveRamBudget>,
    max_depth: usize,
}

impl Drop for NestedArchiveStack {
    fn drop(&mut self) {
        self.wipe_all();
    }
}

impl NestedArchiveStack {
    /// Creates a new stack rooted at `root_archive` (`depth = 0`).
    #[must_use]
    pub fn new(root_label: &str, root_archive: UniversalArchive) -> Self {
        let ram_budget = Arc::clone(root_archive.ram_budget());
        let max_depth = root_archive.limits.max_nesting_depth;
        Self {
            frames: vec![NestedArchiveFrame {
                label: Zeroizing::new(root_label.to_owned()),
                current_dir: Zeroizing::new(String::new()),
                archive: root_archive,
            }],
            ram_budget,
            max_depth,
        }
    }

    /// Current nesting depth (`0` = root archive, `1..=3` = nested child archives).
    #[must_use]
    pub const fn nesting_depth(&self) -> usize {
        self.frames.len().saturating_sub(1)
    }

    /// Shared cumulative RAM budget across all open frames.
    #[must_use]
    pub const fn ram_budget(&self) -> &Arc<ArchiveRamBudget> {
        &self.ram_budget
    }

    /// Returns a shared reference to all open frames (for breadcrumb rendering).
    #[must_use]
    pub fn frames(&self) -> &[NestedArchiveFrame] {
        &self.frames
    }

    /// Returns a reference to the active (innermost) frame.
    #[must_use]
    pub fn current(&self) -> Option<&NestedArchiveFrame> {
        self.frames.last()
    }

    /// Returns a mutable reference to the active (innermost) frame.
    pub fn current_mut(&mut self) -> Option<&mut NestedArchiveFrame> {
        self.frames.last_mut()
    }

    /// Updates the explicit opt-in flag for weak legacy PKWARE `ZipCrypto` entries across all
    /// open frames in the stack (`CRT-14`).
    pub fn set_allow_weak_zipcrypto(&mut self, allow: bool) {
        for frame in &mut self.frames {
            frame.archive.set_allow_weak_zipcrypto(allow);
        }
    }

    /// Drills into a nested archive entry inside the current archive, enforcing `depth <= 3` and
    /// reserving RAM from the shared cumulative [`ArchiveRamBudget`].
    ///
    /// Uses zero-copy [`SecureSubRangeReader`] automatically when the child is a Store entry inside
    /// a seekable ZIP/TAR!
    ///
    /// # Errors
    /// Returns [`ArchiveError::NestingDepthExceeded`], [`ArchiveError::RamBudgetExceeded`],
    /// [`ArchiveError::RarUnsupported`], or child open/password errors.
    pub fn push_nested(
        &mut self,
        entry_index: usize,
        entry_password_utf8: Option<&[u8]>,
        inner_archive_password_utf8: Option<&[u8]>,
    ) -> Result<(), ArchiveError> {
        if self.nesting_depth() >= self.max_depth {
            return Err(ArchiveError::NestingDepthExceeded {
                max_depth: self.max_depth,
            });
        }

        let (entry_path, entry_size, direct_streamable, open_mode, limits) = {
            let cur = self
                .frames
                .last()
                .ok_or_else(|| ArchiveError::CorruptedArchive {
                    reason: String::from("empty archive stack"),
                })?;
            let entry = cur.archive.entries().get(entry_index).ok_or_else(|| {
                ArchiveError::EntryNotFound {
                    name: format!("#{entry_index}"),
                }
            })?;
            (
                Zeroizing::new(entry.path.as_str().to_owned()),
                entry.uncompressed_size,
                entry.direct_streamable,
                cur.archive.open_mode(),
                cur.archive.limits,
            )
        };

        let (child_source, frame_lease) = if direct_streamable {
            let cur = self
                .frames
                .last_mut()
                .ok_or_else(|| ArchiveError::CorruptedArchive {
                    reason: String::from("empty archive stack"),
                })?;
            let sub = cur.archive.open_store_subrange(entry_index)?;
            (SecureSeekSource::SubRange(Box::new(sub)), None)
        } else {
            let lease = self.ram_budget.try_reserve(entry_size)?;
            let cur = self
                .frames
                .last_mut()
                .ok_or_else(|| ArchiveError::CorruptedArchive {
                    reason: String::from("empty archive stack"),
                })?;
            let locked = match &mut cur.archive.backend {
                ArchiveBackend::Zip(z) => z.read_entry_bytes(entry_index, entry_password_utf8)?,
                ArchiveBackend::SevenZ(sz) => {
                    sz.read_entry_bytes(entry_index, entry_password_utf8, None)?
                }
                ArchiveBackend::Tar(tar) => tar.read_entry_bytes(entry_index, None)?,
            };
            (SecureSeekSource::from_locked_bytes(locked), Some(lease))
        };

        let label = entry_path
            .rsplit('/')
            .next()
            .unwrap_or(entry_path.as_str())
            .to_owned();
        let child_archive = UniversalArchive::open(
            child_source,
            entry_path.as_str(),
            inner_archive_password_utf8,
            open_mode,
            limits,
            Arc::clone(&self.ram_budget),
            frame_lease,
        )?;
        self.frames.push(NestedArchiveFrame {
            label: Zeroizing::new(label),
            current_dir: Zeroizing::new(String::new()),
            archive: child_archive,
        });
        Ok(())
    }

    /// Drills into a nested archive entry — transparently unwrapping nested encrypted containers
    /// (`TFS2`, `PcCryptor` `TFS1`, `SendOtherSocials` `TFS1`, `SSP1 v1/v2`, `.age`, whether named
    /// or extensionless magic-detected) strictly in `VirtualLock` RAM (`0` disk bytes, `depth <= 3`,
    /// shared `CR-003` [`ArchiveRamBudget`], `TFS2` `HMAC-SHA256` verified BEFORE inner parse).
    ///
    /// Automatically uses zero-copy [`SecureTfsStreamReader`] over [`SecureSubRangeReader`] when
    /// the nested `TFS2`/`TFS1` container is stored uncompressed (`Store`) inside a seekable ZIP/TAR!
    ///
    /// # Errors
    /// Returns [`ArchiveError::NestingDepthExceeded`], [`ArchiveError::RamBudgetExceeded`],
    /// [`ArchiveError::PasswordRequired`], [`ArchiveError::WrongPassword`],
    /// [`ArchiveError::RarUnsupported`], [`ArchiveError::Crypto`], or corruption errors.
    pub fn push_nested_with_credentials(
        &mut self,
        entry_index: usize,
        creds: &NestedContainerCredentials<'_>,
    ) -> Result<NestedPushResult, ArchiveError> {
        if self.nesting_depth() >= self.max_depth {
            return Err(ArchiveError::NestingDepthExceeded {
                max_depth: self.max_depth,
            });
        }

        let meta = self.inspect_nested_entry_meta(entry_index)?;
        let (child_archive, result) = if meta.direct_streamable {
            self.open_nested_from_store_subrange(entry_index, &meta, creds)?
        } else {
            self.open_nested_from_extracted_entry(entry_index, &meta, creds)?
        };

        let label = meta
            .entry_path
            .rsplit('/')
            .next()
            .unwrap_or(meta.entry_path.as_str())
            .to_owned();
        self.frames.push(NestedArchiveFrame {
            label: Zeroizing::new(label),
            current_dir: Zeroizing::new(String::new()),
            archive: child_archive,
        });
        Ok(result)
    }

    /// Pushes an already-unwrapped in-RAM archive payload (e.g., from an opaque `.ssp` or
    /// extensionless encrypted blob whose decrypted magic bytes identify a `.zip`/`.7z`/`.tar.*`
    /// archive) onto this stack while enforcing `depth <= 3` and reserving shared `CR-003` RAM.
    ///
    /// # Errors
    /// Returns [`ArchiveError::NestingDepthExceeded`], [`ArchiveError::RamBudgetExceeded`],
    /// [`ArchiveError::RarUnsupported`], [`ArchiveError::PasswordRequired`], or format errors.
    pub fn push_unwrapped_archive(
        &mut self,
        label: &str,
        name_hint: &str,
        mut unwrapped_locked: LockedBytes,
        container_kind: Option<ContainerKind>,
        creds: &NestedContainerCredentials<'_>,
    ) -> Result<(), ArchiveError> {
        if self.nesting_depth() >= self.max_depth {
            unwrapped_locked.zeroize_in_place();
            return Err(ArchiveError::NestingDepthExceeded {
                max_depth: self.max_depth,
            });
        }
        let (parent_open_mode, mut limits) = {
            let cur = self
                .frames
                .last()
                .ok_or_else(|| ArchiveError::CorruptedArchive {
                    reason: String::from("empty archive stack"),
                })?;
            (cur.archive.open_mode(), cur.archive.limits)
        };
        let unwrapped_len = unwrapped_locked.len() as u64;
        let lease = match self.ram_budget.try_reserve(unwrapped_len) {
            Ok(l) => l,
            Err(err) => {
                unwrapped_locked.zeroize_in_place();
                return Err(err);
            }
        };

        let open_mode = container_kind.map_or(parent_open_mode, ArchiveOpenMode::EncryptedOuter);
        if container_kind == Some(ContainerKind::SosTfs1) {
            limits.strip_trailing_zip_byte = Some(SOS_TFS1_PAD_BYTE);
        }
        let effective_hint = if container_kind == Some(ContainerKind::SosTfs1) {
            "archive.zip"
        } else {
            strip_outer_encrypted_suffixes(name_hint)
        };
        let source = SecureSeekSource::from_locked_bytes(unwrapped_locked);
        let open_args = NestedArchiveOpenArgs {
            open_mode,
            limits,
            passwords: creds.passwords,
            ram_budget: &self.ram_budget,
            cancel: creds.cancel,
        };
        let child_archive =
            open_archive_source_with_passwords(&source, effective_hint, &open_args, Some(lease))?;
        self.frames.push(NestedArchiveFrame {
            label: Zeroizing::new(label.to_owned()),
            current_dir: Zeroizing::new(String::new()),
            archive: child_archive,
        });
        Ok(())
    }

    fn inspect_nested_entry_meta(
        &self,
        entry_index: usize,
    ) -> Result<NestedEntryMeta, ArchiveError> {
        let cur = self
            .frames
            .last()
            .ok_or_else(|| ArchiveError::CorruptedArchive {
                reason: String::from("empty archive stack"),
            })?;
        let entry =
            cur.archive
                .entries()
                .get(entry_index)
                .ok_or_else(|| ArchiveError::EntryNotFound {
                    name: format!("#{entry_index}"),
                })?;
        Ok(NestedEntryMeta {
            entry_path: Zeroizing::new(entry.path.as_str().to_owned()),
            entry_size: entry.uncompressed_size,
            direct_streamable: entry.direct_streamable,
            entry_encrypted: entry.encryption.is_encrypted(),
            parent_open_mode: cur.archive.open_mode(),
            limits: cur.archive.limits,
        })
    }

    fn open_nested_from_store_subrange(
        &mut self,
        entry_index: usize,
        meta: &NestedEntryMeta,
        creds: &NestedContainerCredentials<'_>,
    ) -> Result<(UniversalArchive, NestedPushResult), ArchiveError> {
        let mut sub = {
            let cur = self
                .frames
                .last_mut()
                .ok_or_else(|| ArchiveError::CorruptedArchive {
                    reason: String::from("empty archive stack"),
                })?;
            cur.archive.open_store_subrange(entry_index)?
        };
        let total_len = sub.len();
        let mut probe = Zeroizing::new([0u8; 64]);
        let got = read_full_or_eof(&mut sub, probe.as_mut_slice())
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        sub.seek(SeekFrom::Start(0))
            .map_err(|e| ArchiveError::Io(e.to_string()))?;
        let detected_res = classify_container_bytes_for_entry(
            meta.entry_path.as_str(),
            probe.get(..got).unwrap_or(&[]),
            total_len,
        );
        probe.zeroize();

        let mut raw_source = SecureSeekSource::SubRange(Box::new(sub));
        let detected = match detected_res {
            Ok(opt) => opt,
            Err(err) => {
                raw_source.wipe();
                return Err(ArchiveError::Crypto(err));
            }
        };
        match detected {
            None => {
                let open_args = NestedArchiveOpenArgs {
                    open_mode: meta.parent_open_mode,
                    limits: meta.limits,
                    passwords: creds.passwords,
                    ram_budget: &self.ram_budget,
                    cancel: creds.cancel,
                };
                let archive = open_archive_source_with_passwords(
                    &raw_source,
                    meta.entry_path.as_str(),
                    &open_args,
                    None,
                )?;
                Ok((
                    archive,
                    NestedPushResult {
                        unwrapped_container: None,
                        zero_copy_streamed: true,
                    },
                ))
            }
            Some(kind @ (ContainerKind::Tfs2 | ContainerKind::Tfs1)) => {
                let archive = open_nested_tfs_stream_archive(
                    &raw_source,
                    kind,
                    meta.entry_path.as_str(),
                    meta.limits,
                    creds,
                    &self.ram_budget,
                )?;
                Ok((
                    archive,
                    NestedPushResult {
                        unwrapped_container: Some(kind),
                        zero_copy_streamed: true,
                    },
                ))
            }
            Some(kind @ (ContainerKind::SosTfs1 | ContainerKind::Ssp1 | ContainerKind::Age)) => {
                if total_len > meta.limits.max_entry_bytes {
                    return Err(ArchiveError::EntryTooLarge {
                        name: meta.entry_path.as_str().to_owned(),
                        size: total_len,
                        limit: meta.limits.max_entry_bytes,
                    });
                }
                let raw_lease = self.ram_budget.try_reserve(total_len)?;
                let raw_locked = read_source_into_locked(raw_source, total_len, creds.cancel)?;
                let archive = unwrap_and_open_nested_locked_container(
                    raw_locked,
                    raw_lease,
                    kind,
                    meta.entry_path.as_str(),
                    meta.limits,
                    creds,
                    &self.ram_budget,
                )?;
                Ok((
                    archive,
                    NestedPushResult {
                        unwrapped_container: Some(kind),
                        zero_copy_streamed: false,
                    },
                ))
            }
        }
    }

    fn open_nested_from_extracted_entry(
        &mut self,
        entry_index: usize,
        meta: &NestedEntryMeta,
        creds: &NestedContainerCredentials<'_>,
    ) -> Result<(UniversalArchive, NestedPushResult), ArchiveError> {
        let raw_lease = self.ram_budget.try_reserve(meta.entry_size)?;
        let cur = self
            .frames
            .last_mut()
            .ok_or_else(|| ArchiveError::CorruptedArchive {
                reason: String::from("empty archive stack"),
            })?;
        let raw_locked = extract_nested_raw_locked(
            cur,
            entry_index,
            meta.entry_encrypted,
            creds.passwords,
            creds.cancel,
        )?;
        let total_len = raw_locked.len() as u64;
        let head = raw_locked
            .as_bytes()
            .get(..raw_locked.len().min(64))
            .unwrap_or(&[]);
        let detected =
            match classify_container_bytes_for_entry(meta.entry_path.as_str(), head, total_len) {
                Ok(opt) => opt,
                Err(err) => {
                    let mut to_wipe = raw_locked;
                    to_wipe.zeroize_in_place();
                    drop(raw_lease);
                    return Err(ArchiveError::Crypto(err));
                }
            };

        match detected {
            None => {
                let source = SecureSeekSource::from_locked_bytes(raw_locked);
                let open_args = NestedArchiveOpenArgs {
                    open_mode: meta.parent_open_mode,
                    limits: meta.limits,
                    passwords: creds.passwords,
                    ram_budget: &self.ram_budget,
                    cancel: creds.cancel,
                };
                let archive = open_archive_source_with_passwords(
                    &source,
                    meta.entry_path.as_str(),
                    &open_args,
                    Some(raw_lease),
                )?;
                Ok((
                    archive,
                    NestedPushResult {
                        unwrapped_container: None,
                        zero_copy_streamed: false,
                    },
                ))
            }
            Some(kind) => {
                let archive = unwrap_and_open_nested_locked_container(
                    raw_locked,
                    raw_lease,
                    kind,
                    meta.entry_path.as_str(),
                    meta.limits,
                    creds,
                    &self.ram_budget,
                )?;
                Ok((
                    archive,
                    NestedPushResult {
                        unwrapped_container: Some(kind),
                        zero_copy_streamed: false,
                    },
                ))
            }
        }
    }

    /// Pops the innermost nested archive frame, immediately wiping all its RAM & releasing its
    /// [`ArchiveRamBudget`] quota. Returns `true` if a child frame was popped, or `false` if already
    /// at the root archive.
    pub fn pop_child(&mut self) -> bool {
        if self.frames.len() <= 1 {
            return false;
        }
        if let Some(mut child) = self.frames.pop() {
            child.label.zeroize();
            child.current_dir.zeroize();
            child.archive.wipe();
        }
        true
    }

    /// Pops down to exact frame index `target_frame` (used for breadcrumb jump navigation),
    /// wiping every popped child frame's RAM completely.
    pub fn truncate_to_frame(&mut self, target_frame: usize) {
        let keep = target_frame.saturating_add(1).max(1);
        while self.frames.len() > keep {
            let _ = self.pop_child();
        }
    }

    /// Deterministically wipes and drops all open archive frames.
    pub fn wipe_all(&mut self) {
        while let Some(mut frame) = self.frames.pop() {
            frame.label.zeroize();
            frame.current_dir.zeroize();
            frame.archive.wipe();
        }
    }
}

/// Thread-safe handle helper (for background integrity audits / UI workers).
pub type SharedArchiveBudget = Arc<Mutex<()>>;

struct NestedEntryMeta {
    entry_path: Zeroizing<String>,
    entry_size: u64,
    direct_streamable: bool,
    entry_encrypted: bool,
    parent_open_mode: ArchiveOpenMode,
    limits: ArchiveLimits,
}

fn read_source_into_locked(
    mut source: SecureSeekSource,
    total_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<LockedBytes, ArchiveError> {
    check_archive_cancel(cancel)?;
    let len_usize = usize::try_from(total_len).map_err(|_| ArchiveError::CorruptedArchive {
        reason: String::from("nested entry size overflow"),
    })?;
    let mut locked = LockedBytes::new_zeroed(len_usize);
    source
        .seek(SeekFrom::Start(0))
        .map_err(|e| ArchiveError::Io(e.to_string()))?;
    let mut filled = 0usize;
    while filled < len_usize {
        if check_archive_cancel(cancel).is_err() {
            source.wipe();
            locked.zeroize_in_place();
            return Err(ArchiveError::Crypto(CryptoError::Cancelled));
        }
        let end = filled.saturating_add(64 * 1024).min(len_usize);
        let Some(slot) = locked.as_mut_bytes().get_mut(filled..end) else {
            source.wipe();
            locked.zeroize_in_place();
            return Err(ArchiveError::CorruptedArchive {
                reason: String::from("nested Store entry bounds overflow"),
            });
        };
        let got =
            read_full_or_eof(&mut source, slot).map_err(|e| ArchiveError::Io(e.to_string()))?;
        if got == 0 {
            break;
        }
        filled = filled.saturating_add(got);
    }
    source.wipe();
    if filled != len_usize {
        locked.zeroize_in_place();
        return Err(ArchiveError::CorruptedArchive {
            reason: String::from("truncated nested Store entry stream"),
        });
    }
    Ok(locked)
}

fn extract_nested_raw_locked(
    frame: &mut NestedArchiveFrame,
    entry_index: usize,
    entry_encrypted: bool,
    passwords: &[&[u8]],
    cancel: Option<&AtomicBool>,
) -> Result<LockedBytes, ArchiveError> {
    check_archive_cancel(cancel)?;
    if !entry_encrypted {
        return match &mut frame.archive.backend {
            ArchiveBackend::Zip(z) => {
                Ok(z.read_entry_bytes_cancellable(entry_index, None, cancel)?)
            }
            ArchiveBackend::SevenZ(sz) => sz.read_entry_bytes(entry_index, None, cancel),
            ArchiveBackend::Tar(tar) => tar.read_entry_bytes(entry_index, cancel),
        };
    }
    let non_empty: Vec<&[u8]> = passwords
        .iter()
        .copied()
        .filter(|p| !p.is_empty())
        .collect();
    if non_empty.is_empty() {
        return Err(ArchiveError::PasswordRequired);
    }
    let mut last_auth_err: Option<ArchiveError> = None;
    for pw in non_empty {
        check_archive_cancel(cancel)?;
        let res = match &mut frame.archive.backend {
            ArchiveBackend::Zip(z) => z
                .read_entry_bytes_cancellable(entry_index, Some(pw), cancel)
                .map_err(ArchiveError::from),
            ArchiveBackend::SevenZ(sz) => sz.read_entry_bytes(entry_index, Some(pw), cancel),
            ArchiveBackend::Tar(tar) => tar.read_entry_bytes(entry_index, cancel),
        };
        match res {
            Ok(locked) => return Ok(locked),
            Err(
                err @ (ArchiveError::PasswordRequired
                | ArchiveError::WrongPassword
                | ArchiveError::Zip(
                    ZipError::PasswordRequired { .. } | ZipError::WrongPassword { .. },
                )),
            ) => last_auth_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_auth_err.unwrap_or(ArchiveError::WrongPassword))
}

struct NestedArchiveOpenArgs<'a> {
    open_mode: ArchiveOpenMode,
    limits: ArchiveLimits,
    passwords: &'a [&'a [u8]],
    ram_budget: &'a Arc<ArchiveRamBudget>,
    cancel: Option<&'a AtomicBool>,
}

fn open_archive_source_with_passwords(
    source: &SecureSeekSource,
    name_hint: &str,
    args: &NestedArchiveOpenArgs<'_>,
    frame_lease: Option<RamBudgetLease>,
) -> Result<UniversalArchive, ArchiveError> {
    check_archive_cancel(args.cancel)?;
    let first = source.try_clone()?;
    match UniversalArchive::open_cancellable(
        first,
        name_hint,
        None,
        args.open_mode,
        args.limits,
        Arc::clone(args.ram_budget),
        args.cancel,
    ) {
        Ok(mut archive) => {
            archive.set_frame_lease(frame_lease);
            Ok(archive)
        }
        Err(ArchiveError::PasswordRequired | ArchiveError::WrongPassword) => {
            let mut last_err = ArchiveError::PasswordRequired;
            for &pw in args.passwords {
                check_archive_cancel(args.cancel)?;
                if pw.is_empty() {
                    continue;
                }
                let cloned = source.try_clone()?;
                match UniversalArchive::open_cancellable(
                    cloned,
                    name_hint,
                    Some(pw),
                    args.open_mode,
                    args.limits,
                    Arc::clone(args.ram_budget),
                    args.cancel,
                ) {
                    Ok(mut archive) => {
                        archive.set_frame_lease(frame_lease);
                        return Ok(archive);
                    }
                    Err(err @ (ArchiveError::PasswordRequired | ArchiveError::WrongPassword)) => {
                        last_err = err;
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(last_err)
        }
        Err(err) => Err(err),
    }
}

fn open_nested_tfs_stream_archive(
    raw_source: &SecureSeekSource,
    kind: ContainerKind,
    entry_path: &str,
    limits: ArchiveLimits,
    creds: &NestedContainerCredentials<'_>,
    ram_budget: &Arc<ArchiveRamBudget>,
) -> Result<UniversalArchive, ArchiveError> {
    if kind == ContainerKind::Tfs1 && !creds.allow_legacy_tfs1 {
        return Err(ArchiveError::Crypto(
            CryptoError::LegacyFormatOptInRequired { format: "TFS1" },
        ));
    }
    let non_empty: Vec<&[u8]> = creds
        .passwords
        .iter()
        .copied()
        .filter(|p| !p.is_empty())
        .collect();
    if non_empty.is_empty() {
        return Err(ArchiveError::PasswordRequired);
    }
    let stripped = strip_outer_encrypted_suffixes(entry_path);
    let open_mode = ArchiveOpenMode::EncryptedOuter(kind);
    let mut last_err: Option<ArchiveError> = None;

    for pw in non_empty {
        check_archive_cancel(creds.cancel)?;
        let cloned = raw_source.try_clone()?;
        let tfs_reader = match SecureTfsStreamReader::open_with_legacy(
            cloned,
            pw,
            creds.allow_legacy_tfs1,
            creds.cancel,
        ) {
            Ok(r) => r,
            Err(CryptoError::AuthenticationFailed) => {
                last_err = Some(ArchiveError::WrongPassword);
                continue;
            }
            Err(err) => return Err(ArchiveError::Crypto(err)),
        };
        let unwrapped_src = SecureSeekSource::from_tfs_stream(tfs_reader);
        let open_args = NestedArchiveOpenArgs {
            open_mode,
            limits,
            passwords: creds.passwords,
            ram_budget,
            cancel: creds.cancel,
        };
        match open_archive_source_with_passwords(&unwrapped_src, stripped, &open_args, None) {
            Ok(archive) => return Ok(archive),
            Err(ArchiveError::RarUnsupported) => return Err(ArchiveError::RarUnsupported),
            Err(
                ArchiveError::Crypto(CryptoError::Cancelled)
                | ArchiveError::Zip(ZipError::Cancelled),
            ) => return Err(ArchiveError::Crypto(CryptoError::Cancelled)),
            Err(err @ (ArchiveError::PasswordRequired | ArchiveError::WrongPassword)) => {
                if kind == ContainerKind::Tfs2 {
                    return Err(err);
                }
                last_err = Some(err);
            }
            Err(err) => {
                if kind == ContainerKind::Tfs2 {
                    return Err(err);
                }
                // Unauthenticated TFS1 with wrong password yields invalid inner archive bytes; try next candidate.
                last_err = Some(ArchiveError::WrongPassword);
                let _ = err;
            }
        }
    }

    Err(last_err.unwrap_or(ArchiveError::WrongPassword))
}

fn map_unwrap_crypto_err(
    err: CryptoError,
    entry_path: &str,
    limits: ArchiveLimits,
    ram_budget: &Arc<ArchiveRamBudget>,
) -> ArchiveError {
    match err {
        CryptoError::MemoryLimitExceeded {
            size_bytes,
            limit_bytes,
        } => {
            if size_bytes <= limits.max_entry_bytes {
                ArchiveError::RamBudgetExceeded {
                    requested: size_bytes,
                    remaining: limit_bytes,
                    limit: ram_budget.limit(),
                }
            } else {
                ArchiveError::EntryTooLarge {
                    name: entry_path.to_owned(),
                    size: size_bytes,
                    limit: limits.max_entry_bytes,
                }
            }
        }
        other => ArchiveError::Crypto(other),
    }
}

fn unwrap_and_open_nested_ssp1_container(
    mut raw_locked: LockedBytes,
    raw_lease: RamBudgetLease,
    entry_path: &str,
    limits: ArchiveLimits,
    creds: &NestedContainerCredentials<'_>,
    ram_budget: &Arc<ArchiveRamBudget>,
    max_unwrap: usize,
) -> Result<UniversalArchive, ArchiveError> {
    let res = decrypt_container_bytes_to_memory_with_legacy(
        raw_locked.as_bytes(),
        entry_path,
        None,
        creds.pq_vault,
        max_unwrap,
        creds.allow_legacy_tfs1,
        creds.cancel,
    );
    raw_locked.zeroize_in_place();
    drop(raw_locked);
    drop(raw_lease);

    let mem = res.map_err(|e| map_unwrap_crypto_err(e, entry_path, limits, ram_budget))?;
    let (unwrapped_locked, embedded_name) = mem.into_locked_parts();
    let hint = embedded_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map_or_else(
            || strip_outer_encrypted_suffixes(entry_path).to_owned(),
            |s| s.as_str().to_owned(),
        );
    let unwrapped_lease = ram_budget.try_reserve(unwrapped_locked.len() as u64)?;
    let source = SecureSeekSource::from_locked_bytes(unwrapped_locked);
    let open_args = NestedArchiveOpenArgs {
        open_mode: ArchiveOpenMode::EncryptedOuter(ContainerKind::Ssp1),
        limits,
        passwords: creds.passwords,
        ram_budget,
        cancel: creds.cancel,
    };
    open_archive_source_with_passwords(&source, &hint, &open_args, Some(unwrapped_lease))
}

fn open_unwrapped_auth_nested_archive(
    unwrapped_locked: LockedBytes,
    open_mode: ArchiveOpenMode,
    stripped_hint: &str,
    limits: ArchiveLimits,
    creds: &NestedContainerCredentials<'_>,
    ram_budget: &Arc<ArchiveRamBudget>,
) -> Result<UniversalArchive, ArchiveError> {
    let unwrapped_lease = ram_budget.try_reserve(unwrapped_locked.len() as u64)?;
    let source = SecureSeekSource::from_locked_bytes(unwrapped_locked);
    let open_args = NestedArchiveOpenArgs {
        open_mode,
        limits,
        passwords: creds.passwords,
        ram_budget,
        cancel: creds.cancel,
    };
    open_archive_source_with_passwords(&source, stripped_hint, &open_args, Some(unwrapped_lease))
}

enum UnauthNestedOpenOutcome {
    Opened(Box<UniversalArchive>, u64),
    WrongPassword,
    Fatal(ArchiveError),
}

fn try_open_unwrapped_unauth_nested_archive(
    unwrapped_locked: LockedBytes,
    open_mode: ArchiveOpenMode,
    stripped_hint: &str,
    limits: ArchiveLimits,
    creds: &NestedContainerCredentials<'_>,
    ram_budget: &Arc<ArchiveRamBudget>,
) -> UnauthNestedOpenOutcome {
    let unwrapped_len = unwrapped_locked.len() as u64;
    let source = SecureSeekSource::from_locked_bytes(unwrapped_locked);
    let open_args = NestedArchiveOpenArgs {
        open_mode,
        limits,
        passwords: creds.passwords,
        ram_budget,
        cancel: creds.cancel,
    };
    match open_archive_source_with_passwords(&source, stripped_hint, &open_args, None) {
        Ok(archive) => UnauthNestedOpenOutcome::Opened(Box::new(archive), unwrapped_len),
        Err(ArchiveError::RarUnsupported) => {
            UnauthNestedOpenOutcome::Fatal(ArchiveError::RarUnsupported)
        }
        Err(
            ArchiveError::Crypto(CryptoError::Cancelled) | ArchiveError::Zip(ZipError::Cancelled),
        ) => UnauthNestedOpenOutcome::Fatal(ArchiveError::Crypto(CryptoError::Cancelled)),
        Err(_) => UnauthNestedOpenOutcome::WrongPassword,
    }
}

struct NestedUnwrapContext<'a> {
    kind: ContainerKind,
    entry_path: &'a str,
    stripped_hint: &'a str,
    limits: ArchiveLimits,
    creds: &'a NestedContainerCredentials<'a>,
    ram_budget: &'a Arc<ArchiveRamBudget>,
    max_unwrap: usize,
}

fn try_open_nested_password_list(
    raw_locked: &mut LockedBytes,
    ctx: &NestedUnwrapContext<'_>,
    non_empty: &[&[u8]],
) -> Result<(UniversalArchive, Option<u64>), ArchiveError> {
    let open_mode = ArchiveOpenMode::EncryptedOuter(ctx.kind);
    let mut last_err: Option<ArchiveError> = None;
    for &pw in non_empty {
        if check_archive_cancel(ctx.creds.cancel).is_err() {
            return Err(ArchiveError::Crypto(CryptoError::Cancelled));
        }
        match decrypt_container_bytes_to_memory_with_legacy(
            raw_locked.as_bytes(),
            ctx.entry_path,
            Some(pw),
            ctx.creds.pq_vault,
            ctx.max_unwrap,
            ctx.creds.allow_legacy_tfs1,
            ctx.creds.cancel,
        ) {
            Ok(mem) => {
                let unwrapped_locked = mem.into_locked_bytes();
                if matches!(ctx.kind, ContainerKind::Tfs2 | ContainerKind::Age) {
                    raw_locked.zeroize_in_place();
                    return open_unwrapped_auth_nested_archive(
                        unwrapped_locked,
                        open_mode,
                        ctx.stripped_hint,
                        ctx.limits,
                        ctx.creds,
                        ctx.ram_budget,
                    )
                    .map(|archive| (archive, None));
                }
                match try_open_unwrapped_unauth_nested_archive(
                    unwrapped_locked,
                    open_mode,
                    ctx.stripped_hint,
                    ctx.limits,
                    ctx.creds,
                    ctx.ram_budget,
                ) {
                    UnauthNestedOpenOutcome::Opened(archive, unwrapped_len) => {
                        raw_locked.zeroize_in_place();
                        return Ok((*archive, Some(unwrapped_len)));
                    }
                    UnauthNestedOpenOutcome::Fatal(err) => return Err(err),
                    UnauthNestedOpenOutcome::WrongPassword => {
                        last_err = Some(ArchiveError::WrongPassword);
                    }
                }
            }
            Err(CryptoError::AuthenticationFailed | CryptoError::NoMatchingKey) => {
                last_err = Some(ArchiveError::WrongPassword);
            }
            Err(CryptoError::ZipArchiveError(_)) if ctx.kind == ContainerKind::SosTfs1 => {
                last_err = Some(ArchiveError::WrongPassword);
            }
            Err(err) => {
                return Err(map_unwrap_crypto_err(
                    err,
                    ctx.entry_path,
                    ctx.limits,
                    ctx.ram_budget,
                ));
            }
        }
    }
    Err(last_err.unwrap_or(ArchiveError::WrongPassword))
}

fn unwrap_and_open_nested_locked_container(
    mut raw_locked: LockedBytes,
    raw_lease: RamBudgetLease,
    kind: ContainerKind,
    entry_path: &str,
    mut limits: ArchiveLimits,
    creds: &NestedContainerCredentials<'_>,
    ram_budget: &Arc<ArchiveRamBudget>,
) -> Result<UniversalArchive, ArchiveError> {
    let max_unwrap_u64 = ram_budget.remaining().min(limits.max_entry_bytes);
    let max_unwrap = usize::try_from(max_unwrap_u64).unwrap_or(usize::MAX);

    if kind == ContainerKind::Ssp1 {
        return unwrap_and_open_nested_ssp1_container(
            raw_locked, raw_lease, entry_path, limits, creds, ram_budget, max_unwrap,
        );
    }

    if matches!(kind, ContainerKind::Tfs1 | ContainerKind::SosTfs1) && !creds.allow_legacy_tfs1 {
        raw_locked.zeroize_in_place();
        return Err(ArchiveError::Crypto(
            CryptoError::LegacyFormatOptInRequired {
                format: if kind == ContainerKind::SosTfs1 {
                    "SosTfs1"
                } else {
                    "TFS1"
                },
            },
        ));
    }

    let non_empty: Vec<&[u8]> = creds
        .passwords
        .iter()
        .copied()
        .filter(|p| !p.is_empty())
        .collect();
    if non_empty.is_empty() {
        raw_locked.zeroize_in_place();
        return Err(ArchiveError::PasswordRequired);
    }

    if kind == ContainerKind::SosTfs1 {
        limits.strip_trailing_zip_byte = Some(SOS_TFS1_PAD_BYTE);
    }
    let stripped_hint = if kind == ContainerKind::SosTfs1 {
        "archive.zip"
    } else {
        strip_outer_encrypted_suffixes(entry_path)
    };

    let ctx = NestedUnwrapContext {
        kind,
        entry_path,
        stripped_hint,
        limits,
        creds,
        ram_budget,
        max_unwrap,
    };
    let result = try_open_nested_password_list(&mut raw_locked, &ctx, &non_empty);
    raw_locked.zeroize_in_place();
    drop(raw_locked);
    drop(raw_lease);

    let (mut archive, unauth_len) = result?;
    if let Some(unwrapped_len) = unauth_len {
        let unwrapped_lease = ram_budget.try_reserve(unwrapped_len)?;
        archive.set_frame_lease(Some(unwrapped_lease));
    }
    Ok(archive)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use lzma_rust2::{XzOptions, XzWriter};
    use ruzstd::encoding::CompressionLevel;
    use sevenz_rust2::encoder_options::AesEncoderOptions;
    use sevenz_rust2::{
        ArchiveEntry as SzEntry, ArchiveWriter as SzWriter, EncoderConfiguration, EncoderMethod,
    };

    use crate::secure_zip::build_zip_in_memory;

    fn build_tar_bytes(files: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(name, typeflag, data) in files {
            let mut hdr = [0u8; 512];
            let nb = name.as_bytes();
            hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            let mtime_oct = format!("{:011o}\0", 1_798_122_620u64);
            hdr[136..148].copy_from_slice(mtime_oct.as_bytes());
            hdr[148..156].fill(b' ');
            hdr[156] = typeflag;
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let cksum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
            let ck_oct = format!("{cksum:06o}\0 ");
            hdr[148..156].copy_from_slice(ck_oct.as_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    pub(crate) fn build_7z_bytes(
        files: &[(&str, &[u8])],
        password: Option<&str>,
        encrypt_header: bool,
    ) -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        let mut writer = SzWriter::new(&mut cur).expect("7z writer");
        if let Some(pw) = password {
            writer.set_content_methods(vec![
                EncoderConfiguration::from(AesEncoderOptions::new(SevenZPassword::new(pw))),
                EncoderConfiguration::new(EncoderMethod::LZMA2),
            ]);
            writer.set_encrypt_header(encrypt_header);
        } else {
            writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::LZMA2)]);
        }
        for &(name, data) in files {
            let entry = SzEntry::new_file(name);
            writer
                .push_archive_entry(entry, Some(Cursor::new(data)))
                .expect("push 7z entry");
        }
        writer.finish().expect("finish 7z");
        cur.into_inner()
    }

    #[test]
    fn tar_tgz_txz_tzst_and_rar_boundary_plus_cr003_rejections() {
        let secret =
            b"Tar-family secret note \xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82 2026!";
        let raw_tar = build_tar_bytes(&[
            ("notes/alpha2.txt", b'0', secret),
            ("notes/alpha10.txt", b'0', b"ten"),
        ]);

        // 1. Plain .tar
        let budget = Arc::new(ArchiveRamBudget::default_budget());
        let mut tar_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&raw_tar)),
            "backup.tar",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open tar");
        assert_eq!(tar_arc.format(), ArchiveFormat::Tar);
        assert!(tar_arc.open_mode().is_plain_unencrypted());
        let root_items = tar_arc.tree().list_dir("notes", SortColumn::Name, false);
        assert_eq!(root_items[0].display_name.as_str(), "alpha2.txt");
        assert_eq!(root_items[1].display_name.as_str(), "alpha10.txt");
        let (got, _) = tar_arc.extract_entry_locked(0, None).expect("extract tar");
        assert_eq!(got.as_bytes(), secret);

        // 2. .tar.gz
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(&raw_tar).expect("gz write");
        let tgz = gz_enc.finish().expect("gz finish");
        let mut tgz_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&tgz)),
            "backup.tar.gz",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open tgz");
        assert_eq!(tgz_arc.format(), ArchiveFormat::TarGz);
        assert_eq!(
            tgz_arc
                .extract_entry_locked(0, None)
                .expect("tgz")
                .0
                .as_bytes(),
            secret
        );

        // 3. .tar.xz
        let mut xz_writer = XzWriter::new(Vec::new(), XzOptions::with_preset(1)).expect("xz");
        xz_writer.write_all(&raw_tar).expect("xz write");
        let txz = xz_writer.finish().expect("xz finish");
        let mut txz_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&txz)),
            "backup.tar.xz",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open txz");
        assert_eq!(txz_arc.format(), ArchiveFormat::TarXz);
        assert_eq!(
            txz_arc
                .extract_entry_locked(0, None)
                .expect("txz")
                .0
                .as_bytes(),
            secret
        );

        // 4. .tar.zst
        let tzst = ruzstd::encoding::compress_to_vec(raw_tar.as_slice(), CompressionLevel::Fastest);
        let mut tzst_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&tzst)),
            "backup.tar.zst",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open tzst");
        assert_eq!(tzst_arc.format(), ArchiveFormat::TarZst);
        assert_eq!(
            tzst_arc
                .extract_entry_locked(0, None)
                .expect("tzst")
                .0
                .as_bytes(),
            secret
        );

        // 5. Honest .rar magic boundary (even if disguised with .zip extension!)
        let fake_rar = b"Rar!\x1A\x07\x01\x00some-rar5-payload";
        let rar_err = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(fake_rar)),
            "disguised.zip",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .err()
        .expect("rar must fail honestly");
        assert!(matches!(rar_err, ArchiveError::RarUnsupported));
        assert!(rar_err.message_ru().contains("проприетарным"));

        // 6. CR-003 TAR symlink, hardlink, device, and traversal rejection.
        let sym_tar = build_tar_bytes(&[("evil/link", b'2', b"")]);
        assert!(matches!(
            UniversalArchive::open(
                SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&sym_tar)),
                "sym.tar",
                None,
                ArchiveOpenMode::PlainOptIn,
                ArchiveLimits::default(),
                Arc::clone(&budget),
                None,
            ),
            Err(ArchiveError::SymlinkOrDeviceRejected {
                kind: "symlink",
                ..
            })
        ));
        let hard_tar = build_tar_bytes(&[("evil/hard", b'1', b"")]);
        assert!(matches!(
            UniversalArchive::open(
                SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&hard_tar)),
                "hard.tar",
                None,
                ArchiveOpenMode::PlainOptIn,
                ArchiveLimits::default(),
                Arc::clone(&budget),
                None,
            ),
            Err(ArchiveError::SymlinkOrDeviceRejected {
                kind: "hardlink",
                ..
            })
        ));
        let slip_tar = build_tar_bytes(&[("../escape.txt", b'0', b"bad")]);
        assert!(matches!(
            UniversalArchive::open(
                SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&slip_tar)),
                "slip.tar",
                None,
                ArchiveOpenMode::PlainOptIn,
                ArchiveLimits::default(),
                Arc::clone(&budget),
                None,
            ),
            Err(ArchiveError::UnsafePath { .. })
        ));
    }

    #[test]
    fn sevenz_plain_and_aes256_encrypted_headers_roundtrip_and_wrong_password() {
        let secret = "7z AES-256 encrypted header secret — секрет 7z!".repeat(8);
        let budget = Arc::new(ArchiveRamBudget::default_budget());

        // Plain LZMA2 .7z
        let plain_7z = build_7z_bytes(
            &[
                ("folder/doc.txt", secret.as_bytes()),
                ("folder/tiny.txt", b"OK"),
            ],
            None,
            false,
        );
        let mut arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&plain_7z)),
            "docs.7z",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open plain 7z");
        assert_eq!(arc.format(), ArchiveFormat::SevenZ);
        let idx = arc.find_entry_index("folder/doc.txt").expect("find doc");
        assert_eq!(
            arc.extract_entry_locked(idx, None)
                .expect("extract 7z")
                .0
                .as_bytes(),
            secret.as_bytes()
        );

        // AES-256-SHA256 encrypted .7z with encrypted headers!
        let enc_7z = build_7z_bytes(
            &[("vault/passwords.txt", secret.as_bytes())],
            Some("SevenZ-Secret#2026"),
            true,
        );
        // Without password -> must request password!
        let no_pw = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&enc_7z)),
            "secret.7z",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        );
        assert!(
            matches!(
                no_pw,
                Err(ArchiveError::PasswordRequired | ArchiveError::WrongPassword)
            ),
            "expected password error, got {:?}",
            no_pw.err()
        );

        // With wrong password -> must reject!
        let bad_pw = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&enc_7z)),
            "secret.7z",
            Some(b"WrongPass"),
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        );
        assert!(bad_pw.is_err());

        // With correct password -> opens & decrypts cleanly!
        let mut enc_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&enc_7z)),
            "secret.7z",
            Some(b"SevenZ-Secret#2026"),
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open encrypted 7z");
        let idx2 = enc_arc
            .find_entry_index("vault/passwords.txt")
            .expect("find encrypted entry");
        let (dec, _) = enc_arc
            .extract_entry_locked(idx2, Some(b"SevenZ-Secret#2026"))
            .expect("extract encrypted 7z");
        assert_eq!(dec.as_bytes(), secret.as_bytes());
    }

    #[test]
    fn nested_archive_stack_enforces_depth_3_and_reclaims_ram_budget_on_pop() {
        // Build 4-level nested ZIP: level0 > level1 > level2 > level3 > level4 (level4 must fail!)
        let leaf = build_zip_in_memory(&[("deep.txt", b"too deep")], true).expect("leaf");
        let l3 = build_zip_in_memory(&[("l4.zip", leaf.as_slice()), ("ok3.txt", b"depth3")], true)
            .expect("l3");
        let l2 = build_zip_in_memory(&[("l3.zip", l3.as_slice())], true).expect("l2");
        let l1 = build_zip_in_memory(&[("l2.zip", l2.as_slice())], true).expect("l1");
        let l0 = build_zip_in_memory(&[("l1.zip", l1.as_slice())], true).expect("l0");

        let budget = Arc::new(ArchiveRamBudget::new(16 * 1024 * 1024));
        let root = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&l0)),
            "l0.zip",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open l0");
        let mut stack = NestedArchiveStack::new("l0.zip", root);
        assert_eq!(stack.nesting_depth(), 0);
        assert_eq!(budget.used(), 0);

        // Push depths 1, 2, 3 -> all succeed.
        for expected_depth in 1..=3 {
            stack.push_nested(0, None, None).expect("push nested");
            assert_eq!(stack.nesting_depth(), expected_depth);
        }
        assert!(
            budget.used() > 0,
            "compressed nested levels must charge shared RAM budget"
        );

        // Depth 4 must fail cleanly with NestingDepthExceeded.
        let err = stack
            .push_nested(0, None, None)
            .expect_err("depth 4 must be rejected");
        assert!(matches!(
            err,
            ArchiveError::NestingDepthExceeded { max_depth: 3 }
        ));

        // Pop all children -> shared RAM budget returns to 0!
        while stack.pop_child() {}
        assert_eq!(stack.nesting_depth(), 0);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn archive_tree_recursive_cyrillic_search_and_type_filter() {
        let zip = build_zip_in_memory(
            &[
                ("Документы/Пароли_Банк.txt", b"bank"),
                ("Документы/Отчёт.pdf", b"%PDF-1.4"),
                ("Фото/2026/отпуск_2.jpg", b"jpg2"),
                ("Фото/2026/отпуск_10.jpg", b"jpg10"),
            ],
            false,
        )
        .expect("zip");
        let budget = Arc::new(ArchiveRamBudget::default_budget());
        let arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&zip)),
            "vault.zip",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("open");

        let hits = arc.tree().search(
            "",
            "пароли",
            true,
            FileTypeFilter::Text,
            SortColumn::Name,
            false,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].display_name.as_str(), "Пароли_Банк.txt");

        let photos = arc.tree().search(
            "Фото",
            "",
            true,
            FileTypeFilter::Photos,
            SortColumn::Name,
            false,
        );
        assert_eq!(photos.len(), 2);
        assert_eq!(photos[0].display_name.as_str(), "отпуск_2.jpg");
        assert_eq!(photos[1].display_name.as_str(), "отпуск_10.jpg");
    }

    #[test]
    fn deterministic_tar_bz2_roundtrip_and_nontar_compressed_fallback() {
        // Deterministic USTAR .tar.bz2 vector containing `notes/bz2_note.txt`
        // with payload `Tar-bz2 deterministic secret привет 2026!`.
        const TAR_BZ2_VECTOR: [u8; 168] = [
            0x42, 0x5A, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xE3, 0x84, 0x77, 0x69,
            0x00, 0x00, 0x7F, 0x5F, 0xCA, 0xCA, 0x00, 0x60, 0x03, 0xFF, 0x80, 0x00, 0x01, 0x04,
            0x00, 0xFE, 0x23, 0x9E, 0x50, 0x50, 0x00, 0x12, 0x40, 0xE0, 0x00, 0x18, 0x08, 0x20,
            0x00, 0x74, 0x1A, 0x93, 0xF5, 0x53, 0xF4, 0x8D, 0x13, 0x43, 0x02, 0x7A, 0x8D, 0x06,
            0x03, 0x50, 0x69, 0xFA, 0xA0, 0xD1, 0x40, 0x69, 0xA0, 0x34, 0x00, 0x00, 0x00, 0x0C,
            0x1C, 0xF8, 0xCC, 0x02, 0x01, 0xB6, 0x01, 0x00, 0x42, 0x1C, 0x22, 0x40, 0x38, 0xD0,
            0xD1, 0x00, 0x40, 0xC8, 0xF6, 0x55, 0x6F, 0x4A, 0x9B, 0x72, 0x52, 0x48, 0x24, 0xC0,
            0x0F, 0x20, 0x4D, 0xB9, 0xEF, 0x49, 0xB4, 0x73, 0x68, 0x91, 0xCD, 0xAA, 0x56, 0xD2,
            0x65, 0x8C, 0xDA, 0x46, 0xF9, 0x10, 0xAA, 0x1A, 0x6E, 0xE9, 0x76, 0x16, 0x55, 0x1D,
            0x91, 0x0B, 0x70, 0x38, 0xE4, 0x8E, 0xBD, 0x50, 0x64, 0x3B, 0xCE, 0x27, 0xD5, 0xD0,
            0x4E, 0x30, 0x31, 0x1D, 0x35, 0xA2, 0x01, 0x42, 0x81, 0xFB, 0x6D, 0xB9, 0x2A, 0xF8,
            0x63, 0x18, 0x07, 0xF1, 0x77, 0x24, 0x53, 0x85, 0x09, 0x0E, 0x38, 0x47, 0x76, 0x90,
        ];
        let expected_secret =
            b"Tar-bz2 deterministic secret \xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82 2026!";

        let budget = Arc::new(ArchiveRamBudget::default_budget());
        let mut tbz2_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&TAR_BZ2_VECTOR)),
            "backup.tar.bz2.tfs2",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open deterministic tar.bz2");
        assert_eq!(tbz2_arc.format(), ArchiveFormat::TarBz2);
        let idx = tbz2_arc
            .find_entry_index("notes/bz2_note.txt")
            .expect("find bz2_note.txt");
        let (got, _) = tbz2_arc
            .extract_entry_locked(idx, None)
            .expect("extract tar.bz2 entry");
        assert_eq!(got.as_bytes(), expected_secret);

        // Non-tar single compressed streams (.gz/.bz2/.xz/.zst) MUST fall back cleanly to
        // BinaryUnknown / None rather than being misclassified as TAR archives.
        let non_tar_cases: [(&str, &[u8]); 4] = [
            ("notes.txt.gz.tfs2", &[0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00]),
            ("dump.log.bz2.tfs2", b"BZh91AY&SY\x00\x00"),
            ("blob.bin.xz.tfs2", &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]),
            ("state.dat.zst.tfs2", &[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00]),
        ];
        for (name, hdr) in non_tar_cases {
            assert_eq!(
                detect_content_kind(Path::new(name), hdr),
                ContentKind::BinaryUnknown,
                "non-tar compressed file {name} must not classify as TarArchive"
            );
            assert_eq!(
                detect_archive_format(name, hdr),
                None,
                "non-tar compressed file {name} must not open as Tar*"
            );
        }

        // Compound TAR extensions MUST still classify as TarArchive / Tar*.
        assert_eq!(
            detect_content_kind(Path::new("vault.tar.bz2.tfs2"), &TAR_BZ2_VECTOR),
            ContentKind::TarArchive
        );
        assert_eq!(
            detect_archive_format("vault.tbz2.tfs2", &TAR_BZ2_VECTOR),
            Some(ArchiveFormat::TarBz2)
        );
    }

    #[test]
    fn universal_archive_zip_wipe_and_extract_atomic_creates_zero_dirs_on_wrong_password() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pw = b"CorrectWinZipPass#2026";
        let wz_zip = crate::streaming_zip::tests::build_winzip_aes_zip(
            "secret/note.txt",
            b"WINZIP_SECRET_CONTENT",
            pw,
            256,
            2,
            true,
        );
        let budget = Arc::new(ArchiveRamBudget::default_budget());
        let mut arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&wz_zip)),
            "encrypted.zip",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open winzip aes");

        // Wrong password MUST fail BEFORE creating any nonexistent parent directories (`KB-07-04`).
        let missing_parent = dir.path().join("nonexistent_parent");
        let deep_dest = missing_parent.join("deep_sub").join("note.txt");
        let err = arc
            .extract_entry_to_disk_atomic(0, Some(b"WRONG_PASSWORD"), &deep_dest, false)
            .expect_err("wrong password must fail");
        assert!(matches!(
            err,
            ArchiveError::Zip(ZipError::WrongPassword { .. })
        ));
        assert!(
            !missing_parent.exists(),
            "failed extraction must NOT create parent directories on disk"
        );

        // Correct password succeeds and creates destination cleanly.
        let written = arc
            .extract_entry_to_disk_atomic(0, Some(pw), &deep_dest, false)
            .expect("correct password extracts");
        assert_eq!(written, b"WINZIP_SECRET_CONTENT".len() as u64);
        assert_eq!(
            std::fs::read(&deep_dest).expect("read extracted"),
            b"WINZIP_SECRET_CONTENT"
        );

        // NTFS junction ancestor MUST be rejected (`KB-07-04`).
        #[cfg(windows)]
        {
            let real_target = dir.path().join("real_dir");
            std::fs::create_dir(&real_target).expect("mkdir real");
            let junction_dir = dir.path().join("junc_dir");
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    junction_dir.to_str().expect("utf8"),
                    real_target.to_str().expect("utf8"),
                ])
                .output();
            if status.is_ok_and(|o| o.status.success()) {
                let junc_dest = junction_dir.join("nested").join("out.txt");
                let junc_err = arc
                    .extract_entry_to_disk_atomic(0, Some(pw), &junc_dest, false)
                    .expect_err("junction ancestor must be rejected");
                assert!(matches!(
                    junc_err,
                    ArchiveError::Crypto(CryptoError::SymlinkRejected { .. })
                ));
                assert!(!real_target.join("nested").exists());
                let _ = std::fs::remove_dir(&junction_dir);
            }
        }

        // UniversalArchive::wipe() MUST wipe ArchiveBackend::Zip as well (`KB-07-04`).
        arc.wipe();
        assert!(arc.entries().is_empty());
        assert!(arc.find_entry_index("secret/note.txt").is_none());
        assert!(arc.extract_entry_locked(0, Some(pw)).is_err());
    }

    fn encrypt_bytes_in_memory(
        plain: &[u8],
        password: &[u8],
        format: crate::FileFormat,
    ) -> Vec<u8> {
        let mut cursor = Cursor::new(plain);
        let mut out = Vec::new();
        crate::encrypt_stream(
            &mut cursor,
            &mut out,
            password,
            plain.len() as u64,
            format,
            None,
            |_, _| {},
        )
        .expect("encrypt stream");
        out
    }

    #[test]
    fn nested_containers_tfs2_store_zero_copy_and_deflate_same_and_distinct_passwords() {
        let pw_outer = b"NestedOuter#2026";
        let pw_distinct = b"NestedInnerDistinct!99";

        let inner_same_zip = build_zip_in_memory(
            &[("docs/store_secret.txt", b"STORE_ZERO_COPY_INNER_SECRET")],
            true,
        )
        .expect("inner same zip");
        let inner_same_tfs2 =
            encrypt_bytes_in_memory(&inner_same_zip, pw_outer, crate::FileFormat::Tfs2);

        let inner_dist_zip = build_zip_in_memory(
            &[("vault/distinct_secret.txt", b"DEFLATE_DISTINCT_PW_SECRET")],
            true,
        )
        .expect("inner dist zip");
        let inner_dist_tfs2 =
            encrypt_bytes_in_memory(&inner_dist_zip, pw_distinct, crate::FileFormat::Tfs2);

        // Outer ZIP with Store-packed `same.zip.tfs2` (zero-copy!) and outer `.7z` with
        // `other.zip.tfs2` (non-seekable solid backend -> forces bounded LockedBytes extraction
        // + shared CR-003 ArchiveRamBudget reservation & reclaim on pop!).
        let outer_store_zip =
            build_zip_in_memory(&[("same.zip.tfs2", inner_same_tfs2.as_slice())], false)
                .expect("outer store zip");
        let outer_solid_7z = build_7z_bytes(
            &[("other.zip.tfs2", inner_dist_tfs2.as_slice())],
            None,
            false,
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let store_path = dir.path().join("outer_store.zip.tfs2");
        let solid_7z_path = dir.path().join("outer_solid.7z.tfs2");
        crate::encrypt_bytes_to_tfs2_atomic(&outer_store_zip, &store_path, pw_outer, false, None)
            .expect("enc store outer");
        crate::encrypt_bytes_to_tfs2_atomic(&outer_solid_7z, &solid_7z_path, pw_outer, false, None)
            .expect("enc solid 7z outer");

        // 1. Store-packed nested `same.zip.tfs2` MUST use zero-copy SecureTfsStreamReader!
        let budget = Arc::new(ArchiveRamBudget::new(16 * 1024 * 1024));
        let outer_reader =
            crate::SecureRandomAccessReader::open(&store_path, pw_outer, None).expect("open outer");
        let root = UniversalArchive::open(
            SecureSeekSource::from_random_access(outer_reader),
            "outer_store.zip",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open root");
        let mut stack = NestedArchiveStack::new("outer_store.zip.tfs2", root);
        let creds_same = NestedContainerCredentials {
            passwords: &[pw_outer],
            pq_vault: None,
            cancel: None,
            allow_legacy_tfs1: false,
        };
        let push_res = stack
            .push_nested_with_credentials(0, &creds_same)
            .expect("push store nested tfs2");
        assert_eq!(push_res.unwrapped_container, Some(ContainerKind::Tfs2));
        assert!(
            push_res.zero_copy_streamed,
            "Store-packed nested TFS2 must stream via zero-copy SecureTfsStreamReader"
        );
        assert_eq!(stack.nesting_depth(), 1);
        assert_eq!(
            budget.used(),
            0,
            "zero-copy Store nested TFS2 must consume 0 RAM budget"
        );
        let inner_arc = &mut stack.current_mut().expect("child").archive;
        let idx = inner_arc
            .find_entry_index("docs/store_secret.txt")
            .expect("find store secret");
        assert_eq!(
            inner_arc
                .extract_entry_locked(idx, None)
                .expect("extract")
                .0
                .as_bytes(),
            b"STORE_ZERO_COPY_INNER_SECRET"
        );
        assert!(stack.pop_child());
        assert_eq!(stack.nesting_depth(), 0);
        assert_eq!(budget.used(), 0);

        // 2. Non-seekable outer `.7z.tfs2` containing `other.zip.tfs2` with distinct password:
        //    - Only outer password -> WrongPassword!
        //    - Candidate list with distinct password -> bounded RAM unwrap, charges budget, frees on pop!
        let outer_reader2 = crate::SecureRandomAccessReader::open(&solid_7z_path, pw_outer, None)
            .expect("open solid 7z outer");
        let root2 = UniversalArchive::open(
            SecureSeekSource::from_random_access(outer_reader2),
            "outer_solid.7z",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open root2");
        let mut stack2 = NestedArchiveStack::new("outer_solid.7z.tfs2", root2);
        let err_wrong = stack2
            .push_nested_with_credentials(0, &creds_same)
            .expect_err("wrong inner password must fail");
        assert!(matches!(err_wrong, ArchiveError::WrongPassword));
        assert_eq!(stack2.nesting_depth(), 0);
        assert_eq!(budget.used(), 0);

        let creds_both = NestedContainerCredentials {
            passwords: &[pw_outer, pw_distinct],
            pq_vault: None,
            cancel: None,
            allow_legacy_tfs1: false,
        };
        let push_res2 = stack2
            .push_nested_with_credentials(0, &creds_both)
            .expect("push deflate nested tfs2");
        assert_eq!(push_res2.unwrapped_container, Some(ContainerKind::Tfs2));
        assert!(!push_res2.zero_copy_streamed);
        assert!(budget.used() > 0);
        let inner_arc2 = &mut stack2.current_mut().expect("child2").archive;
        let idx2 = inner_arc2
            .find_entry_index("vault/distinct_secret.txt")
            .expect("find distinct secret");
        assert_eq!(
            inner_arc2
                .extract_entry_locked(idx2, None)
                .expect("extract2")
                .0
                .as_bytes(),
            b"DEFLATE_DISTINCT_PW_SECRET"
        );
        assert!(stack2.pop_child());
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn nested_containers_7z_tar_zst_tfs1_sos_tfs1_ssp1_age_and_extensionless() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pw = b"UniversalNested#2026";

        // 1. inner.7z.tfs2
        let raw_7z = build_7z_bytes(&[("inside_7z.txt", b"NESTED_7Z_OK")], None, false);
        let enc_7z = encrypt_bytes_in_memory(&raw_7z, pw, crate::FileFormat::Tfs2);

        // 2. inner.tar.zst.tfs2
        let raw_tar = build_tar_bytes(&[("inside_tzst.txt", b'0', b"NESTED_TAR_ZST_OK")]);
        let raw_tzst =
            ruzstd::encoding::compress_to_vec(raw_tar.as_slice(), CompressionLevel::Fastest);
        let enc_tzst = encrypt_bytes_in_memory(&raw_tzst, pw, crate::FileFormat::Tfs2);

        // 3. inner.zip.tfs1 (PcCryptor legacy TFS1 — must propagate TFS1 no-MAC open_mode!)
        let raw_tfs1_zip =
            build_zip_in_memory(&[("legacy.txt", b"NESTED_TFS1_OK")], true).expect("tfs1 zip");
        let enc_tfs1 = encrypt_bytes_in_memory(&raw_tfs1_zip, pw, crate::FileFormat::Tfs1);

        // 4. inner_sos.zip (SendOtherSocials legacy TFS1 with 0x7F tail quirk)
        let sos_plain = dir.path().join("sos_note.txt");
        std::fs::write(&sos_plain, b"NESTED_SOS_TFS1_OK").expect("write sos plain");
        let sos_path = dir.path().join("inner_sos.zip");
        crate::encrypt_file_to_sos_tfs1_compat_atomic(&sos_plain, &sos_path, pw, true, None)
            .expect("enc sos tfs1");
        let enc_sos = std::fs::read(&sos_path).expect("read sos");

        // 5. inner.ssp (PQ-B ML-KEM-1024 wrapping a .zip!)
        let kp = crate::PqKeyPair::generate(crate::PqSuite::PqB).expect("keygen pqb");
        let recipient_card = kp.public_card().clone();
        let mut pq_vault = crate::PqVault::default();
        pq_vault.own_keys.push(crate::VaultOwnKey {
            alias: String::from("NestedPQ"),
            created_at_epoch_ms: 1_798_122_620_000,
            keypair: kp,
        });
        let ssp_inner_zip = dir.path().join("ssp_bundle.zip");
        std::fs::write(
            &ssp_inner_zip,
            build_zip_in_memory(&[("pq_secret.txt", b"NESTED_SSP1_PQB_OK")], true)
                .expect("ssp zip"),
        )
        .expect("write ssp zip");
        let ssp_path = dir.path().join("inner.ssp");
        let ssp_opts = crate::Ssp1EncryptOptions {
            recipients: &[&recipient_card],
            content_type: crate::CONTENT_TYPE_FILE,
            include_recipient_hint: true,
            filename: "ssp_bundle.zip",
            mime_type: "application/zip",
            overwrite: true,
        };
        crate::encrypt_ssp1_file_atomic(&ssp_inner_zip, &ssp_path, &ssp_opts, None)
            .expect("enc ssp");
        let enc_ssp = std::fs::read(&ssp_path).expect("read ssp");

        // 6. inner.zip.age (passphrase) & inner_x25519.zip.age (X25519 identity)
        let age_zip =
            build_zip_in_memory(&[("age_pw.txt", b"NESTED_AGE_PW_OK")], true).expect("age pw zip");
        let enc_age_pw = crate::encrypt_age_bytes(
            &age_zip,
            &crate::AgeEncryptTarget::Passphrase {
                passphrase: pw,
                work_factor: crate::MIN_AGE_SCRYPT_WORK_FACTOR,
            },
            false,
        )
        .expect("enc age pw");

        let age_id = crate::AgeX25519Identity::generate().expect("age id");
        let age_rec = age_id.to_recipient();
        let age_id_str = age_id.to_bech32_zeroizing();
        let age_x_zip = build_zip_in_memory(&[("age_x.txt", b"NESTED_AGE_X25519_OK")], true)
            .expect("age x zip");
        let enc_age_x = crate::encrypt_age_bytes(
            &age_x_zip,
            &crate::AgeEncryptTarget::X25519(&[age_rec]),
            true, // ASCII armor!
        )
        .expect("enc age x25519");

        // 7. Extensionless `secret_blob` (TFS2 wrapping a .zip — magic detected!)
        let extless_zip =
            build_zip_in_memory(&[("magic.txt", b"NESTED_EXTLESS_OK")], true).expect("extless zip");
        let enc_extless = encrypt_bytes_in_memory(&extless_zip, pw, crate::FileFormat::Tfs2);

        let outer_zip = build_zip_in_memory(
            &[
                ("inner.7z.tfs2", enc_7z.as_slice()),
                ("inner.tar.zst.tfs2", enc_tzst.as_slice()),
                ("inner.zip.tfs1", enc_tfs1.as_slice()),
                ("inner_sos.zip", enc_sos.as_slice()),
                ("inner.ssp", enc_ssp.as_slice()),
                ("inner.zip.age", enc_age_pw.as_slice()),
                ("inner_x25519.zip.age", enc_age_x.as_slice()),
                ("secret_blob", enc_extless.as_slice()),
            ],
            false,
        )
        .expect("build outer zip");

        let budget = Arc::new(ArchiveRamBudget::new(32 * 1024 * 1024));
        let root = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&outer_zip)),
            "outer.zip",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open outer");
        let mut stack = NestedArchiveStack::new("outer.zip.tfs2", root);
        let creds = NestedContainerCredentials {
            passwords: &[pw, age_id_str.as_bytes()],
            pq_vault: Some(&pq_vault),
            cancel: None,
            allow_legacy_tfs1: true,
        };

        struct NestedContainerCase<'a> {
            entry_name: &'a str,
            exp_container: ContainerKind,
            exp_fmt: ArchiveFormat,
            inner_file: &'a str,
            exp_bytes: &'a [u8],
            expect_banner: bool,
        }

        let cases = [
            NestedContainerCase {
                entry_name: "inner.7z.tfs2",
                exp_container: ContainerKind::Tfs2,
                exp_fmt: ArchiveFormat::SevenZ,
                inner_file: "inside_7z.txt",
                exp_bytes: b"NESTED_7Z_OK",
                expect_banner: false,
            },
            NestedContainerCase {
                entry_name: "inner.tar.zst.tfs2",
                exp_container: ContainerKind::Tfs2,
                exp_fmt: ArchiveFormat::TarZst,
                inner_file: "inside_tzst.txt",
                exp_bytes: b"NESTED_TAR_ZST_OK",
                expect_banner: false,
            },
            NestedContainerCase {
                entry_name: "inner.zip.tfs1",
                exp_container: ContainerKind::Tfs1,
                exp_fmt: ArchiveFormat::Zip,
                inner_file: "legacy.txt",
                exp_bytes: b"NESTED_TFS1_OK",
                expect_banner: true,
            },
            NestedContainerCase {
                entry_name: "inner_sos.zip",
                exp_container: ContainerKind::SosTfs1,
                exp_fmt: ArchiveFormat::Zip,
                inner_file: "sos_note.txt",
                exp_bytes: b"NESTED_SOS_TFS1_OK",
                expect_banner: true,
            },
            NestedContainerCase {
                entry_name: "inner.ssp",
                exp_container: ContainerKind::Ssp1,
                exp_fmt: ArchiveFormat::Zip,
                inner_file: "pq_secret.txt",
                exp_bytes: b"NESTED_SSP1_PQB_OK",
                expect_banner: false,
            },
            NestedContainerCase {
                entry_name: "inner.zip.age",
                exp_container: ContainerKind::Age,
                exp_fmt: ArchiveFormat::Zip,
                inner_file: "age_pw.txt",
                exp_bytes: b"NESTED_AGE_PW_OK",
                expect_banner: false,
            },
            NestedContainerCase {
                entry_name: "inner_x25519.zip.age",
                exp_container: ContainerKind::Age,
                exp_fmt: ArchiveFormat::Zip,
                inner_file: "age_x.txt",
                exp_bytes: b"NESTED_AGE_X25519_OK",
                expect_banner: false,
            },
            NestedContainerCase {
                entry_name: "secret_blob",
                exp_container: ContainerKind::Tfs2,
                exp_fmt: ArchiveFormat::Zip,
                inner_file: "magic.txt",
                exp_bytes: b"NESTED_EXTLESS_OK",
                expect_banner: false,
            },
        ];

        for case in &cases {
            let entry_name = case.entry_name;
            let entry_idx = stack
                .current()
                .expect("root")
                .archive
                .find_entry_index(entry_name)
                .unwrap_or_else(|| panic!("missing outer entry {entry_name}"));
            let res = stack
                .push_nested_with_credentials(entry_idx, &creds)
                .unwrap_or_else(|e| panic!("failed to push {entry_name}: {e}"));
            assert_eq!(
                res.unwrapped_container,
                Some(case.exp_container),
                "container mismatch for {entry_name}"
            );
            assert_eq!(stack.nesting_depth(), 1);
            let child = &mut stack.current_mut().expect("child").archive;
            assert_eq!(
                child.format(),
                case.exp_fmt,
                "format mismatch for {entry_name}"
            );
            assert_eq!(
                child.open_mode().persistent_banner_ru().is_some(),
                case.expect_banner,
                "persistent banner expectation mismatch for {entry_name}"
            );
            let file_idx = child.find_entry_index(case.inner_file).unwrap_or_else(|| {
                panic!("missing inner file {} in {entry_name}", case.inner_file)
            });
            let (got, _) = child
                .extract_entry_locked(file_idx, None)
                .unwrap_or_else(|e| panic!("extract {} from {entry_name}: {e}", case.inner_file));
            assert_eq!(got.as_bytes(), case.exp_bytes);
            assert!(stack.pop_child());
            assert_eq!(stack.nesting_depth(), 0);
            assert_eq!(
                budget.used(),
                0,
                "RAM budget must return to 0 after popping {entry_name}"
            );
        }
    }

    #[test]
    fn nested_containers_negative_tampered_hmac_wrong_pw_depth_limit_budget_and_rar() {
        let pw = b"NegNested#2026";
        let inner_zip = build_zip_in_memory(&[("ok.txt", b"SAFE")], true).expect("inner zip");
        let mut tampered_tfs2 = encrypt_bytes_in_memory(&inner_zip, pw, crate::FileFormat::Tfs2);
        let flip_idx = tampered_tfs2.len() - 40;
        tampered_tfs2[flip_idx] ^= 0x80; // Corrupt ciphertext inside TFS2!

        let rar_tfs2 = encrypt_bytes_in_memory(
            b"Rar!\x1A\x07\x01\x00nested-rar",
            pw,
            crate::FileFormat::Tfs2,
        );

        // Test BOTH Store and Deflate tampered inner TFS2 + nested .rar.tfs2!
        for compress in [false, true] {
            let outer_zip = build_zip_in_memory(
                &[
                    ("tampered.zip.tfs2", tampered_tfs2.as_slice()),
                    ("nested.rar.tfs2", rar_tfs2.as_slice()),
                ],
                compress,
            )
            .expect("outer neg zip");
            let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
            let root = UniversalArchive::open(
                SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&outer_zip)),
                "outer_neg.zip",
                None,
                ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
                ArchiveLimits::default(),
                Arc::clone(&budget),
                None,
            )
            .expect("open outer neg");
            let mut stack = NestedArchiveStack::new("outer_neg.zip.tfs2", root);
            let creds = NestedContainerCredentials {
                passwords: &[pw],
                pq_vault: None,
                cancel: None,
                allow_legacy_tfs1: false,
            };

            // 1. Tampered TFS2 MUST reject HMAC BEFORE parsing inner ZIP!
            let t_err = stack
                .push_nested_with_credentials(0, &creds)
                .expect_err("tampered inner TFS2 must fail HMAC");
            assert!(
                matches!(
                    t_err,
                    ArchiveError::WrongPassword
                        | ArchiveError::Crypto(CryptoError::AuthenticationFailed)
                ),
                "unexpected error for tampered TFS2 (compress={compress}): {t_err:?}"
            );
            assert_eq!(stack.nesting_depth(), 0);
            assert_eq!(budget.used(), 0);

            // 2. Nested .rar.tfs2 MUST reject honestly with RarUnsupported!
            let r_err = stack
                .push_nested_with_credentials(1, &creds)
                .expect_err("nested rar.tfs2 must fail honestly");
            assert!(
                matches!(r_err, ArchiveError::RarUnsupported),
                "unexpected error for rar.tfs2 (compress={compress}): {r_err:?}"
            );
            assert_eq!(stack.nesting_depth(), 0);
            assert_eq!(budget.used(), 0);
        }

        // 3. 4-level nested encrypted containers (`l0 -> l1 -> l2 -> l3 -> l4`): depth 1..=3 PASS, depth 4 REJECTED!
        let l4_zip = build_zip_in_memory(&[("deep.txt", b"TOO_DEEP")], true).expect("l4");
        let l4_tfs2 = encrypt_bytes_in_memory(&l4_zip, pw, crate::FileFormat::Tfs2);
        let l3_zip = build_zip_in_memory(&[("l4.zip.tfs2", l4_tfs2.as_slice())], true).expect("l3");
        let l3_tfs2 = encrypt_bytes_in_memory(&l3_zip, pw, crate::FileFormat::Tfs2);
        let l2_zip = build_zip_in_memory(&[("l3.zip.tfs2", l3_tfs2.as_slice())], true).expect("l2");
        let l2_tfs2 = encrypt_bytes_in_memory(&l2_zip, pw, crate::FileFormat::Tfs2);
        let l1_zip = build_zip_in_memory(&[("l2.zip.tfs2", l2_tfs2.as_slice())], true).expect("l1");
        let l1_tfs2 = encrypt_bytes_in_memory(&l1_zip, pw, crate::FileFormat::Tfs2);
        let l0_zip = build_zip_in_memory(&[("l1.zip.tfs2", l1_tfs2.as_slice())], true).expect("l0");

        let budget = Arc::new(ArchiveRamBudget::new(16 * 1024 * 1024));
        let root_d = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&l0_zip)),
            "l0.zip",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open l0");
        let mut stack_d = NestedArchiveStack::new("l0.zip.tfs2", root_d);
        let creds = NestedContainerCredentials {
            passwords: &[pw],
            pq_vault: None,
            cancel: None,
            allow_legacy_tfs1: false,
        };
        for depth in 1..=3 {
            stack_d
                .push_nested_with_credentials(0, &creds)
                .unwrap_or_else(|e| panic!("depth {depth} must succeed: {e}"));
            assert_eq!(stack_d.nesting_depth(), depth);
        }
        let d4_err = stack_d
            .push_nested_with_credentials(0, &creds)
            .expect_err("depth 4 must be rejected");
        assert!(matches!(
            d4_err,
            ArchiveError::NestingDepthExceeded { max_depth: 3 }
        ));
        while stack_d.pop_child() {}
        assert_eq!(budget.used(), 0);

        // 4. Shared CR-003 ArchiveRamBudget cap rejects oversized non-zero-copy nested container cleanly!
        let tiny_budget = Arc::new(ArchiveRamBudget::new(128));
        let l0_7z = build_7z_bytes(&[("l1.zip.tfs2", l1_tfs2.as_slice())], None, false);
        let root_b = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&l0_7z)),
            "l0.7z",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            Arc::clone(&tiny_budget),
            None,
        )
        .expect("open tiny budget root");
        let mut stack_b = NestedArchiveStack::new("l0.7z.tfs2", root_b);
        let b_err = stack_b
            .push_nested_with_credentials(0, &creds)
            .expect_err("tiny budget must reject nested unwrap");
        assert!(matches!(b_err, ArchiveError::RamBudgetExceeded { .. }));
        assert_eq!(tiny_budget.used(), 0);
    }

    #[test]
    fn nested_containers_kb0801_corrupted_suffixed_nested_archives_fail_closed_store_and_deflate() {
        let pw = b"Kb0801CoreFailClosed#2026";
        let valid_inner_zip =
            build_zip_in_memory(&[("ok.txt", b"PLAIN_ZIP_DISGUISED")], true).expect("inner zip");
        let valid_tfs2 = encrypt_bytes_in_memory(&valid_inner_zip, pw, crate::FileFormat::Tfs2);
        let mut corrupt_ver_tfs2 = valid_tfs2.clone();
        corrupt_ver_tfs2[4] = 0x02;
        let trunc_tfs2 = valid_tfs2[..valid_tfs2.len() - 1].to_vec();
        let corrupt_age = b"age-encryption.org/v99\nbad-header".to_vec();

        // Even if someone places a raw plain ZIP inside an entry named `.zip.tfs2` (wrong magic!),
        // it MUST fail closed with Crypto(InvalidMagic) instead of bypassing container encryption!
        for compress in [false, true] {
            let outer = build_zip_in_memory(
                &[
                    ("01_ver.zip.tfs2", corrupt_ver_tfs2.as_slice()),
                    ("02_trunc.zip.tfs2", trunc_tfs2.as_slice()),
                    ("03_hdr.zip.age", corrupt_age.as_slice()),
                    ("04_plain_disguised.zip.tfs2", valid_inner_zip.as_slice()),
                ],
                compress,
            )
            .expect("outer");
            let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
            let root = UniversalArchive::open(
                SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&outer)),
                "outer.zip",
                None,
                ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
                ArchiveLimits::default(),
                Arc::clone(&budget),
                None,
            )
            .expect("open outer");
            let mut stack = NestedArchiveStack::new("outer.zip.tfs2", root);
            let creds = NestedContainerCredentials {
                passwords: &[pw],
                pq_vault: None,
                cancel: None,
                allow_legacy_tfs1: false,
            };

            assert!(matches!(
                stack.push_nested_with_credentials(0, &creds),
                Err(ArchiveError::Crypto(CryptoError::UnsupportedVersion {
                    format: "TFS2",
                    version: 2
                }))
            ));
            assert!(matches!(
                stack.push_nested_with_credentials(1, &creds),
                Err(ArchiveError::Crypto(CryptoError::InvalidFormat {
                    format: "TFS2",
                    ..
                }))
            ));
            assert!(matches!(
                stack.push_nested_with_credentials(2, &creds),
                Err(ArchiveError::Crypto(CryptoError::InvalidFormat {
                    format: "age",
                    ..
                }))
            ));
            assert!(matches!(
                stack.push_nested_with_credentials(3, &creds),
                Err(ArchiveError::Crypto(CryptoError::InvalidMagic { .. }))
            ));
            assert_eq!(stack.nesting_depth(), 0);
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn extract_entry_to_disk_atomic_cancellable_aborts_cleanly_without_tmp_leaks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zip_bytes = build_zip_in_memory(&[("secret/doc.txt", b"CANCEL_EXTRACT_PAYLOAD")], true)
            .expect("zip");
        let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
        let mut archive = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&zip_bytes)),
            "cancel_test.zip",
            None,
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("open archive");

        let dest = dir.path().join("extracted.txt");
        let cancelled = AtomicBool::new(true);
        let err = archive
            .extract_entry_to_disk_atomic_cancellable(0, None, &dest, false, Some(&cancelled))
            .expect_err("pre-cancelled extraction must abort");
        assert!(matches!(err, ArchiveError::Crypto(CryptoError::Cancelled)));
        assert!(!dest.exists());
        assert_eq!(std::fs::read_dir(dir.path()).expect("read_dir").count(), 0);

        let active = AtomicBool::new(false);
        let (written, weak_banner) = archive
            .extract_entry_to_disk_atomic_cancellable(0, None, &dest, false, Some(&active))
            .expect("uncancelled extraction succeeds");
        assert_eq!(written, 22);
        assert!(weak_banner.is_none());
        assert_eq!(
            std::fs::read(&dest).expect("read extracted"),
            b"CANCEL_EXTRACT_PAYLOAD"
        );
    }

    #[test]
    fn ext02_solid_sevenz_single_pass_verify_and_tar_verify_are_cancellable() {
        // 1. Solid 7z with 64 files verified in O(N) single pass and cancellable via AtomicBool.
        let mut raw_7z = Vec::new();
        {
            let mut cursor = std::io::Cursor::new(&mut raw_7z);
            let mut writer = sevenz_rust2::ArchiveWriter::new(&mut cursor).expect("7z writer");
            let mut entries = Vec::new();
            let mut readers: Vec<sevenz_rust2::SourceReader<std::io::Cursor<Vec<u8>>>> = Vec::new();
            for i in 0..64usize {
                let mut e = sevenz_rust2::ArchiveEntry::new();
                e.name = format!("solid/f_{i:03}.txt");
                e.is_directory = false;
                let data = vec![(i as u8).wrapping_add(0x30); 4096];
                e.size = data.len() as u64;
                e.has_stream = true;
                entries.push(e);
                readers.push(sevenz_rust2::SourceReader::new(std::io::Cursor::new(data)));
            }
            writer
                .push_archive_entries(entries, readers)
                .expect("push solid 7z");
            writer.finish().expect("finish 7z");
        }
        let budget = Arc::new(ArchiveRamBudget::new(32 * 1024 * 1024));
        let mut sz_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&raw_7z)),
            "solid_ext02.7z",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open solid 7z");

        let cancelled = AtomicBool::new(true);
        let cancel_err = sz_arc
            .verify_integrity_with_passwords(&[], Some(&cancelled))
            .expect_err("cancelled 7z verify must fail with Cancelled");
        assert!(matches!(
            cancel_err,
            ArchiveError::Crypto(CryptoError::Cancelled)
        ));

        let active = AtomicBool::new(false);
        let report = sz_arc
            .verify_integrity_with_passwords(&[], Some(&active))
            .expect("single-pass solid 7z verify must succeed");
        assert_eq!(report.verified_entries, 64);
        assert_eq!(report.skipped_encrypted_entries, 0);

        // 2. TAR integrity verification obeys cooperative cancellation.
        let tar_bytes = build_tar_bytes(&[("a.txt", b'0', b"HELLO_TAR_CANCEL")]);
        let mut tar_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&tar_bytes)),
            "test_ext02.tar",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("open tar");
        let tar_cancel_err = tar_arc
            .verify_integrity_with_passwords(&[], Some(&cancelled))
            .expect_err("cancelled TAR verify must abort");
        assert!(matches!(
            tar_cancel_err,
            ArchiveError::Crypto(CryptoError::Cancelled)
        ));
        let tar_ok = tar_arc
            .verify_integrity_with_passwords(&[], Some(&active))
            .expect("uncancelled TAR verify succeeds");
        assert_eq!(tar_ok.verified_entries, 1);
    }

    #[test]
    fn ext28_parse_tar_number_rejects_negative_and_u64_overflow_gnu_base256() {
        // Negative GNU base-256 (bit 6 set, e.g., 0xFF...FE = -2) must fail closed.
        let neg = [
            0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        ];
        assert!(matches!(
            parse_tar_number(&neg),
            Err(ArchiveError::CorruptedArchive { .. })
        ));

        // Positive > 64-bit GNU base-256 (2^72 + 1) must fail closed instead of wrapping modulo 2^64.
        let overflow = [
            0x80u8, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ];
        assert!(matches!(
            parse_tar_number(&overflow),
            Err(ArchiveError::CorruptedArchive { .. })
        ));

        // Valid 64-bit GNU base-256 (`0x0000_0001_0000_0000` = 4 GiB) still parses cleanly.
        let valid = [
            0x80u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            parse_tar_number(&valid).expect("valid 4 GiB base-256"),
            1u64 << 32
        );
    }

    #[test]
    fn ext_final_07_extract_entry_locked_cancellable_honors_cancel_for_zip_tar_and_7z() {
        let cancelled = AtomicBool::new(true);
        let budget = Arc::new(ArchiveRamBudget::new(32 * 1024 * 1024));

        // 1. ZIP
        let zip_raw =
            build_zip_in_memory(&[("hello.txt", b"ZIP_CANCEL_PAYLOAD")], true).expect("build zip");
        let mut zip_arc = UniversalArchive::open_cancellable(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&zip_raw)),
            "c.zip",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open zip");
        assert!(matches!(
            zip_arc.extract_entry_locked_cancellable(0, None, Some(&cancelled)),
            Err(ArchiveError::Crypto(CryptoError::Cancelled))
        ));

        // 2. TAR
        let tar_raw = build_tar_bytes(&[("hello.txt", b'0', b"TAR_CANCEL_PAYLOAD")]);
        let mut tar_arc = UniversalArchive::open_cancellable(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&tar_raw)),
            "c.tar",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open tar");
        assert!(matches!(
            tar_arc.extract_entry_locked_cancellable(0, None, Some(&cancelled)),
            Err(ArchiveError::Crypto(CryptoError::Cancelled))
        ));

        // 3. 7z
        let sz_raw = build_7z_bytes(&[("hello.txt", b"SEVENZ_CANCEL_PAYLOAD")], None, false);
        let mut sz_arc = UniversalArchive::open_cancellable(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&sz_raw)),
            "c.7z",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("open 7z");
        assert!(matches!(
            sz_arc.extract_entry_locked_cancellable(0, None, Some(&cancelled)),
            Err(ArchiveError::Crypto(CryptoError::Cancelled))
        ));
        assert!(matches!(
            UniversalArchive::open_cancellable(
                SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&sz_raw)),
                "c.7z",
                None,
                ArchiveOpenMode::PlainOptIn,
                ArchiveLimits::default(),
                budget,
                Some(&cancelled),
            ),
            Err(ArchiveError::Crypto(CryptoError::Cancelled))
        ));
    }

    #[test]
    fn ext_final_24_tar_pax_size_and_mtime_preserved_across_gnu_long_name_header() {
        let payload = b"PAX_PLUS_GNU_LONGNAME_OK_PAYLOAD_123456";
        let pax_body = format!(
            "{} size={}\n{} mtime=1700000123\n",
            format!("size={}\n", payload.len()).len() + 3,
            payload.len(),
            "mtime=1700000123\n".len() + 3
        );
        // Compute exact PAX record lengths (len + ' ' + key=val + '\n').
        let mut pax_rec = String::new();
        for kv in [
            format!("size={}", payload.len()),
            String::from("mtime=1700000123"),
        ] {
            let mut n = kv.len() + 3;
            loop {
                let s = format!("{n} {kv}\n");
                if s.len() == n {
                    pax_rec.push_str(&s);
                    break;
                }
                n = s.len();
            }
        }
        let _ = pax_body;
        let long_name = format!("deep/{}_long_pax_gnu_target.txt\0", "a".repeat(110));
        let tar_raw = build_tar_bytes(&[
            ("PaxHeaders/entry", b'x', pax_rec.as_bytes()),
            ("././@LongLink", b'L', long_name.as_bytes()),
            ("truncated_short", b'0', payload),
        ]);
        let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
        let mut arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&tar_raw)),
            "pax_gnu.tar",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("PAX x followed by GNU L must parse cleanly");
        assert_eq!(arc.entries().len(), 1);
        assert_eq!(
            arc.entries()[0].path.as_str(),
            long_name.trim_end_matches('\0')
        );
        assert_eq!(arc.entries()[0].uncompressed_size, payload.len() as u64);
        assert_eq!(arc.entries()[0].modified_unix_secs, Some(1_700_000_123));
        let (extracted, _) = arc.extract_entry_locked(0, None).expect("extract");
        assert_eq!(extracted.as_bytes(), payload);
    }

    #[test]
    fn ext_final_25_sevenz_rejects_unix_fifo_char_block_socket_and_symlink_modes() {
        for special_mode in [0o010_000u32, 0o020_000, 0o060_000, 0o120_000, 0o140_000] {
            let mut e = sevenz_rust2::ArchiveEntry::new_file("special_node");
            e.has_windows_attributes = true;
            e.windows_attributes = (special_mode | 0o644) << 16;
            assert!(
                is_sevenz_symlink(&e),
                "Unix special mode 0o{special_mode:06o} must be rejected in 7z CR-003 guard"
            );
        }
        let mut reg = sevenz_rust2::ArchiveEntry::new_file("regular.txt");
        reg.has_windows_attributes = true;
        reg.windows_attributes = 0o100_644u32 << 16;
        assert!(
            !is_sevenz_symlink(&reg),
            "regular Unix file must be allowed"
        );
    }

    #[test]
    fn kb_12_04_compressed_tar_cancels_mid_entry_decompression_in_64k_chunks() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write as _;

        // Build a 1 MiB semi-incompressible payload (low ratio ~4:1 so ratio guard never fires)
        // compressed with gzip, and flip `cancel` deterministically after the first 64 KiB inflate.
        let total_plain = 1024 * 1024usize;
        let mut plain = vec![0u8; total_plain];
        let mut st = 0x1234_5678_9ABC_DEF0u64;
        for (i, b) in plain.iter_mut().enumerate() {
            if i % 4 == 0 {
                st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *b = (st >> 56) as u8;
            } else {
                *b = b'A';
            }
        }
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::fast());
        gz_enc.write_all(&plain).expect("gz write");
        let gz_bytes = gz_enc.finish().expect("gz finish");

        struct CancelOnSecondChunkReader<R> {
            inner: R,
            cancel: Arc<AtomicBool>,
            reads: usize,
            emitted: usize,
        }

        impl<R: Read> Read for CancelOnSecondChunkReader<R> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                assert!(
                    buf.len() <= 64 * 1024,
                    "BoundedStreamDecoder must cap inner read slice to <= 64 KiB (got {})",
                    buf.len()
                );
                let n = self.inner.read(buf)?;
                self.reads += 1;
                self.emitted += n;
                if self.emitted >= 64 * 1024 {
                    self.cancel.store(true, Ordering::Release);
                }
                Ok(n)
            }
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let comp_counter = Arc::new(AtomicU64::new(gz_bytes.len() as u64));
        let gz_dec = GzDecoder::new(io::Cursor::new(gz_bytes));
        let trigger = CancelOnSecondChunkReader {
            inner: gz_dec,
            cancel: Arc::clone(&cancel),
            reads: 0,
            emitted: 0,
        };
        let mut bounded =
            BoundedStreamDecoder::new(trigger, comp_counter, 8 * 1024 * 1024, 100, Some(&cancel));
        let res = read_tar_stream_entry_chunked(&mut bounded, total_plain, Some(&cancel));
        assert!(
            matches!(res, Err(ArchiveError::Crypto(CryptoError::Cancelled))),
            "compressed TAR extraction must abort mid-entry with Cancelled, got {res:?}"
        );
        assert!(
            bounded.decompressed_total < 256 * 1024,
            "mid-entry cancel must stop well before full 1 MiB inflation (inflated={})",
            bounded.decompressed_total
        );
    }

    #[test]
    fn kb_12_06_tar_pax_preserved_across_gnu_k_and_solaris_x_meta_headers() {
        let payload = b"PAX_PLUS_K_AND_X_META_OK_PAYLOAD_98765";
        let make_pax = |kvs: &[String]| -> Vec<u8> {
            let mut out = String::new();
            for kv in kvs {
                let mut n = kv.len() + 3;
                loop {
                    let s = format!("{n} {kv}\n");
                    if s.len() == n {
                        out.push_str(&s);
                        break;
                    }
                    n = s.len();
                }
            }
            out.into_bytes()
        };
        let pax_x = make_pax(&[
            format!("size={}", payload.len()),
            String::from("mtime=1700000456"),
            String::from("path=dir/pax_preserved_across_k_x.txt"),
        ]);
        let solaris_x = make_pax(&[String::from("comment=solaris_ext")]);
        let tar_raw = build_tar_bytes(&[
            ("PaxHeaders/entry", b'x', &pax_x),
            ("././@LongLink", b'K', b"ignored_long_link_target\0"),
            ("SolarisExt/entry", b'X', &solaris_x),
            ("short_name.txt", b'0', payload),
        ]);
        let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
        let mut arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&tar_raw)),
            "pax_kx.tar",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("PAX x followed by GNU K and Solaris X must parse cleanly");
        assert_eq!(arc.entries().len(), 1);
        assert_eq!(
            arc.entries()[0].path.as_str(),
            "dir/pax_preserved_across_k_x.txt"
        );
        assert_eq!(arc.entries()[0].uncompressed_size, payload.len() as u64);
        assert_eq!(arc.entries()[0].modified_unix_secs, Some(1_700_000_456));
        let (extracted, _) = arc.extract_entry_locked(0, None).expect("extract");
        assert_eq!(extracted.as_bytes(), payload);
    }

    #[test]
    fn ext_p2_01_cancellable_writer_write_all_and_zip_extract_cancel_without_livelock_or_tmp() {
        let cancel = AtomicBool::new(true);
        let mut sink = CancellableWriter {
            inner: Vec::<u8>::new(),
            cancel: Some(&cancel),
        };
        let err = sink
            .write_all(b"streaming payload")
            .expect_err("CancellableWriter::write_all must fail immediately on cancel=true");
        assert_ne!(
            err.kind(),
            io::ErrorKind::Interrupted,
            "EXT-P2-01: CancellableWriter::write must not return Interrupted"
        );
        let flush_err = sink
            .flush()
            .expect_err("CancellableWriter::flush must fail immediately on cancel=true");
        assert_ne!(flush_err.kind(), io::ErrorKind::Interrupted);

        // Deterministic Trigger 2: flip `cancel` strictly inside `Read::read` (between
        // `check_zip_cancel` and `writer.write_all`), verifying `CancellableWriter` breaks
        // out of `write_all` immediately with `ZipError::Cancelled`.
        struct FlipCancelDuringRead {
            inner: Cursor<Vec<u8>>,
            cancel: Arc<AtomicBool>,
            reads: usize,
            armed: Arc<AtomicBool>,
        }
        impl Read for FlipCancelDuringRead {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.inner.read(buf)?;
                if self.armed.load(Ordering::Acquire) && n > 0 {
                    self.reads += 1;
                    if self.reads >= 1 {
                        self.cancel.store(true, Ordering::Release);
                    }
                }
                Ok(n)
            }
        }
        impl Seek for FlipCancelDuringRead {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.inner.seek(pos)
            }
        }

        let payload = vec![0xA5u8; 192 * 1024];
        let zip_raw =
            crate::build_zip_in_memory(&[("streamed.bin", &payload)], false).expect("build zip");
        let cancel_arc = Arc::new(AtomicBool::new(false));
        let armed = Arc::new(AtomicBool::new(false));
        let mut zip = StreamingZipArchive::open(
            FlipCancelDuringRead {
                inner: Cursor::new(zip_raw.to_vec()),
                cancel: Arc::clone(&cancel_arc),
                reads: 0,
                armed: Arc::clone(&armed),
            },
            StreamingZipLimits::default(),
        )
        .expect("open zip");
        armed.store(true, Ordering::Release);
        let mut cwriter = CancellableWriter {
            inner: Vec::<u8>::new(),
            cancel: Some(&cancel_arc),
        };
        let zip_err = zip
            .stream_entry_to_writer_cancellable(0, None, &mut cwriter, Some(&cancel_arc))
            .expect_err("mid-write_all cancel must abort immediately");
        assert!(
            matches!(zip_err, ZipError::Cancelled),
            "expected ZipError::Cancelled, got {zip_err:?}"
        );

        // End-to-end `extract_entry_to_disk_atomic_cancellable` with cancel leaves 0 `.tmp` files.
        let dir = tempfile::tempdir().expect("tempdir");
        let out_file = dir.path().join("extracted.bin");
        let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
        let mut arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&zip_raw)),
            "plain.zip",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("open universal zip");
        let cancel_disk = AtomicBool::new(true);
        let disk_err = arc
            .extract_entry_to_disk_atomic_cancellable(0, None, &out_file, true, Some(&cancel_disk))
            .expect_err("cancelled disk extract must fail with Cancelled");
        assert!(
            matches!(disk_err, ArchiveError::Crypto(CryptoError::Cancelled)),
            "expected ArchiveError::Crypto(CryptoError::Cancelled), got {disk_err:?}"
        );
        assert!(!out_file.exists());
        assert_eq!(
            std::fs::read_dir(dir.path()).expect("read_dir").count(),
            0,
            "EXT-P2-01: zero .tmp files may remain after cancelled ZIP extraction"
        );
    }

    #[test]
    fn ext_p2_04_nested_unauth_tfs1_and_sos_tfs1_propagate_cancelled_not_wrong_password() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inner_zip =
            crate::build_zip_in_memory(&[("note.txt", b"secret")], false).expect("build inner zip");
        let pw = b"ExtP204NestedPass#2026";

        // 1. Nested PcCryptor TFS1 via `open_nested_tfs_stream_archive` AND `unwrap_and_open_nested_locked_container`.
        let mut tfs1_bytes = Vec::new();
        let salt = [0x42u8; crate::kdf::SALT_LEN];
        crate::format::encrypt_tfs1_stream_with_salt(
            &mut Cursor::new(&inner_zip),
            &mut tfs1_bytes,
            pw,
            &salt,
            inner_zip.len() as u64,
            None,
            |_, _| {},
        )
        .expect("encrypt tfs1");

        // 2. Nested SendOtherSocials Legacy TFS1 via `unwrap_and_open_nested_locked_container`.
        let sos_path = dir.path().join("inner_sos.zip");
        crate::sos_tfs1::encrypt_sos_tfs1_compat_atomic(
            &[("note.txt", b"secret")],
            &sos_path,
            pw,
            true,
            None,
        )
        .expect("encrypt sos tfs1");
        let sos_bytes = std::fs::read(&sos_path).expect("read sos");

        let budget = Arc::new(ArchiveRamBudget::new(16 * 1024 * 1024));
        let cancel = AtomicBool::new(true);
        let pws: [&[u8]; 1] = [pw];
        let creds = NestedContainerCredentials {
            passwords: &pws,
            pq_vault: None,
            cancel: Some(&cancel),
            allow_legacy_tfs1: true,
        };

        let stream_src = SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&tfs1_bytes));
        let Err(err_stream) = open_nested_tfs_stream_archive(
            &stream_src,
            ContainerKind::Tfs1,
            "inner.zip.tfs1",
            ArchiveLimits::default(),
            &creds,
            &budget,
        ) else {
            panic!("cancelled nested TFS1 stream must fail with Cancelled");
        };
        assert!(
            matches!(err_stream, ArchiveError::Crypto(CryptoError::Cancelled)),
            "EXT-P2-04: expected Cancelled for streamed TFS1, got {err_stream:?}"
        );

        let tfs1_lease = budget
            .try_reserve(tfs1_bytes.len() as u64)
            .expect("reserve tfs1");
        let Err(err_locked_tfs1) = unwrap_and_open_nested_locked_container(
            LockedBytes::from_slice(&tfs1_bytes),
            tfs1_lease,
            ContainerKind::Tfs1,
            "inner.zip.tfs1",
            ArchiveLimits::default(),
            &creds,
            &budget,
        ) else {
            panic!("cancelled locked TFS1 must fail with Cancelled");
        };
        assert!(
            matches!(
                err_locked_tfs1,
                ArchiveError::Crypto(CryptoError::Cancelled)
            ),
            "EXT-P2-04: expected Cancelled for locked TFS1, got {err_locked_tfs1:?}"
        );

        let sos_lease = budget
            .try_reserve(sos_bytes.len() as u64)
            .expect("reserve sos");
        let Err(err_locked_sos) = unwrap_and_open_nested_locked_container(
            LockedBytes::from_slice(&sos_bytes),
            sos_lease,
            ContainerKind::SosTfs1,
            "inner_sos.zip",
            ArchiveLimits::default(),
            &creds,
            &budget,
        ) else {
            panic!("cancelled locked SosTfs1 must fail with Cancelled");
        };
        assert!(
            matches!(err_locked_sos, ArchiveError::Crypto(CryptoError::Cancelled)),
            "EXT-P2-04: expected Cancelled for locked SosTfs1, got {err_locked_sos:?}"
        );

        // 2b. Verify inner unauthenticated open helper propagates `Cancelled` directly
        //     (strictly exercising the post-decrypt `open_archive_source_with_passwords` branch).
        let unauth_cancel_outcome = try_open_unwrapped_unauth_nested_archive(
            LockedBytes::from_slice(&inner_zip),
            ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs1),
            "inner.zip",
            ArchiveLimits::default(),
            &creds,
            &budget,
        );
        assert!(
            matches!(
                unauth_cancel_outcome,
                UnauthNestedOpenOutcome::Fatal(ArchiveError::Crypto(CryptoError::Cancelled))
            ),
            "EXT-P2-04: inner unauth archive cancel must yield Fatal(Cancelled), not WrongPassword"
        );

        // 3. Also verify `BoundedStreamDecoder::read` returns non-Interrupted error on cancel.
        let comp = Arc::new(AtomicU64::new(16));
        let mut bdec =
            BoundedStreamDecoder::new(Cursor::new(vec![0u8; 64]), comp, 1024, 100, Some(&cancel));
        let mut buf = [0u8; 32];
        let rd_err = bdec
            .read(&mut buf)
            .expect_err("BoundedStreamDecoder::read must fail immediately on cancel=true");
        assert_ne!(rd_err.kind(), io::ErrorKind::Interrupted);
        assert!(matches!(
            bdec.take_limit_error(),
            Some(ArchiveError::Crypto(CryptoError::Cancelled))
        ));
    }

    #[test]
    fn crt2_m4_sevenz_rejects_spoofed_inflated_pack_sizes_header() {
        // Build a tiny real `.7z` with uncompressed Header (`0x01`), then patch `PackInfo.pack_sizes[0]`
        // to claim `256_000_000` bytes inside a <4 KiB archive and recompute both `.7z` CRCs.
        let payload = vec![b'Z'; 4096];
        let raw_7z = build_7z_bytes(&[("bomb.bin", &payload)], None, false);
        assert!(raw_7z.len() < 4096, "tiny fixture expected");

        let next_hdr_off =
            usize::try_from(u64::from_le_bytes(raw_7z[12..20].try_into().expect("off")))
                .expect("off usize");
        let next_hdr_sz =
            usize::try_from(u64::from_le_bytes(raw_7z[20..28].try_into().expect("sz")))
                .expect("sz usize");
        let hdr_start = 32 + next_hdr_off;
        let orig_hdr = &raw_7z[hdr_start..hdr_start + next_hdr_sz];

        // Locate `[0x01 (kHeader), 0x04 (kMainStreamsInfo), 0x06 (kPackInfo), 0x00 (pack_pos), 0x01 (num_pack_streams), 0x09 (kSize)]`.
        let pattern = [0x01u8, 0x04, 0x06, 0x00, 0x01, 0x09];
        let pat_pos = orig_hdr
            .windows(pattern.len())
            .position(|w| w == pattern)
            .expect("uncompressed 7z PackInfo header pattern");
        let size_field_pos = pat_pos + pattern.len();
        // Original single-byte encoded pack_size (< 128) is 1 byte (or 2 bytes if 0x80..0xBF).
        let orig_first = orig_hdr[size_field_pos];
        let orig_varint_len = usize::try_from(orig_first.leading_ones()).expect("ones") + 1;

        // 7z multi-byte u64 for `256_000_000` (`0x0F42_4000`): 4 leading ones (`0xF0`) + 4 LE bytes.
        let spoofed_pack_size: u64 = 256_000_000;
        let spoofed_varint = [
            0xF0u8,
            (spoofed_pack_size & 0xFF) as u8,
            ((spoofed_pack_size >> 8) & 0xFF) as u8,
            ((spoofed_pack_size >> 16) & 0xFF) as u8,
            ((spoofed_pack_size >> 24) & 0xFF) as u8,
        ];

        let mut patched_hdr = Vec::with_capacity(orig_hdr.len() + 8);
        patched_hdr.extend_from_slice(&orig_hdr[..size_field_pos]);
        patched_hdr.extend_from_slice(&spoofed_varint);
        patched_hdr.extend_from_slice(&orig_hdr[size_field_pos + orig_varint_len..]);

        let mut spoofed_7z = Vec::with_capacity(hdr_start + patched_hdr.len());
        spoofed_7z.extend_from_slice(&raw_7z[..hdr_start]);
        spoofed_7z.extend_from_slice(&patched_hdr);

        // Update NextHeaderSize, NextHeaderCRC, and StartHeaderCRC.
        let new_hdr_sz = u64::try_from(patched_hdr.len()).expect("hdr len u64");
        let new_hdr_crc = crc32fast::hash(&patched_hdr);
        spoofed_7z[20..28].copy_from_slice(&new_hdr_sz.to_le_bytes());
        spoofed_7z[28..32].copy_from_slice(&new_hdr_crc.to_le_bytes());
        let new_start_crc = crc32fast::hash(&spoofed_7z[12..32]);
        spoofed_7z[8..12].copy_from_slice(&new_start_crc.to_le_bytes());

        // Confirm upstream `sevenz_rust2` parses the spoofed header with `pack_sizes[0] == 256_000_000`.
        let upstream = SevenZReader::new_with_memory_limit(
            Cursor::new(spoofed_7z.as_slice()),
            SevenZPassword::empty(),
            DEFAULT_ARCHIVE_DECODER_MEM_KB,
        )
        .expect("upstream sevenz-rust2 accepts spoofed pack_sizes header");
        assert_eq!(upstream.archive().pack_sizes(), &[spoofed_pack_size]);
        drop(upstream);

        // PcCryptor `UniversalArchive::open` MUST reject it fail-closed with `CorruptedArchive`.
        let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
        let err = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&spoofed_7z)),
            "spoofed_bomb.7z",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .err()
        .expect("spoofed PackInfo.pack_sizes > source_len MUST fail closed");
        assert!(
            matches!(err, ArchiveError::CorruptedArchive { .. }),
            "expected CorruptedArchive on spoofed 7z pack_sizes, got: {err:?}"
        );
    }

    #[test]
    fn crt3_m1_sevenz_rejects_unnamed_and_trailing_slash_streamed_solid_decoys() {
        let build_solid_decoy_7z = |decoy_name: &str, decoy_is_dir: bool| -> Vec<u8> {
            let mut raw_7z = Vec::new();
            let mut cursor = Cursor::new(&mut raw_7z);
            let mut writer = SzWriter::new(&mut cursor).expect("7z writer");
            writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::LZMA2)]);

            let decoy_data = vec![0u8; 128 * 1024];
            let mut decoy = SzEntry::new();
            decoy.name = String::from(decoy_name);
            decoy.is_directory = decoy_is_dir;
            decoy.has_stream = true;
            decoy.size = decoy_data.len() as u64;

            let ok_data = b"VALID_SOLID_PAYLOAD".to_vec();
            let mut ok_entry = SzEntry::new();
            ok_entry.name = String::from("ok.txt");
            ok_entry.is_directory = false;
            ok_entry.has_stream = true;
            ok_entry.size = ok_data.len() as u64;

            writer
                .push_archive_entries(
                    vec![decoy, ok_entry],
                    vec![
                        sevenz_rust2::SourceReader::new(Cursor::new(decoy_data)),
                        sevenz_rust2::SourceReader::new(Cursor::new(ok_data)),
                    ],
                )
                .expect("push solid 7z decoy + ok");
            writer.finish().expect("finish 7z");
            raw_7z
        };

        // 1. Unnamed (`""`) streamed solid decoy MUST fail closed with CorruptedArchive.
        let unnamed_7z = build_solid_decoy_7z("", false);
        let upstream_unnamed = SevenZReader::new_with_memory_limit(
            Cursor::new(unnamed_7z.as_slice()),
            SevenZPassword::empty(),
            DEFAULT_ARCHIVE_DECODER_MEM_KB,
        )
        .expect("upstream parses unnamed streamed solid entry");
        assert!(upstream_unnamed.archive().files[0].name().is_empty());
        assert!(upstream_unnamed.archive().files[0].has_stream());
        assert_eq!(upstream_unnamed.archive().files[0].size(), 128 * 1024);
        drop(upstream_unnamed);

        let budget = Arc::new(ArchiveRamBudget::new(8 * 1024 * 1024));
        let err_unnamed = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&unnamed_7z)),
            "unnamed_decoy.7z",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .err()
        .expect("unnamed streamed solid 7z decoy MUST fail closed");
        assert!(
            matches!(err_unnamed, ArchiveError::CorruptedArchive { .. }),
            "expected CorruptedArchive on unnamed streamed 7z decoy, got: {err_unnamed:?}"
        );

        // 2. Trailing-slash (`"pad/"`) streamed solid decoy MUST fail closed with CorruptedArchive.
        let slash_7z = build_solid_decoy_7z("pad/", false);
        let upstream_slash = SevenZReader::new_with_memory_limit(
            Cursor::new(slash_7z.as_slice()),
            SevenZPassword::empty(),
            DEFAULT_ARCHIVE_DECODER_MEM_KB,
        )
        .expect("upstream parses trailing-slash streamed solid entry");
        assert_eq!(upstream_slash.archive().files[0].name(), "pad/");
        assert!(upstream_slash.archive().files[0].has_stream());
        assert_eq!(upstream_slash.archive().files[0].size(), 128 * 1024);
        drop(upstream_slash);

        let err_slash = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&slash_7z)),
            "trailing_slash_decoy.7z",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .err()
        .expect("trailing-slash streamed solid 7z decoy MUST fail closed");
        assert!(
            matches!(err_slash, ArchiveError::CorruptedArchive { .. }),
            "expected CorruptedArchive on trailing-slash streamed 7z decoy, got: {err_slash:?}"
        );

        // 3. Anti-item & directory-flagged entries carrying stream/size MUST fail closed,
        //    while legitimate empty anti-item/unnamed/directory entries continue to succeed.
        let mut synthetic = sevenz_rust2::Archive::default();
        let mut empty_anti = SzEntry::new();
        empty_anti.name = String::from("removed.txt");
        empty_anti.is_anti_item = true;
        let mut empty_unnamed = SzEntry::new();
        empty_unnamed.name = String::new();
        let mut empty_dir = SzEntry::new_directory("legit_dir");
        empty_dir.has_stream = false;
        empty_dir.size = 0;
        synthetic.files = vec![empty_anti, empty_unnamed, empty_dir];
        let legit_entries = build_sevenz_entries(&synthetic, ArchiveLimits::default())
            .expect("empty anti-item, unnamed, and directory entries must be accepted");
        assert_eq!(legit_entries.len(), 1);
        assert!(legit_entries[0].info.is_dir);
        assert_eq!(legit_entries[0].info.path.as_str(), "legit_dir");

        synthetic.files[0].size = 1;
        assert!(matches!(
            build_sevenz_entries(&synthetic, ArchiveLimits::default()),
            Err(ArchiveError::CorruptedArchive { .. })
        ));
        synthetic.files[0].size = 0;
        synthetic.files[0].has_stream = true;
        assert!(matches!(
            build_sevenz_entries(&synthetic, ArchiveLimits::default()),
            Err(ArchiveError::CorruptedArchive { .. })
        ));
        synthetic.files[0].has_stream = false;
        synthetic.files[2].size = 64;
        assert!(matches!(
            build_sevenz_entries(&synthetic, ArchiveLimits::default()),
            Err(ArchiveError::CorruptedArchive { .. })
        ));

        // 4. Legitimate real `.7z` with an empty directory + normal file opens and extracts cleanly.
        let mut legit_raw = Vec::new();
        {
            let mut cur = Cursor::new(&mut legit_raw);
            let mut writer = SzWriter::new(&mut cur).expect("7z writer");
            writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::LZMA2)]);
            writer
                .push_archive_entry(SzEntry::new_directory("folder"), None::<Cursor<&[u8]>>)
                .expect("push empty dir");
            writer
                .push_archive_entry(
                    SzEntry::new_file("folder/ok.txt"),
                    Some(Cursor::new(b"LEGIT_7Z_CONTENT".as_slice())),
                )
                .expect("push file");
            writer.finish().expect("finish legit 7z");
        }
        let mut legit_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&legit_raw)),
            "legit_with_dir.7z",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            Arc::clone(&budget),
            None,
        )
        .expect("legitimate 7z with empty dir must open cleanly");
        let file_idx = legit_arc
            .entries()
            .iter()
            .position(|e| e.path.as_str() == "folder/ok.txt")
            .expect("find ok.txt");
        let (extracted, _) = legit_arc
            .extract_entry_locked(file_idx, None)
            .expect("extract legit ok.txt");
        assert_eq!(extracted.as_bytes(), b"LEGIT_7Z_CONTENT");

        // 5. CRT4-L1 regression check: valid solid `.7z` with an empty directory interleaved
        //    between streamed files in the same solid block (`[alpha/first.txt, beta/, beta/second.txt]`).
        let mut solid_interleaved_raw = Vec::new();
        {
            let mut cur = Cursor::new(&mut solid_interleaved_raw);
            let mut writer = SzWriter::new(&mut cur).expect("solid interleaved 7z writer");
            writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::LZMA2)]);

            let first_bytes = b"ALPHA_FIRST_SOLID_PAYLOAD".to_vec();
            let mut first_entry = SzEntry::new_file("alpha/first.txt");
            first_entry.has_stream = true;
            first_entry.size = first_bytes.len() as u64;

            let mut mid_dir = SzEntry::new_directory("beta/");
            mid_dir.has_stream = false;
            mid_dir.size = 0;

            let second_bytes = b"BETA_SECOND_SOLID_PAYLOAD".to_vec();
            let mut second_entry = SzEntry::new_file("beta/second.txt");
            second_entry.has_stream = true;
            second_entry.size = second_bytes.len() as u64;

            writer
                .push_archive_entries(
                    vec![first_entry, mid_dir, second_entry],
                    vec![
                        sevenz_rust2::SourceReader::new(Cursor::new(first_bytes)),
                        sevenz_rust2::SourceReader::new(Cursor::new(Vec::new())),
                        sevenz_rust2::SourceReader::new(Cursor::new(second_bytes)),
                    ],
                )
                .expect("push solid interleaved 7z entries");
            writer.finish().expect("finish solid interleaved 7z");
        }

        // Reproduce the exact Pass 4 upstream trigger: `file_block_index[1] == Some(0)` on `beta/`.
        let upstream_solid = sevenz_rust2::Archive::read(
            &mut Cursor::new(solid_interleaved_raw.as_slice()),
            &SevenZPassword::empty(),
        )
        .expect("upstream Archive::read parses solid interleaved 7z");
        assert_eq!(upstream_solid.files.len(), 3);
        assert!(upstream_solid.files[1].is_directory());
        assert!(!upstream_solid.files[1].has_stream());
        assert_eq!(upstream_solid.files[1].size(), 0);
        assert_eq!(
            upstream_solid.stream_map.file_block_index.get(1).copied(),
            Some(Some(0)),
            "upstream sevenz-rust2 must assign file_block_index[1] == Some(0) to interleaved empty dir"
        );
        drop(upstream_solid);

        let mut solid_arc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&solid_interleaved_raw)),
            "solid_interleaved_dir.7z",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("valid solid 7z with interleaved empty dir must open cleanly");

        let first_idx = solid_arc
            .entries()
            .iter()
            .position(|e| e.path.as_str() == "alpha/first.txt")
            .expect("find alpha/first.txt");
        let dir_idx = solid_arc
            .entries()
            .iter()
            .position(|e| e.path.as_str() == "beta/" && e.is_dir)
            .expect("find beta/ dir");
        let second_idx = solid_arc
            .entries()
            .iter()
            .position(|e| e.path.as_str() == "beta/second.txt")
            .expect("find beta/second.txt");

        let (first_out, _) = solid_arc
            .extract_entry_locked(first_idx, None)
            .expect("extract alpha/first.txt");
        assert_eq!(first_out.as_bytes(), b"ALPHA_FIRST_SOLID_PAYLOAD");

        let (dir_out, _) = solid_arc
            .extract_entry_locked(dir_idx, None)
            .expect("extract empty dir beta/");
        assert!(dir_out.is_empty());

        let (second_out, _) = solid_arc
            .extract_entry_locked(second_idx, None)
            .expect("extract beta/second.txt");
        assert_eq!(second_out.as_bytes(), b"BETA_SECOND_SOLID_PAYLOAD");

        let integrity = solid_arc
            .verify_integrity(None)
            .expect("verify_integrity must succeed on valid solid interleaved 7z");
        assert_eq!(integrity.verified_entries, 2);
        assert_eq!(integrity.skipped_encrypted_entries, 0);
    }

    #[test]
    fn crt8_m3_find_entry_index_and_collision_guard_use_ntfs_upcase_for_cyrillic_greek_and_dirs() {
        let raw_zip = crate::secure_zip::build_zip_in_memory(
            &[
                ("Заметка.txt", b"cyrillic-note"),
                ("AΣ.txt", b"greek-sigma-note"),
                ("папка/внутри.txt", b"nested-child"),
                ("плоский", b"flat-file"),
            ],
            false,
        )
        .expect("build zip");

        // 1. SecureZipArchive::find_entry_index matches Cyrillic & Greek Final Sigma.
        let szip = crate::secure_zip::SecureZipArchive::parse(
            &raw_zip,
            crate::secure_zip::ZipLimits::default(),
        )
        .expect("parse secure zip");
        assert!(szip.find_entry_index("заметка.txt").is_some());
        assert!(szip.find_entry_index("ЗАМЕТКА.TXT").is_some());
        assert!(szip.find_entry_index("Aσ.txt").is_some());
        assert!(szip.find_entry_index("aΣ.TXT").is_some());

        // 2. StreamingZipArchive::find_entry_index matches Cyrillic & Greek Final Sigma.
        let stzip = StreamingZipArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&raw_zip)),
            StreamingZipLimits::default(),
        )
        .expect("open streaming zip");
        assert!(stzip.find_entry_index("заметка.txt").is_some());
        assert!(stzip.find_entry_index("Aσ.txt").is_some());
        assert!(stzip.find_entry_index("ПАПКА/ВНУТРИ.TXT").is_some());

        // 3. UniversalArchive::find_entry_index & has_file_path_collision.
        let budget = Arc::new(ArchiveRamBudget::new(DEFAULT_ARCHIVE_CUMULATIVE_RAM_BUDGET));
        let uarc = UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(&raw_zip)),
            "crt8_m3.zip",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        )
        .expect("open universal archive");
        assert!(uarc.find_entry_index("заметка.txt").is_some());
        assert!(uarc.find_entry_index("Aσ.txt").is_some());
        assert!(uarc.has_file_path_collision("заметка.txt"));
        assert!(uarc.has_file_path_collision("Aσ.txt"));
        // Colliding with existing implicit directory `папка/` or file-as-parent `плоский/`.
        assert!(uarc.has_file_path_collision("ПАПКА"));
        assert!(uarc.has_file_path_collision("ПЛОСКИЙ/дочерний.txt"));
        // Distinct sibling inside existing folder `папка/` MUST be allowed.
        assert!(!uarc.has_file_path_collision("папка/новая.txt"));
        assert!(!uarc.has_file_path_collision("новая_заметка.txt"));
    }

    #[test]
    fn crt10_l14_unsupported_archive_and_tfs2_update_errors_have_english_display_and_russian_gui_copy(
    ) {
        let has_cyrillic = |s: &str| s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));

        // 1. Opening an unknown binary stream returns clean English Display (0 Cyrillic) and
        //    full localized Russian `message_ru()`.
        let budget = Arc::new(ArchiveRamBudget::new(DEFAULT_ARCHIVE_CUMULATIVE_RAM_BUDGET));
        let err_unknown = match UniversalArchive::open(
            SecureSeekSource::from_locked_bytes(LockedBytes::from_slice(
                b"NOT_A_VALID_ARCHIVE_MAGIC_BYTES_1234567890",
            )),
            "garbage.bin",
            None,
            ArchiveOpenMode::PlainOptIn,
            ArchiveLimits::default(),
            budget,
            None,
        ) {
            Ok(_) => panic!("unknown archive bytes must return UnsupportedMethod"),
            Err(err) => err,
        };
        let disp_unknown = err_unknown.to_string();
        assert!(
            !has_cyrillic(&disp_unknown),
            "CRT10-L14 CLI/Display output must contain 0 Cyrillic: {disp_unknown}"
        );
        let ru_unknown = err_unknown.message_ru();
        assert_eq!(
            ru_unknown.as_str(),
            "Неизвестный или неподдерживаемый формат архива."
        );

        // 2. Direct TFS2-only atomic ZIP update `UnsupportedMethod` reason (`zip_vault.rs`,
        //    `CRT10-L14`) returns clean English Display (0 Cyrillic) and exact Russian `message_ru()`.
        let err_tfs2_only = ArchiveError::UnsupportedMethod {
            reason: String::from(crate::zip_vault::ATOMIC_ZIP_UPDATE_TFS2_ONLY_REASON),
        };
        let disp_tfs2_only = err_tfs2_only.to_string();
        assert!(
            !has_cyrillic(&disp_tfs2_only),
            "CRT10-L14 CLI/Display output for TFS2-only ZIP update must contain 0 Cyrillic: {disp_tfs2_only}"
        );
        assert!(
            disp_tfs2_only.contains("TFS2"),
            "English reason must mention TFS2: {disp_tfs2_only}"
        );
        let ru_tfs2_only = err_tfs2_only.message_ru();
        assert_eq!(
            ru_tfs2_only.as_str(),
            "Атомарное обновление ZIP поддерживается только для аутентифицированных контейнеров TFS2."
        );

        // 3. Real `update_tfs2_zip_atomic` on a legacy TFS1 container fails closed with 0 Cyrillic
        //    in Display and clean localized Russian in `message_ru()`.
        let dir = tempfile::tempdir().expect("tempdir");
        let raw_zip =
            crate::secure_zip::build_zip_in_memory(&[("note.txt", b"hello")], false).expect("zip");
        let tfs1_vault = dir.path().join("legacy.zip.tfs1");
        let pw = b"Crt10L14Pass#2026!";
        let mut reader = std::io::Cursor::new(&raw_zip);
        let mut writer = std::fs::File::create(&tfs1_vault).expect("create legacy tfs1 zip");
        crate::format::encrypt_tfs1_stream_with_salt(
            &mut reader,
            &mut writer,
            pw,
            &[0x14u8; crate::kdf::SALT_LEN],
            u64::try_from(raw_zip.len()).expect("len"),
            None,
            |_, _| {},
        )
        .expect("encrypt legacy tfs1 zip");
        drop(writer);
        let err_tfs1 = crate::zip_vault::update_tfs2_zip_atomic(
            &tfs1_vault,
            pw,
            &[crate::zip_vault::ZipVaultMutation::PutBytes {
                path: Zeroizing::new(String::from("new.txt")),
                data: Zeroizing::new(b"body".to_vec()),
                compress: true,
            }],
            crate::zip_vault::DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
            None,
        )
        .expect_err("atomic ZIP update on TFS1 must fail");
        let disp_tfs1 = err_tfs1.to_string();
        assert!(
            !has_cyrillic(&disp_tfs1),
            "CRT10-L14 CLI/Display output for TFS1 ZIP update must contain 0 Cyrillic: {disp_tfs1}"
        );
        let ru_tfs1 = err_tfs1.message_ru();
        assert!(
            has_cyrillic(ru_tfs1.as_str()),
            "CRT10-L14 GUI message_ru must be localized in Russian: {}",
            ru_tfs1.as_str()
        );
    }
}
