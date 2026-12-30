use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::age_format::{
    inspect_age_file, verify_age_file, AgeDecryptCredentials, AgeX25519Identity,
};
use crate::archive_formats::{
    detect_archive_format, ArchiveError, ArchiveLimits, ArchiveOpenMode, ArchiveRamBudget,
    UniversalArchive, DEFAULT_ARCHIVE_DECODER_MEM_KB, DEFAULT_ARCHIVE_MAX_ENTRY_BYTES,
    DEFAULT_ARCHIVE_MAX_TOTAL_BYTES,
};
use crate::engine::{check_path_overlap, validate_path_ancestors_no_symlinks};
use crate::error::CryptoError;
use crate::format::{
    inspect_file, is_reparse_or_symlink, path_asserts_authenticated_container,
    sha256_regular_file_checked, verify_file_with_legacy, CancelFlags, FileFormat,
};
use crate::io_util::read_dir_zeroizing;
use crate::kdf::HMAC_SHA256_LEN;
use crate::secure_mem::{os_csprng_fill, LockedBytes};
use crate::sos_ssp1::{inspect_ssp1_file, verify_ssp1_file, PqVault};
use crate::sos_tfs1::inspect_sos_tfs1_file;
use crate::streaming_zip::{SecureSeekSource, DEFAULT_STREAM_ZIP_MAX_CENTRAL_DIR_BYTES};
use crate::viewer::{detect_container_kind, ContainerKind, SecureRandomAccessReader};

/// Honest Russian storage boundary warning shown alongside best-effort file shredding.
///
/// Transparently explains SSD/NVMe wear-leveling, NTFS small resident / compressed / sparse / EFS
/// files, Volume Shadow Copy (VSS), and cloud sync folders, recommending `Ctrl+N` / Secure
/// Explorer in RAM for zero SSD trace (`CRT-22`).
pub const SSD_WEAR_LEVELING_NOTICE_RU: &str = "SSD/NVMe (wear-leveling), малые/сжатые/sparse/EFS NTFS, VSS и облака (OneDrive/Dropbox) могут хранить копии — создавайте секреты в RAM (Ctrl+N / Проводник).";

/// Compact 1-line honest Russian storage boundary notice for tight horizontal GUI layouts (`96..=192` DPI).
pub const SHRED_STORAGE_NOTICE_SHORT_RU: &str = "SSD/NVMe (wear-leveling), сжатые/EFS NTFS, VSS и облака могут хранить копии — секреты в RAM (Ctrl+N / Проводник).";

/// Honest Russian notice explaining that legacy `TFS1` / `SendOtherSocials TFS1` lacks a MAC tag
/// while post-`CRT-27` shredding still checks header, exact size, and on-disk ciphertext `SHA-256`.
pub const LEGACY_TFS1_NO_MAC_SHRED_NOTICE_RU: &str = "Внимание: устаревший формат TFS1 не имеет MAC-тега (проверены заголовок, точный размер и SHA-256 шифротекста на диске; для аутентифицированной проверки используйте TFS2).";

const SHRED_CHUNK_BYTES: usize = 64 * 1024;
const SHRED_RENAME_MIN_LEN: usize = 16;
const SHRED_RENAME_MAX_LEN: usize = 200;
const SHRED_RENAME_ATTEMPTS: usize = 32;
const SHRED_NAME_ALPHABET: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const AUDIT_HEADER_PEEK_BYTES: usize = 512;

/// Observed lifecycle stages of [`shred_file_best_effort`] (used by forensic unit tests).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ShredStage {
    CsprngChunk,
    CsprngPass(Vec<u8>),
    ZeroChunk,
    ZeroPass(Vec<u8>),
    Truncated,
    MftRenamed(PathBuf),
    Unlinked(PathBuf),
}

/// Hardened best-effort regular-file shredder bypassing the Windows Recycle Bin (`DEC-005`).
///
/// Sequence:
/// 1. Rejects symbolic links, NTFS junctions, reparse points ([`CryptoError::SymlinkRejected`]),
///    and non-regular files/directories ([`CryptoError::InvalidDestinationType`]) without following links.
/// 2. For non-empty regular files:
///    - **Pass 1 (CSPRNG):** overwrites full byte length in `64 KiB` `Zeroizing` chunks filled from
///      the OS CSPRNG (`getrandom`), then `flush()` + `sync_all()`.
///    - **Pass 2 (Zeroes):** rewinds to `0`, overwrites full byte length with `0x00`, then
///      `flush()` + `sync_all()`.
///    - **Truncate:** `set_len(0)` + `sync_all()` and closes the file handle.
/// 3. **NTFS MFT Filename Scrub:** renames the truncated file inside its same parent directory to
///    a collision-free random 16-character ASCII alphanumeric name (without overwriting any sibling)
///    before calling `fs::remove_file` (permanently bypassing the Windows Recycle Bin).
///
/// Note: Best-effort only — on SSD/NVMe (wear-leveling), small NTFS resident files, VSS, or cloud
/// sync folders, prior physical copies may persist (`SSD_WEAR_LEVELING_NOTICE_RU`).
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::InvalidDestinationType`],
/// [`CryptoError::RngFailure`], or [`CryptoError::Io`].
pub fn shred_file_best_effort(path: &Path) -> Result<(), CryptoError> {
    shred_file_best_effort_cancellable(path, None)
}

/// Cancellable variant of [`shred_file_best_effort`] (`EXT-R5-03`).
///
/// Checks `cancel` strictly BEFORE destructive Pass 1 AND between every `64 KiB` overwrite chunk
/// so large-file shredding never blocks `Esc` cancellation or `WTS_SESSION_LOCK`.
/// If `cancel` is already set before Pass 1 begins, returns [`CryptoError::Cancelled`] leaving
/// `0` bytes of `path` modified.
///
/// # Errors
/// Returns [`CryptoError::Cancelled`], [`CryptoError::SymlinkRejected`],
/// [`CryptoError::ExternalHardlinkRejected`], [`CryptoError::InvalidDestinationType`],
/// [`CryptoError::RngFailure`], or [`CryptoError::Io`].
pub fn shred_file_best_effort_cancellable(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    shred_file_best_effort_impl(path, CancelFlags::single(cancel), |_stage| {})
}

/// Internal batch-engine variant of [`shred_file_best_effort_cancellable`] that checks BOTH the
/// external user/session-lock `cancel` flag and the batch `internal_abort` flag (`KB-09-R6-01`).
pub(crate) fn shred_file_best_effort_checked(
    path: &Path,
    flags: CancelFlags<'_>,
) -> Result<(), CryptoError> {
    shred_file_best_effort_impl(path, flags, |_stage| {})
}

#[cfg(test)]
fn shred_file_best_effort_with_observer<F>(path: &Path, on_stage: F) -> Result<(), CryptoError>
where
    F: FnMut(ShredStage),
{
    shred_file_best_effort_impl(path, CancelFlags::single(None), on_stage)
}

#[cfg(not(test))]
#[derive(Debug, Clone, Copy)]
enum ShredStage {
    CsprngPass,
    ZeroPass,
    Truncated,
    MftRenamed,
    Unlinked,
}

fn shred_overwrite_and_truncate_with_writer<F, W>(
    file: &mut File,
    file_len: u64,
    user_cancel: Option<&AtomicBool>,
    dirty: &mut bool,
    on_stage: &mut F,
    write_chunk: &mut W,
) -> Result<bool, CryptoError>
where
    F: FnMut(ShredStage),
    W: FnMut(&mut File, &[u8]) -> io::Result<()>,
{
    let mut chunk = Zeroizing::new(vec![0u8; SHRED_CHUNK_BYTES]);
    let mut user_cancelled_after_write = false;

    // Pass 1: OS CSPRNG overwrite + flush + sync_all.
    file.seek(SeekFrom::Start(0))?;
    let mut remaining = file_len;
    while remaining > 0 {
        if check_cancel(user_cancel).is_err() {
            if !*dirty {
                return Err(CryptoError::Cancelled);
            }
            user_cancelled_after_write = true;
            break;
        }
        let step =
            usize::try_from(remaining.min(SHRED_CHUNK_BYTES as u64)).unwrap_or(SHRED_CHUNK_BYTES);
        let slice = chunk.get_mut(..step).ok_or(CryptoError::SizeOverflow)?;
        os_csprng_fill(slice)?;
        // Mark `dirty` strictly BEFORE writing so any partial-write I/O or ENOSPC error triggers
        // best-effort truncate + sync + MFT rename + unlink (`EXT-FINAL-02`).
        *dirty = true;
        write_chunk(file, slice)?;
        #[cfg(test)]
        on_stage(ShredStage::CsprngChunk);
        remaining = remaining.saturating_sub(step as u64);
    }
    chunk.as_mut_slice().zeroize();

    if !user_cancelled_after_write && check_cancel(user_cancel).is_err() {
        user_cancelled_after_write = true;
    }
    if !user_cancelled_after_write {
        file.flush()?;
        file.sync_all()?;
        #[cfg(test)]
        {
            let mut observed = Vec::new();
            file.seek(SeekFrom::Start(0))?;
            file.read_to_end(&mut observed)?;
            on_stage(ShredStage::CsprngPass(observed));
        }
        #[cfg(not(test))]
        on_stage(ShredStage::CsprngPass);

        // Pass 2: 0x00 overwrite + flush + sync_all.
        if check_cancel(user_cancel).is_err() {
            user_cancelled_after_write = true;
        } else {
            file.seek(SeekFrom::Start(0))?;
            remaining = file_len;
            while remaining > 0 {
                if check_cancel(user_cancel).is_err() {
                    user_cancelled_after_write = true;
                    break;
                }
                let step = usize::try_from(remaining.min(SHRED_CHUNK_BYTES as u64))
                    .unwrap_or(SHRED_CHUNK_BYTES);
                let slice = chunk.get(..step).ok_or(CryptoError::SizeOverflow)?;
                write_chunk(file, slice)?;
                #[cfg(test)]
                on_stage(ShredStage::ZeroChunk);
                remaining = remaining.saturating_sub(step as u64);
            }
            if !user_cancelled_after_write {
                file.flush()?;
                file.sync_all()?;
                #[cfg(test)]
                {
                    let mut observed = Vec::new();
                    file.seek(SeekFrom::Start(0))?;
                    file.read_to_end(&mut observed)?;
                    on_stage(ShredStage::ZeroPass(observed));
                }
                #[cfg(not(test))]
                on_stage(ShredStage::ZeroPass);
            }
        }
    }

    // Unconditional `<1 ms` truncate + sync_all (even if user cancelled mid-overwrite) so
    // zero live plaintext tail ever survives (`EXT-05`).
    file.set_len(0)?;
    file.sync_all()?;
    on_stage(ShredStage::Truncated);
    Ok(user_cancelled_after_write)
}

fn shred_file_best_effort_impl<F>(
    path: &Path,
    flags: CancelFlags<'_>,
    on_stage: F,
) -> Result<(), CryptoError>
where
    F: FnMut(ShredStage),
{
    shred_file_best_effort_inner(path, flags, on_stage, Write::write_all)
}

fn shred_file_best_effort_inner<F, W>(
    path: &Path,
    flags: CancelFlags<'_>,
    mut on_stage: F,
    mut write_chunk: W,
) -> Result<(), CryptoError>
where
    F: FnMut(ShredStage),
    W: FnMut(&mut File, &[u8]) -> io::Result<()>,
{
    flags.check()?;
    validate_path_ancestors_no_symlinks(path)?;
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&meta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !meta.is_file() {
        return Err(CryptoError::InvalidDestinationType {
            message: String::from("target path is not a regular file"),
        });
    }

    // Open with `FILE_FLAG_OPEN_REPARSE_POINT` + exclusive `share_mode(0)` + `DELETE` access,
    // clearing `FILE_ATTRIBUTE_READONLY` via handle-based `FileBasicInfo` only after symlink,
    // hardlink (`nNumberOfLinks <= 1`), and pre-destructive cancel checks pass (`EXT-08`).
    let mut file = open_regular_shred_handle_verified(path, &meta, flags)?;
    let handle_meta = file.metadata()?;

    // Strict pre-destructive cancellation barrier (`EXT-05`): checks BOTH external user cancel
    // and sibling batch `internal_abort`. If triggered here, `0` bytes of `path` are touched.
    flags.check()?;

    // CRT-22: Enumerate and shred any NTFS Alternate Data Streams (e.g. `:Zone.Identifier`)
    // before overwriting and unlinking the main data stream.
    #[cfg(windows)]
    {
        shred_ntfs_alternate_data_streams(&file, flags.cancel)?;
    }

    // Once destructive Pass 1 begins, sibling `internal_abort` MUST NEVER abort an already-started
    // shred (would leave a half-overwritten plaintext tail under the original filename, `EXT-05`).
    // Only external user `cancel` is polled between 64 KiB chunks, and on ANY post-write error
    // (I/O, ENOSPC, RNG, flush/sync) or mid-shred cancel we still execute best-effort `<1 ms`
    // truncate + `sync_all` + handle-based MFT rename + unlink (`EXT-FINAL-02`).
    let file_len = handle_meta.len();
    let mut dirty = false;
    let overwrite_res = if file_len > 0 {
        shred_overwrite_and_truncate_with_writer(
            &mut file,
            file_len,
            flags.cancel,
            &mut dirty,
            &mut on_stage,
            &mut write_chunk,
        )
    } else {
        Ok(false)
    };

    let user_cancelled_after_write = match overwrite_res {
        Ok(cancelled) => cancelled,
        Err(orig_err) => {
            if dirty || file.stream_position().unwrap_or(0) > 0 {
                let _ = file.set_len(0);
                let _ = file.sync_all();
                let _ = handle_mft_rename_and_unlink(file, path, |renamed| {
                    #[cfg(test)]
                    on_stage(ShredStage::MftRenamed(renamed.to_path_buf()));
                    #[cfg(not(test))]
                    {
                        let _ = renamed;
                        on_stage(ShredStage::MftRenamed);
                    }
                });
            }
            return Err(orig_err);
        }
    };

    // Handle-based random 16-char NTFS MFT rename + permanent unlink without dropping the locked
    // handle (`EXT-08`, zero path-swap TOCTOU, bypasses Windows Recycle Bin).
    let renamed_path = handle_mft_rename_and_unlink(file, path, |renamed| {
        #[cfg(test)]
        on_stage(ShredStage::MftRenamed(renamed.to_path_buf()));
        #[cfg(not(test))]
        {
            let _ = renamed;
            on_stage(ShredStage::MftRenamed);
        }
    })?;
    #[cfg(test)]
    on_stage(ShredStage::Unlinked(renamed_path));
    #[cfg(not(test))]
    {
        let _ = renamed_path;
        on_stage(ShredStage::Unlinked);
    }

    if user_cancelled_after_write || check_cancel(flags.cancel).is_err() {
        return Err(CryptoError::Cancelled);
    }
    Ok(())
}

/// Renames a regular non-symlink file to a collision-free random 16-char NTFS MFT scrub name and
/// unlinks that directory entry (bypassing the Recycle Bin) WITHOUT overwriting or truncating the
/// underlying inode data. Used for extra NTFS hardlink sibling aliases before full shredding of
/// the final link (`KB-09-02` / `KB-09-03`, handle-based TOCTOU-free under `EXT-08`).
fn mft_rename_and_unlink_regular_file(
    path: &Path,
    flags: CancelFlags<'_>,
) -> Result<(), CryptoError> {
    flags.check()?;
    validate_path_ancestors_no_symlinks(path)?;
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&meta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !meta.is_file() {
        return Err(CryptoError::InvalidDestinationType {
            message: String::from("target path is not a regular file"),
        });
    }

    let handle = open_regular_delete_no_follow_retry(path, flags)?;
    let handle_meta = handle.metadata()?;
    if is_reparse_or_symlink(&handle_meta) {
        drop(handle);
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !handle_meta.is_file() {
        drop(handle);
        return Err(CryptoError::InvalidDestinationType {
            message: String::from("target path is not a regular file"),
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;
        let attrs = handle_meta.file_attributes();
        if (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            windows_handle_clear_readonly(&handle, attrs)?;
        }
    }

    let _renamed = handle_mft_rename_and_unlink(handle, path, |_| {})?;
    Ok(())
}

/// Platform file identity key `(volume_serial, index_high, index_low)` on Windows NTFS.
pub(crate) type FileIdentityKey = (u32, u32, u32);

/// Platform file identity and NTFS hardlink count (`nNumberOfLinks`) on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentityInfo {
    pub(crate) key: FileIdentityKey,
    pub(crate) n_links: u32,
}

/// Deduplicates and safely shreds already-verified source files (`KB-09-01`..`KB-09-03`, `EXT-02`).
///
/// Handles duplicate canonical paths and intra-batch NTFS hardlink sibling groups without
/// mid-batch `NotFound` errors, premature inode truncation, or external unselected hardlink
/// destruction:
/// 1. Validates every path and all existing ancestor components up front (rejecting symlinks,
///    NTFS junctions/reparse points, and non-regular files before mutating a single byte) and
///    deduplicates canonical paths (`path_comparison_key`).
/// 2. Groups distinct canonical paths sharing the same NTFS `FileIdentityKey` and verifies up
///    front that `nNumberOfLinks <= intra_batch_count` for EVERY group; if any file has an
///    unselected external NTFS hardlink, fails closed with [`CryptoError::ExternalHardlinkRejected`]
///    touching `0` links and `0` bytes.
/// 3. For valid groups:
///    - Extra sibling links (`count > 1`) are MFT-name-scrubbed and unlinked without modifying
///      inode bytes.
///    - The final link of each inode (and every unique-inode file) executes full
///      [`shred_file_best_effort`] (which re-verifies `nNumberOfLinks <= 1` on the write handle
///      strictly before Pass 1 CSPRNG overwrite).
///
/// Returns the number of distinct canonical source file paths removed.
///
/// # Errors
/// Propagates [`CryptoError::Cancelled`], [`CryptoError::SymlinkRejected`],
/// [`CryptoError::ExternalHardlinkRejected`], [`CryptoError::InvalidDestinationType`], or I/O
/// errors.
pub fn shred_source_paths_dedup_safe(
    paths: &[PathBuf],
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    check_cancel(cancel)?;
    let mut seen_canon_keys: HashSet<String> = HashSet::with_capacity(paths.len());
    let mut unique_paths: Vec<(PathBuf, Option<FileIdentityKey>)> = Vec::with_capacity(paths.len());
    let mut id_counts: HashMap<FileIdentityKey, usize> = HashMap::new();
    let mut id_os_links: HashMap<FileIdentityKey, (u32, PathBuf)> = HashMap::new();

    for path in paths {
        check_cancel(cancel)?;
        validate_path_ancestors_no_symlinks(path)?;
        let meta = fs::symlink_metadata(path)?;
        if is_reparse_or_symlink(&meta) {
            return Err(CryptoError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
        if !meta.is_file() {
            return Err(CryptoError::InvalidDestinationType {
                message: String::from("source path is not a regular file"),
            });
        }
        let canon = fs::canonicalize(path)?;
        let key = crate::engine::path_comparison_key(&canon);
        if seen_canon_keys.insert(key) {
            let info = file_identity_info_strict(path)?;
            let file_id = info.map(|i| i.key);
            if let Some(info) = info {
                let entry = id_counts.entry(info.key).or_insert(0);
                *entry = entry.saturating_add(1);
                id_os_links
                    .entry(info.key)
                    .and_modify(|(links, _)| {
                        *links = (*links).max(info.n_links);
                    })
                    .or_insert_with(|| (info.n_links, path.clone()));
            }
            unique_paths.push((path.clone(), file_id));
        }
    }

    // Fail-closed upfront check (`EXT-02`): if ANY inode has more NTFS links than are present in
    // this deduplicated batch, an unselected external hardlink exists -> abort BEFORE touching
    // even the first alias (`0` links unlinked, `0` bytes overwritten).
    for (id, (os_links, sample_path)) in &id_os_links {
        let intra_count = id_counts.get(id).copied().unwrap_or(0);
        if usize::try_from(*os_links).unwrap_or(usize::MAX) > intra_count {
            return Err(CryptoError::ExternalHardlinkRejected {
                path: sample_path.display().to_string(),
                link_count: *os_links,
            });
        }
    }

    let mut shredded = 0u64;
    for (path, file_id) in unique_paths {
        check_cancel(cancel)?;
        let has_remaining_sibling = file_id.is_some_and(|id| {
            id_counts.get_mut(&id).is_some_and(|rem| {
                *rem = rem.saturating_sub(1);
                *rem > 0
            })
        });
        if has_remaining_sibling {
            mft_rename_and_unlink_regular_file(&path, CancelFlags::single(cancel))?;
        } else {
            shred_file_best_effort_cancellable(&path, cancel)?;
        }
        shredded = shredded.saturating_add(1);
    }

    Ok(shredded)
}

fn open_regular_read_no_follow(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        OpenOptions::new().read(true).open(path)
    }
}

#[cfg(windows)]
const WIN32_ERROR_SHARING_VIOLATION: i32 = 32;

/// Bounded progressive backoff schedule (ms) strictly for transient Win32
/// `ERROR_SHARING_VIOLATION (32)` locks (e.g., Windows Defender / Search Indexer briefly
/// scanning a newly closed file): 7 retries / 8 total attempts, total sleep 480 ms (`<= 500 ms`),
/// checking cancellation before every slice (`CRT18-S3-02`).
#[cfg(windows)]
const SHRED_SHARING_VIOLATION_BACKOFF_MS: [u64; 7] = [10, 20, 40, 60, 100, 125, 125];

fn open_with_sharing_violation_retry<F>(
    flags: CancelFlags<'_>,
    mut open_fn: F,
) -> Result<File, CryptoError>
where
    F: FnMut() -> io::Result<File>,
{
    #[cfg(windows)]
    {
        let mut attempt = 0usize;
        loop {
            flags.check()?;
            match open_fn() {
                Ok(file) => return Ok(file),
                Err(err) if err.raw_os_error() == Some(WIN32_ERROR_SHARING_VIOLATION) => {
                    let Some(&delay_ms) = SHRED_SHARING_VIOLATION_BACKOFF_MS.get(attempt) else {
                        return Err(CryptoError::Io(err));
                    };
                    attempt = attempt.saturating_add(1);
                    let mut remaining = delay_ms;
                    while remaining > 0 {
                        flags.check()?;
                        let step = remaining.min(20);
                        std::thread::sleep(std::time::Duration::from_millis(step));
                        remaining -= step;
                    }
                }
                Err(err) => return Err(CryptoError::Io(err)),
            }
        }
    }
    #[cfg(not(windows))]
    {
        flags.check()?;
        open_fn().map_err(CryptoError::Io)
    }
}

fn open_regular_delete_no_follow(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES,
        };
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        OpenOptions::new().read(true).open(path)
    }
}

fn open_regular_delete_no_follow_retry(
    path: &Path,
    flags: CancelFlags<'_>,
) -> Result<File, CryptoError> {
    open_with_sharing_violation_retry(flags, || open_regular_delete_no_follow(path))
}

#[cfg(windows)]
fn open_shred_write_exclusive(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
        FILE_WRITE_ATTRIBUTES,
    };
    #[cfg(test)]
    let access = windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ
        | FILE_GENERIC_WRITE
        | FILE_READ_ATTRIBUTES
        | FILE_WRITE_ATTRIBUTES
        | DELETE;
    #[cfg(not(test))]
    let access = FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE;
    OpenOptions::new()
        .access_mode(access)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(windows)]
fn open_shred_write_exclusive_retry(
    path: &Path,
    flags: CancelFlags<'_>,
) -> Result<File, CryptoError> {
    open_with_sharing_violation_retry(flags, || open_shred_write_exclusive(path))
}

#[cfg(windows)]
fn windows_handle_clear_readonly(file: &File, cur_attrs: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, SetFileInformationByHandle, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
        FILE_BASIC_INFO,
    };

    let stripped = cur_attrs & !FILE_ATTRIBUTE_READONLY;
    let new_attrs = if stripped == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        stripped
    };
    let info = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: new_attrs,
    };
    let size = u32::try_from(core::mem::size_of::<FILE_BASIC_INFO>())
        .map_err(|_| io::Error::other("FILE_BASIC_INFO size overflow"))?;
    let handle: HANDLE = file.as_raw_handle();
    // SAFETY: `handle` is an open Win32 file handle owned by `file` with `FILE_WRITE_ATTRIBUTES`
    // access, and `info` is a valid initialized `FILE_BASIC_INFO` struct of exact byte size `size`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileBasicInfo,
            core::ptr::from_ref(&info).cast(),
            size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn open_regular_shred_handle_verified(
    path: &Path,
    pre_meta: &fs::Metadata,
    flags: CancelFlags<'_>,
) -> Result<File, CryptoError> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;

        let mut expected_id: Option<FileIdentityKey> = None;
        let file = match open_shred_write_exclusive_retry(path, flags) {
            Ok(f) => f,
            Err(CryptoError::Io(err))
                if err.kind() == io::ErrorKind::PermissionDenied
                    && (pre_meta.file_attributes() & FILE_ATTRIBUTE_READONLY) != 0 =>
            {
                // Open read-only regular file without write access first, validate symlink,
                // link-count, and cancel barrier BEFORE clearing `FILE_ATTRIBUTE_READONLY`
                // strictly via handle-based `SetFileInformationByHandle(FileBasicInfo)` (`EXT-08`).
                let attr_handle = open_regular_delete_no_follow_retry(path, flags)?;
                let attr_meta = attr_handle.metadata()?;
                if is_reparse_or_symlink(&attr_meta) {
                    drop(attr_handle);
                    return Err(CryptoError::SymlinkRejected {
                        path: path.display().to_string(),
                    });
                }
                if !attr_meta.is_file() {
                    drop(attr_handle);
                    return Err(CryptoError::InvalidDestinationType {
                        message: String::from("target path is not a regular file"),
                    });
                }
                let attr_id = windows_handle_identity_info(&attr_handle)?;
                if attr_id.n_links > 1 {
                    drop(attr_handle);
                    return Err(CryptoError::ExternalHardlinkRejected {
                        path: path.display().to_string(),
                        link_count: attr_id.n_links,
                    });
                }
                flags.check()?;
                windows_handle_clear_readonly(&attr_handle, attr_meta.file_attributes())?;
                expected_id = Some(attr_id.key);
                drop(attr_handle);
                open_shred_write_exclusive_retry(path, flags)?
            }
            Err(err) => return Err(err),
        };

        let handle_meta = file.metadata()?;
        if is_reparse_or_symlink(&handle_meta) {
            drop(file);
            return Err(CryptoError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
        if !handle_meta.is_file() {
            drop(file);
            return Err(CryptoError::InvalidDestinationType {
                message: String::from("target path is not a regular file"),
            });
        }
        let id_info = windows_handle_identity_info(&file)?;
        if let Some(prev_key) = expected_id {
            if id_info.key != prev_key {
                drop(file);
                return Err(CryptoError::SymlinkRejected {
                    path: path.display().to_string(),
                });
            }
        }
        if id_info.n_links > 1 {
            drop(file);
            return Err(CryptoError::ExternalHardlinkRejected {
                path: path.display().to_string(),
                link_count: id_info.n_links,
            });
        }
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        let _ = (pre_meta, flags);
        let file = OpenOptions::new().write(true).open(path)?;
        let handle_meta = file.metadata()?;
        if is_reparse_or_symlink(&handle_meta) {
            drop(file);
            return Err(CryptoError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
        if !handle_meta.is_file() {
            drop(file);
            return Err(CryptoError::InvalidDestinationType {
                message: String::from("target path is not a regular file"),
            });
        }
        Ok(file)
    }
}

#[cfg(windows)]
fn windows_query_final_path_wide(file: &File) -> io::Result<Zeroizing<Vec<u16>>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, VOLUME_NAME_DOS,
    };

    let handle: HANDLE = file.as_raw_handle();
    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    // SAFETY: Queries required UTF-16 buffer length for the open handle's canonical DOS path.
    let req_len = unsafe { GetFinalPathNameByHandleW(handle, core::ptr::null_mut(), 0, flags) };
    if req_len == 0 {
        return Err(io::Error::last_os_error());
    }
    let req_usize = usize::try_from(req_len)
        .map_err(|_| io::Error::other("GetFinalPathNameByHandleW length overflow"))?;
    let mut path_buf = Zeroizing::new(vec![0u16; req_usize]);
    // SAFETY: `path_buf` has `req_len` `u16` elements for `GetFinalPathNameByHandleW`.
    let written =
        unsafe { GetFinalPathNameByHandleW(handle, path_buf.as_mut_ptr(), req_len, flags) };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    let written_usize = usize::try_from(written)
        .map_err(|_| io::Error::other("GetFinalPathNameByHandleW written overflow"))?;
    // CRT2-M5: `GetFinalPathNameByHandleW` returns required chars (>= buf len) on truncation.
    if written_usize >= path_buf.len() {
        return Err(io::Error::other(
            "GetFinalPathNameByHandleW returned truncated or overflowing length",
        ));
    }
    path_buf.truncate(written_usize);
    Ok(path_buf)
}

const FILE_STREAM_INFO_NAME_OFFSET: usize = 24;

fn is_default_ntfs_data_stream(name_utf16: &[u16]) -> bool {
    const DEFAULT_STREAM: [u16; 7] = [
        b':' as u16,
        b':' as u16,
        b'$' as u16,
        b'D' as u16,
        b'A' as u16,
        b'T' as u16,
        b'A' as u16,
    ];
    if name_utf16.len() != DEFAULT_STREAM.len() {
        return false;
    }
    name_utf16
        .iter()
        .zip(DEFAULT_STREAM.iter())
        .all(|(&a, &b)| u16::from(u8::try_from(a).map_or(0, |c| c.to_ascii_uppercase())) == b)
}

/// Zero-`unsafe` safe slice parser for Win32 `FILE_STREAM_INFO` buffers (`CRT2-M5`).
///
/// Reads `NextEntryOffset` (`0..4`) and `StreamNameLength` (`4..8`) strictly within the exact
/// 24-byte header prefix preceding `StreamName` so short trailing entries without 6-byte struct
/// tail padding never trigger out-of-bounds reads.
fn parse_ntfs_alternate_stream_names(raw_bytes: &[u8]) -> Vec<Zeroizing<Vec<u16>>> {
    let mut ads_names: Vec<Zeroizing<Vec<u16>>> = Vec::new();
    let mut offset: usize = 0;

    while let Some(hdr) = offset
        .checked_add(FILE_STREAM_INFO_NAME_OFFSET)
        .and_then(|end| raw_bytes.get(offset..end))
    {
        let (Some(next_arr), Some(len_arr)) = (
            hdr.get(0..4).and_then(|s| <[u8; 4]>::try_from(s).ok()),
            hdr.get(4..8).and_then(|s| <[u8; 4]>::try_from(s).ok()),
        ) else {
            break;
        };
        let next_entry_offset = u32::from_le_bytes(next_arr);
        let stream_name_length = u32::from_le_bytes(len_arr);
        let name_bytes = usize::try_from(stream_name_length).unwrap_or(0);
        if name_bytes >= 2 && name_bytes.is_multiple_of(2) {
            if let Some(name_slice) = offset
                .checked_add(FILE_STREAM_INFO_NAME_OFFSET)
                .and_then(|start| start.checked_add(name_bytes).map(|end| (start, end)))
                .and_then(|(start, end)| raw_bytes.get(start..end))
            {
                let mut stream_name = Zeroizing::new(Vec::with_capacity(name_bytes / 2));
                for &[lo, hi] in name_slice.as_chunks::<2>().0 {
                    stream_name.push(u16::from_le_bytes([lo, hi]));
                }
                if !is_default_ntfs_data_stream(&stream_name) {
                    ads_names.push(stream_name);
                }
            }
        }
        if next_entry_offset == 0 {
            break;
        }
        let Some(next_offset) = usize::try_from(next_entry_offset)
            .ok()
            .filter(|&step| step > 0)
            .and_then(|step| offset.checked_add(step))
        else {
            break;
        };
        offset = next_offset;
    }

    ads_names
}

#[cfg(windows)]
fn shred_single_ntfs_ads(
    ads_path_wide: &[u16],
    user_cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    };

    let ads_os = OsString::from_wide(ads_path_wide);
    let ads_path = PathBuf::from(&ads_os);
    // Use `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` so opening an alternate stream
    // on the same NTFS file succeeds while the main stream holds its exclusive write handle.
    let mut ads_file = match OpenOptions::new()
        .access_mode(FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&ads_path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(CryptoError::Io(err)),
    };
    let ads_len = ads_file.metadata().map_or(0, |m| m.len());
    if ads_len > 0 {
        let mut dirty = false;
        let mut noop_stage = |_stage: ShredStage| {};
        let mut write_fn = |f: &mut File, buf: &[u8]| f.write_all(buf);
        let _ = shred_overwrite_and_truncate_with_writer(
            &mut ads_file,
            ads_len,
            user_cancel,
            &mut dirty,
            &mut noop_stage,
            &mut write_fn,
        )?;
    }
    let _ = windows_handle_set_delete_on_close(&ads_file);
    drop(ads_file);
    Ok(())
}

/// Enumerates and shreds all non-default NTFS Alternate Data Streams (`FileStreamInfo`, e.g.
/// `:Zone.Identifier:$DATA`) on an already-validated open file handle (`CRT-22`).
#[cfg(windows)]
fn shred_ntfs_alternate_data_streams(
    file: &File,
    user_cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_MORE_DATA, ERROR_NOT_SUPPORTED, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FileStreamInfo, GetFileInformationByHandleEx, FILE_STREAM_INFO,
    };

    let handle: HANDLE = file.as_raw_handle();
    let mut cap_bytes: usize = 4096;
    let mut raw_words: Zeroizing<Vec<u64>>;
    loop {
        let word_count = cap_bytes.div_ceil(core::mem::size_of::<u64>());
        raw_words = Zeroizing::new(vec![0u64; word_count]);
        let buf_len = u32::try_from(word_count * core::mem::size_of::<u64>())
            .map_err(|_| CryptoError::SizeOverflow)?;
        // SAFETY: `handle` is a valid open Win32 file handle and `raw_words` is 8-byte aligned
        // (`>= align_of::<FILE_STREAM_INFO>()`) with exact byte capacity `buf_len`.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileStreamInfo,
                raw_words.as_mut_ptr().cast(),
                buf_len,
            )
        };
        if ok != 0 {
            break;
        }
        let err = io::Error::last_os_error();
        let code = err.raw_os_error().and_then(|c| u32::try_from(c).ok());
        if code == Some(ERROR_MORE_DATA) {
            cap_bytes = cap_bytes.saturating_mul(2);
            if cap_bytes > 16 * 1024 * 1024 {
                return Ok(());
            }
            continue;
        }
        if matches!(
            code,
            Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | 38)
        ) {
            // Non-NTFS volumes (FAT32/exFAT) do not support alternate data streams.
            return Ok(());
        }
        return Ok(());
    }

    const {
        assert!(core::mem::offset_of!(FILE_STREAM_INFO, NextEntryOffset) == 0);
        assert!(core::mem::offset_of!(FILE_STREAM_INFO, StreamNameLength) == 4);
        assert!(
            core::mem::offset_of!(FILE_STREAM_INFO, StreamName) == FILE_STREAM_INFO_NAME_OFFSET
        );
    }

    // CRT2-M5: Copy aligned kernel buffer into zeroizing byte vector and parse with zero `unsafe`
    // slice bounds checking against exact 24-byte `FILE_STREAM_INFO` header prefix.
    let total_bytes = raw_words.len().saturating_mul(core::mem::size_of::<u64>());
    let mut raw_bytes = Zeroizing::new(Vec::with_capacity(total_bytes));
    for word in raw_words.iter() {
        raw_bytes.extend_from_slice(&word.to_ne_bytes());
    }
    drop(raw_words);
    let ads_names = parse_ntfs_alternate_stream_names(&raw_bytes);
    drop(raw_bytes);

    if ads_names.is_empty() {
        return Ok(());
    }

    let base_wide = windows_query_final_path_wide(file)?;
    for stream_name in ads_names {
        let mut full_ads = Zeroizing::new(Vec::with_capacity(
            base_wide.len().saturating_add(stream_name.len()),
        ));
        full_ads.extend_from_slice(&base_wide);
        full_ads.extend_from_slice(&stream_name);
        shred_single_ntfs_ads(&full_ads, user_cancel)?;
    }
    Ok(())
}

#[cfg(windows)]
fn windows_handle_rename_no_replace(file: &File, new_name_ascii: &str) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileRenameInfo, SetFileInformationByHandle, FILE_RENAME_INFO, FILE_RENAME_INFO_0,
    };

    if !(SHRED_RENAME_MIN_LEN..=SHRED_RENAME_MAX_LEN).contains(&new_name_ascii.len())
        || !new_name_ascii.is_ascii()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid random MFT scrub filename length",
        ));
    }

    let handle: HANDLE = file.as_raw_handle();
    let current_wide = windows_query_final_path_wide(file)?;
    let last_sep = current_wide
        .iter()
        .rposition(|&c| c == u16::from(b'\\'))
        .ok_or_else(|| io::Error::other("open handle final path has no directory separator"))?;
    let dir_prefix = current_wide
        .get(..=last_sep)
        .ok_or_else(|| io::Error::other("invalid directory prefix slice"))?;

    let target_units = dir_prefix.len().saturating_add(new_name_ascii.len());
    let name_offset = core::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let name_byte_len = target_units
        .checked_mul(2)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| io::Error::other("FILE_RENAME_INFO name length overflow"))?;
    let total_bytes = name_offset
        .checked_add(target_units.saturating_add(1).saturating_mul(2))
        .ok_or_else(|| io::Error::other("FILE_RENAME_INFO struct size overflow"))?;
    let total_u32 = u32::try_from(total_bytes)
        .map_err(|_| io::Error::other("FILE_RENAME_INFO struct size u32 overflow"))?;
    let word_count = total_bytes.div_ceil(core::mem::size_of::<usize>());
    let mut raw_words = Zeroizing::new(vec![0usize; word_count]);

    const {
        assert!(core::mem::align_of::<usize>() >= core::mem::align_of::<FILE_RENAME_INFO>());
        assert!(core::mem::offset_of!(FILE_RENAME_INFO, FileName).is_multiple_of(2));
    }

    let header = FILE_RENAME_INFO {
        Anonymous: FILE_RENAME_INFO_0 { Flags: 0 }, // ReplaceIfExists = 0
        RootDirectory: core::ptr::null_mut(),
        FileNameLength: name_byte_len,
        FileName: [0],
    };
    // SAFETY: `raw_words` is `usize`-aligned (`>= align_of::<FILE_RENAME_INFO>()` and `>= 2` for
    // `u16`, verified by the `const` assertions above) and sized `>= total_bytes`. Writing `header`
    // initializes the fixed prefix, and writing `dir_prefix` + `new_name_ascii` + NUL initializes
    // `FileName[..]`.
    unsafe {
        core::ptr::write(raw_words.as_mut_ptr().cast::<FILE_RENAME_INFO>(), header);
        let name_dst = raw_words.as_mut_ptr().cast::<u16>().add(name_offset / 2);
        core::ptr::copy_nonoverlapping(dir_prefix.as_ptr(), name_dst, dir_prefix.len());
        for (i, &b) in new_name_ascii.as_bytes().iter().enumerate() {
            *name_dst.add(dir_prefix.len() + i) = u16::from(b);
        }
        *name_dst.add(target_units) = 0;
    }

    // SAFETY: `handle` is an open Win32 file handle owned by `file` with `DELETE` access, and
    // `raw_words` points to a valid aligned `FILE_RENAME_INFO` buffer of exact size `total_u32`.
    let ok = unsafe {
        SetFileInformationByHandle(handle, FileRenameInfo, raw_words.as_ptr().cast(), total_u32)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn windows_handle_set_delete_on_close(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_INFO,
    };

    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let size = u32::try_from(core::mem::size_of::<FILE_DISPOSITION_INFO>())
        .map_err(|_| io::Error::other("FILE_DISPOSITION_INFO size overflow"))?;
    let handle: HANDLE = file.as_raw_handle();
    // SAFETY: `handle` is an open Win32 file handle owned by `file` with `DELETE` access, and
    // `info` is a valid initialized `FILE_DISPOSITION_INFO` struct of exact byte size `size`.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            core::ptr::from_ref(&info).cast(),
            size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Computes the full-length MFT scrub filename length (`orig_name_chars.clamp(16, 200)`) so
/// random renaming overwrites the entire NTFS `$FILE_NAME` slack for long filenames (`CRT-22`).
fn mft_rename_len_for_path(orig_path: &Path) -> usize {
    let orig_chars = orig_path.file_name().map_or(SHRED_RENAME_MIN_LEN, |name| {
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            name.encode_wide().count()
        }
        #[cfg(not(windows))]
        {
            name.to_string_lossy().chars().count()
        }
    });
    orig_chars.clamp(SHRED_RENAME_MIN_LEN, SHRED_RENAME_MAX_LEN)
}

/// Performs handle-based collision-free full-length random MFT rename (`FileRenameInfo`) and
/// unlink (`FileDispositionInfo`) strictly on the open locked handle before dropping it
/// (`EXT-08`, `CRT-22`).
fn handle_mft_rename_and_unlink<F>(
    file: File,
    orig_path: &Path,
    on_renamed: F,
) -> Result<PathBuf, CryptoError>
where
    F: FnOnce(&Path),
{
    let target_len = mft_rename_len_for_path(orig_path);
    handle_mft_rename_and_unlink_with(file, orig_path, on_renamed, || {
        generate_random_mft_name(target_len)
    })
}

fn handle_mft_rename_and_unlink_with<F, N>(
    file: File,
    orig_path: &Path,
    on_renamed: F,
    mut next_name: N,
) -> Result<PathBuf, CryptoError>
where
    F: FnOnce(&Path),
    N: FnMut() -> Result<String, CryptoError>,
{
    let parent = orig_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    #[cfg(windows)]
    {
        let mut renamed_path: Option<PathBuf> = None;
        for _ in 0..SHRED_RENAME_ATTEMPTS {
            let candidate_name = match next_name() {
                Ok(name) => name,
                Err(err) => {
                    let _ = windows_handle_set_delete_on_close(&file);
                    return Err(err);
                }
            };
            let candidate_path = parent.join(&candidate_name);
            match windows_handle_rename_no_replace(&file, &candidate_name) {
                Ok(()) => {
                    renamed_path = Some(candidate_path);
                    break;
                }
                Err(err)
                    if err.kind() == io::ErrorKind::AlreadyExists
                        || matches!(err.raw_os_error(), Some(80 | 183)) => {}
                Err(err) => {
                    let _ = windows_handle_set_delete_on_close(&file);
                    return Err(CryptoError::Io(err));
                }
            }
        }
        let Some(final_renamed) = renamed_path else {
            let _ = windows_handle_set_delete_on_close(&file);
            return Err(CryptoError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "failed to allocate collision-free random filename for MFT scrub",
            )));
        };
        on_renamed(&final_renamed);
        windows_handle_set_delete_on_close(&file)?;
        drop(file);
        Ok(final_renamed)
    }
    #[cfg(not(windows))]
    {
        drop(file);
        for _ in 0..SHRED_RENAME_ATTEMPTS {
            let candidate_name = next_name()?;
            let candidate_path = parent.join(candidate_name);
            if fs::symlink_metadata(&candidate_path).is_ok() {
                continue;
            }
            fs::rename(orig_path, &candidate_path)?;
            on_renamed(&candidate_path);
            fs::remove_file(&candidate_path)?;
            return Ok(candidate_path);
        }
        Err(CryptoError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate collision-free random filename for MFT scrub",
        )))
    }
}

fn generate_random_mft_name(target_len: usize) -> Result<String, CryptoError> {
    // Rejection-sampling threshold: 62 * 4 = 248 (uniform over 62 ASCII alphanumeric chars).
    const LIMIT: u8 = 248;
    let clamped = target_len.clamp(SHRED_RENAME_MIN_LEN, SHRED_RENAME_MAX_LEN);
    let mut name = String::with_capacity(clamped);
    let mut entropy = Zeroizing::new([0u8; 32]);
    while name.len() < clamped {
        os_csprng_fill(entropy.as_mut_slice())?;
        for &byte in entropy.iter() {
            if byte < LIMIT {
                let idx = usize::from(byte % 62);
                if let Some(&ch) = SHRED_NAME_ALPHABET.get(idx) {
                    name.push(char::from(ch));
                    if name.len() == clamped {
                        break;
                    }
                }
            }
        }
    }
    Ok(name)
}

/// Guards against self-deletion by proving `source` and `dest` are distinct regular files.
///
/// Validates both canonical paths and (on Windows) Win32 file identity
/// `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` to catch NTFS hard links and subst aliases.
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::InvalidDestinationType`],
/// [`CryptoError::SameInputAndOutput`], or [`CryptoError::Io`].
pub fn ensure_distinct_source_and_dest(source: &Path, dest: &Path) -> Result<(), CryptoError> {
    validate_path_ancestors_no_symlinks(source)?;
    validate_path_ancestors_no_symlinks(dest)?;

    let src_meta = fs::symlink_metadata(source)?;
    if is_reparse_or_symlink(&src_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: source.display().to_string(),
        });
    }
    if !src_meta.is_file() {
        return Err(CryptoError::InvalidDestinationType {
            message: String::from("source path is not a regular file"),
        });
    }

    let dst_meta = fs::symlink_metadata(dest)?;
    if is_reparse_or_symlink(&dst_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: dest.display().to_string(),
        });
    }
    if !dst_meta.is_file() {
        return Err(CryptoError::InvalidDestinationType {
            message: String::from("destination path is not a regular file"),
        });
    }

    let canon_src = fs::canonicalize(source)?;
    let canon_dst = fs::canonicalize(dest)?;
    check_path_overlap(&canon_src, &canon_dst)?;
    check_path_overlap(&canon_dst, &canon_src)?;

    #[cfg(windows)]
    {
        if let (Some(src_id), Some(dst_id)) =
            (windows_file_identity(source)?, windows_file_identity(dest)?)
        {
            if src_id == dst_id {
                return Err(CryptoError::SameInputAndOutput);
            }
        }
    }

    Ok(())
}

/// Returns a platform file identity key `(volume_serial, index_high, index_low)` on Windows
/// (`GetFileInformationByHandle` without following reparse points) to detect NTFS hard links and
/// subst/mount aliases. Returns `Ok(None)` when unavailable.
#[cfg(windows)]
pub(crate) fn file_identity_key(path: &Path) -> io::Result<Option<(u32, u32, u32)>> {
    windows_file_identity(path)
}

/// Non-Windows stub for `file_identity_key`.
#[cfg(not(windows))]
pub(crate) const fn file_identity_key(_path: &Path) -> io::Result<Option<(u32, u32, u32)>> {
    Ok(None)
}

/// If both `source` and `dest` currently exist as non-symlink regular files, rejects aliases
/// (such as NTFS hard links) that refer to the exact same underlying file (`SameInputAndOutput`).
///
/// Must be invoked **before** any atomic write/rename (`MoveFileExW`), because replacing a
/// hardlink destination with a fresh `.tmp` inode would break the link before post-write checks.
///
/// # Errors
/// Returns [`CryptoError::SameInputAndOutput`] or [`CryptoError::Io`].
pub fn reject_same_existing_file_identity(source: &Path, dest: &Path) -> Result<(), CryptoError> {
    if let (Ok(sm), Ok(dm)) = (fs::symlink_metadata(source), fs::symlink_metadata(dest)) {
        if sm.is_file()
            && dm.is_file()
            && !is_reparse_or_symlink(&sm)
            && !is_reparse_or_symlink(&dm)
        {
            if let (Some(src_id), Some(dst_id)) =
                (file_identity_key(source)?, file_identity_key(dest)?)
            {
                if src_id == dst_id {
                    return Err(CryptoError::SameInputAndOutput);
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn windows_handle_identity_info(file: &File) -> io::Result<FileIdentityInfo> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let handle: HANDLE = file.as_raw_handle();
    let mut info = core::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
    // SAFETY: `handle` is an open Win32 file handle owned by `file`, and `info` points to a
    // properly aligned `BY_HANDLE_FILE_INFORMATION` output buffer.
    let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `GetFileInformationByHandle` returned non-zero and initialized `info`.
    let info = unsafe { info.assume_init() };
    Ok(FileIdentityInfo {
        key: (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ),
        n_links: info.nNumberOfLinks,
    })
}

#[cfg(windows)]
fn file_identity_info_strict(path: &Path) -> io::Result<Option<FileIdentityInfo>> {
    let file = open_regular_read_no_follow(path)?;
    Ok(Some(windows_handle_identity_info(&file)?))
}

#[cfg(not(windows))]
const fn file_identity_info_strict(_path: &Path) -> io::Result<Option<FileIdentityInfo>> {
    Ok(None)
}

#[cfg(windows)]
fn windows_file_identity(path: &Path) -> io::Result<Option<(u32, u32, u32)>> {
    let file = open_regular_read_no_follow(path)?;
    Ok(windows_handle_identity_info(&file).ok().map(|i| i.key))
}

/// Enforces the mandatory Verify-Before-Delete gate before invoking
/// [`shred_file_best_effort_cancellable`]:
/// 1. Checks cancellation (`0` bytes of `source` touched if cancelled).
/// 2. Proves `source` and `dest` are distinct non-symlink regular files (canonical path + Win32
///    file identity).
/// 3. Executes on-disk cryptographic verification `verify_dest()`.
/// 4. Re-checks cancellation.
/// 5. ONLY when steps 1–4 ALL succeed, invokes [`shred_file_best_effort_cancellable(source, cancel)`]
///    so `WTS_SESSION_LOCK` or user cancellation never blocks on a large-file shred (`KB-09-R6-01`).
///
/// # Errors
/// Propagates cancellation, path/identity guard failures, verification failures, or shred I/O
/// errors. On any error before step 5, `0` bytes of `source` are overwritten or deleted.
pub fn verify_dest_then_shred_source<F>(
    source: &Path,
    dest: &Path,
    cancel: Option<&AtomicBool>,
    verify_dest: F,
) -> Result<(), CryptoError>
where
    F: FnOnce() -> Result<(), CryptoError>,
{
    check_cancel(cancel)?;
    ensure_distinct_source_and_dest(source, dest)?;
    verify_dest()?;
    check_cancel(cancel)?;
    shred_file_best_effort_cancellable(source, cancel)
}

/// Verifies a committed `TFS2` or legacy `TFS1` output on disk and ONLY THEN shreds `source`.
///
/// Uses full constant-time streaming `HMAC-SHA256` for `TFS2` and header + exact padded size for
/// legacy `TFS1` (plus optional transient in-memory SHA-256 verification per `CRT-27`).
///
/// # Errors
/// Returns [`CryptoError::AuthenticationFailed`], [`CryptoError::SameInputAndOutput`],
/// [`CryptoError::SymlinkRejected`], [`CryptoError::Cancelled`], or I/O errors without touching
/// `source` if verification fails.
pub fn verify_committed_tfs_and_shred(
    source: &Path,
    dest: &Path,
    password_utf8: &[u8],
    expected_format: FileFormat,
    expected_original_size: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    verify_committed_tfs_and_shred_with_hash(
        source,
        dest,
        password_utf8,
        expected_format,
        expected_original_size,
        None,
        cancel,
    )
}

/// Verifies a committed `TFS2`/`TFS1` file (including transient `SHA-256` check) then shreds `source`.
///
/// For MAC-less Zone 1 `TFS1` containers, additionally verifies the committed on-disk ciphertext
/// `SHA-256` against `expected_ciphertext_sha256` in constant time (`CRT-27`) before shredding.
///
/// # Errors
/// Returns [`CryptoError::AuthenticationFailed`], [`CryptoError::SameInputAndOutput`],
/// [`CryptoError::SymlinkRejected`], [`CryptoError::Cancelled`], or I/O errors without touching
/// `source` if verification fails.
pub fn verify_committed_tfs_and_shred_with_hash(
    source: &Path,
    dest: &Path,
    password_utf8: &[u8],
    expected_format: FileFormat,
    expected_original_size: u64,
    expected_ciphertext_sha256: Option<&[u8; HMAC_SHA256_LEN]>,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    verify_dest_then_shred_source(source, dest, cancel, || {
        let verified = verify_file_with_legacy(
            dest,
            password_utf8,
            expected_format == FileFormat::Tfs1,
            cancel,
        )?;
        match expected_format {
            FileFormat::Tfs2 => {
                if verified.format != FileFormat::Tfs2
                    || !verified.mac_verified
                    || verified.original_size != expected_original_size
                {
                    return Err(CryptoError::AuthenticationFailed);
                }
            }
            FileFormat::Tfs1 => {
                let inspected = inspect_file(dest)?;
                if inspected.format != FileFormat::Tfs1
                    || !inspected.size_valid
                    || inspected.original_size != expected_original_size
                    || verified.format != FileFormat::Tfs1
                    || verified.original_size != expected_original_size
                {
                    return Err(CryptoError::AuthenticationFailed);
                }
                if let Some(expected_hash) = expected_ciphertext_sha256 {
                    let actual_hash =
                        sha256_regular_file_checked(dest, CancelFlags::single(cancel))?;
                    if !bool::from(actual_hash.ct_eq(expected_hash)) {
                        return Err(CryptoError::AuthenticationFailed);
                    }
                }
            }
        }
        Ok(())
    })
}

/// Rejects shredding/removing CWD, any CWD ancestor, or a filesystem root (`EXT-08`).
///
/// Checked upfront strictly BEFORE any output file is written or any source file is shredded.
///
/// # Errors
/// Returns [`CryptoError::InvalidDestinationType`], [`CryptoError::SymlinkRejected`], or
/// [`CryptoError::Io`].
pub fn validate_dir_safe_to_shred_remove(dir: &Path) -> Result<(), CryptoError> {
    validate_path_ancestors_no_symlinks(dir)?;
    let canon_dir = fs::canonicalize(dir)?;
    if canon_dir.parent().is_none() {
        return Err(CryptoError::InvalidDestinationType {
            message: format!(
                "cannot shred and remove a filesystem root directory: {}",
                dir.display()
            ),
        });
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(canon_cwd) = fs::canonicalize(&cwd) {
            if matches!(
                check_path_overlap(&canon_dir, &canon_cwd),
                Err(CryptoError::SameInputAndOutput | CryptoError::OutputInsideInput)
            ) {
                return Err(CryptoError::InvalidDestinationType {
                    message: format!(
                        "cannot shred and remove the current working directory or its ancestor: {}",
                        dir.display()
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Safely removes empty source directories bottom-up after a 100% verified folder encryption.
///
/// NEVER follows or deletes symbolic links / NTFS junctions / reparse points, and ONLY removes a
/// directory when `0` child entries (regular files, symlinks, or non-empty subdirectories) remain.
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`] if `root` itself or any ancestor is a symlink/junction,
/// or propagates I/O errors.
pub fn remove_empty_source_tree_safe(root: &Path) -> Result<u64, CryptoError> {
    validate_path_ancestors_no_symlinks(root)?;
    let meta = fs::symlink_metadata(root)?;
    if is_reparse_or_symlink(&meta) {
        return Err(CryptoError::SymlinkRejected {
            path: root.display().to_string(),
        });
    }
    if !meta.is_dir() {
        return Ok(0);
    }

    let mut removed = 0u64;
    let _ = remove_empty_dir_recursive(root, &mut removed)?;
    Ok(removed)
}

fn remove_empty_dir_recursive(dir: &Path, removed_count: &mut u64) -> Result<bool, CryptoError> {
    // CRT-23: Enumerate directory via `read_dir_zeroizing` (no unzeroized `FindFirstFile`
    // buffers; reparse-point check read directly from kernel `FileFullDirectoryInfo`).
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let mut all_children_removed = true;
    read_dir_zeroizing(dir, |entry| {
        if entry.is_reparse_point || !entry.is_dir {
            all_children_removed = false;
        } else {
            subdirs.push(entry.join_path(dir));
        }
        true
    })?;
    subdirs.sort();

    for subdir in subdirs {
        let meta = fs::symlink_metadata(&subdir)?;
        if is_reparse_or_symlink(&meta) || !meta.is_dir() {
            all_children_removed = false;
            continue;
        }
        if !remove_empty_dir_recursive(&subdir, removed_count)? {
            all_children_removed = false;
        }
    }

    if !all_children_removed {
        return Ok(false);
    }

    // Re-check directory is strictly empty right before atomic kernel `remove_dir`.
    let mut has_any_child = false;
    read_dir_zeroizing(dir, |_| {
        has_any_child = true;
        false
    })?;
    if has_any_child {
        return Ok(false);
    }
    fs::remove_dir(dir)?;
    *removed_count = removed_count.saturating_add(1);
    Ok(true)
}

/// Deletes a regular file on disk, optionally running hardened best-effort shredding
/// ([`shred_file_best_effort`]: CSPRNG + zeroes + `set_len(0)` + random NTFS MFT rename + unlink)
/// when `zero_overwrite == true`.
///
/// Strictly refuses symbolic links/reparse points and directories (`0` traversal risk).
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::InvalidDestinationType`], or I/O errors.
pub fn delete_file_optional_zero_overwrite(
    path: &Path,
    zero_overwrite: bool,
) -> Result<(), CryptoError> {
    delete_file_optional_zero_overwrite_cancellable(path, zero_overwrite, None)
}

/// Cancellable variant of [`delete_file_optional_zero_overwrite`] (`EXT-R5-03`).
///
/// # Errors
/// Returns [`CryptoError::Cancelled`], [`CryptoError::SymlinkRejected`],
/// [`CryptoError::InvalidDestinationType`], or I/O errors.
pub fn delete_file_optional_zero_overwrite_cancellable(
    path: &Path,
    zero_overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    check_cancel(cancel)?;
    validate_path_ancestors_no_symlinks(path)?;
    if zero_overwrite {
        return shred_file_best_effort_cancellable(path, cancel);
    }

    let meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&meta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !meta.is_file() {
        return Err(CryptoError::InvalidDestinationType {
            message: String::from("target path is not a regular file"),
        });
    }

    check_cancel(cancel)?;
    fs::remove_file(path)?;
    Ok(())
}

/// Credentials supplied to [`audit_vault_path`] (strictly read-only, `0` disk writes).
pub struct VaultAuditCredentials<'a> {
    pub passwords: &'a [LockedBytes],
    pub pq_vault: Option<&'a PqVault>,
    pub age_identities: &'a [AgeX25519Identity],
    pub verify_inner_archives: bool,
    pub skip_symlinks: bool,
    /// Explicit opt-in permitting verification of weak legacy PKWARE `ZipCrypto` ZIP entries
    /// (default `false`: fail closed per `CRT-14` / `CRT2-M2`).
    pub allow_weak_zipcrypto: bool,
    pub max_ram_bytes: usize,
}

/// Constant-time integrity audit summary across single files, archives, or folder subtrees.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VaultAuditSummary {
    pub total_checked: u64,
    pub ok_count: u64,
    pub corrupted_count: u64,
    pub unauthenticated_count: u64,
    pub needs_key_count: u64,
    pub skipped_symlinks: u64,
    /// Count of verified archives that contained weak legacy PKWARE `ZipCrypto` entries
    /// (permitted only when `allow_weak_zipcrypto == true`, `CRT2-M2`).
    pub weak_zipcrypto_count: u64,
    /// Count of archives rejected fail-closed because they contained weak legacy PKWARE
    /// `ZipCrypto` entries while `allow_weak_zipcrypto == false` (`CRT2-M2`).
    pub weak_zipcrypto_rejected_count: u64,
}

const fn plural_files_ru(n: u64) -> &'static str {
    let rem100 = n % 100;
    if rem100 >= 11 && rem100 <= 14 {
        "файлов"
    } else {
        match n % 10 {
            1 => "файл",
            2..=4 => "файла",
            _ => "файлов",
        }
    }
}

impl VaultAuditSummary {
    /// Formats the mandatory Russian summary banner
    /// (`Проверен 1 файл` / `Проверено N файла/файлов: OK / повреждено / без MAC`, `CRT18-S1-03`).
    #[must_use]
    pub fn summary_ru(&self) -> String {
        let word = plural_files_ru(self.total_checked);
        let rem100 = self.total_checked % 100;
        let verb = if self.total_checked % 10 == 1 && rem100 != 11 {
            "Проверен"
        } else {
            "Проверено"
        };
        let mut out = format!(
            "{verb} {} {word}: OK — {} / повреждено — {} / без MAC — {}",
            self.total_checked, self.ok_count, self.corrupted_count, self.unauthenticated_count
        );
        if self.needs_key_count > 0 {
            let _ = write!(out, " / нужен ключ — {}", self.needs_key_count);
        }
        if self.weak_zipcrypto_count > 0 {
            let _ = write!(out, " / слабый ZipCrypto — {}", self.weak_zipcrypto_count);
        }
        if self.skipped_symlinks > 0 {
            let _ = write!(out, " (пропущено ссылок: {})", self.skipped_symlinks);
        }
        out
    }

    /// Returns `true` if at least one checked file/archive was corrupted or failed MAC/AEAD/CRC.
    #[must_use]
    pub const fn has_failures(&self) -> bool {
        self.corrupted_count > 0
    }
}

/// Runs a read-only constant-time integrity audit (`0` disk writes) on a file or folder subtree.
///
/// Verifies `TFS2` HMAC-SHA256 (plus inner archive CRC when `verify_inner_archives` is set),
/// `SSP1` AEAD (when `pq_vault` is available), `.age` ChaCha20-Poly1305 STREAM (when key or
/// passphrase is available), plain archive CRCs (`.zip`/`.7z`/`.tar.*`), and flags legacy `TFS1`
/// / `SendOtherSocials TFS1` containers as unauthenticated (`без MAC`).
///
/// # Errors
/// Returns [`CryptoError::Cancelled`] if cancelled or [`CryptoError::SymlinkRejected`] / I/O errors
/// on invalid root target.
pub fn audit_vault_path(
    target: &Path,
    creds: &VaultAuditCredentials<'_>,
    cancel: Option<&AtomicBool>,
) -> Result<VaultAuditSummary, CryptoError> {
    check_cancel(cancel)?;
    validate_path_ancestors_no_symlinks(target)?;
    let meta = fs::symlink_metadata(target)?;
    if is_reparse_or_symlink(&meta) {
        return Err(CryptoError::SymlinkRejected {
            path: target.display().to_string(),
        });
    }

    let mut summary = VaultAuditSummary::default();
    if meta.is_file() {
        audit_single_file(target, creds, cancel, &mut summary)?;
        return Ok(summary);
    }

    let mut stack: Vec<PathBuf> = vec![target.to_path_buf()];
    while let Some(dir) = stack.pop() {
        check_cancel(cancel)?;
        // CRT-23: Enumerate via `read_dir_zeroizing` (zero unzeroized `FindFirstFile` names;
        // detect symlinks/junctions directly from kernel `FileFullDirectoryInfo`).
        let mut entries: Vec<(PathBuf, bool, bool, bool)> = Vec::new();
        read_dir_zeroizing(&dir, |entry| {
            entries.push((
                entry.join_path(&dir),
                entry.is_reparse_point,
                entry.is_dir,
                entry.is_file,
            ));
            true
        })?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (path, is_reparse, is_dir, is_file) in entries {
            check_cancel(cancel)?;
            let em = fs::symlink_metadata(&path)?;
            if is_reparse || is_reparse_or_symlink(&em) {
                if creds.skip_symlinks {
                    summary.skipped_symlinks = summary.skipped_symlinks.saturating_add(1);
                    continue;
                }
                return Err(CryptoError::SymlinkRejected {
                    path: path.display().to_string(),
                });
            }
            if is_dir && em.is_dir() {
                stack.push(path);
            } else if is_file && em.is_file() {
                audit_single_file(&path, creds, cancel, &mut summary)?;
            }
        }
    }

    Ok(summary)
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<(), CryptoError> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(CryptoError::Cancelled);
    }
    Ok(())
}

fn audit_single_file(
    path: &Path,
    creds: &VaultAuditCredentials<'_>,
    cancel: Option<&AtomicBool>,
    summary: &mut VaultAuditSummary,
) -> Result<(), CryptoError> {
    check_cancel(cancel)?;
    match detect_container_kind(path) {
        Ok(ContainerKind::Tfs2) => {
            summary.total_checked = summary.total_checked.saturating_add(1);
            audit_tfs2_file(path, creds, cancel, summary)?;
        }
        Ok(ContainerKind::Tfs1) => {
            summary.total_checked = summary.total_checked.saturating_add(1);
            // CRT-03: Hard-fail forged `.tfs2`/`.ssp`/`.age` files carrying unauthenticated `TFS1` magic.
            if path_asserts_authenticated_container(path) {
                summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            } else {
                match inspect_file(path) {
                    Ok(info) if info.format == FileFormat::Tfs1 && info.size_valid => {
                        summary.unauthenticated_count =
                            summary.unauthenticated_count.saturating_add(1);
                    }
                    Ok(_) | Err(_) => {
                        summary.corrupted_count = summary.corrupted_count.saturating_add(1);
                    }
                }
            }
        }
        Ok(ContainerKind::SosTfs1) => {
            summary.total_checked = summary.total_checked.saturating_add(1);
            // CRT-03: Hard-fail forged `.tfs2`/`.ssp`/`.age` files carrying unauthenticated `SosTfs1` magic.
            if path_asserts_authenticated_container(path) {
                summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            } else if inspect_sos_tfs1_file(path).is_ok() {
                summary.unauthenticated_count = summary.unauthenticated_count.saturating_add(1);
            } else {
                summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            }
        }
        Ok(ContainerKind::Ssp1) => {
            summary.total_checked = summary.total_checked.saturating_add(1);
            audit_ssp1_file(path, creds, cancel, summary)?;
        }
        Ok(ContainerKind::Age) => {
            summary.total_checked = summary.total_checked.saturating_add(1);
            audit_age_file(path, creds, cancel, summary)?;
        }
        Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
        Err(CryptoError::SymlinkRejected { path: sym }) => {
            if creds.skip_symlinks {
                summary.skipped_symlinks = summary.skipped_symlinks.saturating_add(1);
            } else {
                return Err(CryptoError::SymlinkRejected { path: sym });
            }
        }
        Err(CryptoError::InvalidMagic { .. } | CryptoError::TruncatedFile { .. }) => {
            if looks_like_vault_extension(path) {
                // Vault-extension file whose magic header is corrupted or truncated (`KB-07-02`).
                summary.total_checked = summary.total_checked.saturating_add(1);
                summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            } else if let Some(outcome) = audit_plain_archive_if_candidate(path, creds, cancel)? {
                summary.total_checked = summary.total_checked.saturating_add(1);
                apply_archive_audit_outcome(outcome, summary);
            }
        }
        Err(_) => {
            // Unreadable vault-extension or archive candidate file MUST NOT be silently skipped (`KB-07-02`).
            if looks_like_vault_extension(path) || is_plain_archive_extension(path) {
                summary.total_checked = summary.total_checked.saturating_add(1);
                summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveAuditOutcome {
    Ok { had_weak_zipcrypto: bool },
    Corrupted,
    WeakZipCryptoRejected,
    NeedsKey,
}

const fn apply_archive_audit_outcome(
    outcome: ArchiveAuditOutcome,
    summary: &mut VaultAuditSummary,
) {
    match outcome {
        ArchiveAuditOutcome::Ok { had_weak_zipcrypto } => {
            summary.ok_count = summary.ok_count.saturating_add(1);
            if had_weak_zipcrypto {
                summary.weak_zipcrypto_count = summary.weak_zipcrypto_count.saturating_add(1);
            }
        }
        ArchiveAuditOutcome::Corrupted => {
            summary.corrupted_count = summary.corrupted_count.saturating_add(1);
        }
        ArchiveAuditOutcome::WeakZipCryptoRejected => {
            summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            summary.weak_zipcrypto_rejected_count =
                summary.weak_zipcrypto_rejected_count.saturating_add(1);
        }
        ArchiveAuditOutcome::NeedsKey => {
            summary.needs_key_count = summary.needs_key_count.saturating_add(1);
        }
    }
}

fn audit_tfs2_file(
    path: &Path,
    creds: &VaultAuditCredentials<'_>,
    cancel: Option<&AtomicBool>,
    summary: &mut VaultAuditSummary,
) -> Result<(), CryptoError> {
    let has_any_pw = creds.passwords.iter().any(|pw| !pw.is_empty());
    if !has_any_pw {
        match inspect_file(path) {
            Ok(info) if info.format == FileFormat::Tfs2 && info.size_valid => {
                summary.needs_key_count = summary.needs_key_count.saturating_add(1);
            }
            _ => {
                summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            }
        }
        return Ok(());
    }

    let mut matched_pw: Option<&[u8]> = None;
    for pw in creds.passwords {
        check_cancel(cancel)?;
        if pw.is_empty() {
            continue;
        }
        match verify_file_with_legacy(path, pw.as_bytes(), false, cancel) {
            Ok(_) => {
                matched_pw = Some(pw.as_bytes());
                break;
            }
            Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
            Err(_) => {}
        }
    }

    let Some(pw_bytes) = matched_pw else {
        summary.corrupted_count = summary.corrupted_count.saturating_add(1);
        return Ok(());
    };

    if creds.verify_inner_archives && looks_like_inner_archive_name(path) {
        let mut ra = match SecureRandomAccessReader::open(path, pw_bytes, cancel) {
            Ok(r) => r,
            Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
            Err(_) => {
                summary.corrupted_count = summary.corrupted_count.saturating_add(1);
                return Ok(());
            }
        };
        let mut hdr = Zeroizing::new([0u8; AUDIT_HEADER_PEEK_BYTES]);
        let Ok(read_len) = ra.read(hdr.as_mut_slice()) else {
            summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            return Ok(());
        };
        if ra.seek(SeekFrom::Start(0)).is_err() {
            summary.corrupted_count = summary.corrupted_count.saturating_add(1);
            return Ok(());
        }
        let stripped = crate::viewer::strip_outer_encrypted_suffixes(
            path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        );
        if detect_archive_format(stripped, hdr.get(..read_len).unwrap_or(&[])).is_some() {
            let source = SecureSeekSource::from_random_access(ra);
            let outcome = audit_archive_source(
                &source,
                stripped,
                ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs2),
                creds.passwords,
                creds.allow_weak_zipcrypto,
                creds.max_ram_bytes,
                cancel,
            )?;
            drop(source);
            apply_archive_audit_outcome(outcome, summary);
            return Ok(());
        }
    }

    summary.ok_count = summary.ok_count.saturating_add(1);
    Ok(())
}

fn audit_ssp1_file(
    path: &Path,
    creds: &VaultAuditCredentials<'_>,
    cancel: Option<&AtomicBool>,
    summary: &mut VaultAuditSummary,
) -> Result<(), CryptoError> {
    check_cancel(cancel)?;
    let Some(vault) = creds.pq_vault else {
        if inspect_ssp1_file(path).is_ok() {
            summary.needs_key_count = summary.needs_key_count.saturating_add(1);
        } else {
            summary.corrupted_count = summary.corrupted_count.saturating_add(1);
        }
        return Ok(());
    };

    let key_refs = vault.own_keypairs();
    match verify_ssp1_file(path, &key_refs, cancel) {
        Ok(_) => {
            summary.ok_count = summary.ok_count.saturating_add(1);
        }
        Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
        Err(CryptoError::NoMatchingKey) => {
            summary.needs_key_count = summary.needs_key_count.saturating_add(1);
        }
        Err(_) => {
            summary.corrupted_count = summary.corrupted_count.saturating_add(1);
        }
    }
    Ok(())
}

fn audit_age_file(
    path: &Path,
    creds: &VaultAuditCredentials<'_>,
    cancel: Option<&AtomicBool>,
    summary: &mut VaultAuditSummary,
) -> Result<(), CryptoError> {
    check_cancel(cancel)?;
    let has_any_pw = creds.passwords.iter().any(|pw| !pw.is_empty());
    if creds.age_identities.is_empty() && !has_any_pw {
        if inspect_age_file(path).is_ok() {
            summary.needs_key_count = summary.needs_key_count.saturating_add(1);
        } else {
            summary.corrupted_count = summary.corrupted_count.saturating_add(1);
        }
        return Ok(());
    }

    let mut saw_no_matching_key = false;
    let mut saw_hard_error = false;

    if !creds.age_identities.is_empty() {
        let id_refs: Vec<&AgeX25519Identity> = creds.age_identities.iter().collect();
        let age_creds = AgeDecryptCredentials::identities(&id_refs);
        match verify_age_file(path, &age_creds, cancel) {
            Ok(_) => {
                summary.ok_count = summary.ok_count.saturating_add(1);
                return Ok(());
            }
            Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
            Err(CryptoError::NoMatchingKey) => saw_no_matching_key = true,
            Err(_) => saw_hard_error = true,
        }
    }

    for pw in creds.passwords {
        check_cancel(cancel)?;
        if pw.is_empty() {
            continue;
        }
        let age_creds = AgeDecryptCredentials::passphrase(pw.as_bytes());
        match verify_age_file(path, &age_creds, cancel) {
            Ok(_) => {
                summary.ok_count = summary.ok_count.saturating_add(1);
                return Ok(());
            }
            Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
            Err(CryptoError::NoMatchingKey) => saw_no_matching_key = true,
            Err(_) => saw_hard_error = true,
        }
    }

    if saw_no_matching_key && !saw_hard_error {
        summary.needs_key_count = summary.needs_key_count.saturating_add(1);
    } else {
        summary.corrupted_count = summary.corrupted_count.saturating_add(1);
    }
    Ok(())
}

fn audit_plain_archive_if_candidate(
    path: &Path,
    creds: &VaultAuditCredentials<'_>,
    cancel: Option<&AtomicBool>,
) -> Result<Option<ArchiveAuditOutcome>, CryptoError> {
    check_cancel(cancel)?;
    if !is_plain_archive_extension(path) {
        return Ok(None);
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let Ok(source) = SecureSeekSource::open_plain_file(path) else {
        return Ok(Some(ArchiveAuditOutcome::Corrupted));
    };
    let outcome = audit_archive_source(
        &source,
        name,
        ArchiveOpenMode::PlainOptIn,
        creds.passwords,
        creds.allow_weak_zipcrypto,
        creds.max_ram_bytes,
        cancel,
    )?;
    drop(source);
    Ok(Some(outcome))
}

fn audit_archive_source(
    source: &SecureSeekSource,
    name_hint: &str,
    open_mode: ArchiveOpenMode,
    passwords: &[LockedBytes],
    allow_weak_zipcrypto: bool,
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<ArchiveAuditOutcome, CryptoError> {
    check_cancel(cancel)?;
    let pw_slices: Vec<&[u8]> = passwords
        .iter()
        .map(LockedBytes::as_bytes)
        .filter(|pw| !pw.is_empty())
        .collect();
    // CRT-32 / CRT2-M2: Wire caller-provided `VaultAuditCredentials::max_ram_bytes` and
    // `allow_weak_zipcrypto` into `ArchiveRamBudget` and `ArchiveLimits`.
    let ram_cap_u64 = if max_ram_bytes == 0 {
        DEFAULT_ARCHIVE_MAX_TOTAL_BYTES
    } else {
        u64::try_from(max_ram_bytes).unwrap_or(DEFAULT_ARCHIVE_MAX_TOTAL_BYTES)
    };
    let budget = Arc::new(ArchiveRamBudget::new(ram_cap_u64));
    let limits = ArchiveLimits {
        max_entry_bytes: ram_cap_u64.min(DEFAULT_ARCHIVE_MAX_ENTRY_BYTES),
        max_total_bytes: ram_cap_u64.min(DEFAULT_ARCHIVE_MAX_TOTAL_BYTES),
        max_central_dir_bytes: ram_cap_u64.min(DEFAULT_STREAM_ZIP_MAX_CENTRAL_DIR_BYTES),
        max_decoder_mem_kb: usize::try_from((ram_cap_u64 / 1024).max(1))
            .unwrap_or(DEFAULT_ARCHIVE_DECODER_MEM_KB)
            .min(DEFAULT_ARCHIVE_DECODER_MEM_KB),
        allow_weak_zipcrypto,
        ..ArchiveLimits::default()
    };

    let first_clone = match source.try_clone() {
        Ok(c) => c,
        Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
        Err(_) => return Ok(ArchiveAuditOutcome::Corrupted),
    };

    let mut opened = match UniversalArchive::open_cancellable(
        first_clone,
        name_hint,
        None,
        open_mode,
        limits,
        Arc::clone(&budget),
        cancel,
    ) {
        Ok(archive) => archive,
        Err(ArchiveError::PasswordRequired) => {
            if pw_slices.is_empty() {
                return Ok(ArchiveAuditOutcome::NeedsKey);
            }
            let Some(archive) = try_open_archive_with_passwords(
                source, name_hint, open_mode, &pw_slices, limits, &budget, cancel,
            )?
            else {
                return Ok(ArchiveAuditOutcome::Corrupted);
            };
            archive
        }
        Err(ArchiveError::Crypto(CryptoError::Cancelled)) => return Err(CryptoError::Cancelled),
        Err(_) => return Ok(ArchiveAuditOutcome::Corrupted),
    };

    check_cancel(cancel)?;
    let had_weak_zipcrypto = opened.has_weak_zipcrypto_entries();
    let verify_res = opened.verify_integrity_with_passwords(&pw_slices, cancel);
    opened.wipe();
    match verify_res {
        Ok(report) if report.skipped_encrypted_entries > 0 => Ok(ArchiveAuditOutcome::NeedsKey),
        Ok(_) => Ok(ArchiveAuditOutcome::Ok { had_weak_zipcrypto }),
        Err(ArchiveError::Zip(crate::secure_zip::ZipError::WeakZipCryptoOptInRequired {
            ..
        })) => Ok(ArchiveAuditOutcome::WeakZipCryptoRejected),
        Err(ArchiveError::PasswordRequired) => Ok(ArchiveAuditOutcome::NeedsKey),
        Err(ArchiveError::Crypto(CryptoError::Cancelled)) => Err(CryptoError::Cancelled),
        Err(_) => Ok(ArchiveAuditOutcome::Corrupted),
    }
}

fn try_open_archive_with_passwords(
    source: &SecureSeekSource,
    name_hint: &str,
    open_mode: ArchiveOpenMode,
    pw_slices: &[&[u8]],
    limits: ArchiveLimits,
    budget: &Arc<ArchiveRamBudget>,
    cancel: Option<&AtomicBool>,
) -> Result<Option<UniversalArchive>, CryptoError> {
    for &pw in pw_slices {
        check_cancel(cancel)?;
        let cloned = match source.try_clone() {
            Ok(c) => c,
            Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
            Err(_) => return Ok(None),
        };
        match UniversalArchive::open_cancellable(
            cloned,
            name_hint,
            Some(pw),
            open_mode,
            limits,
            Arc::clone(budget),
            cancel,
        ) {
            Ok(archive) => return Ok(Some(archive)),
            Err(ArchiveError::PasswordRequired | ArchiveError::WrongPassword) => {}
            Err(ArchiveError::Crypto(CryptoError::Cancelled)) => {
                return Err(CryptoError::Cancelled);
            }
            Err(_) => return Ok(None),
        }
    }
    Ok(None)
}

fn looks_like_vault_extension(path: &Path) -> bool {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    [".tfs2", ".tfs1", ".ssp", ".age"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_plain_archive_extension(path: &Path) -> bool {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    [
        ".zip", ".7z", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
        ".tar.zst", ".tzst",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn looks_like_inner_archive_name(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let stripped = crate::viewer::strip_outer_encrypted_suffixes(name).to_ascii_lowercase();
    [
        ".zip", ".7z", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
        ".tar.zst", ".tzst",
    ]
    .iter()
    .any(|ext| stripped.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{encrypt_file_atomic, FileFormat};
    use crate::secure_zip::build_zip_in_memory;
    use crate::viewer::encrypt_bytes_to_tfs2_atomic;
    use tempfile::tempdir;

    #[test]
    fn delete_optional_zero_overwrite_removes_file_and_rejects_dir() {
        let dir = tempdir().expect("tempdir");
        let f1 = dir.path().join("secret.bin");
        fs::write(&f1, b"SENSITIVE_TEST_DATA_12345").expect("write");
        delete_file_optional_zero_overwrite(&f1, true).expect("zero delete");
        assert!(!f1.exists());

        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).expect("mkdir");
        assert!(delete_file_optional_zero_overwrite(&sub, true).is_err());
    }

    #[test]
    fn audit_vault_path_counts_ok_corrupted_and_legacy_tfs1_with_zero_disk_writes() {
        let dir = tempdir().expect("tempdir");
        let pw = b"audit-vault-pass";

        // 1. Valid TFS2 file
        let plain = dir.path().join("src.txt");
        fs::write(&plain, b"valid-secret").expect("write");
        let ok_tfs2 = dir.path().join("01_ok.txt.tfs2");
        encrypt_file_atomic(
            &plain,
            &ok_tfs2,
            pw,
            FileFormat::Tfs2,
            true,
            None,
            |_, _| {},
        )
        .expect("tfs2");

        // 2. Valid TFS2 .zip archive
        let zip_bytes = build_zip_in_memory(&[("inside.txt", b"ZIP_OK")], true).expect("zip");
        let ok_zip = dir.path().join("02_vault.zip.tfs2");
        encrypt_bytes_to_tfs2_atomic(&zip_bytes, &ok_zip, pw, true, None).expect("zip tfs2");

        // 3. Corrupted TFS2 file (bit flip)
        let bad_tfs2 = dir.path().join("03_bad.txt.tfs2");
        let mut bad_bytes = fs::read(&ok_tfs2).expect("read");
        if let Some(last) = bad_bytes.last_mut() {
            *last ^= 0xFF;
        }
        fs::write(&bad_tfs2, &bad_bytes).expect("write bad");

        // 4. Legacy TFS1 file (no MAC)
        let legacy_tfs1 = dir.path().join("04_legacy.txt.tfs1");
        encrypt_file_atomic(
            &plain,
            &legacy_tfs1,
            pw,
            FileFormat::Tfs1,
            true,
            None,
            |_, _| {},
        )
        .expect("tfs1");

        // Remove plaintext source so only vault files remain
        fs::remove_file(&plain).expect("rm plain");

        let pw_vec = [LockedBytes::from_slice(pw)];
        let creds = VaultAuditCredentials {
            passwords: &pw_vec,
            pq_vault: None,
            age_identities: &[],
            verify_inner_archives: true,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: crate::viewer::DEFAULT_VIEWER_MAX_RAM_BYTES,
        };
        let summary = audit_vault_path(dir.path(), &creds, None).expect("audit");
        assert_eq!(summary.total_checked, 4);
        assert_eq!(summary.ok_count, 2);
        assert_eq!(summary.corrupted_count, 1);
        assert_eq!(summary.unauthenticated_count, 1);
        assert!(summary.has_failures());
        assert_eq!(
            summary.summary_ru(),
            "Проверено 4 файла: OK — 2 / повреждено — 1 / без MAC — 1"
        );
    }

    #[test]
    fn audit_vault_path_catches_corrupted_winzip_aes_magic_corrupted_tfs2_cancel_and_locked_7z() {
        let dir = tempdir().expect("tempdir");
        let pw = b"WinZipAuditPass#2026";
        let sz_pw = "SevenZLocked#2026";

        // 1. Plain WinZip-AES .zip (intact & corrupted)
        let intact_wz = crate::streaming_zip::tests::build_winzip_aes_zip(
            "secret.txt",
            b"WINZIP_AUDIT_PAYLOAD_OK",
            pw,
            256,
            2,
            true,
        );
        let intact_wz_path = dir.path().join("intact_wz.zip");
        fs::write(&intact_wz_path, &intact_wz).expect("write intact wz");

        // Flip a byte inside the WinZip-AES payload (between LFH header+extra and CD).
        let mut corrupt_wz = intact_wz.clone();
        let flip_pos = 30 + "secret.txt".len() + 11 + 18;
        corrupt_wz[flip_pos] ^= 0xFF;
        let corrupt_wz_path = dir.path().join("corrupt_wz.zip");
        fs::write(&corrupt_wz_path, &corrupt_wz).expect("write corrupt wz");

        // 1a. Plain corrupted WinZip-AES WITH password -> corrupted=1, ok=0 (`KB-07-02`).
        let pw_ring = [LockedBytes::from_slice(pw)];
        let creds_pw = VaultAuditCredentials {
            passwords: &pw_ring,
            pq_vault: None,
            age_identities: &[],
            verify_inner_archives: true,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: crate::viewer::DEFAULT_VIEWER_MAX_RAM_BYTES,
        };
        let s_bad_wz = audit_vault_path(&corrupt_wz_path, &creds_pw, None).expect("audit bad wz");
        assert_eq!(s_bad_wz.total_checked, 1);
        assert_eq!(s_bad_wz.ok_count, 0);
        assert_eq!(s_bad_wz.corrupted_count, 1);

        // 1b. Plain intact WinZip-AES WITH password -> ok=1, corrupted=0.
        let s_ok_wz = audit_vault_path(&intact_wz_path, &creds_pw, None).expect("audit ok wz");
        assert_eq!(s_ok_wz.total_checked, 1);
        assert_eq!(s_ok_wz.ok_count, 1);
        assert_eq!(s_ok_wz.corrupted_count, 0);

        // 1c. Plain WinZip-AES WITHOUT password -> needs_key=1, ok=0 (NEVER false OK!).
        let creds_no_pw = VaultAuditCredentials {
            passwords: &[],
            pq_vault: None,
            age_identities: &[],
            verify_inner_archives: true,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: crate::viewer::DEFAULT_VIEWER_MAX_RAM_BYTES,
        };
        let s_no_pw =
            audit_vault_path(&corrupt_wz_path, &creds_no_pw, None).expect("audit wz no pw");
        assert_eq!(s_no_pw.total_checked, 1);
        assert_eq!(s_no_pw.ok_count, 0);
        assert_eq!(s_no_pw.needs_key_count, 1);

        // 2. TFS2 wrapping corrupted WinZip-AES .zip -> corrupted=1, ok=0 (`KB-07-02`).
        let wrapped_corrupt_wz = dir.path().join("wrapped_corrupt_wz.zip.tfs2");
        encrypt_bytes_to_tfs2_atomic(&corrupt_wz, &wrapped_corrupt_wz, pw, true, None)
            .expect("wrap corrupt wz");
        let s_wrap_bad =
            audit_vault_path(&wrapped_corrupt_wz, &creds_pw, None).expect("audit wrapped bad wz");
        assert_eq!(s_wrap_bad.total_checked, 1);
        assert_eq!(s_wrap_bad.ok_count, 0);
        assert_eq!(s_wrap_bad.corrupted_count, 1);

        // 3. Folder with good.txt.tfs2 + magic-corrupted .tfs2 + truncated .ssp -> corrupted=2 (`KB-07-02`).
        let magic_dir = dir.path().join("magic_probe");
        fs::create_dir(&magic_dir).expect("mkdir");
        let good_tfs2 = magic_dir.join("good.txt.tfs2");
        encrypt_bytes_to_tfs2_atomic(b"GOOD_TFS2", &good_tfs2, pw, true, None).expect("good tfs2");
        let mut flipped_magic = fs::read(&good_tfs2).expect("read good");
        flipped_magic[0] ^= 0x01; // Corrupt "TFS2" magic header!
        fs::write(magic_dir.join("corrupted_magic.txt.tfs2"), &flipped_magic)
            .expect("write corrupt magic");
        fs::write(magic_dir.join("truncated.ssp"), b"SS").expect("write trunc ssp");
        fs::write(magic_dir.join("readme.txt"), b"plain non-vault").expect("write readme");
        let s_magic = audit_vault_path(&magic_dir, &creds_pw, None).expect("audit magic dir");
        assert_eq!(s_magic.total_checked, 3);
        assert_eq!(s_magic.ok_count, 1);
        assert_eq!(s_magic.corrupted_count, 2);

        // 4. Encrypted-header .7z: no password -> needs_key=1 (NOT corrupted); multi-password keyring tries 2nd password -> ok=1 (`KB-07-02`).
        let enc_7z = crate::archive_formats::tests::build_7z_bytes(
            &[("vault/secret.txt", b"SEVENZ_HEADER_ENC_OK")],
            Some(sz_pw),
            true,
        );
        let enc_7z_path = dir.path().join("locked_headers.7z");
        fs::write(&enc_7z_path, &enc_7z).expect("write 7z");

        let s_7z_nopw =
            audit_vault_path(&enc_7z_path, &creds_no_pw, None).expect("audit locked 7z no pw");
        assert_eq!(s_7z_nopw.total_checked, 1);
        assert_eq!(s_7z_nopw.needs_key_count, 1);
        assert_eq!(s_7z_nopw.corrupted_count, 0);
        assert_eq!(s_7z_nopw.ok_count, 0);

        let multi_ring = [
            LockedBytes::from_slice(b"first-wrong-password"),
            LockedBytes::from_slice(sz_pw.as_bytes()),
        ];
        let creds_multi = VaultAuditCredentials {
            passwords: &multi_ring,
            pq_vault: None,
            age_identities: &[],
            verify_inner_archives: true,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: crate::viewer::DEFAULT_VIEWER_MAX_RAM_BYTES,
        };
        let s_7z_multi =
            audit_vault_path(&enc_7z_path, &creds_multi, None).expect("audit locked 7z multi pw");
        assert_eq!(s_7z_multi.total_checked, 1);
        assert_eq!(s_7z_multi.ok_count, 1);
        assert_eq!(s_7z_multi.corrupted_count, 0);

        // 5. Cancellation flag MUST propagate CryptoError::Cancelled (`KB-07-02`).
        let cancel = AtomicBool::new(true);
        let cancel_err =
            audit_vault_path(&good_tfs2, &creds_pw, Some(&cancel)).expect_err("must cancel");
        assert!(matches!(cancel_err, CryptoError::Cancelled));
    }

    #[test]
    fn shred_file_best_effort_executes_csprng_zero_truncate_mft_rename_and_unlink_in_order() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("top_secret_document_canary.txt");
        let payload = vec![0xA5u8; 96 * 1024 + 137];
        fs::write(&target, &payload).expect("write target");

        let mut stages: Vec<String> = Vec::new();
        let mut observed_renamed_name: Option<String> = None;

        shred_file_best_effort_with_observer(&target, |stage| match stage {
            ShredStage::CsprngChunk | ShredStage::ZeroChunk => {}
            ShredStage::CsprngPass(bytes) => {
                #[cfg(windows)]
                assert!(
                    fs::read(&target).is_err(),
                    "exclusive share_mode(0) handle must block second-handle reads during CSPRNG pass (EXT-08)"
                );
                assert_eq!(bytes.len(), payload.len());
                assert_ne!(bytes, payload, "CSPRNG pass must overwrite original bytes");
                assert!(
                    bytes.iter().any(|&b| b != 0),
                    "CSPRNG pass must write non-zero random bytes"
                );
                stages.push(String::from("csprng"));
            }
            ShredStage::ZeroPass(bytes) => {
                #[cfg(windows)]
                assert!(
                    fs::read(&target).is_err(),
                    "exclusive share_mode(0) handle must block second-handle reads during zero pass (EXT-08)"
                );
                assert_eq!(bytes.len(), payload.len());
                assert!(
                    bytes.iter().all(|&b| b == 0),
                    "Zero pass must overwrite entire file with 0x00"
                );
                stages.push(String::from("zero"));
            }
            ShredStage::Truncated => {
                let meta = fs::symlink_metadata(&target).expect("meta after truncate");
                assert_eq!(meta.len(), 0, "Truncate stage must set_len(0)");
                stages.push(String::from("truncate"));
            }
            ShredStage::MftRenamed(renamed_path) => {
                assert!(
                    !target.exists(),
                    "Original filename must already be renamed away"
                );
                assert!(renamed_path.is_file(), "Renamed MFT scrub file must exist");
                assert_eq!(renamed_path.parent(), target.parent());
                let name = renamed_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .expect("ascii name");
                assert_eq!(name.len(), mft_rename_len_for_path(&target));
                assert!(
                    name.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "MFT scrub name must be ASCII alphanumeric chars, got {name}"
                );
                observed_renamed_name = Some(name.to_owned());
                stages.push(String::from("rename"));
            }
            ShredStage::Unlinked(renamed_path) => {
                assert!(!renamed_path.exists(), "Renamed file must be unlinked");
                stages.push(String::from("unlink"));
            }
        })
        .expect("shred_file_best_effort");

        assert_eq!(
            stages,
            vec!["csprng", "zero", "truncate", "rename", "unlink"]
        );
        assert!(observed_renamed_name.is_some());
        assert!(!target.exists());
        assert_eq!(
            fs::read_dir(dir.path()).expect("read_dir").count(),
            0,
            "directory must have 0 leftover entries after shred"
        );
    }

    #[test]
    fn shred_file_best_effort_handles_empty_file_and_rejects_directories() {
        let dir = tempdir().expect("tempdir");
        let empty = dir.path().join("zero_byte_secret.txt");
        fs::write(&empty, b"").expect("write empty");
        shred_file_best_effort(&empty).expect("shred empty file");
        assert!(!empty.exists());
        assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 0);

        let sub = dir.path().join("folder");
        fs::create_dir(&sub).expect("mkdir");
        let err = shred_file_best_effort(&sub).expect_err("directory must be rejected");
        assert!(matches!(err, CryptoError::InvalidDestinationType { .. }));
        assert!(sub.is_dir());
    }

    #[test]
    fn shred_source_paths_dedup_safe_handles_duplicates_and_ntfs_hardlink_siblings() {
        let dir = tempdir().expect("tempdir");
        let a = dir.path().join("alpha.bin");
        let b = dir.path().join("beta.bin");
        let payload = vec![0x5Au8; 70_000];
        fs::write(&a, &payload).expect("write a");

        #[cfg(windows)]
        {
            fs::hard_link(&a, &b).expect("hard_link");
            // Pass duplicate `a` + hardlink sibling `b` + duplicate `b`: must unlink alias without
            // crashing `NotFound`, shred final link, and remove both links cleanly.
            let removed = shred_source_paths_dedup_safe(&[a.clone(), a.clone(), b.clone()], None)
                .expect("dedup shred hardlinks");
            assert_eq!(removed, 2);
            assert!(!a.exists());
            assert!(!b.exists());
            assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 0);
        }
        #[cfg(not(windows))]
        {
            let _ = b;
            let removed =
                shred_source_paths_dedup_safe(&[a.clone(), a.clone()], None).expect("dedup shred");
            assert_eq!(removed, 1);
            assert!(!a.exists());
        }
    }

    #[test]
    fn shred_file_best_effort_cancellable_preserves_file_when_pre_cancelled() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("keep_on_cancel.bin");
        let payload = vec![0xA5u8; 196_608];
        fs::write(&target, &payload).expect("write target");

        let cancelled = AtomicBool::new(true);
        let err = shred_file_best_effort_cancellable(&target, Some(&cancelled))
            .expect_err("pre-cancelled shred must abort");
        assert!(matches!(err, CryptoError::Cancelled));
        assert_eq!(
            fs::read(&target).expect("read intact target"),
            payload,
            "pre-cancelled shred must not touch a single byte"
        );

        let active = AtomicBool::new(false);
        shred_file_best_effort_cancellable(&target, Some(&active))
            .expect("uncancelled shred succeeds");
        assert!(!target.exists());
    }

    #[test]
    fn ext05_shred_sibling_internal_abort_finishes_and_mid_shred_user_cancel_cleans_up() {
        let dir = tempdir().expect("tempdir");
        let payload = vec![0xA5u8; 4 * SHRED_CHUNK_BYTES];

        // 1. Pre-destructive sibling `internal_abort`: 0 bytes touched, returns Cancelled.
        let f_pre = dir.path().join("pre_internal_abort.bin");
        fs::write(&f_pre, &payload).expect("write f_pre");
        let user_false = AtomicBool::new(false);
        let pre_abort = AtomicBool::new(true);
        let err_pre = shred_file_best_effort_impl(
            &f_pre,
            CancelFlags::both(Some(&user_false), &pre_abort),
            |_| {},
        )
        .expect_err("pre-destructive internal_abort must abort before touching file");
        assert!(matches!(err_pre, CryptoError::Cancelled));
        assert_eq!(fs::read(&f_pre).expect("read f_pre"), payload);

        // 2. Mid-Pass-1 sibling `internal_abort` (while `user_cancel` is false): MUST NOT abort
        //    an already-started shred — completes full Pass 1 + Pass 2 + truncate + MFT rename + unlink (`EXT-05`).
        let f2 = dir.path().join("mid_pass1_internal_abort.bin");
        fs::write(&f2, &payload).expect("write f2");
        let internal_abort = AtomicBool::new(false);
        let mut p1_chunks = 0usize;
        let mut p2_chunks = 0usize;
        let mut saw_trunc = false;
        let mut saw_unlink = false;
        shred_file_best_effort_impl(
            &f2,
            CancelFlags::both(Some(&user_false), &internal_abort),
            |stage| match stage {
                ShredStage::CsprngChunk => {
                    p1_chunks += 1;
                    if p1_chunks == 1 {
                        internal_abort.store(true, Ordering::Release);
                    }
                }
                ShredStage::ZeroChunk => p2_chunks += 1,
                ShredStage::Truncated => saw_trunc = true,
                ShredStage::Unlinked(_) => saw_unlink = true,
                _ => {}
            },
        )
        .expect("mid-shred sibling internal_abort must complete shredding cleanly");
        assert_eq!(p1_chunks, 4);
        assert_eq!(p2_chunks, 4);
        assert!(saw_trunc && saw_unlink);
        assert!(!f2.exists(), "completed shred must unlink original file");

        // 3. Mid-Pass-1 external user cancel after chunk 1: stops Pass 1 immediately, skips Pass 2,
        //    and MUST finish `<1 ms` truncate + MFT rename + unlink so 0 live plaintext tail or
        //    original MFT filename survives, then returns Err(Cancelled) (`EXT-05`).
        let f1 = dir.path().join("mid_pass1_user_cancel.bin");
        fs::write(&f1, &payload).expect("write f1");
        let cancel1 = AtomicBool::new(false);
        let mut pass1_chunks = 0usize;
        let mut pass2_chunks = 0usize;
        let mut f1_trunc = false;
        let mut f1_unlinked = false;
        let err1 = shred_file_best_effort_impl(&f1, CancelFlags::single(Some(&cancel1)), |stage| {
            match stage {
                ShredStage::CsprngChunk => {
                    pass1_chunks += 1;
                    if pass1_chunks == 1 {
                        cancel1.store(true, Ordering::Release);
                    }
                }
                ShredStage::ZeroChunk => pass2_chunks += 1,
                ShredStage::Truncated => f1_trunc = true,
                ShredStage::Unlinked(_) => f1_unlinked = true,
                _ => {}
            }
        })
        .expect_err("mid-Pass-1 user cancel must return Cancelled");
        assert!(matches!(err1, CryptoError::Cancelled));
        assert_eq!(pass1_chunks, 1);
        assert_eq!(pass2_chunks, 0);
        assert!(f1_trunc && f1_unlinked);
        assert!(
            !f1.exists(),
            "mid-Pass-1 cancelled shred must still truncate + MFT rename + unlink"
        );

        // 4. Mid-Pass-2 external user cancel after chunk 1: stops Pass 2 immediately and finishes
        //    truncate + MFT rename + unlink before returning Cancelled (`EXT-05`).
        let f3 = dir.path().join("mid_pass2_user_cancel.bin");
        fs::write(&f3, &payload).expect("write f3");
        let cancel3 = AtomicBool::new(false);
        let mut f3_p2_chunks = 0usize;
        let mut f3_unlinked = false;
        let err3 = shred_file_best_effort_impl(&f3, CancelFlags::single(Some(&cancel3)), |stage| {
            match stage {
                ShredStage::ZeroChunk => {
                    f3_p2_chunks += 1;
                    if f3_p2_chunks == 1 {
                        cancel3.store(true, Ordering::Release);
                    }
                }
                ShredStage::Unlinked(_) => f3_unlinked = true,
                _ => {}
            }
        })
        .expect_err("mid-Pass-2 user cancel must return Cancelled");
        assert!(matches!(err3, CryptoError::Cancelled));
        assert_eq!(f3_p2_chunks, 1);
        assert!(f3_unlinked);
        assert!(!f3.exists());
    }

    #[test]
    fn ext08_shred_handles_readonly_regular_file_via_handle_basic_rename_disposition() {
        let dir = tempdir().expect("tempdir");
        let ro_path = dir.path().join("readonly_secret.txt");
        fs::write(&ro_path, b"TOP_SECRET_READONLY_PAYLOAD_EXT08").expect("write ro");
        let mut perms = fs::metadata(&ro_path).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_path, perms).expect("set readonly");
        assert!(fs::metadata(&ro_path)
            .expect("ro meta")
            .permissions()
            .readonly());

        shred_file_best_effort(&ro_path).expect("READONLY regular file must shred cleanly");
        assert!(!ro_path.exists());
        assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 0);
    }

    #[test]
    fn ext11_audit_classifies_truncated_tfs1_and_x25519_age_and_streaming_ssp1() {
        let dir = tempdir().expect("tempdir");

        // 1. Truncated TFS1 (`TFS1` magic + 32B salt + 8B original_size = 128, but 0 ciphertext bytes)
        //    must be classified as `corrupted = 1, unauthenticated = 0` (`EXT-11`).
        let trunc_tfs1 = dir.path().join("truncated.tfs1");
        let mut raw_tfs1 = Vec::new();
        raw_tfs1.extend_from_slice(b"TFS1");
        raw_tfs1.extend_from_slice(&[0x11u8; 32]);
        raw_tfs1.extend_from_slice(&128u64.to_be_bytes());
        raw_tfs1.extend_from_slice(&[0xAAu8; 10]); // invalid length (not 44 + 128*N)
        fs::write(&trunc_tfs1, &raw_tfs1).expect("write trunc tfs1");

        // 2. X25519-encrypted `.age` audited with password-only credentials must be classified as
        //    `needs_key = 1, corrupted = 0` (`EXT-11`).
        let age_id = AgeX25519Identity::generate().expect("gen age id");
        let age_pub = age_id.to_recipient();
        let age_path = dir.path().join("x25519_only.age");
        let age_plain = dir.path().join("age_plain.txt");
        fs::write(&age_plain, b"AGE_X25519_EXT11").expect("write age plain");
        crate::age_format::encrypt_age_file_atomic(
            &age_plain,
            &age_path,
            &crate::age_format::AgeEncryptTarget::X25519(&[age_pub]),
            false,
            true,
            None,
        )
        .expect("encrypt age x25519");
        fs::remove_file(&age_plain).expect("rm plain");

        let pw = LockedBytes::from_slice(b"some-unrelated-password");
        let pws = [pw];
        let creds = VaultAuditCredentials {
            passwords: &pws,
            pq_vault: None,
            age_identities: &[],
            verify_inner_archives: false,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: 1024 * 1024,
        };
        let summary = audit_vault_path(dir.path(), &creds, None).expect("audit dir");
        assert_eq!(summary.total_checked, 2);
        assert_eq!(
            summary.corrupted_count, 1,
            "only truncated TFS1 should be corrupted"
        );
        assert_eq!(
            summary.unauthenticated_count, 0,
            "truncated TFS1 must NOT be counted as unauthenticated"
        );
        assert_eq!(
            summary.needs_key_count, 1,
            "X25519 .age under password-only audit must be classified as needs_key"
        );

        // 3. With matching X25519 identity, `.age` verifies cleanly as `ok = 1`.
        let creds_id = VaultAuditCredentials {
            passwords: &[],
            pq_vault: None,
            age_identities: &[age_id],
            verify_inner_archives: false,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: 1024 * 1024,
        };
        let age_sum = audit_vault_path(&age_path, &creds_id, None).expect("audit age with id");
        assert_eq!(age_sum.ok_count, 1);
        assert_eq!(age_sum.corrupted_count, 0);
        assert_eq!(age_sum.needs_key_count, 0);
    }

    #[test]
    fn ext_final_02_mid_shred_io_error_truncates_mft_renames_and_unlinks() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("mid_shred_enospc_secret.txt");
        let mut payload = vec![b'A'; SHRED_CHUNK_BYTES * 3];
        payload[SHRED_CHUNK_BYTES * 2..SHRED_CHUNK_BYTES * 2 + 16]
            .copy_from_slice(b"PLAINTEXT_TAIL!!");
        fs::write(&target, &payload).expect("write target");

        let mut chunks_written = 0usize;
        let mut saw_mft_rename = false;
        let err = shred_file_best_effort_inner(
            &target,
            CancelFlags::single(None),
            |stage| {
                if matches!(stage, ShredStage::MftRenamed(_)) {
                    saw_mft_rename = true;
                }
            },
            |file, slice| {
                chunks_written += 1;
                if chunks_written == 2 {
                    // Simulate partial write + ENOSPC mid-Pass 1.
                    file.write_all(&slice[..4096])?;
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "simulated ENOSPC mid-shred",
                    ));
                }
                file.write_all(slice)
            },
        )
        .expect_err("mid-shred I/O error must propagate original Err");
        assert!(
            matches!(err, CryptoError::Io(ref io_err) if io_err.kind() == io::ErrorKind::WriteZero),
            "must preserve original I/O error, got: {err:?}"
        );
        assert!(
            saw_mft_rename,
            "mid-shred I/O failure must execute best-effort MFT rename + unlink"
        );
        assert!(
            !target.exists(),
            "original filename must not survive mid-shred I/O error"
        );
        assert_eq!(
            fs::read_dir(dir.path()).expect("read_dir").count(),
            0,
            "zero files or plaintext tails may remain after mid-shred I/O error"
        );
    }

    #[test]
    fn ext_final_08_audit_without_keys_classifies_truncated_tfs2_and_age_as_corrupted() {
        let dir = tempdir().expect("tempdir");

        // 1. Truncated `.tfs2` (valid header claiming 128B plaintext, missing ciphertext+MAC).
        let trunc_tfs2 = dir.path().join("truncated.tfs2");
        let mut raw_tfs2 = Vec::new();
        raw_tfs2.extend_from_slice(b"TFS2");
        raw_tfs2.push(1);
        raw_tfs2.extend_from_slice(&[0x22u8; 32]);
        raw_tfs2.extend_from_slice(&128u64.to_be_bytes());
        raw_tfs2.extend_from_slice(&[0xBBu8; 12]); // truncated!
        fs::write(&trunc_tfs2, &raw_tfs2).expect("write trunc tfs2");

        // 2. Truncated `.age` (starts with valid version line, lacks stanza & MAC).
        let trunc_age = dir.path().join("truncated.age");
        fs::write(&trunc_age, b"age-encryption.org/v1\n-> scrypt ").expect("write trunc age");

        // 3. Structurally valid `.tfs2` (should still report needs_key = 1 when keys absent).
        let valid_tfs2 = dir.path().join("valid.tfs2");
        crate::viewer::encrypt_bytes_to_tfs2_atomic(
            b"VALID_TFS2_PAYLOAD",
            &valid_tfs2,
            b"pw-ext08",
            true,
            None,
        )
        .expect("encrypt valid tfs2");

        let no_creds = VaultAuditCredentials {
            passwords: &[],
            pq_vault: None,
            age_identities: &[],
            verify_inner_archives: false,
            skip_symlinks: false,
            allow_weak_zipcrypto: false,
            max_ram_bytes: 1024 * 1024,
        };
        let summary = audit_vault_path(dir.path(), &no_creds, None).expect("audit dir");
        assert_eq!(summary.total_checked, 3);
        assert_eq!(
            summary.corrupted_count, 2,
            "truncated .tfs2 and .age must both be classified as corrupted"
        );
        assert_eq!(
            summary.needs_key_count, 1,
            "only structurally valid .tfs2 may be classified as needs_key"
        );
        assert!(summary.has_failures());
    }

    #[cfg(windows)]
    #[test]
    fn ext_p2_03_mft_rename_rng_failure_sets_delete_on_close_and_unlinks() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("rng_fail_truncated.txt");
        fs::write(&target, b"").expect("write truncated target");
        let file = open_shred_write_exclusive(&target).expect("open shred handle");
        let err = handle_mft_rename_and_unlink_with(
            file,
            &target,
            |_| panic!("on_renamed must not fire when RNG fails"),
            || {
                Err(CryptoError::Io(io::Error::other(
                    "simulated CSPRNG failure during MFT rename",
                )))
            },
        )
        .expect_err("RNG failure must propagate Err");
        assert!(
            matches!(err, CryptoError::Io(_)),
            "expected CryptoError::Io, got {err:?}"
        );
        assert!(
            !target.exists(),
            "EXT-P2-03: truncated file must be unlinked via FileDispositionInfo on RNG failure"
        );
    }

    #[test]
    fn crt2_m5_parse_ntfs_alternate_stream_names_handles_short_final_entry_without_overread() {
        fn build_entry(next_entry_offset: u32, name: &str) -> Vec<u8> {
            let utf16: Vec<u16> = name.encode_utf16().collect();
            let name_bytes = u32::try_from(utf16.len() * 2).expect("len u32");
            let mut buf = Vec::with_capacity(FILE_STREAM_INFO_NAME_OFFSET + utf16.len() * 2);
            buf.extend_from_slice(&next_entry_offset.to_le_bytes());
            buf.extend_from_slice(&name_bytes.to_le_bytes());
            buf.extend_from_slice(&0i64.to_le_bytes()); // StreamSize
            buf.extend_from_slice(&0i64.to_le_bytes()); // StreamAllocationSize
            for u in utf16 {
                buf.extend_from_slice(&u.to_le_bytes());
            }
            buf
        }

        // 1. Exact short final entry (`24 + 4 = 28` bytes < 32-byte `size_of::<FILE_STREAM_INFO>()`),
        //    zero tail padding — must parse cleanly with zero out-of-bounds access.
        let short_only = build_entry(0, ":a");
        assert_eq!(short_only.len(), 28);
        let parsed_short = parse_ntfs_alternate_stream_names(&short_only);
        assert_eq!(parsed_short.len(), 1);
        assert_eq!(String::from_utf16(&parsed_short[0]).expect("utf16"), ":a");

        // 2. Multi-entry chain: default `::$DATA` skipped, `:Zone.Identifier:$DATA` retained,
        //    short final `:x` entry at exact 28-byte tail retained.
        let mut e1 = build_entry(0, "::$DATA");
        while !e1.len().is_multiple_of(8) {
            e1.push(0);
        }
        let step1 = u32::try_from(e1.len()).expect("step1");
        e1[0..4].copy_from_slice(&step1.to_le_bytes());

        let mut e2 = build_entry(0, ":Zone.Identifier:$DATA");
        while !e2.len().is_multiple_of(8) {
            e2.push(0);
        }
        let step2 = u32::try_from(e2.len()).expect("step2");
        e2[0..4].copy_from_slice(&step2.to_le_bytes());

        let e3 = build_entry(0, ":x");
        assert_eq!(e3.len(), 28);

        let mut combined = Vec::new();
        combined.extend_from_slice(&e1);
        combined.extend_from_slice(&e2);
        combined.extend_from_slice(&e3);

        let parsed = parse_ntfs_alternate_stream_names(&combined);
        let names: Vec<String> = parsed
            .iter()
            .map(|u| String::from_utf16(u).expect("utf16"))
            .collect();
        assert_eq!(names, vec![":Zone.Identifier:$DATA", ":x"]);

        // 3. Truncated < 24 byte buffer and overflowing StreamNameLength fail safely without panic.
        assert!(parse_ntfs_alternate_stream_names(&[0u8; 23]).is_empty());
        let mut bad_len = vec![0u8; 28];
        bad_len[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_ntfs_alternate_stream_names(&bad_len).is_empty());
    }

    #[test]
    fn crt18_s1_03_vault_audit_summary_ru_singular_participle() {
        let cases: &[(u64, &str)] = &[
            (0, "Проверено 0 файлов:"),
            (1, "Проверен 1 файл:"),
            (2, "Проверено 2 файла:"),
            (4, "Проверено 4 файла:"),
            (5, "Проверено 5 файлов:"),
            (11, "Проверено 11 файлов:"),
            (21, "Проверен 21 файл:"),
            (22, "Проверено 22 файла:"),
        ];
        for &(n, prefix) in cases {
            let summary = VaultAuditSummary {
                total_checked: n,
                ok_count: n,
                ..VaultAuditSummary::default()
            };
            let s = summary.summary_ru();
            assert!(
                s.starts_with(prefix),
                "CRT18-S1-03 expected prefix {prefix:?} for n={n}, got {s:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn crt18_s3_02_shred_retries_transient_sharing_violation_and_honors_cancel() {
        use std::os::windows::fs::OpenOptionsExt;
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().expect("tempdir");

        // Case 1: Brief transient `FILE_SHARE_READ` lock (~90 ms, simulating Windows Defender scan)
        // succeeds cleanly via bounded retry while preserving `.share_mode(0)` and removes file.
        let target = dir.path().join("defender_scan_transient.bin");
        fs::write(&target, b"transient-sharing-violation-payload-1234567890").expect("write");
        let lock_file = OpenOptions::new()
            .read(true)
            .share_mode(1) // FILE_SHARE_READ (blocks `.share_mode(0)` with ERROR_SHARING_VIOLATION 32)
            .open(&target)
            .expect("open shared reader");
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(90));
            drop(lock_file);
        });
        let started = Instant::now();
        shred_file_best_effort(&target).expect("shred must succeed after transient lock releases");
        let elapsed = started.elapsed();
        holder.join().expect("join holder");
        assert!(!target.exists(), "shredded file must be removed");
        assert!(
            elapsed >= Duration::from_millis(60) && elapsed < Duration::from_millis(1500),
            "expected retry after transient lock (~90ms), got {elapsed:?}"
        );

        // Case 2: Cancel flag set during active sharing violation aborts promptly with `Cancelled`
        // and leaves file bytes untouched (`0` bytes modified).
        let cancel_target = dir.path().join("defender_scan_cancel.bin");
        let original = b"must-remain-intact-when-cancelled-during-sharing-violation";
        fs::write(&cancel_target, original).expect("write cancel target");
        let long_lock = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&cancel_target)
            .expect("open long reader");
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_clone = Arc::clone(&cancel);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(35));
            cancel_clone.store(true, Ordering::SeqCst);
        });
        let t0 = Instant::now();
        let err = shred_file_best_effort_cancellable(&cancel_target, Some(&cancel))
            .expect_err("cancelled retry must fail with Cancelled");
        let cancel_elapsed = t0.elapsed();
        trigger.join().expect("join trigger");
        drop(long_lock);
        assert!(
            matches!(err, CryptoError::Cancelled),
            "expected Cancelled, got {err:?}"
        );
        assert!(
            cancel_elapsed < Duration::from_millis(350),
            "cancel during sharing-violation retry took too long: {cancel_elapsed:?}"
        );
        assert_eq!(
            fs::read(&cancel_target).expect("read untouched"),
            original,
            "cancelled shred must leave 0 bytes modified"
        );

        // Case 3: Non-32 OS error (missing file) fails immediately with zero retry sleep.
        let missing = dir.path().join("does_not_exist_crt18.bin");
        let t_miss = Instant::now();
        let miss_err = open_with_sharing_violation_retry(CancelFlags::single(None), || {
            open_shred_write_exclusive(&missing)
        })
        .expect_err("missing file must fail immediately");
        assert!(
            matches!(miss_err, CryptoError::Io(ref e) if e.kind() == io::ErrorKind::NotFound),
            "expected NotFound, got {miss_err:?}"
        );
        assert!(
            t_miss.elapsed() < Duration::from_millis(50),
            "non-32 error must fail with zero retry delay, got {:?}",
            t_miss.elapsed()
        );
    }
}
