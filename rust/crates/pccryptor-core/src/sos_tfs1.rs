use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::format::{
    is_reparse_or_symlink, path_asserts_authenticated_container, sha256_regular_file_checked,
    CancelFlags, FormatStackScrubGuard, MAGIC_TFS1, PAD_BYTE,
};
use crate::io_util::{read_full_or_eof, AtomicTempFile, ZeroizedPathKey, ZeroizingBufWriter};
use crate::kdf::{
    derive_tfs1_key_cancellable, generate_salt, StreamingSha256, HMAC_SHA256_LEN, SALT_LEN,
};
use crate::secure_mem::LockedBytes;
use crate::secure_zip::{
    build_zip_in_memory, sanitize_zip_entry_path, SecureZipArchive, ZipEntryMeta, ZipError,
    ZipLimits,
};
use crate::threefish::{Threefish1024, THREEFISH_BLOCK_BYTES};
use crate::vault_ops::verify_dest_then_shred_source;
use crate::viewer::{ContainerKind, DecryptedMemory, DEFAULT_VIEWER_MAX_RAM_BYTES};

/// Fixed 36-byte header length of `SendOtherSocials` legacy `TFS1` containers:
/// `[0..4] = "TFS1"` + `[4..36] = 32B salt` (no `originalSize` field).
pub const SOS_TFS1_HEADER_LEN: usize = 36;

/// Tail-block padding byte used by `SendOtherSocials` legacy `TFS1` (`0x7F`).
pub const SOS_TFS1_PAD_BYTE: u8 = PAD_BYTE;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const SOS_ENCRYPT_MAX_SINGLE_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Structural metadata inspected from a `SendOtherSocials` legacy `TFS1` (36-byte header) file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SosTfs1Inspected {
    pub file_size: u64,
    pub ciphertext_bytes: u64,
    pub block_count: u64,
    pub authenticated: bool,
}

/// Decrypted `SendOtherSocials` legacy `TFS1` ZIP payload kept strictly in `VirtualLock`-backed RAM.
pub struct SosTfs1Decrypted {
    pub zip_bytes: LockedBytes,
    pub entries: Vec<ZipEntryMeta>,
    pub total_uncompressed_bytes: u64,
}

/// Summary of an atomic `SendOtherSocials` legacy `TFS1` extraction to a target directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SosTfs1ExtractSummary {
    pub files_extracted: usize,
    pub total_bytes: u64,
    pub entry_names: Vec<String>,
}

/// Collision-free check distinguishing `SendOtherSocials` legacy `TFS1` (`size % 128 == 36`)
/// from `PcCryptor` `TFS1` (`size % 128 == 44`).
#[must_use]
pub const fn is_sos_tfs1_layout(magic: [u8; 4], total_len: u64) -> bool {
    let block = THREEFISH_BLOCK_BYTES as u64;
    let hdr = SOS_TFS1_HEADER_LEN as u64;
    magic[0] == MAGIC_TFS1[0]
        && magic[1] == MAGIC_TFS1[1]
        && magic[2] == MAGIC_TFS1[2]
        && magic[3] == MAGIC_TFS1[3]
        && total_len >= hdr
        && total_len % block == hdr
}

/// Returns `true` if `path` is a regular file matching the `SendOtherSocials` legacy `TFS1`
/// (`36B` header + `128B * N` ciphertext) signature and modular size.
#[must_use]
pub fn is_sos_tfs1_file(path: &Path) -> bool {
    inspect_sos_tfs1_file(path).is_ok()
}

/// Inspects a file header and size to confirm whether it is a valid `SendOtherSocials` legacy
/// `TFS1` (36-byte header) container without needing a password.
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::NotARegularFile`],
/// [`CryptoError::InvalidMagic`], [`CryptoError::InvalidFormat`], or I/O errors.
pub fn inspect_sos_tfs1_file(path: &Path) -> Result<SosTfs1Inspected, CryptoError> {
    let (mut file, file_size) = open_regular_file(path)?;
    if file_size < SOS_TFS1_HEADER_LEN as u64 {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: SOS_TFS1_HEADER_LEN as u64,
            actual_bytes: file_size,
        });
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)?;
    if magic != MAGIC_TFS1 {
        return Err(CryptoError::InvalidMagic { found: magic });
    }
    if !is_sos_tfs1_layout(magic, file_size) {
        return Err(CryptoError::InvalidFormat {
            format: "SendOtherSocials TFS1",
            reason: format!(
                "file size {file_size} does not match 36-byte header + 128-byte blocks"
            ),
        });
    }
    let ciphertext_bytes = file_size - SOS_TFS1_HEADER_LEN as u64;
    let block_count = ciphertext_bytes / (THREEFISH_BLOCK_BYTES as u64);
    Ok(SosTfs1Inspected {
        file_size,
        ciphertext_bytes,
        block_count,
        authenticated: false,
    })
}

fn reject_forged_authenticated_extension(path: &Path) -> Result<(), CryptoError> {
    if path_asserts_authenticated_container(path) {
        return Err(CryptoError::InvalidFormat {
            format: "SosTfs1",
            reason: String::from(
                "extension asserts authenticated container (.tfs2/.ssp/.age) but magic bytes are unauthenticated TFS1",
            ),
        });
    }
    Ok(())
}

/// Decrypts a `SendOtherSocials` legacy `TFS1` container strictly into `VirtualLock`-backed RAM.
///
/// Strips trailing `0x7F` padding from the final 128-byte block and validates the inner ZIP
/// archive with `CR-003` anti-zip-slip and anti-zip-bomb limits. Always rejects paths asserting
/// an authenticated container extension (`.tfs2`/`.ssp`/`.age`, `CRT2-L1`).
///
/// # Errors
/// Returns [`CryptoError::MemoryLimitExceeded`], [`CryptoError::ZipArchiveError`],
/// [`CryptoError::InvalidFormat`], [`CryptoError::Cancelled`], or I/O errors.
pub fn decrypt_sos_tfs1_to_locked_zip(
    path: &Path,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    limits: ZipLimits,
    cancel: Option<&AtomicBool>,
) -> Result<SosTfs1Decrypted, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    reject_forged_authenticated_extension(path)?;
    let (mut file, total_len) = open_regular_file(path)?;
    decrypt_sos_tfs1_reader_to_locked_zip(
        &mut file,
        total_len,
        password_utf8,
        max_ram_bytes,
        limits,
        cancel,
    )
}

fn decrypt_sos_tfs1_reader_to_locked_zip<R: Read + Seek>(
    reader: &mut R,
    total_len: u64,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    limits: ZipLimits,
    cancel: Option<&AtomicBool>,
) -> Result<SosTfs1Decrypted, CryptoError> {
    let mut header = [0u8; SOS_TFS1_HEADER_LEN];
    let got_hdr = read_full_or_eof(reader, &mut header)?;
    if got_hdr != SOS_TFS1_HEADER_LEN {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: SOS_TFS1_HEADER_LEN as u64,
            actual_bytes: got_hdr as u64,
        });
    }
    let magic = [header[0], header[1], header[2], header[3]];
    if magic != MAGIC_TFS1 {
        return Err(CryptoError::InvalidMagic { found: magic });
    }
    if !is_sos_tfs1_layout(magic, total_len) {
        return Err(CryptoError::InvalidFormat {
            format: "SendOtherSocials TFS1",
            reason: format!("file size {total_len} is not 36 + 128*N"),
        });
    }

    let ct_len_u64 = total_len - SOS_TFS1_HEADER_LEN as u64;
    let limit_u64 = u64::try_from(max_ram_bytes).map_err(|_| CryptoError::SizeOverflow)?;
    if ct_len_u64 > limit_u64 {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: ct_len_u64,
            limit_bytes: limit_u64,
        });
    }
    let ct_len = usize::try_from(ct_len_u64).map_err(|_| CryptoError::SizeOverflow)?;

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&header[4..SOS_TFS1_HEADER_LEN]);
    let key128 = derive_tfs1_key_cancellable(password_utf8, &salt, cancel, None)?;
    let cipher = Threefish1024::new(key128.as_array());
    drop(key128);

    let mut raw_plain = decrypt_blocks_to_locked(reader, &cipher, ct_len, total_len, cancel)?;
    let trimmed_len = strip_last_block_0x7f_len(raw_plain.as_bytes());
    let trimmed_slice = raw_plain
        .as_bytes()
        .get(..trimmed_len)
        .ok_or(CryptoError::SizeOverflow)?;

    let zip_limits = ZipLimits {
        strip_trailing_byte: Some(SOS_TFS1_PAD_BYTE),
        ..limits
    };
    let archive = SecureZipArchive::parse(trimmed_slice, zip_limits).map_err(map_sos_zip_error)?;
    let entries = archive.entries().to_vec();
    let total_uncompressed_bytes = archive.total_uncompressed_bytes();
    drop(archive);

    let zip_bytes = LockedBytes::from_slice(trimmed_slice);
    raw_plain.zeroize_in_place();

    Ok(SosTfs1Decrypted {
        zip_bytes,
        entries,
        total_uncompressed_bytes,
    })
}

/// Decrypts an in-memory `SendOtherSocials` legacy `TFS1` container slice directly into
/// [`DecryptedMemory`] (`authenticated = false`, `ContentKind::ZipArchive`, `0` disk bytes).
///
/// # Errors
/// Returns [`CryptoError`] on wrong password/invalid ZIP, `CR-003` violation, limit exceeded, or format error.
pub fn decrypt_sos_tfs1_bytes_to_memory(
    raw: &[u8],
    name_hint: &str,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    if !name_hint.is_empty() {
        reject_forged_authenticated_extension(Path::new(name_hint))?;
    }
    let total_len = u64::try_from(raw.len()).map_err(|_| CryptoError::SizeOverflow)?;
    let mut cursor = Cursor::new(raw);
    let decrypted = decrypt_sos_tfs1_reader_to_locked_zip(
        &mut cursor,
        total_len,
        password_utf8,
        max_ram_bytes,
        ZipLimits::default(),
        cancel,
    )?;
    let path_hint = if name_hint.is_empty() {
        Path::new("archive.zip")
    } else {
        Path::new(name_hint)
    };
    Ok(DecryptedMemory::from_locked_parts(
        decrypted.zip_bytes,
        ContainerKind::SosTfs1,
        false,
        None,
        path_hint,
    ))
}

/// Decrypts a `SendOtherSocials` legacy `TFS1` container directly into [`DecryptedMemory`] for the
/// zero-trace Secure In-Memory Viewer (`authenticated = false`, `ContentKind::ZipArchive`).
///
/// # Errors
/// Returns [`CryptoError`] on wrong password/invalid ZIP, `CR-003` violation, limit exceeded, or I/O.
pub fn decrypt_sos_tfs1_to_memory(
    path: &Path,
    password_utf8: &[u8],
    max_ram_bytes: usize,
    cancel: Option<&AtomicBool>,
) -> Result<DecryptedMemory, CryptoError> {
    reject_forged_authenticated_extension(path)?;
    let decrypted = decrypt_sos_tfs1_to_locked_zip(
        path,
        password_utf8,
        max_ram_bytes,
        ZipLimits::default(),
        cancel,
    )?;
    Ok(DecryptedMemory::from_locked_parts(
        decrypted.zip_bytes,
        ContainerKind::SosTfs1,
        false,
        None,
        path,
    ))
}

/// Decrypts a `SendOtherSocials` legacy `TFS1` file and writes the verified stripped `.zip`
/// container atomically to `output_zip_path` (fail-closed: zero disk writes on wrong password or
/// invalid ZIP).
///
/// # Errors
/// Returns [`CryptoError`] on path collision, overwrite rejection, invalid ZIP/password, or I/O.
pub fn decrypt_sos_tfs1_to_zip_atomic(
    input_path: &Path,
    output_zip_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    reject_forged_authenticated_extension(input_path)?;
    validate_file_io_paths(input_path, output_zip_path, overwrite)?;

    let decrypted = decrypt_sos_tfs1_to_locked_zip(
        input_path,
        password_utf8,
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        ZipLimits::default(),
        cancel,
    )?;

    let mut temp = AtomicTempFile::create_for_destination(output_zip_path)?;
    {
        let mut writer = ZeroizingBufWriter::with_capacity(STREAM_CHUNK_BYTES, temp.file_mut()?);
        writer.write_all(decrypted.zip_bytes.as_bytes())?;
        writer.flush()?;
        let _ = writer.into_inner()?;
    }
    check_cancel(cancel)?;
    temp.commit(output_zip_path, overwrite)?;
    u64::try_from(decrypted.zip_bytes.len()).map_err(|_| CryptoError::SizeOverflow)
}

/// Decrypts and extracts a `SendOtherSocials` legacy `TFS1` archive atomically into `output_dir`.
///
/// Validates every entry with `CR-003` anti-zip-slip / anti-zip-bomb rules and checks overwrite
/// conflicts before touching disk.
///
/// # Errors
/// Returns [`CryptoError`] on unsafe archive paths, overwrite conflict, wrong password, or I/O.
pub fn decrypt_sos_tfs1_extract_to_dir(
    input_path: &Path,
    output_dir: &Path,
    password_utf8: &[u8],
    limits: ZipLimits,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<SosTfs1ExtractSummary, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    reject_forged_authenticated_extension(input_path)?;
    validate_extract_dir(input_path, output_dir)?;
    let canon_in = fs::canonicalize(input_path)?;

    let decrypted = decrypt_sos_tfs1_to_locked_zip(
        input_path,
        password_utf8,
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        limits,
        cancel,
    )?;
    let archive = SecureZipArchive::parse(
        decrypted.zip_bytes.as_bytes(),
        ZipLimits {
            strip_trailing_byte: Some(SOS_TFS1_PAD_BYTE),
            ..limits
        },
    )
    .map_err(map_sos_zip_error)?;

    // Phase 1: sanitize every path and verify no collision / self-overwrite (`CRT9-M1`) /
    // symlink / junction / ancestor / overwrite conflict BEFORE creating any dir or file on disk.
    let planned = plan_sos_tfs1_extraction(
        &archive, input_path, &canon_in, output_dir, overwrite, cancel,
    )?;

    // Phase 2: create output_dir, verify canonical containment, and extract each entry via
    // `AtomicTempFile` (verified CRC-32 + `CR-003` sizes + per-segment junction/reparse guard).
    fs::create_dir_all(output_dir)?;
    let out_meta = fs::symlink_metadata(output_dir)?;
    if is_reparse_or_symlink(&out_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: output_dir.display().to_string(),
        });
    }
    let canonical_base = fs::canonicalize(output_dir)?;
    let mut total_bytes = 0u64;
    let mut entry_names = Vec::with_capacity(planned.len());
    for (idx, rel_name, target) in planned {
        check_cancel(cancel)?;
        create_and_verify_extract_parents(output_dir, &canonical_base, &rel_name)?;
        let _ = validate_extract_target_and_ancestors(
            input_path,
            &canon_in,
            output_dir,
            Some(&canonical_base),
            &rel_name,
            overwrite,
        )?;
        let entry_data = archive.read_entry_bytes(idx).map_err(map_sos_zip_error)?;
        let mut temp = AtomicTempFile::create_for_destination(&target)?;
        {
            let mut writer =
                ZeroizingBufWriter::with_capacity(STREAM_CHUNK_BYTES, temp.file_mut()?);
            writer.write_all(entry_data.as_bytes())?;
            writer.flush()?;
            let _ = writer.into_inner()?;
        }
        temp.commit(&target, overwrite)?;
        total_bytes = total_bytes
            .checked_add(u64::try_from(entry_data.len()).map_err(|_| CryptoError::SizeOverflow)?)
            .ok_or(CryptoError::SizeOverflow)?;
        entry_names.push(rel_name);
    }

    Ok(SosTfs1ExtractSummary {
        files_extracted: entry_names.len(),
        total_bytes,
        entry_names,
    })
}

/// Opt-in compatibility encoder creating a `SendOtherSocials` legacy `TFS1` container
/// (`"TFS1" || salt(32B)` + `Threefish-1024` 128-byte blocks with `0x7F` tail padding over an
/// in-memory ZIP archive).
///
/// # Errors
/// Returns [`CryptoError`] on invalid UTF-8 password, archive build failure, overwrite conflict,
/// cancellation, or I/O error.
pub fn encrypt_sos_tfs1_compat_atomic(
    entries: &[(&str, &[u8])],
    dest_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    let (total_written, _salt, _sha256) =
        encrypt_sos_tfs1_compat_atomic_inner(entries, dest_path, password_utf8, overwrite, cancel)?;
    Ok(total_written)
}

fn encrypt_sos_tfs1_compat_atomic_inner(
    entries: &[(&str, &[u8])],
    dest_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, [u8; SALT_LEN], [u8; HMAC_SHA256_LEN]), CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    if core::str::from_utf8(password_utf8).is_err() {
        return Err(CryptoError::InvalidPasswordUtf8);
    }
    validate_dest_path(dest_path, overwrite)?;

    let raw_zip = Zeroizing::new(build_zip_in_memory(entries, true).map_err(map_sos_zip_error)?);
    let salt = generate_salt()?;
    let key128 = derive_tfs1_key_cancellable(password_utf8, &salt, cancel, None)?;
    let cipher = Threefish1024::new(key128.as_array());
    drop(key128);

    let mut temp = AtomicTempFile::create_for_destination(dest_path)?;
    let mut sha256 = StreamingSha256::new();
    let total_written = {
        let mut writer = ZeroizingBufWriter::with_capacity(STREAM_CHUNK_BYTES, temp.file_mut()?);
        let mut header = [0u8; SOS_TFS1_HEADER_LEN];
        header[0..4].copy_from_slice(&MAGIC_TFS1);
        header[4..SOS_TFS1_HEADER_LEN].copy_from_slice(&salt);
        sha256.update(&header);
        writer.write_all(&header)?;

        let mut block = Zeroizing::new([0u8; THREEFISH_BLOCK_BYTES]);
        let mut block_counter = 0u64;
        for chunk in raw_zip.chunks(THREEFISH_BLOCK_BYTES) {
            check_cancel(cancel)?;
            block.fill(SOS_TFS1_PAD_BYTE);
            if let Some(dst) = block.get_mut(..chunk.len()) {
                dst.copy_from_slice(chunk);
            }
            cipher.encrypt_blocks_in_place(block.as_mut_slice(), block_counter)?;
            sha256.update(block.as_slice());
            writer.write_all(block.as_slice())?;
            block_counter = block_counter
                .checked_add(1)
                .ok_or(CryptoError::SizeOverflow)?;
        }
        writer.flush()?;
        let _ = writer.into_inner()?;
        (SOS_TFS1_HEADER_LEN as u64)
            .checked_add(
                block_counter
                    .checked_mul(THREEFISH_BLOCK_BYTES as u64)
                    .ok_or(CryptoError::SizeOverflow)?,
            )
            .ok_or(CryptoError::SizeOverflow)?
    };
    let mut written_sha256 = [0u8; HMAC_SHA256_LEN];
    sha256.finalize_into(&mut written_sha256);

    check_cancel(cancel)?;
    temp.commit(dest_path, overwrite)?;
    Ok((total_written, salt, written_sha256))
}

/// Opt-in compatibility encoder packing a single regular file into an in-memory ZIP and encrypting
/// it as a `SendOtherSocials` legacy `TFS1` (36-byte header) file atomically.
///
/// # Errors
/// Returns [`CryptoError`] on symlink/path violation, size limit exceeded, cancellation, or I/O.
pub fn encrypt_file_to_sos_tfs1_compat_atomic(
    input_path: &Path,
    dest_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    encrypt_file_to_sos_tfs1_compat_atomic_with_shred(
        input_path,
        dest_path,
        password_utf8,
        overwrite,
        false,
        cancel,
    )
}

/// Opt-in compatibility encoder packing a single regular file into a `SendOtherSocials` legacy
/// `TFS1` container with opt-in post-verification original shredding (`DEC-005`).
///
/// When `delete_source_after_verify == true`, shreds `input_path` strictly AFTER durable `sync_all`
/// commit + on-disk header/salt/padded-size + constant-time ciphertext `SHA-256` verification
/// (`CRT-27`). Note: Legacy `TFS1` lacks a cryptographic MAC tag; callers must inform the user
/// accordingly.
///
/// # Errors
/// Returns [`CryptoError`] on symlink/path violation, size limit exceeded, verification mismatch,
/// cancellation, or I/O error (leaving `input_path` 100% untouched on any failure).
pub fn encrypt_file_to_sos_tfs1_compat_atomic_with_shred(
    input_path: &Path,
    dest_path: &Path,
    password_utf8: &[u8],
    overwrite: bool,
    delete_source_after_verify: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    let _scrub = FormatStackScrubGuard;
    check_cancel(cancel)?;
    validate_file_io_paths(input_path, dest_path, overwrite)?;
    let (mut file, file_size) = open_regular_file(input_path)?;
    if file_size > SOS_ENCRYPT_MAX_SINGLE_FILE_BYTES {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: file_size,
            limit_bytes: SOS_ENCRYPT_MAX_SINGLE_FILE_BYTES,
        });
    }
    let size_usize = usize::try_from(file_size).map_err(|_| CryptoError::SizeOverflow)?;
    let mut locked = LockedBytes::new_zeroed(size_usize);
    let got = read_full_or_eof(&mut file, locked.as_mut_bytes())?;
    if got != size_usize {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: file_size,
            actual_bytes: got as u64,
        });
    }
    let mut extra = Zeroizing::new([0u8; 1]);
    if file.read(extra.as_mut_slice())? != 0 {
        return Err(CryptoError::InputFileModified {
            expected_bytes: file_size,
        });
    }
    // Close source file handle BEFORE commit & optional shred (required on Windows NTFS).
    drop(file);

    let raw_name = input_path.file_name().map_or_else(
        || String::from("file.bin"),
        |n| n.to_string_lossy().into_owned(),
    );
    let safe_name = sanitize_zip_entry_path(&raw_name)
        .map_or_else(|_| String::from("file.bin"), |(name, _)| name);
    let (total_written, expected_salt, expected_sha256) = encrypt_sos_tfs1_compat_atomic_inner(
        &[(&safe_name, locked.as_bytes())],
        dest_path,
        password_utf8,
        overwrite,
        cancel,
    )?;
    locked.zeroize_in_place();

    if delete_source_after_verify {
        verify_dest_then_shred_source(input_path, dest_path, cancel, || {
            verify_committed_sos_tfs1_on_disk(
                dest_path,
                total_written,
                &expected_salt,
                &expected_sha256,
                cancel,
            )
        })?;
    }

    Ok(total_written)
}

fn verify_committed_sos_tfs1_on_disk(
    dest_path: &Path,
    expected_total_size: u64,
    expected_salt: &[u8; SALT_LEN],
    expected_sha256: &[u8; HMAC_SHA256_LEN],
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    use subtle::ConstantTimeEq;

    let inspected = inspect_sos_tfs1_file(dest_path)?;
    if inspected.file_size != expected_total_size {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: expected_total_size,
            actual_bytes: inspected.file_size,
        });
    }
    let (mut file, actual_size) = open_regular_file(dest_path)?;
    if actual_size != expected_total_size {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: expected_total_size,
            actual_bytes: actual_size,
        });
    }
    let mut hdr = [0u8; SOS_TFS1_HEADER_LEN];
    let got = read_full_or_eof(&mut file, &mut hdr)?;
    if got != SOS_TFS1_HEADER_LEN {
        return Err(CryptoError::TruncatedFile {
            expected_bytes: SOS_TFS1_HEADER_LEN as u64,
            actual_bytes: got as u64,
        });
    }
    drop(file);
    // CRT-27: Verify full on-disk ciphertext SHA-256 matches the transient in-memory SHA-256
    // computed during encryption in constant time before shredding the original source.
    let disk_sha256 = sha256_regular_file_checked(dest_path, CancelFlags::single(cancel))?;
    if !bool::from(disk_sha256.ct_eq(expected_sha256)) {
        return Err(CryptoError::AuthenticationFailed);
    }
    if hdr.get(0..4) != Some(MAGIC_TFS1.as_slice())
        || hdr.get(4..SOS_TFS1_HEADER_LEN) != Some(expected_salt.as_slice())
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(())
}

fn decrypt_blocks_to_locked<R: Read + Seek>(
    reader: &mut R,
    cipher: &Threefish1024,
    ct_len: usize,
    total_len: u64,
    cancel: Option<&AtomicBool>,
) -> Result<LockedBytes, CryptoError> {
    reader.seek(SeekFrom::Start(SOS_TFS1_HEADER_LEN as u64))?;
    let mut plain = LockedBytes::new_zeroed(ct_len);
    // CRT3-L2: Stage decrypted 64 KiB chunks strictly inside `VirtualLock`-backed `LockedBytes`
    // (never unlocked pageable heap `Vec<u8>`).
    let mut chunk_buf = LockedBytes::new_zeroed(STREAM_CHUNK_BYTES);
    let mut offset = 0usize;
    let mut block_counter = 0u64;

    while offset < ct_len {
        if let Err(err) = check_cancel(cancel) {
            chunk_buf.zeroize_in_place();
            plain.zeroize_in_place();
            return Err(err);
        }
        let want = (ct_len - offset).min(chunk_buf.len());
        let Some(slice) = chunk_buf.as_mut_bytes().get_mut(..want) else {
            chunk_buf.zeroize_in_place();
            plain.zeroize_in_place();
            return Err(CryptoError::SizeOverflow);
        };
        let got = match read_full_or_eof(reader, slice) {
            Ok(n) => n,
            Err(err) => {
                chunk_buf.zeroize_in_place();
                plain.zeroize_in_place();
                return Err(err.into());
            }
        };
        if got != want || got % THREEFISH_BLOCK_BYTES != 0 {
            chunk_buf.zeroize_in_place();
            plain.zeroize_in_place();
            return Err(CryptoError::TruncatedFile {
                expected_bytes: total_len,
                actual_bytes: SOS_TFS1_HEADER_LEN as u64 + offset as u64 + got as u64,
            });
        }
        if let Err(err) = cipher.decrypt_blocks_in_place(slice, block_counter) {
            chunk_buf.zeroize_in_place();
            plain.zeroize_in_place();
            return Err(err);
        }
        if let Some(dst) = plain.as_mut_bytes().get_mut(offset..offset + got) {
            dst.copy_from_slice(slice);
        } else {
            chunk_buf.zeroize_in_place();
            plain.zeroize_in_place();
            return Err(CryptoError::SizeOverflow);
        }
        slice.zeroize();
        offset += got;
        let Some(next_counter) = block_counter.checked_add((got / THREEFISH_BLOCK_BYTES) as u64)
        else {
            chunk_buf.zeroize_in_place();
            plain.zeroize_in_place();
            return Err(CryptoError::SizeOverflow);
        };
        block_counter = next_counter;
    }
    chunk_buf.zeroize_in_place();

    Ok(plain)
}

fn strip_last_block_0x7f_len(plain: &[u8]) -> usize {
    if plain.is_empty() {
        return 0;
    }
    let min_end = plain.len().saturating_sub(THREEFISH_BLOCK_BYTES);
    let mut end = plain.len();
    while end > min_end && plain.get(end - 1) == Some(&SOS_TFS1_PAD_BYTE) {
        end -= 1;
    }
    end
}

fn map_sos_zip_error(err: ZipError) -> CryptoError {
    match err {
        ZipError::MissingEocd => CryptoError::ZipArchiveError(String::from(
            "invalid ZIP structure after SendOtherSocials TFS1 decryption (wrong password or corrupted file)",
        )),
        other => CryptoError::ZipArchiveError(other.to_string()),
    }
}

fn check_cancel(cancel: Option<&AtomicBool>) -> Result<(), CryptoError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(CryptoError::Cancelled);
    }
    Ok(())
}

fn open_regular_file(path: &Path) -> Result<(File, u64), CryptoError> {
    crate::io_util::open_regular_file_no_follow(path)
}

fn validate_dest_path(dest: &Path, overwrite: bool) -> Result<(), CryptoError> {
    crate::engine::validate_file_output_path(dest)?;
    crate::engine::validate_path_ancestors_no_symlinks(dest)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if is_reparse_or_symlink(&meta) {
            return Err(CryptoError::SymlinkRejected {
                path: dest.display().to_string(),
            });
        }
        if meta.is_dir() {
            return Err(CryptoError::InvalidDestinationType {
                message: format!("destination is a directory: {}", dest.display()),
            });
        }
        if !overwrite {
            return Err(CryptoError::DestinationExists {
                path: dest.display().to_string(),
            });
        }
    }
    Ok(())
}

fn validate_file_io_paths(input: &Path, output: &Path, overwrite: bool) -> Result<(), CryptoError> {
    crate::engine::validate_path_ancestors_no_symlinks(input)?;
    crate::engine::validate_path_ancestors_no_symlinks(output)?;
    let in_meta = fs::symlink_metadata(input)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: input.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }
    validate_dest_path(output, overwrite)?;
    if let (Ok(cin), Ok(cout)) = (fs::canonicalize(input), fs::canonicalize(output)) {
        if cin == cout {
            return Err(CryptoError::SameInputAndOutput);
        }
    }
    crate::vault_ops::reject_same_existing_file_identity(input, output)?;
    Ok(())
}

fn validate_extract_dir(input: &Path, output_dir: &Path) -> Result<(), CryptoError> {
    crate::engine::validate_path_ancestors_no_symlinks(input)?;
    crate::engine::validate_path_ancestors_no_symlinks(output_dir)?;
    let in_meta = fs::symlink_metadata(input)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: input.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }
    if let Ok(meta) = fs::symlink_metadata(output_dir) {
        if is_reparse_or_symlink(&meta) {
            return Err(CryptoError::SymlinkRejected {
                path: output_dir.display().to_string(),
            });
        }
        if !meta.is_dir() {
            return Err(CryptoError::InvalidDestinationType {
                message: format!("output path is not a directory: {}", output_dir.display()),
            });
        }
    }
    Ok(())
}

fn plan_sos_tfs1_extraction(
    archive: &SecureZipArchive<'_>,
    input_path: &Path,
    canon_in: &Path,
    output_dir: &Path,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<(usize, String, PathBuf)>, CryptoError> {
    let canonical_base_pre = if output_dir.exists() {
        Some(fs::canonicalize(output_dir)?)
    } else {
        None
    };
    let mut planned: Vec<(usize, String, PathBuf)> = Vec::new();
    let mut seen_files: HashSet<ZeroizedPathKey> = HashSet::new();
    let mut seen_dirs: HashSet<ZeroizedPathKey> = HashSet::new();
    for (idx, meta) in archive.entries().iter().enumerate() {
        check_cancel(cancel)?;
        let (safe_rel, is_dir_entry) =
            sanitize_zip_entry_path(&meta.name).map_err(map_sos_zip_error)?;
        if meta.is_dir || is_dir_entry {
            // CRT6-L08 / CRT7-M3: Canonical NTFS `$UpCase` folding inside `Zeroizing<String>`
            // catches Cyrillic and Greek Final Sigma (`AΣ`/`Aσ`) collisions before writing.
            let trimmed_dir = ZeroizedPathKey::from_ntfs_path(safe_rel.trim_end_matches('/'));
            if seen_files.contains(&trimmed_dir) {
                return Err(CryptoError::PathCollision { path: safe_rel });
            }
            register_dir_ancestors(trimmed_dir.as_str(), &seen_files, &mut seen_dirs, &safe_rel)?;
            let dir_target = validate_extract_ancestors(
                output_dir,
                canonical_base_pre.as_deref(),
                safe_rel.trim_end_matches('/'),
                true,
            )?;
            let canon_dir_target = crate::engine::canonicalize_best_effort(&dir_target)?;
            crate::engine::check_path_overlap(canon_in, &canon_dir_target)?;
            continue;
        }
        let dedup_key = ZeroizedPathKey::from_ntfs_path(&safe_rel);
        if seen_files.contains(&dedup_key) || seen_dirs.contains(&dedup_key) {
            return Err(CryptoError::PathCollision { path: safe_rel });
        }
        if let Some((parent, _)) = dedup_key.as_str().rsplit_once('/') {
            register_dir_ancestors(parent, &seen_files, &mut seen_dirs, &safe_rel)?;
        }
        seen_files.insert(dedup_key);
        let target = validate_extract_target_and_ancestors(
            input_path,
            canon_in,
            output_dir,
            canonical_base_pre.as_deref(),
            &safe_rel,
            overwrite,
        )?;
        planned.push((idx, safe_rel, target));
    }
    Ok(planned)
}

fn register_dir_ancestors(
    dir_folded: &str,
    seen_files: &HashSet<ZeroizedPathKey>,
    seen_dirs: &mut HashSet<ZeroizedPathKey>,
    orig_path: &str,
) -> Result<(), CryptoError> {
    let mut cur = Zeroizing::new(String::with_capacity(dir_folded.len()));
    for seg in dir_folded.split('/') {
        if seg.is_empty() {
            continue;
        }
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        let probe = ZeroizedPathKey::from_pre_folded(Zeroizing::new(cur.as_str().to_owned()));
        if seen_files.contains(&probe) {
            return Err(CryptoError::PathCollision {
                path: orig_path.to_owned(),
            });
        }
        seen_dirs.insert(probe);
    }
    Ok(())
}

fn validate_extract_ancestors(
    output_dir: &Path,
    canonical_base: Option<&Path>,
    rel_dir_path: &str,
    include_last: bool,
) -> Result<PathBuf, CryptoError> {
    let parts: Vec<&str> = rel_dir_path.split('/').filter(|s| !s.is_empty()).collect();
    let dir_count = if include_last {
        parts.len()
    } else {
        parts.len().saturating_sub(1)
    };
    let mut cur = output_dir.to_path_buf();
    for seg in parts.iter().take(dir_count) {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if is_reparse_or_symlink(&meta) {
                return Err(CryptoError::SymlinkRejected {
                    path: cur.display().to_string(),
                });
            }
            if !meta.is_dir() {
                return Err(CryptoError::InvalidDestinationType {
                    message: format!(
                        "intermediate extraction path is not a directory: {}",
                        cur.display()
                    ),
                });
            }
            if let Some(base) = canonical_base {
                let canon = fs::canonicalize(&cur)?;
                if !canon.starts_with(base) {
                    return Err(CryptoError::SymlinkRejected {
                        path: cur.display().to_string(),
                    });
                }
            }
        }
    }
    if !include_last {
        if let Some(leaf) = parts.last() {
            cur.push(leaf);
        }
    }
    Ok(cur)
}

fn validate_extract_target_and_ancestors(
    input_path: &Path,
    canon_in: &Path,
    output_dir: &Path,
    canonical_base: Option<&Path>,
    safe_rel: &str,
    overwrite: bool,
) -> Result<PathBuf, CryptoError> {
    let target = validate_extract_ancestors(output_dir, canonical_base, safe_rel, false)?;
    // CRT9-M1: Enforce `AUD-06` self-overwrite protection (exact name, Windows NTFS `$UpCase`
    // Greek Final Sigma `AΣ`/`Aσ` alias, and NTFS hardlinks) BEFORE creating dirs or writing.
    let canon_target = crate::engine::canonicalize_best_effort(&target)?;
    crate::engine::check_path_overlap(canon_in, &canon_target)?;
    crate::vault_ops::reject_same_existing_file_identity(input_path, &target)?;
    validate_extract_target(&target, overwrite)?;
    if let Some(base) = canonical_base {
        if target.exists() {
            let canon = fs::canonicalize(&target)?;
            if !canon.starts_with(base) {
                return Err(CryptoError::SymlinkRejected {
                    path: target.display().to_string(),
                });
            }
        }
    }
    Ok(target)
}

fn create_and_verify_extract_parents(
    output_dir: &Path,
    canonical_base: &Path,
    safe_rel: &str,
) -> Result<(), CryptoError> {
    let parts: Vec<&str> = safe_rel.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = output_dir.to_path_buf();
    for seg in parts.iter().take(parts.len().saturating_sub(1)) {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if is_reparse_or_symlink(&meta) {
                return Err(CryptoError::SymlinkRejected {
                    path: cur.display().to_string(),
                });
            }
            if !meta.is_dir() {
                return Err(CryptoError::InvalidDestinationType {
                    message: format!(
                        "intermediate extraction path is not a directory: {}",
                        cur.display()
                    ),
                });
            }
        } else {
            fs::create_dir(&cur)?;
            let meta = fs::symlink_metadata(&cur)?;
            if is_reparse_or_symlink(&meta) {
                return Err(CryptoError::SymlinkRejected {
                    path: cur.display().to_string(),
                });
            }
        }
        let canon = fs::canonicalize(&cur)?;
        if !canon.starts_with(canonical_base) {
            return Err(CryptoError::SymlinkRejected {
                path: cur.display().to_string(),
            });
        }
    }
    Ok(())
}

fn validate_extract_target(target: &Path, overwrite: bool) -> Result<(), CryptoError> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if is_reparse_or_symlink(&meta) {
            return Err(CryptoError::SymlinkRejected {
                path: target.display().to_string(),
            });
        }
        if meta.is_dir() {
            return Err(CryptoError::InvalidDestinationType {
                message: format!("target path is an existing directory: {}", target.display()),
            });
        }
        if !overwrite {
            return Err(CryptoError::DestinationExists {
                path: target.display().to_string(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn sos_tfs1_round_trip_and_auto_detect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let enc_path = dir.path().join("legacy_sos.zip");
        let out_dir = dir.path().join("extracted");
        let payload_a = b"Hello from SendOtherSocials legacy TFS1 compatibility test!\n";
        let payload_b = vec![0x42u8; 4096];

        let written = encrypt_sos_tfs1_compat_atomic(
            &[("note.txt", payload_a), ("nested/blob.bin", &payload_b)],
            &enc_path,
            b"Test-SOS-Pass-2026!",
            false,
            None,
        )
        .expect("encrypt sos tfs1");

        assert_eq!(written % 128, 36);
        assert!(is_sos_tfs1_file(&enc_path));
        let info = inspect_sos_tfs1_file(&enc_path).expect("inspect");
        assert!(!info.authenticated);
        assert_eq!(info.file_size, written);

        let dec_ram = decrypt_sos_tfs1_to_locked_zip(
            &enc_path,
            b"Test-SOS-Pass-2026!",
            DEFAULT_VIEWER_MAX_RAM_BYTES,
            ZipLimits::default(),
            None,
        )
        .expect("decrypt to ram");
        assert_eq!(dec_ram.entries.len(), 2);

        let summary = decrypt_sos_tfs1_extract_to_dir(
            &enc_path,
            &out_dir,
            b"Test-SOS-Pass-2026!",
            ZipLimits::default(),
            false,
            None,
        )
        .expect("extract");
        assert_eq!(summary.files_extracted, 2);
        assert_eq!(
            fs::read(out_dir.join("note.txt")).expect("read a"),
            payload_a
        );
        assert_eq!(
            fs::read(out_dir.join("nested").join("blob.bin")).expect("read b"),
            payload_b
        );

        // Wrong password fails closed before writing anything.
        let wrong_dir = dir.path().join("wrong_out");
        let err = decrypt_sos_tfs1_extract_to_dir(
            &enc_path,
            &wrong_dir,
            b"wrong-password",
            ZipLimits::default(),
            false,
            None,
        )
        .expect_err("wrong password must fail");
        assert!(matches!(err, CryptoError::ZipArchiveError(_)));
        assert!(!wrong_dir.exists());
    }

    #[test]
    fn owner_golden_kat_sendothersocials_legacy_tfs1_readonly() {
        let Some(sos_root) = std::env::var_os("SENDOTHERSOCIALS_REPO_DIR") else {
            return;
        };
        let kat_dir = Path::new(&sos_root)
            .join("docs")
            .join("Original incrypted")
            .join("Зашифрованный файл и пароль");
        let enc_path = kat_dir.join("2026-12-21 14_07_01.zip");
        let pwd_path = kat_dir.join("Пароль от зашифрованного файла.txt");
        let ref_jpg_path = kat_dir.join("1528871_original_736x1634_1790735799.jpg");
        assert!(
            enc_path.is_file() && pwd_path.is_file() && ref_jpg_path.is_file(),
            "External Golden KAT files must exist in SENDOTHERSOCIALS_REPO_DIR (READ-ONLY)"
        );

        let raw_pwd = Zeroizing::new(fs::read(&pwd_path).expect("read pwd file"));
        let pwd_trimmed = std::str::from_utf8(&raw_pwd)
            .expect("utf8 pwd")
            .trim_end_matches(&['\r', '\n'][..]);
        let pwd_locked = LockedBytes::from_str_secret(pwd_trimmed);

        let info = inspect_sos_tfs1_file(&enc_path).expect("inspect owner kat");
        assert_eq!(info.file_size, 148_260);
        assert_eq!(info.file_size % 128, 36);
        assert!(!info.authenticated);

        let dec = decrypt_sos_tfs1_to_locked_zip(
            &enc_path,
            pwd_locked.as_bytes(),
            DEFAULT_VIEWER_MAX_RAM_BYTES,
            ZipLimits::default(),
            None,
        )
        .expect("decrypt owner kat");
        let archive = SecureZipArchive::parse(
            dec.zip_bytes.as_bytes(),
            ZipLimits {
                strip_trailing_byte: Some(SOS_TFS1_PAD_BYTE),
                ..ZipLimits::default()
            },
        )
        .expect("parse decrypted owner zip");

        let jpg_entry = archive
            .read_entry_by_name("1528871_original_736x1634_1790735799.jpg")
            .expect("extract jpg from owner kat zip");
        let ref_bytes = fs::read(&ref_jpg_path).expect("read reference jpg");
        assert_eq!(jpg_entry.len(), ref_bytes.len());
        assert_eq!(jpg_entry.len(), 148_745);

        let got_sha = Sha256::digest(jpg_entry.as_bytes());
        let exp_sha = Sha256::digest(&ref_bytes);
        assert_eq!(got_sha.as_slice(), exp_sha.as_slice());
    }

    #[cfg(windows)]
    #[test]
    fn kb06_05_rejects_intermediate_ntfs_junction_escape_and_file_dir_collision() {
        use std::process::Command;

        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("outside_secret_target");
        let out_dir = dir.path().join("extract_root");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::create_dir_all(&out_dir).expect("mkdir out_dir");

        // Create a real NTFS directory junction inside out_dir: out_dir\escape -> outside.
        let junc = out_dir.join("escape");
        let mk = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                junc.to_str().expect("utf8"),
                outside.to_str().expect("utf8"),
            ])
            .output()
            .expect("mklink /J");
        assert!(mk.status.success(), "mklink /J failed: {:?}", mk);

        let enc_escape = dir.path().join("escape_sos.zip");
        encrypt_sos_tfs1_compat_atomic(
            &[("escape/pwn.txt", b"should-never-escape")],
            &enc_escape,
            b"JunctionTestPass2026!",
            false,
            None,
        )
        .expect("encrypt escape archive");

        let res = decrypt_sos_tfs1_extract_to_dir(
            &enc_escape,
            &out_dir,
            b"JunctionTestPass2026!",
            ZipLimits::default(),
            true,
            None,
        );
        assert!(
            matches!(res, Err(CryptoError::SymlinkRejected { .. })),
            "expected SymlinkRejected on intermediate NTFS junction, got: {res:?}"
        );
        assert!(
            !outside.join("pwn.txt").exists(),
            "NTFS junction escape wrote outside destination!"
        );
        let _ = fs::remove_dir(&junc);

        // Archive containing colliding file `foo` and nested file `foo/bar.txt` must fail closed.
        let enc_collide = dir.path().join("collide_sos.zip");
        encrypt_sos_tfs1_compat_atomic(
            &[("foo", b"file-bytes"), ("foo/bar.txt", b"nested-bytes")],
            &enc_collide,
            b"CollideTestPass2026!",
            false,
            None,
        )
        .expect("encrypt collide archive");
        let out_collide = dir.path().join("collide_out");
        let res_col = decrypt_sos_tfs1_extract_to_dir(
            &enc_collide,
            &out_collide,
            b"CollideTestPass2026!",
            ZipLimits::default(),
            false,
            None,
        );
        assert!(
            matches!(res_col, Err(CryptoError::PathCollision { .. })),
            "expected PathCollision for foo + foo/bar.txt, got: {res_col:?}"
        );
        assert!(!out_collide.exists());
    }

    #[test]
    fn crt2_l1_public_sos_tfs1_decrypt_apis_reject_forged_authenticated_extensions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pw = b"Crt2L1ForgedExtPass#2026";
        let genuine = dir.path().join("genuine_sos.zip");
        encrypt_sos_tfs1_compat_atomic(&[("hello.txt", b"SOS_PAYLOAD")], &genuine, pw, false, None)
            .expect("encrypt sos tfs1");
        let raw = fs::read(&genuine).expect("read sos");

        for ext in ["tfs2", "TFS2", "ssp", "age"] {
            let forged_name = format!("spoofed.{ext}");
            let forged_path = dir.path().join(&forged_name);
            fs::write(&forged_path, &raw).expect("write forged");

            assert!(
                matches!(
                    decrypt_sos_tfs1_to_locked_zip(
                        &forged_path,
                        pw,
                        DEFAULT_VIEWER_MAX_RAM_BYTES,
                        ZipLimits::default(),
                        None
                    ),
                    Err(CryptoError::InvalidFormat {
                        format: "SosTfs1",
                        ..
                    })
                ),
                "decrypt_sos_tfs1_to_locked_zip must reject .{ext}"
            );
            assert!(
                matches!(
                    decrypt_sos_tfs1_bytes_to_memory(
                        &raw,
                        &forged_name,
                        pw,
                        DEFAULT_VIEWER_MAX_RAM_BYTES,
                        None
                    ),
                    Err(CryptoError::InvalidFormat {
                        format: "SosTfs1",
                        ..
                    })
                ),
                "decrypt_sos_tfs1_bytes_to_memory must reject .{ext}"
            );
            assert!(
                matches!(
                    decrypt_sos_tfs1_to_memory(
                        &forged_path,
                        pw,
                        DEFAULT_VIEWER_MAX_RAM_BYTES,
                        None
                    ),
                    Err(CryptoError::InvalidFormat {
                        format: "SosTfs1",
                        ..
                    })
                ),
                "decrypt_sos_tfs1_to_memory must reject .{ext}"
            );
            let out_zip = dir.path().join(format!("out_{ext}.zip"));
            assert!(
                matches!(
                    decrypt_sos_tfs1_to_zip_atomic(&forged_path, &out_zip, pw, true, None),
                    Err(CryptoError::InvalidFormat {
                        format: "SosTfs1",
                        ..
                    })
                ),
                "decrypt_sos_tfs1_to_zip_atomic must reject .{ext}"
            );
            assert!(!out_zip.exists());
            let out_dir = dir.path().join(format!("out_dir_{ext}"));
            assert!(
                matches!(
                    decrypt_sos_tfs1_extract_to_dir(
                        &forged_path,
                        &out_dir,
                        pw,
                        ZipLimits::default(),
                        true,
                        None
                    ),
                    Err(CryptoError::InvalidFormat {
                        format: "SosTfs1",
                        ..
                    })
                ),
                "decrypt_sos_tfs1_extract_to_dir must reject .{ext}"
            );
            assert!(!out_dir.exists());
        }
    }

    #[test]
    fn crt6_l08_rejects_unicode_cyrillic_case_collision_before_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let enc_path = dir.path().join("cyrillic_collide_sos.zip");
        let pw = b"Crt6L08CyrillicPass#2026";
        encrypt_sos_tfs1_compat_atomic(
            &[
                ("Отчет.txt", b"upper-cyrillic"),
                ("отчет.txt", b"lower-cyrillic"),
            ],
            &enc_path,
            pw,
            false,
            None,
        )
        .expect("encrypt cyrillic collision archive");

        let out_dir = dir.path().join("cyrillic_out");
        let res = decrypt_sos_tfs1_extract_to_dir(
            &enc_path,
            &out_dir,
            pw,
            ZipLimits::default(),
            false,
            None,
        );
        assert!(
            matches!(res, Err(CryptoError::PathCollision { .. })),
            "CRT6-L08: expected PathCollision for Cyrillic case collision, got {res:?}"
        );
        assert!(
            !out_dir.exists(),
            "CRT6-L08: Phase-1 rejection must not create output directory or files"
        );
    }

    #[test]
    fn crt7_m3_rejects_greek_final_sigma_ntfs_upcase_collisions_before_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pw = b"Crt7M3GreekSigmaPass#2026";
        for (idx, (a, b)) in [
            ("AΣ", "Aσ"),
            ("AΣ.123", "Aσ.123"),
            ("AΣ/file.txt", "Aσ/file.txt"),
            ("Οσ", "ΟΣ"),
        ]
        .iter()
        .enumerate()
        {
            let enc_path = dir.path().join(format!("sigma_collide_{idx}.zip"));
            encrypt_sos_tfs1_compat_atomic(
                &[(a, b"first-payload"), (b, b"second-payload")],
                &enc_path,
                pw,
                false,
                None,
            )
            .expect("encrypt greek sigma collision archive");

            let out_dir = dir.path().join(format!("sigma_out_{idx}"));
            let res = decrypt_sos_tfs1_extract_to_dir(
                &enc_path,
                &out_dir,
                pw,
                ZipLimits::default(),
                true,
                None,
            );
            assert!(
                matches!(res, Err(CryptoError::PathCollision { .. })),
                "CRT7-M3: expected PathCollision for pair ({a:?}, {b:?}), got {res:?}"
            );
            assert!(
                !out_dir.exists(),
                "CRT7-M3: Phase-1 rejection for ({a:?}, {b:?}) must write 0 files"
            );
        }
    }

    #[test]
    fn crt9_m1_extract_to_dir_rejects_self_overwrite_exact_sigma_and_hardlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pw = b"Crt9M1SelfOverwritePass#2026";

        // 1. Exact filename self-overwrite (`archive.bin` extracted into its own parent dir).
        let exact_dir = dir.path().join("exact_case");
        fs::create_dir_all(&exact_dir).expect("mkdir exact");
        let exact_arch = exact_dir.join("archive.bin");
        encrypt_sos_tfs1_compat_atomic(
            &[
                ("innocent_dir/first.txt", b"should-not-be-created"),
                ("archive.bin", b"clobber-payload"),
            ],
            &exact_arch,
            pw,
            false,
            None,
        )
        .expect("encrypt exact self-overwrite archive");
        let orig_exact_bytes = fs::read(&exact_arch).expect("read orig exact");
        let res_exact = decrypt_sos_tfs1_extract_to_dir(
            &exact_arch,
            &exact_dir,
            pw,
            ZipLimits::default(),
            true,
            None,
        );
        assert!(
            matches!(res_exact, Err(CryptoError::SameInputAndOutput)),
            "CRT9-M1 exact self-overwrite must fail with SameInputAndOutput, got {res_exact:?}"
        );
        assert_eq!(
            fs::read(&exact_arch).expect("read after exact"),
            orig_exact_bytes,
            "CRT9-M1 exact source container must remain byte-identical"
        );
        assert!(
            !exact_dir.join("innocent_dir").exists(),
            "CRT9-M1 must create 0 dirs/files before rejecting self-overwrite"
        );

        // 2. Greek Final Sigma NTFS `$UpCase` alias (`AΣ.bin` container, `Aσ.bin` entry).
        let sigma_dir = dir.path().join("sigma_case");
        fs::create_dir_all(&sigma_dir).expect("mkdir sigma");
        let sigma_arch = sigma_dir.join("A\u{03A3}.bin");
        encrypt_sos_tfs1_compat_atomic(
            &[
                ("sub_dir/first.txt", b"should-not-be-created"),
                ("A\u{03C3}.bin", b"sigma-clobber-payload"),
            ],
            &sigma_arch,
            pw,
            false,
            None,
        )
        .expect("encrypt sigma self-overwrite archive");
        let orig_sigma_bytes = fs::read(&sigma_arch).expect("read orig sigma");
        let res_sigma = decrypt_sos_tfs1_extract_to_dir(
            &sigma_arch,
            &sigma_dir,
            pw,
            ZipLimits::default(),
            true,
            None,
        );
        assert!(
            matches!(res_sigma, Err(CryptoError::SameInputAndOutput)),
            "CRT9-M1 Greek Final Sigma alias self-overwrite must fail with SameInputAndOutput, got {res_sigma:?}"
        );
        assert_eq!(
            fs::read(&sigma_arch).expect("read after sigma"),
            orig_sigma_bytes,
            "CRT9-M1 sigma source container must remain byte-identical"
        );
        assert!(
            !sigma_dir.join("sub_dir").exists(),
            "CRT9-M1 sigma rejection must create 0 dirs/files"
        );

        // 3. Windows NTFS hardlink self-overwrite (`hardlink_alias.bin` -> `input.bin`).
        let hl_dir = dir.path().join("hardlink_case");
        let hl_out = hl_dir.join("extract_out");
        fs::create_dir_all(&hl_out).expect("mkdir hl_out");
        let hl_arch = hl_dir.join("input_container.bin");
        encrypt_sos_tfs1_compat_atomic(
            &[
                ("hl_sub/first.txt", b"should-not-be-created"),
                ("alias_target.bin", b"hardlink-clobber-payload"),
            ],
            &hl_arch,
            pw,
            false,
            None,
        )
        .expect("encrypt hardlink archive");
        let hl_alias = hl_out.join("alias_target.bin");
        fs::hard_link(&hl_arch, &hl_alias).expect("create NTFS hardlink");
        let orig_hl_bytes = fs::read(&hl_arch).expect("read orig hl");
        let res_hl = decrypt_sos_tfs1_extract_to_dir(
            &hl_arch,
            &hl_out,
            pw,
            ZipLimits::default(),
            true,
            None,
        );
        assert!(
            matches!(res_hl, Err(CryptoError::SameInputAndOutput)),
            "CRT9-M1 hardlink self-overwrite must fail with SameInputAndOutput, got {res_hl:?}"
        );
        assert_eq!(
            fs::read(&hl_arch).expect("read after hl"),
            orig_hl_bytes,
            "CRT9-M1 hardlink source container must remain byte-identical"
        );
        assert!(
            !hl_out.join("hl_sub").exists(),
            "CRT9-M1 hardlink rejection must create 0 dirs/files"
        );
    }
}
