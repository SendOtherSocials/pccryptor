use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use rayon::prelude::*;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::format::{
    decrypt_file_atomic_checked, encrypt_file_atomic_checked_with_hash, inspect_file,
    is_reparse_or_symlink, sha256_regular_file_checked, verify_file_checked, CancelFlags,
    FileFormat,
};
use crate::kdf::HMAC_SHA256_LEN;
use crate::secure_mem::LockedBytes;
use crate::vault_ops::{
    ensure_distinct_source_and_dest, remove_empty_source_tree_safe, shred_file_best_effort_checked,
    shred_source_paths_dedup_safe,
};

const PROGRESS_BYTE_GRANULARITY: u64 = 256 * 1024;

/// Anti-DSE stack scrubber clearing `8,192` bytes of persistent `rayon` worker stack after each
/// file encryption/decryption/verification completes (or aborts/fails), eliminating any compiler
/// register spills or sub-frame residue (`KB-04-01`).
#[inline(never)]
fn scrub_worker_stack() {
    let mut scratch = Zeroizing::new([0u64; 1024]);
    let _ = core::hint::black_box(scratch.as_mut_ptr());
}

struct WorkerStackScrubGuard;

impl Drop for WorkerStackScrubGuard {
    fn drop(&mut self) {
        scrub_worker_stack();
    }
}

/// Batch processing mode for [`process_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationMode {
    Encrypt,
    Decrypt,
}

/// Handling policy for symbolic links and Windows reparse points encountered inside a directory tree.
///
/// Note: If the root input or root destination itself is a symbolic link / reparse point, it is
/// always rejected with [`CryptoError::SymlinkRejected`] regardless of this policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymlinkPolicy {
    /// Reject any symbolic link or NTFS reparse point immediately before writing output.
    #[default]
    Reject,
    /// Skip symbolic links and NTFS reparse points without following or traversing them.
    Skip,
}

/// Policy controlling decryption of unauthenticated legacy Zone 1 `TFS1` containers (`CRT-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LegacyTfs1Policy {
    /// Fail closed and reject unauthenticated legacy `TFS1` files (default).
    #[default]
    Reject,
    /// Explicitly allow decrypting unauthenticated legacy `TFS1` files (still rejects forged
    /// `.tfs2`/`.ssp`/`.age` extensions carrying `TFS1` magic).
    AllowUnauthenticated,
}

impl LegacyTfs1Policy {
    /// Converts a boolean opt-in flag into [`LegacyTfs1Policy`].
    #[must_use]
    pub const fn from_bool(allow: bool) -> Self {
        if allow {
            Self::AllowUnauthenticated
        } else {
            Self::Reject
        }
    }

    /// Returns `true` when explicit opt-in to legacy `TFS1` decryption is enabled.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::AllowUnauthenticated)
    }
}

/// Options controlling single-file and recursive directory encryption/decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchOptions {
    pub mode: OperationMode,
    pub format: FileFormat,
    pub overwrite: bool,
    pub symlink_policy: SymlinkPolicy,
    pub threads: Option<usize>,
    pub preserve_empty_dirs: bool,
    /// Opt-in post-verification original file shredding (`DEC-005`). Strictly `false` by default;
    /// valid ONLY in [`OperationMode::Encrypt`].
    pub delete_source_after_verify: bool,
    /// Explicit opt-in policy for unauthenticated legacy `TFS1` containers (`CRT-03`).
    /// Strictly [`LegacyTfs1Policy::Reject`] by default (fail-closed).
    pub legacy_tfs1_policy: LegacyTfs1Policy,
}

impl BatchOptions {
    /// Default encryption options: authenticated `TFS2`, reject overwrite, reject symlinks, auto threads.
    #[must_use]
    pub const fn encrypt_default() -> Self {
        Self {
            mode: OperationMode::Encrypt,
            format: FileFormat::Tfs2,
            overwrite: false,
            symlink_policy: SymlinkPolicy::Reject,
            threads: None,
            preserve_empty_dirs: true,
            delete_source_after_verify: false,
            legacy_tfs1_policy: LegacyTfs1Policy::Reject,
        }
    }

    /// Default decryption options: authenticated `TFS2` (legacy `TFS1` requires explicit opt-in),
    /// reject overwrite, reject symlinks, auto threads.
    #[must_use]
    pub const fn decrypt_default() -> Self {
        Self {
            mode: OperationMode::Decrypt,
            format: FileFormat::Tfs2,
            overwrite: false,
            symlink_policy: SymlinkPolicy::Reject,
            threads: None,
            preserve_empty_dirs: true,
            delete_source_after_verify: false,
            legacy_tfs1_policy: LegacyTfs1Policy::Reject,
        }
    }
}

/// Live progress snapshot emitted during [`process_path`] and [`verify_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressSnapshot {
    pub total_files: u64,
    pub completed_files: u64,
    pub total_bytes: u64,
    pub processed_bytes: u64,
    pub bytes_per_sec: u64,
    pub current_file: Option<PathBuf>,
}

/// Final summary returned after a successful [`process_path`] run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSummary {
    pub mode: OperationMode,
    pub files_processed: u64,
    pub total_bytes: u64,
    pub tfs2_files: u64,
    pub tfs1_files: u64,
    pub empty_dirs_created: u64,
    pub skipped_symlinks: u64,
    pub shredded_sources: u64,
    pub removed_source_dirs: u64,
    pub elapsed_ms: u64,
    pub bytes_per_sec: u64,
}

/// Options controlling single-file and recursive directory verification via [`verify_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyOptions {
    pub symlink_policy: SymlinkPolicy,
    pub threads: Option<usize>,
    /// Explicit opt-in to verify unauthenticated legacy `TFS1` containers (`CRT-03`).
    /// Strictly `false` by default (fail-closed).
    pub allow_legacy_tfs1: bool,
}

/// Final summary returned after [`verify_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyBatchSummary {
    pub files_verified: u64,
    pub total_bytes: u64,
    pub tfs2_authenticated: u64,
    pub tfs1_unauthenticated: u64,
    pub skipped_symlinks: u64,
    pub elapsed_ms: u64,
    pub bytes_per_sec: u64,
}

struct PlannedFile {
    src: PathBuf,
    dst: PathBuf,
    rel: PathBuf,
    size: u64,
    /// `true` when another planned file in the same batch shares the same NTFS file identity
    /// (hardlink sibling). Shredding is strictly deferred until ALL siblings finish reading,
    /// encrypting, and verifying on disk (`KB-09-02`).
    shared_inode: bool,
}

struct BatchPlan {
    input_is_dir: bool,
    files: Vec<PlannedFile>,
    empty_dirs: Vec<PathBuf>,
    skipped_symlinks: u64,
    total_bytes: u64,
}

struct VerifyItem {
    src: PathBuf,
    rel: PathBuf,
    size: u64,
}

struct VerifyPlan {
    files: Vec<VerifyItem>,
    skipped_symlinks: u64,
    total_bytes: u64,
}

struct WorkerCounters {
    started: Instant,
    total_files: u64,
    total_bytes: u64,
    completed_files: AtomicU64,
    processed_bytes: AtomicU64,
    tfs2_files: AtomicU64,
    tfs1_files: AtomicU64,
    shredded_sources: AtomicU64,
    internal_abort: AtomicBool,
    first_error: Mutex<Option<CryptoError>>,
}

impl WorkerCounters {
    fn new(total_files: u64, total_bytes: u64) -> Self {
        Self {
            started: Instant::now(),
            total_files,
            total_bytes,
            completed_files: AtomicU64::new(0),
            processed_bytes: AtomicU64::new(0),
            tfs2_files: AtomicU64::new(0),
            tfs1_files: AtomicU64::new(0),
            shredded_sources: AtomicU64::new(0),
            internal_abort: AtomicBool::new(false),
            first_error: Mutex::new(None),
        }
    }

    fn snapshot(&self, current_file: Option<PathBuf>) -> ProgressSnapshot {
        let processed = self.processed_bytes.load(Ordering::Relaxed);
        ProgressSnapshot {
            total_files: self.total_files,
            completed_files: self.completed_files.load(Ordering::Relaxed),
            total_bytes: self.total_bytes,
            processed_bytes: processed,
            bytes_per_sec: compute_bytes_per_sec(processed, self.started.elapsed().as_nanos()),
            current_file,
        }
    }

    fn record_failure(&self, rel: &Path, err: CryptoError) {
        let is_cancelled = matches!(err, CryptoError::Cancelled);
        let wrapped = if is_cancelled {
            CryptoError::Cancelled
        } else {
            CryptoError::BatchFailed {
                file: rel.display().to_string(),
                source: Box::new(err),
            }
        };

        {
            // Lock `first_error` BEFORE publishing `internal_abort` so sibling workers aborted by
            // `internal_abort` cannot win the error slot with `Cancelled`, and allow any real
            // non-`Cancelled` error to supersede `Some(Cancelled)` (`KB-02-04`).
            let mut guard = self
                .first_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.as_ref() {
                None => *guard = Some(wrapped),
                Some(CryptoError::Cancelled) if !is_cancelled => *guard = Some(wrapped),
                _ => {}
            }
        }

        self.internal_abort.store(true, Ordering::Release);
    }

    fn take_error(&self, external_cancel: Option<&AtomicBool>) -> Option<CryptoError> {
        if external_cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Some(CryptoError::Cancelled);
        }
        let err = self
            .first_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        err.or_else(|| {
            if self.internal_abort.load(Ordering::Acquire) {
                Some(CryptoError::Cancelled)
            } else {
                None
            }
        })
    }
}

/// Encrypts or decrypts a single file or an entire directory tree atomically and in parallel.
///
/// Enforces all safety invariants prior to writing any destination data:
/// - Rejects root symlinks/reparse points and enforces [`SymlinkPolicy`] inside directories.
/// - Rejects canonicalized `input == output` and `output` inside `input` (`AUD-06`), even when
///   `output` does not exist yet or differs in Windows filename casing.
/// - Rejects destination overwrites when `options.overwrite == false` before processing begins.
/// - Runs multi-file workloads in parallel via `rayon` with shared `AtomicBool` cancellation and
///   fail-fast sibling abort so zero `.tmp` or half-written target files survive any error/cancel.
///
/// # Errors
/// Returns explicit [`CryptoError`] on invalid UTF-8 password, path overlap, symlink rejection,
/// overwrite conflict, authentication failure, cancellation, or I/O error.
pub fn process_path<F>(
    input_path: &Path,
    output_path: &Path,
    password: &LockedBytes,
    options: &BatchOptions,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<BatchSummary, CryptoError>
where
    F: Fn(&ProgressSnapshot) + Send + Sync,
{
    CancelFlags::single(cancel).check()?;
    if core::str::from_utf8(password.as_bytes()).is_err() {
        return Err(CryptoError::InvalidPasswordUtf8);
    }
    if options.delete_source_after_verify && options.mode != OperationMode::Encrypt {
        return Err(CryptoError::InvalidDestinationType {
            message: String::from("delete_source_after_verify is only permitted in Encrypt mode"),
        });
    }

    let plan = build_batch_plan(input_path, output_path, options, cancel)?;
    let total_files = u64::try_from(plan.files.len()).map_err(|_| CryptoError::SizeOverflow)?;
    let counters = WorkerCounters::new(total_files, plan.total_bytes);

    on_progress(&counters.snapshot(None));

    run_in_pool(options.threads, plan.files.len(), || {
        plan.files.par_iter().for_each(|item| {
            let _scrub = WorkerStackScrubGuard;
            let flags = CancelFlags::both(cancel, &counters.internal_abort);
            if flags.check().is_err() {
                return;
            }
            process_one_planned_file(item, password, options, flags, &counters, &on_progress);
        });
    })?;

    if let Some(err) = counters.take_error(cancel) {
        return Err(err);
    }

    CancelFlags::single(cancel).check()?;

    // Deferred post-verification shredding for intra-batch NTFS hardlink sibling groups
    // (`KB-09-02`): executed ONLY after 100% of planned files have been encrypted & verified on
    // disk with 0 errors/cancellation so no sibling ever reads truncated or overwritten bytes.
    shred_deferred_shared_sources(&plan, options, cancel, &counters)?;

    let empty_dirs_created = create_planned_empty_dirs(&plan, options, cancel)?;

    let shredded_sources = counters.shredded_sources.load(Ordering::Relaxed);
    let completed_files = counters.completed_files.load(Ordering::Relaxed);
    let removed_source_dirs = if plan.input_is_dir
        && options.mode == OperationMode::Encrypt
        && options.delete_source_after_verify
        && (options.preserve_empty_dirs || plan.empty_dirs.is_empty())
        && plan.skipped_symlinks == 0
        && completed_files == total_files
        && shredded_sources == total_files
    {
        CancelFlags::single(cancel).check()?;
        remove_empty_source_tree_safe(input_path)?
    } else {
        0u64
    };

    let elapsed = counters.started.elapsed();
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let processed_bytes = counters.processed_bytes.load(Ordering::Relaxed);
    let bytes_per_sec = compute_bytes_per_sec(processed_bytes, elapsed.as_nanos());

    on_progress(&counters.snapshot(None));

    Ok(BatchSummary {
        mode: options.mode,
        files_processed: completed_files,
        total_bytes: plan.total_bytes,
        tfs2_files: counters.tfs2_files.load(Ordering::Relaxed),
        tfs1_files: counters.tfs1_files.load(Ordering::Relaxed),
        empty_dirs_created,
        skipped_symlinks: plan.skipped_symlinks,
        shredded_sources,
        removed_source_dirs,
        elapsed_ms,
        bytes_per_sec,
    })
}

fn shred_deferred_shared_sources(
    plan: &BatchPlan,
    options: &BatchOptions,
    cancel: Option<&AtomicBool>,
    counters: &WorkerCounters,
) -> Result<(), CryptoError> {
    if options.mode != OperationMode::Encrypt || !options.delete_source_after_verify {
        return Ok(());
    }
    let deferred_shared: Vec<PathBuf> = plan
        .files
        .iter()
        .filter(|f| f.shared_inode)
        .map(|f| f.src.clone())
        .collect();
    if deferred_shared.is_empty() {
        return Ok(());
    }
    let deferred_shredded = shred_source_paths_dedup_safe(&deferred_shared, cancel)?;
    counters
        .shredded_sources
        .fetch_add(deferred_shredded, Ordering::Relaxed);
    Ok(())
}

fn create_planned_empty_dirs(
    plan: &BatchPlan,
    options: &BatchOptions,
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    if !plan.input_is_dir || !options.preserve_empty_dirs {
        return Ok(0);
    }
    let mut empty_dirs_created = 0u64;
    for dir in &plan.empty_dirs {
        CancelFlags::single(cancel).check()?;
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(CryptoError::SymlinkRejected {
                        path: dir.display().to_string(),
                    });
                }
                if !meta.is_dir() {
                    return Err(CryptoError::InvalidDestinationType {
                        message: format!(
                            "cannot create directory because destination is an existing non-directory: {}",
                            dir.display()
                        ),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(dir)?;
                empty_dirs_created += 1;
            }
            Err(err) => return Err(CryptoError::Io(err)),
        }
    }
    Ok(empty_dirs_created)
}

/// Verifies a single encrypted file or an entire directory tree without writing anything to disk.
///
/// For `TFS2` files, verifies the full-file `HMAC-SHA256` authentication tag in constant time.
/// For legacy `TFS1` files, validates header and exact ciphertext length and counts them separately
/// in `tfs1_unauthenticated`.
///
/// # Errors
/// Returns explicit [`CryptoError`] on invalid UTF-8 password, symlink rejection, bad header/size,
/// `TFS2` authentication failure, cancellation, or I/O error.
pub fn verify_path<F>(
    input_path: &Path,
    password: &LockedBytes,
    options: &VerifyOptions,
    cancel: Option<&AtomicBool>,
    on_progress: F,
) -> Result<VerifyBatchSummary, CryptoError>
where
    F: Fn(&ProgressSnapshot) + Send + Sync,
{
    CancelFlags::single(cancel).check()?;
    if core::str::from_utf8(password.as_bytes()).is_err() {
        return Err(CryptoError::InvalidPasswordUtf8);
    }

    let plan = collect_verify_files(input_path, options.symlink_policy, cancel)?;
    let total_files = u64::try_from(plan.files.len()).map_err(|_| CryptoError::SizeOverflow)?;
    let counters = WorkerCounters::new(total_files, plan.total_bytes);

    on_progress(&counters.snapshot(None));

    run_in_pool(options.threads, plan.files.len(), || {
        plan.files.par_iter().for_each(|item| {
            let _scrub = WorkerStackScrubGuard;
            let flags = CancelFlags::both(cancel, &counters.internal_abort);
            if flags.check().is_err() {
                return;
            }
            match verify_file_checked(
                &item.src,
                password.as_bytes(),
                options.allow_legacy_tfs1,
                flags,
            ) {
                Ok(summary) => {
                    if summary.mac_verified {
                        counters.tfs2_files.fetch_add(1, Ordering::Relaxed);
                    } else {
                        counters.tfs1_files.fetch_add(1, Ordering::Relaxed);
                    }
                    counters
                        .processed_bytes
                        .fetch_add(item.size, Ordering::Relaxed);
                    counters.completed_files.fetch_add(1, Ordering::Relaxed);
                    on_progress(&counters.snapshot(Some(item.rel.clone())));
                }
                Err(err) => counters.record_failure(&item.rel, err),
            }
        });
    })?;

    if let Some(err) = counters.take_error(cancel) {
        return Err(err);
    }

    let elapsed = counters.started.elapsed();
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let processed_bytes = counters.processed_bytes.load(Ordering::Relaxed);
    let bytes_per_sec = compute_bytes_per_sec(processed_bytes, elapsed.as_nanos());

    on_progress(&counters.snapshot(None));

    Ok(VerifyBatchSummary {
        files_verified: counters.completed_files.load(Ordering::Relaxed),
        total_bytes: plan.total_bytes,
        tfs2_authenticated: counters.tfs2_files.load(Ordering::Relaxed),
        tfs1_unauthenticated: counters.tfs1_files.load(Ordering::Relaxed),
        skipped_symlinks: plan.skipped_symlinks,
        elapsed_ms,
        bytes_per_sec,
    })
}

#[inline(never)]
fn process_one_planned_file<F>(
    item: &PlannedFile,
    password: &LockedBytes,
    options: &BatchOptions,
    flags: CancelFlags<'_>,
    counters: &WorkerCounters,
    on_progress: &F,
) where
    F: Fn(&ProgressSnapshot) + Send + Sync,
{
    let mut reported_for_file = 0u64;
    let progress_cb = |done: u64, total: u64| {
        let delta = done.saturating_sub(reported_for_file);
        if delta >= PROGRESS_BYTE_GRANULARITY || (done == total && delta > 0) {
            reported_for_file = done;
            counters.processed_bytes.fetch_add(delta, Ordering::Relaxed);
            on_progress(&counters.snapshot(Some(item.rel.clone())));
        }
    };

    let result = match options.mode {
        OperationMode::Encrypt => {
            let enc_res = encrypt_file_atomic_checked_with_hash(
                &item.src,
                &item.dst,
                password.as_bytes(),
                options.format,
                options.overwrite,
                flags,
                progress_cb,
            );
            match enc_res {
                Ok(written_sha256) if options.delete_source_after_verify => {
                    verify_planned_dest_on_disk(
                        item,
                        password.as_bytes(),
                        options.format,
                        &written_sha256,
                        flags,
                    )
                    .and_then(|()| {
                        // Unique-inode files shred immediately; shared NTFS hardlink siblings
                        // defer shredding until all siblings finish verifying (`KB-09-02`).
                        if !item.shared_inode {
                            shred_file_best_effort_checked(&item.src, flags)?;
                            counters.shredded_sources.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(())
                    })
                    .map(|()| options.format)
                }
                Ok(_) => Ok(options.format),
                Err(err) => Err(err),
            }
        }
        OperationMode::Decrypt => decrypt_file_atomic_checked(
            &item.src,
            &item.dst,
            password.as_bytes(),
            options.overwrite,
            options.legacy_tfs1_policy.is_allowed(),
            flags,
            progress_cb,
        )
        .map(|summary| summary.format),
    };

    match result {
        Ok(used_format) => {
            match used_format {
                FileFormat::Tfs2 => {
                    counters.tfs2_files.fetch_add(1, Ordering::Relaxed);
                }
                FileFormat::Tfs1 => {
                    counters.tfs1_files.fetch_add(1, Ordering::Relaxed);
                }
            }
            // Account for any remaining bytes (e.g. TFS2 header/tag overhead on decrypt or 0-byte files).
            let remainder = item.size.saturating_sub(reported_for_file);
            if remainder > 0 {
                counters
                    .processed_bytes
                    .fetch_add(remainder, Ordering::Relaxed);
            }
            counters.completed_files.fetch_add(1, Ordering::Relaxed);
            on_progress(&counters.snapshot(Some(item.rel.clone())));
        }
        Err(err) => counters.record_failure(&item.rel, err),
    }
}

fn verify_planned_dest_on_disk(
    item: &PlannedFile,
    password_utf8: &[u8],
    format: FileFormat,
    expected_ciphertext_sha256: &[u8; HMAC_SHA256_LEN],
    flags: CancelFlags<'_>,
) -> Result<(), CryptoError> {
    flags.check()?;
    ensure_distinct_source_and_dest(&item.src, &item.dst)?;
    let verified =
        verify_file_checked(&item.dst, password_utf8, format == FileFormat::Tfs1, flags)?;
    match format {
        FileFormat::Tfs2 => {
            if verified.format != FileFormat::Tfs2
                || !verified.mac_verified
                || verified.original_size != item.size
            {
                return Err(CryptoError::AuthenticationFailed);
            }
        }
        FileFormat::Tfs1 => {
            let inspected = inspect_file(&item.dst)?;
            if inspected.format != FileFormat::Tfs1
                || !inspected.size_valid
                || inspected.original_size != item.size
                || verified.format != FileFormat::Tfs1
                || verified.original_size != item.size
            {
                return Err(CryptoError::AuthenticationFailed);
            }
            // CRT-27: Verify transient in-memory SHA-256 of the written ciphertext against the
            // committed on-disk file in constant time before shredding the original source.
            let disk_sha256 = sha256_regular_file_checked(&item.dst, flags)?;
            if !bool::from(disk_sha256.ct_eq(expected_ciphertext_sha256)) {
                return Err(CryptoError::AuthenticationFailed);
            }
        }
    }
    flags.check()?;
    Ok(())
}

fn build_batch_plan(
    input_path: &Path,
    output_path: &Path,
    options: &BatchOptions,
    cancel: Option<&AtomicBool>,
) -> Result<BatchPlan, CryptoError> {
    validate_path_ancestors_no_symlinks(input_path)?;
    validate_path_ancestors_no_symlinks(output_path)?;

    let in_meta = fs::symlink_metadata(input_path)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: input_path.display().to_string(),
        });
    }

    let out_existing_meta = match fs::symlink_metadata(output_path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                return Err(CryptoError::SymlinkRejected {
                    path: output_path.display().to_string(),
                });
            }
            Some(meta)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(CryptoError::Io(err)),
    };

    let canon_in = fs::canonicalize(input_path)?;
    let canon_out = canonicalize_best_effort(output_path)?;
    check_path_overlap(&canon_in, &canon_out)?;

    if in_meta.is_file() {
        validate_file_output_path(output_path)?;
        if let Some(ref out_meta) = out_existing_meta {
            if out_meta.is_dir() {
                return Err(CryptoError::InvalidDestinationType {
                    message: format!(
                        "input is a regular file, but destination is a directory: {}",
                        output_path.display()
                    ),
                });
            }
            crate::vault_ops::reject_same_existing_file_identity(input_path, output_path)?;
            if !options.overwrite {
                return Err(CryptoError::DestinationExists {
                    path: output_path.display().to_string(),
                });
            }
        }

        let rel = input_path
            .file_name()
            .map_or_else(|| input_path.to_path_buf(), PathBuf::from);
        let size = in_meta.len();
        return Ok(BatchPlan {
            input_is_dir: false,
            files: vec![PlannedFile {
                src: input_path.to_path_buf(),
                dst: output_path.to_path_buf(),
                rel,
                size,
                shared_inode: false,
            }],
            empty_dirs: Vec::new(),
            skipped_symlinks: 0,
            total_bytes: size,
        });
    }

    if !in_meta.is_dir() {
        return Err(CryptoError::NotARegularFile);
    }

    if options.mode == OperationMode::Encrypt && options.delete_source_after_verify {
        crate::vault_ops::validate_dir_safe_to_shred_remove(input_path)?;
    }

    if let Some(ref out_meta) = out_existing_meta {
        if !out_meta.is_dir() {
            return Err(CryptoError::InvalidDestinationType {
                message: format!(
                    "input is a directory, but destination is an existing non-directory: {}",
                    output_path.display()
                ),
            });
        }
    }

    let mut plan = collect_directory_plan(input_path, output_path, options.symlink_policy, cancel)?;
    let empty_dirs_to_validate: Vec<PathBuf> = if options.preserve_empty_dirs {
        plan.empty_dirs.clone()
    } else {
        Vec::new()
    };
    validate_planned_destinations(
        output_path,
        &mut plan.files,
        &empty_dirs_to_validate,
        options.overwrite,
    )?;
    plan.input_is_dir = true;
    Ok(plan)
}

fn collect_directory_plan(
    input_root: &Path,
    output_root: &Path,
    symlink_policy: SymlinkPolicy,
    cancel: Option<&AtomicBool>,
) -> Result<BatchPlan, CryptoError> {
    let mut stack = vec![input_root.to_path_buf()];
    let mut files = Vec::new();
    let mut empty_dirs = Vec::new();
    let mut skipped_symlinks = 0u64;
    let mut total_bytes = 0u64;

    while let Some(current_dir) = stack.pop() {
        CancelFlags::single(cancel).check()?;
        // CRT2-L7: Enumerate via `read_dir_zeroizing` (zero unzeroized Win32 `FindFirstFile`
        // buffers; inspect reparse-point bit directly from kernel `FileFullDirectoryInfo`).
        let mut entries: Vec<(PathBuf, bool)> = Vec::new();
        crate::io_util::read_dir_zeroizing(&current_dir, |entry| {
            entries.push((entry.join_path(&current_dir), entry.is_reparse_point));
            true
        })?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut dir_has_children = false;
        let mut child_dirs = Vec::new();

        for (entry_path, is_reparse) in entries {
            CancelFlags::single(cancel).check()?;
            let meta = fs::symlink_metadata(&entry_path)?;
            if is_reparse || is_reparse_or_symlink(&meta) {
                match symlink_policy {
                    SymlinkPolicy::Reject => {
                        return Err(CryptoError::SymlinkRejected {
                            path: entry_path.display().to_string(),
                        });
                    }
                    SymlinkPolicy::Skip => {
                        skipped_symlinks += 1;
                        continue;
                    }
                }
            }

            dir_has_children = true;
            if meta.is_dir() {
                child_dirs.push(entry_path);
            } else if meta.is_file() {
                let rel = entry_path
                    .strip_prefix(input_root)
                    .map_err(|_| CryptoError::NotARegularFile)?
                    .to_path_buf();
                let dst = output_root.join(&rel);
                let size = meta.len();
                total_bytes = total_bytes
                    .checked_add(size)
                    .ok_or(CryptoError::SizeOverflow)?;
                files.push(PlannedFile {
                    src: entry_path,
                    dst,
                    rel,
                    size,
                    shared_inode: false,
                });
            } else {
                return Err(CryptoError::NotARegularFile);
            }
        }

        if !dir_has_children {
            let rel = current_dir
                .strip_prefix(input_root)
                .map_err(|_| CryptoError::NotARegularFile)?;
            let out_dir = if rel.as_os_str().is_empty() {
                output_root.to_path_buf()
            } else {
                output_root.join(rel)
            };
            empty_dirs.push(out_dir);
        }

        // Push in reverse sorted order so LIFO stack pops in ascending deterministic order.
        for dir in child_dirs.into_iter().rev() {
            stack.push(dir);
        }
    }

    Ok(BatchPlan {
        input_is_dir: true,
        files,
        empty_dirs,
        skipped_symlinks,
        total_bytes,
    })
}

fn validate_relative_dir_chain(
    output_root: &Path,
    rel_dir: &Path,
    checked_dirs: &mut HashSet<PathBuf>,
) -> Result<(), CryptoError> {
    let mut current = output_root.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        current.push(seg);
        if !checked_dirs.insert(current.clone()) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(CryptoError::SymlinkRejected {
                        path: current.display().to_string(),
                    });
                }
                if !meta.is_dir() {
                    return Err(CryptoError::InvalidDestinationType {
                        message: format!(
                            "destination directory component is an existing non-directory: {}",
                            current.display()
                        ),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // This directory does not exist yet, so deeper components under it cannot exist.
                break;
            }
            Err(err) => return Err(CryptoError::Io(err)),
        }
    }
    Ok(())
}

fn validate_planned_destinations(
    output_root: &Path,
    files: &mut [PlannedFile],
    empty_dirs: &[PathBuf],
    overwrite: bool,
) -> Result<(), CryptoError> {
    let mut source_keys = HashSet::with_capacity(files.len());
    let mut source_id_counts: HashMap<(u32, u32, u32), usize> = HashMap::with_capacity(files.len());
    let mut item_ids: Vec<Option<(u32, u32, u32)>> = Vec::with_capacity(files.len());
    for item in files.iter() {
        let canon_src = fs::canonicalize(&item.src)?;
        source_keys.insert(path_comparison_key(&canon_src));
        let file_id = crate::vault_ops::file_identity_key(&item.src)?;
        if let Some(id) = file_id {
            let count = source_id_counts.entry(id).or_insert(0);
            *count = count.saturating_add(1);
        }
        item_ids.push(file_id);
    }
    for (item, file_id) in files.iter_mut().zip(item_ids) {
        item.shared_inode =
            file_id.is_some_and(|id| source_id_counts.get(&id).copied().unwrap_or(0) > 1);
    }

    let mut checked_dirs = HashSet::new();
    let mut dest_keys = HashSet::with_capacity(files.len());
    for item in files.iter() {
        // Validate every ancestor directory inside `output_root` BEFORE stating the leaf file:
        // catches both existing regular-file ancestors (where Windows `symlink_metadata` on the
        // leaf returns `ERROR_PATH_NOT_FOUND`) and destination NTFS junctions (`KB-02-05`).
        if let Some(rel_parent) = item.rel.parent() {
            validate_relative_dir_chain(output_root, rel_parent, &mut checked_dirs)?;
        }

        match fs::symlink_metadata(&item.dst) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(CryptoError::SymlinkRejected {
                        path: item.dst.display().to_string(),
                    });
                }
                if meta.is_dir() {
                    return Err(CryptoError::InvalidDestinationType {
                        message: format!(
                            "destination path is an existing directory: {}",
                            item.dst.display()
                        ),
                    });
                }
                if meta.is_file() {
                    if let Some(dst_id) = crate::vault_ops::file_identity_key(&item.dst)? {
                        if source_id_counts.contains_key(&dst_id) {
                            return Err(CryptoError::SameInputAndOutput);
                        }
                    }
                }
                if !overwrite {
                    return Err(CryptoError::DestinationExists {
                        path: item.dst.display().to_string(),
                    });
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(CryptoError::Io(err)),
        }

        let canon_dst = canonicalize_best_effort(&item.dst)?;
        let dst_key = path_comparison_key(&canon_dst);
        if source_keys.contains(&dst_key) {
            return Err(CryptoError::SameInputAndOutput);
        }
        if !dest_keys.insert(dst_key) {
            return Err(CryptoError::PathCollision {
                path: item.dst.display().to_string(),
            });
        }
    }

    for dir in empty_dirs {
        if let Ok(rel_dir) = dir.strip_prefix(output_root) {
            validate_relative_dir_chain(output_root, rel_dir, &mut checked_dirs)?;
        }
        let canon_dir = canonicalize_best_effort(dir)?;
        let dir_key = path_comparison_key(&canon_dir);
        if source_keys.contains(&dir_key) {
            return Err(CryptoError::SameInputAndOutput);
        }
        if dest_keys.contains(&dir_key) {
            return Err(CryptoError::PathCollision {
                path: dir.display().to_string(),
            });
        }
    }

    Ok(())
}

fn collect_verify_files(
    input_path: &Path,
    symlink_policy: SymlinkPolicy,
    cancel: Option<&AtomicBool>,
) -> Result<VerifyPlan, CryptoError> {
    validate_path_ancestors_no_symlinks(input_path)?;
    let in_meta = fs::symlink_metadata(input_path)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: input_path.display().to_string(),
        });
    }

    if in_meta.is_file() {
        let rel = input_path
            .file_name()
            .map_or_else(|| input_path.to_path_buf(), PathBuf::from);
        let size = in_meta.len();
        return Ok(VerifyPlan {
            files: vec![VerifyItem {
                src: input_path.to_path_buf(),
                rel,
                size,
            }],
            skipped_symlinks: 0,
            total_bytes: size,
        });
    }

    if !in_meta.is_dir() {
        return Err(CryptoError::NotARegularFile);
    }

    let mut stack = vec![input_path.to_path_buf()];
    let mut files = Vec::new();
    let mut skipped_symlinks = 0u64;
    let mut total_bytes = 0u64;

    while let Some(current_dir) = stack.pop() {
        CancelFlags::single(cancel).check()?;
        // CRT2-L7: Enumerate via `read_dir_zeroizing` (zero unzeroized Win32 `FindFirstFile`
        // buffers; inspect reparse-point bit directly from kernel `FileFullDirectoryInfo`).
        let mut entries: Vec<(PathBuf, bool)> = Vec::new();
        crate::io_util::read_dir_zeroizing(&current_dir, |entry| {
            entries.push((entry.join_path(&current_dir), entry.is_reparse_point));
            true
        })?;
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut child_dirs = Vec::new();
        for (entry_path, is_reparse) in entries {
            CancelFlags::single(cancel).check()?;
            let meta = fs::symlink_metadata(&entry_path)?;
            if is_reparse || is_reparse_or_symlink(&meta) {
                match symlink_policy {
                    SymlinkPolicy::Reject => {
                        return Err(CryptoError::SymlinkRejected {
                            path: entry_path.display().to_string(),
                        });
                    }
                    SymlinkPolicy::Skip => {
                        skipped_symlinks += 1;
                        continue;
                    }
                }
            }
            if meta.is_dir() {
                child_dirs.push(entry_path);
            } else if meta.is_file() {
                let rel = entry_path
                    .strip_prefix(input_path)
                    .map_err(|_| CryptoError::NotARegularFile)?
                    .to_path_buf();
                let size = meta.len();
                total_bytes = total_bytes
                    .checked_add(size)
                    .ok_or(CryptoError::SizeOverflow)?;
                files.push(VerifyItem {
                    src: entry_path,
                    rel,
                    size,
                });
            } else {
                return Err(CryptoError::NotARegularFile);
            }
        }

        for dir in child_dirs.into_iter().rev() {
            stack.push(dir);
        }
    }

    Ok(VerifyPlan {
        files,
        skipped_symlinks,
        total_bytes,
    })
}

fn run_in_pool<F>(threads: Option<usize>, work_items: usize, job: F) -> Result<(), CryptoError>
where
    F: FnOnce() + Send,
{
    if work_items == 0 {
        return Ok(());
    }

    if let Some(n) = threads {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(n.max(1))
            .start_handler(|_| {
                let _ = crate::secure_mem::harden_current_thread_dacl();
            })
            .build()
            .map_err(|e| CryptoError::ThreadPoolError(e.to_string()))?;
        let _ = crate::secure_mem::sweep_process_threads_dacl();
        pool.install(job);
    } else {
        crate::secure_mem::ensure_rayon_pool_hardened();
        job();
    }
    Ok(())
}

/// Rejects symlinks, NTFS junctions, and non-directory ancestors along `path` (`EXT-01`).
///
/// Inspects every existing path prefix BEFORE collapsing `..` components so paths traversing
/// through a junction (e.g. `junction\..\safe\out.bin`) or targeting a file inside a junction
/// (e.g. `junction\victim.txt`) are rejected fail-closed.
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::InvalidDestinationType`], or
/// [`CryptoError::Io`].
pub fn validate_path_ancestors_no_symlinks(path: &Path) -> Result<(), CryptoError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        #[cfg(windows)]
        {
            let mut comps_peek = path.components();
            if matches!(comps_peek.next(), Some(Component::Prefix(_)))
                && !matches!(comps_peek.next(), Some(Component::RootDir))
            {
                return Err(CryptoError::InvalidDestinationType {
                    message: format!(
                        "Windows drive-relative paths without root directory are rejected: {}",
                        path.display()
                    ),
                });
            }
        }
        std::env::current_dir()?.join(path)
    };

    #[cfg(windows)]
    {
        let mut abs_peek = abs.components();
        if matches!(abs_peek.next(), Some(Component::Prefix(_)))
            && !matches!(abs_peek.next(), Some(Component::RootDir))
        {
            return Err(CryptoError::InvalidDestinationType {
                message: format!(
                    "Windows drive-relative paths without root directory are rejected: {}",
                    path.display()
                ),
            });
        }
    }

    let comps: Vec<Component<'_>> = abs.components().collect();
    let last_idx = comps.len().saturating_sub(1);
    let mut cur = PathBuf::new();
    for (idx, comp) in comps.into_iter().enumerate() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = cur.pop();
            }
            Component::Normal(seg) => {
                #[cfg(windows)]
                validate_windows_normal_segment(seg, path)?;
                cur.push(seg);
                let is_leaf = idx == last_idx;
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if is_reparse_or_symlink(&meta) {
                            return Err(CryptoError::SymlinkRejected {
                                path: cur.display().to_string(),
                            });
                        }
                        if !is_leaf && !meta.is_dir() {
                            return Err(CryptoError::InvalidDestinationType {
                                message: format!(
                                    "path ancestor component is an existing non-directory: {}",
                                    cur.display()
                                ),
                            });
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(CryptoError::Io(err)),
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_windows_normal_segment(
    seg: &std::ffi::OsStr,
    full_path: &Path,
) -> Result<(), CryptoError> {
    let seg_lossy = seg.to_string_lossy();
    // CRT-31: Reject NTFS Alternate Data Stream (`:`) specifiers in path segments.
    if seg_lossy.contains(':') {
        return Err(CryptoError::InvalidDestinationType {
            message: format!(
                "NTFS Alternate Data Stream path rejected: {}",
                full_path.display()
            ),
        });
    }
    // CRT8-M2: Reject Windows path segments ending in '.' or ' ', which Win32
    // strips/aliases while NT-namespace `\\?\` commits undeletable NTFS entries.
    if seg_lossy.ends_with('.') || seg_lossy.ends_with(' ') {
        return Err(CryptoError::InvalidDestinationType {
            message: format!(
                "Windows trailing dot or space in path segment rejected: {}",
                full_path.display()
            ),
        });
    }
    let stem = seg_lossy
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    if crate::secure_zip::is_windows_reserved_stem_pub(stem) {
        return Err(CryptoError::InvalidDestinationType {
            message: format!(
                "Windows reserved device filename rejected: {}",
                full_path.display()
            ),
        });
    }
    Ok(())
}

/// Validates that no existing directory ancestor (or leaf) of `dest_path` is a symbolic link,
/// NTFS junction, reparse point, or non-directory regular file.
///
/// Thin alias for [`validate_path_ancestors_no_symlinks`].
///
/// # Errors
/// Returns [`CryptoError::SymlinkRejected`], [`CryptoError::InvalidDestinationType`], or
/// [`CryptoError::Io`].
pub fn validate_dest_ancestors_no_symlinks(dest_path: &Path) -> Result<(), CryptoError> {
    validate_path_ancestors_no_symlinks(dest_path)
}

/// Validates that `path` syntactically names a file destination (`CRT9-L01`).
///
/// Rejects empty paths, trailing `/` or `\` separators, trailing `.` or `..` components, and paths
/// with `file_name().is_none()`. Runs strictly BEFORE `fs::create_dir_all` so paths like
/// `orphan\..` never create orphan directories on disk and `out\` / `out\.` never write files.
///
/// # Errors
/// Returns [`CryptoError::InvalidDestinationType`] when `path` does not name a file.
pub fn validate_file_output_path(path: &Path) -> Result<(), CryptoError> {
    let invalid = |reason: &str| {
        Err(CryptoError::InvalidDestinationType {
            message: format!("invalid file output path ({reason}): {}", path.display()),
        })
    };
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        let is_sep = |u: u16| u == u16::from(b'\\') || u == u16::from(b'/');
        let is_sep_or_colon = |u: u16| is_sep(u) || u == u16::from(b':');
        let Some(&last) = units.last() else {
            return invalid("empty path");
        };
        if is_sep(last) {
            return invalid("trailing path separator");
        }
        if last == u16::from(b'.') {
            let len = units.len();
            if len == 1 {
                return invalid("trailing '.' component");
            }
            let prev = units.get(len - 2).copied().unwrap_or(0);
            if is_sep_or_colon(prev) {
                return invalid("trailing '.' component");
            }
            if prev == u16::from(b'.')
                && (len == 2 || is_sep_or_colon(units.get(len - 3).copied().unwrap_or(0)))
            {
                return invalid("trailing '..' component");
            }
        }
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        let Some(&last) = bytes.last() else {
            return invalid("empty path");
        };
        if last == b'/' {
            return invalid("trailing path separator");
        }
        if last == b'.' {
            let len = bytes.len();
            if len == 1 || bytes.get(len - 2).copied() == Some(b'/') {
                return invalid("trailing '.' component");
            }
            if bytes.get(len - 2).copied() == Some(b'.')
                && (len == 2 || bytes.get(len - 3).copied() == Some(b'/'))
            {
                return invalid("trailing '..' component");
            }
        }
    }
    if path.file_name().is_none() {
        return invalid("missing file name");
    }
    Ok(())
}

/// Canonicalizes `path` even when its leaf or multiple trailing components do not yet exist.
///
/// Resolves `.` / `..` components, canonicalizes the deepest existing ancestor via the OS (so
/// junctions, mapped paths, and Windows 8.3 short names are normalized), and re-appends the
/// non-existent suffix.
///
/// # Errors
/// Propagates current-directory resolution errors for relative paths.
pub fn canonicalize_best_effort(path: &Path) -> io::Result<PathBuf> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Ok(canon);
    }

    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let normalized = lexically_normalize(&absolute);

    let mut tail = Vec::new();
    let mut cursor: &Path = normalized.as_path();
    loop {
        if let Ok(canon) = fs::canonicalize(cursor) {
            let mut result = canon;
            for seg in tail.into_iter().rev() {
                result.push(seg);
            }
            return Ok(result);
        }
        let Some(name) = cursor.file_name() else {
            return Ok(normalized);
        };
        tail.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return Ok(normalized);
        };
        cursor = parent;
    }
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    let _ = parts.pop();
                } else if !matches!(
                    parts.last(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    parts.push(comp);
                }
            }
            other => parts.push(other),
        }
    }
    parts.into_iter().collect()
}

fn normalize_unc_prefix(server: &std::ffi::OsStr, share: &std::ffi::OsStr) -> Zeroizing<String> {
    let mut raw = Zeroizing::new(String::from(r"\\"));
    raw.push_str(&server.to_string_lossy());
    raw.push('\\');
    raw.push_str(&share.to_string_lossy());
    normalize_component_case(raw.as_str())
}

fn normalize_prefix_component(prefix: std::path::PrefixComponent<'_>) -> Zeroizing<String> {
    use std::path::Prefix;

    match prefix.kind() {
        // CRT8-L08 / CRT9-L05 / CRT10-L02: Unify Windows Verbatim UNC (`\\?\UNC\server\share`),
        // standard UNC (`\\server\share`), forward-slash verbatim/device disk prefixes
        // (`//?/C:/...` -> `Prefix::UNC("?", "C:")`, `//./C:/...` -> `Prefix::UNC(".", "C:")`),
        // VerbatimDisk (`\\?\C:`), DeviceNS (`\\.\C:`), and Disk (`C:`).
        Prefix::VerbatimUNC(server, share) => normalize_unc_prefix(server, share),
        Prefix::UNC(server, share) => {
            if server == "?" || server == "." {
                let share_lossy = share.to_string_lossy();
                let bytes = share_lossy.as_bytes();
                if bytes.len() == 2
                    && bytes.first().is_some_and(u8::is_ascii_alphabetic)
                    && bytes.get(1) == Some(&b':')
                {
                    return normalize_component_case(&share_lossy);
                }
            }
            normalize_unc_prefix(server, share)
        }
        Prefix::VerbatimDisk(drive) | Prefix::Disk(drive) => {
            let mut raw = Zeroizing::new(String::with_capacity(2));
            raw.push(char::from(drive));
            raw.push(':');
            normalize_component_case(raw.as_str())
        }
        Prefix::Verbatim(name) => normalize_component_case(&name.to_string_lossy()),
        Prefix::DeviceNS(name) => {
            let lossy = name.to_string_lossy();
            let bytes = lossy.as_bytes();
            if bytes.len() == 2
                && bytes.first().is_some_and(u8::is_ascii_alphabetic)
                && bytes.get(1) == Some(&b':')
            {
                return normalize_component_case(&lossy);
            }
            let mut raw = Zeroizing::new(String::from(r"\\.\"));
            raw.push_str(&lossy);
            normalize_component_case(raw.as_str())
        }
    }
}

fn normalized_components(path: &Path) -> Vec<Zeroizing<String>> {
    use std::path::Prefix;

    let raw_comps: Vec<Component<'_>> = path.components().collect();
    let mut out: Vec<Zeroizing<String>> = Vec::with_capacity(raw_comps.len().saturating_add(1));
    let mut start_idx = 0usize;

    // CRT9-L05 / CRT10-L02: Rust's `std::path` only recognizes uppercase backslash `\\?\UNC\...`
    // as `Prefix::VerbatimUNC`; lowercase `\\?\unc\server\share`, `\\.\UNC\server\share`, and
    // forward-slash `//?/UNC/server/share` / `//./UNC/server/share` parse as
    // `[Prefix(Verbatim|DeviceNS|UNC("?"|".", "unc")), RootDir, Normal(server), Normal(share), ...]`.
    // Unify all of them into canonical `\\{server}\{share}` + `/` matching `Prefix::UNC`.
    if let (
        Some(Component::Prefix(prefix)),
        Some(Component::RootDir),
        Some(Component::Normal(server)),
        Some(Component::Normal(share)),
    ) = (
        raw_comps.first(),
        raw_comps.get(1),
        raw_comps.get(2),
        raw_comps.get(3),
    ) {
        let is_unc_ns = match prefix.kind() {
            Prefix::Verbatim(name) | Prefix::DeviceNS(name) => {
                name.to_string_lossy().eq_ignore_ascii_case("unc")
            }
            Prefix::UNC(ns, unc) => {
                (ns == "?" || ns == ".") && unc.to_string_lossy().eq_ignore_ascii_case("unc")
            }
            _ => false,
        };
        if is_unc_ns {
            out.push(normalize_unc_prefix(server, share));
            out.push(Zeroizing::new(String::from("/")));
            start_idx = 4;
        }
    } else if let Some(Component::Prefix(prefix)) = raw_comps.first() {
        // CRT10-L02: Bare `\\?\UNC\server\share` (without trailing `\`) parses as
        // `[Prefix(VerbatimUNC(server, share))]` with no `RootDir`, whereas `\\server\share`
        // emits `[Prefix(UNC(server, share)), RootDir]`. Append `"/"` so both unify identically.
        if matches!(prefix.kind(), Prefix::VerbatimUNC(_, _))
            && !matches!(raw_comps.get(1), Some(Component::RootDir))
        {
            out.push(normalize_prefix_component(*prefix));
            out.push(Zeroizing::new(String::from("/")));
            start_idx = 1;
        }
    }

    for comp in raw_comps.into_iter().skip(start_idx) {
        match comp {
            Component::Prefix(prefix) => out.push(normalize_prefix_component(prefix)),
            Component::RootDir => out.push(Zeroizing::new(String::from("/"))),
            Component::Normal(seg) => out.push(normalize_component_case(&seg.to_string_lossy())),
            Component::CurDir | Component::ParentDir => {}
        }
    }
    out
}

fn normalize_component_case(s: &str) -> Zeroizing<String> {
    #[cfg(windows)]
    {
        crate::io_util::ntfs_case_fold_zeroizing(s)
    }
    #[cfg(not(windows))]
    {
        Zeroizing::new(s.to_owned())
    }
}

pub(crate) fn path_comparison_key(path: &Path) -> String {
    let comps = normalized_components(path);
    let mut out = String::new();
    for (idx, comp) in comps.iter().enumerate() {
        if idx > 0 {
            out.push('\0');
        }
        out.push_str(comp.as_str());
    }
    out
}

/// Rejects `canon_in == canon_out` and `canon_out` nested inside `canon_in` (`AUD-06`), using
/// case-insensitive component normalization on Windows.
///
/// # Errors
/// Returns [`CryptoError::SameInputAndOutput`] or [`CryptoError::OutputInsideInput`].
pub fn check_path_overlap(canon_in: &Path, canon_out: &Path) -> Result<(), CryptoError> {
    let in_parts = normalized_components(canon_in);
    let out_parts = normalized_components(canon_out);

    if in_parts == out_parts {
        return Err(CryptoError::SameInputAndOutput);
    }
    if out_parts.len() > in_parts.len()
        && out_parts.get(..in_parts.len()) == Some(in_parts.as_slice())
    {
        return Err(CryptoError::OutputInsideInput);
    }
    Ok(())
}

fn compute_bytes_per_sec(bytes: u64, elapsed_nanos: u128) -> u64 {
    if bytes == 0 || elapsed_nanos == 0 {
        return 0;
    }
    let rate = u128::from(bytes).saturating_mul(1_000_000_000) / elapsed_nanos;
    u64::try_from(rate).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn worker_counters_never_let_cancelled_mask_real_error() {
        // Case 1: Cancelled arrives first, real AuthenticationFailed arrives second -> real error wins.
        let counters = WorkerCounters::new(4, 1024);
        counters.record_failure(Path::new("sibling.bin"), CryptoError::Cancelled);
        counters.record_failure(Path::new("corrupt.bin"), CryptoError::AuthenticationFailed);
        let err = counters.take_error(None).expect("must return real error");
        assert!(
            matches!(
                err,
                CryptoError::BatchFailed { ref file, ref source }
                    if file == "corrupt.bin" && matches!(source.as_ref(), CryptoError::AuthenticationFailed)
            ),
            "Cancelled must never mask AuthenticationFailed, got: {err:?}"
        );

        // Case 2: Real error arrives first, Cancelled arrives second -> real error stays intact.
        let counters2 = WorkerCounters::new(4, 1024);
        counters2.record_failure(Path::new("bad.bin"), CryptoError::AuthenticationFailed);
        counters2.record_failure(Path::new("other.bin"), CryptoError::Cancelled);
        let err2 = counters2.take_error(None).expect("must return real error");
        assert!(
            matches!(
                err2,
                CryptoError::BatchFailed { ref file, ref source }
                    if file == "bad.bin" && matches!(source.as_ref(), CryptoError::AuthenticationFailed)
            ),
            "subsequent Cancelled must not overwrite real error, got: {err2:?}"
        );

        // Case 3: Multi-threaded race between 1 real failure and 7 Cancelled siblings.
        for _ in 0..32 {
            let shared = Arc::new(WorkerCounters::new(8, 8192));
            let mut handles = Vec::new();
            for i in 0..7usize {
                let c = Arc::clone(&shared);
                handles.push(thread::spawn(move || {
                    c.record_failure(Path::new(&format!("sib_{i}.bin")), CryptoError::Cancelled);
                }));
            }
            let c_real = Arc::clone(&shared);
            handles.push(thread::spawn(move || {
                c_real.record_failure(Path::new("real_err.bin"), CryptoError::AuthenticationFailed);
            }));
            for h in handles {
                h.join().expect("join worker");
            }
            let err = shared.take_error(None).expect("must capture error");
            assert!(
                matches!(
                    err,
                    CryptoError::BatchFailed { ref file, ref source }
                        if file == "real_err.bin" && matches!(source.as_ref(), CryptoError::AuthenticationFailed)
                ),
                "race masked real error: {err:?}"
            );
        }

        // Case 4: Genuine external cancellation always surfaces Cancelled.
        let external = AtomicBool::new(true);
        let counters3 = WorkerCounters::new(2, 512);
        counters3.record_failure(Path::new("a.bin"), CryptoError::AuthenticationFailed);
        assert!(matches!(
            counters3.take_error(Some(&external)),
            Some(CryptoError::Cancelled)
        ));
    }

    #[test]
    fn run_in_pool_honors_threads_limit_for_single_work_item() {
        let mut observed = 0usize;
        run_in_pool(Some(1), 1, || {
            observed = rayon::current_num_threads();
        })
        .expect("run_in_pool(Some(1), 1)");
        assert_eq!(
            observed, 1,
            "single-file threads=Some(1) must use 1-thread pool"
        );

        let mut observed_two = 0usize;
        run_in_pool(Some(2), 1, || {
            observed_two = rayon::current_num_threads();
        })
        .expect("run_in_pool(Some(2), 1)");
        assert_eq!(
            observed_two, 2,
            "single-file threads=Some(2) must use 2-thread pool"
        );

        let mut zero_ran = false;
        run_in_pool(Some(1), 0, || {
            zero_ran = true;
        })
        .expect("run_in_pool(Some(1), 0)");
        assert!(!zero_ran, "zero work items should short-circuit");
    }

    #[cfg(windows)]
    #[test]
    fn ext_final_22_validate_path_ancestors_rejects_windows_drive_relative_paths() {
        for raw in ["C:victim.txt", "D:subdir\\secret.bin", "C:", "C:."] {
            let res = validate_path_ancestors_no_symlinks(Path::new(raw));
            assert!(
                matches!(res, Err(CryptoError::InvalidDestinationType { .. })),
                "drive-relative path '{raw}' must fail closed with InvalidDestinationType, got: {res:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn kb_14g_01_check_path_overlap_and_key_fold_ntfs_greek_final_sigma() {
        for (a, b) in [
            (r"C:\vault\AΣ", r"C:\vault\Aσ"),
            (r"C:\vault\Οσ", r"C:\vault\ΟΣ"),
            (r"\\?\D:\Keys\VaultΣ.ssbk", r"D:\keys\vaultσ.ssbk"),
        ] {
            let pa = Path::new(a);
            let pb = Path::new(b);
            assert!(
                matches!(
                    check_path_overlap(pa, pb),
                    Err(CryptoError::SameInputAndOutput)
                ),
                "NTFS $UpCase pair ({a}, {b}) must collide as SameInputAndOutput"
            );
            assert!(
                matches!(
                    check_path_overlap(pb, pa),
                    Err(CryptoError::SameInputAndOutput)
                ),
                "NTFS $UpCase reverse pair ({b}, {a}) must collide as SameInputAndOutput"
            );
            assert_eq!(
                path_comparison_key(pa),
                path_comparison_key(pb),
                "path_comparison_key must match for NTFS $UpCase pair ({a}, {b})"
            );
        }

        assert!(
            matches!(
                check_path_overlap(
                    Path::new(r"C:\vault\AΣ"),
                    Path::new(r"C:\vault\Aσ\sub\out.tfs2")
                ),
                Err(CryptoError::OutputInsideInput)
            ),
            "nested child under Greek Final Sigma alias must fail as OutputInsideInput"
        );
    }

    #[cfg(windows)]
    #[test]
    fn crt8_m2_validate_path_ancestors_rejects_trailing_dot_and_space_segments() {
        for raw in [
            r"C:\vault\out.tfs2.",
            r"C:\vault\out.tfs2 ",
            r"C:\vault\out.tfs2..",
            r"C:\vault\dir.\out.tfs2",
            r"C:\vault\dir \out.tfs2",
            r"C:\vault\VaultDot.",
        ] {
            let res = validate_path_ancestors_no_symlinks(Path::new(raw));
            assert!(
                matches!(res, Err(CryptoError::InvalidDestinationType { .. })),
                "CRT8-M2 trailing dot/space path '{raw}' must fail closed with InvalidDestinationType, got: {res:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn crt8_l08_check_path_overlap_unifies_verbatim_unc_and_standard_unc() {
        for (a, b) in [
            (
                r"\\?\UNC\Server\Share\vault\secret.bin",
                r"\\server\share\VAULT\secret.bin",
            ),
            (
                r"\\?\UNC\filesrv\Backups\AΣ.tfs2",
                r"\\FILESRV\backups\Aσ.tfs2",
            ),
        ] {
            let pa = Path::new(a);
            let pb = Path::new(b);
            assert!(
                matches!(
                    check_path_overlap(pa, pb),
                    Err(CryptoError::SameInputAndOutput)
                ),
                "CRT8-L08 Verbatim UNC vs UNC ({a}, {b}) must collide as SameInputAndOutput"
            );
            assert!(
                matches!(
                    check_path_overlap(pb, pa),
                    Err(CryptoError::SameInputAndOutput)
                ),
                "CRT8-L08 UNC vs Verbatim UNC ({b}, {a}) must collide as SameInputAndOutput"
            );
            assert_eq!(path_comparison_key(pa), path_comparison_key(pb));
        }

        assert!(
            matches!(
                check_path_overlap(
                    Path::new(r"\\?\UNC\Server\Share\vault"),
                    Path::new(r"\\server\share\VAULT\nested\out.tfs2")
                ),
                Err(CryptoError::OutputInsideInput)
            ),
            "CRT8-L08 nested child under Verbatim UNC must fail as OutputInsideInput"
        );
        assert!(
            matches!(
                check_path_overlap(
                    Path::new(r"\\server\share\vault"),
                    Path::new(r"\\?\UNC\SERVER\SHARE\vault\nested\out.tfs2")
                ),
                Err(CryptoError::OutputInsideInput)
            ),
            "CRT8-L08 Verbatim UNC child under standard UNC must fail as OutputInsideInput"
        );
    }

    #[cfg(windows)]
    #[test]
    fn crt9_l05_check_path_overlap_unifies_device_ns_disk_and_lowercase_device_unc() {
        for (a, b) in [
            (r"\\.\C:\vault\secret.bin", r"C:\VAULT\secret.bin"),
            (r"\\.\c:\vault\AΣ.tfs2", r"\\?\C:\vault\Aσ.tfs2"),
            (
                r"\\?\unc\server\share\a\file.bin",
                r"\\SERVER\Share\A\file.bin",
            ),
            (
                r"\\.\UNC\server\share\a\file.bin",
                r"\\server\share\a\file.bin",
            ),
            (
                r"\\.\unc\Server\Share\a\AΣ.bin",
                r"\\?\UNC\server\SHARE\a\Aσ.bin",
            ),
        ] {
            let pa = Path::new(a);
            let pb = Path::new(b);
            assert!(
                matches!(
                    check_path_overlap(pa, pb),
                    Err(CryptoError::SameInputAndOutput)
                ),
                "CRT9-L05 ({a}, {b}) must collide as SameInputAndOutput"
            );
            assert!(
                matches!(
                    check_path_overlap(pb, pa),
                    Err(CryptoError::SameInputAndOutput)
                ),
                "CRT9-L05 ({b}, {a}) must collide as SameInputAndOutput"
            );
            assert_eq!(path_comparison_key(pa), path_comparison_key(pb));
        }
        assert!(matches!(
            check_path_overlap(
                Path::new(r"\\.\C:\vault"),
                Path::new(r"C:\vault\nested\out.tfs2")
            ),
            Err(CryptoError::OutputInsideInput)
        ));
        assert!(matches!(
            check_path_overlap(
                Path::new(r"\\?\unc\server\share\vault"),
                Path::new(r"\\.\UNC\SERVER\SHARE\vault\nested\out.tfs2")
            ),
            Err(CryptoError::OutputInsideInput)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn crt10_l02_check_path_overlap_unifies_forward_slash_verbatim_and_bare_verbatim_unc() {
        for (a, b) in [
            ("//?/C:/vault/secret.bin", r"C:\VAULT\secret.bin"),
            ("//?/c:/vault/AΣ.tfs2", r"\\?\C:\vault\Aσ.tfs2"),
            ("//./C:/vault/secret.bin", r"C:\vault\secret.bin"),
            (
                "//?/UNC/server/share/a/file.bin",
                r"\\SERVER\Share\A\file.bin",
            ),
            (
                "//?/unc/server/share/a/AΣ.bin",
                r"\\?\UNC\server\SHARE\a\Aσ.bin",
            ),
            (
                "//./UNC/server/share/a/file.bin",
                r"\\server\share\a\file.bin",
            ),
            (r"\\?\UNC\server\share", r"\\SERVER\Share"),
            (r"\\?\UNC\server\share", r"\\?\UNC\server\share\"),
            ("//?/UNC/server/share", r"\\server\share"),
            (r"\\?\unc\server\share", r"\\server\share"),
        ] {
            let pa = Path::new(a);
            let pb = Path::new(b);
            assert!(
                matches!(
                    check_path_overlap(pa, pb),
                    Err(CryptoError::SameInputAndOutput)
                ),
                "CRT10-L02 ({a}, {b}) must collide as SameInputAndOutput"
            );
            assert!(
                matches!(
                    check_path_overlap(pb, pa),
                    Err(CryptoError::SameInputAndOutput)
                ),
                "CRT10-L02 ({b}, {a}) must collide as SameInputAndOutput"
            );
            assert_eq!(path_comparison_key(pa), path_comparison_key(pb));
        }

        assert!(matches!(
            check_path_overlap(
                Path::new("//?/C:/vault"),
                Path::new(r"C:\vault\nested\out.tfs2")
            ),
            Err(CryptoError::OutputInsideInput)
        ));
        assert!(matches!(
            check_path_overlap(
                Path::new(r"\\?\UNC\server\share"),
                Path::new(r"\\server\share\nested\out.tfs2")
            ),
            Err(CryptoError::OutputInsideInput)
        ));
        assert!(matches!(
            check_path_overlap(
                Path::new("//?/UNC/server/share/vault"),
                Path::new(r"\\SERVER\SHARE\vault\nested\out.tfs2")
            ),
            Err(CryptoError::OutputInsideInput)
        ));
    }

    #[test]
    fn crt9_l01_validate_file_output_path_rejects_dir_intent_and_leaves_zero_orphan_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let orphan_parent = dir.path().join("orphan_dir_must_not_exist");
        let bad_parent_dotdot = orphan_parent.join("..");
        let bad_trailing_slash =
            PathBuf::from(format!("{}\\", dir.path().join("dir_intent").display()));
        let bad_trailing_fwd =
            PathBuf::from(format!("{}/", dir.path().join("dir_intent_fwd").display()));
        let bad_trailing_dot = PathBuf::from(format!(
            "{}\\.",
            dir.path().join("dir_intent_dot").display()
        ));

        for bad in [
            Path::new(""),
            Path::new("."),
            Path::new(".."),
            bad_parent_dotdot.as_path(),
            bad_trailing_slash.as_path(),
            bad_trailing_fwd.as_path(),
            bad_trailing_dot.as_path(),
        ] {
            assert!(
                matches!(
                    validate_file_output_path(bad),
                    Err(CryptoError::InvalidDestinationType { .. })
                ),
                "CRT9-L01 must reject directory-intent path: {}",
                bad.display()
            );
            assert!(
                crate::io_util::AtomicTempFile::create_for_destination(bad).is_err(),
                "CRT9-L01 AtomicTempFile must reject: {}",
                bad.display()
            );
        }
        assert!(
            !orphan_parent.exists(),
            "CRT9-L01 must create 0 orphan directories on \\.. output path"
        );
        assert!(
            !dir.path().join("dir_intent").exists(),
            "CRT9-L01 must not create file on trailing backslash path"
        );

        // Valid regular file paths (including dotfiles & embedded dots) must pass.
        for ok in [
            dir.path().join("out.tfs2"),
            dir.path().join(".hidden"),
            dir.path().join("a..b.bin"),
        ] {
            assert!(
                validate_file_output_path(&ok).is_ok(),
                "valid file path rejected: {}",
                ok.display()
            );
        }
    }
}
