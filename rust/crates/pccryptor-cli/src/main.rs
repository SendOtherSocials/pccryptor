mod archive_cli;
mod args;
mod companion;
mod i18n_cli;
mod password;
mod signal;

use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use pccryptor_core::{
    detect_container_kind, harden_process_startup, is_reparse_or_symlink,
    last_process_dacl_os_error, last_thread_dacl_os_error, last_virtual_lock_os_error,
    missing_critical_startup_mitigations, path_asserts_authenticated_container,
    process_dacl_hardening_failed, process_path, sweep_process_threads_dacl,
    sweep_process_threads_dacl_throttled, thread_dacl_failure_count,
    validate_path_ancestors_no_symlinks, verify_path, virtual_lock_failure_count, BatchOptions,
    ContainerKind, CryptoError, OperationMode, ProgressSnapshot, VerifyOptions,
    ZeroizingSystemAllocator,
};

#[global_allocator]
static GLOBAL_ALLOCATOR: ZeroizingSystemAllocator = ZeroizingSystemAllocator;

// CRT6-H1: Register Loader-Lock-safe PE TLS callback directly in the final executable crate so
// LTO / `--gc-sections` retains `.CRT$XLB` in `OptionalHeader.DataDirectory[9]` on production
// `pccryptor-cli.exe` (hardening 100% of OS-spawned threads on `DLL_PROCESS_ATTACH` &
// `DLL_THREAD_ATTACH`; omitted strictly under `--cfg pccryptor_forensic_allow_vm_read`).
#[cfg(all(windows, not(pccryptor_forensic_allow_vm_read)))]
#[used]
#[link_section = ".CRT$XLB"]
static PCCRYPTOR_TLS_THREAD_DACL_CALLBACK: unsafe extern "system" fn(
    *mut core::ffi::c_void,
    u32,
    *mut core::ffi::c_void,
) = pccryptor_core::pccryptor_tls_thread_dacl_callback;

use crate::archive_cli::{
    run_extract_entry, run_list_archive, run_pack_zip, run_verify_deep, should_use_deep_verify,
};
use crate::args::{
    parse_args_for_cli, usage_text, CliEncryptFormat, Command, TransferArgs, VerifyArgs,
};
use crate::companion::{
    run_age, run_age_auto_decrypt, run_info_all, run_pq, run_sos_tfs1_decrypt, run_sos_tfs1_encrypt,
};
use crate::password::{acquire_password, PasswordError};

pub(crate) const EXIT_OK: u8 = 0;
pub(crate) const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
pub(crate) const EXIT_CANCELLED: u8 = 130;

fn report_startup_hardening_warnings(
    startup_thread_dacl_failures: usize,
    lang: pccryptor_core::Lang,
) {
    let missing_mitigations = missing_critical_startup_mitigations();
    if missing_mitigations != 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::warn_missing_startup_mitigations(missing_mitigations, lang)
        );
    }
    if process_dacl_hardening_failed() {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::warn_process_dacl_failed(last_process_dacl_os_error(), lang)
        );
    }
    if startup_thread_dacl_failures > 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::warn_startup_thread_dacl_failed(
                startup_thread_dacl_failures,
                last_thread_dacl_os_error(),
                lang,
            )
        );
    }
    // KB-14I-01 / CRT6-H1: Sweep after console Ctrl-C registration & arg parsing across all
    // non-meta CLI subcommands before dispatching crypto/archive/inspection work.
    let _ = sweep_process_threads_dacl();
}

fn report_post_run_hardening_warnings(
    startup_thread_dacl_failures: usize,
    lang: pccryptor_core::Lang,
) {
    let post_thread_dacl_failures = thread_dacl_failure_count();
    if post_thread_dacl_failures > startup_thread_dacl_failures {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::warn_worker_thread_dacl_failed(
                post_thread_dacl_failures - startup_thread_dacl_failures,
                last_thread_dacl_os_error(),
                lang,
            )
        );
    }
    if virtual_lock_failure_count() > 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::warn_virtual_lock_failed(last_virtual_lock_os_error(), lang)
        );
    }
}

fn main() -> ExitCode {
    // CRT-01 / CRT-02 / CRT-05 / CRT-10: Raise working-set quota for VirtualLock, restrict DLL
    // search order to System32, disable WER crash dumps, install crash/panic secret wiper, and
    // enable runtime Windows process mitigation policies strictly before any other work.
    let _hardening = harden_process_startup(true);

    let startup_lang = pccryptor_core::detect_default_lang(None);
    i18n_cli::set_cli_lang(startup_lang);

    // Keep `_cleanup_guard` immediately after startup hardening so it drops LAST after every
    // secret, atomic temp file, and console guard unwinds (`EXT-15`).
    let _cleanup_guard = signal::install_ctrl_c_handler();

    let mut utf8_args: Vec<String> = Vec::new();
    for raw_arg in std::env::args_os().skip(1) {
        let Ok(s) = raw_arg.into_string() else {
            let _ = writeln!(
                io::stderr(),
                "{}",
                i18n_cli::format_err_line(
                    i18n_cli::err_invalid_utf8_arg(startup_lang),
                    startup_lang
                )
            );
            return ExitCode::from(EXIT_USAGE);
        };
        utf8_args.push(s);
    }

    let (lang, cmd) = match parse_args_for_cli(utf8_args, startup_lang) {
        Ok(pair) => pair,
        Err((err_lang, err)) => {
            i18n_cli::set_cli_lang(err_lang);
            let _ = writeln!(
                io::stderr(),
                "{}",
                i18n_cli::format_err_line(&err.to_string(), err_lang)
            );
            return ExitCode::from(EXIT_USAGE);
        }
    };
    i18n_cli::set_cli_lang(lang);

    let is_meta_cmd = matches!(cmd, Command::Help | Command::Version);
    let startup_thread_dacl_failures = thread_dacl_failure_count();
    if !is_meta_cmd {
        report_startup_hardening_warnings(startup_thread_dacl_failures, lang);
    }

    let code = match cmd {
        Command::Help => {
            println!("{}", usage_text());
            ExitCode::from(EXIT_OK)
        }
        Command::Version => {
            println!("pccryptor-cli {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(EXIT_OK)
        }
        Command::Info { input } => run_info_all(&input),
        Command::Encrypt(ref args) => run_transfer(OperationMode::Encrypt, args),
        Command::Decrypt(ref args) => run_transfer(OperationMode::Decrypt, args),
        Command::Verify(ref args) => {
            if should_use_deep_verify(args) {
                run_verify_deep(args)
            } else {
                run_verify(args)
            }
        }
        Command::ListArchive(ref args) => run_list_archive(args),
        Command::ExtractEntry(ref args) => run_extract_entry(args),
        Command::PackZip(ref args) => run_pack_zip(args),
        Command::Pq(ref pq_cmd) => run_pq(pq_cmd),
        Command::Age(ref age_cmd) => run_age(age_cmd),
    };

    if !is_meta_cmd {
        report_post_run_hardening_warnings(startup_thread_dacl_failures, lang);
    }
    code
}

fn print_transfer_summary(summary: &pccryptor_core::BatchSummary, shred_enabled: bool) {
    let lang = i18n_cli::cli_lang();
    let rate = format_rate(summary.bytes_per_sec);
    println!(
        "{}",
        i18n_cli::format_transfer_summary_line(
            &i18n_cli::TransferSummaryFmt {
                is_encrypt: summary.mode == OperationMode::Encrypt,
                files: summary.files_processed,
                total_bytes: summary.total_bytes,
                elapsed_ms: summary.elapsed_ms,
                rate: &rate,
                tfs2: summary.tfs2_files,
                tfs1: summary.tfs1_files,
                skipped_symlinks: summary.skipped_symlinks,
            },
            lang,
        )
    );
    if summary.mode == OperationMode::Encrypt && shred_enabled {
        println!(
            "{}",
            i18n_cli::format_shredded_summary_line(
                summary.shredded_sources,
                summary.removed_source_dirs,
                i18n_cli::ShredVerifyKind::OnDisk,
                lang,
            )
        );
        print_cli_shred_storage_notice();
        if summary.tfs1_files > 0 {
            let _ = writeln!(
                io::stderr(),
                "{}",
                i18n_cli::warn_legacy_tfs1_no_mac_shred(lang)
            );
        }
    }
    if summary.mode == OperationMode::Decrypt && summary.tfs1_files > 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::warn_decrypt_legacy_tfs1(summary.tfs1_files, lang)
        );
    }
}

fn validate_transfer_aux_guards(
    mode: OperationMode,
    args: &TransferArgs,
) -> Result<(), CryptoError> {
    // CRT10-M01: Reject overwriting or overlapping `--password-file` across all transfer paths
    // (TFS2/TFS1, SOS TFS1 encrypt/decrypt, and auto-detected `.age` decrypt) strictly BEFORE I/O.
    companion::reject_output_overwriting_password_source(&args.password_source, &args.output)?;
    // CRT11-M01: When `--shred-source` is enabled, fail closed strictly BEFORE any I/O if
    // `--password-file` equals, aliases, or resides inside `<INPUT>` (TFS2, TFS1, and SOS TFS1).
    if mode == OperationMode::Encrypt && args.shred_source.should_shred() {
        companion::reject_shred_overwriting_password_source(&args.password_source, &args.input)?;
    }
    Ok(())
}

fn try_dispatch_special_decrypt_container(args: &TransferArgs) -> Option<ExitCode> {
    if let Err(err) = validate_path_ancestors_no_symlinks(&args.input) {
        return Some(report_crypto_error(&err));
    }
    let Ok(meta) = std::fs::symlink_metadata(&args.input) else {
        return None;
    };
    if is_reparse_or_symlink(&meta) {
        return Some(report_crypto_error(&CryptoError::SymlinkRejected {
            path: args.input.display().to_string(),
        }));
    }
    if !meta.is_file() {
        return None;
    }
    match detect_container_kind(&args.input) {
        Ok(ContainerKind::SosTfs1) => {
            if path_asserts_authenticated_container(&args.input) {
                return Some(report_crypto_error(&CryptoError::InvalidFormat {
                    format: "SosTfs1",
                    reason: String::from(
                        "extension asserts authenticated container (.tfs2/.ssp/.age) but magic bytes are unauthenticated TFS1",
                    ),
                }));
            }
            if !args.legacy_tfs1_policy.is_allowed() {
                return Some(report_crypto_error(
                    &CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" },
                ));
            }
            Some(run_sos_tfs1_decrypt(args))
        }
        Ok(ContainerKind::Age) => Some(run_age_auto_decrypt(args)),
        Ok(ContainerKind::Ssp1) => {
            let _ = writeln!(
                io::stderr(),
                "{}",
                i18n_cli::err_ssp1_needs_pq_decrypt(i18n_cli::cli_lang())
            );
            Some(ExitCode::from(EXIT_ERROR))
        }
        _ => None,
    }
}

fn run_transfer(mode: OperationMode, args: &TransferArgs) -> ExitCode {
    if let Err(err) = validate_transfer_aux_guards(mode, args) {
        return report_crypto_error(&err);
    }
    if mode == OperationMode::Encrypt && args.format == CliEncryptFormat::SosTfs1 {
        return run_sos_tfs1_encrypt(args);
    }
    if mode == OperationMode::Decrypt {
        if let Some(code) = try_dispatch_special_decrypt_container(args) {
            return code;
        }
    }

    let cancel = signal::cancel_flag();
    let password = match acquire_password(&args.password_source, args.confirm_password, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };

    let options = BatchOptions {
        mode,
        format: args
            .format
            .to_core_format()
            .unwrap_or(pccryptor_core::FileFormat::Tfs2),
        overwrite: args.overwrite,
        symlink_policy: args.symlink_policy,
        threads: args.threads,
        preserve_empty_dirs: true,
        delete_source_after_verify: mode == OperationMode::Encrypt
            && args.shred_source.should_shred(),
        legacy_tfs1_policy: args.legacy_tfs1_policy,
    };

    let is_dir_batch = std::fs::symlink_metadata(&args.input).is_ok_and(|m| m.is_dir());
    let cancel_ctx = if options.delete_source_after_verify {
        CancelReportContext::Shred
    } else if is_dir_batch {
        CancelReportContext::Batch
    } else {
        CancelReportContext::Clean
    };

    let progress = ProgressReporter::new(args.quiet);
    let result = process_path(
        &args.input,
        &args.output,
        &password,
        &options,
        Some(cancel),
        |snap| progress.report(snap),
    );
    progress.finish();
    drop(password);

    match result {
        Ok(summary) => {
            print_transfer_summary(&summary, args.shred_source.should_shred());
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error_with_context(&err, cancel_ctx),
    }
}

fn run_verify(args: &VerifyArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    let password = match acquire_password(&args.password_source, false, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };

    let options = VerifyOptions {
        symlink_policy: args.symlink_policy,
        threads: args.threads,
        allow_legacy_tfs1: args.legacy.allow_legacy_tfs1 && !args.require_mac,
    };

    let progress = ProgressReporter::new(args.quiet);
    let result = verify_path(&args.input, &password, &options, Some(cancel), |snap| {
        progress.report(snap);
    });
    progress.finish();
    drop(password);

    match result {
        Ok(summary) => {
            let lang = i18n_cli::cli_lang();
            let rate = format_rate(summary.bytes_per_sec);
            println!(
                "{}",
                i18n_cli::format_verify_summary_line(
                    &i18n_cli::VerifySummaryFmt {
                        files: summary.files_verified,
                        total_bytes: summary.total_bytes,
                        elapsed_ms: summary.elapsed_ms,
                        rate: &rate,
                        tfs2_ok: summary.tfs2_authenticated,
                        tfs1_unauth: summary.tfs1_unauthenticated,
                        skipped_symlinks: summary.skipped_symlinks,
                    },
                    lang,
                )
            );
            if summary.tfs1_unauthenticated > 0 {
                let _ = writeln!(
                    io::stderr(),
                    "{}",
                    i18n_cli::warn_verify_legacy_tfs1(summary.tfs1_unauthenticated, lang)
                );
                if args.require_mac {
                    let _ = writeln!(io::stderr(), "{}", i18n_cli::err_require_mac_rejected(lang));
                    return ExitCode::from(EXIT_ERROR);
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error(&err),
    }
}

pub(crate) fn print_cli_shred_storage_notice() {
    let _ = writeln!(
        io::stderr(),
        "{}",
        i18n_cli::shred_storage_notice_line(i18n_cli::cli_lang())
    );
}

/// Context for honest CLI cancellation status reporting (`EXT-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CancelReportContext {
    /// Single read-only or single-file non-shred atomic operation (`0` committed outputs).
    Clean,
    /// Multi-file batch operation without `--shred-source` (earlier committed files remain on disk).
    Batch,
    /// Operation with `--shred-source` enabled (committed outputs may exist & source state must be checked).
    Shred,
}

pub(crate) const fn format_cancel_message_for_lang(
    ctx: CancelReportContext,
    lang: pccryptor_core::Lang,
) -> &'static str {
    let kind = match ctx {
        CancelReportContext::Clean => 0,
        CancelReportContext::Batch => 1,
        CancelReportContext::Shred => 2,
    };
    i18n_cli::cancel_message(kind, lang)
}

pub(crate) fn format_cancel_message(ctx: CancelReportContext) -> &'static str {
    format_cancel_message_for_lang(ctx, i18n_cli::cli_lang())
}

pub(crate) fn report_password_error(err: &PasswordError) -> ExitCode {
    match err {
        PasswordError::Cancelled => {
            let _ = writeln!(
                io::stderr(),
                "{}",
                format_cancel_message(CancelReportContext::Clean)
            );
            ExitCode::from(EXIT_CANCELLED)
        }
        PasswordError::Message(msg) => {
            let _ = writeln!(
                io::stderr(),
                "{}",
                i18n_cli::format_err_line(msg, i18n_cli::cli_lang())
            );
            ExitCode::from(EXIT_ERROR)
        }
    }
}

pub(crate) fn report_crypto_error(err: &CryptoError) -> ExitCode {
    report_crypto_error_with_context(err, CancelReportContext::Clean)
}

pub(crate) fn report_crypto_error_with_context(
    err: &CryptoError,
    ctx: CancelReportContext,
) -> ExitCode {
    let is_cancelled = matches!(err, CryptoError::Cancelled)
        || matches!(
            err,
            CryptoError::BatchFailed { source, .. } if matches!(source.as_ref(), CryptoError::Cancelled)
        );
    if is_cancelled {
        let _ = writeln!(io::stderr(), "{}", format_cancel_message(ctx));
        ExitCode::from(EXIT_CANCELLED)
    } else {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::format_cli_crypto_error(err, i18n_cli::cli_lang())
        );
        ExitCode::from(EXIT_ERROR)
    }
}

struct ProgressReporter {
    quiet: bool,
    state: Mutex<(Instant, bool)>,
}

impl ProgressReporter {
    fn new(quiet: bool) -> Self {
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        Self {
            quiet,
            state: Mutex::new((past, false)),
        }
    }

    fn report(&self, snap: &ProgressSnapshot) {
        // KB-14I-01 / CRT6-H1: Throttled mid-operation thread DACL sweep runs strictly BEFORE
        // the `quiet` short-circuit so `-q` operations also harden any late `LdrpThreadPool`
        // (`SKIP_THREAD_ATTACH`) thread well within 250 ms.
        let _ = sweep_process_threads_dacl_throttled(150);
        if self.quiet {
            return;
        }
        let is_done = snap.completed_files == snap.total_files && snap.total_files > 0;
        let should_print = self.state.lock().is_ok_and(|mut guard| {
            let now = Instant::now();
            if is_done || now.duration_since(guard.0) >= Duration::from_millis(120) {
                guard.0 = now;
                guard.1 = true;
                true
            } else {
                false
            }
        });
        if !should_print {
            return;
        }

        let pct = if snap.total_bytes == 0 {
            if is_done {
                100u64
            } else {
                0u64
            }
        } else {
            let scaled =
                u128::from(snap.processed_bytes).saturating_mul(100) / u128::from(snap.total_bytes);
            u64::try_from(scaled).unwrap_or(100).min(100)
        };
        let rate = format_rate(snap.bytes_per_sec);
        let label = i18n_cli::progress_label(i18n_cli::cli_lang());
        let mut stderr = io::stderr().lock();
        let _ = write!(
            stderr,
            "\r{label}: {pct:>3}% | {}/{} | {} / {} B | {rate}   ",
            snap.completed_files, snap.total_files, snap.processed_bytes, snap.total_bytes,
        );
        let _ = stderr.flush();
    }

    fn finish(&self) {
        if self.quiet {
            return;
        }
        let printed = self.state.lock().is_ok_and(|guard| guard.1);
        if printed {
            let _ = writeln!(io::stderr());
        }
    }
}

fn format_rate(bytes_per_sec: u64) -> String {
    const MIB: u128 = 1_048_576;
    const KIB: u128 = 1024;
    let bps = u128::from(bytes_per_sec);
    if bps >= MIB {
        let hundredths = bps.saturating_mul(100) / MIB;
        let whole = hundredths / 100;
        let frac = hundredths % 100;
        format!("{whole}.{frac:02} MiB/s")
    } else if bps >= KIB {
        let hundredths = bps.saturating_mul(100) / KIB;
        let whole = hundredths / 100;
        let frac = hundredths % 100;
        format!("{whole}.{frac:02} KiB/s")
    } else {
        format!("{bytes_per_sec} B/s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext17_cancel_messages_are_context_honest() {
        let clean =
            format_cancel_message_for_lang(CancelReportContext::Clean, pccryptor_core::Lang::En);
        let batch =
            format_cancel_message_for_lang(CancelReportContext::Batch, pccryptor_core::Lang::En);
        let shred =
            format_cancel_message_for_lang(CancelReportContext::Shred, pccryptor_core::Lang::En);

        assert!(clean.contains("aborted cleanly"));
        assert!(!batch.contains("aborted cleanly"));
        assert!(batch.contains("already-committed"));
        assert!(!shred.contains("aborted cleanly"));
        assert!(shred.contains("--shred-source"));
        assert!(shred.contains("already-committed"));
        assert!(shred.contains("source file status"));
    }
}
