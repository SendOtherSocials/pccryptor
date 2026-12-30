use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use pccryptor_core::{
    audit_vault_path, canonicalize_best_effort, check_path_overlap, decrypt_age_to_memory,
    decrypt_sos_tfs1_to_memory, decrypt_ssp1_to_memory, detect_container_kind,
    is_reparse_or_symlink, pack_paths_to_zip_tfs2_atomic_with_shred,
    path_asserts_authenticated_container, strip_outer_encrypted_suffixes,
    validate_dest_ancestors_no_symlinks, validate_path_ancestors_no_symlinks,
    AgeDecryptCredentials, AgeX25519Identity, ArchiveEntryEncryption, ArchiveError, ArchiveLimits,
    ArchiveOpenMode, ArchiveRamBudget, ArchiveTree, ContainerKind, CryptoError, LockedBytes,
    PqVault, SecureRandomAccessReader, SecureSeekSource, UniversalArchive, VaultAuditCredentials,
    DEFAULT_VIEWER_MAX_RAM_BYTES,
};

use crate::args::{
    ExtractEntryArgs, ListArchiveArgs, PackZipArgs, PasswordSource, VerifyArgs, ZipPackCompression,
};
use crate::companion::{
    load_age_identity_file, reject_output_overwriting_aux_input,
    reject_output_overwriting_password_source, reject_shred_overwriting_password_source,
};
use crate::i18n_cli;
use crate::password::acquire_password;
use crate::{
    format_cancel_message, print_cli_shred_storage_notice, report_crypto_error,
    report_password_error, signal, CancelReportContext, EXIT_CANCELLED, EXIT_ERROR, EXIT_OK,
};

struct OpenedCliArchive {
    archive: UniversalArchive,
    inner_password: Option<LockedBytes>,
    is_plain: bool,
}

/// Non-interactive archive listing (`list-archive`, `0` plaintext bytes written to disk).
pub fn run_list_archive(args: &ListArchiveArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    let open_opts = CliArchiveOpenOpts {
        input: &args.input,
        password_source: &args.password_source,
        archive_password_source: args.archive_password_source.as_ref(),
        vault_path: args.vault_path.as_deref(),
        identity_files: &args.identity_files,
        allow_legacy_tfs1: args.legacy.allow_legacy_tfs1,
        allow_weak_zipcrypto: args.legacy.allow_weak_zipcrypto,
    };
    let mut opened = match open_cli_archive(&open_opts, cancel) {
        Ok(o) => o,
        Err(code) => return code,
    };

    if opened.is_plain && !args.quiet {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::note_plain_archive_cli(i18n_cli::cli_lang())
        );
    }

    let entries = opened.archive.entries();
    let tree = ArchiveTree::build(entries);
    let query = args.search.as_deref().unwrap_or("");
    let items = if query.is_empty() && args.filter == pccryptor_core::FileTypeFilter::All {
        let mut all = Vec::with_capacity(entries.len());
        for (idx, e) in entries.iter().enumerate() {
            all.push((
                e.is_dir,
                e.uncompressed_size,
                e.encryption,
                e.path.as_str().to_owned(),
                idx,
            ));
        }
        all
    } else {
        tree.search(
            "",
            query,
            true,
            args.filter,
            pccryptor_core::SortColumn::Name,
            false,
        )
        .into_iter()
        .map(|it| {
            (
                it.is_dir,
                it.uncompressed_size,
                it.encryption,
                it.full_path.as_str().to_owned(),
                it.entry_index.unwrap_or(0),
            )
        })
        .collect()
    };

    for (is_dir, size, enc, path, _idx) in &items {
        let kind_tag = if *is_dir { "DIR " } else { "FILE" };
        let enc_tag = encryption_tag(*enc);
        println!("{kind_tag}\t{size:>10}\t{enc_tag:<8}\t{path}");
    }

    if !args.quiet {
        let path_str = args.input.display().to_string();
        println!(
            "{}",
            i18n_cli::format_list_archive_footer(
                &path_str,
                opened.archive.format().badge(),
                items.len(),
                entries.len(),
                i18n_cli::cli_lang(),
            )
        );
    }

    opened.archive.wipe();
    drop(opened.inner_password);
    ExitCode::from(EXIT_OK)
}

/// Non-interactive single-entry atomic extraction (`extract-entry`, `CR-003` hardened, `0` temp files left).
pub fn run_extract_entry(args: &ExtractEntryArgs) -> ExitCode {
    let cancel = signal::cancel_flag();

    // Upfront AUD-06 & parent-symlink guard strictly BEFORE opening archive or mutating disk (`KB-07-04`).
    if let Err(err) = validate_extract_paths(&args.input, &args.output) {
        return report_crypto_error(&err);
    }
    // CRT10-M01: Reject overwriting `--vault`, `--identity`, `--password-file`, or
    // `--archive-password-file` strictly BEFORE opening archive or reading credentials.
    if let Err(err) = reject_output_overwriting_password_source(&args.password_source, &args.output)
    {
        return report_crypto_error(&err);
    }
    if let Some(ref arc_pw) = args.archive_password_source {
        if let Err(err) = reject_output_overwriting_password_source(arc_pw, &args.output) {
            return report_crypto_error(&err);
        }
    }
    if let Some(ref vault_path) = args.vault_path {
        if let Err(err) = reject_output_overwriting_aux_input(vault_path, &args.output) {
            return report_crypto_error(&err);
        }
    }
    for id_path in &args.identity_files {
        if let Err(err) = reject_output_overwriting_aux_input(id_path, &args.output) {
            return report_crypto_error(&err);
        }
    }

    let open_opts = CliArchiveOpenOpts {
        input: &args.input,
        password_source: &args.password_source,
        archive_password_source: args.archive_password_source.as_ref(),
        vault_path: args.vault_path.as_deref(),
        identity_files: &args.identity_files,
        allow_legacy_tfs1: args.legacy.allow_legacy_tfs1,
        allow_weak_zipcrypto: args.legacy.allow_weak_zipcrypto,
    };
    let mut opened = match open_cli_archive(&open_opts, cancel) {
        Ok(o) => o,
        Err(code) => return code,
    };

    let norm_target = args
        .entry_path
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_owned();
    let Some(idx) = opened.archive.find_entry_index(&norm_target) else {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::err_archive_entry_not_found(&args.entry_path, i18n_cli::cli_lang())
        );
        opened.archive.wipe();
        return ExitCode::from(EXIT_ERROR);
    };

    let inner_pw_bytes = opened.inner_password.as_ref().map(LockedBytes::as_bytes);
    let res = opened.archive.extract_entry_to_disk_atomic_cancellable(
        idx,
        inner_pw_bytes,
        &args.output,
        args.overwrite,
        Some(cancel),
    );
    opened.archive.wipe();
    drop(opened.inner_password);

    match res {
        Ok((bytes, weak_banner)) => {
            let lang = i18n_cli::cli_lang();
            if weak_banner.is_some() {
                let _ = writeln!(
                    io::stderr(),
                    "{}",
                    i18n_cli::warn_weak_zipcrypto_extracted(&norm_target, lang)
                );
            }
            if !args.quiet {
                let dest_str = args.output.display().to_string();
                println!(
                    "{}",
                    i18n_cli::format_extracted_line(&norm_target, bytes, &dest_str, lang)
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_archive_error(&err),
    }
}

fn validate_extract_paths(input: &Path, output: &Path) -> Result<(), CryptoError> {
    validate_path_ancestors_no_symlinks(input)?;
    let in_meta = fs::symlink_metadata(input)?;
    if is_reparse_or_symlink(&in_meta) {
        return Err(CryptoError::SymlinkRejected {
            path: input.display().to_string(),
        });
    }
    if !in_meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }
    validate_dest_ancestors_no_symlinks(output)?;
    pccryptor_core::validate_file_output_path(output)?;
    let canon_in = fs::canonicalize(input)?;
    let canon_out = canonicalize_best_effort(output)?;
    check_path_overlap(&canon_in, &canon_out)?;
    pccryptor_core::reject_same_existing_file_identity(input, output)?;
    Ok(())
}

/// Directly packs files/folders into an authenticated `.zip.tfs2` vault (`0` plaintext temp `.zip`).
pub fn run_pack_zip(args: &PackZipArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    // CRT10-M01: Reject overwriting `--password-file` strictly BEFORE reading credentials or packing.
    if let Err(err) = reject_output_overwriting_password_source(&args.password_source, &args.output)
    {
        return report_crypto_error(&err);
    }
    // CRT11-M01: When `--shred-source` is enabled, fail closed strictly BEFORE any I/O if
    // `--password-file` equals, aliases, or resides inside ANY `<INPUT>` path.
    if args.shred_source.should_shred() {
        for input_path in &args.inputs {
            if let Err(err) =
                reject_shred_overwriting_password_source(&args.password_source, input_path)
            {
                return report_crypto_error(&err);
            }
        }
    }
    let password = match acquire_password(&args.password_source, args.confirm_password, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };

    let res = pack_paths_to_zip_tfs2_atomic_with_shred(
        &args.inputs,
        &args.output,
        password.as_bytes(),
        args.compression == ZipPackCompression::Deflate,
        args.overwrite,
        args.shred_source.should_shred(),
        Some(cancel),
    );
    drop(password);

    let cancel_ctx = if args.shred_source.should_shred() {
        CancelReportContext::Shred
    } else {
        CancelReportContext::Clean
    };

    match res {
        Ok(summary) => {
            let lang = i18n_cli::cli_lang();
            if !args.quiet {
                let dest_str = args.output.display().to_string();
                println!(
                    "{}",
                    i18n_cli::format_packed_zip_line(
                        summary.entry_count,
                        summary.zip_plaintext_bytes,
                        summary.encrypted_tfs2_bytes,
                        summary.is_zip64,
                        &dest_str,
                        lang,
                    )
                );
            }
            if args.shred_source.should_shred() {
                println!(
                    "{}",
                    i18n_cli::format_shredded_summary_line(
                        summary.shredded_sources,
                        summary.removed_source_dirs,
                        i18n_cli::ShredVerifyKind::Tfs2HmacZipEntry,
                        lang,
                    )
                );
                print_cli_shred_storage_notice();
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_archive_error_with_context(&err, cancel_ctx),
    }
}

/// Deep multi-format vault & archive integrity verification (`verify --archives` / `.ssp` / `.age` / plain archives).
pub fn run_verify_deep(args: &VerifyArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    let mut passwords: Vec<LockedBytes> = Vec::new();
    let mut pq_vault: Option<PqVault> = None;
    let mut age_identities: Vec<AgeX25519Identity> = Vec::new();

    for id_path in &args.identity_files {
        match load_age_identity_file(id_path) {
            Ok(mut ids) => age_identities.append(&mut ids),
            Err(err) => return report_crypto_error(&err),
        }
    }

    if let Some(ref vault_path) = args.vault_path {
        let vault_pw = match acquire_password(&args.password_source, false, cancel) {
            Ok(pwd) => pwd,
            Err(err) => return report_password_error(&err),
        };
        match PqVault::import_ssbk_cancellable(vault_path, vault_pw.as_bytes(), Some(cancel)) {
            Ok(v) => pq_vault = Some(v),
            Err(err) => {
                drop(vault_pw);
                return report_crypto_error(&err);
            }
        }
        passwords.push(vault_pw);
    } else if !matches!(args.password_source, PasswordSource::InteractivePrompt)
        || (args.identity_files.is_empty() && needs_outer_password_for_verify(&args.input))
    {
        match acquire_password(&args.password_source, false, cancel) {
            Ok(pwd) => passwords.push(pwd),
            Err(err) => return report_password_error(&err),
        }
    }

    let creds = VaultAuditCredentials {
        passwords: &passwords,
        pq_vault: pq_vault.as_ref(),
        age_identities: &age_identities,
        verify_inner_archives: true,
        skip_symlinks: args.symlink_policy == pccryptor_core::SymlinkPolicy::Skip,
        allow_weak_zipcrypto: args.legacy.allow_weak_zipcrypto,
        max_ram_bytes: DEFAULT_VIEWER_MAX_RAM_BYTES,
    };

    let _ = pccryptor_core::sweep_process_threads_dacl_throttled(150);
    let res = audit_vault_path(&args.input, &creds, Some(cancel));
    drop(pq_vault);
    drop(passwords);
    drop(age_identities);

    match res {
        Ok(summary) => report_verify_deep_summary(args, summary),
        Err(err) => report_crypto_error(&err),
    }
}

fn report_verify_deep_summary(
    args: &VerifyArgs,
    summary: pccryptor_core::VaultAuditSummary,
) -> ExitCode {
    let lang = i18n_cli::cli_lang();
    if !args.quiet {
        println!(
            "{}",
            i18n_cli::format_verify_deep_summary_line(&summary, lang)
        );
    }
    if summary.weak_zipcrypto_count > 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::warn_verify_deep_weak_zipcrypto(summary.weak_zipcrypto_count, lang)
        );
    }
    if summary.total_checked == 0 {
        let path_str = args.input.display().to_string();
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::err_verify_deep_no_supported(&path_str, lang)
        );
        return ExitCode::from(EXIT_ERROR);
    }
    if summary.weak_zipcrypto_rejected_count > 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::err_verify_deep_weak_zipcrypto_rejected(
                summary.weak_zipcrypto_rejected_count,
                lang,
            )
        );
        return ExitCode::from(EXIT_ERROR);
    }
    if summary.has_failures() || summary.needs_key_count > 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::err_verify_deep_failed(
                summary.corrupted_count,
                summary.needs_key_count,
                lang,
            )
        );
        return ExitCode::from(EXIT_ERROR);
    }
    if (args.require_mac || !args.legacy.allow_legacy_tfs1) && summary.unauthenticated_count > 0 {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::err_verify_deep_legacy_tfs1_rejected(summary.unauthenticated_count, lang)
        );
        return ExitCode::from(EXIT_ERROR);
    }
    ExitCode::from(EXIT_OK)
}

/// Returns `true` if `verify` should use multi-format / archive deep verification mode.
pub fn should_use_deep_verify(args: &VerifyArgs) -> bool {
    if args.verify_archives || args.vault_path.is_some() || !args.identity_files.is_empty() {
        return true;
    }
    if validate_path_ancestors_no_symlinks(&args.input).is_err() {
        return false;
    }
    if let Ok(meta) = fs::symlink_metadata(&args.input) {
        if !is_reparse_or_symlink(&meta) && meta.is_file() {
            return !matches!(
                detect_container_kind(&args.input).ok(),
                Some(ContainerKind::Tfs2 | ContainerKind::Tfs1)
            );
        }
    }
    false
}

fn needs_outer_password_for_verify(input: &Path) -> bool {
    if validate_path_ancestors_no_symlinks(input).is_err() {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(input) else {
        return false;
    };
    if is_reparse_or_symlink(&meta) {
        return false;
    }
    if meta.is_dir() {
        return true;
    }
    matches!(
        detect_container_kind(input).ok(),
        Some(
            ContainerKind::Tfs2 | ContainerKind::Tfs1 | ContainerKind::SosTfs1 | ContainerKind::Age
        )
    )
}

struct CliArchiveOpenOpts<'a> {
    input: &'a Path,
    password_source: &'a PasswordSource,
    archive_password_source: Option<&'a PasswordSource>,
    vault_path: Option<&'a Path>,
    identity_files: &'a [std::path::PathBuf],
    allow_legacy_tfs1: bool,
    allow_weak_zipcrypto: bool,
}

fn open_cli_archive(
    opts: &CliArchiveOpenOpts<'_>,
    cancel: &AtomicBool,
) -> Result<OpenedCliArchive, ExitCode> {
    let input = opts.input;
    let password_source = opts.password_source;
    let archive_password_source = opts.archive_password_source;
    let allow_weak_zipcrypto = opts.allow_weak_zipcrypto;
    if let Err(err) = validate_path_ancestors_no_symlinks(input) {
        return Err(report_crypto_error(&err));
    }
    let meta = fs::symlink_metadata(input).map_err(|e| report_crypto_error(&CryptoError::Io(e)))?;
    if is_reparse_or_symlink(&meta) {
        return Err(report_crypto_error(&CryptoError::SymlinkRejected {
            path: input.display().to_string(),
        }));
    }
    if !meta.is_file() {
        return Err(report_crypto_error(&CryptoError::NotARegularFile));
    }

    let explicit_inner_pw = match archive_password_source {
        Some(src) => {
            Some(acquire_password(src, false, cancel).map_err(|e| report_password_error(&e))?)
        }
        None => None,
    };

    let budget = Arc::new(ArchiveRamBudget::default_budget());
    let file_name = input.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let stripped_name = strip_outer_encrypted_suffixes(file_name);

    let limits = ArchiveLimits {
        allow_weak_zipcrypto,
        ..ArchiveLimits::default()
    };
    let _ = pccryptor_core::sweep_process_threads_dacl_throttled(150);

    match detect_container_kind(input) {
        Ok(outer @ (ContainerKind::Tfs2 | ContainerKind::Tfs1)) => open_cli_tfs_archive(
            opts,
            outer,
            stripped_name,
            explicit_inner_pw,
            limits,
            &budget,
            cancel,
        ),
        Ok(ContainerKind::SosTfs1) => {
            open_cli_sos_tfs1_archive(opts, explicit_inner_pw, limits, &budget, cancel)
        }
        Ok(ContainerKind::Ssp1) => open_cli_ssp1_archive(
            opts,
            stripped_name,
            explicit_inner_pw,
            limits,
            &budget,
            cancel,
        ),
        Ok(ContainerKind::Age) => open_cli_age_archive(
            opts,
            stripped_name,
            explicit_inner_pw,
            limits,
            &budget,
            cancel,
        ),
        Err(CryptoError::InvalidMagic { .. }) => open_cli_plain_archive(
            input,
            file_name,
            password_source,
            explicit_inner_pw,
            limits,
            &budget,
            cancel,
        ),
        Err(err) => Err(report_crypto_error(&err)),
    }
}

fn open_cli_tfs_archive(
    opts: &CliArchiveOpenOpts<'_>,
    outer: ContainerKind,
    stripped_name: &str,
    explicit_inner_pw: Option<LockedBytes>,
    limits: ArchiveLimits,
    budget: &Arc<ArchiveRamBudget>,
    cancel: &AtomicBool,
) -> Result<OpenedCliArchive, ExitCode> {
    let outer_pw = acquire_password(opts.password_source, false, cancel)
        .map_err(|e| report_password_error(&e))?;
    let ra = SecureRandomAccessReader::open_with_legacy(
        opts.input,
        outer_pw.as_bytes(),
        opts.allow_legacy_tfs1,
        Some(cancel),
    )
    .map_err(|e| report_crypto_error(&e))?;
    let source = SecureSeekSource::from_random_access(ra);
    let inner_pw_ref = explicit_inner_pw.as_ref().map(LockedBytes::as_bytes);
    match UniversalArchive::open_cancellable(
        source,
        stripped_name,
        inner_pw_ref,
        ArchiveOpenMode::EncryptedOuter(outer),
        limits,
        Arc::clone(budget),
        Some(cancel),
    ) {
        Ok(archive) => Ok(OpenedCliArchive {
            archive,
            inner_password: explicit_inner_pw,
            is_plain: false,
        }),
        Err(ArchiveError::PasswordRequired) if explicit_inner_pw.is_none() => {
            let ra2 = SecureRandomAccessReader::open_with_legacy(
                opts.input,
                outer_pw.as_bytes(),
                opts.allow_legacy_tfs1,
                Some(cancel),
            )
            .map_err(|e| report_crypto_error(&e))?;
            let archive = UniversalArchive::open_cancellable(
                SecureSeekSource::from_random_access(ra2),
                stripped_name,
                Some(outer_pw.as_bytes()),
                ArchiveOpenMode::EncryptedOuter(outer),
                limits,
                Arc::clone(budget),
                Some(cancel),
            )
            .map_err(|e| report_archive_error(&e))?;
            Ok(OpenedCliArchive {
                archive,
                inner_password: Some(outer_pw),
                is_plain: false,
            })
        }
        Err(err) => Err(report_archive_error(&err)),
    }
}

fn open_cli_sos_tfs1_archive(
    opts: &CliArchiveOpenOpts<'_>,
    explicit_inner_pw: Option<LockedBytes>,
    limits: ArchiveLimits,
    budget: &Arc<ArchiveRamBudget>,
    cancel: &AtomicBool,
) -> Result<OpenedCliArchive, ExitCode> {
    if path_asserts_authenticated_container(opts.input) {
        return Err(report_crypto_error(&CryptoError::InvalidFormat {
            format: "SosTfs1",
            reason: String::from(
                "extension asserts authenticated container (.tfs2/.ssp/.age) but magic bytes are unauthenticated TFS1",
            ),
        }));
    }
    if !opts.allow_legacy_tfs1 {
        return Err(report_crypto_error(
            &CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" },
        ));
    }
    let outer_pw = acquire_password(opts.password_source, false, cancel)
        .map_err(|e| report_password_error(&e))?;
    let mem = decrypt_sos_tfs1_to_memory(
        opts.input,
        outer_pw.as_bytes(),
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        Some(cancel),
    )
    .map_err(|e| report_crypto_error(&e))?;
    let locked = mem.into_locked_bytes();
    open_from_locked_with_fallback(
        locked,
        "archive.zip",
        ArchiveOpenMode::EncryptedOuter(ContainerKind::SosTfs1),
        limits,
        LockedFallbackPasswords {
            explicit_inner_pw,
            fallback_pw: Some(outer_pw),
        },
        budget,
        cancel,
    )
}

fn open_cli_ssp1_archive(
    opts: &CliArchiveOpenOpts<'_>,
    stripped_name: &str,
    explicit_inner_pw: Option<LockedBytes>,
    limits: ArchiveLimits,
    budget: &Arc<ArchiveRamBudget>,
    cancel: &AtomicBool,
) -> Result<OpenedCliArchive, ExitCode> {
    let Some(vpath) = opts.vault_path else {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::err_ssp1_needs_vault(i18n_cli::cli_lang())
        );
        return Err(ExitCode::from(EXIT_ERROR));
    };
    let vault_pw = acquire_password(opts.password_source, false, cancel)
        .map_err(|e| report_password_error(&e))?;
    let vault = PqVault::import_ssbk_cancellable(vpath, vault_pw.as_bytes(), Some(cancel))
        .map_err(|e| report_crypto_error(&e))?;
    let key_refs = vault.own_keypairs();
    let (mem, meta) = decrypt_ssp1_to_memory(
        opts.input,
        &key_refs,
        DEFAULT_VIEWER_MAX_RAM_BYTES,
        Some(cancel),
    )
    .map_err(|e| report_crypto_error(&e))?;
    drop(vault);
    let hint = if meta.filename.is_empty() {
        stripped_name
    } else {
        meta.filename.as_str()
    };
    let locked = mem.into_locked_bytes();
    open_from_locked_with_fallback(
        locked,
        hint,
        ArchiveOpenMode::EncryptedOuter(ContainerKind::Ssp1),
        limits,
        LockedFallbackPasswords {
            explicit_inner_pw,
            fallback_pw: Some(vault_pw),
        },
        budget,
        cancel,
    )
}

fn open_cli_age_archive(
    opts: &CliArchiveOpenOpts<'_>,
    stripped_name: &str,
    explicit_inner_pw: Option<LockedBytes>,
    limits: ArchiveLimits,
    budget: &Arc<ArchiveRamBudget>,
    cancel: &AtomicBool,
) -> Result<OpenedCliArchive, ExitCode> {
    let mut ids: Vec<AgeX25519Identity> = Vec::new();
    for p in opts.identity_files {
        let mut loaded = load_age_identity_file(p).map_err(|e| report_crypto_error(&e))?;
        ids.append(&mut loaded);
    }
    let (mem, fallback_pw) = if ids.is_empty() {
        let pw = acquire_password(opts.password_source, false, cancel)
            .map_err(|e| report_password_error(&e))?;
        let creds = AgeDecryptCredentials::passphrase(pw.as_bytes());
        let m = decrypt_age_to_memory(
            opts.input,
            &creds,
            DEFAULT_VIEWER_MAX_RAM_BYTES,
            Some(cancel),
        )
        .map_err(|e| report_crypto_error(&e))?;
        (m, Some(pw))
    } else {
        let id_refs: Vec<&AgeX25519Identity> = ids.iter().collect();
        let creds = AgeDecryptCredentials::identities(&id_refs);
        let m = decrypt_age_to_memory(
            opts.input,
            &creds,
            DEFAULT_VIEWER_MAX_RAM_BYTES,
            Some(cancel),
        )
        .map_err(|e| report_crypto_error(&e))?;
        (m, None)
    };
    drop(ids);
    let locked = mem.into_locked_bytes();
    open_from_locked_with_fallback(
        locked,
        stripped_name,
        ArchiveOpenMode::EncryptedOuter(ContainerKind::Age),
        limits,
        LockedFallbackPasswords {
            explicit_inner_pw,
            fallback_pw,
        },
        budget,
        cancel,
    )
}

fn open_cli_plain_archive(
    input: &Path,
    file_name: &str,
    password_source: &PasswordSource,
    explicit_inner_pw: Option<LockedBytes>,
    limits: ArchiveLimits,
    budget: &Arc<ArchiveRamBudget>,
    cancel: &AtomicBool,
) -> Result<OpenedCliArchive, ExitCode> {
    let inner_pw = if explicit_inner_pw.is_some() {
        explicit_inner_pw
    } else if !matches!(password_source, PasswordSource::InteractivePrompt) {
        Some(
            acquire_password(password_source, false, cancel)
                .map_err(|e| report_password_error(&e))?,
        )
    } else {
        None
    };
    let source = SecureSeekSource::open_plain_file(input).map_err(|e| report_crypto_error(&e))?;
    let archive = UniversalArchive::open_cancellable(
        source,
        file_name,
        inner_pw.as_ref().map(LockedBytes::as_bytes),
        ArchiveOpenMode::PlainOptIn,
        limits,
        Arc::clone(budget),
        Some(cancel),
    )
    .map_err(|e| report_archive_error(&e))?;
    Ok(OpenedCliArchive {
        archive,
        inner_password: inner_pw,
        is_plain: true,
    })
}

struct LockedFallbackPasswords {
    explicit_inner_pw: Option<LockedBytes>,
    fallback_pw: Option<LockedBytes>,
}

fn open_from_locked_with_fallback(
    locked: LockedBytes,
    name_hint: &str,
    mode: ArchiveOpenMode,
    limits: ArchiveLimits,
    passwords: LockedFallbackPasswords,
    budget: &Arc<ArchiveRamBudget>,
    cancel: &AtomicBool,
) -> Result<OpenedCliArchive, ExitCode> {
    let LockedFallbackPasswords {
        explicit_inner_pw,
        fallback_pw,
    } = passwords;
    if let Some(inner) = explicit_inner_pw {
        let archive = UniversalArchive::open_cancellable(
            SecureSeekSource::from_locked_bytes(locked),
            name_hint,
            Some(inner.as_bytes()),
            mode,
            limits,
            Arc::clone(budget),
            Some(cancel),
        )
        .map_err(|e| report_archive_error(&e))?;
        return Ok(OpenedCliArchive {
            archive,
            inner_password: Some(inner),
            is_plain: false,
        });
    }

    // Zero-copy shared `Arc<LockedBytes>` avoids 2x peak RAM duplication when retrying fallback
    // outer password on `ArchiveError::PasswordRequired` (`EXT-33`).
    let shared = Arc::new(locked);
    match UniversalArchive::open_cancellable(
        SecureSeekSource::from_shared_locked(Arc::clone(&shared)),
        name_hint,
        None,
        mode,
        limits,
        Arc::clone(budget),
        Some(cancel),
    ) {
        Ok(archive) => Ok(OpenedCliArchive {
            archive,
            inner_password: None,
            is_plain: false,
        }),
        Err(ArchiveError::PasswordRequired) => {
            if let Some(fb_pw) = fallback_pw {
                let archive = UniversalArchive::open_cancellable(
                    SecureSeekSource::from_shared_locked(shared),
                    name_hint,
                    Some(fb_pw.as_bytes()),
                    mode,
                    limits,
                    Arc::clone(budget),
                    Some(cancel),
                )
                .map_err(|e| report_archive_error(&e))?;
                Ok(OpenedCliArchive {
                    archive,
                    inner_password: Some(fb_pw),
                    is_plain: false,
                })
            } else {
                Err(report_archive_error(&ArchiveError::PasswordRequired))
            }
        }
        Err(err) => Err(report_archive_error(&err)),
    }
}

const fn encryption_tag(enc: ArchiveEntryEncryption) -> &'static str {
    match enc {
        ArchiveEntryEncryption::None => "PLAIN",
        ArchiveEntryEncryption::Strong => "AES",
        ArchiveEntryEncryption::WeakLegacy => "ZIPCRYPT",
    }
}

fn report_archive_error(err: &ArchiveError) -> ExitCode {
    report_archive_error_with_context(err, CancelReportContext::Clean)
}

fn report_archive_error_with_context(err: &ArchiveError, ctx: CancelReportContext) -> ExitCode {
    if matches!(err, ArchiveError::Crypto(CryptoError::Cancelled)) {
        let _ = writeln!(io::stderr(), "{}", format_cancel_message(ctx));
        return ExitCode::from(EXIT_CANCELLED);
    }
    let _ = writeln!(
        io::stderr(),
        "{}",
        i18n_cli::format_cli_archive_error(err, i18n_cli::cli_lang())
    );
    ExitCode::from(EXIT_ERROR)
}
