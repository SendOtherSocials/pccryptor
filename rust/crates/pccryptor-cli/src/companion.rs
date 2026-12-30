use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pccryptor_core::{
    canonicalize_best_effort, check_path_overlap, decrypt_age_file_atomic,
    decrypt_sos_tfs1_extract_to_dir, decrypt_sos_tfs1_to_zip_atomic, decrypt_ssp1_file_atomic,
    detect_container_kind, encrypt_age_file_atomic_with_shred,
    encrypt_file_to_sos_tfs1_compat_atomic_with_shred, encrypt_ssp1_file_atomic_with_shred,
    inspect_age_file, inspect_file, inspect_sos_tfs1_file, inspect_ssp1_file,
    is_reparse_or_symlink, validate_dest_ancestors_no_symlinks,
    validate_path_ancestors_no_symlinks, vault_ops::reject_same_existing_file_identity,
    AgeDecryptCredentials, AgeEncryptTarget, AgeX25519Identity, AgeX25519Recipient, AtomicTempFile,
    ContainerKind, CryptoError, FileFormat, PqKeyPair, PqVault, PublicKeyCard, Ssp1EncryptOptions,
    VaultOwnKey, ZipLimits, CONTENT_TYPE_FILE,
};
use zeroize::{Zeroize, Zeroizing};

use crate::args::{
    AgeCommand, AgeDecryptArgs, AgeEncryptArgs, AgeEncryptMode, PasswordSource, PqBackupExportArgs,
    PqBackupImportArgs, PqCommand, PqDecryptArgs, PqEncryptArgs, PqKeygenArgs, TransferArgs,
};
use crate::i18n_cli;
use crate::password::acquire_password;
use crate::{
    print_cli_shred_storage_notice, report_crypto_error, report_crypto_error_with_context,
    report_password_error, signal, CancelReportContext, EXIT_CANCELLED, EXIT_ERROR, EXIT_OK,
};

/// Inspects any of the 5 supported container formats (`TFS2`, `TFS1`, `SendOtherSocials TFS1`,
/// `SSP1 v1/v2`, `age` binary/armored).
pub fn run_info_all(input: &Path) -> ExitCode {
    if let Err(err) = validate_path_ancestors_no_symlinks(input) {
        return report_crypto_error(&err);
    }
    if let Ok(meta) = fs::symlink_metadata(input) {
        if is_reparse_or_symlink(&meta) {
            return report_crypto_error(&CryptoError::SymlinkRejected {
                path: input.display().to_string(),
            });
        }
    }
    let kind = match detect_container_kind(input) {
        Ok(k) => k,
        Err(err) => return report_crypto_error(&err),
    };
    match kind {
        ContainerKind::Tfs2 | ContainerKind::Tfs1 => run_info_tfs(input),
        ContainerKind::SosTfs1 => run_info_sos_tfs1(input),
        ContainerKind::Ssp1 => run_info_ssp1(input),
        ContainerKind::Age => run_info_age(input),
    }
}

fn run_info_tfs(input: &Path) -> ExitCode {
    match inspect_file(input) {
        Ok(info) => {
            let lang = i18n_cli::cli_lang();
            let lbl = i18n_cli::info_labels(lang);
            let format_label = match info.format {
                FileFormat::Tfs2 => info
                    .version
                    .map_or_else(|| "TFS2".to_owned(), |v| format!("TFS2 (v{v})")),
                FileFormat::Tfs1 => lbl.tfs1_legacy.to_owned(),
            };
            let auth_label = if info.authenticated {
                lbl.hmac_etm
            } else {
                lbl.no_mac_legacy
            };
            let size_status = if info.size_valid {
                lbl.valid
            } else {
                lbl.mismatch
            };
            println!("{}{}", lbl.file, input.display());
            println!("{}{format_label}", lbl.format);
            println!("{}{auth_label}", lbl.integrity);
            println!(
                "{}{} {}",
                lbl.original_size,
                info.original_size,
                i18n_cli::plural_bytes_u64(info.original_size, lang)
            );
            println!(
                "{}{} {}",
                lbl.file_size,
                info.file_size,
                i18n_cli::plural_bytes_u64(info.file_size, lang)
            );
            println!(
                "{}{} {}",
                lbl.expected_size,
                info.expected_file_size,
                i18n_cli::plural_bytes_u64(info.expected_file_size, lang)
            );
            println!("{}{size_status}", lbl.structure);
            if info.size_valid {
                ExitCode::from(EXIT_OK)
            } else {
                ExitCode::from(EXIT_ERROR)
            }
        }
        Err(err) => report_crypto_error(&err),
    }
}

fn run_info_sos_tfs1(input: &Path) -> ExitCode {
    match inspect_sos_tfs1_file(input) {
        Ok(info) => {
            let lang = i18n_cli::cli_lang();
            let lbl = i18n_cli::info_labels(lang);
            println!("{}{}", lbl.file, input.display());
            println!("{}{}", lbl.format, lbl.sos_tfs1_fmt);
            println!("{}{}", lbl.integrity, lbl.no_mac_legacy);
            println!(
                "{}{} {}",
                lbl.file_size,
                info.file_size,
                i18n_cli::plural_bytes_u64(info.file_size, lang)
            );
            println!(
                "{}{} {} ({} {})",
                lbl.ciphertext,
                info.ciphertext_bytes,
                i18n_cli::plural_bytes_u64(info.ciphertext_bytes, lang),
                info.block_count,
                i18n_cli::plural_blocks(info.block_count, lang)
            );
            println!("{}{}", lbl.structure, lbl.valid);
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error(&err),
    }
}

fn run_info_ssp1(input: &Path) -> ExitCode {
    if let Err(err) = validate_path_ancestors_no_symlinks(input) {
        return report_crypto_error(&err);
    }
    match inspect_ssp1_file(input) {
        Ok(hdr) => {
            let lbl = i18n_cli::info_labels(i18n_cli::cli_lang());
            let suites: Vec<&str> = hdr
                .recipients
                .iter()
                .map(|r| r.suite.display_name())
                .collect();
            let mode = if hdr.version == 2 {
                lbl.ssp1_v2_mode
            } else {
                lbl.ssp1_v1_mode
            };
            let hint_str = if hdr.has_recipient_hint() {
                lbl.bool_true
            } else {
                lbl.bool_false
            };
            println!("{}{}", lbl.file, input.display());
            println!("{}SendOtherSocials {mode}", lbl.format);
            println!("{}{}", lbl.integrity, lbl.ssp1_integrity);
            println!(
                "{}{} ({})",
                lbl.recipients,
                hdr.recipients.len(),
                suites.join(", ")
            );
            println!("{}0x{:02x}", lbl.content_type, hdr.content_type);
            println!("{}{hint_str}", lbl.recipient_hint);
            println!("{}{}", lbl.structure, lbl.valid);
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error(&err),
    }
}

fn run_info_age(input: &Path) -> ExitCode {
    if let Err(err) = validate_path_ancestors_no_symlinks(input) {
        return report_crypto_error(&err);
    }
    match inspect_age_file(input) {
        Ok(info) => {
            let lbl = i18n_cli::info_labels(i18n_cli::cli_lang());
            let encoding = if info.armored {
                lbl.armored
            } else {
                lbl.binary
            };
            println!("{}{}", lbl.file, input.display());
            println!("{}age-encryption.org/v1 ({encoding})", lbl.format);
            println!("{}{}", lbl.integrity, lbl.age_integrity);
            println!("{}{}", lbl.x25519_keys, info.x25519_count);
            if let Some(wf) = info.scrypt_work_factor {
                println!("{}{} (2^{wf})", lbl.scrypt, lbl.scrypt_yes);
            } else {
                println!("{}{}", lbl.scrypt, lbl.scrypt_no);
            }
            println!("{}{}", lbl.structure, lbl.valid);
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error(&err),
    }
}

/// Opt-in `SendOtherSocials` legacy `TFS1` compatibility encryption (`--format sos-tfs1`).
pub fn run_sos_tfs1_encrypt(args: &TransferArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    let password = match acquire_password(&args.password_source, args.confirm_password, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };
    let res = encrypt_file_to_sos_tfs1_compat_atomic_with_shred(
        &args.input,
        &args.output,
        password.as_bytes(),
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
        Ok(bytes) => {
            let lang = i18n_cli::cli_lang();
            println!("{}", i18n_cli::format_sos_tfs1_encrypted(bytes, lang));
            if args.shred_source.should_shred() {
                println!(
                    "{}",
                    i18n_cli::format_single_shredded_line(
                        i18n_cli::ShredVerifyKind::SosTfs1HeaderSha256,
                        lang,
                    )
                );
                print_cli_shred_storage_notice();
            }
            let _ = writeln!(io::stderr(), "{}", i18n_cli::warn_sos_tfs1_no_mac(lang));
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error_with_context(&err, cancel_ctx),
    }
}

/// Auto-detected `SendOtherSocials` legacy `TFS1` decryption (writes `.zip` if destination ends
/// with `.zip`, otherwise atomically extracts verified entries into destination directory).
pub fn run_sos_tfs1_decrypt(args: &TransferArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    let password = match acquire_password(&args.password_source, false, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };
    let is_zip_target = args
        .output
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    let lang = i18n_cli::cli_lang();

    let exit = if is_zip_target {
        match decrypt_sos_tfs1_to_zip_atomic(
            &args.input,
            &args.output,
            password.as_bytes(),
            args.overwrite,
            Some(cancel),
        ) {
            Ok(bytes) => {
                println!("{}", i18n_cli::format_sos_tfs1_decrypted_zip(bytes, lang));
                ExitCode::from(EXIT_OK)
            }
            Err(err) => report_crypto_error(&err),
        }
    } else {
        match decrypt_sos_tfs1_extract_to_dir(
            &args.input,
            &args.output,
            password.as_bytes(),
            ZipLimits::default(),
            args.overwrite,
            Some(cancel),
        ) {
            Ok(summary) => {
                println!(
                    "{}",
                    i18n_cli::format_sos_tfs1_extracted(
                        summary.files_extracted,
                        summary.total_bytes,
                        lang,
                    )
                );
                ExitCode::from(EXIT_OK)
            }
            Err(err) => report_crypto_error_with_context(&err, CancelReportContext::Batch),
        }
    };
    drop(password);
    if exit == ExitCode::from(EXIT_OK) {
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::warn_sos_tfs1_decrypt_no_mac(lang)
        );
    }
    exit
}

/// Auto-detected `.age` decryption via generic `decrypt` subcommand (passphrase or `AGE-SECRET-KEY-1...`).
pub fn run_age_auto_decrypt(args: &TransferArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    let password = match acquire_password(&args.password_source, false, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };
    let res = core::str::from_utf8(password.as_bytes()).map_or_else(
        |_| {
            let creds = AgeDecryptCredentials::passphrase(password.as_bytes());
            decrypt_age_file_atomic(
                &args.input,
                &args.output,
                &creds,
                args.overwrite,
                Some(cancel),
            )
        },
        |text| {
            if text.trim().starts_with("AGE-SECRET-KEY-1") {
                match AgeX25519Identity::parse(text) {
                    Ok(id) => {
                        let ids = [&id];
                        let creds = AgeDecryptCredentials::identities(&ids);
                        decrypt_age_file_atomic(
                            &args.input,
                            &args.output,
                            &creds,
                            args.overwrite,
                            Some(cancel),
                        )
                    }
                    Err(err) => Err(err),
                }
            } else {
                let creds = AgeDecryptCredentials::passphrase(password.as_bytes());
                decrypt_age_file_atomic(
                    &args.input,
                    &args.output,
                    &creds,
                    args.overwrite,
                    Some(cancel),
                )
            }
        },
    );
    drop(password);
    match res {
        Ok(bytes) => {
            println!(
                "{}",
                i18n_cli::format_age_auto_decrypted(bytes, i18n_cli::cli_lang())
            );
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error(&err),
    }
}

/// Dispatches `pccryptor-cli pq <ACTION>`.
pub fn run_pq(cmd: &PqCommand) -> ExitCode {
    match cmd {
        PqCommand::Keygen(args) => run_pq_keygen(args),
        PqCommand::Inspect { input } => run_info_ssp1(input),
        PqCommand::Encrypt(args) => run_pq_encrypt(args),
        PqCommand::Decrypt(args) => run_pq_decrypt(args),
        PqCommand::BackupImport(args) => run_pq_backup_import(args),
        PqCommand::BackupExport(args) => run_pq_backup_export(args),
    }
}

/// Rejects any CLI output path that would overwrite, overlap with, or share Win32 file identity
/// (NTFS hard link / `$UpCase` alias) with an auxiliary credential or key input file (`--vault`,
/// `--identity`, `--password-file`, `--archive-password-file`, `--new-password-file`, or
/// `--recipient` file), strictly BEFORE any I/O (`CRT10-M01`).
pub fn reject_output_overwriting_aux_input(
    aux_input: &Path,
    output: &Path,
) -> Result<(), CryptoError> {
    validate_path_ancestors_no_symlinks(aux_input)?;
    validate_path_ancestors_no_symlinks(output)?;
    let canon_aux = canonicalize_best_effort(aux_input)?;
    let canon_out = canonicalize_best_effort(output)?;
    check_path_overlap(&canon_aux, &canon_out)?;
    check_path_overlap(&canon_out, &canon_aux)?;
    reject_same_existing_file_identity(aux_input, output)?;
    Ok(())
}

/// Guards a [`PasswordSource::File`] against being overwritten or overlapped by `output`
/// (`CRT10-M01`).
pub fn reject_output_overwriting_password_source(
    src: &PasswordSource,
    output: &Path,
) -> Result<(), CryptoError> {
    if let PasswordSource::File(ref pw_path) = *src {
        reject_output_overwriting_aux_input(pw_path, output)?;
    }
    Ok(())
}

/// Rejects `--shred-source` whenever an auxiliary credential or recipient key file
/// (`--password-file`, non-`SOSPK1:`/`age1` `--recipient` file) equals, aliases (ASCII/Greek
/// Final Sigma `Σ`/`σ`, `//?/C:/`, `..`, NTFS hard link, junction), or resides inside
/// `shred_target`, strictly BEFORE any I/O (`CRT11-M01`).
pub fn reject_shred_overwriting_aux_input(
    aux_input: &Path,
    shred_target: &Path,
) -> Result<(), CryptoError> {
    validate_path_ancestors_no_symlinks(aux_input)?;
    validate_path_ancestors_no_symlinks(shred_target)?;
    let canon_aux = canonicalize_best_effort(aux_input)?;
    let canon_target = canonicalize_best_effort(shred_target)?;
    let overlap_err = || CryptoError::InvalidDestinationType {
        message: format!(
            "--shred-source refused: auxiliary credential/key file '{}' overlaps shred target '{}'",
            aux_input.display(),
            shred_target.display()
        ),
    };
    check_path_overlap(&canon_target, &canon_aux).map_err(|_| overlap_err())?;
    check_path_overlap(&canon_aux, &canon_target).map_err(|_| overlap_err())?;
    reject_same_existing_file_identity(aux_input, shred_target).map_err(|_| overlap_err())?;
    Ok(())
}

/// Guards a [`PasswordSource::File`] against being shredded when `--shred-source` is active
/// (`CRT11-M01`).
pub fn reject_shred_overwriting_password_source(
    src: &PasswordSource,
    shred_target: &Path,
) -> Result<(), CryptoError> {
    if let PasswordSource::File(ref pw_path) = *src {
        reject_shred_overwriting_aux_input(pw_path, shred_target)?;
    }
    Ok(())
}

fn validate_atomic_output_target(dest: &Path, overwrite: bool) -> Result<(), CryptoError> {
    pccryptor_core::validate_file_output_path(dest)?;
    validate_dest_ancestors_no_symlinks(dest)?;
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

fn validate_pq_keygen_paths(args: &PqKeygenArgs) -> Result<bool, CryptoError> {
    pccryptor_core::validate_file_output_path(&args.vault_path)?;
    validate_dest_ancestors_no_symlinks(&args.vault_path)?;
    let exists = match fs::symlink_metadata(&args.vault_path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                return Err(CryptoError::SymlinkRejected {
                    path: args.vault_path.display().to_string(),
                });
            }
            if meta.is_dir() {
                return Err(CryptoError::InvalidDestinationType {
                    message: format!("vault path is a directory: {}", args.vault_path.display()),
                });
            }
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(CryptoError::Io(err)),
    };

    if let Some(ref sspk_out) = args.export_sspk {
        validate_atomic_output_target(sspk_out, args.overwrite)?;
        let canon_vault = canonicalize_best_effort(&args.vault_path)?;
        let canon_sspk = canonicalize_best_effort(sspk_out)?;
        check_path_overlap(&canon_vault, &canon_sspk)?;
        check_path_overlap(&canon_sspk, &canon_vault)?;
        reject_same_existing_file_identity(&args.vault_path, sspk_out)?;
    }

    Ok(exists)
}

fn stage_sspk_temp(
    sspk_out: &std::path::Path,
    card: &PublicKeyCard,
) -> Result<AtomicTempFile, CryptoError> {
    let mut temp = AtomicTempFile::create_for_destination(sspk_out)?;
    temp.file_mut()?.write_all(&card.encode_sspk1_binary())?;
    temp.file_mut()?.flush()?;
    Ok(temp)
}

fn commit_staged_sspk(
    args: &PqKeygenArgs,
    sspk_out: &std::path::Path,
    temp: AtomicTempFile,
    cancel: &std::sync::atomic::AtomicBool,
) -> Option<ExitCode> {
    let lang = i18n_cli::cli_lang();
    if cancel.load(Ordering::Acquire) {
        drop(temp);
        let v = args.vault_path.display().to_string();
        let s = sspk_out.display().to_string();
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::format_pq_keygen_cancelled_sspk(&v, &s, lang)
        );
        return Some(ExitCode::from(EXIT_CANCELLED));
    }
    if let Err(err) = temp.commit(sspk_out, args.overwrite) {
        let v = args.vault_path.display().to_string();
        let s = sspk_out.display().to_string();
        let _ = writeln!(
            io::stderr(),
            "{}",
            i18n_cli::format_pq_keygen_warn_sspk_failed(&v, &s, &err, lang)
        );
        return Some(ExitCode::from(EXIT_ERROR));
    }
    None
}

fn run_pq_keygen(args: &PqKeygenArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    // CRT10-M01: Guard `--password-file` against vault & `--export-sspk` targets BEFORE I/O.
    if let Err(err) =
        reject_output_overwriting_password_source(&args.password_source, &args.vault_path)
    {
        return report_crypto_error(&err);
    }
    if let Some(ref sspk_out) = args.export_sspk {
        if let Err(err) = reject_output_overwriting_password_source(&args.password_source, sspk_out)
        {
            return report_crypto_error(&err);
        }
    }
    // Validate vault & `--export-sspk` paths and reject path/inode overlap BEFORE prompting for
    // password or mutating `.ssbk` (`EXT-04`).
    let exists = match validate_pq_keygen_paths(args) {
        Ok(v) => v,
        Err(err) => return report_crypto_error(&err),
    };
    let confirm = !exists && args.confirm_password;
    let password = match acquire_password(&args.password_source, confirm, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };

    let mut vault = if exists {
        match PqVault::import_ssbk_cancellable(&args.vault_path, password.as_bytes(), Some(cancel))
        {
            Ok(v) => v,
            Err(err) => {
                drop(password);
                return report_crypto_error(&err);
            }
        }
    } else {
        PqVault::default()
    };

    let kp = match PqKeyPair::generate(args.suite) {
        Ok(k) => k,
        Err(err) => {
            drop(password);
            return report_crypto_error(&err);
        }
    };
    let card = kp.public_card().clone();
    let now_ms = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(0);
    vault.own_keys.push(VaultOwnKey {
        alias: args.alias.clone(),
        created_at_epoch_ms: now_ms,
        keypair: kp,
    });

    // Pre-stage `--export-sspk` temp file before committing `.ssbk` so parent-dir/disk failures
    // abort cleanly before mutating the private-key vault (`EXT-04`).
    if cancel.load(Ordering::Acquire) {
        drop(password);
        return report_crypto_error(&CryptoError::Cancelled);
    }
    let staged_sspk = match args.export_sspk.as_deref() {
        Some(sspk_out) => match stage_sspk_temp(sspk_out, &card) {
            Ok(temp) => Some(temp),
            Err(err) => {
                drop(password);
                return report_crypto_error(&err);
            }
        },
        None => None,
    };

    let allow_overwrite = exists || args.overwrite;
    if let Err(err) = vault.export_ssbk_atomic_cancellable(
        &args.vault_path,
        password.as_bytes(),
        allow_overwrite,
        Some(cancel),
    ) {
        drop(staged_sspk);
        drop(password);
        return report_crypto_error(&err);
    }
    drop(password);

    if let (Some(sspk_out), Some(temp)) = (args.export_sspk.as_deref(), staged_sspk) {
        if let Some(code) = commit_staged_sspk(args, sspk_out, temp, cancel) {
            return code;
        }
    }

    let vault_str = args.vault_path.display().to_string();
    println!(
        "{}",
        i18n_cli::format_pq_keygen_summary(
            args.suite.display_name(),
            &vault_str,
            &card.key_id_hex(),
            &card.encode_sspk1_ascii(),
            &card.encode_ssfp1_ascii(),
            i18n_cli::cli_lang(),
        )
    );
    ExitCode::from(EXIT_OK)
}

fn run_pq_encrypt(args: &PqEncryptArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    // CRT10-M01 / CRT11-M01: Reject overwriting or shredding any `--recipient` `.sspk` file
    // strictly BEFORE I/O.
    for raw in &args.recipients {
        let trimmed = raw.trim();
        if !trimmed.starts_with("SOSPK1:") {
            if trimmed.is_empty() {
                return report_crypto_error(&CryptoError::NotARegularFile);
            }
            let rec_path = Path::new(trimmed);
            if let Err(err) = reject_output_overwriting_aux_input(rec_path, &args.output) {
                return report_crypto_error(&err);
            }
            if args.shred_source.should_shred() {
                if let Err(err) = reject_shred_overwriting_aux_input(rec_path, &args.input) {
                    return report_crypto_error(&err);
                }
            }
        }
    }
    let mut cards: Vec<PublicKeyCard> = Vec::with_capacity(args.recipients.len());
    for raw in &args.recipients {
        match load_pq_recipient(raw) {
            Ok(card) => cards.push(card),
            Err(err) => return report_crypto_error(&err),
        }
    }
    let _ = pccryptor_core::sweep_process_threads_dacl();
    let refs: Vec<&PublicKeyCard> = cards.iter().collect();
    let fname = args.input.file_name().map_or_else(
        || String::from("file.bin"),
        |n| n.to_string_lossy().into_owned(),
    );
    let opts = Ssp1EncryptOptions {
        recipients: &refs,
        content_type: CONTENT_TYPE_FILE,
        include_recipient_hint: args.include_hint,
        filename: &fname,
        mime_type: "application/octet-stream",
        overwrite: args.overwrite,
    };
    let cancel_ctx = if args.shred_source.should_shred() {
        CancelReportContext::Shred
    } else {
        CancelReportContext::Clean
    };
    match encrypt_ssp1_file_atomic_with_shred(
        &args.input,
        &args.output,
        &opts,
        args.shred_source.should_shred(),
        Some(cancel),
    ) {
        Ok(()) => {
            let lang = i18n_cli::cli_lang();
            let in_s = args.input.display().to_string();
            let out_s = args.output.display().to_string();
            println!(
                "{}",
                i18n_cli::format_pq_encrypted(&in_s, &out_s, cards.len() > 1, cards.len(), lang)
            );
            if args.shred_source.should_shred() {
                println!(
                    "{}",
                    i18n_cli::format_single_shredded_line(
                        i18n_cli::ShredVerifyKind::Ssp1Aead,
                        lang,
                    )
                );
                print_cli_shred_storage_notice();
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error_with_context(&err, cancel_ctx),
    }
}

fn run_pq_decrypt(args: &PqDecryptArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    // CRT10-M01: Reject overwriting `--vault` (`.ssbk`) or `--password-file` strictly BEFORE I/O.
    if let Err(err) = reject_output_overwriting_aux_input(&args.vault_path, &args.output) {
        return report_crypto_error(&err);
    }
    if let Err(err) = reject_output_overwriting_password_source(&args.password_source, &args.output)
    {
        return report_crypto_error(&err);
    }
    let password = match acquire_password(&args.password_source, false, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };
    let vault =
        match PqVault::import_ssbk_cancellable(&args.vault_path, password.as_bytes(), Some(cancel))
        {
            Ok(v) => v,
            Err(err) => {
                drop(password);
                return report_crypto_error(&err);
            }
        };
    drop(password);

    let key_refs = vault.own_keypairs();
    let res = decrypt_ssp1_file_atomic(
        &args.input,
        &args.output,
        &key_refs,
        args.overwrite,
        Some(cancel),
    );
    drop(vault);
    match res {
        Ok(meta) => {
            let out_s = args.output.display().to_string();
            println!(
                "{}",
                i18n_cli::format_pq_decrypted(
                    meta.version,
                    meta.suite.display_name(),
                    meta.declared_file_size,
                    &meta.filename,
                    &out_s,
                    i18n_cli::cli_lang(),
                )
            );
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error(&err),
    }
}

fn run_pq_backup_import(args: &PqBackupImportArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    let password = match acquire_password(&args.password_source, false, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };
    let vault =
        match PqVault::import_ssbk_cancellable(&args.vault_path, password.as_bytes(), Some(cancel))
        {
            Ok(v) => v,
            Err(err) => {
                drop(password);
                return report_crypto_error(&err);
            }
        };
    drop(password);

    let v_str = args.vault_path.display().to_string();
    println!(
        "{}",
        i18n_cli::format_pq_vault_summary(
            &v_str,
            vault.own_keys.len(),
            vault.peers.len(),
            vault.replay_cache.len(),
            i18n_cli::cli_lang(),
        )
    );
    for (idx, own) in vault.own_keys.iter().enumerate() {
        let card = own.keypair.public_card();
        println!(
            "  [{}] {} | {} | key_id={} | {}",
            idx + 1,
            own.alias,
            own.keypair.suite().display_name(),
            card.key_id_hex(),
            card.encode_ssfp1_ascii()
        );
    }
    ExitCode::from(EXIT_OK)
}

fn run_pq_backup_export(args: &PqBackupExportArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    // CRT10-M01: Reject overwriting source `.ssbk`, `--password-file`, or `--new-password-file`
    // strictly BEFORE I/O.
    if let Err(err) = reject_output_overwriting_aux_input(&args.src_vault, &args.dst_vault) {
        return report_crypto_error(&err);
    }
    if let Err(err) =
        reject_output_overwriting_password_source(&args.src_password_source, &args.dst_vault)
    {
        return report_crypto_error(&err);
    }
    if let Some(ref dst_source) = args.dst_password_source {
        if let Err(err) = reject_output_overwriting_password_source(dst_source, &args.dst_vault) {
            return report_crypto_error(&err);
        }
    }
    let src_pw = match acquire_password(&args.src_password_source, false, cancel) {
        Ok(pwd) => pwd,
        Err(err) => return report_password_error(&err),
    };
    let vault =
        match PqVault::import_ssbk_cancellable(&args.src_vault, src_pw.as_bytes(), Some(cancel)) {
            Ok(v) => v,
            Err(err) => {
                drop(src_pw);
                return report_crypto_error(&err);
            }
        };
    let export_res = if let Some(ref dst_source) = args.dst_password_source {
        drop(src_pw);
        let dst_pw = match acquire_password(dst_source, false, cancel) {
            Ok(pwd) => pwd,
            Err(err) => return report_password_error(&err),
        };
        let r = vault.export_ssbk_atomic_cancellable(
            &args.dst_vault,
            dst_pw.as_bytes(),
            args.overwrite,
            Some(cancel),
        );
        drop(dst_pw);
        r
    } else {
        let r = vault.export_ssbk_atomic_cancellable(
            &args.dst_vault,
            src_pw.as_bytes(),
            args.overwrite,
            Some(cancel),
        );
        drop(src_pw);
        r
    };
    drop(vault);
    match export_res {
        Ok(bytes) => {
            let dst_s = args.dst_vault.display().to_string();
            println!(
                "{}",
                i18n_cli::format_pq_backup_exported(bytes, &dst_s, i18n_cli::cli_lang())
            );
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error(&err),
    }
}

/// Dispatches `pccryptor-cli age <ACTION>`.
pub fn run_age(cmd: &AgeCommand) -> ExitCode {
    match cmd {
        AgeCommand::Keygen { output, overwrite } => run_age_keygen(output.as_deref(), *overwrite),
        AgeCommand::Inspect { input } => run_info_age(input),
        AgeCommand::Encrypt(args) => run_age_encrypt(args),
        AgeCommand::Decrypt(args) => run_age_decrypt(args),
    }
}

fn run_age_keygen(output: Option<&Path>, overwrite: bool) -> ExitCode {
    let cancel = signal::cancel_flag();
    if cancel.load(Ordering::Acquire) {
        return report_crypto_error(&CryptoError::Cancelled);
    }
    let id = match AgeX25519Identity::generate() {
        Ok(v) => v,
        Err(err) => return report_crypto_error(&err),
    };
    let pub_str = id.to_recipient().to_bech32();
    let sec_str = id.to_bech32_zeroizing();
    let prefix = "# public key: ";
    let cap = prefix.len() + pub_str.len() + 1 + sec_str.len() + 1;
    let mut content = Zeroizing::new(String::with_capacity(cap));
    content.push_str(prefix);
    content.push_str(&pub_str);
    content.push('\n');
    content.push_str(sec_str.as_str());
    content.push('\n');
    if let Some(path) = output {
        if let Err(err) = write_atomic_bytes(path, content.as_bytes(), overwrite, Some(cancel)) {
            return report_crypto_error(&err);
        }
        let p_str = path.display().to_string();
        println!(
            "{}",
            i18n_cli::format_age_keygen_saved(&pub_str, &p_str, i18n_cli::cli_lang())
        );
    } else {
        print!("{}", content.as_str());
    }
    ExitCode::from(EXIT_OK)
}

fn validate_age_encrypt_paths(args: &AgeEncryptArgs) -> Result<(), CryptoError> {
    reject_output_overwriting_password_source(&args.password_source, &args.output)?;
    if args.shred_source.should_shred() {
        reject_shred_overwriting_password_source(&args.password_source, &args.input)?;
    }
    if let AgeEncryptMode::X25519(ref recipients) = args.mode {
        for raw in recipients {
            let trimmed = raw.trim();
            if !trimmed.starts_with("age1") {
                if trimmed.is_empty() {
                    return Err(CryptoError::NotARegularFile);
                }
                let rec_path = Path::new(trimmed);
                reject_output_overwriting_aux_input(rec_path, &args.output)?;
                if args.shred_source.should_shred() {
                    reject_shred_overwriting_aux_input(rec_path, &args.input)?;
                }
            }
        }
    }
    Ok(())
}

fn run_age_encrypt(args: &AgeEncryptArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    // CRT10-M01 / CRT11-M01: Reject overwriting or shredding `--password-file` or any
    // `--recipient` file strictly BEFORE I/O.
    if let Err(err) = validate_age_encrypt_paths(args) {
        return report_crypto_error(&err);
    }
    let res = match &args.mode {
        AgeEncryptMode::Passphrase {
            work_factor,
            confirm_password,
        } => {
            let password = match acquire_password(&args.password_source, *confirm_password, cancel)
            {
                Ok(pwd) => pwd,
                Err(err) => return report_password_error(&err),
            };
            let target = AgeEncryptTarget::Passphrase {
                passphrase: password.as_bytes(),
                work_factor: *work_factor,
            };
            let r = encrypt_age_file_atomic_with_shred(
                &args.input,
                &args.output,
                &target,
                args.armor,
                args.overwrite,
                args.shred_source.should_shred(),
                Some(cancel),
            );
            drop(password);
            r
        }
        AgeEncryptMode::X25519(recipients) => {
            let mut recs: Vec<AgeX25519Recipient> = Vec::with_capacity(recipients.len());
            for raw in recipients {
                match load_age_recipients(raw) {
                    Ok(mut parsed) => recs.append(&mut parsed),
                    Err(err) => return report_crypto_error(&err),
                }
            }
            let _ = pccryptor_core::sweep_process_threads_dacl();
            let target = AgeEncryptTarget::X25519(&recs);
            encrypt_age_file_atomic_with_shred(
                &args.input,
                &args.output,
                &target,
                args.armor,
                args.overwrite,
                args.shred_source.should_shred(),
                Some(cancel),
            )
        }
    };
    let cancel_ctx = if args.shred_source.should_shred() {
        CancelReportContext::Shred
    } else {
        CancelReportContext::Clean
    };
    match res {
        Ok(bytes) => {
            let lang = i18n_cli::cli_lang();
            let in_s = args.input.display().to_string();
            let out_s = args.output.display().to_string();
            println!(
                "{}",
                i18n_cli::format_age_encrypted(&in_s, &out_s, bytes, lang)
            );
            if args.shred_source.should_shred() {
                println!(
                    "{}",
                    i18n_cli::format_single_shredded_line(
                        i18n_cli::ShredVerifyKind::AgeHeaderMacStream,
                        lang,
                    )
                );
                print_cli_shred_storage_notice();
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error_with_context(&err, cancel_ctx),
    }
}

fn run_age_decrypt(args: &AgeDecryptArgs) -> ExitCode {
    let cancel = signal::cancel_flag();
    // CRT10-M01: Reject overwriting `--password-file` or any `--identity` key file strictly BEFORE I/O.
    if let Err(err) = reject_output_overwriting_password_source(&args.password_source, &args.output)
    {
        return report_crypto_error(&err);
    }
    for id_path in &args.identity_files {
        if let Err(err) = reject_output_overwriting_aux_input(id_path, &args.output) {
            return report_crypto_error(&err);
        }
    }
    let res = if args.identity_files.is_empty() {
        let password = match acquire_password(&args.password_source, false, cancel) {
            Ok(pwd) => pwd,
            Err(err) => return report_password_error(&err),
        };
        let creds = AgeDecryptCredentials {
            passphrase: Some(password.as_bytes()),
            identities: &[],
            max_scrypt_work_factor: args.max_work_factor,
        };
        let r = decrypt_age_file_atomic(
            &args.input,
            &args.output,
            &creds,
            args.overwrite,
            Some(cancel),
        );
        drop(password);
        r
    } else {
        let mut identities: Vec<AgeX25519Identity> = Vec::new();
        for path in &args.identity_files {
            match load_age_identity_file(path) {
                Ok(mut parsed) => identities.append(&mut parsed),
                Err(err) => return report_crypto_error(&err),
            }
        }
        let _ = pccryptor_core::sweep_process_threads_dacl();
        let refs: Vec<&AgeX25519Identity> = identities.iter().collect();
        let creds = AgeDecryptCredentials {
            passphrase: None,
            identities: &refs,
            max_scrypt_work_factor: args.max_work_factor,
        };
        decrypt_age_file_atomic(
            &args.input,
            &args.output,
            &creds,
            args.overwrite,
            Some(cancel),
        )
    };
    match res {
        Ok(bytes) => {
            let in_s = args.input.display().to_string();
            let out_s = args.output.display().to_string();
            println!(
                "{}",
                i18n_cli::format_age_decrypted(&in_s, &out_s, bytes, i18n_cli::cli_lang())
            );
            ExitCode::from(EXIT_OK)
        }
        Err(err) => report_crypto_error(&err),
    }
}

const MAX_RECIPIENT_FILE_BYTES: u64 = 1024 * 1024;
const MAX_AGE_IDENTITY_FILE_BYTES: u64 = 256 * 1024;

fn open_regular_read_no_follow(path: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Win32 `FILE_FLAG_OPEN_REPARSE_POINT`: prevents `CreateFileW` from silently traversing
        // a TOCTOU-swapped leaf symlink/reparse point (`KB-09-R6-02`).
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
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

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    validate_path_ancestors_no_symlinks(path)?;
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_or_symlink(&meta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !meta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }
    let file = open_regular_read_no_follow(path)?;
    let fmeta = file.metadata()?;
    if is_reparse_or_symlink(&fmeta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !fmeta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }
    if fmeta.len() > max_bytes {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: fmeta.len(),
            limit_bytes: max_bytes,
        });
    }
    let cap = usize::try_from(fmeta.len().min(max_bytes)).map_err(|_| CryptoError::SizeOverflow)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        buf.zeroize();
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: buf.len() as u64,
            limit_bytes: max_bytes,
        });
    }
    Ok(buf)
}

fn load_pq_recipient(spec: &str) -> Result<PublicKeyCard, CryptoError> {
    let trimmed = spec.trim();
    if trimmed.starts_with("SOSPK1:") {
        return PublicKeyCard::decode_sspk1_ascii(trimmed);
    }
    let raw = read_regular_file_bounded(Path::new(trimmed), MAX_RECIPIENT_FILE_BYTES)?;
    PublicKeyCard::decode_sspk1_auto(&raw)
}

fn load_age_recipients(spec: &str) -> Result<Vec<AgeX25519Recipient>, CryptoError> {
    let trimmed = spec.trim();
    if trimmed.starts_with("age1") {
        return Ok(vec![AgeX25519Recipient::parse(trimmed)?]);
    }
    let raw = read_regular_file_bounded(Path::new(trimmed), MAX_RECIPIENT_FILE_BYTES)?;
    let text = std::str::from_utf8(&raw).map_err(|_| CryptoError::InvalidFormat {
        format: "age",
        reason: String::from("recipient file is not valid UTF-8"),
    })?;
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        out.push(AgeX25519Recipient::parse(l)?);
    }
    if out.is_empty() {
        return Err(CryptoError::InvalidFormat {
            format: "age",
            reason: String::from("recipient file contains no age1... keys"),
        });
    }
    Ok(out)
}

pub fn load_age_identity_file(path: &Path) -> Result<Vec<AgeX25519Identity>, CryptoError> {
    let raw = read_regular_file_bounded(path, MAX_AGE_IDENTITY_FILE_BYTES)?;
    let text = std::str::from_utf8(&raw).map_err(|_| CryptoError::InvalidFormat {
        format: "age",
        reason: String::from("identity file is not valid UTF-8"),
    })?;
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        out.push(AgeX25519Identity::parse(l)?);
    }
    if out.is_empty() {
        return Err(CryptoError::NoMatchingKey);
    }
    Ok(out)
}

fn write_atomic_bytes(
    dest: &Path,
    data: &[u8],
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(CryptoError::Cancelled);
    }
    validate_atomic_output_target(dest, overwrite)?;
    let mut temp = AtomicTempFile::create_for_destination(dest)?;
    temp.file_mut()?.write_all(data)?;
    temp.file_mut()?.flush()?;
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(CryptoError::Cancelled);
    }
    temp.commit(dest, overwrite)?;
    Ok(())
}
