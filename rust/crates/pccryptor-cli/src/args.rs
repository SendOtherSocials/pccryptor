use std::path::PathBuf;

use pccryptor_core::{
    FileFormat, Lang, PqSuite, SymlinkPolicy, DEFAULT_AGE_SCRYPT_WORK_FACTOR,
    DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR, MIN_AGE_SCRYPT_WORK_FACTOR,
};

use crate::i18n_cli;

/// Source from which `pccryptor-cli` acquires a password into `LockedBytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    /// Interactive hidden console prompt (echo disabled via Win32 `SetConsoleMode`).
    InteractivePrompt,
    /// Read a single password line from standard input.
    Stdin,
    /// Read a password from a regular file on disk.
    File(PathBuf),
    /// Read a password from the named environment variable.
    EnvVar(String),
}

/// Container format selected for `pccryptor-cli encrypt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliEncryptFormat {
    Tfs2,
    Tfs1,
    SosTfs1,
}

impl CliEncryptFormat {
    /// Maps `Tfs2`/`Tfs1` to core [`FileFormat`], returning `None` for opt-in `SosTfs1`.
    #[must_use]
    pub const fn to_core_format(self) -> Option<FileFormat> {
        match self {
            Self::Tfs2 => Some(FileFormat::Tfs2),
            Self::Tfs1 => Some(FileFormat::Tfs1),
            Self::SosTfs1 => None,
        }
    }
}

/// Opt-in post-verification original source retention policy (`DEC-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceRetention {
    #[default]
    Keep,
    ShredAfterVerify,
}

impl SourceRetention {
    /// Returns `true` when `--shred-source` was explicitly requested.
    #[must_use]
    pub const fn should_shred(self) -> bool {
        matches!(self, Self::ShredAfterVerify)
    }
}

/// Explicit opt-in flags for unauthenticated/weak legacy formats (`CRT-03`, `CRT-14`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LegacyCompatFlags {
    pub allow_legacy_tfs1: bool,
    pub allow_weak_zipcrypto: bool,
}

/// Shared execution flags for `encrypt` and `decrypt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferArgs {
    pub input: PathBuf,
    pub output: PathBuf,
    pub format: CliEncryptFormat,
    pub overwrite: bool,
    pub shred_source: SourceRetention,
    pub symlink_policy: SymlinkPolicy,
    pub threads: Option<usize>,
    pub password_source: PasswordSource,
    pub confirm_password: bool,
    pub legacy_tfs1_policy: pccryptor_core::LegacyTfs1Policy,
    pub quiet: bool,
}

/// Arguments for the `verify` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyArgs {
    pub input: PathBuf,
    pub symlink_policy: SymlinkPolicy,
    pub threads: Option<usize>,
    pub password_source: PasswordSource,
    pub vault_path: Option<PathBuf>,
    pub identity_files: Vec<PathBuf>,
    pub verify_archives: bool,
    pub require_mac: bool,
    pub legacy: LegacyCompatFlags,
    pub quiet: bool,
}

/// Arguments for the `list-archive` subcommand (`BLK-07C`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListArchiveArgs {
    pub input: PathBuf,
    pub password_source: PasswordSource,
    pub archive_password_source: Option<PasswordSource>,
    pub vault_path: Option<PathBuf>,
    pub identity_files: Vec<PathBuf>,
    pub search: Option<String>,
    pub filter: pccryptor_core::FileTypeFilter,
    pub legacy: LegacyCompatFlags,
    pub quiet: bool,
}

/// Arguments for the `extract-entry` subcommand (`BLK-07C`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractEntryArgs {
    pub input: PathBuf,
    pub entry_path: String,
    pub output: PathBuf,
    pub overwrite: bool,
    pub password_source: PasswordSource,
    pub archive_password_source: Option<PasswordSource>,
    pub vault_path: Option<PathBuf>,
    pub identity_files: Vec<PathBuf>,
    pub legacy: LegacyCompatFlags,
    pub quiet: bool,
}

/// Compression mode for `pack-zip`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipPackCompression {
    Deflate,
    Store,
}

/// Arguments for the `pack-zip` subcommand (`BLK-07C`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackZipArgs {
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
    pub compression: ZipPackCompression,
    pub overwrite: bool,
    pub shred_source: SourceRetention,
    pub password_source: PasswordSource,
    pub confirm_password: bool,
    pub quiet: bool,
}

/// Arguments for `pq keygen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqKeygenArgs {
    pub suite: PqSuite,
    pub alias: String,
    pub vault_path: PathBuf,
    pub export_sspk: Option<PathBuf>,
    pub overwrite: bool,
    pub password_source: PasswordSource,
    pub confirm_password: bool,
}

/// Arguments for `pq encrypt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqEncryptArgs {
    pub input: PathBuf,
    pub output: PathBuf,
    pub recipients: Vec<String>,
    pub include_hint: bool,
    pub overwrite: bool,
    pub shred_source: SourceRetention,
}

/// Arguments for `pq decrypt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqDecryptArgs {
    pub input: PathBuf,
    pub output: PathBuf,
    pub vault_path: PathBuf,
    pub overwrite: bool,
    pub password_source: PasswordSource,
}

/// Arguments for `pq backup-import`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqBackupImportArgs {
    pub vault_path: PathBuf,
    pub password_source: PasswordSource,
}

/// Arguments for `pq backup-export`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqBackupExportArgs {
    pub src_vault: PathBuf,
    pub dst_vault: PathBuf,
    pub overwrite: bool,
    pub src_password_source: PasswordSource,
    pub dst_password_source: Option<PasswordSource>,
}

/// Post-quantum `SendOtherSocials` `.ssp` / `.ssbk` subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqCommand {
    Keygen(PqKeygenArgs),
    Inspect { input: PathBuf },
    Encrypt(PqEncryptArgs),
    Decrypt(PqDecryptArgs),
    BackupImport(PqBackupImportArgs),
    BackupExport(PqBackupExportArgs),
}

/// Target mode for `age encrypt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgeEncryptMode {
    X25519(Vec<String>),
    Passphrase {
        work_factor: u32,
        confirm_password: bool,
    },
}

/// Arguments for `age encrypt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeEncryptArgs {
    pub input: PathBuf,
    pub output: PathBuf,
    pub mode: AgeEncryptMode,
    pub armor: bool,
    pub overwrite: bool,
    pub shred_source: SourceRetention,
    pub password_source: PasswordSource,
}

/// Arguments for `age decrypt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeDecryptArgs {
    pub input: PathBuf,
    pub output: PathBuf,
    pub identity_files: Vec<PathBuf>,
    pub max_work_factor: u32,
    pub overwrite: bool,
    pub password_source: PasswordSource,
}

/// External standard `age-encryption.org/v1` subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgeCommand {
    Keygen {
        output: Option<PathBuf>,
        overwrite: bool,
    },
    Inspect {
        input: PathBuf,
    },
    Encrypt(AgeEncryptArgs),
    Decrypt(AgeDecryptArgs),
}

/// Parsed top-level CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Encrypt(TransferArgs),
    Decrypt(TransferArgs),
    Verify(VerifyArgs),
    Info { input: PathBuf },
    ListArchive(ListArchiveArgs),
    ExtractEntry(ExtractEntryArgs),
    PackZip(PackZipArgs),
    Pq(PqCommand),
    Age(AgeCommand),
    Help,
    Version,
}

/// CLI usage / argument validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgError(pub String);

impl std::fmt::Display for ArgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Renders full CLI usage text in the active CLI language.
#[must_use]
pub fn usage_text() -> &'static str {
    i18n_cli::usage_text_for_lang(i18n_cli::cli_lang())
}

const VALUE_TAKING_OPTIONS: &[&str] = &[
    "--format",
    "--threads",
    "--password-file",
    "--password-env",
    "--archive-password-file",
    "--archive-password-env",
    "--vault",
    "--identity",
    "-i",
    "--search",
    "--filter",
    "--suite",
    "--alias",
    "--export-sspk",
    "--recipient",
    "-r",
    "--new-password-file",
    "--new-password-env",
    "--out",
    "-o",
    "--work-factor",
    "--max-work-factor",
];

fn extract_lang_and_filter_args<I>(
    args: I,
    default_lang: Lang,
) -> Result<(Lang, Vec<String>), (Lang, ArgError)>
where
    I: IntoIterator<Item = String>,
{
    let mut active_lang = default_lang;
    let mut filtered = Vec::new();
    let mut iter = args.into_iter();
    let mut expect_option_value = false;

    while let Some(arg) = iter.next() {
        if expect_option_value {
            expect_option_value = false;
            filtered.push(arg);
            continue;
        }
        if arg == "--lang" {
            let Some(val) = iter.next() else {
                return Err((
                    active_lang,
                    ArgError(i18n_cli::err_missing_option_value("--lang", active_lang)),
                ));
            };
            if let Some(err) = check_forbidden_password_arg_lang(&val, active_lang) {
                return Err((active_lang, err));
            }
            let Some(parsed) = Lang::parse(&val) else {
                return Err((
                    active_lang,
                    ArgError(i18n_cli::err_invalid_lang(active_lang).to_owned()),
                ));
            };
            active_lang = parsed;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--lang=") {
            if let Some(err) = check_forbidden_password_arg_lang(val, active_lang) {
                return Err((active_lang, err));
            }
            let Some(parsed) = Lang::parse(val) else {
                return Err((
                    active_lang,
                    ArgError(i18n_cli::err_invalid_lang(active_lang).to_owned()),
                ));
            };
            active_lang = parsed;
            continue;
        }
        if VALUE_TAKING_OPTIONS.contains(&arg.as_str()) {
            expect_option_value = true;
        }
        filtered.push(arg);
    }

    Ok((active_lang, filtered))
}

/// Parses command-line arguments (excluding argv[0]), resolving global `--lang <CODE>` /
/// `--lang=<CODE>` before or after any subcommand while preserving zero secret echo.
///
/// # Errors
/// Returns `(resolved_lang, ArgError)` for invalid `--lang`, unknown flags, missing arguments,
/// conflicting password sources, or forbidden `--password` / `-p` argv usage.
pub fn parse_args_for_cli<I>(
    args: I,
    default_lang: Lang,
) -> Result<(Lang, Command), (Lang, ArgError)>
where
    I: IntoIterator<Item = String>,
{
    let (lang, filtered) = extract_lang_and_filter_args(args, default_lang)?;
    let cmd = parse_filtered_args(filtered, lang).map_err(|err| (lang, err))?;
    Ok((lang, cmd))
}

/// Parses command-line arguments (excluding argv[0]) using English default language.
///
/// # Errors
/// Returns [`ArgError`] for invalid `--lang`, unknown flags, missing arguments, conflicting
/// password sources, or forbidden `--password` / `-p` argv usage.
#[cfg(test)]
pub fn parse_args<I>(args: I) -> Result<Command, ArgError>
where
    I: IntoIterator<Item = String>,
{
    parse_args_for_cli(args, Lang::En)
        .map(|(_, cmd)| cmd)
        .map_err(|(_, err)| err)
}

fn parse_filtered_args(args: Vec<String>, lang: Lang) -> Result<Command, ArgError> {
    let mut iter = args.into_iter();
    let Some(cmd) = iter.next() else {
        return Ok(Command::Help);
    };

    if let Some(err) = check_forbidden_password_arg_lang(&cmd, lang) {
        return Err(err);
    }

    match cmd.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "encrypt" => parse_transfer(true, iter, lang),
        "decrypt" => parse_transfer(false, iter, lang),
        "verify" => parse_verify(iter, lang),
        "info" => parse_info(iter, lang),
        "list-archive" => parse_list_archive(iter, lang),
        "extract-entry" => parse_extract_entry(iter, lang),
        "pack-zip" => parse_pack_zip(iter, lang),
        "pq" => parse_pq(iter, lang),
        "age" => parse_age(iter, lang),
        flag if flag.starts_with('-') => Err(unknown_option_error_lang(flag, None, lang)),
        _ => Err(ArgError(i18n_cli::err_unknown_subcommand(lang).to_owned())),
    }
}

fn parse_transfer<I>(is_encrypt: bool, mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut format = CliEncryptFormat::Tfs2;
    let mut overwrite = false;
    let mut shred_source = SourceRetention::Keep;
    let mut symlink_policy = SymlinkPolicy::Reject;
    let mut threads: Option<usize> = None;
    let mut password_source: Option<PasswordSource> = None;
    let mut confirm_password = is_encrypt;
    let mut allow_legacy_tfs1 = false;
    let mut quiet = false;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--format" => {
                if !is_encrypt {
                    return Err(ArgError(
                        i18n_cli::err_arg_format_encrypt_only(lang).to_owned(),
                    ));
                }
                let val = next_value(&mut iter, "--format", lang)?;
                format = parse_format(&val, lang)?;
            }
            "--overwrite" => overwrite = true,
            "--shred-source" => {
                if !is_encrypt {
                    return Err(ArgError(i18n_cli::err_arg_shred_source_encrypt_only(
                        "encrypt", "decrypt", lang,
                    )));
                }
                shred_source = SourceRetention::ShredAfterVerify;
            }
            "--allow-legacy-tfs1" => {
                if is_encrypt {
                    return Err(ArgError(
                        i18n_cli::err_arg_allow_legacy_tfs1_decrypt_only(lang).to_owned(),
                    ));
                }
                allow_legacy_tfs1 = true;
            }
            "--skip-symlinks" => symlink_policy = SymlinkPolicy::Skip,
            "--threads" => {
                let val = next_value(&mut iter, "--threads", lang)?;
                threads = Some(parse_threads(&val, lang)?);
            }
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            "--no-confirm" => confirm_password = false,
            "-q" | "--quiet" => quiet = true,
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }

    let (input, output) = take_two_paths(positionals, lang)?;
    let transfer = TransferArgs {
        input,
        output,
        format,
        overwrite,
        shred_source,
        symlink_policy,
        threads,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
        confirm_password,
        legacy_tfs1_policy: pccryptor_core::LegacyTfs1Policy::from_bool(allow_legacy_tfs1),
        quiet,
    };
    if is_encrypt {
        Ok(Command::Encrypt(transfer))
    } else {
        Ok(Command::Decrypt(transfer))
    }
}

fn parse_verify<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut symlink_policy = SymlinkPolicy::Reject;
    let mut threads: Option<usize> = None;
    let mut password_source: Option<PasswordSource> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut identity_files: Vec<PathBuf> = Vec::new();
    let mut verify_archives = false;
    let mut require_mac = false;
    let mut allow_legacy_tfs1 = false;
    let mut allow_weak_zipcrypto = false;
    let mut quiet = false;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--skip-symlinks" => symlink_policy = SymlinkPolicy::Skip,
            "--threads" => {
                let val = next_value(&mut iter, "--threads", lang)?;
                threads = Some(parse_threads(&val, lang)?);
            }
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            "--vault" => {
                vault_path = Some(PathBuf::from(next_value(&mut iter, "--vault", lang)?));
            }
            "--identity" | "-i" => {
                identity_files.push(PathBuf::from(next_value(&mut iter, "--identity", lang)?));
            }
            "--archives" => verify_archives = true,
            "--require-mac" => require_mac = true,
            "--allow-legacy-tfs1" => allow_legacy_tfs1 = true,
            "--allow-weak-zipcrypto" => allow_weak_zipcrypto = true,
            "-q" | "--quiet" => quiet = true,
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }

    let input = take_one_path(positionals, lang)?;
    Ok(Command::Verify(VerifyArgs {
        input,
        symlink_policy,
        threads,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
        vault_path,
        identity_files,
        verify_archives,
        require_mac,
        legacy: LegacyCompatFlags {
            allow_legacy_tfs1,
            allow_weak_zipcrypto,
        },
        quiet,
    }))
}

fn parse_list_archive<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut password_source: Option<PasswordSource> = None;
    let mut archive_password_source: Option<PasswordSource> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut identity_files: Vec<PathBuf> = Vec::new();
    let mut search: Option<String> = None;
    let mut filter = pccryptor_core::FileTypeFilter::All;
    let mut allow_legacy_tfs1 = false;
    let mut allow_weak_zipcrypto = false;
    let mut quiet = false;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            "--archive-password-file" => {
                let val = next_value(&mut iter, "--archive-password-file", lang)?;
                set_password_source(
                    &mut archive_password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--archive-password-env" => {
                let val = next_non_empty(&mut iter, "--archive-password-env", lang)?;
                set_password_source(
                    &mut archive_password_source,
                    PasswordSource::EnvVar(val),
                    lang,
                )?;
            }
            "--vault" => {
                vault_path = Some(PathBuf::from(next_value(&mut iter, "--vault", lang)?));
            }
            "--identity" | "-i" => {
                identity_files.push(PathBuf::from(next_value(&mut iter, "--identity", lang)?));
            }
            "--search" => {
                search = Some(next_value(&mut iter, "--search", lang)?);
            }
            "--filter" => {
                let val = next_value(&mut iter, "--filter", lang)?;
                filter = parse_type_filter(&val, lang)?;
            }
            "--allow-legacy-tfs1" => allow_legacy_tfs1 = true,
            "--allow-weak-zipcrypto" => allow_weak_zipcrypto = true,
            "-q" | "--quiet" => quiet = true,
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, Some("list-archive"), lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }

    let input = take_one_path(positionals, lang)?;
    Ok(Command::ListArchive(ListArchiveArgs {
        input,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
        archive_password_source,
        vault_path,
        identity_files,
        search,
        filter,
        legacy: LegacyCompatFlags {
            allow_legacy_tfs1,
            allow_weak_zipcrypto,
        },
        quiet,
    }))
}

fn parse_extract_entry<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<String> = Vec::new();
    let mut overwrite = false;
    let mut password_source: Option<PasswordSource> = None;
    let mut archive_password_source: Option<PasswordSource> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut identity_files: Vec<PathBuf> = Vec::new();
    let mut allow_legacy_tfs1 = false;
    let mut allow_weak_zipcrypto = false;
    let mut quiet = false;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--overwrite" => overwrite = true,
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            "--archive-password-file" => {
                let val = next_value(&mut iter, "--archive-password-file", lang)?;
                set_password_source(
                    &mut archive_password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--archive-password-env" => {
                let val = next_non_empty(&mut iter, "--archive-password-env", lang)?;
                set_password_source(
                    &mut archive_password_source,
                    PasswordSource::EnvVar(val),
                    lang,
                )?;
            }
            "--vault" => {
                vault_path = Some(PathBuf::from(next_value(&mut iter, "--vault", lang)?));
            }
            "--identity" | "-i" => {
                identity_files.push(PathBuf::from(next_value(&mut iter, "--identity", lang)?));
            }
            "--allow-legacy-tfs1" => allow_legacy_tfs1 = true,
            "--allow-weak-zipcrypto" => allow_weak_zipcrypto = true,
            "-q" | "--quiet" => quiet = true,
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, Some("extract-entry"), lang));
            }
            pos => positionals.push(pos.to_owned()),
        }
    }

    let mut pos_iter = positionals.into_iter();
    let Some(input) = pos_iter.next() else {
        return Err(ArgError(
            i18n_cli::err_arg_extract_entry_needs_all(lang).to_owned(),
        ));
    };
    let Some(entry_path) = pos_iter.next() else {
        return Err(ArgError(
            i18n_cli::err_arg_extract_entry_needs_entry_and_output(lang).to_owned(),
        ));
    };
    let Some(output) = pos_iter.next() else {
        return Err(ArgError(
            i18n_cli::err_arg_extract_entry_needs_output(lang).to_owned(),
        ));
    };
    if pos_iter.next().is_some() {
        return Err(ArgError(
            i18n_cli::err_arg_extra_positional(lang).to_owned(),
        ));
    }
    Ok(Command::ExtractEntry(ExtractEntryArgs {
        input: PathBuf::from(input),
        entry_path,
        output: PathBuf::from(output),
        overwrite,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
        archive_password_source,
        vault_path,
        identity_files,
        legacy: LegacyCompatFlags {
            allow_legacy_tfs1,
            allow_weak_zipcrypto,
        },
        quiet,
    }))
}

fn parse_pack_zip<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut compression = ZipPackCompression::Deflate;
    let mut overwrite = false;
    let mut shred_source = SourceRetention::Keep;
    let mut password_source: Option<PasswordSource> = None;
    let mut confirm_password = true;
    let mut quiet = false;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--store" => compression = ZipPackCompression::Store,
            "--overwrite" => overwrite = true,
            "--shred-source" => shred_source = SourceRetention::ShredAfterVerify,
            "--no-confirm" => confirm_password = false,
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            "-q" | "--quiet" => quiet = true,
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, Some("pack-zip"), lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }

    if positionals.len() < 2 {
        return Err(ArgError(
            i18n_cli::err_arg_pack_zip_needs_input_and_output(lang).to_owned(),
        ));
    }
    let Some(output) = positionals.pop() else {
        return Err(ArgError(
            i18n_cli::err_arg_pack_zip_needs_output(lang).to_owned(),
        ));
    };
    Ok(Command::PackZip(PackZipArgs {
        inputs: positionals,
        output,
        compression,
        overwrite,
        shred_source,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
        confirm_password,
        quiet,
    }))
}

fn parse_type_filter(val: &str, lang: Lang) -> Result<pccryptor_core::FileTypeFilter, ArgError> {
    if let Some(err) = check_forbidden_password_arg_lang(val, lang) {
        return Err(err);
    }
    match val.to_ascii_lowercase().as_str() {
        "all" => Ok(pccryptor_core::FileTypeFilter::All),
        "text" | "txt" => Ok(pccryptor_core::FileTypeFilter::Text),
        "photos" | "photo" | "images" | "img" => Ok(pccryptor_core::FileTypeFilter::Photos),
        "docs" | "documents" | "doc" => Ok(pccryptor_core::FileTypeFilter::Documents),
        "media" | "video" | "audio" => Ok(pccryptor_core::FileTypeFilter::Media),
        "archives" | "archive" => Ok(pccryptor_core::FileTypeFilter::Archives),
        _ => Err(ArgError(
            i18n_cli::err_arg_unsupported_filter(lang).to_owned(),
        )),
    }
}

fn parse_info<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    for arg in &mut iter {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    let input = take_one_path(positionals, lang)?;
    Ok(Command::Info { input })
}

fn parse_pq<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let Some(action) = iter.next() else {
        return Ok(Command::Help);
    };
    if let Some(err) = check_forbidden_password_arg_lang(&action, lang) {
        return Err(err);
    }
    match action.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "keygen" => parse_pq_keygen(iter, lang),
        "inspect" => parse_pq_inspect(iter, lang),
        "encrypt" => parse_pq_encrypt(iter, lang),
        "decrypt" => parse_pq_decrypt(iter, lang),
        "backup-import" => parse_pq_backup_import(iter, lang),
        "backup-export" => parse_pq_backup_export(iter, lang),
        flag if flag.starts_with('-') => Err(unknown_option_error_lang(flag, Some("pq"), lang)),
        _ => Err(ArgError(
            i18n_cli::err_arg_unknown_pq_action(lang).to_owned(),
        )),
    }
}

fn parse_pq_keygen<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut suite = PqSuite::PqA;
    let mut alias = String::from("PC Primary");
    let mut vault_path: Option<PathBuf> = None;
    let mut export_sspk: Option<PathBuf> = None;
    let mut overwrite = false;
    let mut password_source: Option<PasswordSource> = None;
    let mut confirm_password = true;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--suite" => {
                let val = next_value(&mut iter, "--suite", lang)?;
                suite = parse_pq_suite(&val, lang)?;
            }
            "--alias" => alias = next_non_empty(&mut iter, "--alias", lang)?,
            "--vault" => vault_path = Some(PathBuf::from(next_value(&mut iter, "--vault", lang)?)),
            "--export-sspk" => {
                export_sspk = Some(PathBuf::from(next_value(&mut iter, "--export-sspk", lang)?));
            }
            "--overwrite" => overwrite = true,
            "--no-confirm" => confirm_password = false,
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            flag => return Err(unknown_option_error_lang(flag, Some("pq keygen"), lang)),
        }
    }

    let Some(vault_path) = vault_path else {
        return Err(ArgError(
            i18n_cli::err_arg_pq_keygen_needs_vault(lang).to_owned(),
        ));
    };
    Ok(Command::Pq(PqCommand::Keygen(PqKeygenArgs {
        suite,
        alias,
        vault_path,
        export_sspk,
        overwrite,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
        confirm_password,
    })))
}

fn parse_pq_inspect<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    for arg in &mut iter {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    Ok(Command::Pq(PqCommand::Inspect {
        input: take_one_path(positionals, lang)?,
    }))
}

fn parse_pq_encrypt<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut recipients: Vec<String> = Vec::new();
    let mut include_hint = true;
    let mut overwrite = false;
    let mut shred_source = SourceRetention::Keep;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--recipient" | "-r" => recipients.push(next_value(&mut iter, "--recipient", lang)?),
            "--no-hint" => include_hint = false,
            "--overwrite" => overwrite = true,
            "--shred-source" => shred_source = SourceRetention::ShredAfterVerify,
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    if recipients.is_empty() {
        return Err(ArgError(
            i18n_cli::err_arg_pq_encrypt_needs_recipient(lang).to_owned(),
        ));
    }
    let (input, output) = take_two_paths(positionals, lang)?;
    Ok(Command::Pq(PqCommand::Encrypt(PqEncryptArgs {
        input,
        output,
        recipients,
        include_hint,
        overwrite,
        shred_source,
    })))
}

fn parse_pq_decrypt<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut vault_path: Option<PathBuf> = None;
    let mut overwrite = false;
    let mut password_source: Option<PasswordSource> = None;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--vault" => vault_path = Some(PathBuf::from(next_value(&mut iter, "--vault", lang)?)),
            "--overwrite" => overwrite = true,
            "--shred-source" => {
                return Err(ArgError(i18n_cli::err_arg_shred_source_encrypt_only(
                    "pq encrypt",
                    "pq decrypt",
                    lang,
                )));
            }
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    let Some(vault_path) = vault_path else {
        return Err(ArgError(
            i18n_cli::err_arg_pq_decrypt_needs_vault(lang).to_owned(),
        ));
    };
    let (input, output) = take_two_paths(positionals, lang)?;
    Ok(Command::Pq(PqCommand::Decrypt(PqDecryptArgs {
        input,
        output,
        vault_path,
        overwrite,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
    })))
}

fn parse_pq_backup_import<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut password_source: Option<PasswordSource> = None;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    let vault_path = take_one_path(positionals, lang)?;
    Ok(Command::Pq(PqCommand::BackupImport(PqBackupImportArgs {
        vault_path,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
    })))
}

fn parse_pq_backup_export<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut overwrite = false;
    let mut src_pw: Option<PasswordSource> = None;
    let mut dst_pw: Option<PasswordSource> = None;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--overwrite" => overwrite = true,
            "--password-stdin" => set_password_source(&mut src_pw, PasswordSource::Stdin, lang)?,
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(&mut src_pw, PasswordSource::File(PathBuf::from(val)), lang)?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut src_pw, PasswordSource::EnvVar(val), lang)?;
            }
            "--new-password-file" => {
                let val = next_value(&mut iter, "--new-password-file", lang)?;
                set_password_source(&mut dst_pw, PasswordSource::File(PathBuf::from(val)), lang)?;
            }
            "--new-password-env" => {
                let val = next_non_empty(&mut iter, "--new-password-env", lang)?;
                set_password_source(&mut dst_pw, PasswordSource::EnvVar(val), lang)?;
            }
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    let (src_vault, dst_vault) = take_two_paths(positionals, lang)?;
    Ok(Command::Pq(PqCommand::BackupExport(PqBackupExportArgs {
        src_vault,
        dst_vault,
        overwrite,
        src_password_source: src_pw.unwrap_or(PasswordSource::InteractivePrompt),
        dst_password_source: dst_pw,
    })))
}

fn parse_age<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let Some(action) = iter.next() else {
        return Ok(Command::Help);
    };
    if let Some(err) = check_forbidden_password_arg_lang(&action, lang) {
        return Err(err);
    }
    match action.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "keygen" => parse_age_keygen(iter, lang),
        "inspect" => parse_age_inspect(iter, lang),
        "encrypt" => parse_age_encrypt(iter, lang),
        "decrypt" => parse_age_decrypt(iter, lang),
        flag if flag.starts_with('-') => Err(unknown_option_error_lang(flag, Some("age"), lang)),
        _ => Err(ArgError(
            i18n_cli::err_arg_unknown_age_action(lang).to_owned(),
        )),
    }
}

fn parse_age_keygen<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut output: Option<PathBuf> = None;
    let mut overwrite = false;
    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--out" | "-o" => output = Some(PathBuf::from(next_value(&mut iter, "--out", lang)?)),
            "--overwrite" => overwrite = true,
            flag => return Err(unknown_option_error_lang(flag, Some("age keygen"), lang)),
        }
    }
    Ok(Command::Age(AgeCommand::Keygen { output, overwrite }))
}

fn parse_age_inspect<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    for arg in &mut iter {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    Ok(Command::Age(AgeCommand::Inspect {
        input: take_one_path(positionals, lang)?,
    }))
}

fn parse_age_encrypt<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut recipients: Vec<String> = Vec::new();
    let mut passphrase_mode = false;
    let mut work_factor = DEFAULT_AGE_SCRYPT_WORK_FACTOR;
    let mut armor = false;
    let mut overwrite = false;
    let mut shred_source = SourceRetention::Keep;
    let mut password_source: Option<PasswordSource> = None;
    let mut confirm_password = true;

    while let Some(arg) = iter.next() {
        // CRT-32: Preserve `age encrypt --passphrase` boolean mode switch while rejecting bare
        // `--passphrase` everywhere else via `check_forbidden_password_arg`.
        if arg == "--passphrase" {
            passphrase_mode = true;
            continue;
        }
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--recipient" | "-r" => recipients.push(next_value(&mut iter, "--recipient", lang)?),
            "--work-factor" => {
                let val = next_value(&mut iter, "--work-factor", lang)?;
                work_factor = parse_encrypt_work_factor(&val, lang)?;
            }
            "--armor" | "-a" => armor = true,
            "--overwrite" => overwrite = true,
            "--shred-source" => shred_source = SourceRetention::ShredAfterVerify,
            "--no-confirm" => confirm_password = false,
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            flag if flag.starts_with('-') => {
                if passphrase_mode {
                    return Err(ArgError(
                        i18n_cli::err_forbidden_password_arg(lang).to_owned(),
                    ));
                }
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    if passphrase_mode && !recipients.is_empty() {
        return Err(ArgError(
            i18n_cli::err_arg_age_encrypt_conflict(lang).to_owned(),
        ));
    }
    if !passphrase_mode && recipients.is_empty() {
        return Err(ArgError(
            i18n_cli::err_arg_age_encrypt_needs_target(lang).to_owned(),
        ));
    }
    // CRT6-L04: Never echo a 3rd positional secret passed alongside `--passphrase`.
    if passphrase_mode && positionals.len() > 2 {
        return Err(ArgError(
            i18n_cli::err_forbidden_password_arg(lang).to_owned(),
        ));
    }
    let (input, output) = take_two_paths(positionals, lang)?;
    let mode = if passphrase_mode {
        AgeEncryptMode::Passphrase {
            work_factor,
            confirm_password,
        }
    } else {
        AgeEncryptMode::X25519(recipients)
    };
    Ok(Command::Age(AgeCommand::Encrypt(AgeEncryptArgs {
        input,
        output,
        mode,
        armor,
        overwrite,
        shred_source,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
    })))
}

fn parse_age_decrypt<I>(mut iter: I, lang: Lang) -> Result<Command, ArgError>
where
    I: Iterator<Item = String>,
{
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut identity_files: Vec<PathBuf> = Vec::new();
    let mut max_work_factor = DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR;
    let mut overwrite = false;
    let mut password_source: Option<PasswordSource> = None;

    while let Some(arg) = iter.next() {
        if let Some(err) = check_forbidden_password_arg_lang(&arg, lang) {
            return Err(err);
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--identity" | "-i" => {
                identity_files.push(PathBuf::from(next_value(&mut iter, "--identity", lang)?));
            }
            "--max-work-factor" => {
                let val = next_value(&mut iter, "--max-work-factor", lang)?;
                max_work_factor = parse_work_factor(&val, lang)?;
            }
            "--overwrite" => overwrite = true,
            "--shred-source" => {
                return Err(ArgError(i18n_cli::err_arg_shred_source_encrypt_only(
                    "age encrypt",
                    "age decrypt",
                    lang,
                )));
            }
            "--password-stdin" => {
                set_password_source(&mut password_source, PasswordSource::Stdin, lang)?;
            }
            "--password-file" => {
                let val = next_value(&mut iter, "--password-file", lang)?;
                set_password_source(
                    &mut password_source,
                    PasswordSource::File(PathBuf::from(val)),
                    lang,
                )?;
            }
            "--password-env" => {
                let val = next_non_empty(&mut iter, "--password-env", lang)?;
                set_password_source(&mut password_source, PasswordSource::EnvVar(val), lang)?;
            }
            flag if flag.starts_with('-') => {
                return Err(unknown_option_error_lang(flag, None, lang));
            }
            pos => positionals.push(PathBuf::from(pos)),
        }
    }
    let (input, output) = take_two_paths(positionals, lang)?;
    Ok(Command::Age(AgeCommand::Decrypt(AgeDecryptArgs {
        input,
        output,
        identity_files,
        max_work_factor,
        overwrite,
        password_source: password_source.unwrap_or(PasswordSource::InteractivePrompt),
    })))
}

fn take_one_path(positionals: Vec<PathBuf>, lang: Lang) -> Result<PathBuf, ArgError> {
    let mut iter = positionals.into_iter();
    let Some(first) = iter.next() else {
        return Err(ArgError(i18n_cli::err_arg_missing_input(lang).to_owned()));
    };
    if iter.next().is_some() {
        return Err(ArgError(
            i18n_cli::err_arg_extra_positional(lang).to_owned(),
        ));
    }
    Ok(first)
}

fn take_two_paths(positionals: Vec<PathBuf>, lang: Lang) -> Result<(PathBuf, PathBuf), ArgError> {
    let mut iter = positionals.into_iter();
    let Some(first) = iter.next() else {
        return Err(ArgError(
            i18n_cli::err_arg_missing_input_and_output(lang).to_owned(),
        ));
    };
    let Some(second) = iter.next() else {
        return Err(ArgError(i18n_cli::err_arg_missing_output(lang).to_owned()));
    };
    if iter.next().is_some() {
        return Err(ArgError(
            i18n_cli::err_arg_extra_positional(lang).to_owned(),
        ));
    }
    Ok((first, second))
}

const ALLOWED_PASSWORD_OPTIONS: &[&str] = &[
    "--password-stdin",
    "--password-file",
    "--password-env",
    "--new-password-file",
    "--new-password-env",
    "--archive-password-file",
    "--archive-password-env",
];

fn matches_long_secret_switch(rest: &str) -> bool {
    const LONG_SECRET_STEMS: &[&str] = &[
        "password",
        "passphrase",
        "new-password",
        "archive-password",
        "pass",
        "pwd",
        "pw",
        "secret",
        "key",
    ];
    LONG_SECRET_STEMS.iter().any(|stem| rest.starts_with(stem))
}

fn matches_windows_slash_secret(rest: &str) -> bool {
    // CRT10-L01: Reject Windows `/p*`, `/pw*`, `/pwd*`, `/pass*`, `/password*`, `/passphrase*`,
    // `/secret*`, and `/key*` switches while keeping `//?/C:/...` verbatim paths untouched.
    rest.starts_with('p') || rest.starts_with("secret") || rest.starts_with("key")
}

fn check_forbidden_password_arg_lang(arg: &str, lang: Lang) -> Option<ArgError> {
    let lower = arg.to_ascii_lowercase();
    if ALLOWED_PASSWORD_OPTIONS.contains(&lower.as_str()) {
        return None;
    }

    let is_attached_short_secret = !lower.starts_with("--")
        && (lower.starts_with("-p") || lower.starts_with("-k") || lower.starts_with("-s"));

    let is_long_secret = lower
        .strip_prefix("--")
        .is_some_and(matches_long_secret_switch);

    let is_windows_slash_secret = lower
        .strip_prefix('/')
        .is_some_and(matches_windows_slash_secret);

    if is_attached_short_secret || is_long_secret || is_windows_slash_secret {
        return Some(ArgError(
            i18n_cli::err_forbidden_password_arg(lang).to_owned(),
        ));
    }
    None
}

fn unknown_option_error_lang(flag: &str, context: Option<&str>, lang: Lang) -> ArgError {
    if !flag.starts_with('-') && !flag.starts_with('/') {
        return ArgError(i18n_cli::err_arg_unexpected_positional(context, lang));
    }
    // CRT10-L01: Never interpolate raw user-supplied option tokens into CLI stderr so accidental
    // secret arguments (`--<SECRET>`, `--foo:<SECRET>`, `/x:<SECRET>`) can never be echoed.
    ArgError(i18n_cli::err_unknown_option(context, lang))
}

fn set_password_source(
    slot: &mut Option<PasswordSource>,
    source: PasswordSource,
    lang: Lang,
) -> Result<(), ArgError> {
    if slot.is_some() {
        return Err(ArgError(
            i18n_cli::err_arg_multiple_password_sources(lang).to_owned(),
        ));
    }
    *slot = Some(source);
    Ok(())
}

fn next_value<I>(iter: &mut I, flag: &str, lang: Lang) -> Result<String, ArgError>
where
    I: Iterator<Item = String>,
{
    let val = iter
        .next()
        .ok_or_else(|| ArgError(i18n_cli::err_missing_option_value(flag, lang)))?;
    if let Some(err) = check_forbidden_password_arg_lang(&val, lang) {
        return Err(err);
    }
    Ok(val)
}

fn next_non_empty<I>(iter: &mut I, flag: &str, lang: Lang) -> Result<String, ArgError>
where
    I: Iterator<Item = String>,
{
    let val = next_value(iter, flag, lang)?;
    if val.is_empty() {
        return Err(ArgError(i18n_cli::err_arg_requires_non_empty(flag, lang)));
    }
    Ok(val)
}

fn parse_format(val: &str, lang: Lang) -> Result<CliEncryptFormat, ArgError> {
    if let Some(err) = check_forbidden_password_arg_lang(val, lang) {
        return Err(err);
    }
    match val.to_ascii_lowercase().as_str() {
        "tfs2" => Ok(CliEncryptFormat::Tfs2),
        "tfs1" => Ok(CliEncryptFormat::Tfs1),
        "sos-tfs1" => Ok(CliEncryptFormat::SosTfs1),
        _ => Err(ArgError(
            i18n_cli::err_arg_unsupported_format(lang).to_owned(),
        )),
    }
}

fn parse_pq_suite(val: &str, lang: Lang) -> Result<PqSuite, ArgError> {
    if let Some(err) = check_forbidden_password_arg_lang(val, lang) {
        return Err(err);
    }
    match val.to_ascii_lowercase().as_str() {
        "pqa" | "pq-a" | "mlkem768" | "ml-kem-768" => Ok(PqSuite::PqA),
        "pqb" | "pq-b" | "mlkem1024" | "ml-kem-1024" => Ok(PqSuite::PqB),
        _ => Err(ArgError(
            i18n_cli::err_arg_unsupported_suite(lang).to_owned(),
        )),
    }
}

fn parse_work_factor_u32(
    val: &str,
    lang: Lang,
    invalid_err: fn(Lang) -> &'static str,
) -> Result<u32, ArgError> {
    if let Some(err) = check_forbidden_password_arg_lang(val, lang) {
        return Err(err);
    }
    val.parse::<u32>()
        .map_err(|_| ArgError(invalid_err(lang).to_owned()))
}

fn parse_work_factor(val: &str, lang: Lang) -> Result<u32, ArgError> {
    let wf = parse_work_factor_u32(val, lang, i18n_cli::err_arg_invalid_work_factor)?;
    if !(1..=22).contains(&wf) {
        return Err(ArgError(
            i18n_cli::err_arg_work_factor_range(lang).to_owned(),
        ));
    }
    Ok(wf)
}

fn parse_encrypt_work_factor(val: &str, lang: Lang) -> Result<u32, ArgError> {
    let wf = parse_work_factor_u32(val, lang, i18n_cli::err_arg_invalid_encrypt_work_factor)?;
    if !(MIN_AGE_SCRYPT_WORK_FACTOR..=DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR).contains(&wf) {
        return Err(ArgError(
            i18n_cli::err_arg_encrypt_work_factor_range(lang).to_owned(),
        ));
    }
    Ok(wf)
}

fn parse_threads(val: &str, lang: Lang) -> Result<usize, ArgError> {
    if let Some(err) = check_forbidden_password_arg_lang(val, lang) {
        return Err(err);
    }
    let parsed = val
        .parse::<usize>()
        .map_err(|_| ArgError(i18n_cli::err_arg_invalid_threads(lang).to_owned()))?;
    if parsed == 0 {
        return Err(ArgError(i18n_cli::err_arg_threads_min_one(lang).to_owned()));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext34_uppercase_short_password_flag_rejected_without_echoing_secret() {
        let secret = "SuperSecretCliPw9911";
        let args = vec![
            String::from("encrypt"),
            String::from("in.bin"),
            String::from("out.tfs2"),
            format!("-P{secret}"),
        ];
        let err = parse_args(args).expect_err("-P<secret> must be rejected");
        assert!(
            !err.0.contains(secret),
            "CLI error message must NEVER echo -P secret: {}",
            err.0
        );
        assert!(
            err.0.contains("--password-stdin"),
            "CLI error should guide to safe password input: {}",
            err.0
        );
    }

    #[test]
    fn crt32_bare_passphrase_rejected_outside_age_encrypt_boolean_switch() {
        for sub in ["encrypt", "decrypt", "verify"] {
            let err = parse_args(vec![
                String::from(sub),
                String::from("in.bin"),
                String::from("out.bin"),
                String::from("--passphrase"),
            ])
            .expect_err("bare --passphrase must be rejected");
            assert!(err.0.contains("forbidden"), "{sub}: {}", err.0);
        }
        let age_dec_err = parse_args(vec![
            String::from("age"),
            String::from("decrypt"),
            String::from("in.age"),
            String::from("out.bin"),
            String::from("--passphrase"),
        ])
        .expect_err("bare --passphrase on age decrypt must be rejected");
        assert!(age_dec_err.0.contains("forbidden"));

        // `age encrypt --passphrase` remains valid as a boolean mode switch (no value).
        let ok = parse_args(vec![
            String::from("age"),
            String::from("encrypt"),
            String::from("in.bin"),
            String::from("out.age"),
            String::from("--passphrase"),
            String::from("--password-stdin"),
        ])
        .expect("age encrypt --passphrase boolean switch must remain valid");
        assert!(matches!(ok, Command::Age(AgeCommand::Encrypt(_))));
    }

    #[test]
    fn crt6_l04_age_encrypt_passphrase_extra_positional_never_echoes_secret() {
        let secret = "MySecretPw";
        for args in [
            vec![
                String::from("age"),
                String::from("encrypt"),
                String::from("in.bin"),
                String::from("out.age"),
                String::from("--passphrase"),
                String::from(secret),
            ],
            vec![
                String::from("age"),
                String::from("encrypt"),
                String::from("--passphrase"),
                String::from(secret),
                String::from("in.bin"),
                String::from("out.age"),
            ],
        ] {
            let err = parse_args(args)
                .expect_err("CRT6-L04: extra positional with --passphrase must be rejected");
            assert!(
                !err.0.contains(secret),
                "CRT6-L04: error message leaked 3rd positional secret: {}",
                err.0
            );
            assert!(err.0.contains("forbidden"), "unexpected error: {}", err.0);
        }
    }

    #[test]
    fn crt7_l09_cli_never_echoes_secrets_across_dash_positional_and_forbidden_variants() {
        let secret = "TopSecretToken_778899";
        let cases: Vec<(&str, Vec<String>)> = vec![
            (
                "age encrypt --passphrase -MySecret",
                vec![
                    String::from("age"),
                    String::from("encrypt"),
                    String::from("in.bin"),
                    String::from("out.age"),
                    String::from("--passphrase"),
                    format!("-{secret}"),
                ],
            ),
            (
                "encrypt stray positional secret after --password-stdin",
                vec![
                    String::from("encrypt"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                    String::from("--password-stdin"),
                    String::from(secret),
                ],
            ),
            (
                "info stray positional secret",
                vec![
                    String::from("info"),
                    String::from("in.tfs2"),
                    String::from(secret),
                ],
            ),
            (
                "extract-entry stray positional secret",
                vec![
                    String::from("extract-entry"),
                    String::from("vault.zip.tfs2"),
                    String::from("a.txt"),
                    String::from("out.txt"),
                    String::from(secret),
                ],
            ),
            (
                "pq keygen stray positional secret",
                vec![
                    String::from("pq"),
                    String::from("keygen"),
                    String::from("--vault"),
                    String::from("v.ssbk"),
                    String::from("--password-stdin"),
                    String::from(secret),
                ],
            ),
            (
                "age keygen stray positional secret",
                vec![
                    String::from("age"),
                    String::from("keygen"),
                    String::from(secret),
                ],
            ),
            (
                "pq backup-export --new-password",
                vec![
                    String::from("pq"),
                    String::from("backup-export"),
                    String::from("a.ssbk"),
                    String::from("b.ssbk"),
                    String::from("--new-password"),
                    String::from(secret),
                ],
            ),
            (
                "pq backup-export --new-password=SECRET",
                vec![
                    String::from("pq"),
                    String::from("backup-export"),
                    String::from("a.ssbk"),
                    String::from("b.ssbk"),
                    format!("--new-password={secret}"),
                ],
            ),
            (
                "attached -k<SECRET>",
                vec![
                    String::from("encrypt"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                    format!("-k{secret}"),
                ],
            ),
            (
                "attached -s<SECRET>",
                vec![
                    String::from("encrypt"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                    format!("-s{secret}"),
                ],
            ),
            (
                "unknown single-dash token len > 2",
                vec![
                    String::from("encrypt"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                    format!("-x{secret}"),
                ],
            ),
            ("top-level --pw=SECRET", vec![format!("--pw={secret}")]),
            ("top-level --pwd=SECRET", vec![format!("--pwd={secret}")]),
            (
                "age --pw=SECRET",
                vec![String::from("age"), format!("--pw={secret}")],
            ),
            (
                "pq --pw=SECRET",
                vec![String::from("pq"), format!("--pw={secret}")],
            ),
            (
                "pq --pwd=SECRET",
                vec![String::from("pq"), format!("--pwd={secret}")],
            ),
            (
                "top-level unknown --foo=SECRET",
                vec![format!("--foo={secret}")],
            ),
            (
                "age unknown --foo=SECRET",
                vec![String::from("age"), format!("--foo={secret}")],
            ),
            (
                "pq unknown --foo=SECRET",
                vec![String::from("pq"), format!("--foo={secret}")],
            ),
            (
                "top-level subcommand=SECRET",
                vec![format!("subcmd={secret}")],
            ),
        ];

        for (label, argv) in cases {
            let err = parse_args(argv).expect_err(label);
            assert!(
                !err.0.contains(secret),
                "CRT7-L09/CRT9-L02 ({label}): CLI error message echoed secret: {}",
                err.0
            );
        }
    }

    #[test]
    fn crt10_l01_colon_slash_unseparated_and_value_parser_secret_tokens_never_echo() {
        let secret = "Crt10L01SecretToken9988";
        let secret_lc = secret.to_ascii_lowercase();
        let cases: Vec<(&str, Vec<String>)> = vec![
            ("colon --pw:", vec![format!("--pw:{secret}")]),
            ("colon --PASSWORD:", vec![format!("--PASSWORD:{secret}")]),
            ("colon --pass:", vec![format!("--pass:{secret}")]),
            ("colon --secret:", vec![format!("--secret:{secret}")]),
            ("colon --key:", vec![format!("--key:{secret}")]),
            ("colon unknown --foo:", vec![format!("--foo:{secret}")]),
            ("slash /p:", vec![format!("/p:{secret}")]),
            ("slash /P=", vec![format!("/P={secret}")]),
            ("slash /pw:", vec![format!("/pw:{secret}")]),
            ("slash /password:", vec![format!("/password:{secret}")]),
            ("slash /pass=", vec![format!("/pass={secret}")]),
            ("slash /secret:", vec![format!("/secret:{secret}")]),
            ("slash /key:", vec![format!("/key:{secret}")]),
            ("slash unsep /pSECRET", vec![format!("/p{secret}")]),
            ("slash unknown /foo:", vec![format!("/foo:{secret}")]),
            (
                "unsep --passwordSECRET",
                vec![format!("--password{secret}")],
            ),
            (
                "unsep --PASSWORDSECRET",
                vec![format!("--PASSWORD{secret}")],
            ),
            (
                "unsep --passphraseSECRET",
                vec![format!("--passphrase{secret}")],
            ),
            ("unsep --pwSECRET", vec![format!("--pw{secret}")]),
            ("unsep --secretSECRET", vec![format!("--secret{secret}")]),
            ("unsep --keySECRET", vec![format!("--key{secret}")]),
            (
                "encrypt --format --pw=SECRET",
                vec![
                    String::from("encrypt"),
                    String::from("--format"),
                    format!("--pw={secret}"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                ],
            ),
            (
                "encrypt --format /p:SECRET",
                vec![
                    String::from("encrypt"),
                    String::from("--format"),
                    format!("/p:{secret}"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                ],
            ),
            (
                "encrypt --format --foo:SECRET",
                vec![
                    String::from("encrypt"),
                    String::from("--format"),
                    format!("--foo:{secret}"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                ],
            ),
            (
                "encrypt --threads --pw=SECRET",
                vec![
                    String::from("encrypt"),
                    String::from("--threads"),
                    format!("--pw={secret}"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                ],
            ),
            (
                "encrypt --threads --foo=SECRET",
                vec![
                    String::from("encrypt"),
                    String::from("--threads"),
                    format!("--foo={secret}"),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                ],
            ),
            (
                "list-archive --filter --pw=SECRET",
                vec![
                    String::from("list-archive"),
                    String::from("--filter"),
                    format!("--pw={secret}"),
                    String::from("a.zip.tfs2"),
                ],
            ),
            (
                "list-archive --filter /x:SECRET",
                vec![
                    String::from("list-archive"),
                    String::from("--filter"),
                    format!("/x:{secret}"),
                    String::from("a.zip.tfs2"),
                ],
            ),
            (
                "pq keygen --suite --pw=SECRET",
                vec![
                    String::from("pq"),
                    String::from("keygen"),
                    String::from("--suite"),
                    format!("--pw={secret}"),
                    String::from("--vault"),
                    String::from("v.ssbk"),
                ],
            ),
            (
                "pq keygen --suite --foo:SECRET",
                vec![
                    String::from("pq"),
                    String::from("keygen"),
                    String::from("--suite"),
                    format!("--foo:{secret}"),
                    String::from("--vault"),
                    String::from("v.ssbk"),
                ],
            ),
            (
                "age encrypt --work-factor /p:SECRET",
                vec![
                    String::from("age"),
                    String::from("encrypt"),
                    String::from("--passphrase"),
                    String::from("--work-factor"),
                    format!("/p:{secret}"),
                    String::from("in.bin"),
                    String::from("out.age"),
                ],
            ),
            (
                "age decrypt --max-work-factor --foo=SECRET",
                vec![
                    String::from("age"),
                    String::from("decrypt"),
                    String::from("--max-work-factor"),
                    format!("--foo={secret}"),
                    String::from("in.age"),
                    String::from("out.bin"),
                ],
            ),
            (
                "age encrypt --passphraseSECRET",
                vec![
                    String::from("age"),
                    String::from("encrypt"),
                    format!("--passphrase{secret}"),
                    String::from("in.bin"),
                    String::from("out.age"),
                ],
            ),
            (
                "bare value encrypt --format SECRET",
                vec![
                    String::from("encrypt"),
                    String::from("--format"),
                    String::from(secret),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                ],
            ),
            (
                "bare value encrypt --threads SECRET",
                vec![
                    String::from("encrypt"),
                    String::from("--threads"),
                    String::from(secret),
                    String::from("in.bin"),
                    String::from("out.tfs2"),
                ],
            ),
            (
                "bare value list-archive --filter SECRET",
                vec![
                    String::from("list-archive"),
                    String::from("--filter"),
                    String::from(secret),
                    String::from("a.zip.tfs2"),
                ],
            ),
            (
                "bare value pq keygen --suite SECRET",
                vec![
                    String::from("pq"),
                    String::from("keygen"),
                    String::from("--suite"),
                    String::from(secret),
                    String::from("--vault"),
                    String::from("v.ssbk"),
                ],
            ),
            (
                "bare value age encrypt --work-factor SECRET",
                vec![
                    String::from("age"),
                    String::from("encrypt"),
                    String::from("--passphrase"),
                    String::from("--work-factor"),
                    String::from(secret),
                    String::from("in.bin"),
                    String::from("out.age"),
                ],
            ),
            ("bare unknown subcommand SECRET", vec![String::from(secret)]),
            (
                "bare unknown pq action SECRET",
                vec![String::from("pq"), String::from(secret)],
            ),
            (
                "bare unknown age action SECRET",
                vec![String::from("age"), String::from(secret)],
            ),
            (
                "bare unknown double-dash --SECRET",
                vec![String::from("encrypt"), format!("--{secret}")],
            ),
        ];

        for (label, argv) in cases {
            let err = parse_args(argv).expect_err(label);
            assert!(
                !err.0.to_ascii_lowercase().contains(&secret_lc),
                "CRT10-L01 ({label}): CLI error echoed secret (case-insensitive): {}",
                err.0
            );
        }

        // Verify valid allowlisted password options and `//?/C:/...` verbatim paths still parse cleanly.
        let ok_cmd = parse_args(vec![
            String::from("encrypt"),
            String::from("//?/C:/vault/in.bin"),
            String::from("out.tfs2"),
            String::from("--password-file"),
            String::from("pw.txt"),
            String::from("--no-confirm"),
        ])
        .expect("allowlisted --password-file and //?/C:/ path must parse cleanly");
        assert!(matches!(ok_cmd, Command::Encrypt(_)));
    }

    #[test]
    fn blk15a_lang_flag_parses_before_after_subcommand_and_rejects_invalid_without_echo() {
        let (lang_pre, cmd_pre) = parse_args_for_cli(
            vec![
                String::from("--lang"),
                String::from("ja"),
                String::from("--help"),
            ],
            Lang::En,
        )
        .expect("--lang before subcommand");
        assert_eq!(lang_pre, Lang::Ja);
        assert_eq!(cmd_pre, Command::Help);

        let (lang_post, cmd_post) = parse_args_for_cli(
            vec![
                String::from("encrypt"),
                String::from("in.bin"),
                String::from("out.tfs2"),
                String::from("--lang=pt-BR"),
                String::from("--password-stdin"),
            ],
            Lang::En,
        )
        .expect("--lang= after subcommand");
        assert_eq!(lang_post, Lang::PtBr);
        assert!(matches!(cmd_post, Command::Encrypt(_)));

        let secret = "SecretNeverEchoLang9911";
        for bad in [
            vec![String::from("--lang"), String::from(secret)],
            vec![format!("--lang={secret}")],
            vec![String::from("--lang"), format!("-p{secret}")],
            vec![format!("--lang=--password={secret}")],
        ] {
            let (_lang, err) =
                parse_args_for_cli(bad, Lang::En).expect_err("invalid --lang must fail fast");
            assert!(
                !err.0.contains(secret),
                "invalid --lang must NEVER echo input: {}",
                err.0
            );
        }
    }

    #[test]
    fn kb_15a2_02_all_arg_errors_localized_across_top8_locales() {
        use std::collections::HashSet;

        let has_cyrillic = |s: &str| s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c));
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                "decrypt --format",
                &["decrypt", "a", "b", "--format", "tfs2"],
                &["is only valid for", "auto-detects"],
            ),
            (
                "decrypt --shred-source",
                &["decrypt", "a", "b", "--shred-source"],
                &["is only valid for", "never allowed"],
            ),
            (
                "encrypt --allow-legacy-tfs1",
                &["encrypt", "a", "b", "--allow-legacy-tfs1"],
                &["is only valid for", "opt-in legacy"],
            ),
            (
                "extract-entry missing all",
                &["extract-entry"],
                &["requires <INPUT>"],
            ),
            (
                "extract-entry missing entry/out",
                &["extract-entry", "a.zip.tfs2"],
                &["requires <ENTRY_PATH>"],
            ),
            (
                "extract-entry missing out",
                &["extract-entry", "a.zip.tfs2", "note.txt"],
                &["requires <OUTPUT>"],
            ),
            (
                "extract-entry extra pos",
                &["extract-entry", "a", "b", "c", "d"],
                &["unexpected extra positional"],
            ),
            (
                "pack-zip missing args",
                &["pack-zip", "only_one"],
                &["requires at least one"],
            ),
            (
                "list-archive bad filter",
                &["list-archive", "a.zip.tfs2", "--filter", "bogus"],
                &["unsupported --filter value"],
            ),
            (
                "pq unknown action",
                &["pq", "bogus"],
                &["unknown pq action"],
            ),
            (
                "pq keygen missing vault",
                &["pq", "keygen"],
                &["plaintext PQ seeds"],
            ),
            (
                "pq encrypt missing recipient",
                &["pq", "encrypt", "a", "b"],
                &["requires at least one"],
            ),
            (
                "pq decrypt --shred-source",
                &[
                    "pq",
                    "decrypt",
                    "a",
                    "b",
                    "--vault",
                    "v.ssbk",
                    "--shred-source",
                ],
                &["is only valid for"],
            ),
            (
                "pq decrypt missing vault",
                &["pq", "decrypt", "a", "b"],
                &["requires --vault"],
            ),
            (
                "age unknown action",
                &["age", "bogus"],
                &["unknown age action"],
            ),
            (
                "age encrypt conflict",
                &[
                    "age",
                    "encrypt",
                    "a",
                    "b",
                    "--passphrase",
                    "--recipient",
                    "age1abc",
                ],
                &["cannot combine"],
            ),
            (
                "age encrypt missing target",
                &["age", "encrypt", "a", "b"],
                &["requires either"],
            ),
            (
                "age decrypt --shred-source",
                &["age", "decrypt", "a", "b", "--shred-source"],
                &["is only valid for"],
            ),
            ("info missing input", &["info"], &["missing required"]),
            ("encrypt missing both", &["encrypt"], &["missing required"]),
            (
                "encrypt missing output",
                &["encrypt", "a"],
                &["missing required"],
            ),
            (
                "pq keygen unexpected pos",
                &["pq", "keygen", "stray_pos"],
                &["unexpected positional"],
            ),
            (
                "multiple password sources",
                &[
                    "encrypt",
                    "a",
                    "b",
                    "--password-stdin",
                    "--password-env",
                    "X",
                ],
                &["specify at most one"],
            ),
            (
                "empty --password-env",
                &["encrypt", "a", "b", "--password-env", ""],
                &["requires a non-empty value"],
            ),
            (
                "bad --format",
                &["encrypt", "a", "b", "--format", "bogus"],
                &["unsupported --format value"],
            ),
            (
                "bad --suite",
                &["pq", "keygen", "--vault", "v.ssbk", "--suite", "bogus"],
                &["unsupported --suite value"],
            ),
            (
                "invalid encrypt work factor",
                &[
                    "age",
                    "encrypt",
                    "a",
                    "b",
                    "--passphrase",
                    "--work-factor",
                    "abc",
                ],
                &["invalid scrypt work factor"],
            ),
            (
                "invalid decrypt max-work-factor",
                &["age", "decrypt", "a", "b", "--max-work-factor", "abc"],
                &["invalid scrypt work factor"],
            ),
            (
                "out-of-range decrypt max-work-factor",
                &["age", "decrypt", "a", "b", "--max-work-factor", "99"],
                &["must be between 1 and 22"],
            ),
            (
                "out-of-range encrypt work-factor (too low)",
                &[
                    "age",
                    "encrypt",
                    "a",
                    "b",
                    "--passphrase",
                    "--work-factor",
                    "15",
                ],
                &["must be between 16 and 20"],
            ),
            (
                "out-of-range encrypt work-factor (too high)",
                &[
                    "age",
                    "encrypt",
                    "a",
                    "b",
                    "--passphrase",
                    "--work-factor",
                    "21",
                ],
                &["must be between 16 and 20"],
            ),
            (
                "out-of-range encrypt work-factor (99)",
                &[
                    "age",
                    "encrypt",
                    "a",
                    "b",
                    "--passphrase",
                    "--work-factor",
                    "99",
                ],
                &["must be between 16 and 20"],
            ),
            (
                "invalid --threads",
                &["verify", "x", "--threads", "abc"],
                &["invalid --threads value"],
            ),
            (
                "zero --threads",
                &["verify", "x", "--threads", "0"],
                &["must be at least 1"],
            ),
        ];

        for &(label, argv, forbidden_en_phrases) in cases {
            let mut full_lines: HashSet<String> = HashSet::new();
            for lang in pccryptor_core::ALL_LANGS {
                let mut owned: Vec<String> = vec![String::from("--lang"), lang.bcp47().to_owned()];
                owned.extend(argv.iter().map(|s| (*s).to_owned()));
                let (res_lang, err) = parse_args_for_cli(owned, Lang::En).expect_err(label);
                assert_eq!(res_lang, lang, "{label}: resolved lang mismatch");
                let line = i18n_cli::format_err_line(&err.0, lang);
                assert!(!err.0.trim().is_empty(), "{label} ({lang:?}) empty");
                if lang != Lang::Ru {
                    assert!(
                        !has_cyrillic(&line),
                        "KB-15A2-02 Cyrillic leak in {label} ({lang:?}): {line:?}"
                    );
                }
                if lang != Lang::En {
                    for bad in forbidden_en_phrases {
                        assert!(
                            !err.0.contains(bad),
                            "KB-15A2-02 English leak {bad:?} in {label} ({lang:?}): {}",
                            err.0
                        );
                    }
                }
                if matches!(lang, Lang::ZhCn | Lang::Ja) {
                    assert!(
                        !line.contains("： "),
                        "CJK double space after fullwidth colon in {label} ({lang:?}): {line:?}"
                    );
                }
                full_lines.insert(line);
            }
            assert_eq!(
                full_lines.len(),
                8,
                "KB-15A2-02 expected 8 distinct localized lines for {label}, got {full_lines:?}"
            );
        }
    }

    #[test]
    fn crt17_s1_01_age_encrypt_work_factor_bounds_match_core_16_to_20_across_top8() {
        // Core caps scrypt encryption at `16..=20` (`DEFAULT_MAX_AGE_SCRYPT_WORK_FACTOR`).
        // `wf = 16` and `wf = 20` MUST parse cleanly; `wf = 15`, `21`, `22` MUST fail upfront
        // with exact localized `16..20` range message across all 8 locales, while
        // `age decrypt --max-work-factor 22` remains valid.
        for valid_wf in ["16", "18", "20"] {
            let cmd = parse_args(
                [
                    "age",
                    "encrypt",
                    "in.txt",
                    "out.age",
                    "--passphrase",
                    "--work-factor",
                    valid_wf,
                ]
                .into_iter()
                .map(str::to_owned),
            )
            .expect("valid encrypt work-factor must succeed");
            match cmd {
                Command::Age(AgeCommand::Encrypt(AgeEncryptArgs {
                    mode: AgeEncryptMode::Passphrase { work_factor, .. },
                    ..
                })) => assert_eq!(work_factor.to_string(), valid_wf),
                other => panic!("unexpected parsed command: {other:?}"),
            }
        }

        let dec_cmd = parse_args(
            [
                "age",
                "decrypt",
                "in.age",
                "out.txt",
                "--max-work-factor",
                "22",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .expect("decrypt --max-work-factor 22 must remain valid");
        match dec_cmd {
            Command::Age(AgeCommand::Decrypt(AgeDecryptArgs {
                max_work_factor, ..
            })) => assert_eq!(max_work_factor, 22),
            other => panic!("unexpected parsed command: {other:?}"),
        }

        for bad_wf in ["15", "21", "22"] {
            for lang in pccryptor_core::ALL_LANGS {
                let (res_lang, err) = parse_args_for_cli(
                    [
                        "--lang",
                        lang.bcp47(),
                        "age",
                        "encrypt",
                        "in.txt",
                        "out.age",
                        "--passphrase",
                        "--work-factor",
                        bad_wf,
                    ]
                    .into_iter()
                    .map(str::to_owned),
                    Lang::En,
                )
                .expect_err("out-of-range encrypt work-factor must fail");
                assert_eq!(res_lang, lang);
                assert_eq!(
                    err.0,
                    i18n_cli::err_arg_encrypt_work_factor_range(lang),
                    "CRT17-S1-01 mismatch for wf={bad_wf}, lang={lang:?}"
                );
                assert!(
                    err.0.contains("16") && err.0.contains("20") && !err.0.contains("22"),
                    "CRT17-S1-01 message must state 16..20 (not 22) for {lang:?}: {:?}",
                    err.0
                );
            }
        }
    }

    #[test]
    fn kb_15a4_01_non_integer_work_factor_matches_encrypt_16_20_and_decrypt_1_22() {
        for bad_tok in ["abc", "-1", "18.5"] {
            for lang in pccryptor_core::ALL_LANGS {
                let (enc_lang, enc_err) = parse_args_for_cli(
                    [
                        "--lang",
                        lang.bcp47(),
                        "age",
                        "encrypt",
                        "in.txt",
                        "out.age",
                        "--passphrase",
                        "--work-factor",
                        bad_tok,
                    ]
                    .into_iter()
                    .map(str::to_owned),
                    Lang::En,
                )
                .expect_err("non-integer encrypt work-factor must fail");
                assert_eq!(enc_lang, lang);
                assert_eq!(
                    enc_err.0,
                    i18n_cli::err_arg_invalid_encrypt_work_factor(lang),
                    "KB-15A4-01 encrypt mismatch for tok={bad_tok}, lang={lang:?}"
                );
                assert!(
                    enc_err.0.contains("16")
                        && enc_err.0.contains("20")
                        && !enc_err.0.contains("22"),
                    "KB-15A4-01 encrypt error must state 16..=20 (not 22) for {lang:?}: {:?}",
                    enc_err.0
                );
                assert!(!enc_err.0.contains(bad_tok));

                let (dec_lang, dec_err) = parse_args_for_cli(
                    [
                        "--lang",
                        lang.bcp47(),
                        "age",
                        "decrypt",
                        "in.age",
                        "out.txt",
                        "--max-work-factor",
                        bad_tok,
                    ]
                    .into_iter()
                    .map(str::to_owned),
                    Lang::En,
                )
                .expect_err("non-integer decrypt max-work-factor must fail");
                assert_eq!(dec_lang, lang);
                assert_eq!(
                    dec_err.0,
                    i18n_cli::err_arg_invalid_work_factor(lang),
                    "KB-15A4-01 decrypt mismatch for tok={bad_tok}, lang={lang:?}"
                );
                assert!(
                    dec_err.0.contains('1') && dec_err.0.contains("22"),
                    "KB-15A4-01 decrypt error must state 1..=22 for {lang:?}: {:?}",
                    dec_err.0
                );
                assert!(!dec_err.0.contains(bad_tok));
            }
        }

        // Forbidden password-like tokens MUST still hit zero-echo forbidden guard first.
        let secret = "SecretWorkFactor9911";
        for secret_arg in [
            format!("-p{secret}"),
            format!("--password={secret}"),
            format!("/p:{secret}"),
        ] {
            for lang in pccryptor_core::ALL_LANGS {
                let (_, enc_err) = parse_args_for_cli(
                    [
                        "--lang",
                        lang.bcp47(),
                        "age",
                        "encrypt",
                        "in.txt",
                        "out.age",
                        "--passphrase",
                        "--work-factor",
                        secret_arg.as_str(),
                    ]
                    .into_iter()
                    .map(str::to_owned),
                    Lang::En,
                )
                .expect_err("forbidden secret on --work-factor must fail");
                assert_eq!(enc_err.0, i18n_cli::err_forbidden_password_arg(lang));
                assert!(!enc_err.0.contains(secret));

                let (_, dec_err) = parse_args_for_cli(
                    [
                        "--lang",
                        lang.bcp47(),
                        "age",
                        "decrypt",
                        "in.age",
                        "out.txt",
                        "--max-work-factor",
                        secret_arg.as_str(),
                    ]
                    .into_iter()
                    .map(str::to_owned),
                    Lang::En,
                )
                .expect_err("forbidden secret on --max-work-factor must fail");
                assert_eq!(dec_err.0, i18n_cli::err_forbidden_password_arg(lang));
                assert!(!dec_err.0.contains(secret));
            }
        }
    }
}
