use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pccryptor_core::{
    canonicalize_best_effort, check_path_overlap, detect_archive_format, detect_container_kind,
    inspect_age_file, inspect_file, inspect_sos_tfs1_file, inspect_ssp1_file,
    is_reparse_or_symlink, read_dir_zeroizing, ArchiveFormat, BatchSummary, ContainerKind,
    CryptoError, FileFormat, Lang, OperationMode, SymlinkPolicy,
};

use crate::i18n_gui::errors_ui;

/// Opt-in post-verification original source shredding toggle state (`DEC-005`, strictly `Off` by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShredSourceOption {
    #[default]
    Off,
    On,
}

impl ShredSourceOption {
    /// Returns `true` when post-verification original source shredding is enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::On)
    }

    /// Constructs a [`ShredSourceOption`] from a boolean flag.
    #[must_use]
    pub const fn from_bool(enabled: bool) -> Self {
        if enabled {
            Self::On
        } else {
            Self::Off
        }
    }
}

/// Visual theme mode for the Windows desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

impl ThemeMode {
    /// Toggles between Light and Dark themes.
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark => Self::Light,
        }
    }

    /// Button caption for switching to the opposite theme (Russian compatibility wrapper).
    #[must_use]
    pub const fn toggle_button_label(self) -> &'static str {
        self.toggle_button_label_for_lang(Lang::Ru)
    }

    /// Localized button caption for switching to the opposite theme across Top-8 locales.
    #[must_use]
    pub const fn toggle_button_label_for_lang(self, lang: Lang) -> &'static str {
        crate::i18n_gui::theme_toggle_label(self, lang)
    }
}

/// Visual severity tone for status banners and source inspection hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BannerTone {
    #[default]
    Neutral,
    Accent,
    Success,
    Warning,
    Error,
}

/// Inspection summary displayed beneath the source/destination fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceHint {
    pub tone: BannerTone,
    pub text: String,
    pub detected_tfs1: bool,
}

/// Pre-flight overwrite summary returned before starting an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverwriteCheck {
    pub conflicting_files: usize,
    pub first_conflict: Option<PathBuf>,
}

/// Result of starting pre-flight validation: either completed immediately in O(1) or needs a
/// resumable directory scan (which can run within a tiny UI budget and offload to a worker thread).
pub enum PreflightBegin {
    Ready(OverwriteCheck),
    Scan(PreflightScanner),
}

struct ScannedDirEntry {
    path: PathBuf,
    is_reparse_point: bool,
}

struct ActiveDir {
    path: PathBuf,
    has_children: bool,
    entries: std::vec::IntoIter<ScannedDirEntry>,
}

/// Resumable, cancellable pre-flight scanner validating destination ancestors, junctions/reparse
/// points, file/directory type collisions, and counting existing destination files without writing.
pub struct PreflightScanner {
    source_root: PathBuf,
    dest_root: PathBuf,
    symlink_policy: SymlinkPolicy,
    stack: Vec<PathBuf>,
    active_dir: Option<Box<ActiveDir>>,
    checked_dirs: HashSet<PathBuf>,
    conflicting_files: usize,
    first_conflict: Option<PathBuf>,
}

impl PreflightScanner {
    /// Performs immediate O(1) canonical overlap, reparse, and destination-type checks before
    /// deciding whether a directory scan is needed.
    ///
    /// # Errors
    /// Returns [`CryptoError`] for illegal paths (`SameInputAndOutput`, `OutputInsideInput`,
    /// `SymlinkRejected`, `InvalidDestinationType`, `NotARegularFile`, or I/O errors).
    pub fn begin(
        source: &Path,
        destination: &Path,
        symlink_policy: SymlinkPolicy,
    ) -> Result<PreflightBegin, CryptoError> {
        pccryptor_core::validate_path_ancestors_no_symlinks(source)?;
        pccryptor_core::validate_path_ancestors_no_symlinks(destination)?;

        let src_meta = fs::symlink_metadata(source)?;
        if is_reparse_or_symlink(&src_meta) {
            return Err(CryptoError::SymlinkRejected {
                path: source.display().to_string(),
            });
        }

        let dst_meta = match fs::symlink_metadata(destination) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(CryptoError::SymlinkRejected {
                        path: destination.display().to_string(),
                    });
                }
                Some(meta)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(CryptoError::Io(err)),
        };

        let canon_in = fs::canonicalize(source)?;
        let canon_out = canonicalize_best_effort(destination)?;
        check_path_overlap(&canon_in, &canon_out)?;

        if src_meta.is_file() {
            return match dst_meta {
                Some(meta) if meta.is_dir() => Err(CryptoError::InvalidDestinationType {
                    message: String::from("destination is a directory for a file input"),
                }),
                Some(_) => Ok(PreflightBegin::Ready(OverwriteCheck {
                    conflicting_files: 1,
                    first_conflict: Some(destination.to_path_buf()),
                })),
                None => Ok(PreflightBegin::Ready(OverwriteCheck {
                    conflicting_files: 0,
                    first_conflict: None,
                })),
            };
        }

        if !src_meta.is_dir() {
            return Err(CryptoError::NotARegularFile);
        }

        match dst_meta {
            Some(meta) if !meta.is_dir() => Err(CryptoError::InvalidDestinationType {
                message: String::from("destination is a non-directory for a directory input"),
            }),
            None => Ok(PreflightBegin::Ready(OverwriteCheck {
                conflicting_files: 0,
                first_conflict: None,
            })),
            Some(_) => Ok(PreflightBegin::Scan(Self {
                source_root: source.to_path_buf(),
                dest_root: destination.to_path_buf(),
                symlink_policy,
                stack: vec![source.to_path_buf()],
                active_dir: None,
                checked_dirs: HashSet::new(),
                conflicting_files: 0,
                first_conflict: None,
            })),
        }
    }

    /// Advances the directory scan within `max_entries` and `max_duration` so small folders finish
    /// instantaneously while huge or flat trees yield cleanly to a background thread without freezing UI.
    ///
    /// Returns `Ok(Some(check))` once scanning completes, or `Ok(None)` when the budget expires.
    ///
    /// # Errors
    /// Returns [`CryptoError`] on cancellation, symlink/junction violation, destination type
    /// conflict, or I/O error.
    pub fn advance(
        &mut self,
        max_entries: usize,
        max_duration: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<Option<OverwriteCheck>, CryptoError> {
        let start = Instant::now();
        let mut visited = 0usize;

        loop {
            check_cancelled(cancel)?;

            if self.active_dir.is_none() {
                let Some(dir) = self.stack.pop() else {
                    return Ok(Some(OverwriteCheck {
                        conflicting_files: self.conflicting_files,
                        first_conflict: self.first_conflict.take(),
                    }));
                };
                // CRT2-L7: Enumerate via `read_dir_zeroizing` (zero unzeroized `FindFirstFile`
                // Win32 buffers; capture kernel reparse-point bit upfront to close junction TOCTOU).
                let mut entries: Vec<ScannedDirEntry> = Vec::new();
                read_dir_zeroizing(&dir, |entry| {
                    entries.push(ScannedDirEntry {
                        path: entry.join_path(&dir),
                        is_reparse_point: entry.is_reparse_point,
                    });
                    true
                })?;
                self.active_dir = Some(Box::new(ActiveDir {
                    path: dir,
                    has_children: false,
                    entries: entries.into_iter(),
                }));
            }

            if visited >= max_entries || start.elapsed() >= max_duration {
                return Ok(None);
            }

            let next_entry = self
                .active_dir
                .as_mut()
                .and_then(|active| active.entries.next());
            match next_entry {
                Some(entry) => {
                    self.process_entry(&entry)?;
                    visited = visited.saturating_add(1);
                    if visited >= max_entries || start.elapsed() >= max_duration {
                        return Ok(None);
                    }
                }
                None => self.finish_active_dir()?,
            }
        }
    }

    fn process_entry(&mut self, entry: &ScannedDirEntry) -> Result<(), CryptoError> {
        let path = entry.path.clone();
        let meta = fs::symlink_metadata(&path)?;
        if entry.is_reparse_point || is_reparse_or_symlink(&meta) {
            return match self.symlink_policy {
                SymlinkPolicy::Reject => Err(CryptoError::SymlinkRejected {
                    path: path.display().to_string(),
                }),
                SymlinkPolicy::Skip => Ok(()),
            };
        }
        if let Some(active) = self.active_dir.as_mut() {
            active.has_children = true;
        }

        let rel = path
            .strip_prefix(&self.source_root)
            .map_err(|_| CryptoError::NotARegularFile)?;

        if meta.is_dir() {
            validate_relative_dir_chain(&self.dest_root, rel, &mut self.checked_dirs)?;
            self.stack.push(path);
            return Ok(());
        }
        if !meta.is_file() {
            return Err(CryptoError::NotARegularFile);
        }

        if let Some(rel_parent) = rel.parent() {
            validate_relative_dir_chain(&self.dest_root, rel_parent, &mut self.checked_dirs)?;
        }
        let target = self.dest_root.join(rel);
        match fs::symlink_metadata(&target) {
            Ok(target_meta) => {
                if is_reparse_or_symlink(&target_meta) {
                    return Err(CryptoError::SymlinkRejected {
                        path: target.display().to_string(),
                    });
                }
                if target_meta.is_dir() {
                    return Err(CryptoError::InvalidDestinationType {
                        message: format!(
                            "destination path is an existing directory: {}",
                            target.display()
                        ),
                    });
                }
                self.conflicting_files = self.conflicting_files.saturating_add(1);
                if self.first_conflict.is_none() {
                    self.first_conflict = Some(target);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(CryptoError::Io(err)),
        }
        Ok(())
    }

    fn finish_active_dir(&mut self) -> Result<(), CryptoError> {
        if let Some(done_dir) = self.active_dir.take() {
            if !done_dir.has_children {
                if let Ok(rel_dir) = done_dir.path.strip_prefix(&self.source_root) {
                    if !rel_dir.as_os_str().is_empty() {
                        validate_relative_dir_chain(
                            &self.dest_root,
                            rel_dir,
                            &mut self.checked_dirs,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Runs the remaining scan to completion on a background thread (honoring `cancel`).
    ///
    /// # Errors
    /// Returns [`CryptoError`] on cancellation, illegal destination structure, or I/O error.
    pub fn finish(mut self, cancel: Option<&AtomicBool>) -> Result<OverwriteCheck, CryptoError> {
        loop {
            if let Some(done) = self.advance(usize::MAX, Duration::from_secs(3600), cancel)? {
                return Ok(done);
            }
        }
    }
}

fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<(), CryptoError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        return Err(CryptoError::Cancelled);
    }
    Ok(())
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
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => return Err(CryptoError::Io(err)),
        }
    }
    Ok(())
}

/// Computes a safe default destination path for `source` and `mode` that never equals `source`
/// and never places a destination directory inside `source`.
#[must_use]
pub fn suggest_destination(source: &Path, mode: OperationMode) -> PathBuf {
    let is_dir = fs::symlink_metadata(source).is_ok_and(|meta| meta.is_dir());

    match (mode, is_dir) {
        (OperationMode::Encrypt, true) => append_suffix(source, "_encrypted"),
        (OperationMode::Decrypt, true) => {
            if let Some(stripped) = strip_suffix_name(source, "_encrypted") {
                if stripped != source {
                    return stripped;
                }
            }
            append_suffix(source, "_decrypted")
        }
        (OperationMode::Encrypt, false) => {
            let mut name = source
                .file_name()
                .map_or_else(|| OsString::from("backup"), std::ffi::OsStr::to_os_string);
            if source
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("enc"))
            {
                name.push(".tfs2");
            } else {
                name.push(".enc");
            }
            replace_file_name(source, &name)
        }
        (OperationMode::Decrypt, false) => {
            if detect_container_kind(source).ok() == Some(ContainerKind::SosTfs1) {
                return append_suffix(source, "_extracted");
            }
            for ext in [".enc", ".tfs2", ".tfs1", ".ssp", ".age"] {
                if let Some(stripped) = strip_extension_case_insensitive(source, ext) {
                    if stripped != source {
                        return stripped;
                    }
                }
            }
            insert_stem_suffix(source, "_decrypted")
        }
    }
}

fn replace_file_name(source: &Path, new_name: &OsString) -> PathBuf {
    source
        .parent()
        .map_or_else(|| PathBuf::from(new_name), |parent| parent.join(new_name))
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map_or_else(|| OsString::from("output"), std::ffi::OsStr::to_os_string);
    name.push(suffix);
    replace_file_name(path, &name)
}

fn strip_suffix_name(path: &Path, suffix: &str) -> Option<PathBuf> {
    let file_name = path.file_name()?.to_str()?;
    let lower = file_name.to_ascii_lowercase();
    let suffix_lower = suffix.to_ascii_lowercase();
    if !lower.ends_with(&suffix_lower) {
        return None;
    }
    let keep_len = file_name.len().checked_sub(suffix.len())?;
    let trimmed = file_name.get(..keep_len)?;
    if trimmed.is_empty() {
        return None;
    }
    Some(replace_file_name(path, &OsString::from(trimmed)))
}

fn strip_extension_case_insensitive(path: &Path, ext_with_dot: &str) -> Option<PathBuf> {
    strip_suffix_name(path, ext_with_dot)
}

fn insert_stem_suffix(path: &Path, suffix: &str) -> PathBuf {
    let Some(stem) = path.file_stem() else {
        return append_suffix(path, suffix);
    };
    let mut name = stem.to_os_string();
    name.push(suffix);
    if let Some(ext) = path.extension() {
        name.push(".");
        name.push(ext);
    }
    replace_file_name(path, &name)
}

/// Inspects the currently selected source path and returns an honest localized hint for `lang`.
#[must_use]
pub fn inspect_source_hint_for_lang(source: &Path, mode: OperationMode, lang: Lang) -> SourceHint {
    if source.as_os_str().is_empty() {
        return SourceHint {
            tone: BannerTone::Neutral,
            text: String::from(errors_ui::hint_empty(mode, lang)),
            detected_tfs1: false,
        };
    }

    if let Err(err @ CryptoError::SymlinkRejected { .. }) =
        pccryptor_core::validate_path_ancestors_no_symlinks(source)
    {
        return SourceHint {
            tone: BannerTone::Error,
            text: errors_ui::format_error(&err, lang),
            detected_tfs1: false,
        };
    }

    let Ok(meta) = fs::symlink_metadata(source) else {
        return SourceHint {
            tone: BannerTone::Warning,
            text: String::from(errors_ui::hint_not_found(lang)),
            detected_tfs1: false,
        };
    };

    if is_reparse_or_symlink(&meta) {
        return SourceHint {
            tone: BannerTone::Error,
            text: String::from(errors_ui::hint_symlink(lang)),
            detected_tfs1: false,
        };
    }

    if meta.is_dir() {
        return SourceHint {
            tone: BannerTone::Neutral,
            text: String::from(errors_ui::hint_dir(mode, lang)),
            detected_tfs1: false,
        };
    }

    if !meta.is_file() {
        return SourceHint {
            tone: BannerTone::Warning,
            text: String::from(errors_ui::hint_not_regular(lang)),
            detected_tfs1: false,
        };
    }

    match mode {
        OperationMode::Encrypt => SourceHint {
            tone: BannerTone::Neutral,
            text: errors_ui::hint_file_size(meta.len(), lang),
            detected_tfs1: false,
        },
        OperationMode::Decrypt => inspect_decrypt_file_hint(source, lang),
    }
}

/// Inspects the currently selected source path and returns an honest Russian hint.
#[must_use]
pub fn inspect_source_hint(source: &Path, mode: OperationMode) -> SourceHint {
    inspect_source_hint_for_lang(source, mode, Lang::Ru)
}

fn inspect_decrypt_file_hint(source: &Path, lang: Lang) -> SourceHint {
    match detect_container_kind(source) {
        Ok(ContainerKind::Tfs2 | ContainerKind::Tfs1) => match inspect_file(source) {
            Ok(info) => match info.format {
                FileFormat::Tfs2 => SourceHint {
                    tone: BannerTone::Success,
                    text: errors_ui::hint_detected_tfs2(info.original_size, lang),
                    detected_tfs1: false,
                },
                FileFormat::Tfs1 => SourceHint {
                    tone: BannerTone::Warning,
                    text: errors_ui::hint_detected_tfs1(info.original_size, lang),
                    detected_tfs1: true,
                },
            },
            Err(err) => SourceHint {
                tone: BannerTone::Warning,
                text: errors_ui::format_error(&err, lang),
                detected_tfs1: false,
            },
        },
        Ok(ContainerKind::SosTfs1) => match inspect_sos_tfs1_file(source) {
            Ok(info) => SourceHint {
                tone: BannerTone::Warning,
                text: errors_ui::hint_detected_sos_tfs1(info.file_size, lang),
                detected_tfs1: true,
            },
            Err(err) => SourceHint {
                tone: BannerTone::Warning,
                text: errors_ui::format_error(&err, lang),
                detected_tfs1: false,
            },
        },
        Ok(ContainerKind::Ssp1) => match inspect_ssp1_file(source) {
            Ok(hdr) => SourceHint {
                tone: BannerTone::Accent,
                text: errors_ui::hint_detected_ssp1(hdr.version, hdr.recipients.len(), lang),
                detected_tfs1: false,
            },
            Err(err) => SourceHint {
                tone: BannerTone::Warning,
                text: errors_ui::format_error(&err, lang),
                detected_tfs1: false,
            },
        },
        Ok(ContainerKind::Age) => match inspect_age_file(source) {
            Ok(info) => SourceHint {
                tone: BannerTone::Success,
                text: errors_ui::hint_detected_age(
                    info.armored,
                    info.scrypt_work_factor.is_some(),
                    lang,
                ),
                detected_tfs1: false,
            },
            Err(err) => SourceHint {
                tone: BannerTone::Warning,
                text: errors_ui::format_error(&err, lang),
                detected_tfs1: false,
            },
        },
        Err(err @ CryptoError::SymlinkRejected { .. }) => SourceHint {
            tone: BannerTone::Error,
            text: errors_ui::format_error(&err, lang),
            detected_tfs1: false,
        },
        Err(err) => inspect_plain_archive_hint(source, &err, lang),
    }
}

fn inspect_plain_archive_hint(source: &Path, err: &CryptoError, lang: Lang) -> SourceHint {
    let mut prefix = [0u8; 32];
    match pccryptor_core::io_util::open_regular_file_no_follow(source) {
        Ok((mut f, _)) => {
            let _ = io::Read::read(&mut f, &mut prefix);
        }
        Err(open_err @ CryptoError::SymlinkRejected { .. }) => {
            return SourceHint {
                tone: BannerTone::Error,
                text: errors_ui::format_error(&open_err, lang),
                detected_tfs1: false,
            };
        }
        Err(_) => {}
    }
    let name = source
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    match detect_archive_format(&name, &prefix) {
        Some(ArchiveFormat::RarUnsupported) => SourceHint {
            tone: BannerTone::Error,
            text: String::from(errors_ui::hint_rar_unsupported(lang)),
            detected_tfs1: false,
        },
        Some(fmt) => SourceHint {
            tone: BannerTone::Accent,
            text: errors_ui::hint_plain_archive(fmt.badge(), lang),
            detected_tfs1: false,
        },
        None => SourceHint {
            tone: BannerTone::Warning,
            text: errors_ui::format_error(err, lang),
            detected_tfs1: false,
        },
    }
}

/// Validates user form inputs before attempting overwrite checks or spawning the worker.
///
/// # Errors
/// Returns a concise, user-facing Russian validation message when any input is missing or invalid.
pub fn validate_inputs(
    mode: OperationMode,
    source: &Path,
    destination: &Path,
    password_len: usize,
    confirm_matches: bool,
) -> Result<(), &'static str> {
    errors_ui::validate_inputs_for_lang(
        mode,
        source,
        destination,
        password_len,
        confirm_matches,
        Lang::Ru,
    )
}

/// Pre-flight check enforcing canonical `in == out` / `out`-inside-`in`, destination type, and
/// destination NTFS junction/reparse validation before counting existing files that would be
/// overwritten.
///
/// Uses `fs::symlink_metadata` without mutating the filesystem.
///
/// # Errors
/// Returns [`CryptoError`] if paths overlap, violate symlink policy, conflict in type, or fail I/O.
pub fn check_overwrite_conflicts(
    source: &Path,
    destination: &Path,
    symlink_policy: SymlinkPolicy,
) -> Result<OverwriteCheck, CryptoError> {
    match PreflightScanner::begin(source, destination, symlink_policy)? {
        PreflightBegin::Ready(check) => Ok(check),
        PreflightBegin::Scan(scanner) => scanner.finish(None),
    }
}

/// Returns grammatically accurate Russian noun form for file counts (`1 файл`, `2–4 файла`,
/// `5–20 файлов`, `21 файл`, etc.) (`EXT-FINAL-33`).
#[must_use]
pub const fn plural_files_ru(n: usize) -> &'static str {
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

/// Builds a clear Russian confirmation prompt for existing destination files.
#[must_use]
pub fn format_overwrite_prompt_ru(check: &OverwriteCheck) -> String {
    errors_ui::format_overwrite_prompt(check, Lang::Ru)
}

/// Builds an explicit Russian confirmation prompt before opt-in post-verification source shredding.
#[must_use]
pub fn format_shred_confirm_prompt_ru(source: &Path, format: FileFormat) -> String {
    errors_ui::format_shred_confirm_prompt(source, format, Lang::Ru)
}

/// Maps any [`CryptoError`] into a safe, human-readable Russian message without stack traces or secrets.
#[must_use]
pub fn format_error_ru(err: &CryptoError) -> String {
    errors_ui::format_error(err, Lang::Ru)
}

/// Maps an `std::io::Error` into clean localized Russian without raw OS English text (`CRT9-L17`).
#[must_use]
pub fn format_io_error_ru(err: &io::Error) -> String {
    errors_ui::format_io_error(err, Lang::Ru)
}

/// Returns the grammatically correct Russian 3-form plural noun for `"объект"` (`CRT9-L14`).
#[must_use]
pub const fn plural_objects_ru(count: usize) -> &'static str {
    let mod100 = count % 100;
    if mod100 >= 11 && mod100 <= 14 {
        "объектов"
    } else {
        match count % 10 {
            1 => "объект",
            2..=4 => "объекта",
            _ => "объектов",
        }
    }
}

/// Formats a byte count into concise Russian units.
#[must_use]
pub fn format_bytes_ru(bytes: u64) -> String {
    errors_ui::format_bytes(bytes, Lang::Ru)
}

/// Formats throughput in bytes/sec into concise Russian units.
#[must_use]
pub fn format_speed_ru(bytes_per_sec: u64) -> String {
    errors_ui::format_speed(bytes_per_sec, Lang::Ru)
}

/// Formats a completed [`BatchSummary`] into a clear Russian status message and banner tone.
#[must_use]
pub fn format_summary_ru(summary: &BatchSummary) -> (BannerTone, String) {
    errors_ui::format_summary(summary, Lang::Ru)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn suggest_destination_handles_files_and_folders_without_same_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("report.pdf");
        fs::write(&file, b"abc").expect("write");

        let enc = suggest_destination(&file, OperationMode::Encrypt);
        assert_eq!(enc, dir.path().join("report.pdf.enc"));
        assert_ne!(enc, file);

        let dec = suggest_destination(&enc, OperationMode::Decrypt);
        assert_eq!(dec, file);

        let raw_dec = suggest_destination(&file, OperationMode::Decrypt);
        assert_eq!(raw_dec, dir.path().join("report_decrypted.pdf"));
        assert_ne!(raw_dec, file);

        let folder = dir.path().join("Photos");
        fs::create_dir(&folder).expect("mkdir");
        let enc_folder = suggest_destination(&folder, OperationMode::Encrypt);
        assert_eq!(enc_folder, dir.path().join("Photos_encrypted"));
        fs::create_dir(&enc_folder).expect("mkdir enc");
        let dec_folder = suggest_destination(&enc_folder, OperationMode::Decrypt);
        assert_eq!(dec_folder, folder);
    }

    #[test]
    fn error_mapping_covers_critical_variants_in_russian_without_raw_panics() {
        let auth = format_error_ru(&CryptoError::AuthenticationFailed);
        assert!(auth.contains("Неверный пароль"));
        assert!(auth.contains("проверка целостности"));

        let same = format_error_ru(&CryptoError::SameInputAndOutput);
        assert!(same.contains("совпадают"));

        let inside = format_error_ru(&CryptoError::OutputInsideInput);
        assert!(inside.contains("внутри исходной"));

        let cancelled = format_error_ru(&CryptoError::Cancelled);
        assert!(cancelled.contains("отменена"));
    }

    #[test]
    fn overwrite_conflict_detection_counts_existing_targets_without_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_dir = dir.path().join("src");
        let dst_dir = dir.path().join("dst");
        fs::create_dir_all(src_dir.join("nested")).expect("mkdir src");
        fs::create_dir_all(dst_dir.join("nested")).expect("mkdir dst");
        fs::write(src_dir.join("a.txt"), b"1").expect("write a");
        fs::write(src_dir.join("nested").join("b.txt"), b"2").expect("write b");
        fs::write(dst_dir.join("nested").join("b.txt"), b"old").expect("write dst b");

        let check =
            check_overwrite_conflicts(&src_dir, &dst_dir, SymlinkPolicy::Reject).expect("check");
        assert_eq!(check.conflicting_files, 1);
        assert_eq!(
            check.first_conflict,
            Some(dst_dir.join("nested").join("b.txt"))
        );
    }

    #[test]
    fn preflight_rejects_overlap_type_mismatch_and_dest_ntfs_junction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("Sample.bin");
        fs::write(&file, b"hello").expect("write file");

        // 1. in == out (Windows case-alias)
        let alias = dir.path().join("SAMPLE.BIN");
        assert!(matches!(
            check_overwrite_conflicts(&file, &alias, SymlinkPolicy::Reject),
            Err(CryptoError::SameInputAndOutput)
        ));

        // 2. out inside in (non-existent nested)
        let src_dir = dir.path().join("tree");
        fs::create_dir_all(src_dir.join("sub")).expect("mkdir tree");
        fs::write(src_dir.join("sub").join("a.txt"), b"x").expect("write a");
        let nested_out = src_dir.join("sub").join("encrypted_out");
        assert!(matches!(
            check_overwrite_conflicts(&src_dir, &nested_out, SymlinkPolicy::Reject),
            Err(CryptoError::OutputInsideInput)
        ));

        // 3. destination is existing regular file for directory source
        assert!(matches!(
            check_overwrite_conflicts(&src_dir, &file, SymlinkPolicy::Reject),
            Err(CryptoError::InvalidDestinationType { .. })
        ));

        // 4. destination is existing directory for regular file source
        assert!(matches!(
            check_overwrite_conflicts(&file, &src_dir, SymlinkPolicy::Reject),
            Err(CryptoError::InvalidDestinationType { .. })
        ));

        // 5. destination ancestor is a regular file colliding with source subdir
        let dst_collide = dir.path().join("dst_collide");
        fs::create_dir_all(&dst_collide).expect("mkdir dst_collide");
        fs::write(dst_collide.join("sub"), b"not-a-dir").expect("write sub file");
        assert!(matches!(
            check_overwrite_conflicts(&src_dir, &dst_collide, SymlinkPolicy::Reject),
            Err(CryptoError::InvalidDestinationType { .. })
        ));

        // 6. destination contains an NTFS junction pointing outside
        let victim = dir.path().join("victim_outside");
        fs::create_dir_all(&victim).expect("mkdir victim");
        let dst_junc = dir.path().join("dst_junc");
        fs::create_dir_all(&dst_junc).expect("mkdir dst_junc");
        let junc_link = dst_junc.join("sub");
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc_link.to_string_lossy(),
                &victim.to_string_lossy(),
            ])
            .status()
            .expect("spawn mklink /J");
        assert!(status.success(), "mklink /J must succeed");
        assert!(matches!(
            check_overwrite_conflicts(&src_dir, &dst_junc, SymlinkPolicy::Reject),
            Err(CryptoError::SymlinkRejected { .. })
        ));
    }

    #[test]
    fn preflight_scanner_yields_on_small_budget_and_honors_cancel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src");
        let dst = dir.path().join("dst");
        fs::create_dir_all(src.join("a")).expect("mkdir a");
        fs::create_dir_all(src.join("b")).expect("mkdir b");
        fs::create_dir_all(dst.join("a")).expect("mkdir dst a");
        fs::write(src.join("a").join("1.bin"), b"1").expect("write 1");
        fs::write(src.join("b").join("2.bin"), b"2").expect("write 2");
        fs::write(dst.join("a").join("1.bin"), b"old").expect("write old");

        let PreflightBegin::Scan(mut scanner) =
            PreflightScanner::begin(&src, &dst, SymlinkPolicy::Reject).expect("begin")
        else {
            panic!("expected Scan variant");
        };

        // Budget of 1 entry yields before finishing all subdirs.
        let first = scanner
            .advance(1, Duration::from_secs(10), None)
            .expect("step 1");
        assert!(first.is_none());

        // Cancel flag immediately aborts remaining scan.
        let cancel = AtomicBool::new(true);
        let cancelled = scanner.finish(Some(&cancel));
        assert!(matches!(cancelled, Err(CryptoError::Cancelled)));
    }

    #[test]
    fn preflight_scanner_yields_mid_flat_directory_and_counts_all_conflicts_on_resume() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("flat_src");
        let dst = dir.path().join("flat_dst");
        fs::create_dir_all(&src).expect("mkdir flat_src");
        fs::create_dir_all(&dst).expect("mkdir flat_dst");

        let total_files = 24usize;
        let expected_conflicts = 10usize;
        for idx in 0..total_files {
            let name = format!("photo_{idx:02}.bin");
            fs::write(src.join(&name), b"src-bytes").expect("write src file");
            if idx < expected_conflicts {
                fs::write(dst.join(&name), b"old-dst").expect("write dst conflict");
            }
        }

        let PreflightBegin::Scan(mut scanner) =
            PreflightScanner::begin(&src, &dst, SymlinkPolicy::Reject).expect("begin flat")
        else {
            panic!("expected Scan variant");
        };

        let mut yields = 0usize;
        let final_check = loop {
            match scanner
                .advance(5, Duration::from_secs(10), None)
                .expect("advance flat")
            {
                None => {
                    yields += 1;
                    assert!(
                        yields <= 10,
                        "scanner yielded too many times on {total_files} files"
                    );
                }
                Some(check) => break check,
            }
        };

        assert!(
            yields >= 4,
            "flat single directory with {total_files} files must yield mid-directory at max_entries=5 (yields={yields})"
        );
        assert_eq!(final_check.conflicting_files, expected_conflicts);
        assert!(final_check.first_conflict.is_some());
    }

    #[cfg(windows)]
    #[test]
    fn kb_12_01_inspect_source_hint_rejects_ancestor_ntfs_junction_pointing_to_zip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target_dir = dir.path().join("real_zip_dir");
        fs::create_dir_all(&target_dir).expect("mkdir target");
        let real_zip = target_dir.join("archive.zip");
        let zip_bytes =
            pccryptor_core::build_zip_in_memory(&[("note.txt", b"secret")], false).expect("zip");
        fs::write(&real_zip, &zip_bytes).expect("write zip");

        let junc_dir = dir.path().join("junc_zip_dir");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junc_dir.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .status()
            .expect("spawn mklink /J");
        assert!(status.success(), "mklink /J must succeed");

        let through_junc = junc_dir.join("archive.zip");
        for mode in [OperationMode::Decrypt, OperationMode::Encrypt] {
            let hint = inspect_source_hint(&through_junc, mode);
            assert_eq!(
                hint.tone,
                BannerTone::Error,
                "mode {mode:?}: ancestor junction must yield Error banner, got {hint:?}"
            );
            assert!(
                !hint.text.contains("Обнаружен открытый архив"),
                "mode {mode:?}: must NOT follow junction and mask rejection as plain archive"
            );
        }
        // Direct plain archive still reports Accent plain-archive hint in Decrypt mode.
        let direct = inspect_source_hint(&real_zip, OperationMode::Decrypt);
        assert_eq!(direct.tone, BannerTone::Accent);
    }

    #[test]
    fn kb_12_06_format_error_ru_strips_internal_spec_tags_from_zip_errors() {
        let msg = format_error_ru(&CryptoError::ZipArchiveError(String::from(
            "ZIP entry 'a' rejected: symbolic links are forbidden (CR-003)",
        )));
        assert!(
            !msg.contains("CR-003"),
            "user-facing Russian error must not expose internal spec IDs: {msg}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn kb_14g_01_preflight_scanner_rejects_greek_final_sigma_overlap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_upper = dir.path().join("A\u{03A3}");
        let file_lower = dir.path().join("A\u{03C3}");
        fs::write(&file_upper, b"sigma-payload").expect("write file_upper");
        assert!(
            matches!(
                PreflightScanner::begin(&file_upper, &file_lower, SymlinkPolicy::Reject),
                Err(CryptoError::SameInputAndOutput)
            ),
            "PreflightScanner::begin must reject Greek Final Sigma same-file overlap"
        );

        let dir_upper = dir.path().join("\u{039F}\u{03A3}");
        let nested_lower = dir.path().join("\u{039F}\u{03C3}").join("child_out");
        fs::create_dir_all(&dir_upper).expect("mkdir dir_upper");
        assert!(
            matches!(
                PreflightScanner::begin(&dir_upper, &nested_lower, SymlinkPolicy::Reject),
                Err(CryptoError::OutputInsideInput)
            ),
            "PreflightScanner::begin must reject nested destination under Greek Final Sigma dir alias"
        );
    }

    #[test]
    fn crt9_l14_plural_objects_ru_all_russian_forms() {
        let cases = [
            (0usize, "объектов"),
            (1, "объект"),
            (2, "объекта"),
            (4, "объекта"),
            (5, "объектов"),
            (11, "объектов"),
            (14, "объектов"),
            (21, "объект"),
            (22, "объекта"),
            (1024, "объекта"),
        ];
        for (n, expected) in cases {
            assert_eq!(
                plural_objects_ru(n),
                expected,
                "CRT9-L14 plural_objects_ru({n}) mismatch"
            );
        }
    }

    #[test]
    fn crt9_l17_format_error_ru_and_archive_error_localize_without_english_tails_or_dangling_colon()
    {
        use pccryptor_core::{ArchiveError, ZipError};

        let crypto_cases = [
            CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::new(),
            },
            CryptoError::InvalidFormat {
                format: "SSP1",
                reason: String::from("missing recipient public key"),
            },
            CryptoError::InvalidFormat {
                format: "age",
                reason: String::from("raw unmapped english internal error"),
            },
            CryptoError::ZipArchiveError(String::from(
                "ZIP entry 'x' rejected as potential zip-bomb (ratio 500:1 > 100:1)",
            )),
            CryptoError::ZipArchiveError(String::from("corrupted ZIP central directory")),
            CryptoError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Access is denied. (os error 5)",
            )),
        ];
        let forbidden_english = [
            "missing recipient",
            "raw unmapped",
            "rejected as potential",
            "corrupted ZIP",
            "Access is denied",
            "os error",
            "unknown contact",
            "cannot extract",
            "multi-disk",
        ];
        for err in &crypto_cases {
            let msg = format_error_ru(err);
            assert!(
                !msg.trim_end().ends_with(':'),
                "CRT9-L17 dangling colon in format_error_ru: {msg:?}"
            );
            for pat in forbidden_english {
                assert!(
                    !msg.contains(pat),
                    "CRT9-L17 leaked raw English '{pat}' in format_error_ru: {msg:?}"
                );
            }
        }

        let archive_cases = [
            ArchiveError::Crypto(CryptoError::InvalidFormat {
                format: "SSBK",
                reason: String::new(),
            }),
            ArchiveError::Crypto(CryptoError::InvalidFormat {
                format: "age",
                reason: String::from("raw unmapped english internal error"),
            }),
            ArchiveError::Crypto(CryptoError::SymlinkRejected {
                path: String::from("C:\\tmp\\link"),
            }),
            ArchiveError::Zip(ZipError::UnsupportedZipVariant),
            ArchiveError::Zip(ZipError::Io(String::from("Access is denied. (os error 5)"))),
            ArchiveError::UnsupportedMethod {
                reason: String::from("cannot extract a directory entry as a single file"),
            },
            ArchiveError::Io(String::from(
                "The system cannot find the file specified. (os error 2)",
            )),
        ];
        for err in &archive_cases {
            let msg = err.message_ru();
            assert!(
                !msg.trim_end().ends_with(':'),
                "CRT9-L17 dangling colon in ArchiveError::message_ru: {:?}",
                msg.as_str()
            );
            assert!(
                !msg.contains("точка повторного анализа"),
                "CRT9-L15 calque leaked: {:?}",
                msg.as_str()
            );
            for pat in forbidden_english {
                assert!(
                    !msg.contains(pat),
                    "CRT9-L17 leaked raw English '{pat}' in ArchiveError::message_ru: {:?}",
                    msg.as_str()
                );
            }
        }
    }
}
