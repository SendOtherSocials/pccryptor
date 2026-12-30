use std::collections::HashSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pccryptor_core::{
    archive_open_mode_banner, classify_container_bytes_for_entry,
    decrypt_container_bytes_to_memory_with_legacy, decrypt_sos_tfs1_to_memory,
    decrypt_ssp1_to_memory, decrypt_to_zeroizing_vec, detect_archive_format, detect_container_kind,
    detect_container_kind_disk_prefix, detect_container_kind_from_name, detect_content_kind,
    detect_content_kind_full, format_archive_error, is_reparse_or_symlink, natural_cmp,
    original_display_name, path_asserts_authenticated_container, rar_unsupported_notice,
    read_dir_zeroizing, sniff_media_magic_kind, strip_outer_encrypted_suffixes,
    weak_zipcrypto_banner, ArchiveEntryEncryption, ArchiveError, ArchiveFormat, ArchiveLimits,
    ArchiveOpenMode, ArchiveRamBudget, ArchiveTreeItem, ContainerKind, ContentKind, CryptoError,
    FileTypeFilter, Lang, LockedBytes, NestedArchiveStack, NestedContainerCredentials, PqVault,
    SecureRandomAccessReader, SecureSeekSource, SecureSubRangeReader, SecureTfsStreamReader,
    SortColumn, UniversalArchive, ZipError, DEFAULT_VIEWER_MAX_RAM_BYTES,
    FALLBACK_DECRYPTED_FILENAME, SOS_TFS1_PAD_BYTE,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::i18n_gui::errors_ui::{format_error, format_io_error};
use crate::i18n_gui::{active_lang, explorer_ui};
use crate::state::BannerTone;

/// Maximum number of secondary passwords kept in the in-RAM session keyring.
const MAX_SECONDARY_PASSWORDS: usize = 32;
/// Safety cap on entries enumerated during recursive disk folder search.
const MAX_RECURSIVE_DISK_SCAN_ENTRIES: usize = 5_000;
/// Maximum directory depth for recursive disk search inside Explorer.
const MAX_RECURSIVE_DISK_SCAN_DEPTH: usize = 16;

/// Configurable auto-lock / RAM-wipe inactivity presets for [`SessionKeyring`] (`BLK-07B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExplorerAutoLockPreset {
    Min2,
    #[default]
    Min5,
    Min15,
    Off,
}

impl ExplorerAutoLockPreset {
    /// Returns the inactivity duration before automatic keyring lock/wipe, or `None` when disabled.
    #[must_use]
    pub const fn duration(self) -> Option<Duration> {
        match self {
            Self::Min2 => Some(Duration::from_mins(2)),
            Self::Min5 => Some(Duration::from_mins(5)),
            Self::Min15 => Some(Duration::from_mins(15)),
            Self::Off => None,
        }
    }

    /// Returns timeout in seconds, or `None` when disabled.
    #[must_use]
    pub const fn seconds(self) -> Option<u64> {
        match self {
            Self::Min2 => Some(120),
            Self::Min5 => Some(300),
            Self::Min15 => Some(900),
            Self::Off => None,
        }
    }

    /// Cycles `2 min -> 5 min -> 15 min -> Off -> 2 min`.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Min2 => Self::Min5,
            Self::Min5 => Self::Min15,
            Self::Min15 => Self::Off,
            Self::Off => Self::Min2,
        }
    }

    /// Concise localized toolbar label for `lang`.
    #[must_use]
    pub const fn label_for_lang(self, lang: Lang) -> &'static str {
        explorer_ui::autolock_preset_label(self, lang)
    }

    /// Concise Russian toolbar label.
    #[must_use]
    pub const fn label_ru(self) -> &'static str {
        self.label_for_lang(Lang::Ru)
    }
}

/// Smart in-RAM session keyring backed strictly by `VirtualLock` [`LockedBytes`] (`BLK-07B`).
///
/// Holds the session master password, optional `SendOtherSocials` PQ vault, optional `.age`
/// `X25519` secret key, and optional per-session secondary passwords for multi-password vaults.
/// All secrets are scrubbed deterministically on [`Self::lock_and_wipe`] and [`Drop`].
pub struct SessionKeyring {
    master_password: LockedBytes,
    pq_vault: Option<Arc<PqVault>>,
    age_identity: Option<LockedBytes>,
    secondary_passwords: Vec<LockedBytes>,
    locked: bool,
}

impl SessionKeyring {
    /// Initializes a session keyring from an optional master password (or `AGE-SECRET-KEY-1...`)
    /// and optional unlocked `SendOtherSocials` PQ vault.
    #[must_use]
    pub fn new(master_password: LockedBytes, pq_vault: Option<Arc<PqVault>>) -> Self {
        let age_identity = extract_age_identity_if_present(&master_password);
        Self {
            master_password,
            pq_vault,
            age_identity,
            secondary_passwords: Vec::new(),
            locked: false,
        }
    }

    /// Returns `true` when the session has been locked and all keys wiped from RAM.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Returns `true` when a non-empty master password is present in locked RAM.
    #[must_use]
    pub const fn has_master_password(&self) -> bool {
        !self.locked && !self.master_password.is_empty()
    }

    /// Returns `true` when Win32 `VirtualLock` succeeded on the master password page.
    #[must_use]
    pub const fn is_virtual_locked(&self) -> bool {
        self.master_password.is_locked()
    }

    /// Returns `true` when an unlocked `SendOtherSocials` PQ vault is attached.
    #[must_use]
    pub const fn has_pq_vault(&self) -> bool {
        !self.locked && self.pq_vault.is_some()
    }

    /// Returns `true` when an `.age` `X25519` secret identity is loaded.
    #[must_use]
    pub const fn has_age_identity(&self) -> bool {
        !self.locked && self.age_identity.is_some()
    }

    /// Returns number of cached per-session secondary passwords.
    #[must_use]
    pub const fn secondary_count(&self) -> usize {
        self.secondary_passwords.len()
    }

    /// Returns the master password bytes (empty when locked or unset).
    #[must_use]
    pub fn master_password_bytes(&self) -> &[u8] {
        if self.locked {
            &[]
        } else {
            self.master_password.as_bytes()
        }
    }

    /// Clones a locked copy of the master password for handoff to `SecureViewerWindow`.
    #[must_use]
    pub fn clone_master_password(&self) -> LockedBytes {
        if self.locked {
            LockedBytes::new_zeroed(0)
        } else {
            LockedBytes::from_slice(self.master_password.as_bytes())
        }
    }

    /// Returns the attached `SendOtherSocials` PQ vault if unlocked.
    #[must_use]
    pub fn pq_vault(&self) -> Option<Arc<PqVault>> {
        if self.locked {
            None
        } else {
            self.pq_vault.clone()
        }
    }

    /// Replaces the master password and unlocks the session.
    pub fn set_master_password(&mut self, pw: LockedBytes) {
        self.master_password.zeroize_in_place();
        if let Some(ref mut id) = self.age_identity {
            id.zeroize_in_place();
        }
        self.age_identity = extract_age_identity_if_present(&pw);
        self.master_password = pw;
        self.locked = false;
    }

    /// Stores a secondary password in locked RAM if not already present (constant-time dedup).
    pub fn add_secondary_password(&mut self, mut pw: LockedBytes) {
        if self.locked || pw.is_empty() {
            pw.zeroize_in_place();
            return;
        }
        if !self.master_password.is_empty()
            && ct_bytes_eq(self.master_password.as_bytes(), pw.as_bytes())
        {
            pw.zeroize_in_place();
            return;
        }
        if let Some(age_id) = extract_age_identity_if_present(&pw) {
            if let Some(ref mut old) = self.age_identity {
                old.zeroize_in_place();
            }
            self.age_identity = Some(age_id);
        }
        if self
            .secondary_passwords
            .iter()
            .any(|existing| ct_bytes_eq(existing.as_bytes(), pw.as_bytes()))
        {
            pw.zeroize_in_place();
            return;
        }
        if self.secondary_passwords.len() >= MAX_SECONDARY_PASSWORDS {
            if let Some(mut oldest) = self.secondary_passwords.first_mut().map(|slot| {
                let mut empty = LockedBytes::new_zeroed(0);
                core::mem::swap(slot, &mut empty);
                empty
            }) {
                oldest.zeroize_in_place();
            }
            if !self.secondary_passwords.is_empty() {
                let _ = self.secondary_passwords.remove(0);
            }
        }
        self.secondary_passwords.push(pw);
    }

    /// Returns ordered candidate passwords (optional explicit override first, then master, then
    /// secondary passwords, plus `.age` identity if distinct).
    #[must_use]
    pub fn candidate_passwords(&self, override_pw: Option<&[u8]>) -> Vec<LockedBytes> {
        let mut out = Vec::new();
        if let Some(ov) = override_pw {
            if !ov.is_empty() {
                out.push(LockedBytes::from_slice(ov));
            }
        }
        if self.locked {
            return out;
        }
        if !self.master_password.is_empty() {
            push_unique_candidate(&mut out, self.master_password.as_bytes());
        }
        for sec in &self.secondary_passwords {
            if !sec.is_empty() {
                push_unique_candidate(&mut out, sec.as_bytes());
            }
        }
        if let Some(ref age_id) = self.age_identity {
            if !age_id.is_empty() {
                push_unique_candidate(&mut out, age_id.as_bytes());
            }
        }
        out
    }

    /// Immediately zeroizes every password and key in RAM and marks the session locked.
    pub fn lock_and_wipe(&mut self) {
        self.master_password.zeroize_in_place();
        self.master_password = LockedBytes::new_zeroed(0);
        if let Some(ref mut id) = self.age_identity {
            id.zeroize_in_place();
        }
        self.age_identity = None;
        for pw in &mut self.secondary_passwords {
            pw.zeroize_in_place();
        }
        self.secondary_passwords.clear();
        self.pq_vault = None;
        self.locked = true;
    }
}

impl Drop for SessionKeyring {
    fn drop(&mut self) {
        self.lock_and_wipe();
    }
}

fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn push_unique_candidate(list: &mut Vec<LockedBytes>, candidate: &[u8]) {
    if !list
        .iter()
        .any(|existing| ct_bytes_eq(existing.as_bytes(), candidate))
    {
        list.push(LockedBytes::from_slice(candidate));
    }
}

fn extract_age_identity_if_present(pw: &LockedBytes) -> Option<LockedBytes> {
    let s = core::str::from_utf8(pw.as_bytes()).ok()?.trim();
    if s.starts_with("AGE-SECRET-KEY-1") {
        Some(LockedBytes::from_slice(s.as_bytes()))
    } else {
        None
    }
}

/// Visual container / content badge rendered on every Explorer row (`BLK-07B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplorerBadge {
    Folder,
    Tfs2,
    Tfs1,
    SosTfs1,
    Ssp1,
    Age,
    Zip,
    SevenZ,
    Tar,
    Rar,
    PlainFile,
}

impl ExplorerBadge {
    /// Short localized/technical badge label rendered inside the row pill.
    #[must_use]
    pub const fn label_for_lang(self, lang: Lang) -> &'static str {
        explorer_ui::badge_label(self, lang)
    }

    /// Short Russian/technical badge label rendered inside the row pill.
    #[must_use]
    pub const fn label_ru(self) -> &'static str {
        self.label_for_lang(Lang::Ru)
    }

    /// Semantic banner tone used to colorize the badge chip (all WCAG 2.1 AA >= 4.5:1).
    #[must_use]
    pub const fn tone(self) -> BannerTone {
        match self {
            Self::Tfs2 | Self::Age => BannerTone::Success,
            Self::Tfs1 | Self::SosTfs1 | Self::PlainFile => BannerTone::Warning,
            Self::Ssp1 | Self::Zip | Self::SevenZ | Self::Tar => BannerTone::Accent,
            Self::Rar => BannerTone::Error,
            Self::Folder => BannerTone::Neutral,
        }
    }
}

/// Underlying target backing a row in the Explorer right-pane file list.
#[derive(Clone, PartialEq, Eq)]
pub enum ExplorerRowSource {
    DiskDir(PathBuf),
    DiskFile {
        path: PathBuf,
        container: Option<ContainerKind>,
        archive_format: Option<ArchiveFormat>,
    },
    ArchiveDir {
        full_path: Zeroizing<String>,
    },
    ArchiveEntry {
        entry_index: usize,
        full_path: Zeroizing<String>,
        encryption: ArchiveEntryEncryption,
        direct_streamable: bool,
    },
}

/// Single row rendered in the Explorer right-pane list (all decrypted strings in `Zeroizing`).
#[derive(Clone, PartialEq, Eq)]
pub struct ExplorerRow {
    pub display_name: Zeroizing<String>,
    pub badge: ExplorerBadge,
    pub content_kind: ContentKind,
    pub size_bytes: u64,
    pub modified_unix_secs: Option<i64>,
    pub is_dir: bool,
    pub source: ExplorerRowSource,
}

impl ExplorerRow {
    /// Scrubs all `Zeroizing` strings stored in this row.
    pub fn zeroize_names(&mut self) {
        self.display_name.zeroize();
        match &mut self.source {
            ExplorerRowSource::ArchiveDir { full_path }
            | ExplorerRowSource::ArchiveEntry { full_path, .. } => full_path.zeroize(),
            ExplorerRowSource::DiskDir(_) | ExplorerRowSource::DiskFile { .. } => {}
        }
    }
}

/// Interactive jump destination for breadcrumbs, left-pane folder tree, and Back history.
#[derive(Clone, PartialEq, Eq)]
pub enum BreadcrumbTarget {
    DiskDir(PathBuf),
    ArchiveFrame {
        frame_idx: usize,
        virtual_dir: Zeroizing<String>,
    },
}

impl BreadcrumbTarget {
    /// Deterministically zeroizes any decrypted archive virtual directory path.
    pub fn zeroize_secrets(&mut self) {
        if let Self::ArchiveFrame {
            ref mut virtual_dir,
            ..
        } = self
        {
            virtual_dir.zeroize();
        }
    }
}

/// Single clickable segment rendered in the Explorer breadcrumb bar.
#[derive(Clone, PartialEq, Eq)]
pub struct BreadcrumbSegment {
    pub label: Zeroizing<String>,
    pub target: BreadcrumbTarget,
}

/// Single row rendered in the Explorer left-pane collapsible folder tree.
#[derive(Clone, PartialEq, Eq)]
pub struct TreeNode {
    pub label: Zeroizing<String>,
    pub depth: usize,
    pub is_active: bool,
    pub target: BreadcrumbTarget,
}

/// Active archive navigation context when Explorer has drilled into an encrypted or plain archive.
pub struct OpenArchiveContext {
    pub outer_path: PathBuf,
    pub outer_container: Option<ContainerKind>,
    pub outer_label: Zeroizing<String>,
    pub stack: NestedArchiveStack,
    pub weak_cipher_seen: bool,
}

impl Drop for OpenArchiveContext {
    fn drop(&mut self) {
        self.outer_label.zeroize();
        self.stack.wipe_all();
    }
}

/// Result of attempting to open an archive or extract an archive entry.
pub enum ArchiveActionOutcome<T> {
    Ready(T),
    NeedsPassword {
        reason_fn: fn(Lang) -> &'static str,
    },
    /// Unauthenticated legacy `TFS1`/`SosTfs1` container requires explicit user opt-in (`CRT-03`).
    NeedsLegacyTfs1OptIn,
    /// Weak legacy PKWARE `ZipCrypto` entry requires explicit user opt-in (`CRT-14`).
    NeedsWeakZipCryptoOptIn,
    Failed {
        message_ru: Zeroizing<String>,
    },
}

/// Extracted payload for opening an archive entry inside `SecureViewerWindow`.
pub enum ExtractedViewerPayload {
    LockedBytes(LockedBytes),
    StreamingSubRange(SecureSubRangeReader<SecureSeekSource>),
}

/// Fully prepared in-RAM archive entry passed to `SecureViewerWindow`.
pub struct PreparedArchiveViewerItem {
    pub inner_name: Zeroizing<String>,
    pub content_kind: ContentKind,
    pub payload: ExtractedViewerPayload,
    /// Effective cryptographic container kind after accounting for the active archive frame,
    /// any unauthenticated ancestor layer, and any unwrapped single encrypted container (`KB-08-02`).
    pub effective_container: Option<ContainerKind>,
    /// `true` ONLY when the active envelope and unwrapped layer are cryptographically authenticated
    /// (`TFS2` / `SSP1` / `.age`) with zero unauthenticated `TFS1` / `SosTfs1` / plain layers.
    pub authenticated: bool,
    /// `true` when viewing a plain (unencrypted) entry inside an unencrypted opt-in archive.
    pub is_plain_archive: bool,
    /// `true` ONLY when `extract_raw_archive_entry` reported a real legacy PKWARE `ZipCrypto`
    /// weak-cipher warning (`CRT-14`, `KB-15A2R1-01`). Strictly `false` for plain opt-in
    /// archives, legacy `TFS1`/`SosTfs1`, and Store media streams.
    pub is_weak_zipcrypto: bool,
    pub weak_banner: Option<&'static str>,
    /// Present when an encrypted container (`TFS2`/`TFS1`/`SosTfs1`/`Ssp1`/`Age`) inside the
    /// archive was transparently unwrapped in `VirtualLock` RAM (forces read-only Viewer).
    pub unwrapped_container: Option<ContainerKind>,
}

/// Outcome of activating an archive entry for viewing or transparent nested encrypted container
/// promotion.
pub enum ArchiveViewerOpenResult {
    /// Entry payload is ready to be opened in `SecureViewerWindow`.
    ViewerItem(Box<PreparedArchiveViewerItem>),
    /// Entry's unwrapped payload was a browsable archive (`.zip`/`.7z`/`.tar.*`, e.g. from `.ssp`
    /// or extensionless magic-detected blob) and has been pushed onto `NestedArchiveStack`.
    EnteredNestedArchive {
        unwrapped_container: Option<ContainerKind>,
    },
}

/// Read-only observable summary of `ExplorerModel` for UI painting & Win32 tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerLocationSummary {
    pub in_archive: bool,
    pub archive_format: Option<ArchiveFormat>,
    pub archive_nesting_depth: usize,
    pub is_plain_archive: bool,
    pub outer_container: Option<ContainerKind>,
    pub row_count: usize,
    pub tree_node_count: usize,
    pub breadcrumb_count: usize,
    pub ram_budget_used_bytes: u64,
}

#[derive(Debug, Default, Clone, Copy)]
struct ExplorerLegacyOptIn {
    legacy_tfs1: bool,
    weak_zipcrypto: bool,
}

/// Pure-Rust state machine backing the Unified Zero-Trace Secure File Manager (`BLK-07B`).
pub struct ExplorerModel {
    root_disk_dir: PathBuf,
    current_disk_dir: PathBuf,
    archive_ctx: Option<Box<OpenArchiveContext>>,
    history_back: Vec<BreadcrumbTarget>,
    search_query: Zeroizing<String>,
    search_recursive: bool,
    type_filter: FileTypeFilter,
    sort_column: SortColumn,
    sort_descending: bool,
    rows: Vec<ExplorerRow>,
    tree_nodes: Vec<TreeNode>,
    breadcrumbs: Vec<BreadcrumbSegment>,
    selected_row: usize,
    scroll_row: usize,
    tree_scroll_row: usize,
    keyring: SessionKeyring,
    ram_budget: Arc<ArchiveRamBudget>,
    legacy_opt_in: ExplorerLegacyOptIn,
    lang: Lang,
    last_status_tone: BannerTone,
    last_status_text: Zeroizing<String>,
}

impl ExplorerModel {
    /// Creates a new Explorer model rooted at `root_disk_dir` with the supplied [`SessionKeyring`].
    #[must_use]
    pub fn new(root_disk_dir: PathBuf, keyring: SessionKeyring) -> Self {
        Self::new_for_lang(root_disk_dir, keyring, active_lang())
    }

    /// Creates a new Explorer model with explicit GUI locale `lang`.
    #[must_use]
    pub fn new_for_lang(root_disk_dir: PathBuf, keyring: SessionKeyring, lang: Lang) -> Self {
        let mut model = Self::new_deferred_for_lang(root_disk_dir, keyring, lang);
        model.refresh();
        model
    }

    /// Creates a new Explorer model without immediately enumerating `root_disk_dir` on disk.
    ///
    /// Used when Explorer opens directly into an encrypted archive file so sibling files in the
    /// parent directory are not scanned unless the user navigates up to disk (`KB-11-01`).
    #[must_use]
    pub fn new_deferred(root_disk_dir: PathBuf, keyring: SessionKeyring) -> Self {
        Self::new_deferred_for_lang(root_disk_dir, keyring, active_lang())
    }

    /// Creates a deferred Explorer model with explicit GUI locale `lang`.
    #[must_use]
    pub fn new_deferred_for_lang(
        root_disk_dir: PathBuf,
        keyring: SessionKeyring,
        lang: Lang,
    ) -> Self {
        Self {
            current_disk_dir: root_disk_dir.clone(),
            root_disk_dir,
            archive_ctx: None,
            history_back: Vec::new(),
            search_query: Zeroizing::new(String::with_capacity(264)),
            search_recursive: false,
            type_filter: FileTypeFilter::All,
            sort_column: SortColumn::Name,
            sort_descending: false,
            rows: Vec::new(),
            tree_nodes: Vec::new(),
            breadcrumbs: Vec::new(),
            selected_row: 0,
            scroll_row: 0,
            tree_scroll_row: 0,
            keyring,
            ram_budget: Arc::new(ArchiveRamBudget::default_budget()),
            legacy_opt_in: ExplorerLegacyOptIn::default(),
            lang,
            last_status_tone: BannerTone::Neutral,
            last_status_text: Zeroizing::new(String::new()),
        }
    }

    /// Returns the active GUI locale of this Explorer model.
    #[must_use]
    pub const fn lang(&self) -> Lang {
        self.lang
    }

    /// Updates the GUI locale used by subsequent Explorer messages and Format sorting.
    pub const fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
    }

    /// Returns whether explicit opt-in to open unauthenticated legacy `TFS1`/`SosTfs1` is active (`CRT-03`).
    #[must_use]
    pub const fn allow_legacy_tfs1(&self) -> bool {
        self.legacy_opt_in.legacy_tfs1
    }

    /// Sets explicit opt-in to open unauthenticated legacy `TFS1`/`SosTfs1` containers (`CRT-03`).
    pub const fn set_allow_legacy_tfs1(&mut self, allow: bool) {
        self.legacy_opt_in.legacy_tfs1 = allow;
    }

    /// Returns whether explicit opt-in to decrypt weak legacy PKWARE `ZipCrypto` is active (`CRT-14`).
    #[must_use]
    pub const fn allow_weak_zipcrypto(&self) -> bool {
        self.legacy_opt_in.weak_zipcrypto
    }

    /// Sets explicit opt-in to decrypt weak legacy PKWARE `ZipCrypto` entries across open frames (`CRT-14`).
    pub fn set_allow_weak_zipcrypto(&mut self, allow: bool) {
        self.legacy_opt_in.weak_zipcrypto = allow;
        if let Some(ref mut ctx) = self.archive_ctx {
            ctx.stack.set_allow_weak_zipcrypto(allow);
        }
    }

    /// Returns the shared keyring reference.
    #[must_use]
    pub const fn keyring(&self) -> &SessionKeyring {
        &self.keyring
    }

    /// Returns a mutable reference to the session keyring.
    pub const fn keyring_mut(&mut self) -> &mut SessionKeyring {
        &mut self.keyring
    }

    /// Returns current disk directory (even while viewing an archive inside it).
    #[must_use]
    pub fn current_disk_dir(&self) -> &Path {
        &self.current_disk_dir
    }

    /// Returns the active archive context when browsing inside an archive.
    #[must_use]
    pub fn archive_context(&self) -> Option<&OpenArchiveContext> {
        self.archive_ctx.as_deref()
    }

    /// Returns rows currently displayed in the right-pane file list.
    #[must_use]
    pub fn rows(&self) -> &[ExplorerRow] {
        &self.rows
    }

    /// Returns nodes currently displayed in the left-pane folder tree.
    #[must_use]
    pub fn tree_nodes(&self) -> &[TreeNode] {
        &self.tree_nodes
    }

    /// Returns clickable breadcrumb segments for the top navigation bar.
    #[must_use]
    pub fn breadcrumbs(&self) -> &[BreadcrumbSegment] {
        &self.breadcrumbs
    }

    /// Returns currently highlighted row index.
    #[must_use]
    pub const fn selected_row(&self) -> usize {
        self.selected_row
    }

    /// Returns currently highlighted row metadata.
    #[must_use]
    pub fn selected_item(&self) -> Option<&ExplorerRow> {
        self.rows.get(self.selected_row)
    }

    /// Returns top visible row index in the right pane.
    #[must_use]
    pub const fn scroll_row(&self) -> usize {
        self.scroll_row
    }

    /// Returns top visible row index in the left tree pane.
    #[must_use]
    pub const fn tree_scroll_row(&self) -> usize {
        self.tree_scroll_row
    }

    /// Returns current in-RAM search query (`Zeroizing`).
    #[must_use]
    pub fn search_query(&self) -> &str {
        self.search_query.as_str()
    }

    /// Returns whether recursive subfolder search is enabled.
    #[must_use]
    pub const fn search_recursive(&self) -> bool {
        self.search_recursive
    }

    /// Returns active [`FileTypeFilter`].
    #[must_use]
    pub const fn type_filter(&self) -> FileTypeFilter {
        self.type_filter
    }

    /// Returns active [`SortColumn`] and whether sorting is descending.
    #[must_use]
    pub const fn sort_state(&self) -> (SortColumn, bool) {
        (self.sort_column, self.sort_descending)
    }

    /// Returns `true` when Back (`Alt+Left`) navigation history is available.
    #[must_use]
    pub const fn can_go_back(&self) -> bool {
        !self.history_back.is_empty()
    }

    /// Returns `true` when Up (`Backspace`) navigation is possible.
    #[must_use]
    pub fn can_go_up(&self) -> bool {
        if self.archive_ctx.is_some() {
            return true;
        }
        self.current_disk_dir.parent().is_some()
    }

    /// Returns the last status banner tone and zeroizing message.
    #[must_use]
    pub fn status_banner(&self) -> (BannerTone, &str) {
        (self.last_status_tone, self.last_status_text.as_str())
    }

    /// Sets the transient status message in `Zeroizing` memory.
    pub fn set_status(&mut self, tone: BannerTone, msg: &str) {
        self.last_status_tone = tone;
        self.last_status_text.zeroize();
        self.last_status_text.clear();
        if msg.len() > self.last_status_text.capacity() {
            self.last_status_text = Zeroizing::new(String::with_capacity(msg.len()));
        }
        self.last_status_text.push_str(msg);
    }

    /// Zeroizes and clears the transient status message and resets tone to [`BannerTone::Neutral`].
    pub fn clear_status_zeroizing(&mut self) {
        self.last_status_tone = BannerTone::Neutral;
        self.last_status_text.zeroize();
        self.last_status_text.clear();
    }

    /// Deterministically zeroizes and removes all [`BreadcrumbTarget::ArchiveFrame`] entries from
    /// Back history whose `frame_idx >= max_frame_count` (`0` purges every archive frame, `KB-09-R4-01`).
    pub fn prune_archive_history(&mut self, max_frame_count: usize) {
        let mut kept = Vec::with_capacity(self.history_back.len());
        for mut item in self.history_back.drain(..) {
            let should_drop = matches!(
                item,
                BreadcrumbTarget::ArchiveFrame { frame_idx, .. } if frame_idx >= max_frame_count
            );
            if should_drop {
                item.zeroize_secrets();
            } else {
                kept.push(item);
            }
        }
        self.history_back = kept;
    }

    /// Deterministically zeroizes every archive virtual path and clears the entire Back history.
    pub fn clear_history_zeroizing(&mut self) {
        for item in &mut self.history_back {
            item.zeroize_secrets();
        }
        self.history_back.clear();
    }

    /// Returns the count of [`BreadcrumbTarget::ArchiveFrame`] entries currently in Back history
    /// (exposes zero decrypted virtual paths; used by regression tests).
    #[must_use]
    pub fn archive_history_count(&self) -> usize {
        self.history_back
            .iter()
            .filter(|t| matches!(t, BreadcrumbTarget::ArchiveFrame { .. }))
            .count()
    }

    /// Returns any mandatory persistent security banner for the current archive envelope in `self.lang`.
    #[must_use]
    pub fn persistent_banner(&self) -> Option<(BannerTone, &'static str)> {
        self.persistent_banner_for_lang(self.lang)
    }

    /// Returns any mandatory persistent security banner for the current archive envelope in `lang`.
    #[must_use]
    pub fn persistent_banner_for_lang(&self, lang: Lang) -> Option<(BannerTone, &'static str)> {
        let ctx = self.archive_ctx.as_deref()?;
        if ctx.weak_cipher_seen {
            return Some((BannerTone::Warning, weak_zipcrypto_banner(lang)));
        }
        let frame = ctx.stack.current()?;
        if let Some(msg) = archive_open_mode_banner(frame.archive.open_mode(), lang) {
            return Some((BannerTone::Warning, msg));
        }
        // Propagate unauthenticated TFS1 / SosTfs1 warning from any ancestor layer too (`KB-08-02`).
        for ancestor in ctx.stack.frames().iter().rev() {
            if matches!(
                ancestor.archive.open_mode(),
                ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs1 | ContainerKind::SosTfs1)
            ) {
                if let Some(msg) = archive_open_mode_banner(ancestor.archive.open_mode(), lang) {
                    return Some((BannerTone::Warning, msg));
                }
            }
        }
        if frame
            .archive
            .entries()
            .iter()
            .any(|e| e.encryption.is_weak_legacy())
        {
            return Some((BannerTone::Warning, weak_zipcrypto_banner(lang)));
        }
        None
    }

    /// Returns any mandatory persistent security banner in Russian (compat helper).
    #[must_use]
    pub fn persistent_banner_ru(&self) -> Option<(BannerTone, &'static str)> {
        self.persistent_banner_for_lang(Lang::Ru)
    }

    /// Produces a read-only summary snapshot (zero decrypted filenames exposed).
    #[must_use]
    pub fn location_summary(&self) -> ExplorerLocationSummary {
        let (in_archive, archive_format, archive_nesting_depth, is_plain_archive, outer_container) =
            self.archive_ctx
                .as_deref()
                .map_or((false, None, 0, false, None), |ctx| {
                    let cur = ctx.stack.current();
                    (
                        true,
                        cur.map(|f| f.archive.format()),
                        ctx.stack.nesting_depth(),
                        cur.is_some_and(|f| f.archive.open_mode().is_plain_unencrypted()),
                        ctx.outer_container,
                    )
                });
        ExplorerLocationSummary {
            in_archive,
            archive_format,
            archive_nesting_depth,
            is_plain_archive,
            outer_container,
            row_count: self.rows.len(),
            tree_node_count: self.tree_nodes.len(),
            breadcrumb_count: self.breadcrumbs.len(),
            ram_budget_used_bytes: self.ram_budget.used(),
        }
    }

    /// Updates the in-RAM search query and refreshes the right-pane list instantaneously.
    pub fn set_search_query(&mut self, query: &str) {
        self.search_query.zeroize();
        self.search_query.clear();
        if query.len() > self.search_query.capacity() {
            self.search_query = Zeroizing::new(String::with_capacity(query.len().max(264)));
        }
        self.search_query.push_str(query);
        self.selected_row = 0;
        self.scroll_row = 0;
        self.refresh_rows_only();
    }

    /// Appends one character to the `Zeroizing` in-RAM search box.
    pub fn push_search_char(&mut self, ch: char) {
        if self.search_query.len() < 240 {
            self.search_query.push(ch);
            self.selected_row = 0;
            self.scroll_row = 0;
            self.refresh_rows_only();
        }
    }

    /// Deletes the last character from the `Zeroizing` in-RAM search box.
    pub fn pop_search_char(&mut self) {
        if self.search_query.pop().is_some() {
            self.selected_row = 0;
            self.scroll_row = 0;
            self.refresh_rows_only();
        }
    }

    /// Clears and zeroizes the in-RAM search query.
    pub fn clear_search(&mut self) {
        self.search_query.zeroize();
        self.search_query.clear();
        self.selected_row = 0;
        self.scroll_row = 0;
        self.refresh_rows_only();
    }

    /// Toggles recursive subfolder search mode.
    pub fn toggle_search_recursive(&mut self) {
        self.search_recursive = !self.search_recursive;
        self.selected_row = 0;
        self.scroll_row = 0;
        self.refresh_rows_only();
    }

    /// Sets the active [`FileTypeFilter`] and refreshes visible rows.
    pub fn set_type_filter(&mut self, filter: FileTypeFilter) {
        self.type_filter = filter;
        self.selected_row = 0;
        self.scroll_row = 0;
        self.refresh_rows_only();
    }

    /// Cycles through `All -> Text -> Photos -> Documents -> Media -> Archives -> All`.
    pub fn cycle_type_filter(&mut self) {
        let next = match self.type_filter {
            FileTypeFilter::All => FileTypeFilter::Text,
            FileTypeFilter::Text => FileTypeFilter::Photos,
            FileTypeFilter::Photos => FileTypeFilter::Documents,
            FileTypeFilter::Documents => FileTypeFilter::Media,
            FileTypeFilter::Media => FileTypeFilter::Archives,
            FileTypeFilter::Archives => FileTypeFilter::All,
        };
        self.set_type_filter(next);
    }

    /// Sets sorting column (toggling asc/desc if clicking the already active column).
    pub fn click_sort_column(&mut self, col: SortColumn) {
        if self.sort_column == col {
            self.sort_descending = !self.sort_descending;
        } else {
            self.sort_column = col;
            self.sort_descending = false;
        }
        self.refresh_rows_only();
    }

    /// Cycles sorting column (`Name -> Size -> Modified -> Format -> Name`).
    pub fn cycle_sort_column(&mut self) {
        let next = match self.sort_column {
            SortColumn::Name => SortColumn::Size,
            SortColumn::Size => SortColumn::Modified,
            SortColumn::Modified => SortColumn::Format,
            SortColumn::Format => SortColumn::Name,
        };
        self.sort_column = next;
        self.sort_descending = false;
        self.refresh_rows_only();
    }

    /// Moves file-list selection by `delta` and keeps it scrolled into `visible_rows`.
    pub fn move_selection(&mut self, delta: isize, visible_rows: usize) {
        if self.rows.is_empty() {
            self.selected_row = 0;
            self.scroll_row = 0;
            return;
        }
        let max_idx = self.rows.len() - 1;
        let next = if delta < 0 {
            self.selected_row.saturating_sub(delta.unsigned_abs())
        } else {
            self.selected_row
                .saturating_add(delta.unsigned_abs())
                .min(max_idx)
        };
        self.select_row(next, visible_rows);
    }

    /// Selects exact row index `idx` and adjusts scroll position.
    pub fn select_row(&mut self, idx: usize, visible_rows: usize) {
        if self.rows.is_empty() {
            self.selected_row = 0;
            self.scroll_row = 0;
            return;
        }
        self.selected_row = idx.min(self.rows.len() - 1);
        let vis = visible_rows.max(1);
        if self.selected_row < self.scroll_row {
            self.scroll_row = self.selected_row;
        } else if self.selected_row >= self.scroll_row.saturating_add(vis) {
            self.scroll_row = self.selected_row.saturating_add(1).saturating_sub(vis);
        }
    }

    /// Scrolls the right-pane list by signed line delta.
    pub fn scroll_rows_by(&mut self, delta: isize, visible_rows: usize) {
        let max_scroll = self.rows.len().saturating_sub(visible_rows.max(1));
        self.scroll_row = apply_signed(self.scroll_row, delta, max_scroll);
    }

    /// Scrolls the left-pane folder tree by signed line delta.
    pub fn scroll_tree_by(&mut self, delta: isize, visible_rows: usize) {
        let max_scroll = self.tree_nodes.len().saturating_sub(visible_rows.max(1));
        self.tree_scroll_row = apply_signed(self.tree_scroll_row, delta, max_scroll);
    }

    /// Records the current location onto the Back stack (capped at 64 entries).
    fn push_history(&mut self) {
        let cur = self.current_target();
        self.push_history_target(cur);
    }

    /// Records a specific prior location onto the Back stack (capped at 64 entries).
    fn push_history_target(&mut self, mut target: BreadcrumbTarget) {
        if self.history_back.last() == Some(&target) {
            target.zeroize_secrets();
            return;
        }
        if self.history_back.len() >= 64 {
            let mut oldest = self.history_back.remove(0);
            oldest.zeroize_secrets();
        }
        self.history_back.push(target);
    }

    fn current_target(&self) -> BreadcrumbTarget {
        self.archive_ctx.as_ref().map_or_else(
            || BreadcrumbTarget::DiskDir(self.current_disk_dir.clone()),
            |ctx| {
                let idx = ctx.stack.nesting_depth();
                let dir = ctx
                    .stack
                    .current()
                    .map_or_else(|| Zeroizing::new(String::new()), |f| f.current_dir.clone());
                BreadcrumbTarget::ArchiveFrame {
                    frame_idx: idx,
                    virtual_dir: dir,
                }
            },
        )
    }

    /// Navigates into a disk directory, closing and wiping any open archive RAM immediately.
    pub fn navigate_disk_dir(&mut self, dir: PathBuf) {
        let lang = self.lang;
        if let Err(err) = pccryptor_core::validate_path_ancestors_no_symlinks(&dir) {
            match err {
                CryptoError::SymlinkRejected { .. } => {
                    self.set_status(BannerTone::Error, explorer_ui::symlink_nav_denied(lang));
                }
                _ => {
                    self.set_status(BannerTone::Error, explorer_ui::dir_not_found(lang));
                }
            }
            return;
        }
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            if is_reparse_or_symlink(&meta) {
                self.set_status(BannerTone::Error, explorer_ui::symlink_nav_denied(lang));
                return;
            }
            if !meta.is_dir() {
                return;
            }
        } else {
            self.set_status(BannerTone::Error, explorer_ui::dir_not_found(lang));
            return;
        }
        if self.archive_ctx.is_none() {
            self.push_history();
        } else if self.current_disk_dir != dir {
            // Leaving an open archive to a different disk folder: never push the wiped
            // `ArchiveFrame` onto Back history (`KB-09-R4-01`).
            self.push_history_target(BreadcrumbTarget::DiskDir(self.current_disk_dir.clone()));
        }
        self.close_archive_wipe_ram();
        self.current_disk_dir = dir;
        if !self.current_disk_dir.starts_with(&self.root_disk_dir) {
            self.root_disk_dir = self.current_disk_dir.clone();
        }
        self.selected_row = 0;
        self.scroll_row = 0;
        self.refresh();
    }

    /// Navigates into a virtual folder inside the currently open archive frame.
    pub fn navigate_archive_dir(&mut self, virtual_dir: &str) {
        if self.archive_ctx.is_none() {
            return;
        }
        self.push_history();
        if let Some(ref mut ctx) = self.archive_ctx {
            if let Some(frame) = ctx.stack.current_mut() {
                frame.current_dir.zeroize();
                frame.current_dir = Zeroizing::new(virtual_dir.trim_matches('/').to_owned());
            }
        }
        self.selected_row = 0;
        self.scroll_row = 0;
        self.refresh();
    }

    /// Jumps directly to a clicked breadcrumb segment or tree node, wiping popped archive RAM.
    pub fn jump_to_target(&mut self, mut target: BreadcrumbTarget) {
        if target == self.current_target() {
            target.zeroize_secrets();
            return;
        }
        match target {
            BreadcrumbTarget::DiskDir(dir) => self.navigate_disk_dir(dir),
            BreadcrumbTarget::ArchiveFrame {
                frame_idx,
                mut virtual_dir,
            } => {
                let Some(cur_depth) = self
                    .archive_ctx
                    .as_deref()
                    .map(|ctx| ctx.stack.nesting_depth())
                else {
                    virtual_dir.zeroize();
                    return;
                };
                // Only record prior location when staying in the same or deeper frame; never push
                // a popped child `ArchiveFrame` onto `history_back` (`KB-09-R4-01`).
                if cur_depth <= frame_idx {
                    self.push_history();
                }
                let remaining_frames = if let Some(ref mut ctx) = self.archive_ctx {
                    ctx.stack.truncate_to_frame(frame_idx);
                    if let Some(frame) = ctx.stack.current_mut() {
                        frame.current_dir.zeroize();
                        frame.current_dir =
                            Zeroizing::new(virtual_dir.trim_matches('/').to_owned());
                    }
                    ctx.stack.frames().len()
                } else {
                    0
                };
                virtual_dir.zeroize();
                self.prune_archive_history(remaining_frames);
                self.selected_row = 0;
                self.scroll_row = 0;
                self.refresh();
            }
        }
    }

    /// Navigates one level up (`virtual_dir -> parent -> parent archive -> disk folder -> parent dir`),
    /// wiping archive RAM completely whenever popping out of an archive boundary.
    pub fn go_up(&mut self) -> bool {
        let archive_nav = self.archive_ctx.as_deref().map(|ctx| {
            let cur_dir = ctx.stack.current().map_or_else(
                || Zeroizing::new(String::new()),
                |f| Zeroizing::new(f.current_dir.as_str().to_owned()),
            );
            (cur_dir, ctx.stack.nesting_depth())
        });
        if let Some((cur_dir, depth)) = archive_nav {
            if !cur_dir.is_empty() {
                let parent =
                    Zeroizing::new(cur_dir.rsplit_once('/').map_or("", |(p, _)| p).to_owned());
                self.navigate_archive_dir(parent.as_str());
                return true;
            }
            if depth > 0 {
                // Popping a nested child archive: never push popped child onto `history_back`,
                // and purge every stale history entry pointing to popped frames (`KB-09-R4-01`).
                let remaining_frames = if let Some(ref mut ctx) = self.archive_ctx {
                    let _ = ctx.stack.pop_child();
                    ctx.stack.frames().len()
                } else {
                    0
                };
                self.prune_archive_history(remaining_frames);
                self.selected_row = 0;
                self.scroll_row = 0;
                self.refresh();
                self.set_status(
                    BannerTone::Neutral,
                    explorer_ui::nested_arch_closed(self.lang),
                );
                return true;
            }
            // Leaving root archive back to its containing disk folder: wipe archive RAM completely
            // without pushing an `ArchiveFrame` onto `history_back` (`KB-09-R4-01`).
            self.close_archive_wipe_ram();
            self.selected_row = 0;
            self.scroll_row = 0;
            self.refresh();
            self.set_status(BannerTone::Neutral, explorer_ui::arch_closed(self.lang));
            return true;
        }

        let Some(parent) = self.current_disk_dir.parent().map(Path::to_path_buf) else {
            return false;
        };
        self.navigate_disk_dir(parent);
        true
    }

    /// Navigates back in session history (`Alt+Left`), wiping archive RAM if leaving an archive.
    pub fn go_back(&mut self) -> bool {
        let Some(prev) = self.history_back.pop() else {
            return false;
        };
        match prev {
            BreadcrumbTarget::DiskDir(dir) => {
                self.close_archive_wipe_ram();
                self.current_disk_dir = dir;
                self.selected_row = 0;
                self.scroll_row = 0;
                self.refresh();
            }
            BreadcrumbTarget::ArchiveFrame {
                frame_idx,
                virtual_dir,
            } => {
                let remaining_frames = self.archive_ctx.as_mut().and_then(|ctx| {
                    if frame_idx < ctx.stack.frames().len() {
                        ctx.stack.truncate_to_frame(frame_idx);
                        if let Some(frame) = ctx.stack.current_mut() {
                            frame.current_dir.zeroize();
                            frame.current_dir = virtual_dir;
                        }
                        Some(ctx.stack.frames().len())
                    } else {
                        None
                    }
                });
                if let Some(frames_len) = remaining_frames {
                    self.prune_archive_history(frames_len);
                } else {
                    self.close_archive_wipe_ram();
                }
                self.selected_row = 0;
                self.scroll_row = 0;
                self.refresh();
            }
        }
        true
    }

    /// Opens an archive on disk (encrypted `TFS2`/`TFS1`/`SosTfs1`/`SSP1`/`.age` OR plain opt-in
    /// `.zip`/`.7z`/`.tar.*`), entering its virtual folder tree via the same breadcrumbs.
    pub fn open_disk_archive(
        &mut self,
        path: &Path,
        override_pw: Option<&[u8]>,
        cache_override_in_keyring: bool,
    ) -> ArchiveActionOutcome<()> {
        let lang = self.lang;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if is_reparse_or_symlink(&meta) {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(explorer_ui::symlinks_forbidden(lang))),
                };
            }
        }
        let container = detect_container_kind(path).ok();
        let outer_name = Zeroizing::new(path.file_name().map_or_else(
            || String::from("archive"),
            |n| n.to_string_lossy().into_owned(),
        ));

        if container.is_none() {
            return self.open_plain_disk_archive(
                path,
                &outer_name,
                override_pw,
                cache_override_in_keyring,
            );
        }

        let Some(kind) = container else {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::unknown_container(lang))),
            };
        };

        self.open_encrypted_disk_archive(
            path,
            kind,
            &outer_name,
            override_pw,
            cache_override_in_keyring,
        )
    }

    fn open_plain_disk_archive(
        &mut self,
        path: &Path,
        outer_name: &str,
        override_pw: Option<&[u8]>,
        cache_override: bool,
    ) -> ArchiveActionOutcome<()> {
        let lang = self.lang;
        let sniff = match sniff_file_prefix(path) {
            Ok(buf) => buf,
            Err(err) => {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(format_error(&err, lang)),
                };
            }
        };
        let fmt = detect_archive_format(outer_name, &sniff);
        if fmt == Some(ArchiveFormat::RarUnsupported) {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(rar_unsupported_notice(lang))),
            };
        }
        let Some(_) = fmt else {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::unsupported_archive(lang))),
            };
        };

        let candidates = self.keyring.candidate_passwords(override_pw);
        // Try opening without password first, then cached/override passwords for encrypted .7z headers.
        let mut try_list: Vec<Option<LockedBytes>> = vec![None];
        for c in candidates {
            try_list.push(Some(c));
        }

        let mut last_err: Option<ArchiveError> = None;
        for pw_opt in try_list {
            let source = match SecureSeekSource::open_plain_file(path) {
                Ok(src) => src,
                Err(err) => {
                    return ArchiveActionOutcome::Failed {
                        message_ru: Zeroizing::new(format_error(&err, lang)),
                    };
                }
            };
            let pw_slice = pw_opt.as_ref().map(LockedBytes::as_bytes);
            let plain_limits = ArchiveLimits {
                allow_weak_zipcrypto: self.legacy_opt_in.weak_zipcrypto,
                ..ArchiveLimits::default()
            };
            match UniversalArchive::open(
                source,
                outer_name,
                pw_slice,
                ArchiveOpenMode::PlainOptIn,
                plain_limits,
                Arc::clone(&self.ram_budget),
                None,
            ) {
                Ok(archive) => {
                    if cache_override {
                        if let Some(ov) = override_pw {
                            self.keyring
                                .add_secondary_password(LockedBytes::from_slice(ov));
                        }
                    }
                    self.install_opened_archive(path, None, outer_name, archive);
                    return ArchiveActionOutcome::Ready(());
                }
                Err(ArchiveError::PasswordRequired | ArchiveError::WrongPassword) => {
                    last_err = Some(ArchiveError::PasswordRequired);
                }
                Err(err) => {
                    return ArchiveActionOutcome::Failed {
                        message_ru: format_archive_error(&err, lang),
                    };
                }
            }
        }

        if matches!(last_err, Some(ArchiveError::PasswordRequired)) {
            return ArchiveActionOutcome::NeedsPassword {
                reason_fn: explorer_ui::prompt_plain_arch_pw,
            };
        }
        ArchiveActionOutcome::Failed {
            message_ru: Zeroizing::new(String::from(explorer_ui::err_open_archive(lang))),
        }
    }

    fn open_encrypted_disk_archive(
        &mut self,
        path: &Path,
        kind: ContainerKind,
        outer_name: &str,
        override_pw: Option<&[u8]>,
        cache_override: bool,
    ) -> ArchiveActionOutcome<()> {
        let lang = self.lang;
        if kind == ContainerKind::Ssp1 {
            return self.open_ssp1_disk_archive(path, outer_name, override_pw, cache_override);
        }
        let candidates = self.keyring.candidate_passwords(override_pw);
        if candidates.is_empty() {
            return ArchiveActionOutcome::NeedsPassword {
                reason_fn: explorer_ui::prompt_enc_arch_pw,
            };
        }

        let stripped = strip_outer_encrypted_suffixes(outer_name);
        let mut saw_outer_auth_err = false;
        let mut saw_inner_auth_err = false;
        let mut last_err: Option<Zeroizing<String>> = None;

        for outer_pw in &candidates {
            let outer_source = match open_outer_container_source(
                path,
                kind,
                outer_pw.as_bytes(),
                self.legacy_opt_in.legacy_tfs1,
                self.legacy_opt_in.weak_zipcrypto,
            ) {
                Ok((src, name_hint, limits)) => (src, name_hint, limits),
                Err(CryptoError::LegacyFormatOptInRequired { .. }) => {
                    return ArchiveActionOutcome::NeedsLegacyTfs1OptIn;
                }
                Err(CryptoError::AuthenticationFailed | CryptoError::NoMatchingKey) => {
                    saw_outer_auth_err = true;
                    continue;
                }
                Err(err) => {
                    if matches!(kind, ContainerKind::Tfs1 | ContainerKind::SosTfs1) {
                        saw_outer_auth_err = true;
                    }
                    last_err = Some(Zeroizing::new(format_error(&err, lang)));
                    continue;
                }
            };
            let (source, effective_name, limits) = outer_source;
            let name_ref = if effective_name.is_empty() {
                stripped
            } else {
                effective_name.as_str()
            };
            match open_archive_from_source_with_candidates(
                &source,
                name_ref,
                ArchiveOpenMode::EncryptedOuter(kind),
                limits,
                &candidates,
                &self.ram_budget,
            ) {
                Ok(archive) => {
                    if cache_override {
                        if let Some(ov) = override_pw {
                            self.keyring
                                .add_secondary_password(LockedBytes::from_slice(ov));
                        }
                    }
                    self.install_opened_archive(path, Some(kind), outer_name, archive);
                    return ArchiveActionOutcome::Ready(());
                }
                Err(ArchiveError::RarUnsupported) => {
                    return ArchiveActionOutcome::Failed {
                        message_ru: Zeroizing::new(String::from(rar_unsupported_notice(lang))),
                    };
                }
                Err(ArchiveError::PasswordRequired | ArchiveError::WrongPassword) => {
                    saw_inner_auth_err = true;
                    if matches!(kind, ContainerKind::Tfs2 | ContainerKind::Age) {
                        // Authenticated outer container succeeded; only the inner archive password is missing (`KB-07-06`).
                        break;
                    }
                }
                Err(err) => {
                    if matches!(kind, ContainerKind::Tfs1 | ContainerKind::SosTfs1) {
                        saw_outer_auth_err = true;
                    }
                    last_err = Some(format_archive_error(&err, lang));
                    if matches!(kind, ContainerKind::Tfs2 | ContainerKind::Age) {
                        break;
                    }
                }
            }
        }

        if saw_inner_auth_err {
            return ArchiveActionOutcome::NeedsPassword {
                reason_fn: explorer_ui::prompt_inner_arch_pw,
            };
        }
        if saw_outer_auth_err {
            return ArchiveActionOutcome::NeedsPassword {
                reason_fn: explorer_ui::prompt_session_pw_mismatch_arch,
            };
        }
        ArchiveActionOutcome::Failed {
            message_ru: last_err.unwrap_or_else(|| {
                Zeroizing::new(String::from(explorer_ui::err_open_enc_archive(lang)))
            }),
        }
    }

    fn open_ssp1_disk_archive(
        &mut self,
        path: &Path,
        outer_name: &str,
        override_pw: Option<&[u8]>,
        cache_override: bool,
    ) -> ArchiveActionOutcome<()> {
        let lang = self.lang;
        let Some(vault) = self.keyring.pq_vault() else {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::need_ssp_companion(lang))),
            };
        };
        let keys = vault.own_keypairs();
        let candidates = self.keyring.candidate_passwords(override_pw);
        match decrypt_ssp1_to_memory(path, &keys, DEFAULT_VIEWER_MAX_RAM_BYTES, None) {
            Ok((mut mem, mut meta)) => {
                let name_hint = if meta.filename.is_empty() {
                    Zeroizing::new(strip_outer_encrypted_suffixes(outer_name).to_owned())
                } else {
                    Zeroizing::new(core::mem::take(&mut meta.filename))
                };
                drop(meta);
                let locked = LockedBytes::from_slice(mem.as_bytes());
                mem.zeroize_now();
                drop(mem);
                let source = SecureSeekSource::from_locked_bytes(locked);
                let ssp_limits = ArchiveLimits {
                    allow_weak_zipcrypto: self.legacy_opt_in.weak_zipcrypto,
                    ..ArchiveLimits::default()
                };
                let res = open_archive_from_source_with_candidates(
                    &source,
                    name_hint.as_str(),
                    ArchiveOpenMode::EncryptedOuter(ContainerKind::Ssp1),
                    ssp_limits,
                    &candidates,
                    &self.ram_budget,
                );
                match res {
                    Ok(archive) => {
                        if cache_override {
                            if let Some(ov) = override_pw {
                                self.keyring
                                    .add_secondary_password(LockedBytes::from_slice(ov));
                            }
                        }
                        self.install_opened_archive(
                            path,
                            Some(ContainerKind::Ssp1),
                            outer_name,
                            archive,
                        );
                        ArchiveActionOutcome::Ready(())
                    }
                    Err(ArchiveError::PasswordRequired | ArchiveError::WrongPassword) => {
                        ArchiveActionOutcome::NeedsPassword {
                            reason_fn: explorer_ui::prompt_inner_ssp_arch_pw,
                        }
                    }
                    Err(err) => ArchiveActionOutcome::Failed {
                        message_ru: format_archive_error(&err, lang),
                    },
                }
            }
            Err(err) => ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(format_error(&err, lang)),
            },
        }
    }

    fn install_opened_archive(
        &mut self,
        outer_path: &Path,
        outer_container: Option<ContainerKind>,
        outer_label: &str,
        archive: UniversalArchive,
    ) {
        if self.archive_ctx.is_none() {
            self.push_history();
        }
        self.close_archive_wipe_ram();
        if let Some(parent) = outer_path.parent() {
            if !parent.as_os_str().is_empty() && parent.is_dir() {
                self.current_disk_dir = parent.to_path_buf();
            }
        }
        let stack = NestedArchiveStack::new(outer_label, archive);
        self.archive_ctx = Some(Box::new(OpenArchiveContext {
            outer_path: outer_path.to_path_buf(),
            outer_container,
            outer_label: Zeroizing::new(outer_label.to_owned()),
            stack,
            weak_cipher_seen: false,
        }));
        self.selected_row = 0;
        self.scroll_row = 0;
        self.refresh();
    }

    /// Drills into a nested archive entry inside the currently open archive (`depth <= 3`),
    /// transparently unwrapping nested encrypted containers (`TFS2`, `PcCryptor` `TFS1`,
    /// `SendOtherSocials` `TFS1`, `SSP1 v1`/`v2`, `.age`) strictly in `VirtualLock` RAM
    /// (`BLK-08C` nested encrypted containers).
    pub fn enter_nested_archive(
        &mut self,
        entry_index: usize,
        override_pw: Option<&[u8]>,
        cache_override: bool,
    ) -> ArchiveActionOutcome<()> {
        let candidates = self.keyring.candidate_passwords(override_pw);
        let pq_vault = self.keyring.pq_vault();
        let pw_slices: Vec<&[u8]> = candidates.iter().map(LockedBytes::as_bytes).collect();
        let creds = NestedContainerCredentials {
            passwords: &pw_slices,
            pq_vault: pq_vault.as_deref(),
            cancel: None,
            allow_legacy_tfs1: self.legacy_opt_in.legacy_tfs1,
        };

        let lang = self.lang;
        let prev_target = self.current_target();
        let push_res = {
            let Some(ref mut ctx) = self.archive_ctx else {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(explorer_ui::err_no_open_archive(
                        lang,
                    ))),
                };
            };
            ctx.stack.push_nested_with_credentials(entry_index, &creds)
        };

        match push_res {
            Ok(_res) => {
                self.push_history_target(prev_target);
                if cache_override {
                    if let Some(ov) = override_pw {
                        self.keyring
                            .add_secondary_password(LockedBytes::from_slice(ov));
                    }
                }
                self.selected_row = 0;
                self.scroll_row = 0;
                self.refresh();
                ArchiveActionOutcome::Ready(())
            }
            Err(
                ArchiveError::PasswordRequired
                | ArchiveError::Zip(pccryptor_core::ZipError::PasswordRequired { .. }),
            ) => ArchiveActionOutcome::NeedsPassword {
                reason_fn: explorer_ui::prompt_nested_arch_pw,
            },
            Err(
                ArchiveError::WrongPassword
                | ArchiveError::Zip(pccryptor_core::ZipError::WrongPassword { .. }),
            ) => {
                if override_pw.is_some() {
                    ArchiveActionOutcome::Failed {
                        message_ru: Zeroizing::new(String::from(
                            explorer_ui::err_nested_container_auth(lang),
                        )),
                    }
                } else {
                    ArchiveActionOutcome::NeedsPassword {
                        reason_fn: explorer_ui::prompt_session_pw_nested_arch,
                    }
                }
            }
            Err(ArchiveError::Crypto(CryptoError::LegacyFormatOptInRequired { .. })) => {
                ArchiveActionOutcome::NeedsLegacyTfs1OptIn
            }
            Err(ArchiveError::Zip(ZipError::WeakZipCryptoOptInRequired { .. })) => {
                ArchiveActionOutcome::NeedsWeakZipCryptoOptIn
            }
            Err(ArchiveError::Crypto(CryptoError::NoMatchingKey)) => ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::need_nested_ssp_companion(
                    lang,
                ))),
            },
            Err(err) => ArchiveActionOutcome::Failed {
                message_ru: format_archive_error(&err, lang),
            },
        }
    }

    /// Extracts an entry from the active archive frame into locked RAM (or zero-copy Store
    /// `SecureSubRangeReader` / `SecureTfsStreamReader`), transparently unwrapping single
    /// encrypted container files (`TFS2`/`TFS1`/`SosTfs1`/`SSP1`/`.age`) and optionally promoting
    /// unwrapped archives (e.g. `.ssp` or extensionless blobs) directly onto `NestedArchiveStack`.
    pub fn prepare_archive_entry_for_viewer(
        &mut self,
        entry_index: usize,
        override_pw: Option<&[u8]>,
        cache_override: bool,
        allow_promote_archive: bool,
    ) -> ArchiveActionOutcome<ArchiveViewerOpenResult> {
        let lang = self.lang;
        let candidates = self.keyring.candidate_passwords(override_pw);
        let pq_vault = self.keyring.pq_vault();
        let entry = {
            let Some(ref ctx) = self.archive_ctx else {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(explorer_ui::err_archive_not_open(
                        lang,
                    ))),
                };
            };
            let Some(frame) = ctx.stack.current() else {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(explorer_ui::err_archive_not_open(
                        lang,
                    ))),
                };
            };
            let Some(e) = frame.archive.entries().get(entry_index).cloned() else {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(explorer_ui::err_entry_not_found(
                        lang,
                    ))),
                };
            };
            e
        };

        // Direct zero-copy streaming for uncompressed Store media (plain OR Store-packed TFS2/TFS1)!
        match self.try_open_store_media_entry(
            entry_index,
            &entry,
            &candidates,
            cache_override,
            override_pw,
        ) {
            StoreMediaPrepareOutcome::Ready(item) => {
                return ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::ViewerItem(item));
            }
            StoreMediaPrepareOutcome::NeedsPassword { reason_fn } => {
                return ArchiveActionOutcome::NeedsPassword { reason_fn };
            }
            StoreMediaPrepareOutcome::NeedsLegacyTfs1OptIn => {
                return ArchiveActionOutcome::NeedsLegacyTfs1OptIn;
            }
            StoreMediaPrepareOutcome::Failed { message_ru } => {
                return ArchiveActionOutcome::Failed { message_ru };
            }
            StoreMediaPrepareOutcome::NotStoreMedia => {}
        }

        let (raw_locked, weak_banner) = match self.extract_raw_archive_entry(
            entry_index,
            entry.encryption.is_encrypted(),
            &candidates,
            override_pw,
        ) {
            ArchiveActionOutcome::Ready(pair) => pair,
            ArchiveActionOutcome::NeedsPassword { reason_fn } => {
                return ArchiveActionOutcome::NeedsPassword { reason_fn };
            }
            ArchiveActionOutcome::NeedsLegacyTfs1OptIn => {
                return ArchiveActionOutcome::NeedsLegacyTfs1OptIn;
            }
            ArchiveActionOutcome::NeedsWeakZipCryptoOptIn => {
                return ArchiveActionOutcome::NeedsWeakZipCryptoOptIn;
            }
            ArchiveActionOutcome::Failed { message_ru } => {
                return ArchiveActionOutcome::Failed { message_ru };
            }
        };

        let open_ctx = NestedEntryOpenCtx {
            candidates: &candidates,
            pq_vault: pq_vault.as_deref(),
            override_pw,
            cache_override,
            allow_promote_archive,
            allow_legacy_tfs1: self.legacy_opt_in.legacy_tfs1,
            lang,
        };
        self.classify_or_unwrap_archive_entry(&entry.path, raw_locked, weak_banner, &open_ctx)
    }

    fn try_open_store_media_entry(
        &mut self,
        entry_index: usize,
        entry: &pccryptor_core::ArchiveEntryInfo,
        candidates: &[LockedBytes],
        cache_override: bool,
        override_pw: Option<&[u8]>,
    ) -> StoreMediaPrepareOutcome {
        let allow_legacy_tfs1 = self.legacy_opt_in.legacy_tfs1;
        let lang = self.lang;
        let prepared = {
            let Some(ctx) = self.archive_ctx.as_mut() else {
                return StoreMediaPrepareOutcome::NotStoreMedia;
            };
            let Some(frame) = ctx.stack.current_mut() else {
                return StoreMediaPrepareOutcome::NotStoreMedia;
            };
            try_prepare_store_media_entry(
                frame,
                entry_index,
                entry,
                candidates,
                override_pw,
                allow_legacy_tfs1,
                lang,
            )
        };
        match prepared {
            StoreMediaPrepareOutcome::Ready(mut item) => {
                let sec = resolve_effective_entry_security(
                    self.archive_ctx.as_deref(),
                    item.unwrapped_container,
                    item.weak_banner,
                    lang,
                );
                item.effective_container = sec.container_kind;
                item.authenticated = sec.authenticated;
                item.is_plain_archive = sec.is_plain_archive;
                item.weak_banner = sec.banner;
                if cache_override {
                    if let Some(ov) = override_pw {
                        self.keyring
                            .add_secondary_password(LockedBytes::from_slice(ov));
                    }
                }
                StoreMediaPrepareOutcome::Ready(item)
            }
            other => other,
        }
    }

    fn extract_raw_archive_entry(
        &mut self,
        entry_index: usize,
        entry_encrypted: bool,
        candidates: &[LockedBytes],
        override_pw: Option<&[u8]>,
    ) -> ArchiveActionOutcome<(LockedBytes, Option<&'static str>)> {
        let lang = self.lang;
        let Some(ref mut ctx) = self.archive_ctx else {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::err_archive_not_open(lang))),
            };
        };
        let Some(frame) = ctx.stack.current_mut() else {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::err_archive_not_open(lang))),
            };
        };

        let try_pws = build_entry_password_candidates(entry_encrypted, candidates);
        if try_pws.is_empty() {
            return ArchiveActionOutcome::NeedsPassword {
                reason_fn: explorer_ui::prompt_entry_pw,
            };
        }

        let mut saw_pw_err = false;
        for pw_opt in try_pws {
            match frame.archive.extract_entry_locked(entry_index, pw_opt) {
                Ok((locked, weak_banner)) => {
                    let localized_weak = if weak_banner.is_some() {
                        ctx.weak_cipher_seen = true;
                        Some(weak_zipcrypto_banner(lang))
                    } else {
                        None
                    };
                    return ArchiveActionOutcome::Ready((locked, localized_weak));
                }
                Err(ArchiveError::Zip(ZipError::WeakZipCryptoOptInRequired { .. })) => {
                    return ArchiveActionOutcome::NeedsWeakZipCryptoOptIn;
                }
                Err(
                    ArchiveError::PasswordRequired
                    | ArchiveError::WrongPassword
                    | ArchiveError::Zip(
                        pccryptor_core::ZipError::PasswordRequired { .. }
                        | pccryptor_core::ZipError::WrongPassword { .. },
                    ),
                ) => {
                    saw_pw_err = true;
                }
                Err(err) => {
                    return ArchiveActionOutcome::Failed {
                        message_ru: format_archive_error(&err, lang),
                    };
                }
            }
        }

        if saw_pw_err {
            if override_pw.is_some() {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(explorer_ui::err_wrong_entry_pw(lang))),
                };
            }
            return ArchiveActionOutcome::NeedsPassword {
                reason_fn: explorer_ui::prompt_retry_entry_pw,
            };
        }
        ArchiveActionOutcome::Failed {
            message_ru: Zeroizing::new(String::from(explorer_ui::err_read_archive_entry(lang))),
        }
    }

    fn unwrap_if_encrypted_entry(
        &self,
        base_name: &Zeroizing<String>,
        mut raw_locked: LockedBytes,
        open_ctx: &NestedEntryOpenCtx<'_>,
    ) -> ArchiveActionOutcome<(LockedBytes, Zeroizing<String>, Option<ContainerKind>)> {
        let lang = open_ctx.lang;
        let head = raw_locked
            .as_bytes()
            .get(..raw_locked.len().min(64))
            .unwrap_or(&[]);
        let container_kind = match classify_container_bytes_for_entry(
            base_name.as_str(),
            head,
            raw_locked.len() as u64,
        ) {
            Ok(Some(kind)) => kind,
            Ok(None) => return ArchiveActionOutcome::Ready((raw_locked, base_name.clone(), None)),
            Err(err) => {
                raw_locked.zeroize_in_place();
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(format_error(&err, lang)),
                };
            }
        };
        let raw_lease = match self.ram_budget.try_reserve(raw_locked.len() as u64) {
            Ok(l) => l,
            Err(err) => {
                raw_locked.zeroize_in_place();
                return ArchiveActionOutcome::Failed {
                    message_ru: format_archive_error(&err, lang),
                };
            }
        };
        let max_ram = usize::try_from(
            self.ram_budget
                .remaining()
                .min(DEFAULT_VIEWER_MAX_RAM_BYTES as u64),
        )
        .unwrap_or(DEFAULT_VIEWER_MAX_RAM_BYTES);
        let unwrap_res = unwrap_nested_container_bytes(
            raw_locked.as_bytes(),
            base_name.as_str(),
            container_kind,
            open_ctx,
            max_ram,
        );
        raw_locked.zeroize_in_place();
        drop(raw_locked);
        drop(raw_lease);
        match unwrap_res {
            ArchiveActionOutcome::Ready((unwrapped, embedded_name)) => {
                let resolved = embedded_name
                    .filter(|n| !n.is_empty() && n.as_str() != FALLBACK_DECRYPTED_FILENAME)
                    .unwrap_or_else(|| {
                        Zeroizing::new(
                            strip_outer_encrypted_suffixes(base_name.as_str()).to_owned(),
                        )
                    });
                ArchiveActionOutcome::Ready((unwrapped, resolved, Some(container_kind)))
            }
            ArchiveActionOutcome::NeedsPassword { reason_fn } => {
                ArchiveActionOutcome::NeedsPassword { reason_fn }
            }
            ArchiveActionOutcome::NeedsLegacyTfs1OptIn => {
                ArchiveActionOutcome::NeedsLegacyTfs1OptIn
            }
            ArchiveActionOutcome::NeedsWeakZipCryptoOptIn => {
                ArchiveActionOutcome::NeedsWeakZipCryptoOptIn
            }
            ArchiveActionOutcome::Failed { message_ru } => {
                ArchiveActionOutcome::Failed { message_ru }
            }
        }
    }

    fn classify_or_unwrap_archive_entry(
        &mut self,
        entry_path: &str,
        raw_locked: LockedBytes,
        weak_banner: Option<&'static str>,
        open_ctx: &NestedEntryOpenCtx<'_>,
    ) -> ArchiveActionOutcome<ArchiveViewerOpenResult> {
        let lang = open_ctx.lang;
        let base_name = archive_entry_basename(entry_path);
        let (payload_locked, effective_name, unwrapped_container) =
            match self.unwrap_if_encrypted_entry(&base_name, raw_locked, open_ctx) {
                ArchiveActionOutcome::Ready(triple) => triple,
                ArchiveActionOutcome::NeedsPassword { reason_fn } => {
                    return ArchiveActionOutcome::NeedsPassword { reason_fn };
                }
                ArchiveActionOutcome::NeedsLegacyTfs1OptIn => {
                    return ArchiveActionOutcome::NeedsLegacyTfs1OptIn;
                }
                ArchiveActionOutcome::NeedsWeakZipCryptoOptIn => {
                    return ArchiveActionOutcome::NeedsWeakZipCryptoOptIn;
                }
                ArchiveActionOutcome::Failed { message_ru } => {
                    return ArchiveActionOutcome::Failed { message_ru };
                }
            };

        let kind = detect_content_kind_full(
            Path::new(effective_name.as_str()),
            payload_locked.as_bytes(),
        );
        if kind == ContentKind::RarArchive {
            let mut to_wipe = payload_locked;
            to_wipe.zeroize_in_place();
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(rar_unsupported_notice(lang))),
            };
        }

        if kind.is_browsable_archive() {
            if !open_ctx.allow_promote_archive {
                let mut to_wipe = payload_locked;
                to_wipe.zeroize_in_place();
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(
                        explorer_ui::err_is_nested_arch_open_in_explorer(lang),
                    )),
                };
            }
            return self.promote_unwrapped_archive_frame(
                base_name.as_str(),
                effective_name.as_str(),
                payload_locked,
                unwrapped_container,
                open_ctx,
            );
        }

        if open_ctx.cache_override {
            if let Some(ov) = open_ctx.override_pw {
                self.keyring
                    .add_secondary_password(LockedBytes::from_slice(ov));
            }
        }
        let is_weak_zipcrypto = weak_banner.is_some();
        let sec = resolve_effective_entry_security(
            self.archive_ctx.as_deref(),
            unwrapped_container,
            weak_banner,
            lang,
        );
        ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::ViewerItem(Box::new(
            PreparedArchiveViewerItem {
                inner_name: effective_name,
                content_kind: kind,
                payload: ExtractedViewerPayload::LockedBytes(payload_locked),
                effective_container: sec.container_kind,
                authenticated: sec.authenticated,
                is_plain_archive: sec.is_plain_archive,
                is_weak_zipcrypto,
                weak_banner: sec.banner,
                unwrapped_container,
            },
        )))
    }

    fn promote_unwrapped_archive_frame(
        &mut self,
        label: &str,
        name_hint: &str,
        unwrapped_locked: LockedBytes,
        unwrapped_container: Option<ContainerKind>,
        open_ctx: &NestedEntryOpenCtx<'_>,
    ) -> ArchiveActionOutcome<ArchiveViewerOpenResult> {
        let lang = open_ctx.lang;
        let pw_slices: Vec<&[u8]> = open_ctx
            .candidates
            .iter()
            .map(LockedBytes::as_bytes)
            .collect();
        let creds = NestedContainerCredentials {
            passwords: &pw_slices,
            pq_vault: open_ctx.pq_vault,
            cancel: None,
            allow_legacy_tfs1: open_ctx.allow_legacy_tfs1,
        };
        let prev_target = self.current_target();
        let push_res = {
            let Some(ref mut ctx) = self.archive_ctx else {
                let mut to_wipe = unwrapped_locked;
                to_wipe.zeroize_in_place();
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(explorer_ui::err_archive_not_open(
                        lang,
                    ))),
                };
            };
            ctx.stack.push_unwrapped_archive(
                label,
                name_hint,
                unwrapped_locked,
                unwrapped_container,
                &creds,
            )
        };
        match push_res {
            Ok(()) => {
                self.push_history_target(prev_target);
                if open_ctx.cache_override {
                    if let Some(ov) = open_ctx.override_pw {
                        self.keyring
                            .add_secondary_password(LockedBytes::from_slice(ov));
                    }
                }
                self.selected_row = 0;
                self.scroll_row = 0;
                self.refresh();
                ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::EnteredNestedArchive {
                    unwrapped_container,
                })
            }
            Err(ArchiveError::Crypto(CryptoError::LegacyFormatOptInRequired { .. })) => {
                ArchiveActionOutcome::NeedsLegacyTfs1OptIn
            }
            Err(ArchiveError::Zip(ZipError::WeakZipCryptoOptInRequired { .. })) => {
                ArchiveActionOutcome::NeedsWeakZipCryptoOptIn
            }
            Err(ArchiveError::PasswordRequired) => ArchiveActionOutcome::NeedsPassword {
                reason_fn: explorer_ui::prompt_inner_arch_pw_short,
            },
            Err(ArchiveError::WrongPassword) => {
                if open_ctx.override_pw.is_some() {
                    ArchiveActionOutcome::Failed {
                        message_ru: Zeroizing::new(String::from(
                            explorer_ui::err_wrong_nested_arch_pw(lang),
                        )),
                    }
                } else {
                    ArchiveActionOutcome::NeedsPassword {
                        reason_fn: explorer_ui::prompt_nested_arch_pw,
                    }
                }
            }
            Err(err) => ArchiveActionOutcome::Failed {
                message_ru: format_archive_error(&err, lang),
            },
        }
    }

    /// Returns ordered sibling `(entry_index, full_path)` pairs for viewable files in the active archive view.
    #[must_use]
    pub fn archive_sibling_entries(&self) -> Vec<(usize, Zeroizing<String>)> {
        self.rows
            .iter()
            .filter_map(|row| match &row.source {
                ExplorerRowSource::ArchiveEntry {
                    entry_index,
                    full_path,
                    ..
                } if !row.content_kind.is_browsable_archive()
                    && row.content_kind != ContentKind::RarArchive =>
                {
                    Some((*entry_index, Zeroizing::new(full_path.as_str().to_owned())))
                }
                _ => None,
            })
            .collect()
    }

    /// Temporarily takes ownership of the active [`OpenArchiveContext`] so a background Explorer
    /// extraction worker can extract entries off the Win32 UI thread (`EXT-R5-03`).
    pub const fn take_archive_ctx(&mut self) -> Option<Box<OpenArchiveContext>> {
        self.archive_ctx.take()
    }

    /// Restores a previously taken [`OpenArchiveContext`] strictly when the session keyring is
    /// still unlocked (otherwise drops and zeroizes `ctx` immediately, `EXT-R5-03`).
    pub fn restore_archive_ctx(&mut self, ctx: Box<OpenArchiveContext>) {
        if self.keyring.is_locked() {
            drop(ctx);
            return;
        }
        self.archive_ctx = Some(ctx);
    }

    /// Atomically extracts an archive entry to disk (`CR-003` hardened, `AtomicTempFile`) using
    /// keyring candidate passwords.
    pub fn extract_archive_entry_to_disk_atomic(
        &mut self,
        entry_index: usize,
        dest_path: &Path,
        overwrite: bool,
    ) -> ArchiveActionOutcome<u64> {
        let lang = self.lang;
        let mut candidates = self.keyring.candidate_passwords(None);
        let outcome = self.archive_ctx.as_mut().map_or_else(
            || ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::err_archive_not_open(lang))),
            },
            |ctx| {
                extract_archive_entry_from_ctx_cancellable_for_lang(
                    ctx,
                    entry_index,
                    &candidates,
                    dest_path,
                    overwrite,
                    None,
                    lang,
                )
            },
        );
        for pw in &mut candidates {
            pw.zeroize_in_place();
        }
        outcome
    }

    /// Returns ordered sibling entry indices for viewable files in the current virtual archive view.
    #[must_use]
    pub fn archive_sibling_entry_indices(&self) -> Vec<usize> {
        self.rows
            .iter()
            .filter_map(|row| match row.source {
                ExplorerRowSource::ArchiveEntry { entry_index, .. }
                    if !row.content_kind.is_browsable_archive()
                        && row.content_kind != ContentKind::RarArchive =>
                {
                    Some(entry_index)
                }
                _ => None,
            })
            .collect()
    }

    /// Returns ordered encrypted disk sibling paths in the current disk folder view.
    #[must_use]
    pub fn disk_sibling_encrypted_paths(&self) -> Vec<PathBuf> {
        self.rows
            .iter()
            .filter_map(|row| match &row.source {
                ExplorerRowSource::DiskFile {
                    path,
                    container: Some(_),
                    archive_format: None,
                } => Some(path.clone()),
                _ => None,
            })
            .collect()
    }

    /// Returns the outer disk path of the currently open archive, if any (`KB-07-04`).
    #[must_use]
    pub fn open_archive_outer_path(&self) -> Option<&Path> {
        self.archive_ctx.as_ref().map(|c| c.outer_path.as_path())
    }

    /// Closes any open archive stack, wipes its RAM buffers, and purges every `ArchiveFrame` from
    /// Back history immediately (`KB-09-R4-01`).
    pub fn close_archive_wipe_ram(&mut self) {
        if let Some(mut ctx) = self.archive_ctx.take() {
            ctx.outer_label.zeroize();
            ctx.stack.wipe_all();
        }
        self.prune_archive_history(0);
    }

    /// Rebuilds breadcrumbs, left-pane folder tree, and right-pane rows from live state.
    pub fn refresh(&mut self) {
        self.clear_rows_zeroizing();
        self.clear_breadcrumbs_zeroizing();
        self.clear_tree_zeroizing();

        self.rebuild_breadcrumbs();
        self.rebuild_tree_nodes();
        self.rebuild_rows();
        if self.selected_row >= self.rows.len() {
            self.selected_row = self.rows.len().saturating_sub(1);
        }
    }

    fn refresh_rows_only(&mut self) {
        self.clear_rows_zeroizing();
        self.rebuild_rows();
        if self.selected_row >= self.rows.len() {
            self.selected_row = self.rows.len().saturating_sub(1);
        }
    }

    fn clear_rows_zeroizing(&mut self) {
        for r in &mut self.rows {
            r.zeroize_names();
        }
        self.rows.clear();
    }

    fn clear_breadcrumbs_zeroizing(&mut self) {
        for b in &mut self.breadcrumbs {
            b.label.zeroize();
            b.target.zeroize_secrets();
        }
        self.breadcrumbs.clear();
    }

    fn clear_tree_zeroizing(&mut self) {
        for n in &mut self.tree_nodes {
            n.label.zeroize();
            n.target.zeroize_secrets();
        }
        self.tree_nodes.clear();
    }

    fn rebuild_breadcrumbs(&mut self) {
        let mut chain: Vec<PathBuf> = Vec::new();
        let mut cur = self.current_disk_dir.as_path();
        loop {
            chain.push(cur.to_path_buf());
            if cur == self.root_disk_dir.as_path() {
                break;
            }
            let Some(parent) = cur.parent() else {
                break;
            };
            if parent == cur {
                break;
            }
            cur = parent;
        }
        chain.reverse();
        for dir in chain {
            let label = dir.file_name().map_or_else(
                || dir.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            self.breadcrumbs.push(BreadcrumbSegment {
                label: Zeroizing::new(label),
                target: BreadcrumbTarget::DiskDir(dir),
            });
        }

        if let Some(ref ctx) = self.archive_ctx {
            for (frame_idx, frame) in ctx.stack.frames().iter().enumerate() {
                self.breadcrumbs.push(BreadcrumbSegment {
                    label: Zeroizing::new(frame.label.as_str().to_owned()),
                    target: BreadcrumbTarget::ArchiveFrame {
                        frame_idx,
                        virtual_dir: Zeroizing::new(String::new()),
                    },
                });
                let dir_str = frame.current_dir.as_str().trim_matches('/');
                if !dir_str.is_empty() {
                    // Pre-allocate full `dir_str.len()` so `accum` NEVER reallocates and leaves
                    // unzeroized parent directory prefixes in freed heap RAM (`KB-09-R4-01`).
                    let mut accum = Zeroizing::new(String::with_capacity(dir_str.len()));
                    for part in dir_str.split('/') {
                        if part.is_empty() {
                            continue;
                        }
                        if !accum.is_empty() {
                            accum.push('/');
                        }
                        accum.push_str(part);
                        self.breadcrumbs.push(BreadcrumbSegment {
                            label: Zeroizing::new(part.to_owned()),
                            target: BreadcrumbTarget::ArchiveFrame {
                                frame_idx,
                                virtual_dir: Zeroizing::new(accum.as_str().to_owned()),
                            },
                        });
                    }
                }
            }
        }
    }

    fn rebuild_tree_nodes(&mut self) {
        let root_label = self.root_disk_dir.file_name().map_or_else(
            || self.root_disk_dir.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let root_active = self.archive_ctx.is_none() && self.current_disk_dir == self.root_disk_dir;
        self.tree_nodes.push(TreeNode {
            label: Zeroizing::new(root_label),
            depth: 0,
            is_active: root_active,
            target: BreadcrumbTarget::DiskDir(self.root_disk_dir.clone()),
        });

        let mut subdirs = list_direct_subdirs(&self.root_disk_dir);
        subdirs.sort_by(|a, b| {
            let na = a
                .file_name()
                .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
            let nb = b
                .file_name()
                .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
            natural_cmp(&na, &nb)
        });
        for sub in subdirs {
            let name = sub
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let is_active = self.archive_ctx.is_none() && self.current_disk_dir == sub;
            self.tree_nodes.push(TreeNode {
                label: Zeroizing::new(name),
                depth: 1,
                is_active,
                target: BreadcrumbTarget::DiskDir(sub),
            });
        }

        // If navigated deeper than root's direct children, include current disk dir node too.
        if self.current_disk_dir != self.root_disk_dir
            && !self
                .tree_nodes
                .iter()
                .any(|n| n.target == BreadcrumbTarget::DiskDir(self.current_disk_dir.clone()))
        {
            let cur_name = self.current_disk_dir.file_name().map_or_else(
                || self.current_disk_dir.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            self.tree_nodes.push(TreeNode {
                label: Zeroizing::new(cur_name),
                depth: 1,
                is_active: self.archive_ctx.is_none(),
                target: BreadcrumbTarget::DiskDir(self.current_disk_dir.clone()),
            });
        }

        if let Some(ref ctx) = self.archive_ctx {
            let active_frame_idx = ctx.stack.nesting_depth();
            for (frame_idx, frame) in ctx.stack.frames().iter().enumerate() {
                let base_depth = 1 + frame_idx;
                let frame_root_active =
                    frame_idx == active_frame_idx && frame.current_dir.is_empty();
                self.tree_nodes.push(TreeNode {
                    label: Zeroizing::new(frame.label.as_str().to_owned()),
                    depth: base_depth,
                    is_active: frame_root_active,
                    target: BreadcrumbTarget::ArchiveFrame {
                        frame_idx,
                        virtual_dir: Zeroizing::new(String::new()),
                    },
                });
                if frame_idx == active_frame_idx {
                    for vdir in frame.archive.tree().all_directories() {
                        let depth_add = vdir.matches('/').count() + 1;
                        let base = vdir.rsplit('/').next().unwrap_or(vdir.as_str());
                        let is_active = frame.current_dir.as_str() == vdir.as_str();
                        self.tree_nodes.push(TreeNode {
                            label: Zeroizing::new(base.to_owned()),
                            depth: base_depth + depth_add,
                            is_active,
                            target: BreadcrumbTarget::ArchiveFrame {
                                frame_idx,
                                virtual_dir: Zeroizing::new(vdir.as_str().to_owned()),
                            },
                        });
                    }
                }
            }
        }
    }

    fn rebuild_rows(&mut self) {
        if let Some(ref ctx) = self.archive_ctx {
            if let Some(frame) = ctx.stack.current() {
                let items = frame.archive.tree().search(
                    frame.current_dir.as_str(),
                    self.search_query.as_str(),
                    self.search_recursive,
                    self.type_filter,
                    self.sort_column,
                    self.sort_descending,
                );
                let show_rel = self.search_recursive;
                self.rows = items
                    .into_iter()
                    .map(|item| archive_tree_item_to_row(item, show_rel))
                    .collect();
                return;
            }
        }

        let lang = self.lang;
        match scan_disk_rows(
            &self.current_disk_dir,
            self.search_query.as_str(),
            self.search_recursive,
            self.type_filter,
            self.sort_column,
            self.sort_descending,
            lang,
        ) {
            Ok(rows) => self.rows = rows,
            Err(err) => {
                self.rows = Vec::new();
                let msg = if matches!(
                    err.kind(),
                    std::io::ErrorKind::InvalidInput | std::io::ErrorKind::PermissionDenied
                ) {
                    explorer_ui::err_open_dir_symlink(lang)
                } else {
                    explorer_ui::err_read_disk_dir(lang)
                };
                self.set_status(BannerTone::Error, msg);
            }
        }
    }

    /// Locks the keyring and wipes every decrypted name, archive frame, search query, and row.
    pub fn wipe_all_secrets(&mut self) {
        self.keyring.lock_and_wipe();
        self.legacy_opt_in = ExplorerLegacyOptIn::default();
        self.close_archive_wipe_ram();
        self.clear_rows_zeroizing();
        self.clear_breadcrumbs_zeroizing();
        self.clear_tree_zeroizing();
        self.search_query.zeroize();
        self.search_query.clear();
        self.clear_history_zeroizing();
        self.clear_status_zeroizing();
    }
}

impl Drop for ExplorerModel {
    fn drop(&mut self) {
        self.wipe_all_secrets();
    }
}

fn archive_entry_basename(path: &str) -> Zeroizing<String> {
    Zeroizing::new(path.rsplit('/').next().unwrap_or(path).to_owned())
}

struct EffectiveEntrySecurity {
    container_kind: Option<ContainerKind>,
    authenticated: bool,
    is_plain_archive: bool,
    banner: Option<&'static str>,
}

fn resolve_effective_entry_security(
    ctx: Option<&OpenArchiveContext>,
    unwrapped_container: Option<ContainerKind>,
    weak_banner: Option<&'static str>,
    lang: Lang,
) -> EffectiveEntrySecurity {
    let active_mode = ctx
        .and_then(|c| c.stack.current())
        .map(|f| f.archive.open_mode());
    let frame_container = match active_mode {
        Some(ArchiveOpenMode::EncryptedOuter(k)) => Some(k),
        Some(ArchiveOpenMode::PlainOptIn) | None => None,
    };
    let unauth_tfs1_layer = unwrapped_container
        .filter(|k| matches!(k, ContainerKind::Tfs1 | ContainerKind::SosTfs1))
        .or_else(|| {
            ctx.and_then(|c| {
                c.stack
                    .frames()
                    .iter()
                    .rev()
                    .find_map(|f| match f.archive.open_mode() {
                        ArchiveOpenMode::EncryptedOuter(
                            k @ (ContainerKind::Tfs1 | ContainerKind::SosTfs1),
                        ) => Some(k),
                        _ => None,
                    })
            })
        });

    let is_plain_archive = unwrapped_container.is_none()
        && active_mode.is_some_and(ArchiveOpenMode::is_plain_unencrypted);
    let container_kind = unwrapped_container.or(frame_container);
    let authenticated = if unauth_tfs1_layer.is_some() || is_plain_archive {
        false
    } else {
        container_kind.is_some_and(ContainerKind::is_authenticated_format)
    };
    let banner = weak_banner
        .or_else(|| {
            unauth_tfs1_layer
                .and_then(|k| archive_open_mode_banner(ArchiveOpenMode::EncryptedOuter(k), lang))
        })
        .or_else(|| {
            if is_plain_archive {
                active_mode.and_then(|mode| archive_open_mode_banner(mode, lang))
            } else {
                None
            }
        });

    EffectiveEntrySecurity {
        container_kind,
        authenticated,
        is_plain_archive,
        banner,
    }
}

enum StoreMediaPrepareOutcome {
    Ready(Box<PreparedArchiveViewerItem>),
    NeedsPassword { reason_fn: fn(Lang) -> &'static str },
    NeedsLegacyTfs1OptIn,
    Failed { message_ru: Zeroizing<String> },
    NotStoreMedia,
}

fn try_prepare_store_media_entry(
    frame: &mut pccryptor_core::NestedArchiveFrame,
    entry_index: usize,
    entry: &pccryptor_core::ArchiveEntryInfo,
    candidates: &[LockedBytes],
    override_pw: Option<&[u8]>,
    allow_legacy_tfs1: bool,
    lang: Lang,
) -> StoreMediaPrepareOutcome {
    if !entry.direct_streamable
        || entry.encryption.is_encrypted()
        || !matches!(
            entry.content_kind_hint,
            ContentKind::Video | ContentKind::Audio
        )
    {
        return StoreMediaPrepareOutcome::NotStoreMedia;
    }
    let mut sub = match frame.archive.open_store_subrange(entry_index) {
        Ok(s) => s,
        Err(err) => {
            return StoreMediaPrepareOutcome::Failed {
                message_ru: format_archive_error(&err, lang),
            };
        }
    };
    let mut probe = Zeroizing::new([0u8; 64]);
    let got = sub.read(probe.as_mut_slice()).ok().unwrap_or(0);
    let _ = sub.seek(SeekFrom::Start(0));
    let detected =
        classify_container_bytes_for_entry(&entry.path, probe.get(..got).unwrap_or(&[]), sub.len());
    probe.zeroize();

    match detected {
        Err(err) => {
            let mut raw_source = SecureSeekSource::SubRange(Box::new(sub));
            raw_source.wipe();
            StoreMediaPrepareOutcome::Failed {
                message_ru: Zeroizing::new(format_error(&err, lang)),
            }
        }
        Ok(None) => StoreMediaPrepareOutcome::Ready(Box::new(PreparedArchiveViewerItem {
            inner_name: archive_entry_basename(&entry.path),
            content_kind: entry.content_kind_hint,
            payload: ExtractedViewerPayload::StreamingSubRange(sub),
            effective_container: None,
            authenticated: false,
            is_plain_archive: false,
            is_weak_zipcrypto: false,
            weak_banner: None,
            unwrapped_container: None,
        })),
        Ok(Some(kind @ (ContainerKind::Tfs2 | ContainerKind::Tfs1))) => {
            open_store_tfs_media_stream(
                sub,
                kind,
                entry,
                candidates,
                override_pw,
                allow_legacy_tfs1,
                lang,
            )
        }
        Ok(Some(ContainerKind::SosTfs1 | ContainerKind::Ssp1 | ContainerKind::Age)) => {
            StoreMediaPrepareOutcome::NotStoreMedia
        }
    }
}

fn open_store_tfs_media_stream(
    sub: SecureSubRangeReader<SecureSeekSource>,
    kind: ContainerKind,
    entry: &pccryptor_core::ArchiveEntryInfo,
    candidates: &[LockedBytes],
    override_pw: Option<&[u8]>,
    allow_legacy_tfs1: bool,
    lang: Lang,
) -> StoreMediaPrepareOutcome {
    let mut raw_source = SecureSeekSource::SubRange(Box::new(sub));
    if kind == ContainerKind::Tfs1 && !allow_legacy_tfs1 {
        raw_source.wipe();
        return StoreMediaPrepareOutcome::NeedsLegacyTfs1OptIn;
    }
    let non_empty: Vec<&[u8]> = candidates
        .iter()
        .map(LockedBytes::as_bytes)
        .filter(|p| !p.is_empty())
        .collect();
    if non_empty.is_empty() {
        raw_source.wipe();
        return StoreMediaPrepareOutcome::NeedsPassword {
            reason_fn: explorer_ui::prompt_stream_media_pw,
        };
    }

    let base = archive_entry_basename(&entry.path);
    let stripped = Zeroizing::new(strip_outer_encrypted_suffixes(base.as_str()).to_owned());
    let mut saw_auth_err = false;
    let mut last_err: Option<Zeroizing<String>> = None;

    for cand in non_empty {
        let Ok(cloned) = raw_source.try_clone() else {
            break;
        };
        match SecureTfsStreamReader::open_with_legacy(cloned, cand, allow_legacy_tfs1, None) {
            Ok(mut tfs) => {
                let resolved_kind = if kind == ContainerKind::Tfs1 {
                    match verify_tfs1_media_magic(&mut tfs, stripped.as_str(), lang) {
                        Ok(Some(media_kind)) => media_kind,
                        Ok(None) => {
                            tfs.wipe();
                            saw_auth_err = true;
                            continue;
                        }
                        Err(msg) => {
                            tfs.wipe();
                            raw_source.wipe();
                            return StoreMediaPrepareOutcome::Failed { message_ru: msg };
                        }
                    }
                } else {
                    entry.content_kind_hint
                };

                let orig_len = tfs.original_size();
                let tfs_src = SecureSeekSource::from_tfs_stream(tfs);
                let unwrapped_sub = SecureSubRangeReader::new(tfs_src, 0, orig_len);
                return StoreMediaPrepareOutcome::Ready(Box::new(PreparedArchiveViewerItem {
                    inner_name: stripped,
                    content_kind: resolved_kind,
                    payload: ExtractedViewerPayload::StreamingSubRange(unwrapped_sub),
                    effective_container: Some(kind),
                    authenticated: kind.is_authenticated_format(),
                    is_plain_archive: false,
                    is_weak_zipcrypto: false,
                    weak_banner: archive_open_mode_banner(
                        ArchiveOpenMode::EncryptedOuter(kind),
                        lang,
                    ),
                    unwrapped_container: Some(kind),
                }));
            }
            Err(CryptoError::AuthenticationFailed) => {
                saw_auth_err = true;
            }
            Err(err) => {
                last_err = Some(Zeroizing::new(format_error(&err, lang)));
                if kind == ContainerKind::Tfs2 {
                    raw_source.wipe();
                    return StoreMediaPrepareOutcome::Failed {
                        message_ru: Zeroizing::new(format_error(&err, lang)),
                    };
                }
            }
        }
    }

    raw_source.wipe();
    if saw_auth_err {
        if override_pw.is_some() {
            let msg = if kind == ContainerKind::Tfs1 {
                explorer_ui::err_stream_tfs1_media(lang)
            } else {
                explorer_ui::err_stream_tfs2_media(lang)
            };
            return StoreMediaPrepareOutcome::Failed {
                message_ru: Zeroizing::new(String::from(msg)),
            };
        }
        return StoreMediaPrepareOutcome::NeedsPassword {
            reason_fn: explorer_ui::prompt_session_pw_nested_media,
        };
    }
    StoreMediaPrepareOutcome::Failed {
        message_ru: last_err.unwrap_or_else(|| {
            Zeroizing::new(String::from(explorer_ui::err_open_stream_media(lang)))
        }),
    }
}

fn verify_tfs1_media_magic(
    tfs: &mut SecureTfsStreamReader,
    stripped_name: &str,
    lang: Lang,
) -> Result<Option<ContentKind>, Zeroizing<String>> {
    let mut sniff = Zeroizing::new([0u8; 512]);
    let got = tfs.read(sniff.as_mut_slice()).map_err(|e| {
        Zeroizing::new(explorer_ui::format_stream_tfs1_header_err(
            &format_io_error(&e, lang),
            lang,
        ))
    })?;
    let matched = sniff_media_magic_kind(sniff.get(..got).unwrap_or(&[]), stripped_name);
    sniff.zeroize();
    if matched.is_some() {
        tfs.seek(SeekFrom::Start(0)).map_err(|e| {
            Zeroizing::new(explorer_ui::format_stream_tfs1_seek_err(
                &format_io_error(&e, lang),
                lang,
            ))
        })?;
    }
    Ok(matched)
}

/// Atomically extracts an archive entry from `ctx` to `dest_path` using keyring `candidates` and
/// cooperative `cancel` support (`EXT-R5-03`), suitable for off-UI background worker execution.
pub fn extract_archive_entry_from_ctx_cancellable(
    ctx: &mut OpenArchiveContext,
    entry_index: usize,
    candidates: &[LockedBytes],
    dest_path: &Path,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
) -> ArchiveActionOutcome<u64> {
    extract_archive_entry_from_ctx_cancellable_for_lang(
        ctx,
        entry_index,
        candidates,
        dest_path,
        overwrite,
        cancel,
        active_lang(),
    )
}

/// Locale-explicit variant of [`extract_archive_entry_from_ctx_cancellable`].
pub fn extract_archive_entry_from_ctx_cancellable_for_lang(
    ctx: &mut OpenArchiveContext,
    entry_index: usize,
    candidates: &[LockedBytes],
    dest_path: &Path,
    overwrite: bool,
    cancel: Option<&AtomicBool>,
    lang: Lang,
) -> ArchiveActionOutcome<u64> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return ArchiveActionOutcome::Failed {
            message_ru: Zeroizing::new(String::from(explorer_ui::err_cancelled_by_user(lang))),
        };
    }
    let Some(frame) = ctx.stack.current_mut() else {
        return ArchiveActionOutcome::Failed {
            message_ru: Zeroizing::new(String::from(explorer_ui::err_archive_not_open(lang))),
        };
    };
    let Some(entry) = frame.archive.entries().get(entry_index).cloned() else {
        return ArchiveActionOutcome::Failed {
            message_ru: Zeroizing::new(String::from(explorer_ui::err_entry_not_found(lang))),
        };
    };

    let try_pws = build_entry_password_candidates(entry.encryption.is_encrypted(), candidates);
    if try_pws.is_empty() {
        return ArchiveActionOutcome::NeedsPassword {
            reason_fn: explorer_ui::prompt_extract_entry_pw,
        };
    }

    let mut saw_pw_err = false;
    for slice in try_pws {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::err_cancelled_by_user(lang))),
            };
        }
        match frame.archive.extract_entry_to_disk_atomic_cancellable(
            entry_index,
            slice,
            dest_path,
            overwrite,
            cancel,
        ) {
            Ok((written, _weak_banner)) => return ArchiveActionOutcome::Ready(written),
            Err(ArchiveError::Crypto(CryptoError::Cancelled)) => {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(String::from(explorer_ui::err_cancelled_by_user(
                        lang,
                    ))),
                };
            }
            Err(ArchiveError::Zip(ZipError::WeakZipCryptoOptInRequired { .. })) => {
                return ArchiveActionOutcome::NeedsWeakZipCryptoOptIn;
            }
            Err(
                ArchiveError::PasswordRequired
                | ArchiveError::WrongPassword
                | ArchiveError::Zip(
                    pccryptor_core::ZipError::PasswordRequired { .. }
                    | pccryptor_core::ZipError::WrongPassword { .. },
                ),
            ) => {
                saw_pw_err = true;
            }
            Err(err) => {
                return ArchiveActionOutcome::Failed {
                    message_ru: format_archive_error(&err, lang),
                };
            }
        }
    }

    if saw_pw_err {
        return ArchiveActionOutcome::NeedsPassword {
            reason_fn: explorer_ui::err_wrong_extract_pw,
        };
    }
    ArchiveActionOutcome::Failed {
        message_ru: Zeroizing::new(String::from(explorer_ui::err_extract_entry(lang))),
    }
}

fn build_entry_password_candidates(
    encrypted: bool,
    candidates: &[LockedBytes],
) -> Vec<Option<&[u8]>> {
    let mut try_pws = Vec::with_capacity(candidates.len() + usize::from(!encrypted));
    if !encrypted {
        try_pws.push(None);
    }
    for c in candidates {
        if !c.is_empty() {
            try_pws.push(Some(c.as_bytes()));
        }
    }
    try_pws
}

struct NestedEntryOpenCtx<'a> {
    candidates: &'a [LockedBytes],
    pq_vault: Option<&'a PqVault>,
    override_pw: Option<&'a [u8]>,
    cache_override: bool,
    allow_promote_archive: bool,
    allow_legacy_tfs1: bool,
    lang: Lang,
}

fn unwrap_nested_container_bytes(
    raw: &[u8],
    name_hint: &str,
    kind: ContainerKind,
    open_ctx: &NestedEntryOpenCtx<'_>,
    max_ram_bytes: usize,
) -> ArchiveActionOutcome<(LockedBytes, Option<Zeroizing<String>>)> {
    let lang = open_ctx.lang;
    if kind == ContainerKind::Ssp1 {
        let Some(vault) = open_ctx.pq_vault else {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::need_nested_ssp_short(lang))),
            };
        };
        return match decrypt_container_bytes_to_memory_with_legacy(
            raw,
            name_hint,
            None,
            Some(vault),
            max_ram_bytes,
            open_ctx.allow_legacy_tfs1,
            None,
        ) {
            Ok(mem) => ArchiveActionOutcome::Ready(mem.into_locked_parts()),
            Err(CryptoError::LegacyFormatOptInRequired { .. }) => {
                ArchiveActionOutcome::NeedsLegacyTfs1OptIn
            }
            Err(err) => ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(format_error(&err, lang)),
            },
        };
    }

    if matches!(kind, ContainerKind::Tfs1 | ContainerKind::SosTfs1) && !open_ctx.allow_legacy_tfs1 {
        return ArchiveActionOutcome::NeedsLegacyTfs1OptIn;
    }

    let non_empty: Vec<&[u8]> = open_ctx
        .candidates
        .iter()
        .map(LockedBytes::as_bytes)
        .filter(|p| !p.is_empty())
        .collect();
    if non_empty.is_empty() {
        return ArchiveActionOutcome::NeedsPassword {
            reason_fn: explorer_ui::prompt_nested_file_pw,
        };
    }

    let mut saw_auth_err = false;
    for pw in non_empty {
        match decrypt_container_bytes_to_memory_with_legacy(
            raw,
            name_hint,
            Some(pw),
            open_ctx.pq_vault,
            max_ram_bytes,
            open_ctx.allow_legacy_tfs1,
            None,
        ) {
            Ok(mem) => return ArchiveActionOutcome::Ready(mem.into_locked_parts()),
            Err(CryptoError::LegacyFormatOptInRequired { .. }) => {
                return ArchiveActionOutcome::NeedsLegacyTfs1OptIn;
            }
            Err(CryptoError::AuthenticationFailed | CryptoError::NoMatchingKey) => {
                saw_auth_err = true;
            }
            Err(CryptoError::ZipArchiveError(_)) if kind == ContainerKind::SosTfs1 => {
                saw_auth_err = true;
            }
            Err(err) => {
                return ArchiveActionOutcome::Failed {
                    message_ru: Zeroizing::new(format_error(&err, lang)),
                };
            }
        }
    }

    if saw_auth_err {
        if open_ctx.override_pw.is_some() {
            return ArchiveActionOutcome::Failed {
                message_ru: Zeroizing::new(String::from(explorer_ui::err_nested_container_auth(
                    lang,
                ))),
            };
        }
        return ArchiveActionOutcome::NeedsPassword {
            reason_fn: explorer_ui::prompt_session_pw_nested_file,
        };
    }
    ArchiveActionOutcome::Failed {
        message_ru: Zeroizing::new(String::from(explorer_ui::err_decrypt_nested(lang))),
    }
}

fn open_outer_container_source(
    path: &Path,
    kind: ContainerKind,
    password_utf8: &[u8],
    allow_legacy_tfs1: bool,
    allow_weak_zipcrypto: bool,
) -> Result<(SecureSeekSource, String, ArchiveLimits), CryptoError> {
    match kind {
        ContainerKind::Tfs2 | ContainerKind::Tfs1 => {
            let reader = SecureRandomAccessReader::open_with_legacy(
                path,
                password_utf8,
                allow_legacy_tfs1,
                None,
            )?;
            Ok((
                SecureSeekSource::from_random_access(reader),
                String::new(),
                ArchiveLimits {
                    allow_weak_zipcrypto,
                    ..ArchiveLimits::default()
                },
            ))
        }
        ContainerKind::SosTfs1 => {
            if path_asserts_authenticated_container(path) {
                return Err(CryptoError::AuthenticationFailed);
            }
            if !allow_legacy_tfs1 {
                return Err(CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" });
            }
            let mut mem = decrypt_sos_tfs1_to_memory(
                path,
                password_utf8,
                DEFAULT_VIEWER_MAX_RAM_BYTES,
                None,
            )?;
            let locked = LockedBytes::from_slice(mem.as_bytes());
            mem.zeroize_now();
            drop(mem);
            let limits = ArchiveLimits {
                strip_trailing_zip_byte: Some(SOS_TFS1_PAD_BYTE),
                allow_weak_zipcrypto,
                ..ArchiveLimits::default()
            };
            Ok((
                SecureSeekSource::from_locked_bytes(locked),
                String::from("archive.zip"),
                limits,
            ))
        }
        ContainerKind::Age => {
            let mut mem =
                decrypt_to_zeroizing_vec(path, password_utf8, DEFAULT_VIEWER_MAX_RAM_BYTES, None)?;
            let locked = LockedBytes::from_slice(mem.as_bytes());
            mem.zeroize_now();
            drop(mem);
            Ok((
                SecureSeekSource::from_locked_bytes(locked),
                String::new(),
                ArchiveLimits {
                    allow_weak_zipcrypto,
                    ..ArchiveLimits::default()
                },
            ))
        }
        ContainerKind::Ssp1 => Err(CryptoError::NoMatchingKey),
    }
}

/// Decouples outer container authentication from inner archive password resolution (`KB-07-06`),
/// trying `None` first and then every candidate password in `candidates` via `try_clone()`.
fn open_archive_from_source_with_candidates(
    source: &SecureSeekSource,
    name_hint: &str,
    open_mode: ArchiveOpenMode,
    limits: ArchiveLimits,
    candidates: &[LockedBytes],
    ram_budget: &Arc<ArchiveRamBudget>,
) -> Result<UniversalArchive, ArchiveError> {
    let first = source.try_clone()?;
    match UniversalArchive::open(
        first,
        name_hint,
        None,
        open_mode,
        limits,
        Arc::clone(ram_budget),
        None,
    ) {
        Ok(archive) => Ok(archive),
        Err(ArchiveError::PasswordRequired | ArchiveError::WrongPassword) => {
            let mut last_err = ArchiveError::PasswordRequired;
            for pw in candidates {
                if pw.is_empty() {
                    continue;
                }
                let cloned = source.try_clone()?;
                match UniversalArchive::open(
                    cloned,
                    name_hint,
                    Some(pw.as_bytes()),
                    open_mode,
                    limits,
                    Arc::clone(ram_budget),
                    None,
                ) {
                    Ok(archive) => return Ok(archive),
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

fn archive_tree_item_to_row(item: ArchiveTreeItem, show_full_path: bool) -> ExplorerRow {
    let display = if show_full_path {
        Zeroizing::new(item.full_path.as_str().to_owned())
    } else {
        Zeroizing::new(item.display_name.as_str().to_owned())
    };
    if item.is_dir {
        return ExplorerRow {
            display_name: display,
            badge: ExplorerBadge::Folder,
            content_kind: ContentKind::BinaryUnknown,
            size_bytes: 0,
            modified_unix_secs: item.modified_unix_secs,
            is_dir: true,
            source: ExplorerRowSource::ArchiveDir {
                full_path: item.full_path,
            },
        };
    }

    let badge = match detect_container_kind_from_name(item.display_name.as_str()) {
        Some(ContainerKind::Tfs2) => ExplorerBadge::Tfs2,
        Some(ContainerKind::Tfs1) => ExplorerBadge::Tfs1,
        Some(ContainerKind::SosTfs1) => ExplorerBadge::SosTfs1,
        Some(ContainerKind::Ssp1) => ExplorerBadge::Ssp1,
        Some(ContainerKind::Age) => ExplorerBadge::Age,
        None => match item.content_kind_hint {
            ContentKind::ZipArchive => ExplorerBadge::Zip,
            ContentKind::SevenZArchive => ExplorerBadge::SevenZ,
            ContentKind::TarArchive => ExplorerBadge::Tar,
            ContentKind::RarArchive => ExplorerBadge::Rar,
            _ => ExplorerBadge::PlainFile,
        },
    };
    ExplorerRow {
        display_name: display,
        badge,
        content_kind: item.content_kind_hint,
        size_bytes: item.uncompressed_size,
        modified_unix_secs: item.modified_unix_secs,
        is_dir: false,
        source: ExplorerRowSource::ArchiveEntry {
            entry_index: item.entry_index.unwrap_or(0),
            full_path: item.full_path,
            encryption: item.encryption,
            direct_streamable: item.direct_streamable,
        },
    }
}

fn list_direct_subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let _ = read_dir_zeroizing(dir, |entry| {
        if entry.is_dir && !entry.is_reparse_point {
            out.push(entry.join_path(dir));
        }
        true
    });
    out
}

fn scan_disk_rows(
    base_dir: &Path,
    query: &str,
    recursive: bool,
    filter: FileTypeFilter,
    sort_col: SortColumn,
    descending: bool,
    lang: Lang,
) -> std::io::Result<Vec<ExplorerRow>> {
    let query_lower = Zeroizing::new(query.trim().to_lowercase());
    let mut dirs: Vec<ExplorerRow> = Vec::new();
    let mut files: Vec<ExplorerRow> = Vec::new();
    let mut visited = 0usize;
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(base_dir.to_path_buf(), 0)];

    while let Some((cur_dir, depth)) = stack.pop() {
        if !seen_dirs.insert(cur_dir.clone()) {
            continue;
        }
        let read_res = read_dir_zeroizing(&cur_dir, |entry| {
            if visited >= MAX_RECURSIVE_DISK_SCAN_ENTRIES {
                return false;
            }
            if entry.is_reparse_point {
                return true;
            }
            visited = visited.saturating_add(1);
            let path = entry.join_path(&cur_dir);
            let modified = entry.modified_unix_secs;
            let rel_display = make_disk_display_name(base_dir, &path, recursive);
            let matches_q = query_lower.is_empty()
                || Zeroizing::new(rel_display.to_lowercase()).contains(query_lower.as_str());

            if entry.is_dir {
                if recursive && depth < MAX_RECURSIVE_DISK_SCAN_DEPTH {
                    stack.push((path.clone(), depth + 1));
                }
                if filter == FileTypeFilter::All && matches_q {
                    dirs.push(ExplorerRow {
                        display_name: rel_display,
                        badge: ExplorerBadge::Folder,
                        content_kind: ContentKind::BinaryUnknown,
                        size_bytes: 0,
                        modified_unix_secs: modified,
                        is_dir: true,
                        source: ExplorerRowSource::DiskDir(path),
                    });
                }
            } else if entry.is_file {
                let mut probe = Zeroizing::new([0u8; 64]);
                let got = entry.read_prefix(probe.as_mut_slice());
                let head = probe.get(..got).unwrap_or(&[]);
                let row = classify_disk_file(&path, rel_display, entry.size_bytes, modified, head);
                probe.zeroize();
                if filter.matches_kind(row.content_kind) && matches_q {
                    files.push(row);
                }
            }
            true
        });
        if let Err(err) = read_res {
            if depth == 0 {
                return Err(err);
            }
        }
    }

    sort_explorer_rows(&mut dirs, SortColumn::Name, descending, lang);
    sort_explorer_rows(&mut files, sort_col, descending, lang);
    dirs.extend(files);
    Ok(dirs)
}

fn make_disk_display_name(base_dir: &Path, path: &Path, recursive: bool) -> Zeroizing<String> {
    if recursive {
        if let Ok(rel) = path.strip_prefix(base_dir) {
            return Zeroizing::new(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    Zeroizing::new(name)
}

fn classify_disk_file(
    path: &Path,
    display_name: Zeroizing<String>,
    size_bytes: u64,
    modified_unix_secs: Option<i64>,
    prefix: &[u8],
) -> ExplorerRow {
    let container = detect_container_kind_disk_prefix(prefix, size_bytes);
    let stripped = strip_outer_encrypted_suffixes(display_name.as_str());

    let (archive_format, content_kind, badge) = match container {
        Some(ContainerKind::SosTfs1) => (
            Some(ArchiveFormat::Zip),
            ContentKind::ZipArchive,
            ExplorerBadge::SosTfs1,
        ),
        Some(ck) => {
            let af = detect_archive_format(stripped, &[]);
            let ck_hint = archive_fmt_to_content_kind(af)
                .unwrap_or_else(|| detect_content_kind(Path::new(stripped), &[]));
            let b = match ck {
                ContainerKind::Tfs2 => ExplorerBadge::Tfs2,
                ContainerKind::Tfs1 => ExplorerBadge::Tfs1,
                ContainerKind::SosTfs1 => ExplorerBadge::SosTfs1,
                ContainerKind::Ssp1 => ExplorerBadge::Ssp1,
                ContainerKind::Age => ExplorerBadge::Age,
            };
            (af, ck_hint, b)
        }
        None => {
            let af = detect_archive_format(display_name.as_str(), prefix);
            let kind = archive_fmt_to_content_kind(af)
                .unwrap_or_else(|| detect_content_kind_full(path, prefix));
            let b = match af {
                Some(ArchiveFormat::Zip) => ExplorerBadge::Zip,
                Some(ArchiveFormat::SevenZ) => ExplorerBadge::SevenZ,
                Some(
                    ArchiveFormat::Tar
                    | ArchiveFormat::TarGz
                    | ArchiveFormat::TarBz2
                    | ArchiveFormat::TarXz
                    | ArchiveFormat::TarZst,
                ) => ExplorerBadge::Tar,
                Some(ArchiveFormat::RarUnsupported) => ExplorerBadge::Rar,
                None => ExplorerBadge::PlainFile,
            };
            (af, kind, b)
        }
    };

    ExplorerRow {
        display_name,
        badge,
        content_kind,
        size_bytes,
        modified_unix_secs,
        is_dir: false,
        source: ExplorerRowSource::DiskFile {
            path: path.to_path_buf(),
            container,
            archive_format,
        },
    }
}

const fn archive_fmt_to_content_kind(af: Option<ArchiveFormat>) -> Option<ContentKind> {
    match af {
        Some(ArchiveFormat::Zip) => Some(ContentKind::ZipArchive),
        Some(ArchiveFormat::SevenZ) => Some(ContentKind::SevenZArchive),
        Some(
            ArchiveFormat::Tar
            | ArchiveFormat::TarGz
            | ArchiveFormat::TarBz2
            | ArchiveFormat::TarXz
            | ArchiveFormat::TarZst,
        ) => Some(ContentKind::TarArchive),
        Some(ArchiveFormat::RarUnsupported) => Some(ContentKind::RarArchive),
        None => None,
    }
}

/// Inspects whether `path` is an archive candidate (plain `.zip`/`.7z`/`.tar.*`/`.rar` by magic or
/// extension, or an encrypted container wrapping an archive such as `.zip.tfs2` or `SosTfs1`).
#[must_use]
pub fn detect_path_archive_candidate(path: &Path) -> Option<ArchiveFormat> {
    pccryptor_core::validate_path_ancestors_no_symlinks(path).ok()?;
    let meta = fs::symlink_metadata(path).ok()?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() {
        return None;
    }
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    match detect_container_kind(path) {
        Ok(ContainerKind::SosTfs1) => Some(ArchiveFormat::Zip),
        Ok(_) => {
            let stripped = strip_outer_encrypted_suffixes(&name);
            detect_archive_format(stripped, &[])
        }
        Err(CryptoError::SymlinkRejected { .. }) => None,
        Err(_) => {
            let sniff = sniff_file_prefix(path).ok()?;
            detect_archive_format(&name, &sniff)
        }
    }
}

fn sniff_file_prefix(path: &Path) -> Result<[u8; 32], CryptoError> {
    let (mut f, _) = pccryptor_core::io_util::open_regular_file_no_follow(path)?;
    let mut buf = [0u8; 32];
    let _ = f.read(&mut buf);
    Ok(buf)
}

fn sort_explorer_rows(rows: &mut [ExplorerRow], col: SortColumn, descending: bool, lang: Lang) {
    rows.sort_by(|a, b| {
        let ord = match col {
            SortColumn::Name => natural_cmp(a.display_name.as_str(), b.display_name.as_str()),
            SortColumn::Size => a
                .size_bytes
                .cmp(&b.size_bytes)
                .then_with(|| natural_cmp(a.display_name.as_str(), b.display_name.as_str())),
            SortColumn::Modified => a
                .modified_unix_secs
                .cmp(&b.modified_unix_secs)
                .then_with(|| natural_cmp(a.display_name.as_str(), b.display_name.as_str())),
            SortColumn::Format => a
                .badge
                .label_for_lang(lang)
                .cmp(b.badge.label_for_lang(lang))
                .then_with(|| natural_cmp(a.display_name.as_str(), b.display_name.as_str())),
        };
        if descending {
            ord.reverse()
        } else {
            ord
        }
    });
}

const fn apply_signed(current: usize, delta: isize, max_val: usize) -> usize {
    if delta < 0 {
        current.saturating_sub(delta.unsigned_abs())
    } else {
        let added = current.saturating_add(delta.unsigned_abs());
        if added > max_val {
            max_val
        } else {
            added
        }
    }
}

/// Formats a UTC Unix timestamp as `DD.MM.YYYY HH:MM` (pure offline arithmetic, zero external deps).
#[must_use]
pub fn format_unix_timestamp_ru(secs_opt: Option<i64>) -> String {
    let Some(secs) = secs_opt else {
        return String::from("—");
    };
    if secs < 0 {
        return String::from("—");
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let (year, month, day) = civil_from_days(days);
    format!("{day:02}.{month:02}.{year:04} {hour:02}:{minute:02}")
}

/// Howard Hinnant's exact civil-from-days conversion (proleptic Gregorian calendar).
const fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    (yr, m, d)
}

/// Returns the non-secret outer display title for a path (safe for Main Window banners).
#[must_use]
pub fn safe_outer_label(path: &Path) -> String {
    if path.is_dir() {
        path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    } else {
        original_display_name(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pccryptor_core::{build_zip_in_memory, encrypt_bytes_to_tfs2_atomic};
    use tempfile::tempdir;

    #[test]
    fn auto_lock_preset_cycle_and_labels() {
        assert_eq!(
            ExplorerAutoLockPreset::default(),
            ExplorerAutoLockPreset::Min5
        );
        assert_eq!(ExplorerAutoLockPreset::Min2.seconds(), Some(120));
        assert_eq!(ExplorerAutoLockPreset::Min5.seconds(), Some(300));
        assert_eq!(ExplorerAutoLockPreset::Min15.seconds(), Some(900));
        assert_eq!(ExplorerAutoLockPreset::Off.seconds(), None);
        assert_eq!(
            ExplorerAutoLockPreset::Min2.next(),
            ExplorerAutoLockPreset::Min5
        );
        assert_eq!(
            ExplorerAutoLockPreset::Min5.next(),
            ExplorerAutoLockPreset::Min15
        );
        assert_eq!(
            ExplorerAutoLockPreset::Min15.next(),
            ExplorerAutoLockPreset::Off
        );
        assert_eq!(
            ExplorerAutoLockPreset::Off.next(),
            ExplorerAutoLockPreset::Min2
        );
    }

    #[test]
    fn keyring_dedup_and_wipe_clears_all_secrets() {
        let mut kr = SessionKeyring::new(LockedBytes::from_slice(b"master-pw-1"), None);
        assert!(kr.has_master_password());
        kr.add_secondary_password(LockedBytes::from_slice(b"master-pw-1"));
        assert_eq!(kr.secondary_count(), 0);
        kr.add_secondary_password(LockedBytes::from_slice(b"vault-pw-2"));
        kr.add_secondary_password(LockedBytes::from_slice(b"vault-pw-2"));
        assert_eq!(kr.secondary_count(), 1);
        assert_eq!(kr.candidate_passwords(None).len(), 2);

        kr.lock_and_wipe();
        assert!(kr.is_locked());
        assert!(!kr.has_master_password());
        assert_eq!(kr.secondary_count(), 0);
        assert!(kr.candidate_passwords(None).is_empty());
    }

    #[test]
    fn explorer_model_cross_boundary_disk_to_encrypted_zip_and_back_wipes_ram() {
        let dir = tempdir().expect("tempdir");
        let sub = dir.path().join("docs");
        fs::create_dir_all(&sub).expect("mkdir");
        let pw = b"explorer-state-pass-2026";
        let zip_bytes = build_zip_in_memory(
            &[
                ("notes/alpha.txt", b"secret-alpha"),
                ("notes/beta.txt", b"secret-beta"),
            ],
            true,
        )
        .expect("build zip");
        let zip_enc = sub.join("vault.zip.tfs2");
        encrypt_bytes_to_tfs2_atomic(&zip_bytes, &zip_enc, pw, false, None).expect("enc");

        let kr = SessionKeyring::new(LockedBytes::from_slice(pw), None);
        let mut model = ExplorerModel::new(dir.path().to_path_buf(), kr);
        assert_eq!(model.rows().len(), 1);
        assert!(model.rows()[0].is_dir);

        model.navigate_disk_dir(sub);
        assert_eq!(model.rows().len(), 1);
        assert_eq!(model.rows()[0].badge, ExplorerBadge::Tfs2);

        let res = model.open_disk_archive(&zip_enc, None, false);
        assert!(matches!(res, ArchiveActionOutcome::Ready(())));
        assert!(model.location_summary().in_archive);
        assert_eq!(model.rows().len(), 1); // "notes" dir
        model.navigate_archive_dir("notes");
        assert_eq!(model.rows().len(), 2);

        // Search filter inside archive.
        model.set_search_query("BETA");
        assert_eq!(model.rows().len(), 1);
        assert_eq!(model.rows()[0].display_name.as_str(), "beta.txt");
        model.clear_search();

        // Navigate up twice -> back to disk dir, archive RAM wiped.
        assert!(model.go_up());
        assert!(model.location_summary().in_archive);
        assert!(model.go_up());
        assert!(!model.location_summary().in_archive);
        assert_eq!(model.location_summary().ram_budget_used_bytes, 0);
    }

    #[test]
    fn unix_timestamp_formatter_known_epoch_and_date() {
        assert_eq!(format_unix_timestamp_ru(None), "—");
        assert_eq!(format_unix_timestamp_ru(Some(0)), "01.01.1970 00:00");
        assert_eq!(
            format_unix_timestamp_ru(Some(1_704_067_200)),
            "01.01.2024 00:00"
        );
    }

    #[test]
    fn explorer_model_distinct_outer_tfs2_age_and_inner_7z_passwords_plus_nested_winzip_prompt() {
        // Deterministic encrypted-header .7z (`pw = "Inner7z-Pass#2"`, entry `vault/secret.txt` = `DISTINCT_7Z_OK`).
        const ENC_HEADER_7Z: [u8; 274] = [
            0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04, 0x2A, 0x22, 0x14, 0x1D, 0xA0, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x52, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x6A, 0xFA, 0xAB, 0x59, 0x12, 0xFE, 0x24, 0x61, 0x65, 0xCB, 0x86, 0xD9, 0xC4, 0xD2,
            0xE9, 0x62, 0xE5, 0x24, 0x18, 0xAC, 0x02, 0x37, 0x98, 0x2E, 0x84, 0xEC, 0xA1, 0x13,
            0x7F, 0xA9, 0x76, 0x8B, 0x99, 0xEA, 0x30, 0x00, 0x81, 0x6D, 0xA7, 0x56, 0xC7, 0x02,
            0xE1, 0x6B, 0xBD, 0x2C, 0xBA, 0x53, 0xC8, 0x59, 0xA4, 0x2F, 0x5A, 0x9D, 0x1A, 0x26,
            0x26, 0x05, 0xC6, 0xF4, 0xD3, 0x87, 0x85, 0x88, 0x12, 0xCB, 0x33, 0xE1, 0x73, 0x4C,
            0x48, 0xEC, 0xAE, 0xA8, 0x71, 0x0A, 0x9E, 0x23, 0x82, 0x19, 0x26, 0xBB, 0x46, 0xD3,
            0xA6, 0x4B, 0x10, 0xF4, 0xD2, 0x1C, 0xC3, 0xBB, 0x0E, 0x89, 0x64, 0x21, 0xF3, 0xF9,
            0x1E, 0xBA, 0xC9, 0xCF, 0xB2, 0x8B, 0xCA, 0xDE, 0xBC, 0x52, 0xC7, 0x2D, 0x9E, 0x69,
            0x1F, 0x6A, 0x47, 0x0A, 0x38, 0x96, 0x3A, 0xA4, 0x66, 0x49, 0x6A, 0x35, 0xB0, 0x5B,
            0x7E, 0x0C, 0x84, 0x68, 0x31, 0x6A, 0xFD, 0x73, 0x47, 0xCD, 0xD0, 0xD8, 0xF3, 0xA2,
            0x56, 0xDF, 0xA0, 0xA9, 0xC0, 0x51, 0xEF, 0x8B, 0x8E, 0x36, 0x77, 0x9A, 0x7E, 0xD7,
            0x17, 0x61, 0xBD, 0xCA, 0xFE, 0x3C, 0x38, 0x1D, 0xBD, 0x3A, 0x17, 0x06, 0x20, 0x01,
            0x09, 0x80, 0x80, 0x0A, 0x01, 0x2F, 0xCB, 0xD0, 0x68, 0x00, 0x07, 0x0B, 0x01, 0x00,
            0x02, 0x24, 0x06, 0xF1, 0x07, 0x01, 0x22, 0xD3, 0xFF, 0x60, 0x05, 0x20, 0x05, 0x44,
            0xD9, 0x7C, 0x7B, 0x99, 0x31, 0x03, 0x96, 0x94, 0x06, 0xD7, 0xE7, 0x63, 0x24, 0x17,
            0xB4, 0x8E, 0x3C, 0x02, 0xEA, 0xA7, 0x35, 0x1E, 0x96, 0xDA, 0x2C, 0x40, 0xB6, 0x23,
            0x03, 0x01, 0x01, 0x05, 0x5D, 0x00, 0x00, 0x80, 0x00, 0x01, 0x00, 0x0C, 0x75, 0x77,
            0x0A, 0x01, 0xFB, 0xC3, 0x0E, 0x4E, 0x00, 0x00,
        ];
        // Deterministic WinZip AES-256 .zip (`pw = "NestedZip-Pass#3"`, entry `inner.zip` -> `leaf.txt` = `NESTED_WINZIP_OK`).
        const NESTED_WINZIP: [u8; 296] = [
            0x50, 0x4B, 0x03, 0x04, 0x33, 0x00, 0x01, 0x08, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x9E, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x09, 0x00,
            0x0B, 0x00, 0x69, 0x6E, 0x6E, 0x65, 0x72, 0x2E, 0x7A, 0x69, 0x70, 0x01, 0x99, 0x07,
            0x00, 0x02, 0x00, 0x41, 0x45, 0x03, 0x00, 0x00, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
            0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0x7F, 0xEB, 0xAC, 0x9E,
            0x0E, 0x8B, 0xFE, 0xDA, 0x9A, 0xF1, 0x1B, 0x67, 0xF9, 0x42, 0x1D, 0x67, 0x08, 0xF8,
            0x4A, 0x77, 0x9A, 0x4F, 0xC2, 0x80, 0x94, 0x46, 0xE7, 0x4E, 0x42, 0x81, 0x4F, 0xF4,
            0x8B, 0x7B, 0x7F, 0x9E, 0x27, 0x0D, 0x3D, 0x4F, 0xFC, 0x16, 0x98, 0x49, 0x22, 0x08,
            0x2E, 0x15, 0xF8, 0x66, 0x93, 0xDC, 0xB7, 0x36, 0x65, 0x29, 0x1E, 0x23, 0x6D, 0x5C,
            0xC9, 0x84, 0x5C, 0xE7, 0xDE, 0xD4, 0xF6, 0x7A, 0x86, 0xC2, 0x30, 0x7E, 0x3D, 0xA9,
            0xBC, 0x5D, 0x1D, 0xDE, 0x0D, 0xFB, 0x0C, 0xE8, 0xEF, 0x88, 0xCB, 0x99, 0x2D, 0xBC,
            0x66, 0x0B, 0x9E, 0xCB, 0x31, 0x4D, 0x1E, 0xF3, 0x2E, 0xC7, 0x42, 0x27, 0x97, 0x39,
            0x9A, 0xDC, 0x1F, 0xD2, 0xBC, 0xFE, 0x2E, 0x01, 0x6B, 0xCD, 0x81, 0x79, 0x41, 0x0D,
            0x62, 0x03, 0x34, 0x32, 0x2E, 0xE9, 0x8D, 0x47, 0x99, 0xD3, 0x45, 0x77, 0x71, 0x64,
            0xFF, 0xD5, 0xCF, 0xF5, 0x29, 0xB1, 0x12, 0xD7, 0xBE, 0xB8, 0xD0, 0x5D, 0x50, 0x4B,
            0x01, 0x02, 0x33, 0x00, 0x33, 0x00, 0x01, 0x08, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x9E, 0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x09, 0x00,
            0x0B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x69, 0x6E, 0x6E, 0x65, 0x72, 0x2E, 0x7A, 0x69, 0x70, 0x01, 0x99, 0x07,
            0x00, 0x02, 0x00, 0x41, 0x45, 0x03, 0x00, 0x00, 0x50, 0x4B, 0x05, 0x06, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x42, 0x00, 0x00, 0x00, 0xD0, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];

        let dir = tempdir().expect("tempdir");
        let outer_tfs2_pw = b"OuterTfs2-Pass#1";
        let outer_age_pw = b"OuterAge-Pass#1";
        let inner_7z_pw = b"Inner7z-Pass#2";
        let nested_zip_pw = b"NestedZip-Pass#3";

        // 1. TFS2 wrapping encrypted-header .7z with DISTINCT outer & inner passwords (`KB-07-06`).
        let sz_tfs2 = dir.path().join("distinct.7z.tfs2");
        encrypt_bytes_to_tfs2_atomic(&ENC_HEADER_7Z, &sz_tfs2, outer_tfs2_pw, true, None)
            .expect("enc 7z tfs2");
        let mut model = ExplorerModel::new(
            dir.path().to_path_buf(),
            SessionKeyring::new(LockedBytes::from_slice(outer_tfs2_pw), None),
        );
        assert!(matches!(
            model.open_disk_archive(&sz_tfs2, None, false),
            ArchiveActionOutcome::NeedsPassword { .. }
        ));
        assert!(matches!(
            model.open_disk_archive(&sz_tfs2, Some(inner_7z_pw), true),
            ArchiveActionOutcome::Ready(())
        ));
        assert!(model.location_summary().in_archive);
        model.navigate_archive_dir("vault");
        let item = match model.prepare_archive_entry_for_viewer(0, None, false, true) {
            ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::ViewerItem(it)) => it,
            _ => panic!("expected inner 7z entry ready"),
        };
        match item.payload {
            ExtractedViewerPayload::LockedBytes(b) => assert_eq!(b.as_bytes(), b"DISTINCT_7Z_OK"),
            ExtractedViewerPayload::StreamingSubRange(_) => panic!("expected LockedBytes"),
        }
        model.close_archive_wipe_ram();

        // 2. .age wrapping encrypted-header .7z with DISTINCT outer & inner passwords (`KB-07-06`).
        let sz_age = dir.path().join("distinct.7z.age");
        let age_bytes = pccryptor_core::encrypt_age_bytes(
            &ENC_HEADER_7Z,
            &pccryptor_core::AgeEncryptTarget::Passphrase {
                passphrase: outer_age_pw,
                work_factor: pccryptor_core::MIN_AGE_SCRYPT_WORK_FACTOR,
            },
            false,
        )
        .expect("enc 7z age");
        fs::write(&sz_age, &age_bytes).expect("write 7z age");
        let mut model_age = ExplorerModel::new(
            dir.path().to_path_buf(),
            SessionKeyring::new(LockedBytes::from_slice(outer_age_pw), None),
        );
        assert!(matches!(
            model_age.open_disk_archive(&sz_age, None, false),
            ArchiveActionOutcome::NeedsPassword { .. }
        ));
        assert!(matches!(
            model_age.open_disk_archive(&sz_age, Some(inner_7z_pw), true),
            ArchiveActionOutcome::Ready(())
        ));
        model_age.close_archive_wipe_ram();

        // 3. Nested WinZip-AES .zip inside outer .zip -> enter_nested_archive prompts NeedsPassword (`KB-07-06`).
        let nested_path = dir.path().join("outer_winzip_nested.zip");
        fs::write(&nested_path, NESTED_WINZIP).expect("write nested winzip");
        let mut model_nested = ExplorerModel::new(
            dir.path().to_path_buf(),
            SessionKeyring::new(LockedBytes::from_slice(b"unrelated-master"), None),
        );
        assert!(matches!(
            model_nested.open_disk_archive(&nested_path, None, false),
            ArchiveActionOutcome::Ready(())
        ));
        assert!(matches!(
            model_nested.enter_nested_archive(0, None, false),
            ArchiveActionOutcome::NeedsPassword { .. }
        ));
        assert!(matches!(
            model_nested.enter_nested_archive(0, Some(nested_zip_pw), true),
            ArchiveActionOutcome::Ready(())
        ));
        assert_eq!(model_nested.location_summary().archive_nesting_depth, 1);
        assert_eq!(model_nested.rows().len(), 1);
        assert_eq!(model_nested.rows()[0].display_name.as_str(), "leaf.txt");
    }

    #[cfg(windows)]
    #[test]
    fn kb_12_01_detect_path_archive_candidate_rejects_ancestor_ntfs_junction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target_dir = dir.path().join("real_arc_dir");
        fs::create_dir_all(&target_dir).expect("mkdir target");
        let real_zip = target_dir.join("vault.zip");
        let zip_bytes =
            pccryptor_core::build_zip_in_memory(&[("doc.txt", b"data")], false).expect("zip");
        fs::write(&real_zip, &zip_bytes).expect("write zip");

        let junc_dir = dir.path().join("junc_arc_dir");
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

        let through_junc = junc_dir.join("vault.zip");
        assert_eq!(
            detect_path_archive_candidate(&through_junc),
            None,
            "detect_path_archive_candidate must return None without following ancestor NTFS junction"
        );
        assert!(
            matches!(
                sniff_file_prefix(&through_junc),
                Err(CryptoError::SymlinkRejected { .. })
            ),
            "sniff_file_prefix must fail closed on ancestor NTFS junction"
        );
        assert_eq!(
            detect_path_archive_candidate(&real_zip),
            Some(ArchiveFormat::Zip)
        );
    }

    #[cfg(windows)]
    #[test]
    fn ext_p2_09_navigate_disk_dir_rejects_ancestor_junction_without_closing_open_archive() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target_dir = dir.path().join("real_target_dir");
        let nested_sub = target_dir.join("child_sub");
        fs::create_dir_all(&nested_sub).expect("mkdir child_sub");

        let junc_dir = dir.path().join("junc_parent");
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

        let zip_path = dir.path().join("open_vault.zip");
        let zip_bytes =
            pccryptor_core::build_zip_in_memory(&[("inside.txt", b"hello")], false).expect("zip");
        fs::write(&zip_path, &zip_bytes).expect("write zip");

        let mut model = ExplorerModel::new_for_lang(
            dir.path().to_path_buf(),
            SessionKeyring::new(LockedBytes::from_slice(b"pw"), None),
            Lang::Ru,
        );
        assert!(matches!(
            model.open_disk_archive(&zip_path, None, false),
            ArchiveActionOutcome::Ready(())
        ));
        assert!(model.archive_ctx.is_some());

        // Attempt to navigate to descendant under an NTFS junction (`C:\...\junc_parent\child_sub`).
        let through_junc_sub = junc_dir.join("child_sub");
        model.navigate_disk_dir(through_junc_sub);

        assert!(
            model.archive_ctx.is_some(),
            "EXT-P2-09: rejected ancestor-junction navigation must NOT close/wipe active archive"
        );
        assert_eq!(
            model.current_disk_dir(),
            dir.path(),
            "EXT-P2-09: current_disk_dir must remain unchanged on ancestor-junction rejection"
        );
        let (tone, msg) = model.status_banner();
        assert_eq!(tone, BannerTone::Error);
        assert!(
            msg.contains("символической ссылке") || msg.contains("соединения NTFS"),
            "EXT-P2-09: must surface Russian symlink error status, got: {msg}"
        );
    }
}
