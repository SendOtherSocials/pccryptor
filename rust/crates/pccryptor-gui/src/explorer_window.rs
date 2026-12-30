use std::cell::RefCell;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pccryptor_core::{
    canonicalize_best_effort, check_path_overlap, decrypt_age_file_atomic,
    decrypt_file_atomic_with_legacy, decrypt_sos_tfs1_to_zip_atomic, decrypt_ssp1_file_atomic,
    delete_file_optional_zero_overwrite, detect_container_kind, detect_container_kind_from_name,
    encrypt_file_atomic, ensure_distinct_source_and_dest, format_archive_error, inspect_file,
    is_reparse_or_symlink, original_display_name, pack_paths_to_zip_tfs2_atomic_with_shred,
    path_asserts_authenticated_container, rar_unsupported_notice,
    shred_file_best_effort_cancellable, shred_source_paths_dedup_safe,
    update_tfs2_zip_atomic_with_shred, validate_dest_ancestors_no_symlinks,
    validate_path_ancestors_no_symlinks, verify_file, AgeDecryptCredentials, AgeX25519Identity,
    ArchiveError, ArchiveFormat, ContainerKind, ContentKind, CryptoError, FileFormat,
    FileTypeFilter, Lang, LockedBytes, PqVault, SortColumn, VaultAuditSummary, ZeroizedPathKey,
    ZipVaultMutation, DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
};
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, InvalidateRect, UpdateWindow, HDC, PAINTSTRUCT,
};
use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, SetFocus, VK_BACK, VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F2,
    VK_HOME, VK_LEFT, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN, VK_SPACE, VK_UP,
};
use windows_sys::Win32::UI::Shell::{DragAcceptFiles, HDROP};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetWindow,
    GetWindowLongPtrW, IsWindow, IsWindowVisible, KillTimer, LoadCursorW, PeekMessageW,
    PostMessageW, RegisterClassExW, SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowPos,
    SetWindowTextW, ShowWindow, TranslateMessage, BN_CLICKED, CREATESTRUCTW, CS_DBLCLKS,
    CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, GW_OWNER, IDC_ARROW, MINMAXINFO, MSG,
    PM_REMOVE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SW_SHOW, WA_ACTIVE, WA_INACTIVE,
    WM_ACTIVATE, WM_APP, WM_CHAR, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_DPICHANGED,
    WM_DROPFILES, WM_DWMSENDICONICLIVEPREVIEWBITMAP, WM_DWMSENDICONICTHUMBNAIL, WM_ENDSESSION,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_POWERBROADCAST, WM_QUERYENDSESSION,
    WM_RBUTTONUP, WM_SETFOCUS, WM_SIZE, WM_SYSCOMMAND, WM_SYSKEYDOWN, WM_TIMER,
    WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
};
use zeroize::{Zeroize, Zeroizing};

use crate::app_icon::{
    load_app_icons, system_dpi, update_window_icons_for_dpi, DynamicWindowIcons,
};
use crate::dialogs::{
    confirm_yes_no, extract_dropped_paths, path_to_wide_null, pick_open_files, pick_save_file,
};
use crate::explorer_ops::{
    has_tfs2_write_password, normalize_new_txt_name_for_lang,
    normalize_new_zip_vault_name_for_lang, resolve_tfs2_write_password,
    validate_safe_single_name_for_lang, BackgroundAuditHandle, DeleteConfirmCommand,
    DeleteConfirmOverlay, DeleteTarget, TextInputCommand, TextInputOverlay, TextInputPurpose,
};
use crate::explorer_state::{
    detect_path_archive_candidate, extract_archive_entry_from_ctx_cancellable_for_lang,
    ArchiveActionOutcome, ArchiveViewerOpenResult, BreadcrumbTarget, ExplorerAutoLockPreset,
    ExplorerModel, ExplorerRow, ExplorerRowSource, ExtractedViewerPayload, OpenArchiveContext,
    PreparedArchiveViewerItem, SessionKeyring,
};
use crate::fluent_dib::ScrubbedDib;
use crate::fluent_explorer::{
    compute_fluent_explorer_rects, compute_overlay_cta_rect, compute_security_popover,
    dispatch_explorer_pointer_click, hit_test_explorer_hover, paint_fluent_explorer,
    ExplorerContextMenu, ExplorerFluentUi, ExplorerHover, ExplorerLayoutInput, ExplorerPaintData,
    ExplorerPaintFlags, ExplorerPopover, ExplorerUiAction, FluentExplorerRects,
    EXPLORER_LIST_ROW_H, FLUENT_EXPLORER_DEF_H, FLUENT_EXPLORER_DEF_W, FLUENT_EXPLORER_MIN_H,
    FLUENT_EXPLORER_MIN_W,
};
use crate::fluent_icons::{draw_icon, FluentIcon};
use crate::fluent_widgets::{
    arm_mouse_leave_tracking, draw_zeroizing_text_single, inset_rect, paint_elevated_card_shell,
    paint_fluent_button_bg, pt_in_rect, FluentAlign, FluentBtnState, FluentBtnVariant,
};
use crate::i18n_gui::errors_ui::format_error;
use crate::i18n_gui::{active_lang, companion_ui, explorer_ui, explorer_window_title};
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::password_gen_overlay::{PasswordGenCommand, PasswordGenOverlay, PasswordGenSnapshot};
use crate::secure_field::{
    detach_ime_context, is_blocked_ime_or_uia_msg, SecurePasswordBuffer, WM_INPUTLANGCHANGE,
};
use crate::state::{BannerTone, ThemeMode};
use crate::theme::{apply_titlebar_theme, scale_px, ThemeResources};
use crate::viewer_security::{
    any_live_security_degraded, apply_dwm_anti_peek, banner_required_lines,
    clear_any_owned_protected_clipboard, clear_protected_clipboard_if_owned,
    compose_live_security_banner_for_lang, compose_live_security_banner_zeroizing_for_lang,
    copy_protected_utf8, enable_viewer_capture_protection, encode_wide_null_zeroizing,
    invalidate_dwm_iconic_bitmaps, is_session_lock_event, paint_zero_trace_iconic_to_hdc,
    register_session_lock_watch, respond_dwm_iconic_thumbnail, respond_dwm_live_preview,
    scrub_gdi_text_scratch, scrub_ui_thread_stack, scrub_window_surface_black,
    touch_shared_ui_activity, unregister_session_lock_watch, ClipboardClearStatus,
    ClipboardReceipt, DwmAntiPeekStatus, DEFAULT_CLIPBOARD_CLEAR_SECS,
};

/// Win32 `PBT_APMSUSPEND` power-broadcast event (`0x0004`, `EXT-12`).
const PBT_APMSUSPEND_EVENT: WPARAM = 0x0004;
/// Win32 `SC_SCREENSAVE` (`0xF140`) and `SC_MONITORPOWER` (`0xF170`) masks (`CRT-18`).
const SC_SCREENSAVE_CMD: WPARAM = 0xF140;
const SC_MONITORPOWER_CMD: WPARAM = 0xF170;
use crate::viewer_window::{
    SecureViewerConfig, SecureViewerWindow, ViewerConfirmFn, ViewerSnapshot,
    VirtualEntryCipherWarning, VirtualEntrySaverFn, VirtualGallerySource, VirtualViewerEntry,
    VirtualViewerPayload,
};

/// Toolbar command IDs for [`SecureExplorerWindow`] (exposed for live Win32 integration tests).
pub mod explorer_cmd {
    pub const BTN_BACK: u16 = 401;
    pub const BTN_UP: u16 = 402;
    pub const BTN_TREE_TOGGLE: u16 = 403;
    pub const BTN_FIND: u16 = 404;
    pub const BTN_RECURSIVE: u16 = 405;
    pub const BTN_FILTER: u16 = 406;
    pub const BTN_SORT: u16 = 407;
    pub const BTN_THEME: u16 = 408;
    pub const BTN_CURTAIN: u16 = 409;
    pub const BTN_AUTOLOCK: u16 = 410;
    pub const BTN_LOCK_SESSION: u16 = 411;
    pub const BTN_PANIC_CLOSE: u16 = 412;
    pub const BTN_NEW_TXT: u16 = 413;
    pub const BTN_PASSGEN: u16 = 414;
    pub const BTN_ADD_FILES: u16 = 415;
    pub const BTN_CREATE_ZIP: u16 = 416;
    pub const BTN_EXTRACT: u16 = 417;
    pub const BTN_NEW_FOLDER: u16 = 418;
    pub const BTN_RENAME: u16 = 419;
    pub const BTN_DELETE: u16 = 420;
    pub const BTN_AUDIT: u16 = 421;
    pub const BTN_SHRED_ORIGINALS: u16 = 422;
}

/// Static Russian caption for the Explorer opt-in shredder toggle when OFF (default).
pub const EXPLORER_SHRED_BTN_OFF_RU: &str = "Шреддер исходн.: Выкл";
/// Static Russian caption for the Explorer opt-in shredder toggle when ON.
pub const EXPLORER_SHRED_BTN_ON_RU: &str = "Шреддер исходн.: Вкл!";

const EXPLORER_WINDOW_STYLE: u32 = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
const EXPLORER_MIN_W: i32 = FLUENT_EXPLORER_MIN_W;
const EXPLORER_MIN_H: i32 = FLUENT_EXPLORER_MIN_H;
const EXPLORER_DEF_W: i32 = FLUENT_EXPLORER_DEF_W;
const EXPLORER_DEF_H: i32 = FLUENT_EXPLORER_DEF_H;
const EXPLORER_TIMER_ID: usize = 61;
const EXPLORER_TIMER_MS: u32 = 500;
const EXPLORER_WORKER_TIMER_ID: usize = 62;
const EXPLORER_WORKER_TIMER_MS: u32 = 50;
const WM_APP_EXPLORER_OP_DONE: u32 = WM_APP + 52;

const EXPLORER_WINDOW_CLASS: &[u16] = &[
    b'P' as u16,
    b'c' as u16,
    b'C' as u16,
    b'r' as u16,
    b'y' as u16,
    b'p' as u16,
    b't' as u16,
    b'o' as u16,
    b'r' as u16,
    b'E' as u16,
    b'x' as u16,
    b'p' as u16,
    b'l' as u16,
    b'o' as u16,
    b'r' as u16,
    b'e' as u16,
    b'r' as u16,
    0,
];

/// Startup configuration for [`SecureExplorerWindow`] (`BLK-07B` / `BLK-07C`).
pub struct SecureExplorerConfig {
    pub initial_target: PathBuf,
    pub password: LockedBytes,
    pub pq_vault: Option<Arc<PqVault>>,
    pub theme_mode: ThemeMode,
    pub show_window: bool,
    pub auto_lock: ExplorerAutoLockPreset,
    pub clipboard_clear_secs: u64,
    pub confirm_prompt: Option<ViewerConfirmFn>,
    /// Explicit session opt-in to open unauthenticated legacy `TFS1`/`SosTfs1` (`CRT-03`).
    pub allow_legacy_tfs1: bool,
    /// Explicit session opt-in to decrypt weak legacy PKWARE `ZipCrypto` entries (`CRT-14`).
    pub allow_weak_zipcrypto: bool,
}

impl SecureExplorerConfig {
    /// Creates a default Explorer configuration for a folder OR archive `initial_target`.
    #[must_use]
    pub const fn new(
        initial_target: PathBuf,
        password: LockedBytes,
        theme_mode: ThemeMode,
    ) -> Self {
        Self {
            initial_target,
            password,
            pq_vault: None,
            theme_mode,
            show_window: true,
            auto_lock: ExplorerAutoLockPreset::Min5,
            clipboard_clear_secs: DEFAULT_CLIPBOARD_CLEAR_SECS,
            confirm_prompt: None,
            allow_legacy_tfs1: false,
            allow_weak_zipcrypto: false,
        }
    }
}

/// Hardening status reported in [`ExplorerSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerHardeningSnapshot {
    pub capture_protected: bool,
    pub dwm_anti_peek: DwmAntiPeekStatus,
    pub session_watch_active: bool,
    pub keyring_virtual_locked: bool,
}

/// Session keyring status reported inside [`ExplorerSessionSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerKeyringSnapshot {
    pub locked: bool,
    pub has_master: bool,
    pub secondary_count: usize,
}

/// Session keyring & privacy status reported in [`ExplorerSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerSessionSnapshot {
    pub keyring: ExplorerKeyringSnapshot,
    pub curtain_on_focus_loss: bool,
    pub curtain_active: bool,
    pub password_prompt_open: bool,
    pub auto_lock: ExplorerAutoLockPreset,
    pub inactivity_remaining_secs: Option<u64>,
}

/// In-RAM search, type filter, and sort state reported inside [`ExplorerViewSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerFilterSnapshot {
    pub search_open: bool,
    pub search_recursive: bool,
    pub type_filter: FileTypeFilter,
    pub sort_column: SortColumn,
    pub sort_descending: bool,
}

/// Navigation & view filter status reported in [`ExplorerSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerViewSnapshot {
    pub in_archive: bool,
    pub archive_format: Option<ArchiveFormat>,
    pub archive_nesting_depth: usize,
    pub is_plain_archive: bool,
    pub outer_container: Option<ContainerKind>,
    pub row_count: usize,
    pub tree_node_count: usize,
    pub breadcrumb_count: usize,
    pub selected_row: usize,
    pub ram_budget_used_bytes: u64,
    pub tree_visible: bool,
    pub filter: ExplorerFilterSnapshot,
}

/// Custom zero-trace overlay state reported in [`ExplorerSnapshot`] (`BLK-07C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerOverlaySnapshot {
    pub password_gen: Option<PasswordGenSnapshot>,
    pub text_input_open: bool,
    pub delete_confirm_open: bool,
}

/// Vault operations, clipboard, and background integrity audit status (`BLK-07C` / `BLK-09B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerVaultSnapshot {
    pub clipboard_active: bool,
    pub audit_running: bool,
    pub last_audit: Option<VaultAuditSummary>,
    pub shred_source_after_verify: bool,
}

/// Read-only observable snapshot of a live [`SecureExplorerWindow`] (NEVER leaks inner filenames).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplorerSnapshot {
    pub view: ExplorerViewSnapshot,
    pub hardening: ExplorerHardeningSnapshot,
    pub session: ExplorerSessionSnapshot,
    pub overlay: ExplorerOverlaySnapshot,
    pub vault: ExplorerVaultSnapshot,
    pub banner_tone: BannerTone,
    pub banner_text: String,
    pub has_active_viewer: bool,
    pub closed: bool,
}

const fn empty_rect() -> RECT {
    RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    }
}

/// Bitflags packing Explorer boolean UI & security flags cleanly (avoids bool-heavy structs).
#[derive(Clone, Copy, Default)]
struct ExplorerFlags(u16);

impl ExplorerFlags {
    const CAPTURE_PROTECTED: u16 = 1 << 0;
    const SESSION_WATCH: u16 = 1 << 1;
    const TREE_VISIBLE: u16 = 1 << 2;
    const SEARCH_OPEN: u16 = 1 << 3;
    const CURTAIN_ENABLED: u16 = 1 << 4;
    const CURTAIN_ACTIVE: u16 = 1 << 5;
    const SHOW_CHILD_VIEWER: u16 = 1 << 6;
    const CLOSED: u16 = 1 << 7;
    const SHRED_ORIGINALS: u16 = 1 << 8;
    const PENDING_CLOSE_AFTER_MODAL: u16 = 1 << 9;
    const FILTER_STRIP_OPEN: u16 = 1 << 10;
    const SUPPRESS_NEXT_SPACE_CHAR: u16 = 1 << 11;
    /// Latched on manual `ShowCurtainNow`, `lock_session_now(..., true)`, or external/unowned
    /// `WA_INACTIVE`; cleared ONLY on explicit user curtain dismissal (`KB-11-06`).
    const CURTAIN_MANUAL_OR_EXTERNAL: u16 = 1 << 12;
    /// Transient guard held while spawning Explorer's own child `SecureViewerWindow` (`KB-11-06`).
    const OPENING_CHILD_VIEWER: u16 = 1 << 13;

    const fn get(self, mask: u16) -> bool {
        (self.0 & mask) != 0
    }

    const fn set(&mut self, mask: u16, on: bool) {
        if on {
            self.0 |= mask;
        } else {
            self.0 &= !mask;
        }
    }
}

#[derive(Clone)]
enum PendingAuthAction {
    UnlockSession,
    OpenDiskArchive(PathBuf),
    EnterNestedArchive(usize),
    OpenArchiveEntry(usize),
    OpenDiskFile(PathBuf),
    NewRamTxt(Zeroizing<String>),
}

type SharedExplorerConfirmFn = Rc<dyn Fn(&str, &str) -> bool>;

struct PasswordPromptOverlay {
    reason_fn: fn(Lang) -> &'static str,
    reason_ru: &'static str,
    buffer: SecurePasswordBuffer,
    remember_in_keyring: bool,
    pending: PendingAuthAction,
}

impl PasswordPromptOverlay {
    fn new(reason_fn: fn(Lang) -> &'static str, lang: Lang, pending: PendingAuthAction) -> Self {
        Self {
            reason_fn,
            reason_ru: reason_fn(lang),
            buffer: SecurePasswordBuffer::new(),
            remember_in_keyring: true,
            pending,
        }
    }

    fn set_lang(&mut self, lang: Lang) {
        self.reason_ru = (self.reason_fn)(lang);
    }

    fn wipe(&mut self) {
        self.buffer.clear();
    }
}

impl Drop for PasswordPromptOverlay {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[derive(Clone, Copy)]
pub struct BreadcrumbLayoutItem {
    /// `Some(idx)` = real breadcrumb segment index; `None` = collapsed leading `…` chip.
    pub segment_index: Option<usize>,
    /// Target breadcrumb index activated on click (for `…`, jumps to the parent of the first visible segment).
    pub click_index: usize,
    pub rect: RECT,
}

enum ExplorerOpOutcome {
    DiskImport {
        encrypted_count: usize,
        shredded_count: usize,
        skipped_count: usize,
        err_msg: Option<String>,
        cancelled: bool,
        shred_interrupted: bool,
    },
    CreateZipVault {
        res: Result<pccryptor_core::ZipVaultSummary, String>,
        cancelled: bool,
    },
    MutateOpenTfs2Zip {
        outer_path: PathBuf,
        virtual_dir: Zeroizing<String>,
        added_count: usize,
        res: Result<pccryptor_core::ZipVaultSummary, String>,
        cancelled: bool,
    },
    ShredDiskFile {
        res: Result<(), String>,
        cancelled: bool,
    },
    DeleteArchiveEntry {
        outer_path: PathBuf,
        virtual_dir: Zeroizing<String>,
        res: Result<pccryptor_core::ZipVaultSummary, String>,
        cancelled: bool,
    },
    ExtractDiskContainer {
        res: Result<String, String>,
        cancelled: bool,
    },
    ExtractArchiveEntry {
        archive_ctx: Box<OpenArchiveContext>,
        outcome: ArchiveActionOutcome<u64>,
        cancelled: bool,
    },
}

struct ExplorerOpWorkerState {
    cancel: Arc<AtomicBool>,
    start_lock_epoch: u64,
    result: Arc<Mutex<Option<ExplorerOpOutcome>>>,
    handle: Option<JoinHandle<()>>,
}

struct ExplorerState {
    hwnd: HWND,
    theme: ThemeResources,
    dynamic_icons: DynamicWindowIcons,
    rects: FluentExplorerRects,
    fluent_ui: ExplorerFluentUi,
    breadcrumb_layout: Vec<BreadcrumbLayoutItem>,
    model: ExplorerModel,
    flags: ExplorerFlags,
    dwm_anti_peek: DwmAntiPeekStatus,
    auto_lock: ExplorerAutoLockPreset,
    last_activity: Instant,
    password_prompt: Option<PasswordPromptOverlay>,
    password_gen: Option<PasswordGenOverlay>,
    text_input: Option<TextInputOverlay>,
    delete_confirm: Option<DeleteConfirmOverlay>,
    audit_handle: Option<BackgroundAuditHandle>,
    last_audit: Option<VaultAuditSummary>,
    op_worker: Option<ExplorerOpWorkerState>,
    clipboard_clear_secs: u64,
    clipboard_receipt: Option<ClipboardReceipt>,
    confirm_prompt: Option<SharedExplorerConfirmFn>,
    active_viewer: Option<SecureViewerWindow>,
    modal_depth: u32,
    lock_epoch: u64,
}

impl ExplorerState {
    const fn lang(&self) -> Lang {
        self.theme.lang
    }

    fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
        touch_shared_ui_activity();
    }

    const fn is_native_modal_active(&self) -> bool {
        self.modal_depth > 0
    }

    const fn is_op_worker_active(&self) -> bool {
        self.op_worker.is_some()
    }

    const fn is_busy_for_mutations(&self) -> bool {
        self.flags.get(ExplorerFlags::CLOSED)
            || self.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
            || self.is_native_modal_active()
            || self.is_op_worker_active()
    }

    const fn is_session_aborted(&self) -> bool {
        self.flags.get(ExplorerFlags::CLOSED)
            || self.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
            || self.model.keyring().is_locked()
    }

    fn is_editable_tfs2_zip(&self) -> bool {
        let loc = self.model.location_summary();
        loc.in_archive
            && loc.archive_nesting_depth == 0
            && loc.outer_container == Some(ContainerKind::Tfs2)
            && loc.archive_format == Some(ArchiveFormat::Zip)
    }

    const fn has_modal_overlay(&self) -> bool {
        self.password_prompt.is_some()
            || self.password_gen.is_some()
            || self.text_input.is_some()
            || self.delete_confirm.is_some()
    }

    fn wipe_non_auth_overlays(&mut self) {
        if let Some(mut pg) = self.password_gen.take() {
            pg.wipe();
        }
        if let Some(mut ti) = self.text_input.take() {
            ti.wipe();
        }
        if let Some(mut dc) = self.delete_confirm.take() {
            dc.wipe();
        }
    }

    fn inactivity_remaining_secs(&self, now: Instant) -> Option<u64> {
        let total = self.auto_lock.duration()?;
        let elapsed = now.saturating_duration_since(self.last_activity);
        let rem = total.saturating_sub(elapsed);
        if rem.is_zero() {
            Some(0)
        } else {
            Some(rem.as_secs() + u64::from(rem.subsec_nanos() > 0))
        }
    }

    fn effective_banner(&self) -> (BannerTone, Zeroizing<String>) {
        let lang = self.lang();
        if !self.flags.get(ExplorerFlags::CAPTURE_PROTECTED) {
            return (
                BannerTone::Error,
                Zeroizing::new(String::from(explorer_ui::exp_wda_failed(lang))),
            );
        }
        if self.model.keyring().is_locked() {
            return (
                BannerTone::Warning,
                Zeroizing::new(String::from(explorer_ui::exp_locked_banner(lang))),
            );
        }
        if let Some((tone, persistent)) = self.model.persistent_banner_for_lang(lang) {
            return compose_live_security_banner_zeroizing_for_lang(
                tone,
                Zeroizing::new(String::from(persistent)),
                lang,
            );
        }
        let (tone, text) = self.model.status_banner();
        if any_live_security_degraded() {
            if tone == BannerTone::Error && !text.is_empty() {
                return (tone, Zeroizing::new(text.to_owned()));
            }
            return compose_live_security_banner_zeroizing_for_lang(
                BannerTone::Warning,
                Zeroizing::new(text.to_owned()),
                lang,
            );
        }
        if !text.is_empty() {
            return (tone, Zeroizing::new(text.to_owned()));
        }
        (
            BannerTone::Success,
            Zeroizing::new(String::from(explorer_ui::exp_idle_banner(lang))),
        )
    }

    /// Conditional Row 4 visual banner (`None` -> `0 px` when idle in standard folder per §8.1).
    /// Persistent security warnings (WDA unavailable, `VirtualLock`/DACL/mitigations degraded,
    /// Plain archive, TFS1 no-MAC, errors) are NEVER dismissible (`CRT6-L02`, `CRT6-L05`).
    fn visual_banner_state(&self) -> Option<(BannerTone, Zeroizing<String>, bool)> {
        let lang = self.lang();
        if !self.flags.get(ExplorerFlags::CAPTURE_PROTECTED) {
            return Some((
                BannerTone::Error,
                Zeroizing::new(String::from(explorer_ui::exp_wda_failed(lang))),
                false,
            ));
        }
        if self.model.keyring().is_locked() {
            return None;
        }
        let degraded = any_live_security_degraded();
        if let Some((tone, persistent)) = self.model.persistent_banner_for_lang(lang) {
            if degraded && tone != BannerTone::Error {
                let (composed_tone, composed_text) =
                    compose_live_security_banner_zeroizing_for_lang(
                        tone,
                        Zeroizing::new(String::from(persistent)),
                        lang,
                    );
                return Some((composed_tone, composed_text, false));
            }
            let dismissible = !matches!(tone, BannerTone::Warning | BannerTone::Error);
            if dismissible && self.fluent_ui.dismissed_info_banner.as_str() == persistent {
                return None;
            }
            return Some((tone, Zeroizing::new(String::from(persistent)), dismissible));
        }
        let (tone, text) = self.model.status_banner();
        if degraded {
            if tone == BannerTone::Error && !text.is_empty() {
                return Some((tone, Zeroizing::new(text.to_owned()), false));
            }
            let (composed_tone, composed_text) = compose_live_security_banner_zeroizing_for_lang(
                BannerTone::Warning,
                Zeroizing::new(text.to_owned()),
                lang,
            );
            return Some((composed_tone, composed_text, false));
        }
        if text.is_empty() {
            return None;
        }
        let dismissible = !matches!(tone, BannerTone::Warning | BannerTone::Error);
        if dismissible && self.fluent_ui.dismissed_info_banner.as_str() == text {
            return None;
        }
        Some((tone, Zeroizing::new(text.to_owned()), dismissible))
    }

    fn layout_input(&self, client_w: i32) -> ExplorerLayoutInput {
        let banner = self.visual_banner_state();
        let mut bits = 0u8;
        if self.flags.get(ExplorerFlags::TREE_VISIBLE) {
            bits |= ExplorerLayoutInput::TREE_VISIBLE;
        }
        if self.flags.get(ExplorerFlags::FILTER_STRIP_OPEN)
            || self.flags.get(ExplorerFlags::SEARCH_OPEN)
        {
            bits |= ExplorerLayoutInput::FILTER_STRIP_OPEN;
        }
        if let Some((_, ref text, dismissible)) = banner {
            bits |= ExplorerLayoutInput::BANNER_VISIBLE;
            if dismissible {
                bits |= ExplorerLayoutInput::BANNER_DISMISSIBLE;
            }
            let force_multi =
                any_live_security_degraded() || !self.flags.get(ExplorerFlags::CAPTURE_PROTECTED);
            let lines = banner_required_lines(
                text.as_str(),
                client_w,
                self.theme.dpi,
                dismissible,
                force_multi,
            );
            if lines >= 3 {
                bits |= ExplorerLayoutInput::BANNER_THREE_LINE;
            } else if lines == 2 {
                bits |= ExplorerLayoutInput::BANNER_TWO_LINE;
            }
        }
        if self.flags.get(ExplorerFlags::SHRED_ORIGINALS) {
            bits |= ExplorerLayoutInput::SHRED_ORIGINALS;
        }
        ExplorerLayoutInput::new(bits)
    }

    fn can_extract_selected(&self) -> bool {
        self.model.selected_item().is_some_and(|row| !row.is_dir)
    }

    fn can_rename_selected(&self) -> bool {
        !self.model.location_summary().in_archive
            && self.model.selected_item().is_some_and(|row| {
                matches!(
                    row.source,
                    ExplorerRowSource::DiskDir(_) | ExplorerRowSource::DiskFile { .. }
                )
            })
    }

    fn can_delete_selected(&self) -> bool {
        self.model.selected_item().is_some()
            && (!self.model.location_summary().in_archive || self.is_editable_tfs2_zip())
    }

    fn visible_list_rows(&self) -> usize {
        let row_h = scale_px(EXPLORER_LIST_ROW_H, self.theme.dpi).max(1);
        usize::try_from(rect_h(self.rects.list_body) / row_h)
            .unwrap_or(10)
            .max(1)
    }

    fn wipe_all_secrets(&mut self) {
        self.lock_epoch = self.lock_epoch.wrapping_add(1);
        self.flags.set(ExplorerFlags::SHRED_ORIGINALS, false);
        self.flags.set(ExplorerFlags::SEARCH_OPEN, false);
        self.flags.set(ExplorerFlags::FILTER_STRIP_OPEN, false);
        self.fluent_ui.close_popups();
        self.fluent_ui.hover = ExplorerHover::None;
        self.fluent_ui.dismissed_info_banner.zeroize();
        if let Some(mut prompt) = self.password_prompt.take() {
            prompt.wipe();
        }
        self.wipe_non_auth_overlays();
        if let Some(mut audit) = self.audit_handle.take() {
            audit.cancel_and_join();
        }
        if let Some(mut worker) = self.op_worker.take() {
            worker.cancel.store(true, Ordering::Release);
            if let Some(handle) = worker.handle.take() {
                let _ = handle.join();
            }
            if let Ok(mut guard) = worker.result.lock() {
                let _ = guard.take();
            }
        }
        let _ = clear_protected_clipboard_if_owned(self.hwnd, &mut self.clipboard_receipt);
        self.model.wipe_all_secrets();
        self.breadcrumb_layout.clear();
    }
}

impl Drop for ExplorerState {
    fn drop(&mut self) {
        self.wipe_all_secrets();
    }
}

/// RAII guard marking a blocking Win32 native modal (`MessageBoxW`/`GetOpenFileNameW`/`GetSaveFileNameW`)
/// as active on the Explorer UI thread so re-entrant mutating commands & `WM_DROPFILES` are
/// cleanly rejected while keeping `WM_WTSSESSION_CHANGE`, `WM_TIMER`, paint, and `WM_CLOSE` live
/// (`KB-09-01`).
struct ExplorerModalGuard {
    state: Rc<RefCell<ExplorerState>>,
}

impl ExplorerModalGuard {
    fn enter(state: &Rc<RefCell<ExplorerState>>) -> Option<Self> {
        {
            let mut st = state.borrow_mut();
            if st.flags.get(ExplorerFlags::CLOSED)
                || st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
                || st.is_native_modal_active()
            {
                return None;
            }
            st.modal_depth = st.modal_depth.saturating_add(1);
        }
        Some(Self {
            state: Rc::clone(state),
        })
    }
}

impl Drop for ExplorerModalGuard {
    fn drop(&mut self) {
        let close_hwnd = {
            let mut st = self.state.borrow_mut();
            st.modal_depth = st.modal_depth.saturating_sub(1);
            if st.modal_depth == 0
                && st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
                && !st.flags.get(ExplorerFlags::CLOSED)
            {
                Some(st.hwnd)
            } else {
                None
            }
        };
        if let Some(hwnd) = close_hwnd {
            if !hwnd.is_null() {
                // SAFETY: Posts deferred `WM_CLOSE` once `modal_depth` unwinds to 0 with zero borrows.
                unsafe {
                    if IsWindow(hwnd) != 0 {
                        let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmOutcome {
    Approved,
    Declined,
    SessionAborted,
}

struct ExplorerCreateInit {
    state: Option<Rc<RefCell<ExplorerState>>>,
}

/// Owned handle to the hardened, zero-trace native Win32 Secure File Manager (`BLK-07B`).
pub struct SecureExplorerWindow {
    hwnd: HWND,
    state: Rc<RefCell<ExplorerState>>,
}

impl SecureExplorerWindow {
    /// Creates and initializes the hardened two-pane Secure Explorer window using the active GUI locale.
    ///
    /// # Errors
    /// Returns a localized diagnostic message if Win32 window creation fails.
    pub fn create(config: SecureExplorerConfig) -> Result<Self, String> {
        Self::create_with_lang(config, active_lang())
    }

    /// Creates and initializes the hardened two-pane Secure Explorer window in explicit locale `lang`.
    ///
    /// # Errors
    /// Returns a localized diagnostic message if Win32 window creation fails.
    pub fn create_with_lang(config: SecureExplorerConfig, lang: Lang) -> Result<Self, String> {
        // SAFETY: Queries current process executable module handle.
        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        register_explorer_class(hinstance);

        let initial_dpi = 96u32;
        let show_window = config.show_window;
        let target = config.initial_target.clone();
        let is_dir = std::fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir());
        let root_dir = if is_dir {
            target.clone()
        } else {
            target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        };

        let keyring = SessionKeyring::new(config.password, config.pq_vault);
        let opens_archive_immediately = !is_dir && detect_path_archive_candidate(&target).is_some();
        let mut model = if opens_archive_immediately {
            ExplorerModel::new_deferred_for_lang(root_dir, keyring, lang)
        } else {
            ExplorerModel::new_for_lang(root_dir, keyring, lang)
        };
        model.set_allow_legacy_tfs1(config.allow_legacy_tfs1);
        model.set_allow_weak_zipcrypto(config.allow_weak_zipcrypto);
        let mut flags = ExplorerFlags::default();
        flags.set(ExplorerFlags::TREE_VISIBLE, true);
        flags.set(ExplorerFlags::CURTAIN_ENABLED, true);
        flags.set(ExplorerFlags::SHOW_CHILD_VIEWER, show_window);

        let clipboard_clear_secs = config.clipboard_clear_secs;
        let confirm_prompt: Option<SharedExplorerConfirmFn> = config.confirm_prompt.map(Rc::from);

        let state = Rc::new(RefCell::new(ExplorerState {
            hwnd: ptr::null_mut(),
            theme: ThemeResources::new_for_lang(config.theme_mode, initial_dpi, lang),
            dynamic_icons: DynamicWindowIcons::default(),
            rects: FluentExplorerRects::default(),
            fluent_ui: ExplorerFluentUi::default(),
            breadcrumb_layout: Vec::new(),
            model,
            flags,
            dwm_anti_peek: DwmAntiPeekStatus::default(),
            auto_lock: config.auto_lock,
            last_activity: {
                touch_shared_ui_activity();
                Instant::now()
            },
            password_prompt: None,
            password_gen: None,
            text_input: None,
            delete_confirm: None,
            audit_handle: None,
            last_audit: None,
            op_worker: None,
            clipboard_clear_secs,
            clipboard_receipt: None,
            confirm_prompt,
            active_viewer: None,
            modal_depth: 0,
            lock_epoch: 0,
        }));

        let mut init = ExplorerCreateInit {
            state: Some(Rc::clone(&state)),
        };
        // Constant static redacted non-secret Win32 title — NEVER exposes decrypted archive inner filenames!
        let title_w = encode_wide_null_zeroizing(explorer_window_title(lang));
        let (outer_w, outer_h) = outer_explorer_size(EXPLORER_DEF_W, EXPLORER_DEF_H, initial_dpi);

        // SAFETY: `init` remains alive on the stack across synchronous `CreateWindowExW`.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                EXPLORER_WINDOW_CLASS.as_ptr(),
                title_w.as_ptr(),
                EXPLORER_WINDOW_STYLE,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                outer_w,
                outer_h,
                ptr::null_mut(),
                ptr::null_mut(),
                hinstance,
                ptr::from_mut(&mut init).cast(),
            )
        };
        if hwnd.is_null() {
            state.borrow_mut().wipe_all_secrets();
            return Err(String::from(explorer_ui::exp_err_create(lang)));
        }

        init_explorer_window_hardening(hwnd, &state, &target, is_dir, show_window);
        Ok(Self { hwnd, state })
    }

    /// Returns the active GUI locale of this Secure Explorer window.
    #[must_use]
    pub fn current_lang(&self) -> Lang {
        self.state.borrow().lang()
    }

    /// Live-switches the Secure Explorer UI, fonts, and static redacted OS title to `new_lang`
    /// (`0` disk writes, `0` registry writes, IME & WDA isolation preserved).
    pub fn set_language(&self, new_lang: Lang) {
        apply_explorer_language(&self.state, new_lang);
    }

    /// Returns the native Win32 handle of the Secure Explorer window.
    #[must_use]
    pub const fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Renders the Secure Explorer client surface directly into a caller-provided GDI `HDC` for
    /// in-process visual verification suites (`CRT6-M2`), without exposing decrypted archive trees
    /// or filenames through external Win32 `WM_PRINT` / `WM_PRINTCLIENT` messages.
    ///
    /// # Safety
    /// `hdc` must be a valid writable Win32 GDI device context matching the window client bounds.
    pub unsafe fn render_client_to_hdc(&self, hdc: HDC) {
        paint_explorer_to_hdc(&self.state, self.hwnd, hdc);
    }

    /// Returns current banner tone without allocating strings.
    #[must_use]
    pub fn banner_tone(&self) -> BannerTone {
        self.state.borrow().effective_banner().0
    }

    /// Returns a read-only observable state snapshot (zero decrypted filenames exposed).
    #[must_use]
    pub fn snapshot(&self) -> ExplorerSnapshot {
        let st = self.state.borrow();
        let now = Instant::now();
        let loc = st.model.location_summary();
        let (sort_col, sort_desc) = st.model.sort_state();
        let (banner_tone, banner_text) = st.effective_banner();
        ExplorerSnapshot {
            view: ExplorerViewSnapshot {
                in_archive: loc.in_archive,
                archive_format: loc.archive_format,
                archive_nesting_depth: loc.archive_nesting_depth,
                is_plain_archive: loc.is_plain_archive,
                outer_container: loc.outer_container,
                row_count: loc.row_count,
                tree_node_count: loc.tree_node_count,
                breadcrumb_count: loc.breadcrumb_count,
                selected_row: st.model.selected_row(),
                ram_budget_used_bytes: loc.ram_budget_used_bytes,
                tree_visible: st.flags.get(ExplorerFlags::TREE_VISIBLE),
                filter: ExplorerFilterSnapshot {
                    search_open: st.flags.get(ExplorerFlags::SEARCH_OPEN),
                    search_recursive: st.model.search_recursive(),
                    type_filter: st.model.type_filter(),
                    sort_column: sort_col,
                    sort_descending: sort_desc,
                },
            },
            hardening: ExplorerHardeningSnapshot {
                capture_protected: st.flags.get(ExplorerFlags::CAPTURE_PROTECTED),
                dwm_anti_peek: st.dwm_anti_peek,
                session_watch_active: st.flags.get(ExplorerFlags::SESSION_WATCH),
                keyring_virtual_locked: st.model.keyring().is_virtual_locked(),
            },
            session: ExplorerSessionSnapshot {
                keyring: ExplorerKeyringSnapshot {
                    locked: st.model.keyring().is_locked(),
                    has_master: st.model.keyring().has_master_password(),
                    secondary_count: st.model.keyring().secondary_count(),
                },
                curtain_on_focus_loss: st.flags.get(ExplorerFlags::CURTAIN_ENABLED),
                curtain_active: st.flags.get(ExplorerFlags::CURTAIN_ACTIVE),
                password_prompt_open: st.password_prompt.is_some(),
                auto_lock: st.auto_lock,
                inactivity_remaining_secs: st.inactivity_remaining_secs(now),
            },
            overlay: ExplorerOverlaySnapshot {
                password_gen: st.password_gen.as_ref().map(PasswordGenOverlay::snapshot),
                text_input_open: st.text_input.is_some(),
                delete_confirm_open: st.delete_confirm.is_some(),
            },
            vault: ExplorerVaultSnapshot {
                clipboard_active: st.clipboard_receipt.is_some(),
                audit_running: st
                    .audit_handle
                    .as_ref()
                    .is_some_and(BackgroundAuditHandle::is_running),
                last_audit: st.last_audit,
                shred_source_after_verify: st.flags.get(ExplorerFlags::SHRED_ORIGINALS),
            },
            banner_tone,
            banner_text: banner_text.as_str().to_owned(),
            has_active_viewer: st
                .active_viewer
                .as_ref()
                .is_some_and(|v| !v.snapshot().closed),
            closed: st.flags.get(ExplorerFlags::CLOSED),
        }
    }

    /// Returns `Zeroizing` copies of visible row display names (for verification tests).
    #[must_use]
    pub fn row_display_names_zeroizing(&self) -> Vec<Zeroizing<String>> {
        self.state
            .borrow()
            .model
            .rows()
            .iter()
            .map(|r| Zeroizing::new(r.display_name.as_str().to_owned()))
            .collect()
    }

    /// Returns static format badge labels (`"TFS2 ✓"`, `"TFS1 !"`, `"SSP1 PQ"`, `"AGE ✓"`, etc.)
    /// for all currently visible rows (`0` decrypted filenames exposed).
    #[must_use]
    pub fn row_format_badges(&self) -> Vec<&'static str> {
        let st = self.state.borrow();
        let lang = st.lang();
        st.model
            .rows()
            .iter()
            .map(|r| r.badge.label_for_lang(lang))
            .collect()
    }

    /// Returns the number of archive-frame entries currently present in Back history
    /// (exposes zero decrypted virtual paths; used by `KB-09-R4-01` regression tests).
    #[must_use]
    pub fn archive_history_count(&self) -> usize {
        self.state.borrow().model.archive_history_count()
    }

    /// Returns the live HWND of any child [`SecureViewerWindow`] opened from this Explorer.
    #[must_use]
    pub fn viewer_hwnd(&self) -> Option<HWND> {
        self.state
            .borrow()
            .active_viewer
            .as_ref()
            .map(SecureViewerWindow::hwnd)
            .filter(|h| {
                // SAFETY: Verifies child Viewer HWND is still a live Win32 window.
                !h.is_null() && unsafe { IsWindow(*h) != 0 }
            })
    }

    /// Installs or replaces the confirmation prompt hook on this Explorer (for live tests).
    pub fn set_confirm_prompt(&self, prompt: Option<ViewerConfirmFn>) {
        self.state.borrow_mut().confirm_prompt = prompt.map(Rc::from);
    }

    /// Installs a confirmation hook on any currently open child [`SecureViewerWindow`] (for tests).
    pub fn set_viewer_confirm_prompt(&self, prompt: Option<ViewerConfirmFn>) {
        if let Some(ref v) = self.state.borrow().active_viewer {
            v.set_confirm_prompt(prompt);
        }
    }

    /// Triggers focus-loss Privacy Curtain on the active child [`SecureViewerWindow`], if open.
    pub fn viewer_trigger_focus_loss(&self) {
        let hwnd = self.viewer_hwnd();
        if let Some(vh) = hwnd {
            // SAFETY: Sends `WM_ACTIVATE(WA_INACTIVE)` strictly outside `self.state` borrow.
            unsafe {
                if IsWindow(vh) != 0 {
                    let _ = SendMessageW(vh, WM_ACTIVATE, WA_INACTIVE as usize, 0);
                }
            }
        }
    }

    /// Forces clipboard expiry and processes a timer tick on the active child [`SecureViewerWindow`].
    pub fn viewer_force_clipboard_timeout_now(&self) {
        if let Some(ref v) = self.state.borrow().active_viewer {
            v.force_clipboard_timeout_now();
        }
    }

    /// Returns a snapshot of any child [`SecureViewerWindow`] launched from this Explorer.
    #[must_use]
    pub fn viewer_snapshot(&self) -> Option<ViewerSnapshot> {
        self.state
            .borrow()
            .active_viewer
            .as_ref()
            .map(SecureViewerWindow::snapshot)
    }

    /// Returns a `Zeroizing<String>` copy of the child viewer's loaded text, if any.
    #[must_use]
    pub fn viewer_document_text_zeroizing(&self) -> Option<Zeroizing<String>> {
        self.state
            .borrow()
            .active_viewer
            .as_ref()
            .map(SecureViewerWindow::document_text_zeroizing)
    }

    /// Dispatches a command (`viewer_cmd::*`) to the active child Secure Viewer, if open.
    pub fn viewer_click_command(&self, cmd_id: u16) {
        let hwnd = self
            .state
            .borrow()
            .active_viewer
            .as_ref()
            .map(SecureViewerWindow::hwnd)
            .filter(|h| !h.is_null());
        if let Some(hwnd) = hwnd {
            // SAFETY: Dispatches `WM_COMMAND` (`BN_CLICKED = 0`) to live child viewer window
            // after dropping `self.state` borrow so virtual-gallery callbacks can re-enter.
            unsafe {
                if IsWindow(hwnd) != 0 {
                    let _ = SendMessageW(hwnd, WM_COMMAND, usize::from(cmd_id), 0);
                }
            }
        }
    }

    /// Sends a keydown virtual key (`VK_LEFT`, `VK_RIGHT`, etc.) to the active child Viewer.
    pub fn viewer_send_keydown(&self, vk: u16) {
        let hwnd = self
            .state
            .borrow()
            .active_viewer
            .as_ref()
            .map(SecureViewerWindow::hwnd)
            .filter(|h| !h.is_null());
        if let Some(hwnd) = hwnd {
            // SAFETY: Dispatches `WM_KEYDOWN` to live child viewer window after dropping
            // `self.state` borrow so virtual-gallery callbacks can re-enter.
            unsafe {
                if IsWindow(hwnd) != 0 {
                    let _ = SendMessageW(hwnd, WM_KEYDOWN, usize::from(vk), 0);
                }
            }
        }
    }

    /// Sends a character (`WM_CHAR`) to the active child Secure Viewer, if open.
    pub fn viewer_send_char(&self, ch: char) {
        let hwnd = self
            .state
            .borrow()
            .active_viewer
            .as_ref()
            .map(SecureViewerWindow::hwnd)
            .filter(|h| !h.is_null());
        if let Some(hwnd) = hwnd {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                // SAFETY: Dispatches `WM_CHAR` to live child viewer after releasing `self.state`.
                unsafe {
                    if IsWindow(hwnd) != 0 {
                        let _ = SendMessageW(hwnd, WM_CHAR, usize::from(*unit), 0);
                    }
                }
            }
        }
    }

    /// Opens the `Ctrl+G` offline password generator inside the active child Secure Viewer.
    pub fn viewer_open_password_generator(&self) {
        if let Some(ref v) = self.state.borrow().active_viewer {
            v.open_password_generator();
        }
    }

    /// Sets password generator length inside the active child Secure Viewer.
    pub fn viewer_password_gen_set_length(&self, len: usize) {
        if let Some(ref v) = self.state.borrow().active_viewer {
            v.password_gen_set_length(len);
        }
    }

    /// Inserts the generated password into the active child Secure Viewer editor.
    pub fn viewer_password_gen_insert(&self) {
        if let Some(ref v) = self.state.borrow().active_viewer {
            v.password_gen_insert();
        }
    }

    /// Copies the generated password into Protected Clipboard from the active child Viewer.
    pub fn viewer_password_gen_copy_protected(&self) {
        if let Some(ref v) = self.state.borrow().active_viewer {
            v.password_gen_copy_protected();
        }
    }

    /// Returns `true` when any Fluent DIB popover or right-click context menu is currently open.
    #[must_use]
    pub fn has_open_popup(&self) -> bool {
        self.state.borrow().fluent_ui.has_popup()
    }

    /// Creates a new encrypted `.txt` in RAM (`Ctrl+N`) inside the current folder or open `TFS2` `.zip`.
    pub fn create_new_ram_txt(&self, name: &str) {
        execute_new_ram_txt_action(&self.state, name);
    }

    /// Opens the offline OS CSPRNG password generator overlay (`Ctrl+G`).
    pub fn open_password_generator(&self) {
        open_explorer_password_generator(&self.state);
    }

    /// Sets password length (`12..=64`) on the active Explorer `Ctrl+G` overlay.
    pub fn password_gen_set_length(&self, len: usize) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(ref mut pg) = st.password_gen {
                pg.set_length(len);
                st.touch_activity();
            }
        }
        invalidate_explorer(&self.state);
    }

    /// Copies the generated password into Protected Clipboard and closes the Explorer `Ctrl+G` overlay.
    pub fn password_gen_copy_protected(&self) {
        apply_explorer_password_gen_command(&self.state, PasswordGenCommand::CopyProtected);
    }

    /// Forces Protected Clipboard expiry and processes a live `WM_TIMER` tick (for tests).
    pub fn force_clipboard_timeout_now(&self) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(ref mut r) = st.clipboard_receipt {
                if let Some(past) =
                    Instant::now().checked_sub(r.clear_after + Duration::from_secs(2))
                {
                    r.copied_at = past;
                }
            }
        }
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches real `WM_TIMER` tick on live Explorer window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_TIMER, EXPLORER_TIMER_ID, 0);
                }
            }
        }
    }

    /// Sets opt-in post-verification shredding of originals for Explorer "Add files" & "+ Create -> New .zip.tfs2 vault".
    pub fn set_shred_source_after_verify(&self, enabled: bool) {
        {
            let mut st = self.state.borrow_mut();
            if st.model.keyring().is_locked() {
                return;
            }
            let lang = st.lang();
            st.flags.set(ExplorerFlags::SHRED_ORIGINALS, enabled);
            st.touch_activity();
            let tone = if enabled {
                BannerTone::Warning
            } else {
                BannerTone::Neutral
            };
            st.model
                .set_status(tone, explorer_ui::exp_shred_status(enabled, lang));
        }
        sync_explorer_layout(&self.state);
    }

    /// Starts background import of external files (`TFS2` in current folder or open `TFS2` `.zip`).
    #[must_use]
    pub fn start_import_external_files(&self, paths: &[PathBuf]) -> bool {
        start_import_external_files_action(&self.state, paths)
    }

    /// Imports external files (encrypting atomically to `TFS2` in current folder or open `TFS2` `.zip`)
    /// on the background worker and pumps Win32 messages until completion.
    pub fn import_external_files(&self, paths: &[PathBuf]) {
        if self.start_import_external_files(paths) {
            let _ = self.wait_for_op_worker(Duration::from_secs(60));
        }
    }

    /// Starts background creation of an authenticated `.zip.tfs2` vault from `sources` (`0` temp `.zip`).
    #[must_use]
    pub fn start_create_zip_vault_from_paths(&self, sources: &[PathBuf], vault_name: &str) -> bool {
        start_create_zip_vault_action(&self.state, sources, vault_name)
    }

    /// Creates a new authenticated `.zip.tfs2` vault directly from `sources` (`0` temp `.zip`)
    /// on the background worker and pumps Win32 messages until completion.
    pub fn create_zip_vault_from_paths(&self, sources: &[PathBuf], vault_name: &str) {
        if self.start_create_zip_vault_from_paths(sources, vault_name) {
            let _ = self.wait_for_op_worker(Duration::from_secs(60));
        }
    }

    /// Returns whether an Explorer background crypto/import/ZIP worker is currently running.
    #[must_use]
    pub fn is_op_worker_running(&self) -> bool {
        self.state.borrow().is_op_worker_active()
    }

    /// Requests cooperative cancellation of the currently active Explorer background worker.
    pub fn cancel_op_worker(&self) {
        cancel_explorer_op_worker(&self.state);
    }

    /// Pumps pending Win32 messages on the owning UI thread without blocking.
    pub fn pump_pending_messages(&self) {
        let mut msg = MSG {
            hwnd: ptr::null_mut(),
            message: 0,
            wParam: 0,
            lParam: 0,
            time: 0,
            pt: POINT { x: 0, y: 0 },
        };
        // SAFETY: Standard non-blocking Win32 message drain on the owning UI thread.
        unsafe {
            while PeekMessageW(ptr::from_mut(&mut msg), ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                let _ = TranslateMessage(ptr::from_ref(&msg));
                let _ = DispatchMessageW(ptr::from_ref(&msg));
            }
        }
    }

    /// Pumps Win32 messages until the active Explorer background worker finishes or `timeout` elapses.
    #[must_use]
    pub fn wait_for_op_worker(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.is_op_worker_running() && Instant::now() < deadline {
            self.pump_pending_messages();
            poll_explorer_op_worker_once(&self.state);
            if !self.is_op_worker_running() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        self.pump_pending_messages();
        !self.is_op_worker_running()
    }

    /// Starts non-blocking atomic extraction to `dest` on the background worker (`EXT-R5-03`).
    ///
    /// Returns `true` if a background worker was spawned.
    #[must_use]
    pub fn start_extract_selected_to_path(&self, dest: &Path) -> bool {
        extract_selected_to_path_inner(&self.state, dest, false)
    }

    /// Atomically extracts the selected entry or encrypted file to `dest` until completion.
    pub fn extract_selected_to_path(&self, dest: &Path) {
        if self.start_extract_selected_to_path(dest) {
            let _ = self.wait_for_op_worker(Duration::from_secs(60));
        }
    }

    /// Creates a new subfolder in the current disk directory.
    pub fn create_folder(&self, name: &str) {
        create_folder_action(&self.state, name);
    }

    /// Renames the currently selected disk file or folder safely.
    pub fn rename_selected(&self, new_name: &str) {
        let src_opt = {
            let st = self.state.borrow();
            match st.model.selected_item().map(|r| &r.source) {
                Some(
                    ExplorerRowSource::DiskDir(p) | ExplorerRowSource::DiskFile { path: p, .. },
                ) => Some(p.clone()),
                _ => None,
            }
        };
        if let Some(src) = src_opt {
            rename_disk_item_action(&self.state, &src, new_name);
        } else {
            let lang = self.state.borrow().lang();
            self.state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, explorer_ui::exp_rename_disk_only(lang));
            invalidate_explorer(&self.state);
        }
    }

    /// Opens the custom DIB delete confirmation overlay (with zero-pass toggle & SSD notice).
    pub fn open_delete_confirm_for_selected(&self) {
        open_delete_confirm_action(&self.state);
    }

    /// Sets optional 1-pass zero overwrite on the active delete confirmation overlay.
    pub fn delete_confirm_set_zero_overwrite(&self, enabled: bool) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(ref mut dc) = st.delete_confirm {
                dc.set_zero_overwrite(enabled);
                st.touch_activity();
            }
        }
        invalidate_explorer(&self.state);
    }

    /// Confirms the active delete overlay, returning `true` when an async shred/ZIP-delete worker
    /// was spawned (`EXT-R5-03`).
    #[must_use]
    pub fn start_confirm_active_delete(&self) -> bool {
        apply_delete_confirm_command(&self.state, DeleteConfirmCommand::Confirm)
    }

    /// Confirms and executes the active delete confirmation overlay (pumping Win32 messages until
    /// any background shred or TFS2 ZIP rewrite finishes).
    pub fn confirm_active_delete(&self) {
        if self.start_confirm_active_delete() {
            let _ = self.wait_for_op_worker(Duration::from_secs(60));
        }
    }

    /// Cancels and wipes the active delete confirmation overlay.
    pub fn cancel_active_delete(&self) {
        let _ = apply_delete_confirm_command(&self.state, DeleteConfirmCommand::Cancel);
    }

    /// Starts (or cancels if running) the background constant-time integrity audit (`0` disk writes).
    pub fn start_background_audit(&self) {
        toggle_background_audit_action(&self.state);
    }

    /// Polls the background integrity audit once (returns `true` if still running).
    #[must_use]
    pub fn poll_background_audit(&self) -> bool {
        poll_background_audit_once(&self.state);
        self.state
            .borrow()
            .audit_handle
            .as_ref()
            .is_some_and(BackgroundAuditHandle::is_running)
    }

    /// Closes and wipes any child Secure Viewer opened from this Explorer (modal-safe, `EXT-R5-02`).
    pub fn close_active_viewer(&self) {
        close_child_viewer(&self.state);
    }

    /// Dispatches a real Win32 `WM_COMMAND` (`explorer_cmd::*`) to this Explorer window.
    pub fn click_command(&self, cmd_id: u16) {
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches `WM_COMMAND` (`BN_CLICKED = 0`) to live Explorer window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_COMMAND, usize::from(cmd_id), 0);
                }
            }
        }
    }

    /// Selects row `index` in the right-pane file list.
    pub fn select_row(&self, index: usize) {
        {
            let mut st = self.state.borrow_mut();
            let vis = st.visible_list_rows();
            st.model.select_row(index, vis);
            st.touch_activity();
        }
        invalidate_explorer(&self.state);
    }

    /// Activates (opens/drills into) row `index` cleanly.
    pub fn activate_row(&self, index: usize) {
        self.select_row(index);
        activate_selected_row(&self.state);
    }

    /// Activates the currently highlighted row.
    pub fn activate_selected(&self) {
        activate_selected_row(&self.state);
    }

    /// Clicks breadcrumb segment `index` (jumping across disk/archive boundaries & wiping popped RAM).
    pub fn click_breadcrumb(&self, index: usize) {
        let target = self
            .state
            .borrow()
            .model
            .breadcrumbs()
            .get(index)
            .map(|b| b.target.clone());
        if let Some(t) = target {
            close_child_viewer(&self.state);
            {
                let mut st = self.state.borrow_mut();
                st.model.jump_to_target(t);
                st.touch_activity();
            }
            scrub_ui_thread_stack();
            sync_explorer_layout(&self.state);
        }
    }

    /// Clicks left-pane folder tree node `index`.
    pub fn click_tree_node(&self, index: usize) {
        let target = self
            .state
            .borrow()
            .model
            .tree_nodes()
            .get(index)
            .map(|n| n.target.clone());
        if let Some(t) = target {
            close_child_viewer(&self.state);
            {
                let mut st = self.state.borrow_mut();
                st.model.jump_to_target(t);
                st.touch_activity();
            }
            scrub_ui_thread_stack();
            sync_explorer_layout(&self.state);
        }
    }

    /// Sets the in-RAM `Ctrl+F` search query programmatically and opens the search bar.
    pub fn set_search_query(&self, query: &str) {
        {
            let mut st = self.state.borrow_mut();
            st.flags.set(ExplorerFlags::SEARCH_OPEN, true);
            st.model.set_search_query(query);
            st.touch_activity();
        }
        sync_explorer_layout(&self.state);
    }

    /// Sets the active [`FileTypeFilter`].
    pub fn set_type_filter(&self, filter: FileTypeFilter) {
        {
            let mut st = self.state.borrow_mut();
            st.model.set_type_filter(filter);
            st.touch_activity();
        }
        sync_explorer_layout(&self.state);
    }

    /// Sorts by column `col` (toggling asc/desc if already active).
    pub fn click_sort_column(&self, col: SortColumn) {
        {
            let mut st = self.state.borrow_mut();
            st.model.click_sort_column(col);
            st.touch_activity();
        }
        sync_explorer_layout(&self.state);
    }

    /// Submits a password into the active custom `Zeroizing` password prompt overlay.
    pub fn submit_password_prompt(&self, password: &str, remember_in_session: bool) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(ref mut overlay) = st.password_prompt {
                overlay.buffer.clear();
                for ch in password.chars() {
                    let _ = overlay.buffer.insert_char(ch);
                }
                overlay.remember_in_keyring = remember_in_session;
            }
        }
        submit_active_password_prompt(&self.state);
    }

    /// Cancels and zeroizes the active custom password prompt overlay.
    pub fn cancel_password_prompt(&self) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(mut overlay) = st.password_prompt.take() {
                overlay.wipe();
            }
            st.touch_activity();
        }
        invalidate_explorer(&self.state);
    }

    /// Sends a real Win32 `WM_CHAR` message to the Explorer window.
    pub fn send_char(&self, ch: char) {
        if self.hwnd.is_null() {
            return;
        }
        let mut units = [0u16; 2];
        for unit in ch.encode_utf16(&mut units) {
            // SAFETY: Sends `WM_CHAR` to live Explorer window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_CHAR, usize::from(*unit), 0);
                }
            }
        }
    }

    /// Sends a real Win32 `WM_KEYDOWN` message to the Explorer window.
    pub fn send_keydown(&self, vk: u16) {
        if !self.hwnd.is_null() {
            // SAFETY: Sends `WM_KEYDOWN` to live Explorer window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_KEYDOWN, usize::from(vk), 0);
                }
            }
        }
    }

    /// Simulates a real Win32 `WM_ACTIVATE(WA_INACTIVE)` event (for focus-loss curtain tests).
    pub fn trigger_focus_loss(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Sends `WM_ACTIVATE` with `WA_INACTIVE`.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_ACTIVATE, WA_INACTIVE as usize, 0);
                }
            }
        }
    }

    /// Dismisses the focus-loss or manual privacy curtain (`KB-11-06`).
    pub fn dismiss_curtain(&self) {
        {
            let mut st = self.state.borrow_mut();
            st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, false);
            st.flags
                .set(ExplorerFlags::CURTAIN_MANUAL_OR_EXTERNAL, false);
            st.touch_activity();
        }
        invalidate_explorer(&self.state);
    }

    /// Manually engages the Privacy Curtain (`Security -> Show curtain now`) (`KB-11-06`).
    pub fn show_curtain_now(&self) {
        apply_explorer_ui_action(&self.state, ExplorerUiAction::ShowCurtainNow);
    }

    /// Returns the live child `SecureViewerWindow` `HWND`, or null if none is open.
    #[must_use]
    pub fn active_viewer_hwnd(&self) -> HWND {
        self.state
            .borrow()
            .active_viewer
            .as_ref()
            .map_or(ptr::null_mut(), SecureViewerWindow::hwnd)
    }

    /// Returns whether a blocking Win32 native modal dialog is currently active on this Explorer.
    #[must_use]
    pub fn is_modal_active(&self) -> bool {
        self.state.borrow().is_native_modal_active()
    }

    /// Dispatches `WM_WTSSESSION_CHANGE(WTS_SESSION_LOCK)` to this Explorer window (locking &
    /// wiping keyring, open archives, child viewer, and synchronously joining any active worker).
    pub fn notify_session_lock(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Sends `WM_WTSSESSION_CHANGE` with `WTS_SESSION_LOCK (0x7)`.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
            }
        }
    }

    /// Simulates `WM_WTSSESSION_CHANGE(WTS_SESSION_LOCK)` (must lock & wipe keyring + close viewer).
    pub fn trigger_session_lock(&self) {
        self.notify_session_lock();
    }

    /// Forces inactivity auto-lock expiry and dispatches a live `WM_TIMER` tick.
    pub fn force_autolock_timeout_now(&self) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(secs) = st.auto_lock.seconds() {
                if let Some(past) = Instant::now().checked_sub(Duration::from_secs(secs + 2)) {
                    st.last_activity = past;
                }
            }
        }
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches real `WM_TIMER` tick on live Explorer window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_TIMER, EXPLORER_TIMER_ID, 0);
                }
            }
        }
    }

    /// Returns the currently displayed localized reason text of an active password prompt overlay.
    #[must_use]
    pub fn active_password_prompt_reason(&self) -> Option<&'static str> {
        self.state
            .borrow()
            .password_prompt
            .as_ref()
            .map(|p| p.reason_ru)
    }

    /// Returns the currently displayed localized `(title, hint)` of an active text input overlay.
    #[must_use]
    pub fn active_text_input_labels(&self) -> Option<(&'static str, &'static str)> {
        self.state
            .borrow()
            .text_input
            .as_ref()
            .map(|t| (t.title(), t.hint()))
    }

    /// Immediately locks/wipes all RAM secrets, closes child viewer, scrubs surface, and destroys.
    pub fn panic_close(mut self) {
        self.close_internal();
    }

    fn close_internal(&mut self) {
        let hwnd = self.hwnd;
        self.hwnd = ptr::null_mut();
        if hwnd.is_null() {
            return;
        }
        // SAFETY: Sends `WM_CLOSE` only while Win32 window is still alive.
        unsafe {
            if IsWindow(hwnd) != 0 {
                let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

impl Drop for SecureExplorerWindow {
    fn drop(&mut self) {
        self.close_internal();
    }
}

fn init_explorer_window_hardening(
    hwnd: HWND,
    state: &Rc<RefCell<ExplorerState>>,
    target: &Path,
    is_dir: bool,
    show_window: bool,
) {
    // Apply all capture/DWM/IME/session hardening BEFORE opening any archive into RAM!
    detach_ime_context(hwnd);
    let capture_ok = enable_viewer_capture_protection(hwnd);
    let dwm_status = apply_dwm_anti_peek(hwnd);
    let session_ok = register_session_lock_watch(hwnd);
    // SAFETY: Enables shell Drag-and-Drop (`WM_DROPFILES`) onto the live Explorer HWND.
    unsafe {
        DragAcceptFiles(hwnd, 1);
    }
    // SAFETY: Query monitor DPI for `hwnd`.
    let actual_dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);

    let (theme_mode, need_dpi_resize) = {
        let mut st = state.borrow_mut();
        st.flags.set(ExplorerFlags::CAPTURE_PROTECTED, capture_ok);
        st.dwm_anti_peek = dwm_status;
        st.flags.set(ExplorerFlags::SESSION_WATCH, session_ok);
        if capture_ok && any_live_security_degraded() {
            let lang = st.lang();
            let (tone, msg) = compose_live_security_banner_for_lang(BannerTone::Warning, "", lang);
            st.model.set_status(tone, &msg);
        }
        let resized = if actual_dpi == st.theme.dpi {
            false
        } else {
            let mode = st.theme.mode;
            let lang = st.theme.lang;
            st.theme = ThemeResources::new_for_lang(mode, actual_dpi, lang);
            true
        };
        (st.theme.mode, resized)
    };
    if need_dpi_resize {
        let (scaled_w, scaled_h) = outer_explorer_size(
            scale_px(EXPLORER_DEF_W, actual_dpi),
            scale_px(EXPLORER_DEF_H, actual_dpi),
            actual_dpi,
        );
        // SAFETY: Applies initial HiDPI outer frame dimensions with zero borrows held (`EXT-06`).
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                ptr::null_mut(),
                0,
                0,
                scaled_w,
                scaled_h,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
    if actual_dpi != system_dpi() {
        update_window_icons_for_dpi(hwnd, actual_dpi, |big, small| {
            state
                .try_borrow_mut()
                .ok()
                .map(|mut st| st.dynamic_icons.replace_handles(big, small))
        });
    }
    apply_titlebar_theme(hwnd, theme_mode);

    if !is_dir && detect_path_archive_candidate(target).is_some() {
        open_disk_archive_action(state, target, None, false);
        let needs_disk_fallback = {
            let st = state.borrow();
            st.model.archive_context().is_none()
                && st.model.rows().is_empty()
                && st.model.breadcrumbs().is_empty()
        };
        if needs_disk_fallback {
            state.borrow_mut().model.refresh();
        }
    }
    sync_explorer_layout(state);

    // SAFETY: Arms 500 ms auto-lock countdown timer on live `hwnd`.
    unsafe {
        let _ = SetTimer(hwnd, EXPLORER_TIMER_ID, EXPLORER_TIMER_MS, None);
    }
    if show_window {
        // SAFETY: Shows the already-hardened Explorer window.
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = UpdateWindow(hwnd);
            let _ = SetFocus(hwnd);
        }
    }
    // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned during Explorer init.
    let _ = pccryptor_core::sweep_process_threads_dacl();
}

fn register_explorer_class(hinstance: HINSTANCE) {
    // SAFETY: Standard Win32 class registration (`RegisterClassExW` is idempotent).
    let cursor = unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) };
    let (h_icon, h_icon_sm) = load_app_icons(hinstance);
    let wc = WNDCLASSEXW {
        cbSize: u32::try_from(core::mem::size_of::<WNDCLASSEXW>()).unwrap_or(80),
        style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
        lpfnWndProc: Some(explorer_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: h_icon,
        hCursor: cursor,
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: EXPLORER_WINDOW_CLASS.as_ptr(),
        hIconSm: h_icon_sm,
    };
    // SAFETY: Valid `WNDCLASSEXW` struct.
    unsafe {
        let _ = RegisterClassExW(ptr::from_ref(&wc));
    }
}

fn outer_explorer_size(client_w: i32, client_h: i32, dpi: u32) -> (i32, i32) {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    // SAFETY: Computes outer non-client frame dimensions for `dpi`.
    unsafe {
        let _ = AdjustWindowRectExForDpi(ptr::from_mut(&mut rc), EXPLORER_WINDOW_STYLE, 0, 0, dpi);
    }
    (rect_w(rc), rect_h(rc))
}

fn apply_explorer_language(state: &Rc<RefCell<ExplorerState>>, new_lang: Lang) {
    let (hwnd, mode, dpi, old_lang, closing_or_closed) = {
        let st = state.borrow();
        (
            st.hwnd,
            st.theme.mode,
            st.theme.dpi,
            st.lang(),
            st.flags.get(ExplorerFlags::CLOSED)
                || st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL),
        )
    };
    if closing_or_closed || old_lang == new_lang || hwnd.is_null() {
        return;
    }
    // SAFETY: Validates live Explorer HWND before rebuilding theme or mutating OS title (`CRT18-S3-01`).
    if unsafe { IsWindow(hwnd) == 0 } {
        return;
    }

    let old_theme = {
        let mut st = state.borrow_mut();
        let prev = core::mem::replace(
            &mut st.theme,
            ThemeResources::new_for_lang(mode, dpi, new_lang),
        );
        st.model.set_lang(new_lang);
        st.fluent_ui.dismissed_info_banner.zeroize();
        if let Some(ref mut dc) = st.delete_confirm {
            dc.set_lang(new_lang);
        }
        if let Some(ref mut ti) = st.text_input {
            ti.set_lang(new_lang);
        }
        if let Some(ref mut pp) = st.password_prompt {
            pp.set_lang(new_lang);
        }
        prev
    };
    drop(old_theme);

    let title_w = encode_wide_null_zeroizing(explorer_window_title(new_lang));
    // SAFETY: Updates static redacted non-secret OS title strictly outside any `RefCell` borrow.
    unsafe {
        if IsWindow(hwnd) != 0 {
            let _ = SetWindowTextW(hwnd, title_w.as_ptr());
        }
    }
    sync_explorer_layout(state);
    invalidate_dwm_iconic_bitmaps(hwnd);

    let viewer_hwnd = state
        .borrow()
        .active_viewer
        .as_ref()
        .map(SecureViewerWindow::hwnd);
    if let Some(vh) = viewer_hwnd {
        crate::viewer_window::apply_viewer_language_by_hwnd(vh, new_lang);
    }
}

/// Live-switches an open Secure Explorer window's locale by HWND outside any caller borrow.
pub(crate) fn apply_explorer_language_by_hwnd(hwnd: HWND, new_lang: Lang) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: Validates live HWND on owning UI thread before reading `GWLP_USERDATA`.
    if unsafe { IsWindow(hwnd) == 0 } {
        return;
    }
    if let Some(state) = clone_explorer_state(hwnd) {
        apply_explorer_language(&state, new_lang);
    }
}

fn clone_explorer_state(hwnd: HWND) -> Option<Rc<RefCell<ExplorerState>>> {
    if hwnd.is_null() {
        return None;
    }
    // SAFETY: `GWLP_USERDATA` holds `Rc::into_raw` until `WM_NCDESTROY`.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return None;
    }
    let ptr_rc = raw as *const RefCell<ExplorerState>;
    // SAFETY: Reconstitutes `Rc`, clones it, and forgets original so refcount stays balanced.
    unsafe {
        let borrowed = Rc::from_raw(ptr_rc);
        let cloned = Rc::clone(&borrowed);
        let _ = Rc::into_raw(borrowed);
        Some(cloned)
    }
}

/// Computes the Explorer shredder Security-Popover toggle row rect and honest SSD/VSS/cloud
/// notice bar rect for multi-DPI GDI text-fit verification (`96..=192` DPI, `BLK-09B` / `BLK-10B`).
#[must_use]
pub fn compute_explorer_shred_rects_for_test(dpi: u32) -> (RECT, RECT, RECT) {
    let cw = scale_px(EXPLORER_MIN_W, dpi);
    let ch = scale_px(EXPLORER_MIN_H, dpi);
    let r = compute_fluent_explorer_rects(
        cw,
        ch,
        dpi,
        ExplorerLayoutInput::new(
            ExplorerLayoutInput::TREE_VISIBLE
                | ExplorerLayoutInput::FILTER_STRIP_OPEN
                | ExplorerLayoutInput::BANNER_VISIBLE
                | ExplorerLayoutInput::SHRED_ORIGINALS,
        ),
    );
    let sec_pop = compute_security_popover(&r, dpi);
    (r.client, sec_pop.row_shred, r.shred_bar)
}

fn sync_explorer_layout(state: &Rc<RefCell<ExplorerState>>) {
    let hwnd = state.borrow().hwnd;
    if hwnd.is_null() {
        return;
    }
    let mut rc = empty_rect();
    // SAFETY: Queries client bounds of live `hwnd`.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut rc));
    }
    let cw = rect_w(rc);
    let ch = rect_h(rc);
    if cw <= 0 || ch <= 0 {
        return;
    }

    {
        let mut st = state.borrow_mut();
        let input = st.layout_input(cw);
        st.rects = compute_fluent_explorer_rects(cw, ch, st.theme.dpi, input);
        recompute_breadcrumb_hit_rects(&mut st);
    }
    invalidate_explorer(state);
}

fn recompute_breadcrumb_hit_rects(st: &mut ExplorerState) {
    let labels: Vec<&str> = st
        .model
        .breadcrumbs()
        .iter()
        .map(|seg| seg.label.as_str())
        .collect();
    st.breadcrumb_layout =
        compute_breadcrumb_layout(&labels, st.rects.breadcrumb_track, st.theme.dpi);
}

/// Computes non-overlapping breadcrumb chip rectangles strictly inside `breadcrumb_bar` (`KB-07-06`).
///
/// When deep paths exceed available width, leading segments collapse into a single clickable `…`
/// chip while preserving the visible tail (always including the active segment) with zero overflow
/// into the right-hand `WDA` shield badge.
fn compute_breadcrumb_layout(
    labels: &[&str],
    breadcrumb_bar: RECT,
    dpi: u32,
) -> Vec<BreadcrumbLayoutItem> {
    let pad = scale_px(6, dpi);
    let sep_w = scale_px(16, dpi);
    let bar_left = breadcrumb_bar.left + pad;
    let max_right = breadcrumb_bar.right - pad;
    let avail_w = max_right - bar_left;
    let y = breadcrumb_bar.top + scale_px(3, dpi);
    let h = (rect_h(breadcrumb_bar) - scale_px(6, dpi)).max(16);
    if labels.is_empty() || avail_w <= 0 {
        return Vec::new();
    }

    let char_w = scale_px(8, dpi).max(6);
    let chip_pad = scale_px(22, dpi);
    let desired: Vec<i32> = labels
        .iter()
        .map(|lbl| {
            let chars = i32::try_from(lbl.chars().count().clamp(2, 24)).unwrap_or(8);
            chars * char_w + chip_pad
        })
        .collect();

    let sep_total = i32::try_from(labels.len().saturating_sub(1))
        .unwrap_or(0)
        .saturating_mul(sep_w);
    let total_desired: i32 = desired
        .iter()
        .copied()
        .fold(0i32, i32::saturating_add)
        .saturating_add(sep_total);

    if total_desired <= avail_w {
        let mut out = Vec::with_capacity(labels.len());
        let mut x = bar_left;
        for (idx, &w) in desired.iter().enumerate() {
            let clamped_w = w.min(max_right - x).max(1);
            out.push(BreadcrumbLayoutItem {
                segment_index: Some(idx),
                click_index: idx,
                rect: rect_xywh(x, y, clamped_w, h),
            });
            x += clamped_w + sep_w;
        }
        return out;
    }

    // Deep path exceeds available bar width: collapse leading segments into `…` and show tail.
    let ellipsis_w = scale_px(28, dpi).min(avail_w);
    let has_room_for_ellipsis =
        labels.len() > 1 && avail_w > ellipsis_w + sep_w + scale_px(36, dpi);
    let tail_budget = if has_room_for_ellipsis {
        avail_w - ellipsis_w - sep_w
    } else {
        avail_w
    };

    let last_idx = labels.len() - 1;
    let last_w = desired
        .get(last_idx)
        .copied()
        .unwrap_or(tail_budget)
        .min(tail_budget)
        .max(1);
    let mut visible: Vec<(usize, i32)> = vec![(last_idx, last_w)];
    let mut used_tail = last_w;
    let min_tail_chip_w = scale_px(44, dpi);

    for idx in (0..last_idx).rev() {
        let rem = tail_budget - used_tail - sep_w;
        if rem < min_tail_chip_w {
            break;
        }
        let want = desired.get(idx).copied().unwrap_or(min_tail_chip_w);
        let take_w = want.min(rem);
        visible.push((idx, take_w));
        used_tail += sep_w + take_w;
        if idx == 1 && !has_room_for_ellipsis {
            break;
        }
    }
    visible.reverse();

    let first_visible = visible.first().map_or(last_idx, |&(i, _)| i);
    let mut out = Vec::with_capacity(visible.len() + usize::from(first_visible > 0));
    let mut x = bar_left;

    if first_visible > 0 && has_room_for_ellipsis {
        let w = ellipsis_w.min(max_right - x).max(1);
        out.push(BreadcrumbLayoutItem {
            segment_index: None,
            click_index: first_visible.saturating_sub(1),
            rect: rect_xywh(x, y, w, h),
        });
        x += w + sep_w;
    }

    for (seg_idx, want_w) in visible {
        let rem = max_right - x;
        if rem <= 0 {
            break;
        }
        let w = want_w.min(rem).max(1);
        out.push(BreadcrumbLayoutItem {
            segment_index: Some(seg_idx),
            click_index: seg_idx,
            rect: rect_xywh(x, y, w, h),
        });
        x += w + sep_w;
    }

    out
}

fn resync_explorer_dynamic_rects(st: &mut ExplorerState, cw: i32, ch: i32) -> bool {
    if cw <= 0 || ch <= 0 {
        return false;
    }
    let input = st.layout_input(cw);
    let expected_banner_h = if !input.get(ExplorerLayoutInput::BANNER_VISIBLE) {
        0
    } else if input.get(ExplorerLayoutInput::BANNER_THREE_LINE) {
        scale_px(74, st.theme.dpi)
    } else if input.get(ExplorerLayoutInput::BANNER_TWO_LINE) {
        scale_px(54, st.theme.dpi)
    } else {
        scale_px(34, st.theme.dpi)
    };
    let filter_vis = input.get(ExplorerLayoutInput::FILTER_STRIP_OPEN);
    let filter_was_vis = rect_h(st.rects.filter_bar) > 0;
    let shred_vis = input.get(ExplorerLayoutInput::SHRED_ORIGINALS);
    let shred_was_vis = rect_h(st.rects.shred_bar) > 0;
    if expected_banner_h == rect_h(st.rects.banner_bar)
        && filter_vis == filter_was_vis
        && shred_vis == shred_was_vis
        && rect_w(st.rects.client) == cw
        && rect_h(st.rects.client) == ch
    {
        return false;
    }
    st.rects = compute_fluent_explorer_rects(cw, ch, st.theme.dpi, input);
    recompute_breadcrumb_hit_rects(st);
    true
}

fn invalidate_explorer(state: &Rc<RefCell<ExplorerState>>) {
    let hwnd = {
        let mut st = state.borrow_mut();
        let cw = rect_w(st.rects.client);
        let ch = rect_h(st.rects.client);
        let _ = resync_explorer_dynamic_rects(&mut st, cw, ch);
        st.hwnd
    };
    if !hwnd.is_null() {
        // SAFETY: Repaints Explorer single-surface DIB window with zero borrows held.
        unsafe {
            let _ = InvalidateRect(hwnd, ptr::null(), 0);
        }
    }
}

fn close_child_viewer(state: &Rc<RefCell<ExplorerState>>) {
    let (prev, modal_viewer_hwnd) = {
        let mut st = state.borrow_mut();
        if st
            .active_viewer
            .as_ref()
            .is_some_and(SecureViewerWindow::is_modal_active)
        {
            (
                None,
                st.active_viewer
                    .as_ref()
                    .map(SecureViewerWindow::prepare_force_close_modal_safe),
            )
        } else {
            (st.active_viewer.take(), None)
        }
    };
    if let Some(v) = prev {
        v.panic_close();
    } else if let Some(vhwnd) = modal_viewer_hwnd {
        // SAFETY: Requests modal-safe immediate RAM/surface wipe and deferred `WM_CLOSE` without
        // dropping or destroying an active modal owner HWND mid-dialog (`EXT-R5-02`).
        unsafe {
            if !vhwnd.is_null() && IsWindow(vhwnd) != 0 {
                let _ = SendMessageW(vhwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

fn join_explorer_op_worker_detached(hwnd: HWND, worker_opt: Option<ExplorerOpWorkerState>) {
    if !hwnd.is_null() {
        // SAFETY: Stops Explorer worker fallback timer with zero `RefCell` borrow held.
        unsafe {
            let _ = KillTimer(hwnd, EXPLORER_WORKER_TIMER_ID);
        }
    }
    if let Some(mut worker) = worker_opt {
        if let Some(handle) = worker.handle.take() {
            let _ = handle.join();
        }
        if let Ok(mut guard) = worker.result.lock() {
            let _ = guard.take();
        }
    }
}

fn cancel_and_join_explorer_op_worker(state: &Rc<RefCell<ExplorerState>>) {
    let (hwnd, worker_opt) = {
        let mut st = state.borrow_mut();
        let w = st.op_worker.take();
        if let Some(ref worker) = w {
            worker.cancel.store(true, Ordering::Release);
        }
        (st.hwnd, w)
    };
    join_explorer_op_worker_detached(hwnd, worker_opt);
}

fn stop_background_audit_before_mutation(state: &Rc<RefCell<ExplorerState>>) {
    // Cancel & join any active `BackgroundAuditHandle` strictly outside `RefCell` borrow so no
    // background read handle blocks Windows `MoveFileExW` / rename / delete (`BLK10-EXT-11`).
    let running = state.borrow_mut().audit_handle.take();
    if let Some(mut audit) = running {
        audit.cancel_and_join();
    }
}

fn lock_session_now(state: &Rc<RefCell<ExplorerState>>, activate_curtain: bool) {
    close_child_viewer(state);
    let (hwnd, worker_opt, audit_opt, mut receipt) = {
        let mut st = state.borrow_mut();
        st.lock_epoch = st.lock_epoch.wrapping_add(1);
        st.flags.set(ExplorerFlags::SHRED_ORIGINALS, false);
        st.flags.set(ExplorerFlags::SEARCH_OPEN, false);
        st.flags.set(ExplorerFlags::FILTER_STRIP_OPEN, false);
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ExplorerHover::None;
        st.fluent_ui.dismissed_info_banner.zeroize();
        let worker_opt = st.op_worker.take();
        if let Some(ref worker) = worker_opt {
            worker.cancel.store(true, Ordering::Release);
        }
        if let Some(mut p) = st.password_prompt.take() {
            p.wipe();
        }
        st.wipe_non_auth_overlays();
        let audit_opt = st.audit_handle.take();
        let receipt = st.clipboard_receipt.take();
        st.model.keyring_mut().lock_and_wipe();
        st.model.close_archive_wipe_ram();
        st.model.clear_history_zeroizing();
        st.model.clear_status_zeroizing();
        st.breadcrumb_layout.clear();
        st.model.clear_search();
        st.model.refresh();
        if activate_curtain {
            st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, true);
            st.flags
                .set(ExplorerFlags::CURTAIN_MANUAL_OR_EXTERNAL, true);
        }
        (st.hwnd, worker_opt, audit_opt, receipt)
    };
    if let Some(mut audit) = audit_opt {
        audit.cancel_and_join();
    }
    let _ = clear_protected_clipboard_if_owned(hwnd, &mut receipt);
    if receipt.is_some() {
        state.borrow_mut().clipboard_receipt = receipt;
    }
    scrub_window_surface_black(hwnd);
    // Join cancelled worker strictly outside `RefCell` borrow so its `LockedBytes` password is
    // guaranteed zeroized before `lock_session_now` returns (`EXT-07`).
    join_explorer_op_worker_detached(hwnd, worker_opt);
    scrub_ui_thread_stack();
    sync_explorer_layout(state);
}

fn request_explorer_close(state: &Rc<RefCell<ExplorerState>>) {
    // Defensive modal guard (`KB-09-R7-01`): never call `DestroyWindow` underneath an active
    // blocking Win32 modal dialog (`MessageBoxW` / file picker); wipe & defer via `WM_CLOSE`.
    if state.borrow().modal_depth > 0 {
        handle_explorer_wm_close(state);
        return;
    }
    cancel_and_join_explorer_op_worker(state);
    close_child_viewer(state);
    let hwnd = {
        let mut st = state.borrow_mut();
        st.flags.set(ExplorerFlags::CLOSED, true);
        st.wipe_all_secrets();
        st.hwnd
    };
    scrub_window_surface_black(hwnd);
    scrub_ui_thread_stack();
    if !hwnd.is_null() {
        // SAFETY: Destroys Explorer HWND after wiping every RAM secret & zeroing surface.
        unsafe {
            let _ = KillTimer(hwnd, EXPLORER_TIMER_ID);
            let _ = KillTimer(hwnd, EXPLORER_WORKER_TIMER_ID);
            unregister_session_lock_watch(hwnd);
            if IsWindow(hwnd) != 0 {
                let _ = DestroyWindow(hwnd);
            }
        }
    }
}

fn create_child_viewer_for_explorer(
    state: &Rc<RefCell<ExplorerState>>,
    cfg: SecureViewerConfig,
) -> Result<SecureViewerWindow, String> {
    struct OpeningChildViewerGuard(Rc<RefCell<ExplorerState>>);
    impl Drop for OpeningChildViewerGuard {
        fn drop(&mut self) {
            self.0
                .borrow_mut()
                .flags
                .set(ExplorerFlags::OPENING_CHILD_VIEWER, false);
        }
    }
    let lang = state.borrow().lang();
    state
        .borrow_mut()
        .flags
        .set(ExplorerFlags::OPENING_CHILD_VIEWER, true);
    let _guard = OpeningChildViewerGuard(Rc::clone(state));
    SecureViewerWindow::create_with_lang(cfg, lang)
}

fn open_password_prompt(
    state: &Rc<RefCell<ExplorerState>>,
    reason_fn: fn(Lang) -> &'static str,
    pending: PendingAuthAction,
) {
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ExplorerHover::None;
        st.password_prompt = Some(PasswordPromptOverlay::new(reason_fn, lang, pending));
        st.touch_activity();
    }
    invalidate_explorer(state);
}

fn confirm_explorer_legacy_tfs1(state: &Rc<RefCell<ExplorerState>>) -> bool {
    let lang = state.borrow().lang();
    if ask_explorer_confirm_outcome(
        state,
        explorer_ui::exp_tfs1_optin_title(lang),
        explorer_ui::exp_tfs1_optin_msg(lang),
        false,
    ) == ConfirmOutcome::Approved
    {
        state.borrow_mut().model.set_allow_legacy_tfs1(true);
        true
    } else {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Neutral, explorer_ui::exp_tfs1_cancelled(lang));
        false
    }
}

fn confirm_explorer_weak_zipcrypto(state: &Rc<RefCell<ExplorerState>>) -> bool {
    let lang = state.borrow().lang();
    if ask_explorer_confirm_outcome(
        state,
        explorer_ui::exp_zipcrypto_title(lang),
        explorer_ui::exp_zipcrypto_msg(lang),
        false,
    ) == ConfirmOutcome::Approved
    {
        state.borrow_mut().model.set_allow_weak_zipcrypto(true);
        true
    } else {
        state.borrow_mut().model.set_status(
            BannerTone::Neutral,
            explorer_ui::exp_zipcrypto_cancelled(lang),
        );
        false
    }
}

fn open_disk_archive_action(
    state: &Rc<RefCell<ExplorerState>>,
    path: &Path,
    override_pw: Option<&[u8]>,
    remember: bool,
) {
    close_child_viewer(state);
    let mut outcome = state
        .borrow_mut()
        .model
        .open_disk_archive(path, override_pw, remember);
    if matches!(outcome, ArchiveActionOutcome::NeedsLegacyTfs1OptIn)
        && !path_asserts_authenticated_container(path)
        && confirm_explorer_legacy_tfs1(state)
    {
        outcome = state
            .borrow_mut()
            .model
            .open_disk_archive(path, override_pw, remember);
    }
    if matches!(outcome, ArchiveActionOutcome::NeedsWeakZipCryptoOptIn)
        && confirm_explorer_weak_zipcrypto(state)
    {
        outcome = state
            .borrow_mut()
            .model
            .open_disk_archive(path, override_pw, remember);
    }
    match outcome {
        ArchiveActionOutcome::Ready(()) => {
            let lang = state.borrow().lang();
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Success, explorer_ui::exp_arch_opened(lang));
            sync_explorer_layout(state);
        }
        ArchiveActionOutcome::NeedsPassword { reason_fn } => {
            open_password_prompt(
                state,
                reason_fn,
                PendingAuthAction::OpenDiskArchive(path.to_path_buf()),
            );
        }
        ArchiveActionOutcome::NeedsLegacyTfs1OptIn
        | ArchiveActionOutcome::NeedsWeakZipCryptoOptIn => {
            sync_explorer_layout(state);
        }
        ArchiveActionOutcome::Failed { message_ru } => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, message_ru.as_str());
            sync_explorer_layout(state);
        }
    }
}

fn enter_nested_archive_action(
    state: &Rc<RefCell<ExplorerState>>,
    entry_index: usize,
    override_pw: Option<&[u8]>,
    remember: bool,
) {
    close_child_viewer(state);
    let mut outcome =
        state
            .borrow_mut()
            .model
            .enter_nested_archive(entry_index, override_pw, remember);
    if matches!(outcome, ArchiveActionOutcome::NeedsWeakZipCryptoOptIn)
        && confirm_explorer_weak_zipcrypto(state)
    {
        outcome = state
            .borrow_mut()
            .model
            .enter_nested_archive(entry_index, override_pw, remember);
    }
    if matches!(outcome, ArchiveActionOutcome::NeedsLegacyTfs1OptIn)
        && confirm_explorer_legacy_tfs1(state)
    {
        outcome = state
            .borrow_mut()
            .model
            .enter_nested_archive(entry_index, override_pw, remember);
    }
    match outcome {
        ArchiveActionOutcome::Ready(()) => {
            let lang = state.borrow().lang();
            state.borrow_mut().model.set_status(
                BannerTone::Success,
                explorer_ui::exp_nested_arch_opened(false, lang),
            );
            sync_explorer_layout(state);
        }
        ArchiveActionOutcome::NeedsPassword { reason_fn } => {
            open_password_prompt(
                state,
                reason_fn,
                PendingAuthAction::EnterNestedArchive(entry_index),
            );
        }
        ArchiveActionOutcome::NeedsLegacyTfs1OptIn
        | ArchiveActionOutcome::NeedsWeakZipCryptoOptIn => {
            sync_explorer_layout(state);
        }
        ArchiveActionOutcome::Failed { message_ru } => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, message_ru.as_str());
            sync_explorer_layout(state);
        }
    }
}

#[derive(Clone, Copy)]
struct ArchiveGallerySecurity {
    effective_container: Option<ContainerKind>,
    authenticated: bool,
    is_plain: bool,
}

struct ArchiveGalleryLaunchSpec {
    outer_path: PathBuf,
    outer_label: Zeroizing<String>,
    security: ArchiveGallerySecurity,
    editable_tfs2_zip: bool,
    sibling_paths: Vec<Zeroizing<String>>,
    initial_pos: usize,
    theme_mode: ThemeMode,
    show_child: bool,
    clipboard_clear_secs: u64,
    confirm_prompt: Option<SharedExplorerConfirmFn>,
}

fn collect_archive_gallery_spec(
    state: &Rc<RefCell<ExplorerState>>,
    entry_index: usize,
    first_item: &PreparedArchiveViewerItem,
) -> Option<ArchiveGalleryLaunchSpec> {
    let st = state.borrow();
    let ctx = st.model.archive_context()?;
    let nesting_depth = ctx.stack.nesting_depth();
    // CRITICAL SECURITY GUARD (`BLK-08C`): disable ZIP rewrite `saver` whenever viewing an
    // unwrapped nested encrypted container (`first_item.unwrapped_container.is_some()`) OR inside
    // a nested archive (`nesting_depth > 0`), so ciphertext is NEVER overwritten with plaintext!
    let editable_tfs2_zip =
        st.is_editable_tfs2_zip() && nesting_depth == 0 && first_item.unwrapped_container.is_none();
    let mut sibs = st.model.archive_sibling_entries();
    if !sibs.iter().any(|(idx, _)| *idx == entry_index) {
        let fallback_path = ctx
            .stack
            .current()
            .and_then(|f| f.archive.entries().get(entry_index))
            .map_or_else(
                || Zeroizing::new(first_item.inner_name.as_str().to_owned()),
                |e| Zeroizing::new(e.path.as_str().to_owned()),
            );
        sibs = vec![(entry_index, fallback_path)];
    }
    let initial_pos = sibs
        .iter()
        .position(|(idx, _)| *idx == entry_index)
        .unwrap_or(0);
    let sibling_paths: Vec<Zeroizing<String>> = sibs.into_iter().map(|(_, p)| p).collect();
    Some(ArchiveGalleryLaunchSpec {
        outer_path: ctx.outer_path.clone(),
        outer_label: Zeroizing::new(ctx.outer_label.as_str().to_owned()),
        security: ArchiveGallerySecurity {
            effective_container: first_item.effective_container,
            authenticated: first_item.authenticated,
            is_plain: first_item.is_plain_archive,
        },
        editable_tfs2_zip,
        sibling_paths,
        initial_pos,
        theme_mode: st.theme.mode,
        show_child: st.flags.get(ExplorerFlags::SHOW_CHILD_VIEWER),
        clipboard_clear_secs: st.clipboard_clear_secs,
        confirm_prompt: st.confirm_prompt.clone(),
    })
}

fn prepare_archive_entry_with_opt_in(
    state: &Rc<RefCell<ExplorerState>>,
    entry_index: usize,
    override_pw: Option<&[u8]>,
    remember: bool,
) -> ArchiveActionOutcome<ArchiveViewerOpenResult> {
    let mut initial_res = state.borrow_mut().model.prepare_archive_entry_for_viewer(
        entry_index,
        override_pw,
        remember,
        true,
    );
    if matches!(initial_res, ArchiveActionOutcome::NeedsWeakZipCryptoOptIn)
        && confirm_explorer_weak_zipcrypto(state)
    {
        initial_res = state.borrow_mut().model.prepare_archive_entry_for_viewer(
            entry_index,
            override_pw,
            remember,
            true,
        );
    }
    if matches!(initial_res, ArchiveActionOutcome::NeedsLegacyTfs1OptIn)
        && confirm_explorer_legacy_tfs1(state)
    {
        initial_res = state.borrow_mut().model.prepare_archive_entry_for_viewer(
            entry_index,
            override_pw,
            remember,
            true,
        );
    }
    initial_res
}

fn open_archive_entry_in_viewer(
    state: &Rc<RefCell<ExplorerState>>,
    entry_index: usize,
    override_pw: Option<&[u8]>,
    remember: bool,
) {
    // First validate/extract/unwrap initial entry (catches password-protected entries & promotes
    // opaque `.ssp` or extensionless nested archives cleanly onto `NestedArchiveStack`).
    let initial_res = prepare_archive_entry_with_opt_in(state, entry_index, override_pw, remember);
    let first_item = match initial_res {
        ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::EnteredNestedArchive {
            unwrapped_container,
        }) => {
            close_child_viewer(state);
            let lang = state.borrow().lang();
            let msg = explorer_ui::exp_nested_arch_opened(unwrapped_container.is_some(), lang);
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Success, msg);
            sync_explorer_layout(state);
            return;
        }
        ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::ViewerItem(item)) => *item,
        ArchiveActionOutcome::NeedsPassword { reason_fn } => {
            open_password_prompt(
                state,
                reason_fn,
                PendingAuthAction::OpenArchiveEntry(entry_index),
            );
            return;
        }
        ArchiveActionOutcome::NeedsLegacyTfs1OptIn
        | ArchiveActionOutcome::NeedsWeakZipCryptoOptIn => {
            invalidate_explorer(state);
            return;
        }
        ArchiveActionOutcome::Failed { message_ru } => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, message_ru.as_str());
            invalidate_explorer(state);
            return;
        }
    };

    let Some(spec) = collect_archive_gallery_spec(state, entry_index, &first_item) else {
        return;
    };

    let sibling_count = spec.sibling_paths.len();
    let loader = build_archive_gallery_loader(
        state,
        spec.sibling_paths.clone(),
        spec.initial_pos,
        first_item,
        spec.editable_tfs2_zip,
    );
    let saver = if spec.editable_tfs2_zip {
        Some(build_archive_gallery_saver(state, spec.sibling_paths))
    } else {
        None
    };
    let on_saved_weak = Rc::downgrade(state);

    close_child_viewer(state);
    let mut cfg =
        SecureViewerConfig::new(spec.outer_path, LockedBytes::new_zeroed(0), spec.theme_mode);
    cfg.show_window = spec.show_child;
    cfg.clipboard_clear_secs = spec.clipboard_clear_secs;
    cfg.confirm_prompt = spec.confirm_prompt.as_ref().map(clone_viewer_confirm_fn);
    cfg.on_saved = Some(Box::new(move || {
        if let Some(rc) = on_saved_weak.upgrade() {
            sync_explorer_layout(&rc);
        }
    }));
    cfg.virtual_gallery = Some(VirtualGallerySource {
        outer_label: spec.outer_label,
        container_kind: spec.security.effective_container,
        authenticated: spec.security.authenticated,
        is_plain_archive: spec.security.is_plain,
        sibling_count,
        initial_index: spec.initial_pos,
        loader,
        saver,
    });

    match create_child_viewer_for_explorer(state, cfg) {
        Ok(viewer) => {
            let prev = state.borrow_mut().active_viewer.replace(viewer);
            drop(prev);
        }
        Err(msg) => {
            state.borrow_mut().model.set_status(BannerTone::Error, &msg);
        }
    }
    invalidate_explorer(state);
}

fn build_archive_gallery_loader(
    state: &Rc<RefCell<ExplorerState>>,
    sibling_paths: Vec<Zeroizing<String>>,
    initial_pos: usize,
    first_item: PreparedArchiveViewerItem,
    vault_editable_root: bool,
) -> crate::viewer_window::VirtualEntryLoaderFn {
    let cached_first: Rc<RefCell<Option<(usize, PreparedArchiveViewerItem)>>> =
        Rc::new(RefCell::new(Some((initial_pos, first_item))));
    let state_weak = Rc::downgrade(state);
    Box::new(
        move |gallery_idx: usize| -> Result<VirtualViewerEntry, String> {
            if let Some((cached_idx, item)) = cached_first.borrow_mut().take() {
                if cached_idx == gallery_idx {
                    let allow_save = vault_editable_root && item.unwrapped_container.is_none();
                    return Ok(prepared_to_virtual_entry(item, allow_save));
                }
            }
            let Some(entry_path) = sibling_paths.get(gallery_idx) else {
                return Err(String::from(explorer_ui::exp_cb_item_not_found(
                    active_lang(),
                )));
            };
            let Some(explorer_rc) = state_weak.upgrade() else {
                return Err(String::from(explorer_ui::exp_cb_win_closed(active_lang())));
            };
            let (entry_idx, is_root_editable, lang) = {
                let st = explorer_rc.borrow();
                let lang = st.lang();
                if st.is_session_aborted() || st.is_busy_for_mutations() {
                    return Err(String::from(explorer_ui::exp_cb_busy_switch(lang)));
                }
                let idx = st
                    .model
                    .archive_context()
                    .and_then(|ctx| ctx.stack.current())
                    .and_then(|f| f.archive.find_entry_index(entry_path.as_str()));
                (idx, st.is_editable_tfs2_zip(), lang)
            };
            let Some(entry_idx) = entry_idx else {
                return Err(String::from(explorer_ui::exp_cb_item_gone(lang)));
            };
            let outcome = explorer_rc
                .borrow_mut()
                .model
                .prepare_archive_entry_for_viewer(entry_idx, None, false, false);
            match outcome {
                ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::ViewerItem(item)) => {
                    let allow_save = is_root_editable && item.unwrapped_container.is_none();
                    Ok(prepared_to_virtual_entry(*item, allow_save))
                }
                ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::EnteredNestedArchive {
                    ..
                }) => Err(String::from(
                    explorer_ui::err_is_nested_arch_open_in_explorer(lang),
                )),
                ArchiveActionOutcome::NeedsPassword { reason_fn } => {
                    Err(String::from(reason_fn(lang)))
                }
                ArchiveActionOutcome::NeedsLegacyTfs1OptIn => {
                    Err(String::from(explorer_ui::exp_cb_tfs1_from_exp(lang)))
                }
                ArchiveActionOutcome::NeedsWeakZipCryptoOptIn => {
                    Err(String::from(explorer_ui::exp_cb_zipcrypto_from_exp(lang)))
                }
                ArchiveActionOutcome::Failed { message_ru } => Err(message_ru.as_str().to_owned()),
            }
        },
    )
}

fn build_archive_gallery_saver(
    state: &Rc<RefCell<ExplorerState>>,
    sibling_paths: Vec<Zeroizing<String>>,
) -> VirtualEntrySaverFn {
    let state_weak = Rc::downgrade(state);
    Box::new(
        move |gallery_idx: usize, bytes: &[u8]| -> Result<String, String> {
            let Some(entry_path) = sibling_paths.get(gallery_idx) else {
                return Err(String::from(explorer_ui::exp_cb_item_not_found(
                    active_lang(),
                )));
            };
            if detect_container_kind_from_name(entry_path.as_str()).is_some() {
                return Err(String::from(explorer_ui::exp_cb_nested_ro(active_lang())));
            }
            let Some(explorer_rc) = state_weak.upgrade() else {
                return Err(String::from(explorer_ui::exp_cb_win_closed(active_lang())));
            };
            let lang = explorer_rc.borrow().lang();
            let mutation = ZipVaultMutation::PutBytes {
                path: Zeroizing::new(entry_path.as_str().to_owned()),
                data: Zeroizing::new(bytes.to_vec()),
                compress: true,
            };
            mutate_open_tfs2_zip_vault(&explorer_rc, &[mutation])?;
            Ok(String::from(explorer_ui::exp_cb_zip_saved(lang)))
        },
    )
}

fn mutate_open_tfs2_zip_vault(
    state: &Rc<RefCell<ExplorerState>>,
    mutations: &[ZipVaultMutation],
) -> Result<pccryptor_core::ZipVaultSummary, String> {
    let (outer_path, virtual_dir, mut pw, lang) = {
        let st = state.borrow();
        let lang = st.lang();
        if st.is_session_aborted() || st.is_busy_for_mutations() {
            return Err(String::from(explorer_ui::exp_cb_busy_save(lang)));
        }
        if !st.is_editable_tfs2_zip() {
            return Err(String::from(explorer_ui::exp_cb_root_zip_only(lang)));
        }
        let Some(ctx) = st.model.archive_context() else {
            return Err(String::from(explorer_ui::err_archive_not_open(lang)));
        };
        let outer = ctx.outer_path.clone();
        let vdir = ctx
            .stack
            .current()
            .map_or_else(|| Zeroizing::new(String::new()), |f| f.current_dir.clone());
        let Some(pw) = resolve_tfs2_write_password(st.model.keyring(), Some(&outer)) else {
            return Err(String::from(explorer_ui::exp_no_tfs2_pw_in_keyring(lang)));
        };
        (outer, vdir, pw, lang)
    };

    // Cancel & join any background audit BEFORE closing & atomically replacing `.zip.tfs2` (`BLK10-EXT-11`).
    stop_background_audit_before_mutation(state);
    // CRITICAL Windows invariant: release open OS file handle BEFORE atomic `MoveFileExW` replace!
    state.borrow_mut().model.close_archive_wipe_ram();

    let update_res = update_tfs2_zip_atomic_with_shred(
        &outer_path,
        pw.as_bytes(),
        mutations,
        DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
        false,
        None,
    );

    // Always reopen archive cleanly and restore previous virtual directory when available.
    let reopen_res =
        state
            .borrow_mut()
            .model
            .open_disk_archive(&outer_path, Some(pw.as_bytes()), false);
    pw.zeroize_in_place();
    if matches!(reopen_res, ArchiveActionOutcome::Ready(())) && !virtual_dir.is_empty() {
        state
            .borrow_mut()
            .model
            .navigate_archive_dir(virtual_dir.as_str());
    }
    sync_explorer_layout(state);

    update_res.map_err(|e| format_archive_error(&e, lang).as_str().to_owned())
}

fn clone_viewer_confirm_fn(rc: &SharedExplorerConfirmFn) -> ViewerConfirmFn {
    let cloned = Rc::clone(rc);
    Box::new(move |t, m| cloned(t, m))
}

fn ask_explorer_confirm_outcome(
    state: &Rc<RefCell<ExplorerState>>,
    title: &str,
    msg: &str,
    require_shred_flag: bool,
) -> ConfirmOutcome {
    let Some(_modal) = ExplorerModalGuard::enter(state) else {
        return ConfirmOutcome::SessionAborted;
    };
    let (hwnd, custom, start_lock_epoch) = {
        let st = state.borrow();
        if st.is_session_aborted()
            || (require_shred_flag && !st.flags.get(ExplorerFlags::SHRED_ORIGINALS))
        {
            return ConfirmOutcome::SessionAborted;
        }
        (st.hwnd, st.confirm_prompt.clone(), st.lock_epoch)
    };
    let approved = custom.map_or_else(|| confirm_yes_no(hwnd, title, msg), |cb| cb(title, msg));
    let st = state.borrow();
    if st.is_session_aborted()
        || st.lock_epoch != start_lock_epoch
        || (require_shred_flag && !st.flags.get(ExplorerFlags::SHRED_ORIGINALS))
    {
        return ConfirmOutcome::SessionAborted;
    }
    if approved {
        ConfirmOutcome::Approved
    } else {
        ConfirmOutcome::Declined
    }
}

fn pick_explorer_open_files(state: &Rc<RefCell<ExplorerState>>, title: &str) -> Vec<PathBuf> {
    let Some(_modal) = ExplorerModalGuard::enter(state) else {
        return Vec::new();
    };
    let (hwnd, start_lock_epoch) = {
        let st = state.borrow();
        if st.is_session_aborted() {
            return Vec::new();
        }
        (st.hwnd, st.lock_epoch)
    };
    let picked = pick_open_files(hwnd, title);
    let st = state.borrow();
    if st.is_session_aborted() || st.lock_epoch != start_lock_epoch {
        return Vec::new();
    }
    picked
}

fn pick_explorer_save_file(
    state: &Rc<RefCell<ExplorerState>>,
    title: &str,
    suggested: &Path,
) -> Option<PathBuf> {
    let _modal = ExplorerModalGuard::enter(state)?;
    let (hwnd, start_lock_epoch) = {
        let st = state.borrow();
        if st.is_session_aborted() {
            return None;
        }
        (st.hwnd, st.lock_epoch)
    };
    let picked = pick_save_file(hwnd, title, suggested);
    let st = state.borrow();
    if st.is_session_aborted() || st.lock_epoch != start_lock_epoch {
        return None;
    }
    picked
}

fn prepared_to_virtual_entry(
    item: PreparedArchiveViewerItem,
    allow_save: bool,
) -> VirtualViewerEntry {
    let payload = match item.payload {
        ExtractedViewerPayload::LockedBytes(lb) => VirtualViewerPayload::LockedBytes(lb),
        ExtractedViewerPayload::StreamingSubRange(sr) => {
            VirtualViewerPayload::StreamingSubRange(sr)
        }
    };
    VirtualViewerEntry {
        inner_name: item.inner_name,
        content_kind: item.content_kind,
        payload,
        container_kind: item.effective_container,
        authenticated: item.authenticated,
        is_plain_archive: item.is_plain_archive,
        cipher_warning: if item.is_weak_zipcrypto {
            VirtualEntryCipherWarning::WeakZipCrypto
        } else {
            VirtualEntryCipherWarning::None
        },
        extra_banner: item.weak_banner,
        allow_save,
    }
}

fn open_disk_file_in_viewer(
    state: &Rc<RefCell<ExplorerState>>,
    path: &Path,
    override_pw: Option<&[u8]>,
    remember: bool,
) {
    let lang = state.borrow().lang();
    let Ok(container) = detect_container_kind(path) else {
        state.borrow_mut().model.set_status(
            BannerTone::Warning,
            explorer_ui::exp_plain_file_no_ext(lang),
        );
        invalidate_explorer(state);
        return;
    };

    let (
        pw_to_use,
        pq_vault,
        siblings,
        theme_mode,
        show_child,
        clipboard_clear_secs,
        confirm_prompt,
    ) = {
        let st = state.borrow();
        let pq = st.model.keyring().pq_vault();
        let sibs = st.model.disk_sibling_encrypted_paths();
        let candidates = st.model.keyring().candidate_passwords(override_pw);
        let picked_pw = pick_working_disk_password(path, container, &candidates);
        (
            picked_pw,
            pq,
            sibs,
            st.theme.mode,
            st.flags.get(ExplorerFlags::SHOW_CHILD_VIEWER),
            st.clipboard_clear_secs,
            st.confirm_prompt.clone(),
        )
    };

    if container == ContainerKind::Ssp1 {
        if pq_vault.is_none() {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, explorer_ui::need_ssp_companion(lang));
            invalidate_explorer(state);
            return;
        }
    } else if pw_to_use.is_none() {
        open_password_prompt(
            state,
            explorer_ui::exp_prompt_open_file,
            PendingAuthAction::OpenDiskFile(path.to_path_buf()),
        );
        return;
    }

    if remember {
        if let Some(ov) = override_pw {
            state
                .borrow_mut()
                .model
                .keyring_mut()
                .add_secondary_password(LockedBytes::from_slice(ov));
        }
    }

    close_child_viewer(state);
    let on_saved_weak = Rc::downgrade(state);
    let mut cfg = SecureViewerConfig::new(
        path.to_path_buf(),
        pw_to_use.unwrap_or_else(|| LockedBytes::new_zeroed(0)),
        theme_mode,
    );
    cfg.pq_vault = pq_vault;
    cfg.show_window = show_child;
    cfg.clipboard_clear_secs = clipboard_clear_secs;
    cfg.confirm_prompt = confirm_prompt.as_ref().map(clone_viewer_confirm_fn);
    cfg.allow_legacy_tfs1 = state.borrow().model.allow_legacy_tfs1();
    cfg.on_saved = Some(Box::new(move || {
        if let Some(rc) = on_saved_weak.upgrade() {
            rc.borrow_mut().model.refresh();
            sync_explorer_layout(&rc);
        }
    }));
    if !siblings.is_empty() {
        cfg.custom_siblings = Some(siblings);
    }

    match create_child_viewer_for_explorer(state, cfg) {
        Ok(viewer) => {
            let prev = state.borrow_mut().active_viewer.replace(viewer);
            drop(prev);
        }
        Err(msg) => {
            state.borrow_mut().model.set_status(BannerTone::Error, &msg);
        }
    }
    invalidate_explorer(state);
}

fn pick_working_disk_password(
    path: &Path,
    container: ContainerKind,
    candidates: &[LockedBytes],
) -> Option<LockedBytes> {
    if container == ContainerKind::Ssp1 {
        return Some(LockedBytes::new_zeroed(0));
    }
    if candidates.is_empty() {
        return None;
    }
    // For authenticated TFS2, verify HMAC against keyring candidates before launching viewer so
    // multi-password vaults seamlessly trigger the custom prompt on mismatch!
    if container == ContainerKind::Tfs2 && inspect_file(path).is_ok() {
        for cand in candidates {
            if pccryptor_core::verify_file(path, cand.as_bytes(), None).is_ok() {
                return Some(LockedBytes::from_slice(cand.as_bytes()));
            }
        }
        return None;
    }
    candidates
        .first()
        .map(|first| LockedBytes::from_slice(first.as_bytes()))
}

fn activate_selected_row(state: &Rc<RefCell<ExplorerState>>) {
    let (locked, row_opt) = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        (
            st.model.keyring().is_locked(),
            st.model.selected_item().cloned(),
        )
    };
    if locked {
        open_password_prompt(
            state,
            explorer_ui::exp_prompt_unlock_master,
            PendingAuthAction::UnlockSession,
        );
        return;
    }
    let Some(row) = row_opt else {
        return;
    };
    activate_row_item(state, &row);
}

fn activate_row_item(state: &Rc<RefCell<ExplorerState>>, row: &ExplorerRow) {
    match &row.source {
        ExplorerRowSource::DiskDir(dir) => {
            close_child_viewer(state);
            state.borrow_mut().model.navigate_disk_dir(dir.clone());
            sync_explorer_layout(state);
        }
        ExplorerRowSource::ArchiveDir { full_path } => {
            close_child_viewer(state);
            state
                .borrow_mut()
                .model
                .navigate_archive_dir(full_path.as_str());
            sync_explorer_layout(state);
        }
        ExplorerRowSource::DiskFile {
            path,
            archive_format: Some(ArchiveFormat::RarUnsupported),
            ..
        } => {
            let _ = path;
            let lang = state.borrow().lang();
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, rar_unsupported_notice(lang));
            invalidate_explorer(state);
        }
        ExplorerRowSource::DiskFile {
            path,
            archive_format: Some(_),
            ..
        } => {
            open_disk_archive_action(state, path, None, false);
        }
        ExplorerRowSource::DiskFile {
            path,
            archive_format: None,
            ..
        } => {
            open_disk_file_in_viewer(state, path, None, false);
        }
        ExplorerRowSource::ArchiveEntry { entry_index, .. } => {
            if row.content_kind == ContentKind::RarArchive {
                let lang = state.borrow().lang();
                state
                    .borrow_mut()
                    .model
                    .set_status(BannerTone::Error, rar_unsupported_notice(lang));
                invalidate_explorer(state);
            } else if row.content_kind.is_browsable_archive() {
                enter_nested_archive_action(state, *entry_index, None, false);
            } else {
                open_archive_entry_in_viewer(state, *entry_index, None, false);
            }
        }
    }
}

fn submit_active_password_prompt(state: &Rc<RefCell<ExplorerState>>) {
    let extracted = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        st.password_prompt.take().map(|mut overlay| {
            let pw = overlay.buffer.to_locked_bytes();
            let remember = overlay.remember_in_keyring;
            let pending = overlay.pending.clone();
            overlay.wipe();
            (pw, remember, pending)
        })
    };
    let Some((mut pw, remember, pending)) = extracted else {
        return;
    };
    if pw.is_empty() {
        pw.zeroize_in_place();
        invalidate_explorer(state);
        return;
    }

    match pending {
        PendingAuthAction::UnlockSession => {
            let lang = state.borrow().lang();
            state
                .borrow_mut()
                .model
                .keyring_mut()
                .set_master_password(pw);
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Success, explorer_ui::exp_session_unlocked(lang));
            sync_explorer_layout(state);
        }
        PendingAuthAction::OpenDiskArchive(path) => {
            open_disk_archive_action(state, &path, Some(pw.as_bytes()), remember);
            pw.zeroize_in_place();
        }
        PendingAuthAction::EnterNestedArchive(idx) => {
            enter_nested_archive_action(state, idx, Some(pw.as_bytes()), remember);
            pw.zeroize_in_place();
        }
        PendingAuthAction::OpenArchiveEntry(idx) => {
            open_archive_entry_in_viewer(state, idx, Some(pw.as_bytes()), remember);
            pw.zeroize_in_place();
        }
        PendingAuthAction::OpenDiskFile(path) => {
            open_disk_file_in_viewer(state, &path, Some(pw.as_bytes()), remember);
            pw.zeroize_in_place();
        }
        PendingAuthAction::NewRamTxt(name) => {
            if remember {
                state
                    .borrow_mut()
                    .model
                    .keyring_mut()
                    .set_master_password(LockedBytes::from_slice(pw.as_bytes()));
            }
            launch_new_disk_ram_txt(state, name.as_str(), pw);
        }
    }
}

fn dispatch_explorer_view_command(state: &Rc<RefCell<ExplorerState>>, cmd_id: u16) -> bool {
    match cmd_id {
        explorer_cmd::BTN_BACK => {
            close_child_viewer(state);
            let _ = state.borrow_mut().model.go_back();
            scrub_ui_thread_stack();
            sync_explorer_layout(state);
        }
        explorer_cmd::BTN_UP => {
            close_child_viewer(state);
            let _ = state.borrow_mut().model.go_up();
            scrub_ui_thread_stack();
            sync_explorer_layout(state);
        }
        explorer_cmd::BTN_TREE_TOGGLE => {
            let cur = state.borrow().flags.get(ExplorerFlags::TREE_VISIBLE);
            state
                .borrow_mut()
                .flags
                .set(ExplorerFlags::TREE_VISIBLE, !cur);
            sync_explorer_layout(state);
        }
        explorer_cmd::BTN_FIND => {
            let mut st = state.borrow_mut();
            let open = st.flags.get(ExplorerFlags::SEARCH_OPEN);
            st.flags.set(ExplorerFlags::SEARCH_OPEN, !open);
            st.flags.set(ExplorerFlags::FILTER_STRIP_OPEN, !open);
            if open {
                st.model.clear_search();
            }
            drop(st);
            sync_explorer_layout(state);
        }
        explorer_cmd::BTN_RECURSIVE => {
            state.borrow_mut().model.toggle_search_recursive();
            sync_explorer_layout(state);
        }
        explorer_cmd::BTN_FILTER => {
            state.borrow_mut().model.cycle_type_filter();
            sync_explorer_layout(state);
        }
        explorer_cmd::BTN_SORT => {
            state.borrow_mut().model.cycle_sort_column();
            sync_explorer_layout(state);
        }
        explorer_cmd::BTN_THEME => {
            let (hwnd, next_mode) = {
                let mut st = state.borrow_mut();
                let next = st.theme.mode.toggle();
                let dpi = st.theme.dpi;
                let lang = st.theme.lang;
                st.theme = ThemeResources::new_for_lang(next, dpi, lang);
                (st.hwnd, next)
            };
            apply_titlebar_theme(hwnd, next_mode);
            invalidate_dwm_iconic_bitmaps(hwnd);
            invalidate_explorer(state);
        }
        explorer_cmd::BTN_CURTAIN => {
            let cur = state.borrow().flags.get(ExplorerFlags::CURTAIN_ENABLED);
            state
                .borrow_mut()
                .flags
                .set(ExplorerFlags::CURTAIN_ENABLED, !cur);
            invalidate_explorer(state);
        }
        explorer_cmd::BTN_AUTOLOCK => {
            {
                let mut st = state.borrow_mut();
                st.auto_lock = st.auto_lock.next();
                st.touch_activity();
            }
            invalidate_explorer(state);
        }
        _ => return false,
    }
    true
}

fn handle_explorer_command(state: &Rc<RefCell<ExplorerState>>, cmd_id: u16) {
    let (op_busy, locked) = {
        let mut st = state.borrow_mut();
        if st.flags.get(ExplorerFlags::CLOSED)
            || st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
        {
            return;
        }
        if st.is_native_modal_active()
            && cmd_id != explorer_cmd::BTN_PANIC_CLOSE
            && cmd_id != explorer_cmd::BTN_LOCK_SESSION
        {
            return;
        }
        // CRT8-L04: Custom DIB modal overlays (`PasswordPromptOverlay`, `PasswordGenOverlay`,
        // `TextInputOverlay`, `DeleteConfirmOverlay`) block all non-panic/non-lock `WM_COMMAND`
        // invocations (Explorer sibling of `CRT7-L07`).
        if st.has_modal_overlay()
            && cmd_id != explorer_cmd::BTN_PANIC_CLOSE
            && cmd_id != explorer_cmd::BTN_LOCK_SESSION
        {
            return;
        }
        // Privacy Curtain blocks ALL commands except immediate Panic Close and Session Lock (`BLK10-EXT-02`).
        if st.flags.get(ExplorerFlags::CURTAIN_ACTIVE)
            && cmd_id != explorer_cmd::BTN_PANIC_CLOSE
            && cmd_id != explorer_cmd::BTN_LOCK_SESSION
        {
            return;
        }
        st.touch_activity();
        // Close stale popovers/context menus on all navigation/modal/search commands (`KB-10-05`),
        // keeping only inline Security-popover switch toggles open while user clicks inside it.
        if !matches!(
            cmd_id,
            explorer_cmd::BTN_CURTAIN
                | explorer_cmd::BTN_SHRED_ORIGINALS
                | explorer_cmd::BTN_AUTOLOCK
        ) {
            st.fluent_ui.close_popups();
            st.fluent_ui.hover = ExplorerHover::None;
        }
        (st.is_op_worker_active(), st.model.keyring().is_locked())
    };

    if op_busy {
        match cmd_id {
            explorer_cmd::BTN_PANIC_CLOSE => cancel_explorer_op_worker(state),
            explorer_cmd::BTN_LOCK_SESSION => lock_session_now(state, false),
            _ => {}
        }
        return;
    }

    // Block navigation, search, filter, sort, passgen, and shred toggles while LOCKED (`KB-10-01`).
    if locked
        && matches!(
            cmd_id,
            explorer_cmd::BTN_BACK
                | explorer_cmd::BTN_UP
                | explorer_cmd::BTN_TREE_TOGGLE
                | explorer_cmd::BTN_FIND
                | explorer_cmd::BTN_RECURSIVE
                | explorer_cmd::BTN_FILTER
                | explorer_cmd::BTN_SORT
                | explorer_cmd::BTN_CURTAIN
                | explorer_cmd::BTN_AUTOLOCK
                | explorer_cmd::BTN_SHRED_ORIGINALS
                | explorer_cmd::BTN_PASSGEN
        )
    {
        return;
    }

    if !dispatch_explorer_view_command(state, cmd_id) {
        match cmd_id {
            explorer_cmd::BTN_LOCK_SESSION => lock_session_now(state, false),
            explorer_cmd::BTN_PANIC_CLOSE => handle_explorer_wm_close(state),
            explorer_cmd::BTN_NEW_TXT => open_new_txt_prompt_action(state),
            explorer_cmd::BTN_PASSGEN => open_explorer_password_generator(state),
            explorer_cmd::BTN_ADD_FILES => pick_and_import_files_action(state),
            explorer_cmd::BTN_CREATE_ZIP => pick_and_create_zip_vault_action(state),
            explorer_cmd::BTN_EXTRACT => pick_and_extract_selected_action(state),
            explorer_cmd::BTN_NEW_FOLDER => open_new_folder_prompt_action(state),
            explorer_cmd::BTN_RENAME => open_rename_prompt_action(state),
            explorer_cmd::BTN_DELETE => open_delete_confirm_action(state),
            explorer_cmd::BTN_AUDIT => toggle_background_audit_action(state),
            explorer_cmd::BTN_SHRED_ORIGINALS => toggle_explorer_shred_originals_action(state),
            _ => {}
        }
    }

    let (hwnd, focus_allowed) = {
        let st = state.borrow();
        (
            st.hwnd,
            !st.flags.get(ExplorerFlags::CLOSED)
                && !st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
                && !st.is_native_modal_active(),
        )
    };
    if !hwnd.is_null() && focus_allowed {
        // SAFETY: Restores keyboard focus to a live, visible Explorer canvas after button click
        // without pulling hidden test windows into the desktop foreground focus chain.
        unsafe {
            if IsWindow(hwnd) != 0 && IsWindowVisible(hwnd) != 0 {
                let _ = SetFocus(hwnd);
            }
        }
    }
}

fn ensure_unlocked_for_action(state: &Rc<RefCell<ExplorerState>>) -> bool {
    let locked = state.borrow().model.keyring().is_locked();
    if !locked {
        return true;
    }
    open_password_prompt(
        state,
        explorer_ui::exp_prompt_unlock_continue,
        PendingAuthAction::UnlockSession,
    );
    false
}

fn join_virtual_path(virtual_dir: &str, name: &str) -> Zeroizing<String> {
    let dir = virtual_dir.trim_matches('/');
    let mut out = Zeroizing::new(String::with_capacity(dir.len() + name.len() + 2));
    if !dir.is_empty() {
        out.push_str(dir);
        out.push('/');
    }
    out.push_str(name);
    out
}

fn open_explorer_password_generator(state: &Rc<RefCell<ExplorerState>>) {
    let closed_hwnd = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ExplorerHover::None;
        st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, false);
        if let Some(mut pg) = st.password_gen.take() {
            pg.wipe();
            Some(st.hwnd)
        } else {
            let wda_active = st.flags.get(ExplorerFlags::CAPTURE_PROTECTED);
            st.wipe_non_auth_overlays();
            st.password_gen = Some(PasswordGenOverlay::new_with_capture_status(
                false, wda_active,
            ));
            None
        }
    };
    if let Some(hwnd) = closed_hwnd {
        scrub_gdi_text_scratch(hwnd);
        scrub_ui_thread_stack();
    }
    invalidate_explorer(state);
}

fn apply_explorer_password_gen_command(
    state: &Rc<RefCell<ExplorerState>>,
    cmd: PasswordGenCommand,
) {
    match cmd {
        PasswordGenCommand::None => {}
        PasswordGenCommand::Redraw => invalidate_explorer(state),
        PasswordGenCommand::Close => {
            let hwnd = {
                let mut st = state.borrow_mut();
                if let Some(mut pg) = st.password_gen.take() {
                    pg.wipe();
                }
                st.hwnd
            };
            scrub_gdi_text_scratch(hwnd);
            scrub_ui_thread_stack();
            invalidate_explorer(state);
        }
        PasswordGenCommand::Insert | PasswordGenCommand::CopyProtected => {
            let (hwnd, clear_secs, lang, pw_opt) = {
                let st = state.borrow();
                let pw = st
                    .password_gen
                    .as_ref()
                    .and_then(PasswordGenOverlay::current_password_locked);
                (st.hwnd, st.clipboard_clear_secs, st.lang(), pw)
            };
            let Some(pw) = pw_opt else {
                return;
            };
            let copy_res = core::str::from_utf8(pw.as_bytes()).map_or_else(
                |_| Err(explorer_ui::exp_pwgen_corrupt(lang)),
                |s| copy_protected_utf8(hwnd, s, Duration::from_secs(clear_secs)),
            );
            drop(pw);
            {
                let mut st = state.borrow_mut();
                st.touch_activity();
                if let Some(mut pg) = st.password_gen.take() {
                    pg.wipe();
                }
                match copy_res {
                    Ok(receipt) => {
                        st.clipboard_receipt = Some(receipt);
                        let msg = explorer_ui::format_pwgen_copied(clear_secs, lang);
                        st.model.set_status(BannerTone::Success, &msg);
                    }
                    Err(err_msg) => {
                        st.model.set_status(BannerTone::Error, err_msg);
                    }
                }
            }
            scrub_gdi_text_scratch(hwnd);
            scrub_ui_thread_stack();
            invalidate_explorer(state);
        }
    }
}

fn open_new_txt_prompt_action(state: &Rc<RefCell<ExplorerState>>) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let (allowed, lang) = {
        let st = state.borrow();
        (
            !st.model.location_summary().in_archive || st.is_editable_tfs2_zip(),
            st.lang(),
        )
    };
    if !allowed {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_new_txt_where(lang));
        invalidate_explorer(state);
        return;
    }
    {
        let mut st = state.borrow_mut();
        st.wipe_non_auth_overlays();
        st.text_input = Some(TextInputOverlay::new(
            explorer_ui::exp_new_txt_title(lang),
            explorer_ui::exp_new_txt_hint(lang),
            "",
            TextInputPurpose::NewRamTxt,
        ));
    }
    invalidate_explorer(state);
}

fn execute_new_ram_txt_action(state: &Rc<RefCell<ExplorerState>>, raw_name: &str) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let lang = state.borrow().lang();
    let safe_name = match normalize_new_txt_name_for_lang(raw_name, lang) {
        Ok(name) => name,
        Err(err_msg) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, err_msg);
            invalidate_explorer(state);
            return;
        }
    };

    let (in_archive, editable_zip) = {
        let st = state.borrow();
        (
            st.model.location_summary().in_archive,
            st.is_editable_tfs2_zip(),
        )
    };
    if in_archive {
        if !editable_zip {
            state.borrow_mut().model.set_status(
                BannerTone::Error,
                explorer_ui::exp_new_txt_root_zip_only(lang),
            );
            invalidate_explorer(state);
            return;
        }
        launch_new_zip_ram_txt(state, safe_name.as_str());
        return;
    }

    let pw_opt = {
        let st = state.borrow();
        resolve_tfs2_write_password(st.model.keyring(), None)
    };
    if let Some(pw) = pw_opt {
        launch_new_disk_ram_txt(state, safe_name.as_str(), pw);
    } else {
        open_password_prompt(
            state,
            explorer_ui::exp_prompt_new_txt_pw,
            PendingAuthAction::NewRamTxt(safe_name),
        );
    }
}

fn launch_new_disk_ram_txt(
    state: &Rc<RefCell<ExplorerState>>,
    safe_name: &str,
    mut password: LockedBytes,
) {
    let (target, theme_mode, show_child, clipboard_clear_secs, confirm_prompt, lang) = {
        let st = state.borrow();
        let target = st
            .model
            .current_disk_dir()
            .join(format!("{safe_name}.tfs2"));
        (
            target,
            st.theme.mode,
            st.flags.get(ExplorerFlags::SHOW_CHILD_VIEWER),
            st.clipboard_clear_secs,
            st.confirm_prompt.clone(),
            st.lang(),
        )
    };
    if target.exists() {
        password.zeroize_in_place();
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_enc_file_exists(lang));
        invalidate_explorer(state);
        return;
    }

    close_child_viewer(state);
    let on_saved_weak = Rc::downgrade(state);
    let mut cfg = SecureViewerConfig::new(target, password, theme_mode);
    cfg.show_window = show_child;
    cfg.start_in_edit_mode = true;
    cfg.clipboard_clear_secs = clipboard_clear_secs;
    cfg.confirm_prompt = confirm_prompt.as_ref().map(clone_viewer_confirm_fn);
    cfg.on_saved = Some(Box::new(move || {
        if let Some(rc) = on_saved_weak.upgrade() {
            rc.borrow_mut().model.refresh();
            sync_explorer_layout(&rc);
        }
    }));

    match create_child_viewer_for_explorer(state, cfg) {
        Ok(viewer) => {
            let prev = {
                let mut st = state.borrow_mut();
                st.model.set_status(
                    BannerTone::Accent,
                    explorer_ui::exp_new_txt_opened_disk(lang),
                );
                st.active_viewer.replace(viewer)
            };
            drop(prev);
        }
        Err(msg) => {
            state.borrow_mut().model.set_status(BannerTone::Error, &msg);
        }
    }
    invalidate_explorer(state);
}

fn build_new_zip_txt_gallery(
    state: &Rc<RefCell<ExplorerState>>,
    outer_label: Zeroizing<String>,
    safe_name: &str,
    full_entry_path: &str,
) -> VirtualGallerySource {
    let inner_name_for_loader = Zeroizing::new(safe_name.to_owned());
    let loader = Box::new(move |_idx: usize| -> Result<VirtualViewerEntry, String> {
        Ok(VirtualViewerEntry {
            inner_name: Zeroizing::new(inner_name_for_loader.as_str().to_owned()),
            content_kind: ContentKind::Text,
            payload: VirtualViewerPayload::LockedBytes(LockedBytes::new_zeroed(0)),
            container_kind: Some(ContainerKind::Tfs2),
            authenticated: true,
            is_plain_archive: false,
            cipher_warning: VirtualEntryCipherWarning::None,
            extra_banner: None,
            allow_save: true,
        })
    });

    let saver_weak = Rc::downgrade(state);
    let save_path = Zeroizing::new(full_entry_path.to_owned());
    let saver: VirtualEntrySaverFn =
        Box::new(move |_idx: usize, bytes: &[u8]| -> Result<String, String> {
            let Some(rc) = saver_weak.upgrade() else {
                return Err(String::from(explorer_ui::exp_cb_win_closed(active_lang())));
            };
            let lang = rc.borrow().lang();
            let mutation = ZipVaultMutation::PutBytes {
                path: Zeroizing::new(save_path.as_str().to_owned()),
                data: Zeroizing::new(bytes.to_vec()),
                compress: true,
            };
            mutate_open_tfs2_zip_vault(&rc, &[mutation])?;
            Ok(String::from(explorer_ui::exp_new_txt_saved_zip(lang)))
        });

    VirtualGallerySource {
        outer_label,
        container_kind: Some(ContainerKind::Tfs2),
        authenticated: true,
        is_plain_archive: false,
        sibling_count: 1,
        initial_index: 0,
        loader,
        saver: Some(saver),
    }
}

fn launch_new_zip_ram_txt(state: &Rc<RefCell<ExplorerState>>, safe_name: &str) {
    let (
        outer_path,
        outer_label,
        full_entry_path,
        already_exists,
        has_pw,
        theme_mode,
        show_child,
        clipboard_clear_secs,
        confirm_prompt,
        lang,
    ) = {
        let st = state.borrow();
        let Some(ctx) = st.model.archive_context() else {
            return;
        };
        let vdir = ctx.stack.current().map_or("", |f| f.current_dir.as_str());
        let full = join_virtual_path(vdir, safe_name);
        // CRT8-M3: Check NTFS `$UpCase` collisions against BOTH existing files AND directories/
        // prefixes so Unicode case-folding variants and dir-prefix paths cannot silently overwrite
        // existing entries in `.zip.tfs2` vaults.
        let exists = ctx
            .stack
            .current()
            .is_some_and(|f| f.archive.has_file_path_collision(full.as_str()));
        let has_pw =
            resolve_tfs2_write_password(st.model.keyring(), Some(&ctx.outer_path)).is_some();
        (
            ctx.outer_path.clone(),
            Zeroizing::new(ctx.outer_label.as_str().to_owned()),
            full,
            exists,
            has_pw,
            st.theme.mode,
            st.flags.get(ExplorerFlags::SHOW_CHILD_VIEWER),
            st.clipboard_clear_secs,
            st.confirm_prompt.clone(),
            st.lang(),
        )
    };
    if already_exists {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_zip_file_exists(lang));
        invalidate_explorer(state);
        return;
    }
    if !has_pw {
        state.borrow_mut().model.set_status(
            BannerTone::Error,
            explorer_ui::exp_no_tfs2_pw_in_keyring(lang),
        );
        invalidate_explorer(state);
        return;
    }

    let on_saved_weak = Rc::downgrade(state);
    close_child_viewer(state);
    let mut cfg = SecureViewerConfig::new(outer_path, LockedBytes::new_zeroed(0), theme_mode);
    cfg.show_window = show_child;
    cfg.start_in_edit_mode = true;
    cfg.clipboard_clear_secs = clipboard_clear_secs;
    cfg.confirm_prompt = confirm_prompt.as_ref().map(clone_viewer_confirm_fn);
    cfg.on_saved = Some(Box::new(move || {
        if let Some(rc) = on_saved_weak.upgrade() {
            sync_explorer_layout(&rc);
        }
    }));
    cfg.virtual_gallery = Some(build_new_zip_txt_gallery(
        state,
        outer_label,
        safe_name,
        full_entry_path.as_str(),
    ));

    match create_child_viewer_for_explorer(state, cfg) {
        Ok(viewer) => {
            let prev = {
                let mut st = state.borrow_mut();
                st.model.set_status(
                    BannerTone::Accent,
                    explorer_ui::exp_new_txt_opened_zip(lang),
                );
                st.active_viewer.replace(viewer)
            };
            drop(prev);
        }
        Err(msg) => {
            state.borrow_mut().model.set_status(BannerTone::Error, &msg);
        }
    }
    invalidate_explorer(state);
}

fn pick_and_import_files_action(state: &Rc<RefCell<ExplorerState>>) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let lang = state.borrow().lang();
    let paths = pick_explorer_open_files(state, explorer_ui::exp_pick_enc_files(lang));
    if !paths.is_empty() {
        import_external_files_action(state, &paths);
    }
}

fn spawn_explorer_op_worker<F>(
    state: &Rc<RefCell<ExplorerState>>,
    start_lock_epoch: u64,
    busy_status: &str,
    job: F,
) -> bool
where
    F: FnOnce(&AtomicBool) -> ExplorerOpOutcome + Send + 'static,
{
    let (hwnd, lang) = {
        let st = state.borrow();
        (st.hwnd, st.lang())
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let result_slot = Arc::new(Mutex::new(None));
    let worker_cancel = Arc::clone(&cancel);
    let worker_result = Arc::clone(&result_slot);
    let hwnd_raw = hwnd as usize;

    let spawn_res = thread::Builder::new()
        .name(String::from("pccryptor-explorer-op"))
        .spawn(move || {
            let _ = pccryptor_core::harden_current_thread_dacl();
            let outcome = job(worker_cancel.as_ref());
            if let Ok(mut guard) = worker_result.lock() {
                *guard = Some(outcome);
            }
            if hwnd_raw != 0 {
                // SAFETY: Non-blocking `PostMessageW` wakes Explorer UI thread cleanly.
                unsafe {
                    let _ = PostMessageW(hwnd_raw as HWND, WM_APP_EXPLORER_OP_DONE, 0, 0);
                }
            }
        });

    let Ok(handle) = spawn_res else {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, companion_ui::err_spawn_worker(lang));
        sync_explorer_layout(state);
        return false;
    };

    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ExplorerHover::None;
        st.op_worker = Some(ExplorerOpWorkerState {
            cancel,
            start_lock_epoch,
            result: result_slot,
            handle: Some(handle),
        });
        st.model.set_status(BannerTone::Accent, busy_status);
    }
    if !hwnd.is_null() {
        // SAFETY: Arms 50 ms worker completion fallback timer on live Explorer HWND.
        unsafe {
            let _ = SetTimer(
                hwnd,
                EXPLORER_WORKER_TIMER_ID,
                EXPLORER_WORKER_TIMER_MS,
                None,
            );
        }
    }
    sync_explorer_layout(state);
    true
}

fn cancel_explorer_op_worker(state: &Rc<RefCell<ExplorerState>>) {
    let signalled = {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        if let Some(ref worker) = st.op_worker {
            worker.cancel.store(true, Ordering::Release);
            st.model
                .set_status(BannerTone::Warning, companion_ui::cancelling_status(lang));
            true
        } else {
            false
        }
    };
    if signalled {
        invalidate_explorer(state);
    }
}

fn poll_explorer_op_worker_once(state: &Rc<RefCell<ExplorerState>>) {
    let ready = state.borrow().op_worker.as_ref().is_some_and(|w| {
        w.result.lock().is_ok_and(|g| g.is_some())
            || w.handle.as_ref().is_some_and(JoinHandle::is_finished)
    });
    if ready {
        finish_explorer_op_worker(state);
    }
}

fn finish_explorer_op_worker(state: &Rc<RefCell<ExplorerState>>) {
    let (hwnd, worker_opt) = {
        let mut st = state.borrow_mut();
        (st.hwnd, st.op_worker.take())
    };
    if !hwnd.is_null() {
        // SAFETY: Stops Explorer worker fallback timer with zero `RefCell` borrow held.
        unsafe {
            let _ = KillTimer(hwnd, EXPLORER_WORKER_TIMER_ID);
        }
    }
    let Some(mut worker) = worker_opt else {
        return;
    };
    if let Some(handle) = worker.handle.take() {
        let _ = handle.join();
    }
    let (closed, locked_mid_op) = {
        let st = state.borrow();
        (
            st.flags.get(ExplorerFlags::CLOSED),
            st.lock_epoch != worker.start_lock_epoch || st.is_session_aborted(),
        )
    };
    if closed {
        return;
    }

    let outcome = worker.result.lock().ok().and_then(|mut g| g.take());
    if locked_mid_op {
        // Deterministically drop & zeroize any returned `OpenArchiveContext` or payload (`EXT-R5-03`).
        drop(outcome);
        sync_explorer_layout(state);
        return;
    }

    match outcome {
        Some(ExplorerOpOutcome::DiskImport {
            encrypted_count,
            shredded_count,
            skipped_count,
            err_msg,
            cancelled,
            shred_interrupted,
        }) => apply_disk_import_outcome(
            state,
            encrypted_count,
            shredded_count,
            skipped_count,
            err_msg,
            cancelled,
            shred_interrupted,
        ),
        Some(ExplorerOpOutcome::CreateZipVault { res, cancelled }) => {
            apply_create_zip_outcome(state, res, cancelled);
        }
        Some(ExplorerOpOutcome::MutateOpenTfs2Zip {
            outer_path,
            virtual_dir,
            added_count,
            res,
            cancelled,
        }) => apply_mutate_open_zip_outcome(
            state,
            &outer_path,
            virtual_dir.as_str(),
            added_count,
            res,
            cancelled,
        ),
        Some(ExplorerOpOutcome::ShredDiskFile { res, cancelled }) => {
            apply_shred_disk_file_outcome(state, res, cancelled);
        }
        Some(ExplorerOpOutcome::DeleteArchiveEntry {
            outer_path,
            virtual_dir,
            res,
            cancelled,
        }) => apply_delete_archive_entry_outcome(
            state,
            &outer_path,
            virtual_dir.as_str(),
            res,
            cancelled,
        ),
        Some(ExplorerOpOutcome::ExtractDiskContainer { res, cancelled }) => {
            apply_extract_disk_container_outcome(state, res, cancelled);
        }
        Some(ExplorerOpOutcome::ExtractArchiveEntry {
            archive_ctx,
            outcome,
            cancelled,
        }) => apply_extract_archive_entry_outcome(state, archive_ctx, outcome, cancelled),
        None => {
            let lang = state.borrow().lang();
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, explorer_ui::exp_worker_crashed(lang));
            sync_explorer_layout(state);
        }
    }
}

fn apply_shred_disk_file_outcome(
    state: &Rc<RefCell<ExplorerState>>,
    res: Result<(), String>,
    cancelled: bool,
) {
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.touch_activity();
        st.model.refresh();
        if cancelled {
            st.model
                .set_status(BannerTone::Neutral, explorer_ui::exp_shred_cancelled(lang));
        } else {
            match res {
                Ok(()) => st
                    .model
                    .set_status(BannerTone::Success, explorer_ui::exp_shred_done(lang)),
                Err(err_msg) => st.model.set_status(BannerTone::Error, &err_msg),
            }
        }
    }
    sync_explorer_layout(state);
}

fn apply_delete_archive_entry_outcome(
    state: &Rc<RefCell<ExplorerState>>,
    outer_path: &Path,
    virtual_dir: &str,
    res: Result<pccryptor_core::ZipVaultSummary, String>,
    cancelled: bool,
) {
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.touch_activity();
        // Reopen archive cleanly using the active SessionKeyring (worker already zeroized password).
        let reopen_res = st.model.open_disk_archive(outer_path, None, false);
        if matches!(reopen_res, ArchiveActionOutcome::Ready(())) && !virtual_dir.is_empty() {
            st.model.navigate_archive_dir(virtual_dir);
        }
        if cancelled {
            st.model.set_status(
                BannerTone::Neutral,
                explorer_ui::exp_del_zip_cancelled(lang),
            );
        } else {
            match res {
                Ok(_) => st
                    .model
                    .set_status(BannerTone::Success, explorer_ui::exp_del_zip_done(lang)),
                Err(err_msg) => st.model.set_status(BannerTone::Error, &err_msg),
            }
        }
    }
    sync_explorer_layout(state);
}

fn apply_extract_disk_container_outcome(
    state: &Rc<RefCell<ExplorerState>>,
    res: Result<String, String>,
    cancelled: bool,
) {
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.touch_activity();
        st.model.refresh();
        if cancelled {
            st.model.set_status(
                BannerTone::Neutral,
                explorer_ui::exp_extract_cancelled(lang),
            );
        } else {
            match res {
                Ok(msg) => st.model.set_status(BannerTone::Success, &msg),
                Err(err_msg) => st.model.set_status(BannerTone::Error, &err_msg),
            }
        }
    }
    sync_explorer_layout(state);
}

fn apply_extract_archive_entry_outcome(
    state: &Rc<RefCell<ExplorerState>>,
    archive_ctx: Box<OpenArchiveContext>,
    outcome: ArchiveActionOutcome<u64>,
    cancelled: bool,
) {
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.touch_activity();
        st.model.restore_archive_ctx(archive_ctx);
        st.model.refresh();
        if cancelled {
            st.model.set_status(
                BannerTone::Neutral,
                explorer_ui::exp_extract_arch_cancelled(lang),
            );
        } else {
            match outcome {
                ArchiveActionOutcome::Ready(bytes) => {
                    let msg = explorer_ui::format_extracted_from_archive(bytes, lang);
                    st.model.set_status(BannerTone::Success, &msg);
                }
                ArchiveActionOutcome::NeedsPassword { reason_fn } => {
                    st.model.set_status(BannerTone::Error, reason_fn(lang));
                }
                ArchiveActionOutcome::NeedsLegacyTfs1OptIn => {
                    st.model.set_status(
                        BannerTone::Warning,
                        explorer_ui::exp_extract_tfs1_optin(lang),
                    );
                }
                ArchiveActionOutcome::NeedsWeakZipCryptoOptIn => {
                    st.model.set_status(
                        BannerTone::Warning,
                        explorer_ui::exp_extract_zipcrypto_optin(lang),
                    );
                }
                ArchiveActionOutcome::Failed { message_ru } => {
                    st.model.set_status(BannerTone::Error, message_ru.as_str());
                }
            }
        }
    }
    sync_explorer_layout(state);
}

fn apply_disk_import_outcome(
    state: &Rc<RefCell<ExplorerState>>,
    encrypted_count: usize,
    shredded_count: usize,
    skipped_count: usize,
    err_msg: Option<String>,
    cancelled: bool,
    shred_interrupted: bool,
) {
    let mut st = state.borrow_mut();
    let lang = st.lang();
    st.touch_activity();
    st.model.refresh();
    if cancelled {
        if shred_interrupted || encrypted_count > 0 {
            let msg =
                explorer_ui::format_import_interrupted(encrypted_count, shred_interrupted, lang);
            st.model.set_status(BannerTone::Warning, &msg);
        } else {
            st.model
                .set_status(BannerTone::Neutral, explorer_ui::exp_import_cancelled(lang));
        }
    } else if let Some(err) = err_msg {
        st.model.set_status(BannerTone::Error, &err);
    } else {
        let msg = explorer_ui::format_disk_import_summary(
            encrypted_count,
            shredded_count,
            skipped_count,
            lang,
        );
        st.model.set_status(BannerTone::Success, &msg);
    }
    drop(st);
    sync_explorer_layout(state);
}

fn apply_create_zip_outcome(
    state: &Rc<RefCell<ExplorerState>>,
    res: Result<pccryptor_core::ZipVaultSummary, String>,
    cancelled: bool,
) {
    let mut st = state.borrow_mut();
    let lang = st.lang();
    st.touch_activity();
    st.model.refresh();
    if cancelled {
        st.model
            .set_status(BannerTone::Neutral, explorer_ui::exp_pack_cancelled(lang));
    } else {
        match res {
            Ok(summary) => {
                let msg = explorer_ui::format_zip_vault_created(&summary, lang);
                st.model.set_status(BannerTone::Success, &msg);
            }
            Err(err) => st.model.set_status(BannerTone::Error, &err),
        }
    }
    drop(st);
    sync_explorer_layout(state);
}

fn apply_mutate_open_zip_outcome(
    state: &Rc<RefCell<ExplorerState>>,
    outer_path: &Path,
    virtual_dir: &str,
    added_count: usize,
    res: Result<pccryptor_core::ZipVaultSummary, String>,
    cancelled: bool,
) {
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.touch_activity();
        // Reopen archive cleanly using the active SessionKeyring (password was zeroized in worker).
        let reopen_res = st.model.open_disk_archive(outer_path, None, false);
        if matches!(reopen_res, ArchiveActionOutcome::Ready(())) && !virtual_dir.is_empty() {
            st.model.navigate_archive_dir(virtual_dir);
        }
        if cancelled {
            st.model.set_status(
                BannerTone::Neutral,
                explorer_ui::exp_update_zip_cancelled(lang),
            );
        } else {
            match res {
                Ok(summary) => {
                    let msg = explorer_ui::format_zip_added_summary(
                        added_count,
                        summary.shredded_sources,
                        lang,
                    );
                    st.model.set_status(BannerTone::Success, &msg);
                }
                Err(err_msg) => st.model.set_status(BannerTone::Error, &err_msg),
            }
        }
    }
    sync_explorer_layout(state);
}

fn import_external_files_action(state: &Rc<RefCell<ExplorerState>>, paths: &[PathBuf]) {
    let _ = start_import_external_files_action(state, paths);
}

fn start_import_external_files_action(
    state: &Rc<RefCell<ExplorerState>>,
    paths: &[PathBuf],
) -> bool {
    if state.borrow().is_busy_for_mutations() {
        return false;
    }
    if !ensure_unlocked_for_action(state) || paths.is_empty() {
        return false;
    }
    let (in_archive, editable_zip, lang) = {
        let st = state.borrow();
        (
            st.model.location_summary().in_archive,
            st.is_editable_tfs2_zip(),
            st.lang(),
        )
    };
    if in_archive {
        if !editable_zip {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, explorer_ui::exp_add_where(lang));
            invalidate_explorer(state);
            return false;
        }
        return start_import_files_into_open_tfs2_zip(state, paths);
    }
    start_import_files_into_disk_folder(state, paths)
}

fn toggle_explorer_shred_originals_action(state: &Rc<RefCell<ExplorerState>>) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        let next = !st.flags.get(ExplorerFlags::SHRED_ORIGINALS);
        st.flags.set(ExplorerFlags::SHRED_ORIGINALS, next);
        st.touch_activity();
        let tone = if next {
            BannerTone::Warning
        } else {
            BannerTone::Neutral
        };
        st.model
            .set_status(tone, explorer_ui::exp_shred_status(next, lang));
    }
    sync_explorer_layout(state);
}

fn validate_open_zip_import_basenames(
    paths: &[PathBuf],
    lang: Lang,
) -> Result<(Vec<Zeroizing<String>>, usize), &'static str> {
    let mut bases: Vec<Zeroizing<String>> = Vec::with_capacity(paths.len());
    let mut seen_src_canon: HashSet<ZeroizedPathKey> = HashSet::with_capacity(paths.len());
    let mut seen_base_folded: HashSet<ZeroizedPathKey> = HashSet::with_capacity(paths.len());
    let mut skipped_count = 0usize;
    for src in paths {
        let Ok(meta) = fs::symlink_metadata(src) else {
            skipped_count += 1;
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            return Err(explorer_ui::symlinks_forbidden(lang));
        }
        if !meta.is_file() {
            return Err(explorer_ui::exp_add_regular_only(lang));
        }
        let Ok(canon_src) = fs::canonicalize(src) else {
            skipped_count += 1;
            continue;
        };
        if !seen_src_canon.insert(ZeroizedPathKey::from_ntfs_path(
            &canon_src.to_string_lossy(),
        )) {
            skipped_count += 1;
            continue;
        }
        let Some(base) = src.file_name().and_then(|n| n.to_str()) else {
            skipped_count += 1;
            continue;
        };
        let Ok(safe_base) = validate_safe_single_name_for_lang(base, lang) else {
            skipped_count += 1;
            continue;
        };
        if !seen_base_folded.insert(ZeroizedPathKey::from_ntfs_path(safe_base.as_str())) {
            return Err(explorer_ui::exp_name_conflict(lang));
        }
        bases.push(safe_base);
    }
    Ok((bases, skipped_count))
}

fn count_open_zip_collisions(
    entries: &[pccryptor_core::ArchiveEntryInfo],
    virtual_dir: &str,
    incoming_bases: &[Zeroizing<String>],
) -> usize {
    let vdir = virtual_dir.trim_matches('/');
    let vdir_key = ZeroizedPathKey::from_ntfs_path(vdir);
    let mut remaining: HashSet<ZeroizedPathKey> = incoming_bases
        .iter()
        .map(|b| ZeroizedPathKey::from_ntfs_path(b.as_str()))
        .collect();
    let initial = remaining.len();
    for entry in entries {
        if remaining.is_empty() {
            break;
        }
        let ep = entry.path.as_str().trim_matches('/');
        let ep_name = if vdir.is_empty() {
            if ep.contains('/') {
                continue;
            }
            ep
        } else if let Some((ep_dir, name)) = ep.rsplit_once('/') {
            if ZeroizedPathKey::from_ntfs_path(ep_dir) != vdir_key {
                continue;
            }
            name
        } else {
            continue;
        };
        let name_key = ZeroizedPathKey::from_ntfs_path(ep_name);
        let _ = remaining.remove(&name_key);
    }
    initial.saturating_sub(remaining.len())
}

fn build_open_zip_import_mutations(
    paths: &[PathBuf],
    virtual_dir: &str,
    lang: Lang,
) -> Result<Vec<ZipVaultMutation>, &'static str> {
    let mut mutations: Vec<ZipVaultMutation> = Vec::new();
    let mut seen_src_canon: HashSet<ZeroizedPathKey> = HashSet::with_capacity(paths.len());
    let mut seen_base_folded: HashSet<ZeroizedPathKey> = HashSet::with_capacity(paths.len());
    for src in paths {
        let Ok(meta) = fs::symlink_metadata(src) else {
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            return Err(explorer_ui::symlinks_forbidden(lang));
        }
        if !meta.is_file() {
            return Err(explorer_ui::exp_add_regular_only(lang));
        }
        let Ok(canon_src) = fs::canonicalize(src) else {
            continue;
        };
        if !seen_src_canon.insert(ZeroizedPathKey::from_ntfs_path(
            &canon_src.to_string_lossy(),
        )) {
            continue;
        }
        let Some(base) = src.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(safe_base) = validate_safe_single_name_for_lang(base, lang) else {
            continue;
        };
        if !seen_base_folded.insert(ZeroizedPathKey::from_ntfs_path(safe_base.as_str())) {
            return Err(explorer_ui::exp_name_conflict(lang));
        }
        let archive_path = join_virtual_path(virtual_dir, safe_base.as_str());
        mutations.push(ZipVaultMutation::AddDiskFile {
            archive_path,
            disk_path: src.clone(),
            compress: true,
        });
    }
    Ok(mutations)
}

fn confirm_open_zip_import(
    state: &Rc<RefCell<ExplorerState>>,
    collisions: usize,
    mutation_count: usize,
    shred_enabled: bool,
) -> bool {
    let lang = state.borrow().lang();
    if collisions > 0 {
        let prompt = explorer_ui::format_zip_collisions_prompt(collisions, lang);
        match ask_explorer_confirm_outcome(
            state,
            explorer_ui::exp_title_overwrite_zip(lang),
            &prompt,
            shred_enabled,
        ) {
            ConfirmOutcome::Approved => {}
            ConfirmOutcome::Declined => {
                state.borrow_mut().model.set_status(
                    BannerTone::Neutral,
                    explorer_ui::exp_add_zip_overwrite_cancelled(lang),
                );
                invalidate_explorer(state);
                return false;
            }
            ConfirmOutcome::SessionAborted => return false,
        }
    }
    if shred_enabled {
        let prompt = explorer_ui::format_explorer_shred_confirm(
            mutation_count,
            explorer_ui::exp_shred_clause_add_zip(lang),
            lang,
        );
        match ask_explorer_confirm_outcome(
            state,
            explorer_ui::exp_title_shred_confirm(lang),
            &prompt,
            true,
        ) {
            ConfirmOutcome::Approved => {}
            ConfirmOutcome::Declined => {
                state.borrow_mut().model.set_status(
                    BannerTone::Neutral,
                    explorer_ui::exp_add_zip_shred_cancelled(lang),
                );
                invalidate_explorer(state);
                return false;
            }
            ConfirmOutcome::SessionAborted => return false,
        }
    }
    true
}

/// Strictly non-secret metadata held across blocking `confirm_open_zip_import` modals (`EXT-R3-01`):
/// holds ZERO decrypted inner archive entry names, ZERO virtual directory paths, and ZERO mutations.
struct OpenZipImportSnapshot {
    outer_path: PathBuf,
    valid_count: usize,
    collisions: usize,
    shred_enabled: bool,
    start_lock_epoch: u64,
}

fn prepare_open_zip_import_snapshot(
    state: &Rc<RefCell<ExplorerState>>,
    paths: &[PathBuf],
) -> Result<Option<OpenZipImportSnapshot>, &'static str> {
    let lang = {
        let st = state.borrow();
        if st.is_session_aborted()
            || st.is_busy_for_mutations()
            || st.model.archive_context().is_none()
        {
            return Ok(None);
        }
        st.lang()
    };

    let (validated_bases, skipped_count) = validate_open_zip_import_basenames(paths, lang)?;
    if validated_bases.is_empty() {
        if skipped_count > 0 {
            let msg = explorer_ui::format_zip_no_valid_files_skipped(skipped_count, lang);
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Warning, &msg);
            invalidate_explorer(state);
        }
        return Ok(None);
    }

    let snap = {
        let st = state.borrow();
        if st.is_session_aborted() || st.is_busy_for_mutations() {
            return Ok(None);
        }
        let Some(ctx) = st.model.archive_context() else {
            return Ok(None);
        };
        let collisions = ctx.stack.current().map_or(0, |f| {
            count_open_zip_collisions(
                f.archive.entries(),
                f.current_dir.as_str(),
                &validated_bases,
            )
        });
        OpenZipImportSnapshot {
            outer_path: ctx.outer_path.clone(),
            valid_count: validated_bases.len(),
            collisions,
            shred_enabled: st.flags.get(ExplorerFlags::SHRED_ORIGINALS),
            start_lock_epoch: st.lock_epoch,
        }
    };
    drop(validated_bases);
    scrub_ui_thread_stack();
    Ok(Some(snap))
}

fn start_import_files_into_open_tfs2_zip(
    state: &Rc<RefCell<ExplorerState>>,
    paths: &[PathBuf],
) -> bool {
    let snap = match prepare_open_zip_import_snapshot(state, paths) {
        Ok(Some(s)) => s,
        Ok(None) => return false,
        Err(err_msg) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, err_msg);
            invalidate_explorer(state);
            return false;
        }
    };

    if !confirm_open_zip_import(state, snap.collisions, snap.valid_count, snap.shred_enabled) {
        return false;
    }

    // Post-modal security re-check (`KB-09-01` / `EXT-06` / `EXT-07` / `EXT-R3-01`): abort cleanly
    // if session locked/closed or archive/shred state changed while confirmation modals were open,
    // and capture `vdir_zero` + build `mutations` STRICTLY AFTER all blocking modals return!
    let expected_epoch = snap.start_lock_epoch;
    let (pw, vdir_zero, lang) = {
        let st = state.borrow();
        let lang = st.lang();
        if st.is_session_aborted()
            || st.is_busy_for_mutations()
            || st.lock_epoch != expected_epoch
            || (snap.shred_enabled && !st.flags.get(ExplorerFlags::SHRED_ORIGINALS))
            || !st.is_editable_tfs2_zip()
            || st.model.open_archive_outer_path() != Some(snap.outer_path.as_path())
        {
            return false;
        }
        let Some(pw) = resolve_tfs2_write_password(st.model.keyring(), Some(&snap.outer_path))
        else {
            drop(st);
            state.borrow_mut().model.set_status(
                BannerTone::Error,
                explorer_ui::exp_no_tfs2_pw_in_keyring(lang),
            );
            invalidate_explorer(state);
            return false;
        };
        let vdir_zero = st
            .model
            .archive_context()
            .and_then(|ctx| ctx.stack.current())
            .map_or_else(
                || Zeroizing::new(String::new()),
                |f| Zeroizing::new(f.current_dir.as_str().to_owned()),
            );
        (pw, vdir_zero, lang)
    };

    let mutations = match build_open_zip_import_mutations(paths, vdir_zero.as_str(), lang) {
        Ok(m) => m,
        Err(err_msg) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, err_msg);
            invalidate_explorer(state);
            return false;
        }
    };
    if mutations.is_empty() {
        return false;
    }

    stop_background_audit_before_mutation(state);
    close_child_viewer(state);
    // CRITICAL Windows invariant: release open OS file handle BEFORE atomic replace in worker!
    state.borrow_mut().model.close_archive_wipe_ram();
    let added_count = mutations.len();
    let outer_for_worker = snap.outer_path;
    let shred_enabled = snap.shred_enabled;

    spawn_explorer_op_worker(
        state,
        snap.start_lock_epoch,
        explorer_ui::exp_busy_update_zip(lang),
        move |cancel| {
            let mut pw = pw;
            let update_res = update_tfs2_zip_atomic_with_shred(
                &outer_for_worker,
                pw.as_bytes(),
                &mutations,
                DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
                shred_enabled,
                Some(cancel),
            );
            pw.zeroize_in_place();
            let cancelled = matches!(
                update_res,
                Err(pccryptor_core::ArchiveError::Crypto(
                    pccryptor_core::CryptoError::Cancelled
                ))
            );
            let res = update_res.map_err(|e| format_archive_error(&e, lang).as_str().to_owned());
            ExplorerOpOutcome::MutateOpenTfs2Zip {
                outer_path: outer_for_worker,
                virtual_dir: vdir_zero,
                added_count,
                res,
                cancelled,
            }
        },
    )
}

struct PlannedDiskImport {
    src: PathBuf,
    dest: PathBuf,
    base: String,
    overwrite: bool,
}

fn plan_disk_import_candidates(
    paths: &[PathBuf],
    dest_dir: &Path,
    lang: Lang,
) -> Result<(Vec<PlannedDiskImport>, usize), String> {
    let mut candidates = Vec::with_capacity(paths.len());
    let mut seen_src_canon: HashSet<ZeroizedPathKey> = HashSet::with_capacity(paths.len());
    let mut seen_dest_folded: HashSet<ZeroizedPathKey> = HashSet::with_capacity(paths.len());
    let mut skipped_count = 0usize;

    for src in paths {
        let Ok(meta) = fs::symlink_metadata(src) else {
            skipped_count += 1;
            continue;
        };
        if is_reparse_or_symlink(&meta) {
            return Err(String::from(explorer_ui::symlinks_forbidden(lang)));
        }
        if !meta.is_file() {
            skipped_count += 1;
            continue;
        }
        let Ok(canon_src) = fs::canonicalize(src) else {
            skipped_count += 1;
            continue;
        };
        if !seen_src_canon.insert(ZeroizedPathKey::from_ntfs_path(
            &canon_src.to_string_lossy(),
        )) {
            skipped_count += 1;
            continue;
        }
        let Some(base) = src.file_name().and_then(|n| n.to_str()) else {
            skipped_count += 1;
            continue;
        };
        let dest_key = ZeroizedPathKey::from_ntfs_path(base);
        if !seen_dest_folded.insert(dest_key) {
            return Err(String::from(explorer_ui::exp_name_conflict(lang)));
        }
        let dest = dest_dir.join(format!("{base}.tfs2"));
        candidates.push(PlannedDiskImport {
            src: src.clone(),
            dest,
            base: base.to_owned(),
            overwrite: false,
        });
    }
    Ok((candidates, skipped_count))
}

fn encrypt_and_verify_disk_import_batch(
    approved_plan: &[PlannedDiskImport],
    password: &[u8],
    shred_enabled: bool,
    cancel: &AtomicBool,
    encrypted_so_far: &mut usize,
) -> Result<(usize, Vec<PathBuf>), pccryptor_core::CryptoError> {
    let mut encrypted_count = 0usize;
    let mut verified_sources: Vec<PathBuf> = Vec::with_capacity(approved_plan.len());

    // Phase 1: Encrypt & cryptographically verify ALL files BEFORE shredding any source file so
    // NTFS hardlink siblings in the same batch are never truncated before being read (`KB-09-01`).
    for item in approved_plan {
        if cancel.load(Ordering::Acquire) {
            return Err(pccryptor_core::CryptoError::Cancelled);
        }
        let current_meta = fs::symlink_metadata(&item.src)?;
        if is_reparse_or_symlink(&current_meta) {
            return Err(pccryptor_core::CryptoError::SymlinkRejected {
                path: item.src.display().to_string(),
            });
        }
        if !current_meta.is_file() {
            return Err(pccryptor_core::CryptoError::NotARegularFile);
        }
        let expected_len = current_meta.len();
        encrypt_file_atomic(
            &item.src,
            &item.dest,
            password,
            FileFormat::Tfs2,
            item.overwrite,
            Some(cancel),
            |_, _| {},
        )?;
        encrypted_count += 1;
        *encrypted_so_far = encrypted_count;
        if shred_enabled {
            if cancel.load(Ordering::Acquire) {
                return Err(pccryptor_core::CryptoError::Cancelled);
            }
            ensure_distinct_source_and_dest(&item.src, &item.dest)?;
            let verified = verify_file(&item.dest, password, Some(cancel))?;
            if verified.format != FileFormat::Tfs2
                || !verified.mac_verified
                || verified.original_size != expected_len
            {
                return Err(pccryptor_core::CryptoError::AuthenticationFailed);
            }
            verified_sources.push(item.src.clone());
        }
    }

    Ok((encrypted_count, verified_sources))
}

fn confirm_disk_import_plan(
    state: &Rc<RefCell<ExplorerState>>,
    candidates: Vec<PlannedDiskImport>,
    shred_enabled: bool,
    skipped_count: &mut usize,
) -> Option<Vec<PlannedDiskImport>> {
    let lang = state.borrow().lang();
    if shred_enabled {
        let prompt = explorer_ui::format_explorer_shred_confirm(
            candidates.len(),
            explorer_ui::exp_shred_clause_import(lang),
            lang,
        );
        match ask_explorer_confirm_outcome(
            state,
            explorer_ui::exp_title_shred_confirm(lang),
            &prompt,
            true,
        ) {
            ConfirmOutcome::Approved => {}
            ConfirmOutcome::Declined => {
                state.borrow_mut().model.set_status(
                    BannerTone::Neutral,
                    explorer_ui::exp_import_shred_cancelled(lang),
                );
                invalidate_explorer(state);
                return None;
            }
            ConfirmOutcome::SessionAborted => return None,
        }
    }

    let mut approved = Vec::with_capacity(candidates.len());
    for mut item in candidates {
        if item.dest.exists() {
            match ask_explorer_confirm_outcome(
                state,
                explorer_ui::exp_title_overwrite_file(lang),
                &explorer_ui::format_overwrite_tfs2_prompt(&item.base, lang),
                shred_enabled,
            ) {
                ConfirmOutcome::Approved => item.overwrite = true,
                ConfirmOutcome::Declined => {
                    *skipped_count += 1;
                    continue;
                }
                ConfirmOutcome::SessionAborted => return None,
            }
        }
        approved.push(item);
    }
    Some(approved)
}

fn start_import_files_into_disk_folder(
    state: &Rc<RefCell<ExplorerState>>,
    paths: &[PathBuf],
) -> bool {
    // Check keyring availability WITHOUT exporting `LockedBytes` `pw` before blocking modals
    // (`KB-09-01`): guarantees 0 password copies survive `WTS_SESSION_LOCK` during MessageBoxW!
    let (dest_dir, has_pw, shred_enabled, start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_session_aborted() || st.is_busy_for_mutations() {
            return false;
        }
        (
            st.model.current_disk_dir().to_path_buf(),
            has_tfs2_write_password(st.model.keyring()),
            st.flags.get(ExplorerFlags::SHRED_ORIGINALS),
            st.lock_epoch,
            st.lang(),
        )
    };
    if !has_pw {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_no_session_pw_add(lang));
        invalidate_explorer(state);
        return false;
    }

    let (candidates, mut skipped_count) = match plan_disk_import_candidates(paths, &dest_dir, lang)
    {
        Ok(planned) => planned,
        Err(err_msg) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, &err_msg);
            invalidate_explorer(state);
            return false;
        }
    };
    if candidates.is_empty() {
        if skipped_count > 0 {
            let msg = explorer_ui::format_disk_import_no_regular(skipped_count, lang);
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Warning, &msg);
            invalidate_explorer(state);
        }
        return false;
    }

    let Some(approved_plan) =
        confirm_disk_import_plan(state, candidates, shred_enabled, &mut skipped_count)
    else {
        return false;
    };
    if approved_plan.is_empty() {
        state.borrow_mut().model.set_status(
            BannerTone::Neutral,
            explorer_ui::exp_import_overwrite_cancelled(lang),
        );
        invalidate_explorer(state);
        return false;
    }

    // Resolve `LockedBytes` `pw` STRICTLY AFTER all blocking confirmation modals succeed and
    // verify session was neither locked/closed nor altered while modals were open (`KB-09-01`).
    let pw = {
        let st = state.borrow();
        if st.is_session_aborted()
            || st.is_busy_for_mutations()
            || st.lock_epoch != start_lock_epoch
            || (shred_enabled && !st.flags.get(ExplorerFlags::SHRED_ORIGINALS))
            || st.model.location_summary().in_archive
            || st.model.current_disk_dir() != dest_dir.as_path()
        {
            return false;
        }
        let Some(pw) = resolve_tfs2_write_password(st.model.keyring(), None) else {
            drop(st);
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, explorer_ui::exp_no_session_pw_add(lang));
            invalidate_explorer(state);
            return false;
        };
        pw
    };

    stop_background_audit_before_mutation(state);
    spawn_explorer_op_worker(
        state,
        start_lock_epoch,
        explorer_ui::exp_busy_import(lang),
        move |cancel| {
            run_disk_import_worker(
                &approved_plan,
                pw,
                shred_enabled,
                skipped_count,
                cancel,
                lang,
            )
        },
    )
}

fn run_disk_import_worker(
    approved_plan: &[PlannedDiskImport],
    mut pw: LockedBytes,
    shred_enabled: bool,
    skipped_count: usize,
    cancel: &AtomicBool,
    lang: Lang,
) -> ExplorerOpOutcome {
    let mut encrypted_so_far = 0usize;
    let batch_res = encrypt_and_verify_disk_import_batch(
        approved_plan,
        pw.as_bytes(),
        shred_enabled,
        cancel,
        &mut encrypted_so_far,
    );
    pw.zeroize_in_place();

    let (encrypted_count, verified_sources) = match batch_res {
        Ok(ok) => ok,
        Err(pccryptor_core::CryptoError::Cancelled) => {
            return ExplorerOpOutcome::DiskImport {
                encrypted_count: encrypted_so_far,
                shredded_count: 0,
                skipped_count,
                err_msg: None,
                cancelled: true,
                shred_interrupted: false,
            };
        }
        Err(err) => {
            return ExplorerOpOutcome::DiskImport {
                encrypted_count: encrypted_so_far,
                shredded_count: 0,
                skipped_count,
                err_msg: Some(format_error(&err, lang)),
                cancelled: false,
                shred_interrupted: false,
            };
        }
    };

    // Phase 2: Deduplicated post-verification shredding (aborts cleanly if cancelled before shred).
    let shredded_count = if shred_enabled && !verified_sources.is_empty() {
        if cancel.load(Ordering::Acquire) {
            return ExplorerOpOutcome::DiskImport {
                encrypted_count,
                shredded_count: 0,
                skipped_count,
                err_msg: None,
                cancelled: true,
                shred_interrupted: false,
            };
        }
        match shred_source_paths_dedup_safe(&verified_sources, Some(cancel)) {
            Ok(n) => usize::try_from(n).unwrap_or(verified_sources.len()),
            Err(pccryptor_core::CryptoError::Cancelled) => {
                return ExplorerOpOutcome::DiskImport {
                    encrypted_count,
                    shredded_count: 0,
                    skipped_count,
                    err_msg: None,
                    cancelled: true,
                    shred_interrupted: true,
                };
            }
            Err(err) => {
                return ExplorerOpOutcome::DiskImport {
                    encrypted_count,
                    shredded_count: 0,
                    skipped_count,
                    err_msg: Some(format_error(&err, lang)),
                    cancelled: false,
                    shred_interrupted: false,
                };
            }
        }
    } else {
        0usize
    };

    ExplorerOpOutcome::DiskImport {
        encrypted_count,
        shredded_count,
        skipped_count,
        err_msg: None,
        cancelled: false,
        shred_interrupted: false,
    }
}

fn pick_and_create_zip_vault_action(state: &Rc<RefCell<ExplorerState>>) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let (in_archive, lang) = {
        let st = state.borrow();
        (st.model.location_summary().in_archive, st.lang())
    };
    if in_archive {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_pack_disk_only(lang));
        invalidate_explorer(state);
        return;
    }
    let sources = pick_explorer_open_files(state, explorer_ui::exp_pick_pack_files(lang));
    if sources.is_empty() {
        return;
    }
    {
        let mut st = state.borrow_mut();
        if st.is_session_aborted() || st.model.location_summary().in_archive {
            return;
        }
        st.wipe_non_auth_overlays();
        st.text_input = Some(TextInputOverlay::new(
            explorer_ui::exp_pack_title(lang),
            explorer_ui::exp_pack_hint(lang),
            "vault.zip.tfs2",
            TextInputPurpose::CreateZipVault { sources },
        ));
    }
    invalidate_explorer(state);
}

fn confirm_zip_vault_overwrite_and_shred(
    state: &Rc<RefCell<ExplorerState>>,
    dest: &Path,
    safe_name: &str,
    source_count: usize,
    shred_enabled: bool,
) -> Option<bool> {
    let lang = state.borrow().lang();
    let overwrite = if dest.exists() {
        match ask_explorer_confirm_outcome(
            state,
            explorer_ui::exp_title_overwrite_vault(lang),
            &explorer_ui::format_overwrite_named_prompt(safe_name, lang),
            shred_enabled,
        ) {
            ConfirmOutcome::Approved => true,
            ConfirmOutcome::Declined | ConfirmOutcome::SessionAborted => return None,
        }
    } else {
        false
    };
    if shred_enabled {
        let prompt = explorer_ui::format_explorer_shred_confirm(
            source_count,
            explorer_ui::exp_shred_clause_pack(lang),
            lang,
        );
        match ask_explorer_confirm_outcome(
            state,
            explorer_ui::exp_title_shred_confirm(lang),
            &prompt,
            true,
        ) {
            ConfirmOutcome::Approved => {}
            ConfirmOutcome::Declined => {
                state.borrow_mut().model.set_status(
                    BannerTone::Neutral,
                    explorer_ui::exp_pack_shred_cancelled(lang),
                );
                invalidate_explorer(state);
                return None;
            }
            ConfirmOutcome::SessionAborted => return None,
        }
    }
    Some(overwrite)
}

fn resolve_post_modal_zip_vault_pw(
    state: &Rc<RefCell<ExplorerState>>,
    dest: &Path,
    safe_name: &str,
    shred_enabled: bool,
    start_lock_epoch: u64,
) -> Option<LockedBytes> {
    let st = state.borrow();
    let lang = st.lang();
    if st.is_session_aborted()
        || st.lock_epoch != start_lock_epoch
        || (shred_enabled && !st.flags.get(ExplorerFlags::SHRED_ORIGINALS))
        || st.model.location_summary().in_archive
        || st.model.current_disk_dir().join(safe_name) != dest
    {
        return None;
    }
    let Some(pw) = resolve_tfs2_write_password(st.model.keyring(), None) else {
        drop(st);
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_no_session_pw_pack(lang));
        invalidate_explorer(state);
        return None;
    };
    Some(pw)
}

fn create_zip_vault_action(
    state: &Rc<RefCell<ExplorerState>>,
    sources: &[PathBuf],
    raw_name: &str,
) {
    let _ = start_create_zip_vault_action(state, sources, raw_name);
}

fn start_create_zip_vault_action(
    state: &Rc<RefCell<ExplorerState>>,
    sources: &[PathBuf],
    raw_name: &str,
) -> bool {
    if state.borrow().is_busy_for_mutations() {
        return false;
    }
    if !ensure_unlocked_for_action(state) || sources.is_empty() {
        return false;
    }
    let (in_archive, lang) = {
        let st = state.borrow();
        (st.model.location_summary().in_archive, st.lang())
    };
    if in_archive {
        state.borrow_mut().model.set_status(
            BannerTone::Error,
            explorer_ui::exp_pack_disk_only_short(lang),
        );
        invalidate_explorer(state);
        return false;
    }
    let safe_name = match normalize_new_zip_vault_name_for_lang(raw_name, lang) {
        Ok(name) => name,
        Err(err_msg) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, err_msg);
            invalidate_explorer(state);
            return false;
        }
    };
    // Check keyring availability WITHOUT exporting `LockedBytes` `pw` before blocking modals (`KB-09-01`).
    let (dest, has_pw, shred_enabled, start_lock_epoch) = {
        let st = state.borrow();
        if st.is_session_aborted() || st.is_busy_for_mutations() {
            return false;
        }
        (
            st.model.current_disk_dir().join(safe_name.as_str()),
            has_tfs2_write_password(st.model.keyring()),
            st.flags.get(ExplorerFlags::SHRED_ORIGINALS),
            st.lock_epoch,
        )
    };
    if !has_pw {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_no_session_pw_pack(lang));
        invalidate_explorer(state);
        return false;
    }
    let Some(overwrite) = confirm_zip_vault_overwrite_and_shred(
        state,
        &dest,
        safe_name.as_str(),
        sources.len(),
        shred_enabled,
    ) else {
        return false;
    };

    // Resolve `LockedBytes` `pw` STRICTLY AFTER all blocking confirmation modals pass (`KB-09-01`).
    let Some(pw) = resolve_post_modal_zip_vault_pw(
        state,
        &dest,
        safe_name.as_str(),
        shred_enabled,
        start_lock_epoch,
    ) else {
        return false;
    };
    if state.borrow().is_busy_for_mutations() {
        return false;
    }

    stop_background_audit_before_mutation(state);
    let sources_owned = sources.to_vec();
    spawn_explorer_op_worker(
        state,
        start_lock_epoch,
        explorer_ui::exp_busy_pack(lang),
        move |cancel| {
            let mut pw = pw;
            let pack_res = pack_paths_to_zip_tfs2_atomic_with_shred(
                &sources_owned,
                &dest,
                pw.as_bytes(),
                true,
                overwrite,
                shred_enabled,
                Some(cancel),
            );
            pw.zeroize_in_place();
            let cancelled = matches!(
                pack_res,
                Err(pccryptor_core::ArchiveError::Crypto(
                    pccryptor_core::CryptoError::Cancelled
                ))
            );
            let res = pack_res.map_err(|e| format_archive_error(&e, lang).as_str().to_owned());
            ExplorerOpOutcome::CreateZipVault { res, cancelled }
        },
    )
}

/// Produces a generic, non-secret suggested save basename for an archive entry (`KB-07-03`),
/// preserving ONLY a short ASCII alphanumeric extension and NEVER exposing any character from the
/// decrypted inner archive filename stem in unmanaged OS Win32 `EDIT` common dialogs.
fn generic_extract_basename_for_archive_entry(full_path: &str) -> String {
    let raw_base = full_path.rsplit('/').next().unwrap_or("");
    if let Some((_, ext)) = raw_base.rsplit_once('.') {
        if !ext.is_empty() && ext.len() <= 8 && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return format!("extracted_file.{}", ext.to_ascii_lowercase());
        }
    }
    String::from("extracted_file.bin")
}

fn pick_and_extract_selected_action(state: &Rc<RefCell<ExplorerState>>) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let (suggested, lang) = {
        let st = state.borrow();
        let lang = st.lang();
        let Some(row) = st.model.selected_item() else {
            return;
        };
        let suggested_name = match &row.source {
            ExplorerRowSource::ArchiveEntry { full_path, .. } => {
                generic_extract_basename_for_archive_entry(full_path.as_str())
            }
            ExplorerRowSource::DiskFile {
                path,
                container: Some(_),
                ..
            } => original_display_name(path),
            _ => {
                drop(st);
                state.borrow_mut().model.set_status(
                    BannerTone::Warning,
                    explorer_ui::exp_extract_select_prompt(lang),
                );
                invalidate_explorer(state);
                return;
            }
        };
        (st.model.current_disk_dir().join(suggested_name), lang)
    };

    // Require explicit user confirmation STRICTLY BEFORE opening GetSaveFileNameW (`KB-07-03`).
    if ask_explorer_confirm_outcome(
        state,
        explorer_ui::exp_extract_title(lang),
        explorer_ui::exp_extract_confirm_pick(lang),
        false,
    ) != ConfirmOutcome::Approved
    {
        return;
    }

    if let Some(dest) =
        pick_explorer_save_file(state, explorer_ui::exp_pick_extract_save(lang), &suggested)
    {
        let _ = extract_selected_to_path_inner(state, &dest, true);
    }
}

enum ExtractTarget {
    ArchiveEntry { entry_index: usize },
    DiskContainer { path: PathBuf, kind: ContainerKind },
    Unsupported,
}

fn validate_explorer_extract_destination(
    dest: &Path,
    target: &ExtractTarget,
    archive_outer_path: Option<&Path>,
    lang: Lang,
) -> Result<(), String> {
    validate_dest_ancestors_no_symlinks(dest).map_err(|err| format_error(&err, lang))?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if is_reparse_or_symlink(&meta) || meta.is_dir() {
            return Err(String::from(explorer_ui::exp_dest_not_dir_or_link(lang)));
        }
    }
    let src_to_check = match target {
        ExtractTarget::ArchiveEntry { .. } => archive_outer_path,
        ExtractTarget::DiskContainer { path, .. } => Some(path.as_path()),
        ExtractTarget::Unsupported => None,
    };
    if let Some(src_path) = src_to_check {
        if let (Ok(canon_src), Ok(canon_dst)) =
            (fs::canonicalize(src_path), canonicalize_best_effort(dest))
        {
            check_path_overlap(&canon_src, &canon_dst).map_err(|err| format_error(&err, lang))?;
        }
    }
    Ok(())
}

fn capture_extract_target(
    state: &Rc<RefCell<ExplorerState>>,
) -> Option<(ExtractTarget, Option<PathBuf>, u64)> {
    // Extract strictly non-secret index / outer disk path (NEVER hold `ExplorerRow` with decrypted
    // inner archive `display_name`/`full_path` on the stack across `MessageBoxW`!).
    let st = state.borrow();
    if st.is_session_aborted() {
        return None;
    }
    let target = st.model.selected_item().map(|row| match &row.source {
        ExplorerRowSource::ArchiveEntry { entry_index, .. } => ExtractTarget::ArchiveEntry {
            entry_index: *entry_index,
        },
        ExplorerRowSource::DiskFile {
            path,
            container: Some(kind),
            ..
        } => ExtractTarget::DiskContainer {
            path: path.clone(),
            kind: *kind,
        },
        _ => ExtractTarget::Unsupported,
    })?;
    Some((
        target,
        st.model.open_archive_outer_path().map(Path::to_path_buf),
        st.lock_epoch,
    ))
}

fn extract_selected_to_path_inner(
    state: &Rc<RefCell<ExplorerState>>,
    dest: &Path,
    already_confirmed_extract: bool,
) -> bool {
    if state.borrow().is_busy_for_mutations() {
        return false;
    }
    if !ensure_unlocked_for_action(state) {
        return false;
    }
    let Some((target, archive_outer_path, start_lock_epoch)) = capture_extract_target(state) else {
        return false;
    };
    let lang = state.borrow().lang();
    if let Err(msg) =
        validate_explorer_extract_destination(dest, &target, archive_outer_path.as_deref(), lang)
    {
        state.borrow_mut().model.set_status(BannerTone::Error, &msg);
        invalidate_explorer(state);
        return false;
    }

    let overwrite = dest.exists();
    if overwrite || !already_confirmed_extract {
        let confirm_msg = if overwrite {
            explorer_ui::exp_extract_overwrite_msg(lang)
        } else {
            explorer_ui::exp_extract_atomic_msg(lang)
        };
        if ask_explorer_confirm_outcome(
            state,
            explorer_ui::exp_extract_title(lang),
            confirm_msg,
            false,
        ) != ConfirmOutcome::Approved
        {
            return false;
        }
    }

    {
        let st = state.borrow();
        if st.is_session_aborted()
            || st.is_busy_for_mutations()
            || st.lock_epoch != start_lock_epoch
        {
            return false;
        }
    }

    match target {
        ExtractTarget::ArchiveEntry { entry_index } => start_extract_archive_entry_worker(
            state,
            entry_index,
            dest,
            overwrite,
            start_lock_epoch,
        ),
        ExtractTarget::DiskContainer { path, kind } => start_extract_disk_container_worker(
            state,
            path,
            kind,
            dest,
            overwrite,
            start_lock_epoch,
        ),
        ExtractTarget::Unsupported => {
            state.borrow_mut().model.set_status(
                BannerTone::Warning,
                explorer_ui::exp_extract_select_short(lang),
            );
            invalidate_explorer(state);
            false
        }
    }
}

fn start_extract_archive_entry_worker(
    state: &Rc<RefCell<ExplorerState>>,
    entry_index: usize,
    dest: &Path,
    overwrite: bool,
    start_lock_epoch: u64,
) -> bool {
    let (archive_ctx_opt, candidates, lang) = {
        let mut st = state.borrow_mut();
        if st.is_session_aborted()
            || st.is_busy_for_mutations()
            || st.lock_epoch != start_lock_epoch
        {
            return false;
        }
        let lang = st.lang();
        let candidates = st.model.keyring().candidate_passwords(None);
        let ctx = st.model.take_archive_ctx();
        (ctx, candidates, lang)
    };
    let Some(mut archive_ctx) = archive_ctx_opt else {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::err_archive_not_open(lang));
        invalidate_explorer(state);
        return false;
    };
    let dest_owned = dest.to_path_buf();
    let spawned = spawn_explorer_op_worker(
        state,
        start_lock_epoch,
        explorer_ui::exp_busy_extract_arch(lang),
        move |cancel| {
            let mut candidates = candidates;
            let outcome = extract_archive_entry_from_ctx_cancellable_for_lang(
                &mut archive_ctx,
                entry_index,
                &candidates,
                &dest_owned,
                overwrite,
                Some(cancel),
                lang,
            );
            for pw in &mut candidates {
                pw.zeroize_in_place();
            }
            // Only treat as cancelled when atomic extraction did NOT already commit (`BLK10-EXT-12`).
            let cancelled = !matches!(outcome, ArchiveActionOutcome::Ready(_))
                && cancel.load(Ordering::Acquire);
            ExplorerOpOutcome::ExtractArchiveEntry {
                archive_ctx,
                outcome,
                cancelled,
            }
        },
    );
    if !spawned {
        state.borrow_mut().model.refresh();
        sync_explorer_layout(state);
    }
    spawned
}

fn start_extract_disk_container_worker(
    state: &Rc<RefCell<ExplorerState>>,
    src: PathBuf,
    kind: ContainerKind,
    dest: &Path,
    overwrite: bool,
    start_lock_epoch: u64,
) -> bool {
    let lang = state.borrow().lang();
    if matches!(kind, ContainerKind::Tfs1 | ContainerKind::SosTfs1) {
        if path_asserts_authenticated_container(&src) {
            state.borrow_mut().model.set_status(
                BannerTone::Error,
                &format_error(&CryptoError::AuthenticationFailed, lang),
            );
            invalidate_explorer(state);
            return false;
        }
        if !state.borrow().model.allow_legacy_tfs1() && !confirm_explorer_legacy_tfs1(state) {
            invalidate_explorer(state);
            return false;
        }
    }
    let (candidates, pq_vault, allow_legacy_tfs1) = {
        let st = state.borrow();
        if st.is_session_aborted()
            || st.is_busy_for_mutations()
            || st.lock_epoch != start_lock_epoch
        {
            return false;
        }
        (
            st.model.keyring().candidate_passwords(None),
            st.model.keyring().pq_vault(),
            st.model.allow_legacy_tfs1(),
        )
    };
    let dest_owned = dest.to_path_buf();
    spawn_explorer_op_worker(
        state,
        start_lock_epoch,
        explorer_ui::exp_busy_decrypt_disk(lang),
        move |cancel| {
            let mut candidates = candidates;
            let job = DiskExtractJob {
                src: &src,
                kind,
                dest: &dest_owned,
                overwrite,
                allow_legacy_tfs1,
                lang,
            };
            let (res, cancelled) = run_extract_disk_container_cancellable(
                &job,
                &candidates,
                pq_vault.as_deref(),
                cancel,
            );
            for pw in &mut candidates {
                pw.zeroize_in_place();
            }
            drop(pq_vault);
            ExplorerOpOutcome::ExtractDiskContainer { res, cancelled }
        },
    )
}

struct DiskExtractJob<'a> {
    src: &'a Path,
    kind: ContainerKind,
    dest: &'a Path,
    overwrite: bool,
    allow_legacy_tfs1: bool,
    lang: Lang,
}

fn extract_sos_tfs1_container_cancellable(
    job: &DiskExtractJob<'_>,
    candidates: &[LockedBytes],
    cancel: &AtomicBool,
) -> (Result<String, String>, bool) {
    let lang = job.lang;
    if path_asserts_authenticated_container(job.src) {
        return (
            Err(format_error(&CryptoError::AuthenticationFailed, lang)),
            false,
        );
    }
    if !job.allow_legacy_tfs1 {
        return (
            Err(format_error(
                &CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" },
                lang,
            )),
            false,
        );
    }
    let mut last_err = String::from(explorer_ui::exp_no_pw_sos_tfs1(lang));
    let mut ok_msg = None;
    for pw in candidates {
        if cancel.load(Ordering::Acquire) {
            return (Err(format_error(&CryptoError::Cancelled, lang)), true);
        }
        match decrypt_sos_tfs1_to_zip_atomic(
            job.src,
            job.dest,
            pw.as_bytes(),
            job.overwrite,
            Some(cancel),
        ) {
            Ok(written) => {
                ok_msg = Some(explorer_ui::format_disk_decrypted_kind(
                    "sos_tfs1", written, lang,
                ));
                break;
            }
            Err(CryptoError::Cancelled) => {
                return (Err(format_error(&CryptoError::Cancelled, lang)), true);
            }
            Err(e) => last_err = format_error(&e, lang),
        }
    }
    let res = ok_msg.ok_or(last_err);
    let cancelled = res.is_err() && cancel.load(Ordering::Acquire);
    (res, cancelled)
}

fn run_extract_disk_container_cancellable(
    job: &DiskExtractJob<'_>,
    candidates: &[LockedBytes],
    pq_vault: Option<&PqVault>,
    cancel: &AtomicBool,
) -> (Result<String, String>, bool) {
    let lang = job.lang;
    if cancel.load(Ordering::Acquire) {
        return (Err(format_error(&CryptoError::Cancelled, lang)), true);
    }
    let result: Result<String, String> = match job.kind {
        ContainerKind::Tfs2 | ContainerKind::Tfs1 => {
            let mut last_err = String::from(explorer_ui::exp_no_pw_session_decrypt(lang));
            let mut ok_msg = None;
            for pw in candidates {
                if cancel.load(Ordering::Acquire) {
                    return (Err(format_error(&CryptoError::Cancelled, lang)), true);
                }
                match decrypt_file_atomic_with_legacy(
                    job.src,
                    job.dest,
                    pw.as_bytes(),
                    job.overwrite,
                    job.allow_legacy_tfs1,
                    Some(cancel),
                    |_, _| {},
                ) {
                    Ok(summary) => {
                        ok_msg = Some(explorer_ui::format_disk_decrypted_kind(
                            "tfs",
                            summary.original_size,
                            lang,
                        ));
                        break;
                    }
                    Err(CryptoError::Cancelled) => {
                        return (Err(format_error(&CryptoError::Cancelled, lang)), true);
                    }
                    Err(e) => last_err = format_error(&e, lang),
                }
            }
            ok_msg.ok_or(last_err)
        }
        ContainerKind::SosTfs1 => {
            return extract_sos_tfs1_container_cancellable(job, candidates, cancel);
        }
        ContainerKind::Ssp1 => pq_vault.map_or_else(
            || Err(String::from(explorer_ui::exp_unlock_ssbk_short(lang))),
            |vault| {
                let keys = vault.own_keypairs();
                decrypt_ssp1_file_atomic(job.src, job.dest, &keys, job.overwrite, Some(cancel))
                    .map(|meta| {
                        explorer_ui::format_disk_decrypted_kind(
                            "ssp1",
                            meta.declared_file_size,
                            lang,
                        )
                    })
                    .map_err(|e| format_error(&e, lang))
            },
        ),
        ContainerKind::Age => extract_age_container_atomic_cancellable(
            job.src,
            job.dest,
            candidates,
            job.overwrite,
            cancel,
            lang,
        ),
    };
    // Only treat as cancelled when atomic extraction did NOT already commit (`BLK10-EXT-12`).
    let cancelled = result.is_err() && cancel.load(Ordering::Acquire);
    (result, cancelled)
}

fn extract_age_container_atomic_cancellable(
    src: &Path,
    dest: &Path,
    candidates: &[LockedBytes],
    overwrite: bool,
    cancel: &AtomicBool,
    lang: Lang,
) -> Result<String, String> {
    if cancel.load(Ordering::Acquire) {
        return Err(format_error(&CryptoError::Cancelled, lang));
    }
    let mut identities: Vec<AgeX25519Identity> = Vec::new();
    for pw in candidates {
        if let Ok(s) = core::str::from_utf8(pw.as_bytes()) {
            if let Ok(id) = AgeX25519Identity::parse(s.trim()) {
                identities.push(id);
            }
        }
    }
    if !identities.is_empty() {
        let refs: Vec<&AgeX25519Identity> = identities.iter().collect();
        let creds = AgeDecryptCredentials::identities(&refs);
        match decrypt_age_file_atomic(src, dest, &creds, overwrite, Some(cancel)) {
            Ok(written) => {
                return Ok(explorer_ui::format_disk_decrypted_kind(
                    "age", written, lang,
                ));
            }
            Err(CryptoError::Cancelled) => {
                return Err(format_error(&CryptoError::Cancelled, lang));
            }
            Err(_) => {}
        }
    }
    let mut last_err = String::from(explorer_ui::exp_no_key_age(lang));
    for pw in candidates {
        if cancel.load(Ordering::Acquire) {
            return Err(format_error(&CryptoError::Cancelled, lang));
        }
        if pw.is_empty() {
            continue;
        }
        let creds = AgeDecryptCredentials::passphrase(pw.as_bytes());
        match decrypt_age_file_atomic(src, dest, &creds, overwrite, Some(cancel)) {
            Ok(written) => {
                return Ok(explorer_ui::format_disk_decrypted_kind(
                    "age", written, lang,
                ));
            }
            Err(CryptoError::Cancelled) => {
                return Err(format_error(&CryptoError::Cancelled, lang));
            }
            Err(e) => last_err = format_error(&e, lang),
        }
    }
    Err(last_err)
}

fn open_new_folder_prompt_action(state: &Rc<RefCell<ExplorerState>>) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let (in_archive, lang) = {
        let st = state.borrow();
        (st.model.location_summary().in_archive, st.lang())
    };
    if in_archive {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_mkdir_disk_only(lang));
        invalidate_explorer(state);
        return;
    }
    {
        let mut st = state.borrow_mut();
        st.wipe_non_auth_overlays();
        st.text_input = Some(TextInputOverlay::new(
            explorer_ui::exp_mkdir_title(lang),
            explorer_ui::exp_mkdir_hint(lang),
            "",
            TextInputPurpose::CreateFolder,
        ));
    }
    invalidate_explorer(state);
}

fn create_folder_action(state: &Rc<RefCell<ExplorerState>>, raw_name: &str) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let (in_archive, lang) = {
        let st = state.borrow();
        (st.model.location_summary().in_archive, st.lang())
    };
    if in_archive {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_mkdir_disk_only2(lang));
        invalidate_explorer(state);
        return;
    }
    let safe_name = match validate_safe_single_name_for_lang(raw_name, lang) {
        Ok(name) => name,
        Err(err_msg) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, err_msg);
            invalidate_explorer(state);
            return;
        }
    };
    let target = state
        .borrow()
        .model
        .current_disk_dir()
        .join(safe_name.as_str());
    if let Err(err) = validate_dest_ancestors_no_symlinks(&target) {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, &format_error(&err, lang));
        invalidate_explorer(state);
        return;
    }
    if fs::symlink_metadata(&target).is_ok() {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_item_exists(lang));
        invalidate_explorer(state);
        return;
    }
    match fs::create_dir(&target) {
        Ok(()) => {
            state.borrow_mut().model.refresh();
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Success, explorer_ui::exp_folder_created(lang));
            sync_explorer_layout(state);
        }
        Err(e) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, &format_error(&CryptoError::Io(e), lang));
            invalidate_explorer(state);
        }
    }
}

fn open_rename_prompt_action(state: &Rc<RefCell<ExplorerState>>) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let (target_opt, lang) = {
        let st = state.borrow();
        let target = if st.model.location_summary().in_archive {
            None
        } else {
            st.model.selected_item().and_then(|row| match &row.source {
                ExplorerRowSource::DiskDir(p) | ExplorerRowSource::DiskFile { path: p, .. } => {
                    Some((
                        p.clone(),
                        Zeroizing::new(row.display_name.as_str().to_owned()),
                    ))
                }
                _ => None,
            })
        };
        (target, st.lang())
    };
    let Some((source_path, current_name)) = target_opt else {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_rename_disk_only(lang));
        invalidate_explorer(state);
        return;
    };
    {
        let mut st = state.borrow_mut();
        st.wipe_non_auth_overlays();
        st.text_input = Some(TextInputOverlay::new(
            explorer_ui::exp_rename_title(lang),
            explorer_ui::exp_rename_hint(lang),
            current_name.as_str(),
            TextInputPurpose::RenameDiskItem { source_path },
        ));
    }
    invalidate_explorer(state);
}

fn rename_disk_item_action(state: &Rc<RefCell<ExplorerState>>, source_path: &Path, raw_name: &str) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let lang = state.borrow().lang();
    let safe_name = match validate_safe_single_name_for_lang(raw_name, lang) {
        Ok(name) => name,
        Err(err_msg) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, err_msg);
            invalidate_explorer(state);
            return;
        }
    };
    if let Err(err) = validate_path_ancestors_no_symlinks(source_path) {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, &format_error(&err, lang));
        invalidate_explorer(state);
        return;
    }
    let Ok(meta) = fs::symlink_metadata(source_path) else {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_src_not_found(lang));
        invalidate_explorer(state);
        return;
    };
    if is_reparse_or_symlink(&meta) {
        state.borrow_mut().model.set_status(
            BannerTone::Error,
            explorer_ui::exp_rename_symlink_denied(lang),
        );
        invalidate_explorer(state);
        return;
    }
    let Some(parent) = source_path.parent() else {
        return;
    };
    let dest_path = parent.join(safe_name.as_str());
    if dest_path == source_path {
        invalidate_explorer(state);
        return;
    }
    if let Err(err) = validate_dest_ancestors_no_symlinks(&dest_path) {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, &format_error(&err, lang));
        invalidate_explorer(state);
        return;
    }
    if fs::symlink_metadata(&dest_path).is_ok() {
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Error, explorer_ui::exp_item_exists(lang));
        invalidate_explorer(state);
        return;
    }
    stop_background_audit_before_mutation(state);
    close_child_viewer(state);
    // CRT-23: Use Win32 `MoveFileExW(..., 0)` (ZERO `MOVEFILE_REPLACE_EXISTING`) so the kernel
    // atomically refuses to overwrite any racing sibling created after `symlink_metadata`.
    let src_w = path_to_wide_null(source_path);
    let dst_w = path_to_wide_null(&dest_path);
    // SAFETY: `src_w` and `dst_w` are valid NUL-terminated UTF-16 Windows paths.
    let rename_res = if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) } != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    };
    match rename_res {
        Ok(()) => {
            state.borrow_mut().model.refresh();
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Success, explorer_ui::exp_renamed_ok(lang));
            sync_explorer_layout(state);
        }
        Err(e) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, &format_error(&CryptoError::Io(e), lang));
            invalidate_explorer(state);
        }
    }
}

fn open_delete_confirm_action(state: &Rc<RefCell<ExplorerState>>) {
    if state.borrow().is_busy_for_mutations() {
        return;
    }
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let (target_res, lang): (Result<DeleteTarget, &'static str>, Lang) = {
        let st = state.borrow();
        let lang = st.lang();
        let Some(row) = st.model.selected_item() else {
            return;
        };
        let label = Zeroizing::new(row.display_name.as_str().to_owned());
        let res = match &row.source {
            ExplorerRowSource::DiskFile { path, .. } => {
                if fs::symlink_metadata(path).is_ok_and(|m| is_reparse_or_symlink(&m)) {
                    Err(explorer_ui::exp_del_symlink_denied(lang))
                } else {
                    Ok(DeleteTarget::DiskFile {
                        path: path.clone(),
                        display_label: label,
                    })
                }
            }
            ExplorerRowSource::DiskDir(path) => {
                if fs::symlink_metadata(path).is_ok_and(|m| is_reparse_or_symlink(&m)) {
                    Err(explorer_ui::exp_del_symlink_denied(lang))
                } else {
                    Ok(DeleteTarget::DiskEmptyDir {
                        path: path.clone(),
                        display_label: label,
                    })
                }
            }
            ExplorerRowSource::ArchiveEntry { full_path, .. } => {
                if st.is_editable_tfs2_zip() {
                    Ok(DeleteTarget::ArchiveEntry {
                        entry_path: Zeroizing::new(full_path.as_str().to_owned()),
                        is_dir: false,
                    })
                } else {
                    Err(explorer_ui::exp_del_arch_root_only(lang))
                }
            }
            ExplorerRowSource::ArchiveDir { full_path } => {
                if st.is_editable_tfs2_zip() {
                    let trimmed = full_path.trim_end_matches('/');
                    let mut p =
                        Zeroizing::new(String::with_capacity(trimmed.len().saturating_add(1)));
                    p.push_str(trimmed);
                    p.push('/');
                    Ok(DeleteTarget::ArchiveEntry {
                        entry_path: p,
                        is_dir: true,
                    })
                } else {
                    Err(explorer_ui::exp_del_arch_root_only(lang))
                }
            }
        };
        (res, lang)
    };
    match target_res {
        Ok(target) => {
            let mut st = state.borrow_mut();
            st.wipe_non_auth_overlays();
            st.delete_confirm = Some(DeleteConfirmOverlay::new_for_lang(target, lang));
        }
        Err(err_msg) => {
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, err_msg);
        }
    }
    invalidate_explorer(state);
}

fn apply_delete_confirm_command(
    state: &Rc<RefCell<ExplorerState>>,
    cmd: DeleteConfirmCommand,
) -> bool {
    match cmd {
        DeleteConfirmCommand::None => false,
        DeleteConfirmCommand::Redraw => {
            invalidate_explorer(state);
            false
        }
        DeleteConfirmCommand::Cancel => {
            if let Some(mut dc) = state.borrow_mut().delete_confirm.take() {
                dc.wipe();
            }
            invalidate_explorer(state);
            false
        }
        DeleteConfirmCommand::Confirm => {
            let sub = state.borrow_mut().delete_confirm.take().map(|mut dc| {
                let s = dc.submission();
                dc.wipe();
                s
            });
            sub.is_some_and(|(target, zero_overwrite)| {
                execute_delete_target(state, target, zero_overwrite)
            })
        }
    }
}

fn execute_delete_target(
    state: &Rc<RefCell<ExplorerState>>,
    target: DeleteTarget,
    zero_overwrite: bool,
) -> bool {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy_for_mutations() || st.is_session_aborted() {
            return false;
        }
        (st.lock_epoch, st.lang())
    };
    stop_background_audit_before_mutation(state);
    close_child_viewer(state);
    match target {
        DeleteTarget::DiskFile { path, .. } => {
            if zero_overwrite {
                return start_shred_disk_file_worker(state, path, start_lock_epoch);
            }
            match delete_file_optional_zero_overwrite(&path, false) {
                Ok(()) => {
                    state.borrow_mut().model.refresh();
                    state
                        .borrow_mut()
                        .model
                        .set_status(BannerTone::Success, explorer_ui::exp_file_deleted(lang));
                    sync_explorer_layout(state);
                }
                Err(e) => {
                    state
                        .borrow_mut()
                        .model
                        .set_status(BannerTone::Error, &format_error(&e, lang));
                    invalidate_explorer(state);
                }
            }
            false
        }
        DeleteTarget::DiskEmptyDir { path, .. } => {
            if let Err(err) = validate_path_ancestors_no_symlinks(&path) {
                state
                    .borrow_mut()
                    .model
                    .set_status(BannerTone::Error, &format_error(&err, lang));
                invalidate_explorer(state);
                return false;
            }
            let is_sym = fs::symlink_metadata(&path).is_ok_and(|m| is_reparse_or_symlink(&m));
            if is_sym {
                state
                    .borrow_mut()
                    .model
                    .set_status(BannerTone::Error, explorer_ui::exp_del_symlink_denied(lang));
                invalidate_explorer(state);
                return false;
            }
            if fs::remove_dir(&path).is_ok() {
                state.borrow_mut().model.refresh();
                state.borrow_mut().model.set_status(
                    BannerTone::Success,
                    explorer_ui::exp_empty_dir_deleted(lang),
                );
                sync_explorer_layout(state);
            } else {
                state
                    .borrow_mut()
                    .model
                    .set_status(BannerTone::Error, explorer_ui::exp_del_dir_failed(lang));
                invalidate_explorer(state);
            }
            false
        }
        DeleteTarget::ArchiveEntry { entry_path, .. } => {
            start_delete_archive_entry_worker(state, entry_path, start_lock_epoch)
        }
    }
}

fn start_shred_disk_file_worker(
    state: &Rc<RefCell<ExplorerState>>,
    path: PathBuf,
    start_lock_epoch: u64,
) -> bool {
    let lang = state.borrow().lang();
    spawn_explorer_op_worker(
        state,
        start_lock_epoch,
        explorer_ui::exp_busy_shred(lang),
        move |cancel| {
            let res = shred_file_best_effort_cancellable(&path, Some(cancel));
            let cancelled = matches!(res, Err(CryptoError::Cancelled));
            ExplorerOpOutcome::ShredDiskFile {
                res: res.map_err(|e| format_error(&e, lang)),
                cancelled,
            }
        },
    )
}

fn start_delete_archive_entry_worker(
    state: &Rc<RefCell<ExplorerState>>,
    entry_path: Zeroizing<String>,
    start_lock_epoch: u64,
) -> bool {
    let (outer_path, virtual_dir, pw, lang) = {
        let st = state.borrow();
        let lang = st.lang();
        if st.is_session_aborted()
            || st.is_busy_for_mutations()
            || st.lock_epoch != start_lock_epoch
        {
            return false;
        }
        if !st.is_editable_tfs2_zip() {
            drop(st);
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, explorer_ui::exp_del_arch_root_only(lang));
            invalidate_explorer(state);
            return false;
        }
        let Some(ctx) = st.model.archive_context() else {
            drop(st);
            state
                .borrow_mut()
                .model
                .set_status(BannerTone::Error, explorer_ui::err_archive_not_open(lang));
            invalidate_explorer(state);
            return false;
        };
        let outer = ctx.outer_path.clone();
        let vdir = ctx
            .stack
            .current()
            .map_or_else(|| Zeroizing::new(String::new()), |f| f.current_dir.clone());
        let Some(pw) = resolve_tfs2_write_password(st.model.keyring(), Some(&outer)) else {
            drop(st);
            state.borrow_mut().model.set_status(
                BannerTone::Error,
                explorer_ui::exp_no_tfs2_pw_in_keyring(lang),
            );
            invalidate_explorer(state);
            return false;
        };
        (outer, vdir, pw, lang)
    };

    stop_background_audit_before_mutation(state);
    // CRITICAL Windows invariant: release open OS file handle BEFORE atomic `MoveFileExW` replace!
    state.borrow_mut().model.close_archive_wipe_ram();
    let mutation = ZipVaultMutation::DeleteEntry { path: entry_path };

    spawn_explorer_op_worker(
        state,
        start_lock_epoch,
        explorer_ui::exp_busy_del_zip(lang),
        move |cancel| {
            let mut pw = pw;
            let mutations = [mutation];
            let update_res = update_tfs2_zip_atomic_with_shred(
                &outer_path,
                pw.as_bytes(),
                &mutations,
                DEFAULT_MAX_ATOMIC_ZIP_REWRITE_BYTES,
                false,
                Some(cancel),
            );
            pw.zeroize_in_place();
            let cancelled = matches!(
                update_res,
                Err(ArchiveError::Crypto(CryptoError::Cancelled))
            );
            ExplorerOpOutcome::DeleteArchiveEntry {
                outer_path,
                virtual_dir,
                res: update_res.map_err(|e| format_archive_error(&e, lang).as_str().to_owned()),
                cancelled,
            }
        },
    )
}

fn submit_active_text_input(state: &Rc<RefCell<ExplorerState>>) {
    let sub = state.borrow_mut().text_input.take().map(|mut ti| {
        let s = ti.take_submission();
        ti.wipe();
        s
    });
    let Some((text, purpose)) = sub else {
        return;
    };
    match purpose {
        TextInputPurpose::NewRamTxt => execute_new_ram_txt_action(state, text.as_str()),
        TextInputPurpose::CreateFolder => create_folder_action(state, text.as_str()),
        TextInputPurpose::RenameDiskItem { source_path } => {
            rename_disk_item_action(state, &source_path, text.as_str());
        }
        TextInputPurpose::CreateZipVault { sources } => {
            create_zip_vault_action(state, &sources, text.as_str());
        }
    }
}

fn toggle_background_audit_action(state: &Rc<RefCell<ExplorerState>>) {
    if !ensure_unlocked_for_action(state) {
        return;
    }
    let existing = state.borrow_mut().audit_handle.take();
    if let Some(mut running) = existing {
        running.cancel_and_join();
        let lang = state.borrow().lang();
        state
            .borrow_mut()
            .model
            .set_status(BannerTone::Neutral, explorer_ui::exp_audit_cancelled(lang));
        invalidate_explorer(state);
        return;
    }

    let (target, passwords, pq_vault, lang) = {
        let st = state.borrow();
        let target = st.model.archive_context().map_or_else(
            || st.model.current_disk_dir().to_path_buf(),
            |ctx| ctx.outer_path.clone(),
        );
        (
            target,
            st.model.keyring().candidate_passwords(None),
            st.model.keyring().pq_vault(),
            st.lang(),
        )
    };
    let handle = BackgroundAuditHandle::start_for_lang(target, passwords, pq_vault, lang);
    {
        let mut st = state.borrow_mut();
        st.audit_handle = Some(handle);
        st.last_audit = None;
        st.model
            .set_status(BannerTone::Accent, explorer_ui::exp_audit_running(lang));
    }
    invalidate_explorer(state);
}

fn poll_background_audit_once(state: &Rc<RefCell<ExplorerState>>) -> bool {
    let outcome = state
        .borrow_mut()
        .audit_handle
        .as_mut()
        .and_then(BackgroundAuditHandle::poll);
    let Some(res) = outcome else {
        return false;
    };
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.audit_handle = None;
        match res {
            Ok(summary) => {
                st.last_audit = Some(summary);
                let tone = if summary.has_failures() {
                    BannerTone::Error
                } else if summary.unauthenticated_count > 0 || summary.needs_key_count > 0 {
                    BannerTone::Warning
                } else {
                    BannerTone::Success
                };
                let summary_txt = explorer_ui::format_audit_summary(&summary, lang);
                st.model.set_status(tone, &summary_txt);
            }
            Err(err_msg) => {
                st.model.set_status(BannerTone::Error, &err_msg);
            }
        }
    }
    invalidate_explorer(state);
    true
}

fn is_key_down(vk: u16) -> bool {
    // SAFETY: Queries virtual key state on owning UI thread.
    let s = unsafe { GetKeyState(i32::from(vk)) };
    (s.cast_unsigned() & 0x8000) != 0
}

fn handle_prompt_keydown(state: &Rc<RefCell<ExplorerState>>, vk: u16, ctrl: bool) {
    match vk {
        v if v == VK_ESCAPE => {
            {
                let mut st = state.borrow_mut();
                if let Some(mut ov) = st.password_prompt.take() {
                    ov.wipe();
                }
            }
            invalidate_explorer(state);
        }
        v if v == VK_RETURN => submit_active_password_prompt(state),
        v if v == VK_BACK => {
            if let Some(ref mut ov) = state.borrow_mut().password_prompt {
                let _ = ov.buffer.backspace();
            }
            invalidate_explorer(state);
        }
        v if v == VK_SPACE && ctrl => {
            if let Some(ref mut ov) = state.borrow_mut().password_prompt {
                ov.remember_in_keyring = !ov.remember_in_keyring;
            }
            invalidate_explorer(state);
        }
        _ => {}
    }
}

fn handle_list_navigation_keydown(state: &Rc<RefCell<ExplorerState>>, vk: u16) -> bool {
    if vk == VK_RETURN {
        {
            let mut st = state.borrow_mut();
            st.fluent_ui.close_popups();
            st.fluent_ui.hover = ExplorerHover::None;
        }
        activate_selected_row(state);
        return true;
    }
    let moved = {
        let mut st = state.borrow_mut();
        let vis = st.visible_list_rows();
        let step = isize::try_from(vis).unwrap_or(10);
        match vk {
            v if v == VK_UP => st.model.move_selection(-1, vis),
            v if v == VK_DOWN => st.model.move_selection(1, vis),
            v if v == VK_PRIOR => st.model.move_selection(-step, vis),
            v if v == VK_NEXT => st.model.move_selection(step, vis),
            v if v == VK_HOME => st.model.select_row(0, vis),
            v if v == VK_END => {
                let last = st.model.rows().len().saturating_sub(1);
                st.model.select_row(last, vis);
            }
            _ => return false,
        }
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ExplorerHover::None;
        st.touch_activity();
        true
    };
    if moved {
        invalidate_explorer(state);
    }
    moved
}

fn try_handle_modal_overlay_keydown(
    state: &Rc<RefCell<ExplorerState>>,
    vk: u16,
    ctrl: bool,
) -> bool {
    if state.borrow().password_prompt.is_some() {
        handle_prompt_keydown(state, vk, ctrl);
        return true;
    }
    if state.borrow().password_gen.is_some() {
        let cmd = state
            .borrow_mut()
            .password_gen
            .as_mut()
            .map_or(PasswordGenCommand::None, |pg| pg.handle_keydown(vk));
        apply_explorer_password_gen_command(state, cmd);
        return true;
    }
    if state.borrow().text_input.is_some() {
        let cmd = state
            .borrow_mut()
            .text_input
            .as_mut()
            .map_or(TextInputCommand::None, |ti| ti.handle_keydown(vk));
        match cmd {
            TextInputCommand::None => {}
            TextInputCommand::Redraw => invalidate_explorer(state),
            TextInputCommand::Cancel => {
                if let Some(mut ti) = state.borrow_mut().text_input.take() {
                    ti.wipe();
                }
                invalidate_explorer(state);
            }
            TextInputCommand::Submit => submit_active_text_input(state),
        }
        return true;
    }
    if state.borrow().delete_confirm.is_some() {
        let cmd = state
            .borrow_mut()
            .delete_confirm
            .as_mut()
            .map_or(DeleteConfirmCommand::None, |dc| dc.handle_keydown(vk));
        let _ = apply_delete_confirm_command(state, cmd);
        return true;
    }
    false
}

fn handle_curtain_or_locked_keydown(
    state: &Rc<RefCell<ExplorerState>>,
    vk: u16,
    ctrl: bool,
) -> bool {
    let (curtain_active, locked, prompt_open) = {
        let st = state.borrow();
        (
            st.flags.get(ExplorerFlags::CURTAIN_ACTIVE),
            st.model.keyring().is_locked(),
            st.password_prompt.is_some(),
        )
    };
    // Privacy Curtain strictly supersedes all modal overlays, popovers, and shortcuts (`KB-10-01`).
    if curtain_active {
        if vk == VK_ESCAPE {
            state.borrow_mut().fluent_ui.close_popups();
            request_explorer_close(state);
        } else if vk == VK_RETURN || vk == VK_SPACE {
            let mut st = state.borrow_mut();
            st.fluent_ui.close_popups();
            st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, false);
            st.flags
                .set(ExplorerFlags::CURTAIN_MANUAL_OR_EXTERNAL, false);
            st.flags
                .set(ExplorerFlags::SUPPRESS_NEXT_SPACE_CHAR, vk == VK_SPACE);
            drop(st);
            invalidate_explorer(state);
        }
        return true;
    }
    // Locked session allows ONLY unlock password prompt, Enter to open unlock prompt, or Esc close (`KB-10-01`).
    if locked {
        if prompt_open {
            handle_prompt_keydown(state, vk, ctrl);
        } else if vk == VK_ESCAPE {
            request_explorer_close(state);
        } else if vk == VK_RETURN {
            open_password_prompt(
                state,
                explorer_ui::exp_prompt_unlock_master,
                PendingAuthAction::UnlockSession,
            );
        }
        return true;
    }
    false
}

fn handle_explorer_syskeydown(state: &Rc<RefCell<ExplorerState>>, vk: u16, alt: bool) -> bool {
    if alt && vk == VK_LEFT {
        let can_back = {
            let st = state.borrow();
            !st.flags.get(ExplorerFlags::CLOSED)
                && !st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
                && !st.is_native_modal_active()
                && !st.is_op_worker_active()
                && !st.flags.get(ExplorerFlags::CURTAIN_ACTIVE)
                && !st.model.keyring().is_locked()
                && !st.has_modal_overlay()
        };
        if can_back {
            handle_explorer_command(state, explorer_cmd::BTN_BACK);
            return true;
        }
    }
    false
}

fn handle_explorer_escape_key(state: &Rc<RefCell<ExplorerState>>) {
    let dismissed_popup = {
        let mut st = state.borrow_mut();
        if st.fluent_ui.context_menu.take().is_some() {
            true
        } else if !matches!(st.fluent_ui.popover, ExplorerPopover::None) {
            st.fluent_ui.popover = ExplorerPopover::None;
            true
        } else {
            false
        }
    };
    if dismissed_popup {
        invalidate_explorer(state);
        return;
    }
    if state.borrow().flags.get(ExplorerFlags::SEARCH_OPEN) {
        {
            let mut st = state.borrow_mut();
            st.flags.set(ExplorerFlags::SEARCH_OPEN, false);
            st.flags.set(ExplorerFlags::FILTER_STRIP_OPEN, false);
            st.model.clear_search();
        }
        sync_explorer_layout(state);
        return;
    }
    request_explorer_close(state);
}

fn handle_explorer_keydown(state: &Rc<RefCell<ExplorerState>>, vk: u16, is_syskey: bool) -> bool {
    let alt = is_key_down(VK_MENU);
    // Forward all unhandled `WM_SYSKEYDOWN` (such as `Alt+F4` and `Alt+Space`) to `DefWindowProcW`
    // so standard Windows window-close & system-menu shortcuts keep working (`BLK10-EXT-19`).
    if is_syskey {
        return handle_explorer_syskeydown(state, vk, alt);
    }

    let op_busy = {
        let st = state.borrow();
        if st.flags.get(ExplorerFlags::CLOSED)
            || st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
            || st.is_native_modal_active()
        {
            return true;
        }
        st.is_op_worker_active()
    };
    if op_busy {
        if vk == VK_ESCAPE {
            cancel_explorer_op_worker(state);
        }
        return true;
    }
    let ctrl = is_key_down(VK_CONTROL);

    if handle_curtain_or_locked_keydown(state, vk, ctrl)
        || try_handle_modal_overlay_keydown(state, vk, ctrl)
    {
        return true;
    }

    if vk == VK_ESCAPE {
        handle_explorer_escape_key(state);
        return true;
    }

    if ctrl && vk == 0x46 {
        handle_explorer_command(state, explorer_cmd::BTN_FIND);
        return true;
    }
    if ctrl && vk == 0x4E {
        handle_explorer_command(state, explorer_cmd::BTN_NEW_TXT);
        return true;
    }
    if ctrl && vk == 0x47 {
        handle_explorer_command(state, explorer_cmd::BTN_PASSGEN);
        return true;
    }
    if alt && vk == VK_LEFT {
        handle_explorer_command(state, explorer_cmd::BTN_BACK);
        return true;
    }
    if vk == VK_F2 {
        handle_explorer_command(state, explorer_cmd::BTN_RENAME);
        return true;
    }
    if vk == VK_DELETE && !state.borrow().flags.get(ExplorerFlags::SEARCH_OPEN) {
        handle_explorer_command(state, explorer_cmd::BTN_DELETE);
        return true;
    }

    let search_open = state.borrow().flags.get(ExplorerFlags::SEARCH_OPEN);
    if vk == VK_BACK {
        if search_open && !state.borrow().model.search_query().is_empty() {
            {
                let mut st = state.borrow_mut();
                st.fluent_ui.close_popups();
                st.model.pop_search_char();
            }
            invalidate_explorer(state);
        } else {
            handle_explorer_command(state, explorer_cmd::BTN_UP);
        }
        return true;
    }

    handle_list_navigation_keydown(state, vk)
}

fn handle_explorer_char(state: &Rc<RefCell<ExplorerState>>, ch_u16: u16) {
    if ch_u16 < 0x20 {
        return;
    }
    let Some(ch) = char::from_u32(u32::from(ch_u16)) else {
        return;
    };
    let mut changed = false;
    {
        let mut st = state.borrow_mut();
        if st.flags.get(ExplorerFlags::SUPPRESS_NEXT_SPACE_CHAR) {
            st.flags.set(ExplorerFlags::SUPPRESS_NEXT_SPACE_CHAR, false);
            if ch_u16 == 0x20 {
                return;
            }
        }
        if st.flags.get(ExplorerFlags::CURTAIN_ACTIVE) || st.is_busy_for_mutations() {
            return;
        }
        st.touch_activity();
        if st.model.keyring().is_locked() {
            if let Some(ref mut ov) = st.password_prompt {
                changed = ov.buffer.insert_char(ch);
            }
        } else if let Some(ref mut ov) = st.password_prompt {
            changed = ov.buffer.insert_char(ch);
        } else if let Some(ref mut ti) = st.text_input {
            changed = ti.push_char(ch);
        } else if !st.has_modal_overlay() && st.flags.get(ExplorerFlags::SEARCH_OPEN) {
            st.fluent_ui.close_popups();
            st.model.push_search_char(ch);
            changed = true;
        }
    }
    if changed {
        invalidate_explorer(state);
    }
}

fn build_explorer_paint_flags(
    st: &ExplorerState,
    banner_vis: bool,
    banner_dismissible: bool,
) -> ExplorerPaintFlags {
    let (_, sort_desc) = st.model.sort_state();
    let mut bits = 0u32;
    if sort_desc {
        bits |= ExplorerPaintFlags::SORT_DESC;
    }
    if st.flags.get(ExplorerFlags::SEARCH_OPEN) {
        bits |= ExplorerPaintFlags::SEARCH_ACTIVE;
    }
    if st.model.search_recursive() {
        bits |= ExplorerPaintFlags::SEARCH_RECURSIVE;
    }
    if st.model.can_go_back() {
        bits |= ExplorerPaintFlags::CAN_BACK;
    }
    if st.model.can_go_up() {
        bits |= ExplorerPaintFlags::CAN_UP;
    }
    if st.flags.get(ExplorerFlags::TREE_VISIBLE) {
        bits |= ExplorerPaintFlags::TREE_VISIBLE;
    }
    if st.flags.get(ExplorerFlags::CAPTURE_PROTECTED) {
        bits |= ExplorerPaintFlags::CAPTURE_PROTECTED;
    }
    if st.flags.get(ExplorerFlags::CURTAIN_ENABLED) {
        bits |= ExplorerPaintFlags::CURTAIN_ENABLED;
    }
    if st.flags.get(ExplorerFlags::CURTAIN_ACTIVE) {
        bits |= ExplorerPaintFlags::CURTAIN_ACTIVE;
    }
    if st.model.keyring().is_locked() {
        bits |= ExplorerPaintFlags::LOCKED;
    }
    if st.is_op_worker_active() {
        bits |= ExplorerPaintFlags::BUSY;
    }
    if st.flags.get(ExplorerFlags::SHRED_ORIGINALS) {
        bits |= ExplorerPaintFlags::SHRED_ORIGINALS;
    }
    if st
        .audit_handle
        .as_ref()
        .is_some_and(BackgroundAuditHandle::is_running)
    {
        bits |= ExplorerPaintFlags::AUDIT_RUNNING;
    }
    if banner_vis {
        bits |= ExplorerPaintFlags::BANNER_VISIBLE;
    }
    if banner_dismissible {
        bits |= ExplorerPaintFlags::BANNER_DISMISSIBLE;
    }
    if st.can_extract_selected() {
        bits |= ExplorerPaintFlags::CAN_EXTRACT;
    }
    if st.can_rename_selected() {
        bits |= ExplorerPaintFlags::CAN_RENAME;
    }
    if st.can_delete_selected() {
        bits |= ExplorerPaintFlags::CAN_DELETE;
    }
    if !st.model.search_query().is_empty() || st.model.type_filter() != FileTypeFilter::All {
        bits |= ExplorerPaintFlags::HAS_ACTIVE_FILTER_OR_SEARCH;
    }
    ExplorerPaintFlags::new(bits)
}

fn with_explorer_paint_data<R>(
    st: &ExplorerState,
    f: impl FnOnce(&ExplorerPaintData<'_>) -> R,
) -> R {
    let now = Instant::now();
    let crumb_labels: Vec<(&str, bool)> = st
        .model
        .breadcrumbs()
        .iter()
        .map(|seg| {
            (
                seg.label.as_str(),
                matches!(seg.target, BreadcrumbTarget::ArchiveFrame { .. }),
            )
        })
        .collect();
    let banner = st.visual_banner_state();
    let (banner_vis, banner_dismissible, banner_tone, banner_text) = match banner {
        Some((tone, txt, dism)) => (true, dism, tone, txt),
        None => (
            false,
            false,
            BannerTone::Neutral,
            Zeroizing::new(String::new()),
        ),
    };
    let (sort_col, _) = st.model.sort_state();
    let flags = build_explorer_paint_flags(st, banner_vis, banner_dismissible);
    let data = ExplorerPaintData {
        theme: &st.theme,
        rects: &st.rects,
        ui: &st.fluent_ui,
        breadcrumbs: &st.breadcrumb_layout,
        breadcrumb_labels: &crumb_labels,
        tree_nodes: st.model.tree_nodes(),
        tree_scroll: st.model.tree_scroll_row(),
        rows: st.model.rows(),
        list_scroll: st.model.scroll_row(),
        selected_row: st.model.selected_row(),
        sort_col,
        search_query: st.model.search_query(),
        active_filter: st.model.type_filter(),
        auto_lock: st.auto_lock,
        auto_lock_rem_secs: st.inactivity_remaining_secs(now),
        clip_rem_secs: st.clipboard_receipt.as_ref().map(|r| r.remaining_secs(now)),
        banner_tone,
        banner_text: banner_text.as_str(),
        location: st.model.location_summary(),
        keyring_count: usize::from(st.model.keyring().has_master_password())
            + st.model.keyring().secondary_count(),
        flags,
    };
    f(&data)
}

fn handle_explorer_mousemove(state: &Rc<RefCell<ExplorerState>>, hwnd: HWND, x: i32, y: i32) {
    arm_mouse_leave_tracking(hwnd);
    let changed = {
        let mut st = state.borrow_mut();
        if st.has_modal_overlay() || st.is_native_modal_active() {
            false
        } else {
            let next_hover =
                with_explorer_paint_data(&st, |data| hit_test_explorer_hover(data, x, y));
            if next_hover == st.fluent_ui.hover {
                false
            } else {
                st.fluent_ui.hover = next_hover;
                true
            }
        }
    };
    if changed {
        invalidate_explorer(state);
    }
}

fn handle_explorer_mouseleave(state: &Rc<RefCell<ExplorerState>>) {
    let changed = {
        let mut st = state.borrow_mut();
        if st.fluent_ui.hover == ExplorerHover::None {
            false
        } else {
            st.fluent_ui.hover = ExplorerHover::None;
            true
        }
    };
    if changed {
        invalidate_explorer(state);
    }
}

fn handle_explorer_rbuttonup(state: &Rc<RefCell<ExplorerState>>, x: i32, y: i32) {
    let changed = {
        let mut st = state.borrow_mut();
        if st.is_busy_for_mutations()
            || st.has_modal_overlay()
            || st.flags.get(ExplorerFlags::CURTAIN_ACTIVE)
            || st.model.keyring().is_locked()
        {
            false
        } else {
            st.touch_activity();
            st.fluent_ui.popover = ExplorerPopover::None;
            let list_body = st.rects.list_body;
            let row_h = scale_px(EXPLORER_LIST_ROW_H, st.theme.dpi).max(1);
            if pt_in_rect(list_body, x, y) {
                let rel = usize::try_from((y - list_body.top).max(0) / row_h).unwrap_or(0);
                let idx = st.model.scroll_row().saturating_add(rel);
                if idx < st.model.rows().len() {
                    let vis = st.visible_list_rows();
                    st.model.select_row(idx, vis);
                    st.fluent_ui.context_menu = Some(ExplorerContextMenu {
                        anchor_x: x,
                        anchor_y: y,
                        row_idx: idx,
                    });
                    true
                } else {
                    st.fluent_ui.context_menu.take().is_some()
                }
            } else {
                st.fluent_ui.context_menu.take().is_some()
            }
        }
    };
    if changed {
        invalidate_explorer(state);
    }
}

fn handle_explorer_click(state: &Rc<RefCell<ExplorerState>>, x: i32, y: i32, double_click: bool) {
    let (op_busy, curtain_active, locked, prompt_open, has_other_overlay, hwnd, dpi, close_hit) = {
        let mut st = state.borrow_mut();
        if st.flags.get(ExplorerFlags::CLOSED)
            || st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
            || st.is_native_modal_active()
        {
            return;
        }
        st.touch_activity();
        (
            st.is_op_worker_active(),
            st.flags.get(ExplorerFlags::CURTAIN_ACTIVE),
            st.model.keyring().is_locked(),
            st.password_prompt.is_some(),
            st.password_gen.is_some() || st.text_input.is_some() || st.delete_confirm.is_some(),
            st.hwnd,
            st.theme.dpi,
            pt_in_rect(st.rects.btn_close, x, y),
        )
    };

    // Background worker BUSY: allow ONLY `btn_close` cancel, blocking all mutations (`KB-10-02`).
    if op_busy {
        if close_hit {
            state.borrow_mut().fluent_ui.close_popups();
            handle_explorer_command(state, explorer_cmd::BTN_PANIC_CLOSE);
        } else {
            let had_popup = {
                let mut st = state.borrow_mut();
                let had = st.fluent_ui.has_popup();
                st.fluent_ui.close_popups();
                had
            };
            if had_popup {
                invalidate_explorer(state);
            }
        }
        return;
    }

    // Privacy Curtain strictly supersedes ALL modal overlays & popovers (`KB-10-01`).
    // Mouse dismissal is gated strictly on the centered CTA button (`EXT-FINAL-12`).
    if curtain_active {
        let cta_hit = {
            let mut st = state.borrow_mut();
            st.fluent_ui.close_popups();
            let cta = compute_overlay_cta_rect(st.rects.client, st.theme.dpi, true);
            pt_in_rect(cta, x, y)
        };
        if close_hit {
            handle_explorer_command(state, explorer_cmd::BTN_PANIC_CLOSE);
        } else if cta_hit {
            let mut st = state.borrow_mut();
            st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, false);
            st.flags
                .set(ExplorerFlags::CURTAIN_MANUAL_OR_EXTERNAL, false);
            drop(st);
            invalidate_explorer(state);
        }
        return;
    }

    // Locked session allows ONLY `PasswordPromptOverlay`, `btn_close`, or opening unlock (`KB-10-01`).
    if locked {
        if prompt_open {
            handle_password_prompt_click(state, hwnd, dpi, x, y);
            return;
        }
        state.borrow_mut().fluent_ui.close_popups();
        if close_hit {
            handle_explorer_command(state, explorer_cmd::BTN_PANIC_CLOSE);
        } else {
            apply_explorer_ui_action(state, ExplorerUiAction::PromptUnlock);
        }
        return;
    }

    if prompt_open {
        handle_password_prompt_click(state, hwnd, dpi, x, y);
        return;
    }
    if has_other_overlay {
        handle_overlay_click(state, hwnd, dpi, x, y);
        return;
    }

    let action = {
        let mut st = state.borrow_mut();
        let mut ui_next = ExplorerFluentUi {
            popover: st.fluent_ui.popover,
            context_menu: st.fluent_ui.context_menu,
            hover: st.fluent_ui.hover,
            dismissed_info_banner: Zeroizing::new(String::new()),
        };
        let act = with_explorer_paint_data(&st, |data| {
            dispatch_explorer_pointer_click(data, &mut ui_next, x, y, double_click)
        });
        st.fluent_ui.popover = ui_next.popover;
        st.fluent_ui.context_menu = ui_next.context_menu;
        act
    };

    apply_explorer_ui_action(state, action);
}

fn handle_password_prompt_click(
    state: &Rc<RefCell<ExplorerState>>,
    hwnd: HWND,
    dpi: u32,
    x: i32,
    y: i32,
) {
    let mut client = rect_xywh(0, 0, EXPLORER_DEF_W, EXPLORER_DEF_H);
    if !hwnd.is_null() {
        // SAFETY: Queries live client rect for exact PasswordPromptOverlay hit-testing.
        unsafe {
            let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
        }
    }
    let hit = {
        let mut st = state.borrow_mut();
        st.password_prompt.as_mut().map_or(0u8, |ov| {
            let layout = compute_password_prompt_layout(client, dpi, ov.reason_ru);
            if pt_in_rect(layout.remember, x, y) {
                ov.remember_in_keyring = !ov.remember_in_keyring;
                1
            } else if pt_in_rect(layout.btn_cancel, x, y) {
                2
            } else if pt_in_rect(layout.btn_ok, x, y) {
                3
            } else {
                0
            }
        })
    };
    match hit {
        1 => invalidate_explorer(state),
        2 => {
            if let Some(mut ov) = state.borrow_mut().password_prompt.take() {
                ov.wipe();
            }
            invalidate_explorer(state);
        }
        3 => submit_active_password_prompt(state),
        _ => {}
    }
}

fn apply_explorer_navigation_action(state: &Rc<RefCell<ExplorerState>>, action: ExplorerUiAction) {
    {
        let st = state.borrow();
        if st.is_busy_for_mutations()
            || st.flags.get(ExplorerFlags::CURTAIN_ACTIVE)
            || st.model.keyring().is_locked()
        {
            return;
        }
    }
    match action {
        ExplorerUiAction::JumpBreadcrumb(click_idx) => {
            let target = state
                .borrow()
                .model
                .breadcrumbs()
                .get(click_idx)
                .map(|b| b.target.clone());
            if let Some(t) = target {
                close_child_viewer(state);
                state.borrow_mut().model.jump_to_target(t);
                scrub_ui_thread_stack();
                sync_explorer_layout(state);
            }
        }
        ExplorerUiAction::ClickSortColumn(col) => {
            state.borrow_mut().model.click_sort_column(col);
            sync_explorer_layout(state);
        }
        ExplorerUiAction::JumpTreeRow(idx) => {
            let target = state
                .borrow()
                .model
                .tree_nodes()
                .get(idx)
                .map(|n| n.target.clone());
            if let Some(t) = target {
                close_child_viewer(state);
                state.borrow_mut().model.jump_to_target(t);
                scrub_ui_thread_stack();
                sync_explorer_layout(state);
            }
        }
        ExplorerUiAction::SelectFileRow { row_idx, activate } => {
            let ok = {
                let mut st = state.borrow_mut();
                if row_idx < st.model.rows().len() {
                    let vis = st.visible_list_rows();
                    st.model.select_row(row_idx, vis);
                    true
                } else {
                    false
                }
            };
            if ok {
                if activate {
                    activate_selected_row(state);
                } else {
                    invalidate_explorer(state);
                }
            }
        }
        ExplorerUiAction::OpenRow(row_idx) => {
            {
                let mut st = state.borrow_mut();
                if row_idx < st.model.rows().len() {
                    let vis = st.visible_list_rows();
                    st.model.select_row(row_idx, vis);
                }
            }
            activate_selected_row(state);
        }
        _ => {}
    }
}

fn apply_explorer_ui_action(state: &Rc<RefCell<ExplorerState>>, action: ExplorerUiAction) {
    if state.borrow().is_op_worker_active()
        && !matches!(
            action,
            ExplorerUiAction::None
                | ExplorerUiAction::Redraw
                | ExplorerUiAction::Command(
                    explorer_cmd::BTN_PANIC_CLOSE | explorer_cmd::BTN_LOCK_SESSION
                )
        )
    {
        return;
    }
    match action {
        ExplorerUiAction::None => {}
        ExplorerUiAction::Redraw => invalidate_explorer(state),
        ExplorerUiAction::Command(cmd) => handle_explorer_command(state, cmd),
        ExplorerUiAction::SetAutoLock(preset) => {
            {
                let mut st = state.borrow_mut();
                st.auto_lock = preset;
                st.touch_activity();
            }
            invalidate_explorer(state);
        }
        ExplorerUiAction::ShowCurtainNow => {
            let hwnd = {
                let mut st = state.borrow_mut();
                st.fluent_ui.close_popups();
                st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, true);
                st.flags
                    .set(ExplorerFlags::CURTAIN_MANUAL_OR_EXTERNAL, true);
                st.hwnd
            };
            scrub_window_surface_black(hwnd);
            invalidate_explorer(state);
        }
        ExplorerUiAction::SetFilter(f) => {
            state.borrow_mut().model.set_type_filter(f);
            sync_explorer_layout(state);
        }
        ExplorerUiAction::FocusSearch => {
            {
                let mut st = state.borrow_mut();
                st.flags.set(ExplorerFlags::SEARCH_OPEN, true);
                st.flags.set(ExplorerFlags::FILTER_STRIP_OPEN, true);
            }
            sync_explorer_layout(state);
        }
        ExplorerUiAction::ClearSearch => {
            state.borrow_mut().model.clear_search();
            sync_explorer_layout(state);
        }
        ExplorerUiAction::ToggleFilterStrip => {
            {
                let mut st = state.borrow_mut();
                let cur = st.flags.get(ExplorerFlags::FILTER_STRIP_OPEN);
                st.flags.set(ExplorerFlags::FILTER_STRIP_OPEN, !cur);
                if cur {
                    st.flags.set(ExplorerFlags::SEARCH_OPEN, false);
                }
            }
            sync_explorer_layout(state);
        }
        ExplorerUiAction::DismissInfoBanner => {
            {
                let mut st = state.borrow_mut();
                if let Some((_, txt, true)) = st.visual_banner_state() {
                    st.fluent_ui.dismissed_info_banner = txt;
                }
            }
            sync_explorer_layout(state);
        }
        ExplorerUiAction::ResetFilters => {
            {
                let mut st = state.borrow_mut();
                st.model.set_type_filter(FileTypeFilter::All);
                st.model.clear_search();
                st.flags.set(ExplorerFlags::SEARCH_OPEN, false);
            }
            sync_explorer_layout(state);
        }
        ExplorerUiAction::ResumeCurtain => {
            {
                let mut st = state.borrow_mut();
                st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, false);
                st.flags
                    .set(ExplorerFlags::CURTAIN_MANUAL_OR_EXTERNAL, false);
            }
            invalidate_explorer(state);
        }
        ExplorerUiAction::PromptUnlock => {
            open_password_prompt(
                state,
                explorer_ui::exp_prompt_unlock_master,
                PendingAuthAction::UnlockSession,
            );
        }
        other => apply_explorer_navigation_action(state, other),
    }
}

fn handle_explorer_wheel(state: &Rc<RefCell<ExplorerState>>, delta: i16) {
    let lines: isize = if delta > 0 { -3 } else { 3 };
    {
        let mut st = state.borrow_mut();
        if st.is_busy_for_mutations()
            || st.flags.get(ExplorerFlags::CURTAIN_ACTIVE)
            || st.model.keyring().is_locked()
            || st.has_modal_overlay()
            || st.fluent_ui.has_popup()
        {
            return;
        }
        st.touch_activity();
        let vis = st.visible_list_rows();
        st.model.scroll_rows_by(lines, vis);
    }
    invalidate_explorer(state);
}

fn handle_overlay_click(state: &Rc<RefCell<ExplorerState>>, hwnd: HWND, dpi: u32, x: i32, y: i32) {
    let mut client = empty_rect();
    if !hwnd.is_null() {
        // SAFETY: Queries client bounds of live `hwnd`.
        unsafe {
            let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
        }
    }
    if state.borrow().password_gen.is_some() {
        let cmd = state
            .borrow_mut()
            .password_gen
            .as_mut()
            .map_or(PasswordGenCommand::None, |pg| {
                pg.handle_click(client, dpi, x, y)
            });
        apply_explorer_password_gen_command(state, cmd);
        return;
    }
    if state.borrow().text_input.is_some() {
        let cmd = state
            .borrow()
            .text_input
            .as_ref()
            .map_or(TextInputCommand::None, |ti| {
                ti.handle_click(client, dpi, x, y)
            });
        match cmd {
            TextInputCommand::None => {}
            TextInputCommand::Redraw => invalidate_explorer(state),
            TextInputCommand::Cancel => {
                if let Some(mut ti) = state.borrow_mut().text_input.take() {
                    ti.wipe();
                }
                invalidate_explorer(state);
            }
            TextInputCommand::Submit => submit_active_text_input(state),
        }
        return;
    }
    if state.borrow().delete_confirm.is_some() {
        let cmd = state
            .borrow_mut()
            .delete_confirm
            .as_mut()
            .map_or(DeleteConfirmCommand::None, |dc| {
                dc.handle_click(client, dpi, x, y)
            });
        let _ = apply_delete_confirm_command(state, cmd);
    }
}

fn handle_explorer_timer(state: &Rc<RefCell<ExplorerState>>) {
    let now = Instant::now();
    let (expired, already_locked, clip_expired, busy_work, hwnd, status_rc) = {
        let st = state.borrow();
        if st.flags.get(ExplorerFlags::CLOSED)
            || st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
        {
            return;
        }
        let locked = st.model.keyring().is_locked();
        let exp = st.inactivity_remaining_secs(now) == Some(0);
        let clip_exp = st
            .clipboard_receipt
            .as_ref()
            .is_some_and(|r| r.is_expired(now));
        let busy = st.is_op_worker_active() || st.audit_handle.is_some();
        (exp, locked, clip_exp, busy, st.hwnd, st.rects.status_bar)
    };
    if busy_work {
        touch_shared_ui_activity();
    }
    if expired && !already_locked {
        lock_session_now(state, false);
        return;
    }
    if clip_expired {
        let mut receipt = state.borrow_mut().clipboard_receipt.take();
        let status = clear_protected_clipboard_if_owned(hwnd, &mut receipt);
        {
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.clipboard_receipt = receipt;
            match status {
                ClipboardClearStatus::Cleared => {
                    st.model
                        .set_status(BannerTone::Neutral, companion_ui::clip_auto_cleared(lang));
                }
                ClipboardClearStatus::OverwrittenByOther => {
                    st.model
                        .set_status(BannerTone::Neutral, companion_ui::clip_overwritten(lang));
                }
                ClipboardClearStatus::RetryBusy => {
                    st.model
                        .set_status(BannerTone::Warning, companion_ui::clip_retry_busy(lang));
                }
                ClipboardClearStatus::NothingToClear => {}
            }
        }
        invalidate_explorer(state);
    }
    let _ = poll_background_audit_once(state);
    let need_full_repaint = {
        let mut st = state.borrow_mut();
        let cw = rect_w(st.rects.client);
        let ch = rect_h(st.rects.client);
        resync_explorer_dynamic_rects(&mut st, cw, ch)
    };
    if !hwnd.is_null() {
        // SAFETY: Invalidates full window if dynamic banner layout drifted, else status bar only.
        unsafe {
            if need_full_repaint {
                let _ = InvalidateRect(hwnd, ptr::null(), 0);
            } else {
                let _ = InvalidateRect(hwnd, ptr::from_ref(&status_rc), 0);
            }
        }
    }
}

fn paint_explorer_to_hdc(state: &Rc<RefCell<ExplorerState>>, hwnd: HWND, hdc: HDC) {
    if hdc.is_null() {
        return;
    }
    let mut client = empty_rect();
    // SAFETY: `hwnd` and `hdc` are valid during `WM_PAINT` / `WM_PRINTCLIENT`.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
        if let Ok(mut st) = state.try_borrow_mut() {
            let _ = resync_explorer_dynamic_rects(&mut st, rect_w(client), rect_h(client));
            paint_explorer_dib(hdc, client, &st);
        }
    }
}

/// Paints the entire Explorer client surface into a scrubbed 32-bpp DIB section (`0` unzeroized GDI
/// text remnants left in RAM after `BitBlt`).
fn paint_explorer_window(state: &Rc<RefCell<ExplorerState>>, hwnd: HWND) {
    let mut ps = PAINTSTRUCT {
        hdc: ptr::null_mut(),
        fErase: 0,
        rcPaint: empty_rect(),
        fRestore: 0,
        fIncUpdate: 0,
        rgbReserved: [0u8; 32],
    };
    // SAFETY: Paired `BeginPaint` / `EndPaint` on `WM_PAINT`.
    unsafe {
        let hdc = BeginPaint(hwnd, ptr::from_mut(&mut ps));
        if hdc.is_null() {
            return;
        }
        paint_explorer_to_hdc(state, hwnd, hdc);
        let _ = EndPaint(hwnd, ptr::from_ref(&ps));
    }
}

/// # Safety
/// `target_hdc` must be a valid GDI device context from `BeginPaint`.
unsafe fn paint_explorer_dib(target_hdc: HDC, client: RECT, st: &ExplorerState) {
    let cw = rect_w(client);
    let ch = rect_h(client);
    if cw <= 0 || ch <= 0 {
        return;
    }
    // SAFETY: `target_hdc` is valid during `WM_PAINT`; `ScrubbedDib` zeroizes pixels in `Drop`.
    let Some(mut dib) = (unsafe { ScrubbedDib::new(target_hdc, cw, ch) }) else {
        return;
    };

    with_explorer_paint_data(st, |data| {
        // SAFETY: `dib` owns a live 32-bpp DIB and memory DC (`BLK10-EXT-01`).
        unsafe {
            paint_fluent_explorer(&mut dib, data);
        }
    });

    let curtain_active = st.flags.get(ExplorerFlags::CURTAIN_ACTIVE);
    let locked = st.model.keyring().is_locked();
    // Privacy Curtain hides ALL modal overlays (incl. plaintext PasswordGenOverlay); Locked session
    // exposes ONLY `PasswordPromptOverlay` for unlocking (`KB-10-01`).
    if !curtain_active {
        if let Some(ref overlay) = st.password_prompt {
            // SAFETY: `dib` owns a live 32-bpp DIB and memory DC.
            unsafe {
                paint_password_prompt_overlay(&mut dib, client, st, overlay);
            }
        } else if !locked {
            if let Some(ref pg) = st.password_gen {
                // SAFETY: `dib` owns a live 32-bpp DIB and memory DC.
                unsafe {
                    pg.paint_on_dib(&mut dib, client, &st.theme);
                }
            } else if let Some(ref ti) = st.text_input {
                // SAFETY: `dib` owns a live 32-bpp DIB and memory DC.
                unsafe {
                    ti.paint_on_dib(&mut dib, client, &st.theme);
                }
            } else if let Some(ref dc) = st.delete_confirm {
                // SAFETY: `dib` owns a live 32-bpp DIB and memory DC.
                unsafe {
                    dc.paint_on_dib(&mut dib, client, &st.theme);
                }
            }
        }
    }

    // SAFETY: Presents DIB to live `target_hdc`; `dib` zeroizes RAM immediately on drop.
    unsafe {
        dib.present_to(target_hdc, 0, 0);
    }
}

/// Dynamically computed DPI-scaled layout of `PasswordPromptOverlay` (`BLK-08A` / `BLK-10`).
#[derive(Clone, Copy)]
pub struct PasswordPromptLayout {
    pub card: RECT,
    pub pad: i32,
    pub title: RECT,
    pub reason_lines: [RECT; 3],
    pub reason_line_count: usize,
    pub field: RECT,
    pub remember: RECT,
    pub hint: RECT,
    pub btn_cancel: RECT,
    pub btn_ok: RECT,
}

/// Static title painted at the top of `PasswordPromptOverlay`.
pub const PASSWORD_PROMPT_TITLE_RU: &str = "Защищённый ввод пароля (VirtualLock RAM)";
/// Static checked session-keyring remember label.
pub const PASSWORD_PROMPT_REMEMBER_ON_RU: &str =
    "[✓] Запомнить в связке ключей сессии (VirtualLock) — Ctrl+Пробел";
/// Static unchecked session-keyring remember label.
pub const PASSWORD_PROMPT_REMEMBER_OFF_RU: &str =
    "[ ] Не сохранять в связке ключей сессии — Ctrl+Пробел";
/// Static bottom shortcut hint of `PasswordPromptOverlay`.
pub const PASSWORD_PROMPT_HINT_RU: &str = "Enter — подтвердить • Esc — отмена • 0 Win32 EDIT";

/// Computes dynamic DPI-scaled geometry for `PasswordPromptOverlay` with zero magic card height.
#[must_use]
pub fn compute_password_prompt_layout(
    client: RECT,
    dpi: u32,
    reason_ru: &str,
) -> PasswordPromptLayout {
    let (_, reason_line_count) = crate::explorer_ops::wrap_overlay_lines(reason_ru, 60);
    let pad = scale_px(20, dpi);
    let cw = rect_w(client).max(1);
    let max_card_w = (cw - scale_px(32, dpi)).max(scale_px(360, dpi)).min(cw);
    let card_w = scale_px(640, dpi).min(max_card_w);
    let inner_w = (card_w - pad * 2).max(160);

    let title_h = scale_px(26, dpi);
    let line_h = scale_px(20, dpi);
    let line_gap = scale_px(2, dpi);
    let field_h = scale_px(36, dpi);
    let remember_h = scale_px(24, dpi);
    let hint_h = scale_px(20, dpi);
    let btn_h = scale_px(32, dpi);

    let mut rel_y = pad;
    let title_rel = rel_y;
    rel_y += title_h + scale_px(6, dpi);

    let mut reason_rel = [0i32; 3];
    for i in 0..reason_line_count {
        if let Some(slot) = reason_rel.get_mut(i) {
            *slot = rel_y;
        }
        rel_y += line_h;
        if i + 1 < reason_line_count {
            rel_y += line_gap;
        }
    }
    if reason_line_count > 0 {
        rel_y += scale_px(10, dpi);
    }

    let field_rel = rel_y;
    rel_y += field_h + scale_px(10, dpi);

    let remember_rel = rel_y;
    rel_y += remember_h + scale_px(6, dpi);

    let hint_rel = rel_y;
    rel_y += hint_h + scale_px(10, dpi);

    let btn_rel = rel_y;
    rel_y += btn_h;

    let card_h = rel_y + pad;
    let cx = (client.left + (rect_w(client) - card_w) / 2).max(client.left);
    let cy = (client.top + (rect_h(client) - card_h) / 2).max(client.top);
    let card = rect_xywh(cx, cy, card_w, card_h);

    let mut reason_lines = [rect_xywh(0, 0, 0, 0); 3];
    for i in 0..reason_line_count {
        if let (Some(&ry), Some(dst)) = (reason_rel.get(i), reason_lines.get_mut(i)) {
            *dst = rect_xywh(cx + pad, cy + ry, inner_w, line_h);
        }
    }

    let ok_w = scale_px(148, dpi);
    let cancel_w = scale_px(122, dpi);
    let btn_gap = scale_px(8, dpi);
    let btn_ok = rect_xywh(cx + pad + inner_w - ok_w, cy + btn_rel, ok_w, btn_h);
    let btn_cancel = rect_xywh(
        btn_ok.left - btn_gap - cancel_w,
        cy + btn_rel,
        cancel_w,
        btn_h,
    );

    PasswordPromptLayout {
        card,
        pad,
        title: rect_xywh(cx + pad, cy + title_rel, inner_w, title_h),
        reason_lines,
        reason_line_count,
        field: rect_xywh(cx + pad, cy + field_rel, inner_w, field_h),
        remember: rect_xywh(cx + pad, cy + remember_rel, inner_w, remember_h),
        hint: rect_xywh(cx + pad, cy + hint_rel, inner_w, hint_h),
        btn_cancel,
        btn_ok,
    }
}

fn paint_password_prompt_shapes(
    dib: &mut ScrubbedDib,
    client: RECT,
    layout: &PasswordPromptLayout,
    st: &ExplorerState,
) -> (u32, u32, RECT) {
    let p = &st.theme.palette;
    let dpi = st.theme.dpi;
    let r12 = f32::from(i16::try_from(scale_px(12, dpi)).unwrap_or(12));
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let spread = f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6));

    let mut canvas = dib.canvas();
    canvas.fill_alpha_rect(client, p.scrim_rgba);
    paint_elevated_card_shell(&mut canvas, layout.card, r12, spread, p);

    let ic_sz = scale_px(18, dpi);
    let ic_rc = rect_xywh(
        layout.title.left,
        layout.title.top + (rect_h(layout.title) - ic_sz) / 2,
        ic_sz,
        ic_sz,
    );
    draw_icon(&mut canvas, FluentIcon::VaultLock, ic_rc, p.accent_text);
    let title_txt = rect_xywh(
        ic_rc.right + scale_px(8, dpi),
        layout.title.top,
        (layout.title.right - ic_rc.right - scale_px(8, dpi)).max(40),
        rect_h(layout.title),
    );

    canvas.fill_bordered_rounded_rect(layout.field, r7, p.input_bg, p.border_focus, 1.5);
    let c_fg = paint_fluent_button_bg(
        &mut canvas,
        layout.btn_cancel,
        r7,
        FluentBtnVariant::Subtle,
        FluentBtnState::Rest,
        false,
        p,
    );
    let o_fg = paint_fluent_button_bg(
        &mut canvas,
        layout.btn_ok,
        r7,
        FluentBtnVariant::Primary,
        FluentBtnState::Rest,
        false,
        p,
    );
    (c_fg, o_fg, title_txt)
}

/// # Safety
/// `dib` must hold a valid active 32-bpp DIB and `st.theme` fonts must be live.
unsafe fn paint_password_prompt_overlay(
    dib: &mut ScrubbedDib,
    client: RECT,
    st: &ExplorerState,
    overlay: &PasswordPromptOverlay,
) {
    ScrubbedDib::flush_gdi();
    let p = &st.theme.palette;
    let dpi = st.theme.dpi;
    let (reason_lines, reason_count) =
        crate::explorer_ops::wrap_overlay_lines(overlay.reason_ru, 60);
    let layout = compute_password_prompt_layout(client, dpi, overlay.reason_ru);
    let (cancel_fg, ok_fg, title_txt_rc) = paint_password_prompt_shapes(dib, client, &layout, st);

    let hdc = dib.hdc();
    let dots_count = overlay.buffer.char_count().min(64);
    let mut masked = Zeroizing::new(String::with_capacity(dots_count * 3 + 2));
    for _ in 0..dots_count {
        masked.push('•');
    }
    masked.push('|');

    let lang = st.lang();
    let rem_lbl = explorer_ui::pwp_remember(overlay.remember_in_keyring, lang);
    // SAFETY: `hdc` belongs to the live `ScrubbedDib`.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            title_txt_rc,
            explorer_ui::pwp_title(lang),
            st.theme.font_modal_title,
            p.text_primary,
            FluentAlign::Left,
        );
        for (line, rc) in reason_lines
            .iter()
            .zip(layout.reason_lines.iter())
            .take(reason_count)
        {
            draw_zeroizing_text_single(
                hdc,
                *rc,
                line,
                st.theme.font_small,
                p.text_muted,
                FluentAlign::Left,
            );
        }
        draw_zeroizing_text_single(
            hdc,
            inset_rect(layout.field, scale_px(10, dpi), 0),
            masked.as_str(),
            st.theme.font_body,
            p.text_primary,
            FluentAlign::Left,
        );
        draw_zeroizing_text_single(
            hdc,
            layout.remember,
            rem_lbl,
            st.theme.font_small,
            p.accent_text,
            FluentAlign::Left,
        );
        draw_zeroizing_text_single(
            hdc,
            layout.hint,
            explorer_ui::pwp_hint(lang),
            st.theme.font_small,
            p.text_muted,
            FluentAlign::Left,
        );
        draw_zeroizing_text_single(
            hdc,
            layout.btn_cancel,
            explorer_ui::btn_cancel_esc(lang),
            st.theme.font_small,
            cancel_fg,
            FluentAlign::Center,
        );
        draw_zeroizing_text_single(
            hdc,
            layout.btn_ok,
            explorer_ui::btn_open_enter(lang),
            st.theme.font_section,
            ok_fg,
            FluentAlign::Center,
        );
    }
}

/// # Safety
/// Standard Win32 `WNDPROC` invoked by the OS with a live `hwnd` and message parameters.
unsafe extern "system" fn explorer_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = lparam as *const CREATESTRUCTW;
        if let Some(cs_ref) = cs.as_ref() {
            let init_ptr = cs_ref.lpCreateParams.cast::<ExplorerCreateInit>();
            if let Some(init_ref) = init_ptr.as_mut() {
                if let Some(st) = init_ref.state.take() {
                    st.borrow_mut().hwnd = hwnd;
                    let raw = Rc::into_raw(st);
                    let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
                }
            }
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    // CRT11-L01: Block UIA/MSAA (`WM_GETOBJECT`) and all `WM_IME_*` messages so Windows IME/TSF
    // never composes or caches overlay passwords, search queries, or renamed entry strings.
    if is_blocked_ime_or_uia_msg(msg) {
        return 0;
    }

    if msg == WM_NCDESTROY {
        let raw = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        if raw != 0 {
            let reclaimed = Rc::from_raw(raw as *const RefCell<ExplorerState>);
            reclaimed.borrow_mut().wipe_all_secrets();
            drop(reclaimed);
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    let Some(state) = clone_explorer_state(hwnd) else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };

    dispatch_explorer_msg(&state, hwnd, msg, wparam, lparam)
}

fn handle_explorer_activate(
    state: &Rc<RefCell<ExplorerState>>,
    hwnd: HWND,
    wparam: WPARAM,
    lparam: LPARAM,
) {
    let active_state = u32::try_from(wparam & 0xFFFF).unwrap_or(0);
    if active_state == WA_INACTIVE {
        let activating = lparam as HWND;
        // SAFETY: Queries Win32 owner of the newly activated HWND with zero `RefCell` borrows held.
        let activating_is_owned_modal =
            unsafe { !activating.is_null() && GetWindow(activating, GW_OWNER) == hwnd };
        let (engage, had_popup) = {
            let mut st = state.borrow_mut();
            let had = st.fluent_ui.has_popup();
            st.fluent_ui.close_popups();
            st.fluent_ui.hover = ExplorerHover::None;
            st.flags.set(ExplorerFlags::SUPPRESS_NEXT_SPACE_CHAR, false);
            let to_own_child_viewer = !activating.is_null()
                && (st.flags.get(ExplorerFlags::OPENING_CHILD_VIEWER)
                    || st
                        .active_viewer
                        .as_ref()
                        .is_some_and(|v| v.hwnd() == activating));
            let to_own_modal = st.modal_depth > 0 && activating_is_owned_modal;
            let en = st.flags.get(ExplorerFlags::CURTAIN_ENABLED);
            if en {
                st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, true);
                if !to_own_child_viewer && !to_own_modal {
                    st.flags
                        .set(ExplorerFlags::CURTAIN_MANUAL_OR_EXTERNAL, true);
                }
            }
            (en, had)
        };
        if engage {
            scrub_window_surface_black(hwnd);
            invalidate_explorer(state);
        } else if had_popup {
            invalidate_explorer(state);
        }
    } else if active_state == WA_ACTIVE {
        let deactivating = lparam as HWND;
        // SAFETY: Queries Win32 owner of the closing HWND with zero `RefCell` borrows held (`KB-11-06`).
        let deactivating_is_owned_modal =
            unsafe { !deactivating.is_null() && GetWindow(deactivating, GW_OWNER) == hwnd };
        // Keep `CURTAIN_ACTIVE` armed across external `WA_ACTIVE` (`lparam == 0`), ALL
        // `WA_CLICKACTIVE` mouse activations, and ANY manual/external/lock curtain (`BLK10-EXT-02`,
        // `KB-11-06`). Restore seamlessly ONLY when `!CURTAIN_MANUAL_OR_EXTERNAL` and focus returns
        // directly from our own uncurtained child `SecureViewerWindow` or our own `GW_OWNER` modal.
        let restored = {
            let mut st = state.borrow_mut();
            st.touch_activity();
            let from_active_child_viewer = !deactivating.is_null()
                && st
                    .active_viewer
                    .as_ref()
                    .is_some_and(|v| v.hwnd() == deactivating && !v.is_curtain_active());
            let from_own_modal = st.modal_depth > 0 && deactivating_is_owned_modal;
            if st.flags.get(ExplorerFlags::CURTAIN_ACTIVE)
                && !st.flags.get(ExplorerFlags::CURTAIN_MANUAL_OR_EXTERNAL)
                && !st.flags.get(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL)
                && !st.model.keyring().is_locked()
                && (from_active_child_viewer || from_own_modal)
            {
                st.flags.set(ExplorerFlags::CURTAIN_ACTIVE, false);
                true
            } else {
                false
            }
        };
        if restored {
            invalidate_explorer(state);
        }
    } else {
        // Keep `CURTAIN_ACTIVE` armed across `WA_CLICKACTIVE` so Explorer matches Viewer and
        // requires an explicit post-activation click or Space/Enter (`BLK10-EXT-02`).
        state.borrow_mut().touch_activity();
    }
}

fn handle_explorer_min_max_info(state: &Rc<RefCell<ExplorerState>>, lparam: LPARAM) {
    let dpi = state.borrow().theme.dpi;
    let (min_w, min_h) = outer_explorer_size(
        scale_px(EXPLORER_MIN_W, dpi),
        scale_px(EXPLORER_MIN_H, dpi),
        dpi,
    );
    let mmi = lparam as *mut MINMAXINFO;
    // SAFETY: Valid `MINMAXINFO` pointer during `WM_GETMINMAXINFO`.
    if let Some(m) = unsafe { mmi.as_mut() } {
        m.ptMinTrackSize.x = min_w;
        m.ptMinTrackSize.y = min_h;
    }
}

fn handle_explorer_destroy(state: &Rc<RefCell<ExplorerState>>, hwnd: HWND) {
    cancel_and_join_explorer_op_worker(state);
    close_child_viewer(state);
    let mut st = state.borrow_mut();
    st.flags.set(ExplorerFlags::CLOSED, true);
    st.wipe_all_secrets();
    drop(st);
    scrub_window_surface_black(hwnd);
    scrub_ui_thread_stack();
    let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
}

fn handle_explorer_dpi_changed(
    state: &Rc<RefCell<ExplorerState>>,
    hwnd: HWND,
    wparam: WPARAM,
    lparam: LPARAM,
) {
    let new_dpi = u32::try_from(wparam & 0xFFFF).unwrap_or(96).max(96);
    {
        let mut st = state.borrow_mut();
        let mode = st.theme.mode;
        let lang = st.theme.lang;
        st.theme = ThemeResources::new_for_lang(mode, new_dpi, lang);
    }
    update_window_icons_for_dpi(hwnd, new_dpi, |big, small| {
        state
            .try_borrow_mut()
            .ok()
            .map(|mut st| st.dynamic_icons.replace_handles(big, small))
    });
    // Apply OS-suggested DPI bounds clamped to scaled min track size (`BLK10-EXT-09`).
    let (min_w, min_h) = outer_explorer_size(
        scale_px(EXPLORER_MIN_W, new_dpi),
        scale_px(EXPLORER_MIN_H, new_dpi),
        new_dpi,
    );
    let suggested = lparam as *const RECT;
    // SAFETY: `suggested` is provided by Windows for `WM_DPICHANGED`, and zero borrows are held.
    if let Some(r) = unsafe { suggested.as_ref() } {
        // SAFETY: Applies OS-suggested DPI rect with zero `RefCell` borrows held (`BLK10-EXT-09`).
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                ptr::null_mut(),
                r.left,
                r.top,
                rect_w(*r).max(min_w),
                rect_h(*r).max(min_h),
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
    sync_explorer_layout(state);
    invalidate_dwm_iconic_bitmaps(hwnd);
}

fn handle_explorer_wm_command(state: &Rc<RefCell<ExplorerState>>, wparam: WPARAM) {
    let id = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
    let code = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
    if code == u16::try_from(BN_CLICKED).unwrap_or(0) {
        handle_explorer_command(state, id);
    }
}

fn handle_explorer_dropfiles(state: &Rc<RefCell<ExplorerState>>, wparam: WPARAM) {
    let paths = extract_dropped_paths(wparam as HDROP);
    let blocked = {
        let st = state.borrow();
        st.is_busy_for_mutations()
            || st.flags.get(ExplorerFlags::CURTAIN_ACTIVE)
            || st.model.keyring().is_locked()
            || st.has_modal_overlay()
    };
    if !paths.is_empty() && !blocked {
        let _ = start_import_external_files_action(state, &paths);
    }
}

fn handle_explorer_wm_timer(state: &Rc<RefCell<ExplorerState>>, wparam: WPARAM) {
    let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
    if wparam == EXPLORER_TIMER_ID {
        handle_explorer_timer(state);
    } else if wparam == EXPLORER_WORKER_TIMER_ID {
        poll_explorer_op_worker_once(state);
    }
}

fn handle_explorer_mouse_msg(
    state: &Rc<RefCell<ExplorerState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) {
    match msg {
        WM_MOUSEMOVE => {
            let (x, y) = unpack_lparam_xy(lparam);
            handle_explorer_mousemove(state, hwnd, x, y);
        }
        WM_MOUSELEAVE => handle_explorer_mouseleave(state),
        WM_RBUTTONUP => {
            let (x, y) = unpack_lparam_xy(lparam);
            handle_explorer_rbuttonup(state, x, y);
        }
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            let (x, y) = unpack_lparam_xy(lparam);
            handle_explorer_click(state, x, y, msg == WM_LBUTTONDBLCLK);
        }
        WM_MOUSEWHEEL => {
            let hi = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
            handle_explorer_wheel(state, hi.cast_signed());
        }
        _ => {}
    }
}

fn dispatch_explorer_session_and_dwm_msg(
    state: &Rc<RefCell<ExplorerState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> Option<LRESULT> {
    match msg {
        WM_WTSSESSION_CHANGE => {
            if is_session_lock_event(wparam) {
                lock_session_now(state, true);
            }
            Some(0)
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                lock_session_now(state, true);
                let _ = clear_any_owned_protected_clipboard(hwnd);
                scrub_ui_thread_stack();
            }
            Some(0)
        }
        WM_POWERBROADCAST => {
            if wparam == PBT_APMSUSPEND_EVENT {
                lock_session_now(state, true);
            }
            Some(1)
        }
        WM_SYSCOMMAND => {
            let sys_cmd = wparam & 0xFFF0;
            if sys_cmd == SC_SCREENSAVE_CMD || (sys_cmd == SC_MONITORPOWER_CMD && lparam != -1) {
                lock_session_now(state, true);
            }
            None
        }
        WM_DWMSENDICONICTHUMBNAIL => {
            let max_w = u32::try_from((lparam >> 16) & 0xFFFF).unwrap_or(200);
            let max_h = u32::try_from(lparam & 0xFFFF).unwrap_or(120);
            let mode = state.borrow().theme.mode;
            respond_dwm_iconic_thumbnail(hwnd, max_w, max_h, mode);
            Some(0)
        }
        WM_DWMSENDICONICLIVEPREVIEWBITMAP => {
            let mode = state.borrow().theme.mode;
            respond_dwm_live_preview(hwnd, mode);
            Some(0)
        }
        _ => None,
    }
}

fn dispatch_explorer_msg(
    state: &Rc<RefCell<ExplorerState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(res) = dispatch_explorer_session_and_dwm_msg(state, hwnd, msg, wparam, lparam) {
        return res;
    }
    match msg {
        WM_CREATE => {
            detach_ime_context(hwnd);
            0
        }
        WM_SETFOCUS => {
            detach_ime_context(hwnd);
            // SAFETY: Zero `RefCell` borrows held before `DefWindowProcW`.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_INPUTLANGCHANGE => {
            // SAFETY: Zero `RefCell` borrows held before `DefWindowProcW`; re-detach IME strictly
            // afterward so input-language switches cannot re-attach an `HIMC` (`CRT11-L01`).
            let res = unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            detach_ime_context(hwnd);
            res
        }
        WM_ERASEBKGND | WM_QUERYENDSESSION => 1,
        WM_GETMINMAXINFO => {
            handle_explorer_min_max_info(state, lparam);
            0
        }
        WM_SIZE => {
            sync_explorer_layout(state);
            0
        }
        WM_DPICHANGED => {
            handle_explorer_dpi_changed(state, hwnd, wparam, lparam);
            0
        }
        WM_ACTIVATE => {
            handle_explorer_activate(state, hwnd, wparam, lparam);
            0
        }
        WM_COMMAND => {
            handle_explorer_wm_command(state, wparam);
            0
        }
        WM_KEYDOWN | WM_SYSKEYDOWN => {
            let consumed = handle_explorer_keydown(
                state,
                u16::try_from(wparam & 0xFFFF).unwrap_or(0),
                msg == WM_SYSKEYDOWN,
            );
            if consumed {
                0
            } else {
                // SAFETY: Forward unconsumed `WM_SYSKEYDOWN` (`Alt+F4`/`Alt+Space`) or unhandled
                // keys to `DefWindowProcW` with zero `RefCell` borrows held (`BLK10-EXT-19`).
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
        WM_CHAR => {
            handle_explorer_char(state, u16::try_from(wparam & 0xFFFF).unwrap_or(0));
            0
        }
        WM_MOUSEMOVE | WM_MOUSELEAVE | WM_RBUTTONUP | WM_LBUTTONDOWN | WM_LBUTTONDBLCLK
        | WM_MOUSEWHEEL => {
            handle_explorer_mouse_msg(state, hwnd, msg, wparam, lparam);
            0
        }
        WM_DROPFILES => {
            handle_explorer_dropfiles(state, wparam);
            0
        }
        WM_APP_EXPLORER_OP_DONE => {
            finish_explorer_op_worker(state);
            0
        }
        WM_TIMER => {
            handle_explorer_wm_timer(state, wparam);
            0
        }
        WM_PAINT => {
            paint_explorer_window(state, hwnd);
            0
        }
        0x0317 | 0x0318 => {
            // CRT6-M2: Never paint live decrypted explorer/archive content on external
            // `WM_PRINT` / `WM_PRINTCLIENT` (`PrintWindow`); return ONLY the zero-trace surface.
            let mode = state.borrow().theme.mode;
            paint_zero_trace_iconic_to_hdc(hwnd, wparam as HDC, mode);
            0
        }
        WM_CLOSE => {
            handle_explorer_wm_close(state);
            0
        }
        WM_DESTROY => {
            handle_explorer_destroy(state, hwnd);
            0
        }
        // SAFETY: Zero `RefCell` borrows held before `DefWindowProcW`.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn handle_explorer_wm_close(state: &Rc<RefCell<ExplorerState>>) {
    if state.borrow().modal_depth > 0 {
        state
            .borrow_mut()
            .flags
            .set(ExplorerFlags::PENDING_CLOSE_AFTER_MODAL, true);
        lock_session_now(state, true);
        return;
    }
    request_explorer_close(state);
}

fn unpack_lparam_xy(lp: LPARAM) -> (i32, i32) {
    let raw = lp.cast_unsigned();
    let x = i32::from(u16::try_from(raw & 0xFFFF).unwrap_or(0).cast_signed());
    let y = i32::from(
        u16::try_from((raw >> 16) & 0xFFFF)
            .unwrap_or(0)
            .cast_signed(),
    );
    (x, y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_extract_basename_never_leaks_decrypted_inner_filename() {
        assert_eq!(
            generic_extract_basename_for_archive_entry("Папка/Секретный_пароль_банка_2026.txt"),
            "extracted_file.txt"
        );
        assert_eq!(
            generic_extract_basename_for_archive_entry("deep/CANARY_INNER_FILENAME_999.DOCX"),
            "extracted_file.docx"
        );
        assert_eq!(
            generic_extract_basename_for_archive_entry("deep/secret_without_extension"),
            "extracted_file.bin"
        );
        assert_eq!(
            generic_extract_basename_for_archive_entry("deep/secret.very_long_extension_name"),
            "extracted_file.bin"
        );
        assert_eq!(
            generic_extract_basename_for_archive_entry("deep/secret.текст"),
            "extracted_file.bin"
        );
    }

    #[test]
    fn breadcrumb_layout_collapses_deep_paths_with_zero_wda_overlap_at_900px() {
        let deep_labels = [
            "D:",
            "Облачные_бэкапы",
            "Финансовые_документы_2026",
            "Налоговая_отчётность",
            "archive_level_0.zip.tfs2",
            "Внутренняя_папка_один",
            "nested_level_1.zip",
            "Подкаталог_два",
            "nested_level_2.7z",
            "Финальная_глубокая_папка",
        ];

        for dpi in [96u32, 120, 144, 192] {
            let cw = scale_px(EXPLORER_MIN_W, dpi);
            let ch = scale_px(EXPLORER_MIN_H, dpi);
            for shred_on in [false, true] {
                let mut bits = ExplorerLayoutInput::TREE_VISIBLE;
                if shred_on {
                    bits |= ExplorerLayoutInput::SHRED_ORIGINALS;
                }
                let rects =
                    compute_fluent_explorer_rects(cw, ch, dpi, ExplorerLayoutInput::new(bits));
                let items = compute_breadcrumb_layout(&deep_labels, rects.breadcrumb_track, dpi);
                assert!(
                    items.len() >= 2,
                    "expected collapsed ellipsis + active tail at dpi={dpi} shred={shred_on}"
                );
                assert_eq!(
                    items[0].segment_index, None,
                    "deep path must start with collapsed `…` chip at dpi={dpi}"
                );
                assert_eq!(
                    items.last().and_then(|it| it.segment_index),
                    Some(deep_labels.len() - 1),
                    "active deepest segment must stay visible at dpi={dpi}"
                );
                let first_visible = items[1].segment_index.expect("second item is real segment");
                assert_eq!(items[0].click_index, first_visible - 1);

                for (i, it) in items.iter().enumerate() {
                    assert!(
                        it.rect.left >= rects.breadcrumb_track.left,
                        "item {i} left out of bounds at dpi={dpi}"
                    );
                    assert!(
                        it.rect.right <= rects.breadcrumb_track.right,
                        "item {i} right ({}) exceeded breadcrumb_track.right ({}) at dpi={dpi}",
                        it.rect.right,
                        rects.breadcrumb_track.right
                    );
                    assert!(
                        it.rect.right < rects.search_box.left,
                        "item {i} right ({}) overlapped search_box.left ({}) at dpi={dpi}",
                        it.rect.right,
                        rects.search_box.left
                    );
                    if i > 0 {
                        assert!(
                            it.rect.left > items[i - 1].rect.right,
                            "item {i} overlapped previous breadcrumb at dpi={dpi}"
                        );
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn kb_14g_01_explorer_import_guards_fold_ntfs_greek_final_sigma() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir1 = dir.path().join("dir1");
        let dir2 = dir.path().join("dir2");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&dir1).expect("mkdir dir1");
        fs::create_dir_all(&dir2).expect("mkdir dir2");
        fs::create_dir_all(&out_dir).expect("mkdir out");

        let p_upper = dir1.join("A\u{03A3}");
        let p_lower = dir2.join("A\u{03C3}");
        fs::write(&p_upper, b"first").expect("write p_upper");
        fs::write(&p_lower, b"second").expect("write p_lower");

        assert!(
            validate_open_zip_import_basenames(&[p_upper.clone(), p_lower.clone()], Lang::En)
                .is_err(),
            "validate_open_zip_import_basenames must reject Greek Final Sigma basename duplicates"
        );
        assert!(
            build_open_zip_import_mutations(&[p_upper.clone(), p_lower.clone()], "", Lang::En)
                .is_err(),
            "build_open_zip_import_mutations must reject Greek Final Sigma basename duplicates"
        );
        assert!(
            plan_disk_import_candidates(&[p_upper, p_lower], &out_dir, Lang::En).is_err(),
            "plan_disk_import_candidates must reject Greek Final Sigma destination duplicates"
        );

        let entries = vec![
            pccryptor_core::ArchiveEntryInfo {
                index: 0,
                path: Zeroizing::new(String::from("A\u{03A3}")),
                is_dir: false,
                uncompressed_size: 5,
                compressed_size: 5,
                modified_unix_secs: None,
                encryption: pccryptor_core::ArchiveEntryEncryption::None,
                direct_streamable: true,
                content_kind_hint: ContentKind::Text,
            },
            pccryptor_core::ArchiveEntryInfo {
                index: 1,
                path: Zeroizing::new(String::from("\u{039F}\u{03C3}/doc\u{03A3}.txt")),
                is_dir: false,
                uncompressed_size: 5,
                compressed_size: 5,
                modified_unix_secs: None,
                encryption: pccryptor_core::ArchiveEntryEncryption::None,
                direct_streamable: true,
                content_kind_hint: ContentKind::Text,
            },
        ];
        assert_eq!(
            count_open_zip_collisions(&entries, "", &[Zeroizing::new(String::from("A\u{03C3}"))]),
            1,
            "root open-ZIP collision check must match AΣ vs Aσ via NTFS $UpCase"
        );
        assert_eq!(
            count_open_zip_collisions(
                &entries,
                "\u{039F}\u{03A3}",
                &[Zeroizing::new(String::from("doc\u{03C3}.txt"))],
            ),
            1,
            "subdir open-ZIP collision check must match ΟΣ/docσ.txt vs Οσ/docΣ.txt via NTFS $UpCase"
        );
    }

    #[cfg(windows)]
    #[test]
    fn crt8_m3_explorer_ctrl_n_rejects_cyrillic_greek_and_dir_prefix_collisions_in_zip_tfs2() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pw = b"Crt8M3ExplorerZipPass#2026";
        let vault = dir.path().join("notes.zip.tfs2");
        pccryptor_core::pack_items_to_zip_tfs2_atomic(
            &[
                pccryptor_core::ZipPackItem::Memory {
                    archive_path: Zeroizing::new(String::from("Заметка.txt")),
                    data: Zeroizing::new(b"ORIGINAL_CYRILLIC_NOTE".to_vec()),
                    modified_unix_secs: Some(1_700_000_000),
                    compress: true,
                },
                pccryptor_core::ZipPackItem::Memory {
                    archive_path: Zeroizing::new(String::from("AΣ.txt")),
                    data: Zeroizing::new(b"ORIGINAL_GREEK_NOTE".to_vec()),
                    modified_unix_secs: Some(1_700_000_000),
                    compress: true,
                },
                pccryptor_core::ZipPackItem::Memory {
                    archive_path: Zeroizing::new(String::from("папка/внутри.txt")),
                    data: Zeroizing::new(b"NESTED_FILE".to_vec()),
                    modified_unix_secs: Some(1_700_000_000),
                    compress: true,
                },
            ],
            &vault,
            pw,
            false,
            None,
        )
        .expect("pack vault");

        let mut cfg =
            SecureExplorerConfig::new(vault, LockedBytes::from_slice(pw), ThemeMode::Light);
        cfg.show_window = false;
        let exp = SecureExplorerWindow::create_with_lang(cfg, Lang::Ru)
            .expect("open explorer on zip.tfs2");
        assert!(exp.state.borrow().model.archive_context().is_some());

        for colliding in ["заметка.txt", "ЗАМЕТКА.TXT", "Aσ.txt", "aΣ.TXT", "ПАПКА"]
        {
            launch_new_zip_ram_txt(&exp.state, colliding);
            let snap = exp.snapshot();
            assert!(
                snap.banner_text.contains("уже существует"),
                "CRT8-M3: Ctrl+N `{colliding}` MUST be rejected with duplicate error, got: {}",
                snap.banner_text
            );
            assert!(
                exp.state.borrow().active_viewer.is_none(),
                "CRT8-M3: colliding Ctrl+N `{colliding}` must NOT launch child editor"
            );
        }

        exp.panic_close();
    }

    #[cfg(windows)]
    #[test]
    fn crt8_l04_handle_explorer_command_blocks_non_panic_commands_while_modal_overlay_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("alpha.txt"), b"sample").expect("write alpha");

        let mut cfg = SecureExplorerConfig::new(
            dir.path().to_path_buf(),
            LockedBytes::from_slice(b"Crt8L04MasterPass#2026"),
            ThemeMode::Light,
        );
        cfg.show_window = false;
        let exp = SecureExplorerWindow::create(cfg).expect("open explorer");

        // Open PasswordGenOverlay modal -> BTN_DELETE / BTN_NEW_FOLDER / BTN_FIND / BTN_NEW_TXT
        // MUST all be ignored while overlay stays open.
        exp.state.borrow_mut().password_gen =
            Some(PasswordGenOverlay::new_with_capture_status(false, true));
        for blocked_cmd in [
            explorer_cmd::BTN_DELETE,
            explorer_cmd::BTN_NEW_FOLDER,
            explorer_cmd::BTN_NEW_TXT,
            explorer_cmd::BTN_FIND,
            explorer_cmd::BTN_ADD_FILES,
            explorer_cmd::BTN_SHRED_ORIGINALS,
        ] {
            handle_explorer_command(&exp.state, blocked_cmd);
            let st = exp.state.borrow();
            assert!(
                st.password_gen.is_some(),
                "CRT8-L04: blocked cmd {blocked_cmd} must leave PasswordGenOverlay undisturbed"
            );
            assert!(st.delete_confirm.is_none());
            assert!(st.text_input.is_none());
            assert!(!st.flags.get(ExplorerFlags::SEARCH_OPEN));
        }

        // Also verify PasswordPromptOverlay blocks mutating commands, while BTN_LOCK_SESSION is allowed.
        exp.state.borrow_mut().password_gen = None;
        exp.state.borrow_mut().password_prompt = Some(PasswordPromptOverlay::new(
            explorer_ui::exp_prompt_unlock_master,
            Lang::Ru,
            PendingAuthAction::UnlockSession,
        ));
        handle_explorer_command(&exp.state, explorer_cmd::BTN_DELETE);
        assert!(exp.state.borrow().delete_confirm.is_none());
        assert!(exp.state.borrow().password_prompt.is_some());

        // BTN_LOCK_SESSION MUST still work while modal overlay is open.
        handle_explorer_command(&exp.state, explorer_cmd::BTN_LOCK_SESSION);
        assert!(exp.state.borrow().model.keyring().is_locked());

        exp.panic_close();
    }

    #[cfg(windows)]
    #[test]
    fn crt11_l01_explorer_detaches_ime_blocks_wm_getobject_and_wm_ime_msgs_while_preserving_wm_char(
    ) {
        use crate::secure_field::{
            pump_queued_window_messages, query_ime_context_raw, ALL_BLOCKED_WM_IME_MSGS,
            WM_GETOBJECT, WM_IME_KEYDOWN,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("alpha.txt"), b"sample").expect("write alpha");

        let mut cfg = SecureExplorerConfig::new(
            dir.path().to_path_buf(),
            LockedBytes::from_slice(b"Crt11L01MasterPass#2026"),
            ThemeMode::Light,
        );
        cfg.show_window = false;
        let exp = SecureExplorerWindow::create(cfg).expect("open explorer");
        let hwnd = exp.hwnd();
        assert!(!hwnd.is_null());

        // 1. IME context detached on creation, WM_SETFOCUS, and WM_INPUTLANGCHANGE.
        assert_eq!(
            query_ime_context_raw(hwnd),
            0,
            "CRT11-L01: Explorer must have detached IME context (ImmGetContext == 0) on creation"
        );
        // SAFETY: `hwnd` is a live Explorer window on this test thread.
        unsafe {
            let _ = SendMessageW(hwnd, WM_SETFOCUS, 0, 0);
            let _ = SendMessageW(hwnd, WM_INPUTLANGCHANGE, 0, 0);
        }
        assert_eq!(
            query_ime_context_raw(hwnd),
            0,
            "CRT11-L01: Explorer must remain IME-detached after WM_SETFOCUS & WM_INPUTLANGCHANGE"
        );

        // 2. WM_GETOBJECT and all 12 WM_IME_* messages return 0 and NEVER inject characters into
        //    PasswordPromptOverlay (including queued/sent WM_IME_KEYDOWN + pump; `CRT12-S2-01`).
        exp.state.borrow_mut().password_prompt = Some(PasswordPromptOverlay::new(
            explorer_ui::exp_prompt_unlock_master,
            Lang::Ru,
            PendingAuthAction::UnlockSession,
        ));
        // SAFETY: `hwnd` is a live Explorer window on this test thread.
        unsafe {
            assert_eq!(SendMessageW(hwnd, WM_GETOBJECT, 0, -4isize), 0);
            for ime_msg in ALL_BLOCKED_WM_IME_MSGS {
                assert_eq!(
                    SendMessageW(hwnd, ime_msg, usize::from(b'X'), 0),
                    0,
                    "CRT12-S2-01: Explorer must return 0 for IME message 0x{ime_msg:04X}"
                );
            }
            assert_eq!(SendMessageW(hwnd, WM_IME_KEYDOWN, 0x41, 0x001E_0001), 0);
            let _ = PostMessageW(hwnd, WM_IME_KEYDOWN, 0x41, 0x001E_0001);
        }
        pump_queued_window_messages(hwnd);
        assert_eq!(
            exp.state
                .borrow()
                .password_prompt
                .as_ref()
                .expect("overlay")
                .buffer
                .as_bytes(),
            b"",
            "CRT12-S2-01: WM_IME_* & queued WM_IME_KEYDOWN must NEVER enter PasswordPromptOverlay buffer"
        );

        // 3. Normal Latin & Cyrillic WM_CHAR input still works cleanly.
        // SAFETY: `hwnd` is a live Explorer window on this test thread.
        unsafe {
            let _ = SendMessageW(hwnd, WM_CHAR, usize::from(b'A'), 0);
            let _ = SendMessageW(hwnd, WM_CHAR, usize::from('Я' as u16), 0);
        }
        assert_eq!(
            exp.state
                .borrow()
                .password_prompt
                .as_ref()
                .expect("overlay")
                .buffer
                .as_bytes(),
            "AЯ".as_bytes(),
            "CRT11-L01: Normal Latin/Cyrillic WM_CHAR must continue working on Explorer"
        );

        exp.panic_close();
    }
}
