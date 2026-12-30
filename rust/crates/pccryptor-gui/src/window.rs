use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pccryptor_core::{
    decrypt_age_file_atomic, decrypt_sos_tfs1_extract_to_dir, decrypt_sos_tfs1_to_zip_atomic,
    decrypt_ssp1_file_atomic, detect_container_kind, is_reparse_or_symlink, original_display_name,
    path_asserts_authenticated_container, process_path, rar_unsupported_notice, read_dir_zeroizing,
    AgeDecryptCredentials, AgeX25519Identity, ArchiveFormat, BatchOptions, BatchSummary,
    ContainerKind, CryptoError, FileFormat, Lang, LegacyTfs1Policy, LockedBytes, OperationMode,
    PqVault, ProgressSnapshot, SymlinkPolicy, ZipLimits,
};
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, InvalidateRect, SetBkColor, SetTextColor, UpdateWindow, HDC, PAINTSTRUCT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, DRAWITEMSTRUCT, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
};
use windows_sys::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, GetKeyState, IsWindowEnabled, SetFocus, VK_CONTROL, VK_DELETE, VK_MENU,
    VK_RETURN, VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::Shell::{DragAcceptFiles, HDROP};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetDlgCtrlID,
    GetMessageW, GetWindowDisplayAffinity, GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW,
    GetWindowTextW, IsChild, IsWindow, IsWindowVisible, KillTimer, LoadCursorW, MoveWindow,
    PeekMessageW, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetTimer,
    SetWindowDisplayAffinity, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    TranslateMessage, BN_CLICKED, BS_OWNERDRAW, CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW,
    CW_USEDEFAULT, EN_CHANGE, ES_AUTOHSCROLL, GWLP_USERDATA, IDC_ARROW, MINMAXINFO, MSG, PM_REMOVE,
    SIZE_MINIMIZED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SW_HIDE, SW_SHOW, WA_INACTIVE,
    WDA_EXCLUDEFROMCAPTURE, WM_ACTIVATE, WM_APP, WM_CHAR, WM_CLOSE, WM_COMMAND, WM_CREATE,
    WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_DRAWITEM, WM_DROPFILES,
    WM_DWMSENDICONICLIVEPREVIEWBITMAP, WM_DWMSENDICONICTHUMBNAIL, WM_ENDSESSION, WM_ERASEBKGND,
    WM_GETMINMAXINFO, WM_KEYDOWN, WM_MOUSEWHEEL, WM_NCCREATE, WM_NCDESTROY, WM_PAINT,
    WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_SETFOCUS, WM_SETFONT, WM_SIZE, WM_SYSCOMMAND,
    WM_TIMER, WM_VSCROLL, WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_CHILD, WS_CLIPCHILDREN,
    WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use crate::app_icon::{
    load_app_icons, system_dpi, update_window_icons_for_dpi, DynamicWindowIcons,
};
use crate::companion::{
    companion_cmd, lock_companion_for_idle_by_hwnd, start_comp_encrypt_age_for_hwnd,
    CompanionConfirmFn, CompanionSnapshot, CompanionWindow, SharedPqVault,
};
use crate::dialogs::{
    confirm_yes_no, extract_dropped_path, path_to_wide_null, pick_folder, pick_open_file,
    pick_save_file, to_wide_null, wide_buf_to_path,
};
use crate::explorer_state::{detect_path_archive_candidate, safe_outer_label};
use crate::explorer_window::{ExplorerSnapshot, SecureExplorerConfig, SecureExplorerWindow};
use crate::fluent_icons::FluentIcon;
use crate::fluent_widgets::{
    draw_fluent_owner_button, install_button_hover_tracking, FluentBtnVariant, OwnerButtonSpec,
};
use crate::i18n_gui::{
    active_lang, decode_lang, errors_ui, main_ui, main_window_title, set_active_lang,
};
use crate::lang_popover::{
    LangPopover, LangPopoverOpenParams, LANG_CLOSED_FLAG_DEACTIVATE, LANG_CLOSED_FLAG_OVER_ANCHOR,
    WM_APP_LANG_CLOSED, WM_APP_LANG_SELECTED,
};
use crate::layout::{
    apply_vertical_scroll_bar, compute_next_vscroll_pos, main_banner_width, rect_h, rect_w,
    LayoutRects, DEFAULT_WINDOW_H, DEFAULT_WINDOW_W, MIN_WINDOW_H, MIN_WINDOW_W,
};
use crate::paint::{paint_window_surface, PaintSnapshot};
use crate::secure_field::{
    detach_ime_context, is_blocked_ime_msg, SecurePasswordField, WM_APP_PASSWORD_CHANGED,
    WM_APP_PASSWORD_SUBMIT, WM_APP_PASSWORD_TAB, WM_APP_PASSWORD_TRUNCATED, WM_INPUTLANGCHANGE,
};
use crate::state::{
    inspect_source_hint_for_lang, suggest_destination, BannerTone, OverwriteCheck, PreflightBegin,
    PreflightScanner, ShredSourceOption, SourceHint, ThemeMode,
};
use crate::theme::{apply_titlebar_theme, scale_px, ThemeResources};
use crate::viewer_security::{
    any_live_security_degraded, apply_dwm_anti_peek, backdate_shared_ui_activity_for_test,
    clear_any_owned_protected_clipboard, compose_live_security_banner_for_lang,
    has_owned_protected_clipboard, invalidate_dwm_iconic_bitmaps, is_session_lock_event,
    measure_wrapped_banner_box_height, paint_zero_trace_iconic_to_hdc, register_session_lock_watch,
    respond_dwm_iconic_thumbnail, respond_dwm_live_preview, scrub_ui_thread_stack,
    scrub_window_surface_black, shared_ui_idle_elapsed, touch_shared_ui_activity,
    unregister_session_lock_watch, ClipboardClearStatus, DwmAntiPeekStatus,
};

/// Win32 `PBT_APMSUSPEND` power-broadcast event (`0x0004`, `EXT-12`).
const PBT_APMSUSPEND_EVENT: WPARAM = 0x0004;
/// Win32 `SC_SCREENSAVE` (`0xF140`) and `SC_MONITORPOWER` (`0xF170`) masks (`CRT-18`).
const SC_SCREENSAVE_CMD: WPARAM = 0xF140;
const SC_MONITORPOWER_CMD: WPARAM = 0xF170;
use crate::viewer_window::{
    SecureViewerConfig, SecureViewerWindow, ViewerConfirmFn, ViewerSnapshot,
};

/// Control IDs exposed for Win32 command handling and live GUI integration tests.
pub mod control_id {
    pub const BTN_THEME: u16 = 101;
    pub const BTN_MODE_ENCRYPT: u16 = 102;
    pub const BTN_MODE_DECRYPT: u16 = 103;
    pub const BTN_FMT_TFS2: u16 = 104;
    pub const BTN_FMT_TFS1: u16 = 105;
    pub const EDIT_SOURCE: u16 = 106;
    pub const BTN_SRC_FILE: u16 = 107;
    pub const BTN_SRC_DIR: u16 = 108;
    pub const EDIT_DEST: u16 = 109;
    pub const BTN_DEST_PICK: u16 = 110;
    pub const FIELD_PASSWORD: u16 = 111;
    pub const BTN_TOGGLE_PW: u16 = 112;
    pub const FIELD_CONFIRM: u16 = 113;
    pub const BTN_START: u16 = 114;
    pub const BTN_CANCEL: u16 = 115;
    pub const BTN_VIEWER: u16 = 116;
    pub const BTN_COMPANION: u16 = 117;
    pub const BTN_CLEAR_ALL: u16 = 118;
    pub const CHK_SHRED_SOURCE: u16 = 119;
    pub const BTN_LANG: u16 = 120;
}

/// Static Russian caption for the Main Window opt-in shredder toggle (OFF by default).
pub const MAIN_SHRED_CHECKBOX_OFF_RU: &str = "[ ] Удалить исходный файл после проверки (шреддер)";
/// Static Russian caption for the Main Window opt-in shredder toggle when enabled.
pub const MAIN_SHRED_CHECKBOX_ON_RU: &str = "[✓] Удалить исходный файл после проверки (шреддер)";

const WM_APP_WORKER_DONE: u32 = WM_APP + 1;
const WM_APP_PREFLIGHT_DONE: u32 = WM_APP + 2;
const TIMER_PROGRESS_ID: usize = 1;
const TIMER_PROGRESS_MS: u32 = 50;
const TIMER_IDLE_LOCK_ID: usize = 2;
const TIMER_IDLE_LOCK_MS: u32 = 500;
const TIMER_STARTUP_SWEEP_ID: usize = 3;
const TIMER_STARTUP_SWEEP_MS: u32 = 40;
const MAIN_IDLE_LOCK_SECS: u64 = 300;
const MAIN_WINDOW_STYLE: u32 = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VSCROLL;
const SYNC_PREFLIGHT_ENTRY_BUDGET: usize = 500;
const SYNC_PREFLIGHT_TIME_BUDGET: Duration = Duration::from_millis(20);

const MAIN_WINDOW_CLASS: &[u16] = &[
    b'P' as u16,
    b'c' as u16,
    b'C' as u16,
    b'r' as u16,
    b'y' as u16,
    b'p' as u16,
    b't' as u16,
    b'o' as u16,
    b'r' as u16,
    b'M' as u16,
    b'a' as u16,
    b'i' as u16,
    b'n' as u16,
    b'W' as u16,
    b'n' as u16,
    b'd' as u16,
    0,
];

/// Optional override for the overwrite confirmation modal (used in live Win32 tests).
pub type OverwritePromptFn = Box<dyn Fn(&OverwriteCheck) -> bool>;
type SharedOverwritePrompt = Rc<dyn Fn(&OverwriteCheck) -> bool>;
/// Optional override for the post-verification shred confirmation modal (used in live Win32 tests).
pub type ShredConfirmPromptFn = Box<dyn Fn(&str) -> bool>;
type SharedShredConfirmPrompt = Rc<dyn Fn(&str) -> bool>;
/// Optional override for the legacy unauthenticated `TFS1` decryption confirmation modal (`CRT-03`).
pub type LegacyTfs1ConfirmFn = Box<dyn Fn(&Path) -> bool>;
type SharedLegacyTfs1Confirm = Rc<dyn Fn(&Path) -> bool>;

/// Visibility state of password fields reported in [`WindowSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordVisibility {
    Masked,
    Revealed,
}

impl PasswordVisibility {
    /// Returns `true` when password characters are currently shown in plaintext.
    #[must_use]
    pub const fn is_revealed(self) -> bool {
        matches!(self, Self::Revealed)
    }
}

/// Startup configuration for [`AppWindow`] and [`run_desktop_app`].
pub struct WindowConfig {
    pub initial_theme: ThemeMode,
    pub show_window: bool,
    pub quit_on_destroy: bool,
    pub overwrite_prompt: Option<OverwritePromptFn>,
    pub shred_confirm_prompt: Option<ShredConfirmPromptFn>,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            initial_theme: ThemeMode::Light,
            show_window: true,
            quit_on_destroy: true,
            overwrite_prompt: None,
            shred_confirm_prompt: None,
        }
    }
}

/// Read-only observable UI snapshot for diagnostics and live Win32 integration verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSnapshot {
    pub mode: OperationMode,
    pub format: FileFormat,
    pub shred_source_after_verify: ShredSourceOption,
    pub theme: ThemeMode,
    pub lang: Lang,
    pub dpi: u32,
    pub capture_protected: bool,
    pub password_visibility: PasswordVisibility,
    pub worker_running: bool,
    pub password_byte_len: usize,
    pub confirm_byte_len: usize,
    pub password_locked: bool,
    pub progress_permille: u32,
    pub source_hint_tone: BannerTone,
    pub source_hint_text: String,
    pub banner_tone: BannerTone,
    pub banner_text: String,
}

struct SecurityFlags {
    capture_protected: bool,
    dwm_anti_peek: DwmAntiPeekStatus,
    password_revealed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModalCloseState {
    Idle,
    DeferredAfterModal,
}

struct WindowLifecycle {
    quit_on_destroy: bool,
    programmatic_edit: bool,
    destroyed: bool,
    modal_depth: u32,
    modal_close: ModalCloseState,
}

impl WindowLifecycle {
    const fn is_modal_active(&self) -> bool {
        self.modal_depth > 0
    }
}

struct WorkerState {
    start_lock_epoch: u64,
    cancel: Arc<AtomicBool>,
    latest_progress: Arc<Mutex<Option<ProgressSnapshot>>>,
    result: Arc<Mutex<Option<Result<BatchSummary, CryptoError>>>>,
    handle: Option<JoinHandle<()>>,
}

struct PreflightWorkerState {
    source: PathBuf,
    destination: PathBuf,
    start_lock_epoch: u64,
    cancel: Arc<AtomicBool>,
    result: Arc<Mutex<Option<Result<OverwriteCheck, CryptoError>>>>,
    handle: Option<JoinHandle<()>>,
}

struct Controls {
    btn_theme: HWND,
    btn_lang: HWND,
    btn_mode_encrypt: HWND,
    btn_mode_decrypt: HWND,
    btn_companion: HWND,
    btn_fmt_tfs2: HWND,
    btn_fmt_tfs1: HWND,
    chk_shred_source: HWND,
    edit_source: HWND,
    btn_src_file: HWND,
    btn_src_dir: HWND,
    edit_dest: HWND,
    btn_dest_pick: HWND,
    field_password: SecurePasswordField,
    btn_toggle_pw: HWND,
    field_confirm: SecurePasswordField,
    btn_start: HWND,
    btn_viewer: HWND,
    btn_clear: HWND,
    btn_cancel: HWND,
}

#[derive(Clone, Copy)]
struct ControlHwnds {
    btn_theme: HWND,
    btn_lang: HWND,
    btn_mode_encrypt: HWND,
    btn_mode_decrypt: HWND,
    btn_companion: HWND,
    btn_fmt_tfs2: HWND,
    btn_fmt_tfs1: HWND,
    chk_shred_source: HWND,
    edit_source: HWND,
    btn_src_file: HWND,
    btn_src_dir: HWND,
    edit_dest: HWND,
    btn_dest_pick: HWND,
    field_password: HWND,
    btn_toggle_pw: HWND,
    field_confirm: HWND,
    btn_start: HWND,
    btn_viewer: HWND,
    btn_clear: HWND,
    btn_cancel: HWND,
}

impl Controls {
    const fn hwnds(&self) -> ControlHwnds {
        ControlHwnds {
            btn_theme: self.btn_theme,
            btn_lang: self.btn_lang,
            btn_mode_encrypt: self.btn_mode_encrypt,
            btn_mode_decrypt: self.btn_mode_decrypt,
            btn_companion: self.btn_companion,
            btn_fmt_tfs2: self.btn_fmt_tfs2,
            btn_fmt_tfs1: self.btn_fmt_tfs1,
            chk_shred_source: self.chk_shred_source,
            edit_source: self.edit_source,
            btn_src_file: self.btn_src_file,
            btn_src_dir: self.btn_src_dir,
            edit_dest: self.edit_dest,
            btn_dest_pick: self.btn_dest_pick,
            field_password: self.field_password.hwnd(),
            btn_toggle_pw: self.btn_toggle_pw,
            field_confirm: self.field_confirm.hwnd(),
            btn_start: self.btn_start,
            btn_viewer: self.btn_viewer,
            btn_clear: self.btn_clear,
            btn_cancel: self.btn_cancel,
        }
    }
}

struct AppState {
    hwnd: HWND,
    hinstance: HINSTANCE,
    mode: OperationMode,
    format: FileFormat,
    shred_source_after_verify: bool,
    theme: ThemeResources,
    dynamic_icons: DynamicWindowIcons,
    layout: LayoutRects,
    scroll_y: i32,
    content_height: i32,
    last_banner_min_h: i32,
    in_banner_resync: bool,
    controls: Option<Controls>,
    source_hint: SourceHint,
    progress_permille: u32,
    progress_tone: BannerTone,
    progress_text: String,
    banner_tone: BannerTone,
    banner_text: String,
    security: SecurityFlags,
    lifecycle: WindowLifecycle,
    overwrite_prompt: Option<SharedOverwritePrompt>,
    shred_confirm_prompt: Option<SharedShredConfirmPrompt>,
    legacy_tfs1_confirm: Option<SharedLegacyTfs1Confirm>,
    preflight: Option<PreflightWorkerState>,
    worker: Option<WorkerState>,
    active_viewer: Option<SecureViewerWindow>,
    active_explorer: Option<SecureExplorerWindow>,
    active_companion: Option<CompanionWindow>,
    active_lang_popover: Option<LangPopover>,
    lang_popover_gen: u32,
    lang_popover_consumed_gen: u32,
    lang_popover_deactivated: Option<(u32, Instant)>,
    pq_vault: SharedPqVault,
    show_child_viewer: bool,
    lock_epoch: u64,
    last_activity: Instant,
}

impl AppState {
    const fn is_worker_active(&self) -> bool {
        self.worker.is_some() || self.preflight.is_some()
    }

    const fn is_busy(&self) -> bool {
        self.is_worker_active() || self.lifecycle.is_modal_active()
    }

    const fn lang(&self) -> Lang {
        self.theme.lang
    }

    fn set_banner(&mut self, tone: BannerTone, text: &str) {
        let (composed_tone, composed_text) =
            compose_live_security_banner_for_lang(tone, text, self.theme.lang);
        self.banner_tone = composed_tone;
        self.banner_text = composed_text;
    }

    /// Dynamically composes the live status banner so WDA rejection and any runtime
    /// `VirtualLock` / Process-or-Thread DACL / startup-mitigation degradation persist across
    /// routine mode, format, shred, clear, and status updates (`CRT7-L05`).
    fn effective_banner(&self) -> (BannerTone, String) {
        let lang = self.theme.lang;
        if self.banner_tone == BannerTone::Error {
            return (BannerTone::Error, self.banner_text.clone());
        }
        if !self.security.capture_protected {
            let trimmed = self.banner_text.trim();
            let wda_msg = main_ui::wda_failed_banner(lang);
            let base = if trimmed.contains("WDA_EXCLUDEFROMCAPTURE") {
                trimmed.to_owned()
            } else if trimmed.is_empty() {
                String::from(wda_msg)
            } else {
                format!("{wda_msg} • {trimmed}")
            };
            return compose_live_security_banner_for_lang(BannerTone::Warning, &base, lang);
        }
        compose_live_security_banner_for_lang(self.banner_tone, &self.banner_text, lang)
    }
}

/// RAII guard marking a Win32 modal dialog loop as active so re-entrant mutating commands,
/// drag-and-drop, and password submits are rejected while keeping paint/resize/theme/close safe.
struct ModalGuard {
    state: Rc<RefCell<AppState>>,
}

impl ModalGuard {
    fn enter(state: &Rc<RefCell<AppState>>) -> Option<Self> {
        {
            let mut st = state.borrow_mut();
            if st.is_busy()
                || st.lifecycle.destroyed
                || st.lifecycle.modal_close == ModalCloseState::DeferredAfterModal
            {
                return None;
            }
            st.lifecycle.modal_depth = st.lifecycle.modal_depth.saturating_add(1);
        }
        Some(Self {
            state: Rc::clone(state),
        })
    }
}

impl Drop for ModalGuard {
    fn drop(&mut self) {
        let close_hwnd = {
            let mut st = self.state.borrow_mut();
            st.lifecycle.modal_depth = st.lifecycle.modal_depth.saturating_sub(1);
            if st.lifecycle.modal_depth == 0
                && st.lifecycle.modal_close == ModalCloseState::DeferredAfterModal
            {
                // Keep `DeferredAfterModal` sticky across `Drop` until `WM_CLOSE`/`WM_DESTROY`
                // executes so queued messages (`WM_APP_LANG_SELECTED`) cannot mutate state
                // during post-modal unwind (`CRT18-S3-01`).
                Some(st.hwnd)
            } else {
                None
            }
        };
        if let Some(hwnd) = close_hwnd {
            if !hwnd.is_null() {
                // SAFETY: Posts deferred `WM_CLOSE` once `modal_depth` unwinds to 0 with zero
                // `RefCell` borrows held so main owner HWND is never destroyed mid-modal
                // (`KB-09-R6-03`).
                unsafe {
                    if IsWindow(hwnd) != 0 {
                        let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    }
                }
            }
        }
    }
}

struct CreateWindowInit {
    state: Option<Rc<RefCell<AppState>>>,
}

/// Owned handle to a live native Win32 `PcCryptor` main window.
///
/// Guarantees deterministic cancellation, secret zeroization, and window destruction on [`Drop`].
pub struct AppWindow {
    hwnd: HWND,
}

impl AppWindow {
    /// Creates and initializes a native Win32 `PcCryptor` window with Per-Monitor DPI V2,
    /// Drag & Drop, and `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` using the active locale.
    ///
    /// # Errors
    /// Returns an error description if Win32 window registration or creation fails.
    pub fn create(config: WindowConfig) -> Result<Self, &'static str> {
        Self::create_with_lang(config, active_lang())
    }

    /// Creates and initializes a native Win32 `PcCryptor` window pinned to explicit `lang`.
    ///
    /// # Errors
    /// Returns an error description if Win32 window registration or creation fails.
    pub fn create_with_lang(config: WindowConfig, lang: Lang) -> Result<Self, &'static str> {
        set_active_lang(lang);
        init_win32_process();
        // SAFETY: Passing null returns the current executable module handle.
        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        SecurePasswordField::register_class(hinstance);
        LangPopover::register_class(hinstance);
        register_main_class(hinstance);

        let initial_dpi = 96u32;
        let theme = ThemeResources::new_for_lang(config.initial_theme, initial_dpi, lang);
        let layout = LayoutRects::compute(
            DEFAULT_WINDOW_W,
            DEFAULT_WINDOW_H,
            initial_dpi,
            OperationMode::Encrypt,
        );
        let state = Rc::new(RefCell::new(AppState {
            hwnd: ptr::null_mut(),
            hinstance,
            mode: OperationMode::Encrypt,
            format: FileFormat::Tfs2,
            shred_source_after_verify: false,
            theme,
            dynamic_icons: DynamicWindowIcons::default(),
            layout,
            scroll_y: 0,
            content_height: layout.content_height,
            last_banner_min_h: 0,
            in_banner_resync: false,
            controls: None,
            source_hint: inspect_source_hint_for_lang(Path::new(""), OperationMode::Encrypt, lang),
            progress_permille: 0,
            progress_tone: BannerTone::Accent,
            progress_text: String::from(main_ui::ready_text(lang)),
            banner_tone: BannerTone::Neutral,
            banner_text: String::from(main_ui::initial_banner(lang)),
            security: SecurityFlags {
                capture_protected: false,
                dwm_anti_peek: DwmAntiPeekStatus::default(),
                password_revealed: false,
            },
            lifecycle: WindowLifecycle {
                quit_on_destroy: config.quit_on_destroy,
                programmatic_edit: false,
                destroyed: false,
                modal_depth: 0,
                modal_close: ModalCloseState::Idle,
            },
            overwrite_prompt: config.overwrite_prompt.map(Rc::from),
            shred_confirm_prompt: config.shred_confirm_prompt.map(Rc::from),
            legacy_tfs1_confirm: None,
            preflight: None,
            worker: None,
            active_viewer: None,
            active_explorer: None,
            active_companion: None,
            active_lang_popover: None,
            lang_popover_gen: 0,
            lang_popover_consumed_gen: 0,
            lang_popover_deactivated: None,
            pq_vault: Rc::new(RefCell::new(None)),
            show_child_viewer: config.show_window,
            lock_epoch: 0,
            last_activity: {
                touch_shared_ui_activity();
                Instant::now()
            },
        }));
        let mut init = CreateWindowInit { state: Some(state) };

        let title_w = to_wide_null(main_window_title(lang));
        let (outer_w, outer_h) =
            outer_size_for_client(DEFAULT_WINDOW_W, DEFAULT_WINDOW_H, initial_dpi);

        // SAFETY: `init` remains alive on the stack throughout synchronous `CreateWindowExW`.
        // Ownership moves into `GWLP_USERDATA` in `WM_NCCREATE` and is reclaimed once in
        // `WM_NCDESTROY`, eliminating any double-free or leak on creation failure.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                MAIN_WINDOW_CLASS.as_ptr(),
                title_w.as_ptr(),
                MAIN_WINDOW_STYLE,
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
            return Err("CreateWindowExW failed");
        }

        let app = Self { hwnd };
        app.initialize_after_create(config.show_window);
        Ok(app)
    }

    fn initialize_after_create(&self, show_window: bool) {
        detach_ime_context(self.hwnd);
        // SAFETY: `self.hwnd` is a valid top-level HWND created on this thread.
        unsafe {
            DragAcceptFiles(self.hwnd, 1);
        }
        let captured = enable_capture_protection(self.hwnd);
        let dwm_status = apply_dwm_anti_peek(self.hwnd);
        // SAFETY: `GetDpiForWindow` returns current monitor DPI for `self.hwnd`.
        let actual_dpi = unsafe { GetDpiForWindow(self.hwnd) }.max(96);

        if let Some(state) = clone_state(self.hwnd) {
            let (need_dpi_rebuild, mode) = {
                let mut st = state.borrow_mut();
                st.security.capture_protected = captured;
                st.security.dwm_anti_peek = dwm_status;
                if !captured {
                    // CRT-29: Surface fail-closed warning & block password reveal when WDA fails.
                    let wda_msg = main_ui::wda_failed_banner(st.lang());
                    st.set_banner(BannerTone::Warning, wda_msg);
                } else if any_live_security_degraded() {
                    // CRT-01 / CRT5-01 / CRT6-L02 / CRT6-L05: Independently compose all active
                    // VirtualLock, Process/Thread DACL, and startup-mitigation warnings.
                    st.set_banner(BannerTone::Warning, "");
                }
                (actual_dpi != st.theme.dpi, st.theme.mode)
            };
            if need_dpi_rebuild {
                let lang = state.borrow().lang();
                rebuild_theme(&state, mode, actual_dpi, lang);
                let scaled_w = scale_px(DEFAULT_WINDOW_W, actual_dpi);
                let scaled_h = scale_px(DEFAULT_WINDOW_H, actual_dpi);
                let (outer_w, outer_h) = outer_size_for_client(scaled_w, scaled_h, actual_dpi);
                // SAFETY: Borrow dropped strictly before `SetWindowPos`.
                unsafe {
                    let _ = SetWindowPos(
                        self.hwnd,
                        ptr::null_mut(),
                        0,
                        0,
                        outer_w,
                        outer_h,
                        SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE,
                    );
                }
            }
            if actual_dpi != system_dpi() {
                update_window_icons_for_dpi(self.hwnd, actual_dpi, |big, small| {
                    state
                        .try_borrow_mut()
                        .ok()
                        .map(|mut st| st.dynamic_icons.replace_handles(big, small))
                });
            }
            apply_titlebar_theme(self.hwnd, mode);
            sync_controls_and_layout(&state);
        }

        if show_window {
            // SAFETY: Shows and paints the window on the owning UI thread with zero borrows held.
            unsafe {
                let _ = ShowWindow(self.hwnd, SW_SHOW);
                let _ = UpdateWindow(self.hwnd);
            }
        }
        // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned during
        // `CreateWindowExW` / DWM / WTS / IMM / `ShowWindow` initialization.
        let _ = pccryptor_core::sweep_process_threads_dacl();
    }

    /// Returns the native Win32 handle of the main window.
    #[must_use]
    pub const fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Renders the main window client surface directly into a caller-provided GDI `HDC` for
    /// in-process visual verification suites (`CRT6-M2`), without exposing client pixels through
    /// external Win32 `WM_PRINT` / `WM_PRINTCLIENT` messages.
    ///
    /// # Safety
    /// `hdc` must be a valid writable Win32 GDI device context matching the window client bounds.
    pub unsafe fn render_client_to_hdc(&self, hdc: HDC) {
        if let Some(state) = clone_state(self.hwnd) {
            paint_window_to_hdc(&state, self.hwnd, hdc);
        }
    }

    /// Returns a read-only snapshot of current GUI state (safe for diagnostics & tests).
    #[must_use]
    pub fn snapshot(&self) -> Option<WindowSnapshot> {
        let state = clone_state(self.hwnd)?;
        let st = state.borrow();
        let (pw_len, cf_len, pw_locked) = st.controls.as_ref().map_or((0, 0, false), |c| {
            (
                c.field_password.byte_len(),
                c.field_confirm.byte_len(),
                c.field_password.is_locked(),
            )
        });
        let (banner_tone, banner_text) = st.effective_banner();
        Some(WindowSnapshot {
            mode: st.mode,
            format: st.format,
            shred_source_after_verify: ShredSourceOption::from_bool(st.shred_source_after_verify),
            theme: st.theme.mode,
            lang: st.theme.lang,
            dpi: st.theme.dpi,
            capture_protected: st.security.capture_protected,
            password_visibility: if st.security.password_revealed {
                PasswordVisibility::Revealed
            } else {
                PasswordVisibility::Masked
            },
            worker_running: st.is_worker_active(),
            password_byte_len: pw_len,
            confirm_byte_len: cf_len,
            password_locked: pw_locked,
            progress_permille: st.progress_permille,
            source_hint_tone: st.source_hint.tone,
            source_hint_text: st.source_hint.text.clone(),
            banner_tone,
            banner_text,
        })
    }

    /// Programmatically sets the source path (triggering inspection & destination auto-suggest).
    pub fn set_source_path(&self, path: &Path) {
        if let Some(state) = clone_state(self.hwnd) {
            apply_selected_source(&state, path);
        }
    }

    /// Programmatically sets the destination path.
    pub fn set_destination_path(&self, path: &Path) {
        if let Some(state) = clone_state(self.hwnd) {
            let dest_hwnd = state.borrow().controls.as_ref().map(|c| c.edit_dest);
            if let Some(hwnd) = dest_hwnd {
                set_edit_path(&state, hwnd, path);
            }
        }
    }

    /// Programmatically types characters into the primary password field via real `WM_CHAR`.
    pub fn type_password(&self, text: &str) {
        let Some(pw_hwnd) = self.password_field_hwnd() else {
            return;
        };
        for ch in text.chars() {
            SecurePasswordField::send_char_to_hwnd(pw_hwnd, ch);
        }
    }

    /// Programmatically types characters into the confirmation password field via real `WM_CHAR`.
    pub fn type_confirm_password(&self, text: &str) {
        let Some(cf_hwnd) = self.confirm_field_hwnd() else {
            return;
        };
        for ch in text.chars() {
            SecurePasswordField::send_char_to_hwnd(cf_hwnd, ch);
        }
    }

    /// Returns the HWND of the primary `SecurePasswordField` (for security scraping tests).
    #[must_use]
    pub fn password_field_hwnd(&self) -> Option<HWND> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .controls
            .as_ref()
            .map(|c| c.field_password.hwnd());
        res
    }

    /// Returns the HWND of the confirmation `SecurePasswordField`.
    #[must_use]
    pub fn confirm_field_hwnd(&self) -> Option<HWND> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .controls
            .as_ref()
            .map(|c| c.field_confirm.hwnd());
        res
    }

    /// Switches the live UI locale instantaneously across Main Window and any open child windows
    /// (`0` disk writes, `0` registry writes).
    pub fn set_language(&self, lang: Lang) {
        if let Some(state) = clone_state(self.hwnd) {
            apply_language(&state, lang);
        }
    }

    /// Returns the live HWND of `BTN_LANG` (for IME isolation and visual layout verification).
    #[must_use]
    pub fn btn_lang_hwnd(&self) -> Option<HWND> {
        let state = clone_state(self.hwnd)?;
        let res = state.borrow().controls.as_ref().map(|c| c.btn_lang);
        res
    }

    /// Returns the live HWND of the active `LangPopover` when open.
    #[must_use]
    pub fn lang_popover_hwnd(&self) -> Option<HWND> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .active_lang_popover
            .as_ref()
            .filter(|p| p.is_open())
            .map(LangPopover::hwnd);
        res
    }

    /// Renders the currently open `LangPopover` directly into `hdc` for visual evidence capture.
    ///
    /// # Safety
    /// `hdc` must be a valid writable Win32 GDI device context matching the popover client bounds.
    pub unsafe fn render_lang_popover_to_hdc(&self, hdc: HDC) -> bool {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref pop) = state.borrow().active_lang_popover {
                if pop.is_open() {
                    // SAFETY: Caller guarantees valid `hdc`.
                    unsafe {
                        pop.render_client_to_hdc(hdc);
                    }
                    return true;
                }
            }
        }
        false
    }

    /// Triggers a button command (`control_id::*`) via real synchronous `WM_COMMAND` (`BN_CLICKED`).
    pub fn click_control(&self, id: u16) {
        // SAFETY: Dispatches a real `WM_COMMAND` (`BN_CLICKED = 0`) message to this live window.
        unsafe {
            let _ = SendMessageW(self.hwnd, WM_COMMAND, usize::from(id), 0);
        }
    }

    /// Simulates `WM_WTSSESSION_CHANGE(WTS_SESSION_LOCK)` on the live Main Window (`EXT-04`).
    pub fn trigger_session_lock(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches `WM_WTSSESSION_CHANGE` with `WTS_SESSION_LOCK (0x7)` to live HWND.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
            }
        }
    }

    /// Installs a custom confirmation hook for legacy unauthenticated `TFS1` decryption (`CRT-03`).
    pub fn set_legacy_tfs1_confirm_prompt(&self, prompt: Option<LegacyTfs1ConfirmFn>) {
        if let Some(state) = clone_state(self.hwnd) {
            state.borrow_mut().legacy_tfs1_confirm = prompt.map(Rc::from);
        }
    }

    /// Forces Main-local 300 s idle expiry WITHOUT backdating process-wide shared UI activity,
    /// then triggers a live `WM_TIMER` tick (`KB-14-01`).
    pub fn force_main_only_idle_tick_now(&self) {
        if let Some(state) = clone_state(self.hwnd) {
            let mut st = state.borrow_mut();
            if let Some(past) =
                Instant::now().checked_sub(Duration::from_secs(MAIN_IDLE_LOCK_SECS + 5))
            {
                st.last_activity = past;
            }
        }
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches real `WM_TIMER` tick for idle auto-lock on live HWND.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_TIMER, TIMER_IDLE_LOCK_ID, 0);
                }
            }
        }
    }

    /// Forces 300 s whole-app idle auto-lock expiry and triggers a live `WM_TIMER` tick (`CRT-18`, `KB-14-01`).
    pub fn force_idle_lock_timeout_now(&self) {
        backdate_shared_ui_activity_for_test(Duration::from_secs(MAIN_IDLE_LOCK_SECS + 5));
        self.force_main_only_idle_tick_now();
    }

    /// Forces Companion-local 300 s idle expiry WITHOUT backdating process-wide shared UI activity
    /// on the currently open Companion window (`KB-14-01`).
    pub fn force_companion_only_idle_tick_now(&self) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref comp) = state.borrow().active_companion {
                comp.force_comp_only_idle_tick_now();
            }
        }
    }

    /// Forces 300 s whole-app idle auto-lock expiry on the currently open Companion window (`KB-14-01`).
    pub fn force_companion_idle_lock_timeout_now(&self) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref comp) = state.borrow().active_companion {
                comp.force_idle_lock_timeout_now();
            }
        }
    }

    /// Returns the byte length of the currently open Companion window's password field.
    #[must_use]
    pub fn companion_password_byte_len(&self) -> usize {
        clone_state(self.hwnd).map_or(0, |s| {
            s.borrow()
                .active_companion
                .as_ref()
                .map_or(0, CompanionWindow::password_byte_len)
        })
    }

    /// Returns whether the currently open Companion window holds an active clipboard receipt.
    #[must_use]
    pub fn companion_has_clipboard_receipt(&self) -> bool {
        clone_state(self.hwnd).is_some_and(|s| {
            s.borrow()
                .active_companion
                .as_ref()
                .is_some_and(CompanionWindow::has_clipboard_receipt)
        })
    }

    /// Pumps all currently queued Win32 messages on the UI thread without blocking, including
    /// keyboard `Tab`/`Shift+Tab`/`Enter` routing identical to [`run_desktop_app`].
    pub fn pump_pending_messages(&self) {
        let mut msg = zero_msg();
        // SAFETY: Standard non-blocking Win32 message drain on the owning UI thread.
        unsafe {
            while PeekMessageW(ptr::from_mut(&mut msg), ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                dispatch_app_message(self.hwnd, &msg);
            }
        }
    }

    /// Returns the HWND of the currently open Secure Viewer window, if alive.
    #[must_use]
    pub fn viewer_hwnd(&self) -> Option<HWND> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .active_viewer
            .as_ref()
            .map(SecureViewerWindow::hwnd)
            .filter(|h| {
                // SAFETY: Verifies Viewer HWND is still a live Win32 window.
                !h.is_null() && unsafe { IsWindow(*h) != 0 }
            });
        res
    }

    /// Installs a custom confirmation hook on the currently open Secure Viewer (for live tests).
    pub fn set_viewer_confirm_prompt(&self, prompt: Option<ViewerConfirmFn>) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref viewer) = state.borrow().active_viewer {
                viewer.set_confirm_prompt(prompt);
            }
        }
    }

    /// Dispatches a command (`viewer_cmd::*`) to the currently open Secure Viewer outside `AppState`.
    pub fn viewer_click_command(&self, cmd_id: u16) {
        if let Some(vhwnd) = self.viewer_hwnd() {
            // SAFETY: Dispatches `WM_COMMAND` to live Viewer HWND with zero `AppState` borrow held.
            unsafe {
                if IsWindow(vhwnd) != 0 {
                    let _ = SendMessageW(vhwnd, WM_COMMAND, usize::from(cmd_id), 0);
                }
            }
        }
    }

    /// Sends a character (`WM_CHAR`) to the currently open Secure Viewer outside `AppState`.
    pub fn viewer_send_char(&self, ch: char) {
        if let Some(vhwnd) = self.viewer_hwnd() {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                // SAFETY: Dispatches `WM_CHAR` to live Viewer HWND with zero `AppState` borrow held.
                unsafe {
                    if IsWindow(vhwnd) != 0 {
                        let _ = SendMessageW(vhwnd, WM_CHAR, usize::from(*unit), 0);
                    }
                }
            }
        }
    }

    /// Returns a read-only snapshot of the currently open Secure Viewer window, if any.
    #[must_use]
    pub fn viewer_snapshot(&self) -> Option<ViewerSnapshot> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .active_viewer
            .as_ref()
            .map(SecureViewerWindow::snapshot);
        res
    }

    /// Returns the shared in-memory `SendOtherSocials` PQ vault handle (for companion/viewer tests).
    #[must_use]
    pub fn pq_vault_slot(&self) -> Option<SharedPqVault> {
        let state = clone_state(self.hwnd)?;
        let slot = Rc::clone(&state.borrow().pq_vault);
        Some(slot)
    }

    /// Returns the HWND of the currently open `SendOtherSocials` Companion window, if any.
    #[must_use]
    pub fn companion_hwnd(&self) -> Option<HWND> {
        active_companion_hwnd(self.hwnd)
    }

    /// Returns a read-only snapshot of the currently open `SendOtherSocials` Companion window.
    #[must_use]
    pub fn companion_snapshot(&self) -> Option<CompanionSnapshot> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .active_companion
            .as_ref()
            .map(CompanionWindow::snapshot);
        res
    }

    /// Closes and wipes any active child Secure Viewer window (modal-safe, `EXT-R5-02`).
    pub fn close_active_viewer(&self) {
        if let Some(state) = clone_state(self.hwnd) {
            let (prev_viewer, modal_viewer_hwnd) = {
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
            if let Some(v) = prev_viewer {
                v.panic_close();
            } else if let Some(vhwnd) = modal_viewer_hwnd {
                // SAFETY: Requests modal-safe wipe & deferred `WM_CLOSE` outside `AppState` borrow.
                unsafe {
                    if !vhwnd.is_null() && IsWindow(vhwnd) != 0 {
                        let _ = SendMessageW(vhwnd, WM_CLOSE, 0, 0);
                    }
                }
            }
        }
    }

    /// Returns the live Win32 HWND of the currently open Secure Explorer window, if any.
    #[must_use]
    pub fn explorer_hwnd(&self) -> Option<HWND> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .active_explorer
            .as_ref()
            .map(SecureExplorerWindow::hwnd);
        res
    }

    /// Returns a read-only snapshot of the currently open Secure Explorer window, if any.
    #[must_use]
    pub fn explorer_snapshot(&self) -> Option<ExplorerSnapshot> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .active_explorer
            .as_ref()
            .map(SecureExplorerWindow::snapshot);
        res
    }

    /// Returns the live HWND of a child Secure Viewer opened from the active Explorer, if any.
    #[must_use]
    pub fn explorer_viewer_hwnd(&self) -> Option<HWND> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .active_explorer
            .as_ref()
            .and_then(SecureExplorerWindow::viewer_hwnd);
        res
    }

    /// Returns a read-only snapshot of a child Secure Viewer opened from the active Explorer.
    #[must_use]
    pub fn explorer_viewer_snapshot(&self) -> Option<ViewerSnapshot> {
        let state = clone_state(self.hwnd)?;
        let res = state
            .borrow()
            .active_explorer
            .as_ref()
            .and_then(SecureExplorerWindow::viewer_snapshot);
        res
    }

    /// Installs a custom confirmation hook on the active Secure Explorer window (for live tests).
    pub fn set_explorer_confirm_prompt(&self, prompt: Option<ViewerConfirmFn>) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref ex) = state.borrow().active_explorer {
                ex.set_confirm_prompt(prompt);
            }
        }
    }

    /// Activates the currently selected row in the active Secure Explorer window.
    pub fn explorer_activate_selected(&self) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref ex) = state.borrow().active_explorer {
                ex.activate_selected();
            }
        }
    }

    /// Submits an open password prompt in the active Secure Explorer window.
    pub fn explorer_submit_password_prompt(&self, password: &str, remember_in_session: bool) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref ex) = state.borrow().active_explorer {
                ex.submit_password_prompt(password, remember_in_session);
            }
        }
    }

    /// Triggers focus-loss Privacy Curtain on the active Secure Explorer window.
    pub fn explorer_trigger_focus_loss(&self) {
        if let Some(eh) = self.explorer_hwnd() {
            // SAFETY: Sends `WM_ACTIVATE(WA_INACTIVE)` strictly outside `AppState` borrow.
            unsafe {
                if IsWindow(eh) != 0 {
                    let _ = SendMessageW(eh, WM_ACTIVATE, WA_INACTIVE as usize, 0);
                }
            }
        }
    }

    /// Dispatches a command (`viewer_cmd::*`) to the child Secure Viewer inside the active Explorer.
    pub fn explorer_viewer_click_command(&self, cmd_id: u16) {
        if let Some(vh) = self.explorer_viewer_hwnd() {
            // SAFETY: Dispatches `WM_COMMAND` to live Explorer-owned Viewer strictly outside `AppState` borrow.
            unsafe {
                if IsWindow(vh) != 0 {
                    let _ = SendMessageW(vh, WM_COMMAND, usize::from(cmd_id), 0);
                }
            }
        }
    }

    /// Triggers focus-loss Privacy Curtain on the child Secure Viewer inside the active Explorer.
    pub fn explorer_viewer_trigger_focus_loss(&self) {
        if let Some(vh) = self.explorer_viewer_hwnd() {
            // SAFETY: Sends `WM_ACTIVATE(WA_INACTIVE)` strictly outside `AppState` borrow.
            unsafe {
                if IsWindow(vh) != 0 {
                    let _ = SendMessageW(vh, WM_ACTIVATE, WA_INACTIVE as usize, 0);
                }
            }
        }
    }

    /// Forces clipboard expiry and timer tick on the child Secure Viewer inside the active Explorer.
    pub fn explorer_viewer_force_clipboard_timeout_now(&self) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref ex) = state.borrow().active_explorer {
                ex.viewer_force_clipboard_timeout_now();
            }
        }
    }

    /// Returns the current text in the «Источник» path field (non-secret path only).
    #[must_use]
    pub fn source_path_text(&self) -> PathBuf {
        clone_state(self.hwnd)
            .and_then(|s| s.borrow().controls.as_ref().map(|c| c.edit_source))
            .map_or_else(PathBuf::new, read_edit_path)
    }

    /// Returns the current text in the «Куда сохранить» path field (non-secret path only).
    #[must_use]
    pub fn dest_path_text(&self) -> PathBuf {
        clone_state(self.hwnd)
            .and_then(|s| s.borrow().controls.as_ref().map(|c| c.edit_dest))
            .map_or_else(PathBuf::new, read_edit_path)
    }

    /// Returns whether the child control with `id` (`control_id::*`) is currently enabled.
    #[must_use]
    pub fn is_control_enabled(&self, id: u16) -> bool {
        if self.hwnd.is_null() {
            return false;
        }
        // SAFETY: Queries child HWND and enabled state on owning UI thread.
        unsafe {
            let ctl =
                windows_sys::Win32::UI::WindowsAndMessaging::GetDlgItem(self.hwnd, i32::from(id));
            !ctl.is_null() && IsWindowEnabled(ctl) != 0
        }
    }

    /// Installs a custom confirmation hook on the currently open Companion window (for live tests).
    pub fn set_companion_confirm_prompt(&self, prompt: Option<CompanionConfirmFn>) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref comp) = state.borrow().active_companion {
                comp.set_confirm_prompt(prompt);
            }
        }
    }

    /// Types password text into the currently open Companion window's locked password field.
    pub fn type_companion_password(&self, text: &str) {
        if let Some(state) = clone_state(self.hwnd) {
            if let Some(ref comp) = state.borrow().active_companion {
                comp.type_password(text);
            }
        }
    }

    /// Triggers a command on the currently open Companion window (`companion_cmd::*`).
    pub fn click_companion_command(&self, id: u16) {
        if let Some(comp_hwnd) = self.companion_hwnd() {
            // SAFETY: Dispatches `WM_COMMAND` to live Companion HWND with zero `AppState` borrow held.
            unsafe {
                if IsWindow(comp_hwnd) != 0 {
                    let _ = SendMessageW(comp_hwnd, WM_COMMAND, usize::from(id), 0);
                }
            }
        }
    }

    /// Starts Companion `.age` encryption on the currently open Companion window strictly outside
    /// any `AppState` `RefCell` borrow so re-entrant `MainWindow` messages during modals stay safe.
    #[must_use]
    pub fn start_companion_encrypt_age_to(&self, src: &Path, dst: &Path) -> bool {
        let Some(comp_hwnd) = self.companion_hwnd() else {
            return false;
        };
        start_comp_encrypt_age_for_hwnd(comp_hwnd, src, dst)
    }

    /// Returns whether any child window (`active_viewer`, `active_explorer`, `active_companion`) is open.
    #[must_use]
    pub fn has_active_child_windows(&self) -> bool {
        clone_state(self.hwnd).is_some_and(|s| {
            let st = s.borrow();
            st.active_viewer
                .as_ref()
                .is_some_and(|v| !v.snapshot().closed)
                || st
                    .active_explorer
                    .as_ref()
                    .is_some_and(|e| !e.snapshot().closed)
                || st
                    .active_companion
                    .as_ref()
                    .is_some_and(|c| !c.snapshot().closed)
        })
    }

    /// Closes and wipes any active child Secure Explorer window immediately.
    pub fn close_active_explorer(&self) {
        if let Some(state) = clone_state(self.hwnd) {
            let explorer = state.borrow_mut().active_explorer.take();
            if let Some(ex) = explorer {
                ex.panic_close();
            }
        }
    }

    /// Sends `WM_CLOSE` to deterministically cancel/join any worker, zeroize secrets, and destroy.
    pub fn close(mut self) {
        self.close_internal();
    }

    fn close_internal(&mut self) {
        let hwnd = self.hwnd;
        self.hwnd = ptr::null_mut();
        if hwnd.is_null() {
            return;
        }
        // SAFETY: Only send `WM_CLOSE` if the HWND is still a live Win32 window.
        unsafe {
            if IsWindow(hwnd) != 0 {
                let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

impl Drop for AppWindow {
    fn drop(&mut self) {
        self.close_internal();
    }
}

/// Runs the native Windows desktop application message loop until the user closes the window.
///
/// # Errors
/// Returns a non-zero exit code if window initialization fails.
pub fn run_desktop_app(config: WindowConfig) -> Result<(), i32> {
    let app = AppWindow::create(config).map_err(|_| 1)?;
    let main_hwnd = app.hwnd();
    let mut msg = zero_msg();
    // SAFETY: Standard Win32 UI message loop with keyboard `Tab`/`Shift+Tab`/`Enter` handling.
    unsafe {
        while GetMessageW(ptr::from_mut(&mut msg), ptr::null_mut(), 0, 0) > 0 {
            dispatch_app_message(main_hwnd, &msg);
        }
    }
    Ok(())
}

fn active_companion_hwnd(main_hwnd: HWND) -> Option<HWND> {
    let state = clone_state(main_hwnd)?;
    let res = state
        .borrow()
        .active_companion
        .as_ref()
        .map(CompanionWindow::hwnd)
        .filter(|h| {
            // SAFETY: Verifies Companion HWND is still a live Win32 window.
            !h.is_null() && unsafe { IsWindow(*h) != 0 }
        });
    res
}

fn dispatch_app_message(main_hwnd: HWND, msg: &MSG) {
    let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
    if msg.message == WM_KEYDOWN {
        let vk = u16::try_from(msg.wParam & 0xFFFF).unwrap_or(0);
        let ctrl_shift = is_key_down(VK_CONTROL) && is_key_down(VK_SHIFT) && !is_key_down(VK_MENU);
        if is_window_or_child(main_hwnd, msg.hwnd) {
            if vk == VK_TAB {
                if let Some(state) = clone_state(main_hwnd) {
                    handle_tab_navigation(&state, is_key_down(VK_SHIFT));
                }
                return;
            }
            if vk == VK_RETURN {
                if let Some(state) = clone_state(main_hwnd) {
                    handle_enter_key(&state, msg.hwnd);
                }
                return;
            }
            if vk == VK_DELETE && ctrl_shift {
                if let Some(state) = clone_state(main_hwnd) {
                    clean_slate_clear(&state);
                }
                return;
            }
        } else if vk == VK_DELETE && ctrl_shift {
            if let Some(comp_hwnd) = active_companion_hwnd(main_hwnd) {
                if is_window_or_child(comp_hwnd, msg.hwnd) {
                    // Intercept `Ctrl+Shift+Delete` for CompanionWindow even when `field_pw` or
                    // any child `BUTTON` holds focus (`KB-08-05`).
                    // SAFETY: Dispatches local Companion `BTN_CLEAR_ALL` command with zero borrows.
                    unsafe {
                        let _ = SendMessageW(
                            comp_hwnd,
                            WM_COMMAND,
                            usize::from(companion_cmd::BTN_CLEAR_ALL),
                            0,
                        );
                    }
                    return;
                }
            }
        }
    }
    // SAFETY: Standard Win32 translation & dispatch with zero `RefCell` borrows held.
    unsafe {
        let _ = TranslateMessage(ptr::from_ref(msg));
        let _ = DispatchMessageW(ptr::from_ref(msg));
    }
}

fn is_window_or_child(main_hwnd: HWND, target: HWND) -> bool {
    if main_hwnd.is_null() || target.is_null() {
        return false;
    }
    if target == main_hwnd {
        return true;
    }
    // SAFETY: `IsChild` safely queries parent-child relationship for live HWNDs.
    unsafe { IsChild(main_hwnd, target) != 0 }
}

fn is_key_down(vk: u16) -> bool {
    // SAFETY: `GetKeyState` is safe for any virtual-key code on the UI thread.
    let state = unsafe { GetKeyState(i32::from(vk)) };
    (state.cast_unsigned() & 0x8000) != 0
}

fn init_win32_process() {
    // SAFETY: Enabling Per-Monitor DPI awareness V2 and standard common controls once at startup.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: u32::try_from(core::mem::size_of::<INITCOMMONCONTROLSEX>()).unwrap_or(8),
            dwICC: ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(ptr::from_ref(&icc));
    }
}

fn register_main_class(hinstance: HINSTANCE) {
    let (h_icon, h_icon_sm) = load_app_icons(hinstance);
    let wc = WNDCLASSEXW {
        cbSize: u32::try_from(core::mem::size_of::<WNDCLASSEXW>()).unwrap_or(80),
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(main_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: h_icon,
        // SAFETY: Standard system arrow cursor.
        hCursor: unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) },
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: MAIN_WINDOW_CLASS.as_ptr(),
        hIconSm: h_icon_sm,
    };
    // SAFETY: `wc` is valid and `MAIN_WINDOW_CLASS` is statically NUL-terminated.
    unsafe {
        let _ = RegisterClassExW(ptr::from_ref(&wc));
    }
}

fn enable_capture_protection(hwnd: HWND) -> bool {
    // SAFETY: Applies `WDA_EXCLUDEFROMCAPTURE` and verifies the OS honored the request.
    unsafe {
        if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) == 0 {
            return false;
        }
        let mut actual = 0u32;
        GetWindowDisplayAffinity(hwnd, ptr::from_mut(&mut actual)) != 0
            && actual == WDA_EXCLUDEFROMCAPTURE
    }
}

fn outer_size_for_client(client_w: i32, client_h: i32, dpi: u32) -> (i32, i32) {
    let mut r = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    // SAFETY: `AdjustWindowRectExForDpi` computes exact DPI-aware non-client chrome dimensions.
    unsafe {
        let _ =
            AdjustWindowRectExForDpi(ptr::from_mut(&mut r), MAIN_WINDOW_STYLE, 0, 0, dpi.max(96));
    }
    (rect_w(r), rect_h(r))
}

const fn zero_msg() -> MSG {
    MSG {
        hwnd: ptr::null_mut(),
        message: 0,
        wParam: 0,
        lParam: 0,
        time: 0,
        pt: POINT { x: 0, y: 0 },
    }
}

fn clone_state(hwnd: HWND) -> Option<Rc<RefCell<AppState>>> {
    if hwnd.is_null() {
        return None;
    }
    // SAFETY: `GWLP_USERDATA` stores a raw `Rc<RefCell<AppState>>` installed in `WM_NCCREATE` and
    // reclaimed once in `WM_NCDESTROY`.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return None;
    }
    let ptr = raw as *const RefCell<AppState>;
    // SAFETY: Incrementing the strong count on the owning UI thread before reconstructing `Rc`
    // keeps `AppState` alive for the full duration of the current call frame (preventing UAF).
    unsafe {
        Rc::increment_strong_count(ptr);
        Some(Rc::from_raw(ptr))
    }
}

fn is_window_live(hwnd: HWND, state: &Rc<RefCell<AppState>>) -> bool {
    if hwnd.is_null() {
        return false;
    }
    // SAFETY: `IsWindow` and `GetWindowLongPtrW` safely check Win32 window liveness.
    let live_win32 = unsafe { IsWindow(hwnd) != 0 && GetWindowLongPtrW(hwnd, GWLP_USERDATA) != 0 };
    live_win32 && !state.borrow().lifecycle.destroyed
}

fn create_child_controls(state: &Rc<RefCell<AppState>>) -> bool {
    let (hwnd, hinstance, palette, font_body, dpi, lang, theme_label) = {
        let st = state.borrow();
        let lang = st.lang();
        (
            st.hwnd,
            st.hinstance,
            st.theme.palette,
            st.theme.font_body,
            st.theme.dpi,
            lang,
            st.theme.mode.toggle_button_label_for_lang(lang),
        )
    };

    let Some(field_password) = SecurePasswordField::create(
        hwnd,
        hinstance,
        usize::from(control_id::FIELD_PASSWORD),
        main_ui::pw_placeholder(lang),
        palette,
        font_body,
        dpi,
    ) else {
        return false;
    };
    let Some(field_confirm) = SecurePasswordField::create(
        hwnd,
        hinstance,
        usize::from(control_id::FIELD_CONFIRM),
        main_ui::pw_confirm_placeholder(lang),
        palette,
        font_body,
        dpi,
    ) else {
        return false;
    };

    let controls = build_main_controls(
        hwnd,
        hinstance,
        font_body,
        theme_label,
        lang,
        field_password,
        field_confirm,
    );

    if !standard_controls_valid(&controls) {
        return false;
    }

    state.borrow_mut().controls = Some(controls);
    sync_controls_and_layout(state);
    true
}

fn build_main_controls(
    hwnd: HWND,
    hinstance: HINSTANCE,
    font_body: windows_sys::Win32::Graphics::Gdi::HFONT,
    theme_label: &str,
    lang: Lang,
    field_password: SecurePasswordField,
    field_confirm: SecurePasswordField,
) -> Controls {
    let btn_cancel = create_owner_button(
        hwnd,
        hinstance,
        control_id::BTN_CANCEL,
        main_ui::btn_cancel(lang),
    );
    Controls {
        btn_theme: create_owner_button(hwnd, hinstance, control_id::BTN_THEME, theme_label),
        btn_lang: create_owner_button(hwnd, hinstance, control_id::BTN_LANG, lang.short_code()),
        btn_mode_encrypt: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_MODE_ENCRYPT,
            main_ui::btn_mode(OperationMode::Encrypt, lang),
        ),
        btn_mode_decrypt: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_MODE_DECRYPT,
            main_ui::btn_mode(OperationMode::Decrypt, lang),
        ),
        btn_companion: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_COMPANION,
            main_ui::btn_companion(lang),
        ),
        btn_fmt_tfs2: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_FMT_TFS2,
            main_ui::btn_format(FileFormat::Tfs2, lang),
        ),
        btn_fmt_tfs1: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_FMT_TFS1,
            main_ui::btn_format(FileFormat::Tfs1, lang),
        ),
        chk_shred_source: create_owner_button(
            hwnd,
            hinstance,
            control_id::CHK_SHRED_SOURCE,
            main_ui::shred_checkbox_text(false, lang),
        ),
        edit_source: create_path_edit(hwnd, hinstance, control_id::EDIT_SOURCE, font_body),
        btn_src_file: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_SRC_FILE,
            main_ui::btn_file(lang),
        ),
        btn_src_dir: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_SRC_DIR,
            main_ui::btn_folder(lang),
        ),
        edit_dest: create_path_edit(hwnd, hinstance, control_id::EDIT_DEST, font_body),
        btn_dest_pick: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_DEST_PICK,
            main_ui::btn_choose(lang),
        ),
        field_password,
        btn_toggle_pw: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_TOGGLE_PW,
            main_ui::btn_toggle_pw(false, lang),
        ),
        field_confirm,
        btn_start: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_START,
            main_ui::btn_mode(OperationMode::Encrypt, lang),
        ),
        btn_viewer: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_VIEWER,
            main_ui::btn_ram_open(false, lang),
        ),
        btn_clear: create_owner_button(
            hwnd,
            hinstance,
            control_id::BTN_CLEAR_ALL,
            main_ui::btn_clear(lang),
        ),
        btn_cancel,
    }
}

fn standard_controls_valid(controls: &Controls) -> bool {
    let h = controls.hwnds();
    ![
        h.btn_theme,
        h.btn_lang,
        h.btn_mode_encrypt,
        h.btn_mode_decrypt,
        h.btn_companion,
        h.btn_fmt_tfs2,
        h.btn_fmt_tfs1,
        h.chk_shred_source,
        h.edit_source,
        h.btn_src_file,
        h.btn_src_dir,
        h.edit_dest,
        h.btn_dest_pick,
        h.btn_toggle_pw,
        h.btn_start,
        h.btn_viewer,
        h.btn_clear,
        h.btn_cancel,
    ]
    .iter()
    .any(|ctl| ctl.is_null())
}

fn rebuild_theme(state: &Rc<RefCell<AppState>>, mode: ThemeMode, dpi: u32, lang: Lang) {
    // Keep `old_theme` alive until strictly AFTER all child `EDIT` (`WM_SETFONT`) and
    // `SecurePasswordField` (`apply_theme`) controls detach from old `HFONT`s (`BLK10-EXT-17`).
    let (old_theme, hwnd, palette, font_body, safe_dpi, edits) = {
        let mut st = state.borrow_mut();
        let prev_theme =
            core::mem::replace(&mut st.theme, ThemeResources::new_for_lang(mode, dpi, lang));
        let edits = st.controls.as_ref().map(|c| (c.edit_source, c.edit_dest));
        (
            prev_theme,
            st.hwnd,
            st.theme.palette,
            st.theme.font_body,
            st.theme.dpi,
            edits,
        )
    };

    // SAFETY: Validates live MainWindow HWND outside any borrow before updating titlebar/DWM.
    let hwnd_live = !hwnd.is_null() && unsafe { IsWindow(hwnd) != 0 };
    if hwnd_live {
        apply_titlebar_theme(hwnd, mode);
        invalidate_dwm_iconic_bitmaps(hwnd);
    }
    if let Some((edit_source, edit_dest)) = edits {
        let font_wparam = font_body as WPARAM;
        // SAFETY: Borrow dropped strictly before `SendMessageW`; validates live child `EDIT` HWNDs while `old_theme` stays alive.
        unsafe {
            if !edit_source.is_null() && IsWindow(edit_source) != 0 {
                let _ = SendMessageW(edit_source, WM_SETFONT, font_wparam, 1);
            }
            if !edit_dest.is_null() && IsWindow(edit_dest) != 0 {
                let _ = SendMessageW(edit_dest, WM_SETFONT, font_wparam, 1);
            }
        }
    }
    let pw_fields = {
        let st = state.borrow();
        st.controls
            .as_ref()
            .map(|c| (c.field_password.hwnd(), c.field_confirm.hwnd()))
    };
    if let Some((pw_hwnd, cf_hwnd)) = pw_fields {
        // Apply theme via SecurePasswordField helper without holding AppState borrow across Win32 calls.
        apply_secure_field_theme(state, pw_hwnd, cf_hwnd, palette, font_body, safe_dpi);
    }
    drop(old_theme);
    sync_controls_and_layout(state);
}

fn apply_secure_field_theme(
    state: &Rc<RefCell<AppState>>,
    _pw_hwnd: HWND,
    _cf_hwnd: HWND,
    palette: crate::theme::Palette,
    font: windows_sys::Win32::Graphics::Gdi::HFONT,
    dpi: u32,
) {
    // Borrow briefly to invoke `apply_theme` (which only touches the child `RefCell`, never re-enters `AppState`).
    if let Some(c) = &state.borrow().controls {
        c.field_password.apply_theme(palette, font, dpi);
        c.field_confirm.apply_theme(palette, font, dpi);
    }
}

fn compute_main_layout_and_scroll(
    hwnd: HWND,
    dpi: u32,
    mode: OperationMode,
    cur_scroll_y: i32,
    font_small: windows_sys::Win32::Graphics::Gdi::HFONT,
    banner_text: &str,
) -> Option<(LayoutRects, i32, i32)> {
    let mut client = RECT {
        left: 0,
        top: 0,
        right: DEFAULT_WINDOW_W,
        bottom: DEFAULT_WINDOW_H,
    };
    // SAFETY: `hwnd` is valid on the UI thread.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
    }
    let mut cw = rect_w(client);
    let mut ch = rect_h(client);
    if cw <= 0 || ch <= 0 {
        return None;
    }

    // Compute unshifted layout (with dynamic wrapped banner height for multi-warning degradation
    // banners, `CRT8-L05` / `CRT9-L08`), synchronize native `WS_VSCROLL`, and re-read
    // `GetClientRect` once if showing/hiding the vertical scrollbar narrowed or widened the client
    // area (`DEC-009`).
    let pad_x = scale_px(12, dpi);
    let pad_y = scale_px(8, dpi);
    let mut final_banner_h = measure_wrapped_banner_box_height(
        font_small,
        banner_text,
        main_banner_width(cw, dpi),
        pad_x,
        pad_y,
        0,
        dpi,
    );
    let mut raw_layout = LayoutRects::compute_with_banner_height(cw, ch, dpi, mode, final_banner_h);
    let mut scroll_y = apply_vertical_scroll_bar(hwnd, raw_layout.content_height, ch, cur_scroll_y);
    // SAFETY: `hwnd` is valid on the UI thread.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
    }
    let cw2 = rect_w(client);
    let ch2 = rect_h(client);
    if cw2 > 0 && ch2 > 0 && (cw2 != cw || ch2 != ch) {
        cw = cw2;
        ch = ch2;
        final_banner_h = measure_wrapped_banner_box_height(
            font_small,
            banner_text,
            main_banner_width(cw, dpi),
            pad_x,
            pad_y,
            0,
            dpi,
        );
        raw_layout = LayoutRects::compute_with_banner_height(cw, ch, dpi, mode, final_banner_h);
        scroll_y = apply_vertical_scroll_bar(hwnd, raw_layout.content_height, ch, scroll_y);
    }
    Some((raw_layout, scroll_y, final_banner_h))
}

fn resync_main_banner_layout_if_needed(state: &Rc<RefCell<AppState>>) -> bool {
    let needs_resync = {
        let st = state.borrow();
        if st.in_banner_resync || st.hwnd.is_null() {
            false
        } else {
            let mut client = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            // SAFETY: Queries live client width on owning UI thread.
            unsafe {
                let _ = GetClientRect(st.hwnd, ptr::from_mut(&mut client));
            }
            let cw = rect_w(client);
            let cur_h = rect_h(st.layout.status_banner);
            if cw <= 0 || cur_h <= 0 {
                false
            } else {
                let (_, banner_text) = st.effective_banner();
                let req_h = measure_wrapped_banner_box_height(
                    st.theme.font_small,
                    &banner_text,
                    main_banner_width(cw, st.theme.dpi),
                    scale_px(12, st.theme.dpi),
                    scale_px(8, st.theme.dpi),
                    0,
                    st.theme.dpi,
                );
                // CRT9-L08: Bidirectional grow + shrink resync keyed on exact measured
                // `last_banner_min_h` so clearing a multi-line warning cleanly shrinks back
                // without oscillating on tall windows.
                req_h != st.last_banner_min_h || req_h > cur_h
            }
        }
    };
    if !needs_resync {
        return false;
    }
    state.borrow_mut().in_banner_resync = true;
    sync_controls_and_layout(state);
    state.borrow_mut().in_banner_resync = false;
    true
}

fn sync_controls_and_layout(state: &Rc<RefCell<AppState>>) {
    let (hwnd, dpi, mode, cur_scroll_y, font_small, banner_text) = {
        let st = state.borrow();
        let (_, banner_text) = st.effective_banner();
        (
            st.hwnd,
            st.theme.dpi,
            st.mode,
            st.scroll_y,
            st.theme.font_small,
            banner_text,
        )
    };
    if hwnd.is_null() {
        return;
    }

    let Some((raw_layout, scroll_y, final_banner_h)) =
        compute_main_layout_and_scroll(hwnd, dpi, mode, cur_scroll_y, font_small, &banner_text)
    else {
        return;
    };
    let layout = raw_layout.shifted_y(-scroll_y);
    let (busy, is_encrypt, handles) = {
        let mut st = state.borrow_mut();
        st.scroll_y = scroll_y;
        st.content_height = raw_layout.content_height;
        st.last_banner_min_h = final_banner_h;
        st.layout = layout;
        (
            st.is_worker_active(),
            st.mode == OperationMode::Encrypt,
            st.controls.as_ref().map(Controls::hwnds),
        )
    };

    // Perform all Win32 repositioning/visibility/enabling calls strictly with zero `AppState` borrow held.
    if let Some(h) = handles {
        place(h.btn_theme, layout.btn_theme);
        place(h.btn_lang, layout.btn_lang);
        place(h.btn_mode_encrypt, layout.btn_mode_encrypt);
        place(h.btn_mode_decrypt, layout.btn_mode_decrypt);
        place(h.btn_companion, layout.btn_companion);
        place(h.btn_fmt_tfs2, layout.btn_fmt_tfs2);
        place(h.btn_fmt_tfs1, layout.btn_fmt_tfs1);
        place(h.chk_shred_source, layout.chk_shred_source);
        place(h.edit_source, layout.edit_source);
        place(h.btn_src_file, layout.btn_src_file);
        place(h.btn_src_dir, layout.btn_src_dir);
        place(h.edit_dest, layout.edit_dest);
        place(h.btn_dest_pick, layout.btn_dest_pick);
        place(h.field_password, layout.field_password);
        place(h.btn_toggle_pw, layout.btn_toggle_pw);
        place(h.field_confirm, layout.field_confirm);
        place(h.btn_start, layout.btn_start);
        place(h.btn_viewer, layout.btn_viewer);
        place(h.btn_clear, layout.btn_clear);
        place(h.btn_cancel, layout.btn_cancel);

        set_visible(h.btn_fmt_tfs2, is_encrypt);
        set_visible(h.btn_fmt_tfs1, is_encrypt);
        set_visible(h.chk_shred_source, is_encrypt);
        set_visible(h.field_confirm, is_encrypt);

        set_enabled(h.btn_lang, !busy);
        set_enabled(h.btn_mode_encrypt, !busy);
        set_enabled(h.btn_mode_decrypt, !busy);
        set_enabled(h.btn_companion, !busy);
        set_enabled(h.btn_fmt_tfs2, !busy && is_encrypt);
        set_enabled(h.btn_fmt_tfs1, !busy && is_encrypt);
        set_enabled(h.chk_shred_source, !busy && is_encrypt);
        set_enabled(h.edit_source, !busy);
        set_enabled(h.btn_src_file, !busy);
        set_enabled(h.btn_src_dir, !busy);
        set_enabled(h.edit_dest, !busy);
        set_enabled(h.btn_dest_pick, !busy);
        set_enabled(h.btn_toggle_pw, !busy);
        set_enabled(h.btn_start, !busy);
        set_enabled(h.btn_viewer, !busy);
        set_enabled(h.btn_clear, !busy);
        set_enabled(h.btn_cancel, busy);

        // Sync native `BM_SETCHECK` & caption on owner-drawn shred toggle (`EXT-20`).
        let (shred_on, lang) = {
            let st = state.borrow();
            (st.shred_source_after_verify, st.lang())
        };
        sync_main_shred_check_state(h.chk_shred_source, shred_on, lang);

        // Toggle custom VirtualLock password controls cleanly (calls Win32 EnableWindow + releases caret).
        set_password_fields_enabled(state, !busy, !busy && is_encrypt);
    }
    invalidate_all(state);
}

fn sync_main_shred_check_state(chk_hwnd: HWND, checked: bool, lang: Lang) {
    if chk_hwnd.is_null() {
        return;
    }
    let wide = to_wide_null(main_ui::shred_checkbox_text(checked, lang));
    // SAFETY: Validates live checkbox HWND before syncing `BM_SETCHECK` and Win32 caption.
    unsafe {
        if IsWindow(chk_hwnd) != 0 {
            let _ = SendMessageW(chk_hwnd, 0x00F1, usize::from(checked), 0);
            let _ = SetWindowTextW(chk_hwnd, wide.as_ptr());
        }
    }
}

fn set_password_fields_enabled(
    state: &Rc<RefCell<AppState>>,
    pw_enabled: bool,
    confirm_enabled: bool,
) {
    // Extract HWNDs and construct lightweight wrapper without holding AppState borrow across EnableWindow/SetFocus.
    let hwnds = state
        .borrow()
        .controls
        .as_ref()
        .map(|c| (c.field_password.hwnd(), c.field_confirm.hwnd()));
    if let Some((pw_hwnd, cf_hwnd)) = hwnds {
        // Call `set_enabled` on the owned fields via a short helper that drops AppState borrow first:
        // `EnableWindow` / `SetFocus` inside `set_enabled` may synchronously send messages to `main_wnd_proc`.
        set_secure_hwnd_enabled(state, pw_hwnd, pw_enabled);
        set_secure_hwnd_enabled(state, cf_hwnd, confirm_enabled);
    }
}

fn set_secure_hwnd_enabled(state: &Rc<RefCell<AppState>>, target_hwnd: HWND, enabled: bool) {
    // Wait: `SecurePasswordField::set_enabled` invokes `EnableWindow` and `SetFocus(parent)`.
    // We call `EnableWindow` on `target_hwnd` with zero `AppState` borrow held (`WM_ENABLE` inside
    // `secure_field_wnd_proc` updates `display.enabled` & destroys caret), and also release focus if needed.
    let _ = state;
    if target_hwnd.is_null() {
        return;
    }
    // SAFETY: Zero `AppState` borrows held before re-entrant `EnableWindow` / `SetFocus`.
    unsafe {
        let was_focused = GetFocus() == target_hwnd;
        let _ = EnableWindow(target_hwnd, i32::from(enabled));
        if !enabled && was_focused {
            let parent = windows_sys::Win32::UI::WindowsAndMessaging::GetParent(target_hwnd);
            if !parent.is_null() {
                let _ = SetFocus(parent);
            }
        }
    }
}

fn invalidate_all(state: &Rc<RefCell<AppState>>) {
    let _ = resync_main_banner_layout_if_needed(state);
    let (hwnd, handles) = {
        let st = state.borrow();
        (st.hwnd, st.controls.as_ref().map(Controls::hwnds))
    };
    if !hwnd.is_null() {
        // SAFETY: Repaints window cleanly with zero borrows held.
        unsafe {
            let _ = InvalidateRect(hwnd, ptr::null(), 1);
        }
    }
    if let Some(h) = handles {
        for child in [
            h.btn_theme,
            h.btn_lang,
            h.btn_mode_encrypt,
            h.btn_mode_decrypt,
            h.btn_companion,
            h.btn_fmt_tfs2,
            h.btn_fmt_tfs1,
            h.chk_shred_source,
            h.edit_source,
            h.btn_src_file,
            h.btn_src_dir,
            h.edit_dest,
            h.btn_dest_pick,
            h.btn_toggle_pw,
            h.btn_start,
            h.btn_viewer,
            h.btn_clear,
            h.btn_cancel,
        ] {
            if !child.is_null() {
                // SAFETY: `child` is a live child HWND.
                unsafe {
                    let _ = InvalidateRect(child, ptr::null(), 1);
                }
            }
        }
    }
}

fn clear_passwords(state: &Rc<RefCell<AppState>>) {
    let btn_toggle = {
        let mut st = state.borrow_mut();
        st.security.password_revealed = false;
        st.controls.as_ref().map(|c| {
            c.field_password.set_revealed(false);
            c.field_confirm.set_revealed(false);
            c.field_password.clear();
            c.field_confirm.clear();
            c.btn_toggle_pw
        })
    };
    if let Some(toggle_hwnd) = btn_toggle {
        // SAFETY: Repaint «Показать» button after resetting `password_revealed = false`.
        unsafe {
            let _ = InvalidateRect(toggle_hwnd, ptr::null(), 1);
        }
    }
}

fn set_edit_path(state: &Rc<RefCell<AppState>>, edit_hwnd: HWND, path: &Path) {
    let wide = path_to_wide_null(path);
    state.borrow_mut().lifecycle.programmatic_edit = true;
    // SAFETY: `RefCell` borrow is dropped strictly BEFORE `SetWindowTextW` (triggers `EN_CHANGE`).
    unsafe {
        let _ = SetWindowTextW(edit_hwnd, wide.as_ptr());
    }
    state.borrow_mut().lifecycle.programmatic_edit = false;
}

fn apply_selected_source(state: &Rc<RefCell<AppState>>, path: &Path) {
    let (mode, src_hwnd, dst_hwnd) = {
        let st = state.borrow();
        let Some(c) = &st.controls else {
            return;
        };
        (st.mode, c.edit_source, c.edit_dest)
    };
    set_edit_path(state, src_hwnd, path);
    let suggested = suggest_destination(path, mode);
    set_edit_path(state, dst_hwnd, &suggested);
    refresh_source_hint(state);
}

fn refresh_source_hint(state: &Rc<RefCell<AppState>>) {
    let (mode, lang, edit_source) = {
        let st = state.borrow();
        (
            st.mode,
            st.lang(),
            st.controls.as_ref().map(|c| c.edit_source),
        )
    };
    let source = edit_source.map_or_else(PathBuf::new, read_edit_path);
    let hint = inspect_source_hint_for_lang(&source, mode, lang);
    state.borrow_mut().source_hint = hint;
    invalidate_all(state);
}

fn set_mode(state: &Rc<RefCell<AppState>>, new_mode: OperationMode) {
    let (lang, edit_handles) = {
        let mut st = state.borrow_mut();
        if st.is_busy() || st.mode == new_mode {
            return;
        }
        st.mode = new_mode;
        st.shred_source_after_verify = false;
        (
            st.lang(),
            st.controls.as_ref().map(|c| (c.edit_source, c.edit_dest)),
        )
    };
    clear_passwords(state);

    let source = edit_handles.map_or_else(PathBuf::new, |(src_h, _)| read_edit_path(src_h));
    if !source.as_os_str().is_empty() {
        let suggested = suggest_destination(&source, new_mode);
        if let Some((_, dst_h)) = edit_handles {
            set_edit_path(state, dst_h, &suggested);
        }
    }

    let hint = inspect_source_hint_for_lang(&source, new_mode, lang);
    {
        let mut st = state.borrow_mut();
        st.source_hint = hint;
        st.progress_permille = 0;
        st.progress_tone = BannerTone::Accent;
        st.progress_text = String::from(main_ui::ready_text(lang));
        st.set_banner(BannerTone::Neutral, main_ui::mode_banner(new_mode, lang));
    }
    sync_controls_and_layout(state);
}

fn set_format(state: &Rc<RefCell<AppState>>, fmt: FileFormat) {
    {
        let mut st = state.borrow_mut();
        if st.is_busy() || st.format == fmt {
            return;
        }
        let lang = st.lang();
        st.format = fmt;
        let tone = match fmt {
            FileFormat::Tfs2 => BannerTone::Neutral,
            FileFormat::Tfs1 => BannerTone::Warning,
        };
        st.set_banner(tone, main_ui::format_banner(fmt, lang));
    }
    invalidate_all(state);
}

fn toggle_shred_source(state: &Rc<RefCell<AppState>>) {
    let (chk_hwnd, checked, lang) = {
        let mut st = state.borrow_mut();
        if st.is_busy() || st.mode != OperationMode::Encrypt {
            return;
        }
        let lang = st.lang();
        let enabled = !st.shred_source_after_verify;
        st.shred_source_after_verify = enabled;
        let tone = if enabled {
            BannerTone::Warning
        } else {
            BannerTone::Neutral
        };
        st.set_banner(tone, main_ui::shred_toggled_banner(enabled, lang));
        (
            st.controls
                .as_ref()
                .map_or(ptr::null_mut(), |c| c.chk_shred_source),
            st.shred_source_after_verify,
            lang,
        )
    };
    sync_main_shred_check_state(chk_hwnd, checked, lang);
    invalidate_all(state);
}

fn touch_main_activity(st: &mut AppState) {
    st.last_activity = Instant::now();
    touch_shared_ui_activity();
}

fn toggle_password_visibility(state: &Rc<RefCell<AppState>>) {
    {
        let mut st = state.borrow_mut();
        if st.is_busy() {
            return;
        }
        touch_main_activity(&mut st);
        // CRT-29: Refuse plaintext password reveal when WDA_EXCLUDEFROMCAPTURE is inactive.
        if !st.security.password_revealed && !st.security.capture_protected {
            let msg = main_ui::reveal_blocked_banner(st.lang());
            st.set_banner(BannerTone::Warning, msg);
            drop(st);
            invalidate_all(state);
            return;
        }
        st.security.password_revealed = !st.security.password_revealed;
        let revealed = st.security.password_revealed;
        if let Some(c) = &st.controls {
            c.field_password.set_revealed(revealed);
            c.field_confirm.set_revealed(revealed);
        }
    }
    invalidate_all(state);
}

fn pick_source_file_dialog(state: &Rc<RefCell<AppState>>) {
    let start_lock_epoch = state.borrow().lock_epoch;
    let Some(modal_guard) = ModalGuard::enter(state) else {
        return;
    };
    let (hwnd, lang) = {
        let st = state.borrow();
        (st.hwnd, st.lang())
    };
    // Borrow dropped strictly before modal `GetOpenFileNameW`.
    let chosen = pick_open_file(hwnd, main_ui::dlg_pick_src_file(lang));
    drop(modal_guard);
    if !is_window_live(hwnd, state)
        || state.borrow().is_busy()
        || state.borrow().lock_epoch != start_lock_epoch
    {
        return;
    }
    if let Some(path) = chosen {
        apply_selected_source(state, &path);
    }
}

fn pick_source_dir_dialog(state: &Rc<RefCell<AppState>>) {
    let start_lock_epoch = state.borrow().lock_epoch;
    let Some(modal_guard) = ModalGuard::enter(state) else {
        return;
    };
    let (hwnd, lang) = {
        let st = state.borrow();
        (st.hwnd, st.lang())
    };
    // Borrow dropped strictly before modal `SHBrowseForFolderW`.
    let chosen = pick_folder(hwnd, main_ui::dlg_pick_src_dir(lang));
    drop(modal_guard);
    if !is_window_live(hwnd, state)
        || state.borrow().is_busy()
        || state.borrow().lock_epoch != start_lock_epoch
    {
        return;
    }
    if let Some(path) = chosen {
        apply_selected_source(state, &path);
    }
}

fn pick_destination_dialog(state: &Rc<RefCell<AppState>>) {
    let start_lock_epoch = state.borrow().lock_epoch;
    let Some(modal_guard) = ModalGuard::enter(state) else {
        return;
    };
    let (hwnd, mode, lang, src_hwnd, dst_hwnd) = {
        let st = state.borrow();
        let Some(c) = &st.controls else {
            return;
        };
        (st.hwnd, st.mode, st.lang(), c.edit_source, c.edit_dest)
    };
    let source = read_edit_path(src_hwnd);
    let current_dest = read_edit_path(dst_hwnd);
    let is_dir = fs::symlink_metadata(&source).is_ok_and(|m| m.is_dir());

    // Borrow dropped strictly before modal `SHBrowseForFolderW` / `GetSaveFileNameW`.
    let chosen = if is_dir {
        pick_folder(hwnd, main_ui::dlg_pick_dst_dir(lang))
    } else {
        let suggested = if current_dest.as_os_str().is_empty() {
            suggest_destination(&source, mode)
        } else {
            current_dest
        };
        pick_save_file(hwnd, main_ui::dlg_pick_dst_file(lang), &suggested)
    };
    drop(modal_guard);
    if !is_window_live(hwnd, state)
        || state.borrow().is_busy()
        || state.borrow().lock_epoch != start_lock_epoch
    {
        return;
    }
    if let Some(path) = chosen {
        set_edit_path(state, dst_hwnd, &path);
    }
}

fn start_operation(state: &Rc<RefCell<AppState>>) {
    let (mode, lang, src_hwnd, dst_hwnd, pw_len, confirm_matches) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        let Some(c) = &st.controls else {
            return;
        };
        (
            st.mode,
            st.lang(),
            c.edit_source,
            c.edit_dest,
            c.field_password.byte_len(),
            c.field_password.ct_eq(&c.field_confirm),
        )
    };

    let source = read_edit_path(src_hwnd);
    let destination = read_edit_path(dst_hwnd);
    let ssp_uses_vault = mode == OperationMode::Decrypt
        && source.is_file()
        && detect_container_kind(&source).ok() == Some(ContainerKind::Ssp1)
        && state.borrow().pq_vault.borrow().is_some();
    let effective_pw_len = if ssp_uses_vault { 1 } else { pw_len };

    if let Err(msg) = errors_ui::validate_inputs_for_lang(
        mode,
        &source,
        &destination,
        effective_pw_len,
        confirm_matches,
        lang,
    ) {
        {
            let mut st = state.borrow_mut();
            st.banner_tone = BannerTone::Error;
            st.banner_text = String::from(msg);
        }
        invalidate_all(state);
        return;
    }

    // Run immediate O(1) canonical overlap / type / reparse pre-flight before any overwrite prompt.
    let begin = PreflightScanner::begin(&source, &destination, SymlinkPolicy::Reject);
    match begin {
        Err(err) => {
            show_preflight_error(state, &err);
        }
        Ok(PreflightBegin::Ready(check)) => {
            finish_preflight_and_start(state, source, destination, &check);
        }
        Ok(PreflightBegin::Scan(mut scanner)) => {
            // Fast bounded budget keeps small folders synchronous (<20 ms) and offloads large
            // trees to a background thread so the UI thread never freezes.
            match scanner.advance(
                SYNC_PREFLIGHT_ENTRY_BUDGET,
                SYNC_PREFLIGHT_TIME_BUDGET,
                None,
            ) {
                Ok(Some(check)) => {
                    finish_preflight_and_start(state, source, destination, &check);
                }
                Ok(None) => {
                    spawn_preflight_worker(state, source, destination, scanner);
                }
                Err(err) => {
                    show_preflight_error(state, &err);
                }
            }
        }
    }
}

fn show_preflight_error(state: &Rc<RefCell<AppState>>, err: &CryptoError) {
    clear_passwords(state);
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.banner_tone = BannerTone::Error;
        st.banner_text = errors_ui::format_error(err, lang);
    }
    sync_controls_and_layout(state);
}

fn spawn_preflight_worker(
    state: &Rc<RefCell<AppState>>,
    source: PathBuf,
    destination: PathBuf,
    scanner: PreflightScanner,
) {
    let hwnd = state.borrow().hwnd;
    let cancel = Arc::new(AtomicBool::new(false));
    let result_slot = Arc::new(Mutex::new(None));
    let worker_cancel = Arc::clone(&cancel);
    let worker_result = Arc::clone(&result_slot);
    let hwnd_raw = hwnd as usize;

    let spawn_res = thread::Builder::new()
        .name(String::from("pccryptor-preflight"))
        .spawn(move || {
            let _ = pccryptor_core::harden_current_thread_dacl();
            let outcome = scanner.finish(Some(worker_cancel.as_ref()));
            if let Ok(mut guard) = worker_result.lock() {
                *guard = Some(outcome);
            }
            // SAFETY: Non-blocking `PostMessageW` wakes UI thread cleanly.
            unsafe {
                let _ = PostMessageW(hwnd_raw as HWND, WM_APP_PREFLIGHT_DONE, 0, 0);
            }
        });

    let Ok(handle) = spawn_res else {
        clear_passwords(state);
        {
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.progress_tone = BannerTone::Error;
            st.progress_text = String::from(main_ui::preflight_spawn_err_prog(lang));
            st.banner_tone = BannerTone::Error;
            st.banner_text = String::from(main_ui::preflight_spawn_err(lang));
        }
        sync_controls_and_layout(state);
        return;
    };

    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        let start_lock_epoch = st.lock_epoch;
        st.preflight = Some(PreflightWorkerState {
            source,
            destination,
            start_lock_epoch,
            cancel,
            result: result_slot,
            handle: Some(handle),
        });
        st.progress_permille = 0;
        st.progress_tone = BannerTone::Accent;
        st.progress_text = String::from(main_ui::preflight_prog(lang));
        st.set_banner(BannerTone::Accent, main_ui::preflight_banner(lang));
    }
    // SAFETY: Starts 50 ms UI timer (also acts as completion fallback if message queue drops).
    unsafe {
        let _ = SetTimer(hwnd, TIMER_PROGRESS_ID, TIMER_PROGRESS_MS, None);
    }
    sync_controls_and_layout(state);
}

fn finish_preflight_worker(state: &Rc<RefCell<AppState>>) {
    let (hwnd, preflight_opt) = {
        let mut st = state.borrow_mut();
        (st.hwnd, st.preflight.take())
    };
    // SAFETY: Stop progress timer with no borrow held.
    unsafe {
        let _ = KillTimer(hwnd, TIMER_PROGRESS_ID);
    }
    let Some(mut preflight) = preflight_opt else {
        return;
    };
    // Join strictly outside any `RefCell` borrow.
    if let Some(handle) = preflight.handle.take() {
        let _ = handle.join();
    }
    if !is_window_live(hwnd, state) {
        return;
    }
    if state.borrow().lock_epoch != preflight.start_lock_epoch {
        clear_passwords(state);
        return;
    }

    let outcome = preflight.result.lock().ok().and_then(|mut g| g.take());
    match outcome {
        Some(Ok(check)) => {
            finish_preflight_and_start(state, preflight.source, preflight.destination, &check);
        }
        Some(Err(CryptoError::Cancelled)) => {
            clear_passwords(state);
            {
                let mut st = state.borrow_mut();
                let lang = st.lang();
                st.progress_tone = BannerTone::Warning;
                st.progress_text = String::from(main_ui::op_cancelled_prog(lang));
                st.set_banner(
                    BannerTone::Warning,
                    &errors_ui::format_error(&CryptoError::Cancelled, lang),
                );
            }
            sync_controls_and_layout(state);
        }
        Some(Err(err)) => {
            show_preflight_error(state, &err);
        }
        None => {
            clear_passwords(state);
            {
                let mut st = state.borrow_mut();
                let lang = st.lang();
                st.progress_tone = BannerTone::Error;
                st.progress_text = String::from(main_ui::preflight_no_res_prog(lang));
                st.banner_tone = BannerTone::Error;
                st.banner_text = String::from(main_ui::preflight_no_res_banner(lang));
            }
            sync_controls_and_layout(state);
        }
    }
}

fn confirm_shred_if_enabled(
    state: &Rc<RefCell<AppState>>,
    source: &Path,
    start_lock_epoch: u64,
) -> Option<bool> {
    let (need_shred_confirm, format, lang) = {
        let st = state.borrow();
        if st.lock_epoch != start_lock_epoch {
            return None;
        }
        (
            st.mode == OperationMode::Encrypt && st.shred_source_after_verify,
            st.format,
            st.lang(),
        )
    };
    if !need_shred_confirm {
        return Some(false);
    }
    let modal_guard = ModalGuard::enter(state)?;
    let (hwnd, prompt_hook) = {
        let st = state.borrow();
        (st.hwnd, st.shred_confirm_prompt.clone())
    };
    let prompt = errors_ui::format_shred_confirm_prompt(source, format, lang);
    // All `RefCell` borrows are dropped strictly BEFORE modal `MessageBoxW` or test hook!
    let confirmed = prompt_hook.map_or_else(
        || confirm_yes_no(hwnd, main_ui::dlg_shred_title(lang), &prompt),
        |hook| hook(&prompt),
    );
    drop(modal_guard);
    if !is_window_live(hwnd, state) {
        return None;
    }
    // Post-modal security check (`EXT-04`): abort strictly if `WTS_SESSION_LOCK` fired or the
    // shred toggle was reset while the confirmation dialog was open.
    {
        let st = state.borrow();
        if st.lock_epoch != start_lock_epoch || !st.shred_source_after_verify {
            drop(st);
            clear_passwords(state);
            return None;
        }
    }
    if !confirmed {
        clear_passwords(state);
        {
            let mut st = state.borrow_mut();
            let cur_lang = st.lang();
            st.set_banner(
                BannerTone::Neutral,
                main_ui::shred_declined_banner(cur_lang),
            );
        }
        sync_controls_and_layout(state);
        return None;
    }
    Some(true)
}

fn finish_preflight_and_start(
    state: &Rc<RefCell<AppState>>,
    source: PathBuf,
    destination: PathBuf,
    check: &OverwriteCheck,
) {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        (st.lock_epoch, st.lang())
    };
    let overwrite = if check.conflicting_files > 0 {
        let Some(modal_guard) = ModalGuard::enter(state) else {
            return;
        };
        let (hwnd, prompt_hook) = {
            let st = state.borrow();
            (st.hwnd, st.overwrite_prompt.clone())
        };
        // All `RefCell` borrows are dropped strictly BEFORE modal `MessageBoxW` or test hook!
        let confirmed = prompt_hook.map_or_else(
            || {
                let prompt = errors_ui::format_overwrite_prompt(check, lang);
                confirm_yes_no(hwnd, main_ui::dlg_overwrite_title(lang), &prompt)
            },
            |hook| hook(check),
        );
        drop(modal_guard);
        // Re-check window liveness & session lock epoch after nested modal message loop (`EXT-04`)!
        if !is_window_live(hwnd, state) {
            return;
        }
        if state.borrow().lock_epoch != start_lock_epoch {
            clear_passwords(state);
            return;
        }
        if !confirmed {
            clear_passwords(state);
            {
                let mut st = state.borrow_mut();
                let cur_lang = st.lang();
                st.set_banner(
                    BannerTone::Neutral,
                    main_ui::overwrite_declined_banner(cur_lang),
                );
            }
            sync_controls_and_layout(state);
            return;
        }
        true
    } else {
        false
    };

    let Some(delete_source_after_verify) =
        confirm_shred_if_enabled(state, &source, start_lock_epoch)
    else {
        return;
    };

    let Some(legacy_tfs1_policy) = confirm_legacy_tfs1_if_needed(state, &source, start_lock_epoch)
    else {
        return;
    };

    // Export `LockedBytes` strictly AFTER validation & confirmation modals, right before worker
    // spawn (no duplicate secret page lives across modal dialogs).
    let password_export = {
        let st = state.borrow();
        if st.is_busy()
            || st.lock_epoch != start_lock_epoch
            || (delete_source_after_verify && !st.shred_source_after_verify)
        {
            return;
        }
        let Some(c) = &st.controls else {
            return;
        };
        let pw_len = c.field_password.byte_len();
        let ssp_uses_vault = st.mode == OperationMode::Decrypt
            && source.is_file()
            && detect_container_kind(&source).ok() == Some(ContainerKind::Ssp1)
            && st.pq_vault.borrow().is_some();
        let matches = st.mode != OperationMode::Encrypt || c.field_password.ct_eq(&c.field_confirm);
        if (!ssp_uses_vault && pw_len == 0) || !matches {
            None
        } else {
            Some(c.field_password.export_locked_bytes())
        }
    };

    let Some(password) = password_export else {
        clear_passwords(state);
        {
            let mut st = state.borrow_mut();
            let cur_lang = st.lang();
            st.banner_tone = BannerTone::Error;
            st.banner_text = String::from(main_ui::pw_cleared_during_confirm(cur_lang));
        }
        sync_controls_and_layout(state);
        return;
    };

    // Security invariant (TZ §2.1): immediately zeroize UI password fields & reset reveal flag.
    clear_passwords(state);
    spawn_worker(
        state,
        source,
        destination,
        password,
        overwrite,
        delete_source_after_verify,
        legacy_tfs1_policy,
    );
}

/// Checks whether `source` (file or subtree) contains an unauthenticated legacy `TFS1`/`SosTfs1`
/// file (`CRT-03`). Returns `Err(AuthenticationFailed)` immediately if a single file claims an
/// authenticated extension (`.tfs2`/`.ssp`/`.age`) while carrying `TFS1` magic.
fn detect_legacy_tfs1_in_source(source: &Path) -> Result<bool, CryptoError> {
    let meta = fs::symlink_metadata(source)?;
    if is_reparse_or_symlink(&meta) {
        return Ok(false);
    }
    if meta.is_file() {
        if matches!(
            detect_container_kind(source),
            Ok(ContainerKind::Tfs1 | ContainerKind::SosTfs1)
        ) {
            if path_asserts_authenticated_container(source) {
                return Err(CryptoError::AuthenticationFailed);
            }
            return Ok(true);
        }
        return Ok(false);
    }
    if !meta.is_dir() {
        return Ok(false);
    }
    let mut stack = vec![source.to_path_buf()];
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        let mut children: Vec<(PathBuf, bool, bool, bool)> = Vec::new();
        let _ = read_dir_zeroizing(&dir, |entry| {
            children.push((
                entry.join_path(&dir),
                entry.is_reparse_point,
                entry.is_dir,
                entry.is_file,
            ));
            scanned = scanned.saturating_add(1);
            scanned < 20_000
        });
        for (p, is_rep, is_dir, is_file) in children {
            if is_rep {
                continue;
            }
            if is_dir {
                stack.push(p);
            } else if is_file
                && matches!(
                    detect_container_kind(&p),
                    Ok(ContainerKind::Tfs1 | ContainerKind::SosTfs1)
                )
            {
                if path_asserts_authenticated_container(&p) {
                    return Err(CryptoError::AuthenticationFailed);
                }
                return Ok(true);
            }
        }
        if scanned >= 20_000 {
            break;
        }
    }
    Ok(false)
}

fn confirm_legacy_tfs1_if_needed(
    state: &Rc<RefCell<AppState>>,
    source: &Path,
    start_lock_epoch: u64,
) -> Option<LegacyTfs1Policy> {
    let is_decrypt = {
        let st = state.borrow();
        if st.lock_epoch != start_lock_epoch {
            return None;
        }
        st.mode == OperationMode::Decrypt
    };
    if !is_decrypt {
        return Some(LegacyTfs1Policy::Reject);
    }
    let has_legacy = match detect_legacy_tfs1_in_source(source) {
        Ok(flag) => flag,
        Err(err) => {
            show_preflight_error(state, &err);
            return None;
        }
    };
    if !has_legacy {
        return Some(LegacyTfs1Policy::Reject);
    }
    let modal_guard = ModalGuard::enter(state)?;
    let (hwnd, lang, prompt_hook) = {
        let st = state.borrow();
        (st.hwnd, st.lang(), st.legacy_tfs1_confirm.clone())
    };
    let confirmed = prompt_hook.map_or_else(
        || {
            confirm_yes_no(
                hwnd,
                main_ui::dlg_legacy_tfs1_title(lang),
                main_ui::dlg_legacy_tfs1_body(lang),
            )
        },
        |hook| hook(source),
    );
    drop(modal_guard);
    if !is_window_live(hwnd, state) {
        return None;
    }
    if state.borrow().lock_epoch != start_lock_epoch {
        clear_passwords(state);
        return None;
    }
    if !confirmed {
        clear_passwords(state);
        {
            let mut st = state.borrow_mut();
            let cur_lang = st.lang();
            st.set_banner(
                BannerTone::Neutral,
                main_ui::legacy_tfs1_declined_banner(cur_lang),
            );
        }
        sync_controls_and_layout(state);
        return None;
    }
    Some(LegacyTfs1Policy::AllowUnauthenticated)
}

fn run_worker_operation(
    source: &Path,
    destination: &Path,
    password: &LockedBytes,
    pq_vault: Option<&PqVault>,
    options: &BatchOptions,
    cancel: &AtomicBool,
    progress: &Arc<Mutex<Option<ProgressSnapshot>>>,
) -> Result<BatchSummary, CryptoError> {
    if options.mode == OperationMode::Decrypt && source.is_file() {
        let start = std::time::Instant::now();
        match detect_container_kind(source) {
            Ok(ContainerKind::SosTfs1) => {
                // CRT-03: Never decrypt forged `.tfs2`/`.ssp`/`.age` or unconfirmed legacy SosTfs1.
                if path_asserts_authenticated_container(source) {
                    return Err(CryptoError::AuthenticationFailed);
                }
                if !options.legacy_tfs1_policy.is_allowed() {
                    return Err(CryptoError::LegacyFormatOptInRequired { format: "SosTfs1" });
                }
                let is_zip = destination
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
                let (files_processed, total_bytes) = if is_zip {
                    let n = decrypt_sos_tfs1_to_zip_atomic(
                        source,
                        destination,
                        password.as_bytes(),
                        options.overwrite,
                        Some(cancel),
                    )?;
                    (1u64, n)
                } else {
                    let s = decrypt_sos_tfs1_extract_to_dir(
                        source,
                        destination,
                        password.as_bytes(),
                        ZipLimits::default(),
                        options.overwrite,
                        Some(cancel),
                    )?;
                    (u64::try_from(s.files_extracted).unwrap_or(1), s.total_bytes)
                };
                return Ok(build_single_summary(
                    OperationMode::Decrypt,
                    files_processed,
                    total_bytes,
                    0,
                    1,
                    start,
                ));
            }
            Ok(ContainerKind::Age) => {
                let total_bytes = decrypt_age_single_file(
                    source,
                    destination,
                    password.as_bytes(),
                    options.overwrite,
                    cancel,
                )?;
                return Ok(build_single_summary(
                    OperationMode::Decrypt,
                    1,
                    total_bytes,
                    1,
                    0,
                    start,
                ));
            }
            Ok(ContainerKind::Ssp1) => {
                let vault = pq_vault.ok_or(CryptoError::NoMatchingKey)?;
                let key_refs = vault.own_keypairs();
                let meta = decrypt_ssp1_file_atomic(
                    source,
                    destination,
                    &key_refs,
                    options.overwrite,
                    Some(cancel),
                )?;
                return Ok(build_single_summary(
                    OperationMode::Decrypt,
                    1,
                    meta.declared_file_size,
                    1,
                    0,
                    start,
                ));
            }
            _ => {}
        }
    }

    process_path(
        source,
        destination,
        password,
        options,
        Some(cancel),
        |snap| {
            if let Ok(mut guard) = progress.lock() {
                *guard = Some(snap.clone());
            }
        },
    )
}

fn decrypt_age_single_file(
    source: &Path,
    destination: &Path,
    password_bytes: &[u8],
    overwrite: bool,
    cancel: &AtomicBool,
) -> Result<u64, CryptoError> {
    if let Ok(text) = core::str::from_utf8(password_bytes) {
        if text.trim().starts_with("AGE-SECRET-KEY-1") {
            let id = AgeX25519Identity::parse(text)?;
            let ids = [&id];
            let creds = AgeDecryptCredentials::identities(&ids);
            return decrypt_age_file_atomic(source, destination, &creds, overwrite, Some(cancel));
        }
    }
    let creds = AgeDecryptCredentials::passphrase(password_bytes);
    decrypt_age_file_atomic(source, destination, &creds, overwrite, Some(cancel))
}

fn build_single_summary(
    mode: OperationMode,
    files_processed: u64,
    total_bytes: u64,
    tfs2_files: u64,
    tfs1_files: u64,
    start: std::time::Instant,
) -> BatchSummary {
    let elapsed_ms = u64::try_from(start.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);
    let bytes_per_sec = total_bytes.saturating_mul(1000) / elapsed_ms;
    BatchSummary {
        mode,
        files_processed,
        total_bytes,
        tfs2_files,
        tfs1_files,
        empty_dirs_created: 0,
        skipped_symlinks: 0,
        shredded_sources: 0,
        removed_source_dirs: 0,
        elapsed_ms,
        bytes_per_sec,
    }
}

fn spawn_worker(
    state: &Rc<RefCell<AppState>>,
    source: PathBuf,
    destination: PathBuf,
    password: LockedBytes,
    overwrite: bool,
    delete_source_after_verify: bool,
    legacy_tfs1_policy: LegacyTfs1Policy,
) {
    let (hwnd, mode, format, pq_vault, start_lock_epoch) = {
        let st = state.borrow();
        let vault = st.pq_vault.borrow().clone();
        (st.hwnd, st.mode, st.format, vault, st.lock_epoch)
    };
    let options = BatchOptions {
        mode,
        format,
        overwrite,
        symlink_policy: SymlinkPolicy::Reject,
        threads: None,
        preserve_empty_dirs: true,
        delete_source_after_verify: mode == OperationMode::Encrypt && delete_source_after_verify,
        legacy_tfs1_policy,
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let latest_progress = Arc::new(Mutex::new(None));
    let result_slot = Arc::new(Mutex::new(None));

    let worker_cancel = Arc::clone(&cancel);
    let worker_progress = Arc::clone(&latest_progress);
    let worker_result = Arc::clone(&result_slot);
    let hwnd_raw = hwnd as usize;

    let spawn_res = thread::Builder::new()
        .name(String::from("pccryptor-worker"))
        .spawn(move || {
            let _ = pccryptor_core::harden_current_thread_dacl();
            let outcome = run_worker_operation(
                &source,
                &destination,
                &password,
                pq_vault.as_deref(),
                &options,
                worker_cancel.as_ref(),
                &worker_progress,
            );
            drop(password);
            drop(pq_vault);
            if let Ok(mut guard) = worker_result.lock() {
                *guard = Some(outcome);
            }
            // SAFETY: Non-blocking `PostMessageW` safely wakes the UI thread on worker completion.
            unsafe {
                let _ = PostMessageW(hwnd_raw as HWND, WM_APP_WORKER_DONE, 0, 0);
            }
        });

    let Ok(handle) = spawn_res else {
        // `password` was moved into the closure and is already zeroized on `Err` drop.
        {
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.progress_tone = BannerTone::Error;
            st.progress_text = String::from(main_ui::worker_spawn_err_prog(lang));
            st.banner_tone = BannerTone::Error;
            st.banner_text = String::from(main_ui::worker_spawn_err(lang));
        }
        sync_controls_and_layout(state);
        return;
    };

    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.worker = Some(WorkerState {
            start_lock_epoch,
            cancel,
            latest_progress,
            result: result_slot,
            handle: Some(handle),
        });
        st.progress_permille = 0;
        st.progress_tone = BannerTone::Accent;
        st.progress_text = String::from(main_ui::kdf_prog(lang));
        st.set_banner(BannerTone::Accent, main_ui::running_banner(mode, lang));
    }

    // SAFETY: Starts periodic 50 ms UI timer to poll worker progress cleanly.
    unsafe {
        let _ = SetTimer(hwnd, TIMER_PROGRESS_ID, TIMER_PROGRESS_MS, None);
    }
    sync_controls_and_layout(state);
}

fn request_cancel(state: &Rc<RefCell<AppState>>) {
    if state.borrow().lifecycle.is_modal_active() {
        return;
    }
    clear_passwords(state);
    let signalled = {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        let worker_active = st.worker.as_ref().is_some_and(|worker| {
            worker.cancel.store(true, Ordering::Release);
            true
        });
        let preflight_active = st.preflight.as_ref().is_some_and(|preflight| {
            preflight.cancel.store(true, Ordering::Release);
            true
        });
        let active = worker_active || preflight_active;
        if active {
            st.set_banner(BannerTone::Warning, main_ui::cancelling_banner(lang));
        }
        active
    };
    if signalled {
        invalidate_all(state);
    }
}

fn poll_progress(state: &Rc<RefCell<AppState>>) {
    let (busy, snap, worker_done, preflight_done) = {
        let st = state.borrow();
        let busy = st.is_busy();
        let snap = st
            .worker
            .as_ref()
            .and_then(|w| w.latest_progress.lock().ok().and_then(|mut g| g.take()));
        let w_done = st.worker.as_ref().is_some_and(|w| {
            w.result.lock().is_ok_and(|g| g.is_some())
                || w.handle.as_ref().is_some_and(JoinHandle::is_finished)
        });
        let p_done = st.preflight.as_ref().is_some_and(|p| {
            p.result.lock().is_ok_and(|g| g.is_some())
                || p.handle.as_ref().is_some_and(JoinHandle::is_finished)
        });
        (busy, snap, w_done, p_done)
    };
    // CRT2-L5: Refresh shared cross-window activity while Main is busy (worker / preflight /
    // modal) so Companion's 300s idle timer never evicts the shared `PqVault` mid-batch.
    sync_main_busy_shared_activity(busy);

    if let Some(snap) = snap {
        let permille = if snap.total_bytes > 0 {
            let p = snap
                .processed_bytes
                .saturating_mul(1000)
                .checked_div(snap.total_bytes)
                .unwrap_or(0)
                .min(1000);
            u32::try_from(p).unwrap_or(1000)
        } else if snap.total_files > 0 {
            let p = snap
                .completed_files
                .saturating_mul(1000)
                .checked_div(snap.total_files)
                .unwrap_or(0)
                .min(1000);
            u32::try_from(p).unwrap_or(1000)
        } else {
            0
        };

        let current = snap
            .current_file
            .as_ref()
            .map_or_else(String::new, |p| format!(" • {}", p.display()));
        {
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.progress_permille = permille;
            st.progress_text = main_ui::progress_line(
                snap.completed_files,
                snap.total_files,
                snap.processed_bytes,
                snap.total_bytes,
                snap.bytes_per_sec,
                &current,
                lang,
            );
        }
        invalidate_all(state);
    }

    // Completion fallbacks guarantee UI never stalls even if `PostMessageW` is dropped.
    if preflight_done {
        finish_preflight_worker(state);
    }
    if worker_done {
        finish_worker(state);
    }
}

fn finish_worker(state: &Rc<RefCell<AppState>>) {
    let (hwnd, worker_opt) = {
        let mut st = state.borrow_mut();
        (st.hwnd, st.worker.take())
    };
    // SAFETY: Stops the progress polling timer with zero borrow held.
    unsafe {
        let _ = KillTimer(hwnd, TIMER_PROGRESS_ID);
    }
    clear_passwords(state);

    let Some(mut worker) = worker_opt else {
        return;
    };
    if let Some(handle) = worker.handle.take() {
        let _ = handle.join();
    }
    if !is_window_live(hwnd, state) {
        return;
    }

    let outcome = worker.result.lock().ok().and_then(|mut g| g.take());
    // Epoch gate (`EXT-R5-01`): drop late completion if `WTS_SESSION_LOCK` fired mid-worker so
    // the session-locked warning banner is never overwritten.
    if state.borrow().lock_epoch != worker.start_lock_epoch {
        drop(outcome);
        sync_controls_and_layout(state);
        return;
    }
    touch_main_activity(&mut state.borrow_mut());
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        match outcome {
            Some(Ok(summary)) => {
                let (tone, text) = errors_ui::format_summary(&summary, lang);
                st.progress_permille = 1000;
                st.progress_tone = tone;
                st.progress_text = main_ui::done_progress_line(
                    summary.files_processed,
                    summary.total_bytes,
                    summary.bytes_per_sec,
                    lang,
                );
                st.set_banner(tone, &text);
            }
            Some(Err(CryptoError::Cancelled)) => {
                st.progress_tone = BannerTone::Warning;
                st.progress_text = String::from(main_ui::op_cancelled_prog(lang));
                st.set_banner(
                    BannerTone::Warning,
                    &errors_ui::format_error(&CryptoError::Cancelled, lang),
                );
            }
            Some(Err(err)) => {
                st.progress_tone = BannerTone::Error;
                st.progress_text = String::from(main_ui::op_error_prog(lang));
                st.banner_tone = BannerTone::Error;
                st.banner_text = errors_ui::format_error(&err, lang);
            }
            None => {
                st.progress_tone = BannerTone::Error;
                st.progress_text = String::from(main_ui::worker_no_res_prog(lang));
                st.banner_tone = BannerTone::Error;
                st.banner_text = String::from(main_ui::worker_no_res_banner(lang));
            }
        }
    }
    sync_controls_and_layout(state);
}

fn sync_main_busy_shared_activity(is_busy: bool) {
    if is_busy {
        touch_shared_ui_activity();
    }
}

struct ChildWindowClosePlan {
    prev_viewer: Option<SecureViewerWindow>,
    modal_viewer_hwnd: Option<HWND>,
    prev_explorer: Option<SecureExplorerWindow>,
    modal_explorer_hwnd: Option<HWND>,
    prev_companion: Option<CompanionWindow>,
    modal_companion_hwnd: Option<HWND>,
}

fn plan_child_window_close(st: &mut AppState) -> ChildWindowClosePlan {
    let (prev_viewer, modal_viewer_hwnd) = if st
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
    };
    let (prev_explorer, modal_explorer_hwnd) = if st
        .active_explorer
        .as_ref()
        .is_some_and(SecureExplorerWindow::is_modal_active)
    {
        (
            None,
            st.active_explorer.as_ref().map(SecureExplorerWindow::hwnd),
        )
    } else {
        (st.active_explorer.take(), None)
    };
    let (prev_companion, modal_companion_hwnd) = if st
        .active_companion
        .as_ref()
        .is_some_and(CompanionWindow::is_modal_active)
    {
        (
            None,
            st.active_companion.as_ref().map(CompanionWindow::hwnd),
        )
    } else {
        (st.active_companion.take(), None)
    };
    ChildWindowClosePlan {
        prev_viewer,
        modal_viewer_hwnd,
        prev_explorer,
        modal_explorer_hwnd,
        prev_companion,
        modal_companion_hwnd,
    }
}

fn execute_child_window_close(plan: ChildWindowClosePlan, notify_session_lock: bool) {
    if let Some(viewer) = plan.prev_viewer {
        viewer.panic_close();
    } else if let Some(vhwnd) = plan.modal_viewer_hwnd {
        // SAFETY: Requests modal-safe immediate RAM/surface wipe and deferred `WM_CLOSE` without
        // destroying or dropping an active modal owner mid-dialog (`EXT-R5-02`).
        unsafe {
            if !vhwnd.is_null() && IsWindow(vhwnd) != 0 {
                let _ = SendMessageW(vhwnd, WM_CLOSE, 0, 0);
            }
        }
    }
    if let Some(explorer) = plan.prev_explorer {
        if notify_session_lock {
            explorer.notify_session_lock();
        }
        explorer.panic_close();
    } else if let Some(exp_hwnd) = plan.modal_explorer_hwnd {
        // SAFETY: Notifies lock (when requested) and requests modal-safe deferred close without
        // dropping or destroying an active modal owner mid-dialog (`EXT-R3-03` / `EXT-R5-02`).
        unsafe {
            if !exp_hwnd.is_null() && IsWindow(exp_hwnd) != 0 {
                if notify_session_lock {
                    let _ = SendMessageW(exp_hwnd, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
                let _ = SendMessageW(exp_hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
    if let Some(companion) = plan.prev_companion {
        if notify_session_lock {
            companion.notify_session_lock();
        }
        companion.close();
    } else if let Some(comp_hwnd) = plan.modal_companion_hwnd {
        // SAFETY: Notifies lock (when requested) and requests modal-safe deferred close without
        // dropping or destroying an active modal owner mid-dialog (`EXT-R3-03` / `EXT-R5-02`).
        unsafe {
            if !comp_hwnd.is_null() && IsWindow(comp_hwnd) != 0 {
                if notify_session_lock {
                    let _ = SendMessageW(comp_hwnd, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
                let _ = SendMessageW(comp_hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

fn join_workers_detached(
    hwnd: HWND,
    preflight_opt: Option<PreflightWorkerState>,
    worker_opt: Option<WorkerState>,
) {
    if !hwnd.is_null() {
        // SAFETY: Stops progress timer strictly outside any `RefCell` borrow.
        unsafe {
            let _ = KillTimer(hwnd, TIMER_PROGRESS_ID);
        }
    }
    if let Some(mut preflight) = preflight_opt {
        preflight.cancel.store(true, Ordering::Release);
        if let Some(handle) = preflight.handle.take() {
            let _ = handle.join();
        }
        if let Ok(mut guard) = preflight.result.lock() {
            let _ = guard.take();
        }
    }
    if let Some(mut worker) = worker_opt {
        worker.cancel.store(true, Ordering::Release);
        if let Some(handle) = worker.handle.take() {
            let _ = handle.join();
        }
        if let Ok(mut guard) = worker.result.lock() {
            let _ = guard.take();
        }
    }
}

fn stop_and_join_workers_sync(state: &Rc<RefCell<AppState>>) {
    let (hwnd, worker_opt, preflight_opt, child_plan, prev_pop) = {
        let mut st = state.borrow_mut();
        *st.pq_vault.borrow_mut() = None;
        let prev_pop = st.active_lang_popover.take();
        st.lang_popover_deactivated = None;
        let preflight_opt = st.preflight.take();
        if let Some(ref preflight) = preflight_opt {
            preflight.cancel.store(true, Ordering::Release);
        }
        let worker_opt = st.worker.take();
        if let Some(ref worker) = worker_opt {
            worker.cancel.store(true, Ordering::Release);
        }
        let child_plan = plan_child_window_close(&mut st);
        (st.hwnd, worker_opt, preflight_opt, child_plan, prev_pop)
    };
    drop(prev_pop);
    execute_child_window_close(child_plan, false);
    clear_passwords(state);
    join_workers_detached(hwnd, preflight_opt, worker_opt);
    let _ = clear_any_owned_protected_clipboard(hwnd);
    scrub_ui_thread_stack();
}

fn handle_command(state: &Rc<RefCell<AppState>>, id: u16, notify_code: u16) {
    if id == control_id::EDIT_SOURCE && notify_code == u16::try_from(EN_CHANGE).unwrap_or(0x300) {
        let skip = {
            let st = state.borrow();
            st.lifecycle.programmatic_edit || st.is_busy()
        };
        if !skip {
            refresh_source_hint(state);
        }
        return;
    }

    // Strictly filter button notifications to `BN_CLICKED (0)` so `BN_DOUBLECLICKED` / focus
    // notifications never double-fire theme, visibility toggle, dialogs, or encryption.
    if notify_code != u16::try_from(BN_CLICKED).unwrap_or(0) {
        return;
    }

    match id {
        control_id::BTN_THEME => {
            let (next, dpi, lang) = {
                let st = state.borrow();
                (st.theme.mode.toggle(), st.theme.dpi, st.lang())
            };
            rebuild_theme(state, next, dpi, lang);
        }
        control_id::BTN_LANG => toggle_lang_popover(state),
        control_id::BTN_MODE_ENCRYPT => set_mode(state, OperationMode::Encrypt),
        control_id::BTN_MODE_DECRYPT => set_mode(state, OperationMode::Decrypt),
        control_id::BTN_COMPANION => open_companion_window(state),
        control_id::BTN_FMT_TFS2 => set_format(state, FileFormat::Tfs2),
        control_id::BTN_FMT_TFS1 => set_format(state, FileFormat::Tfs1),
        control_id::CHK_SHRED_SOURCE => toggle_shred_source(state),
        control_id::BTN_SRC_FILE => pick_source_file_dialog(state),
        control_id::BTN_SRC_DIR => pick_source_dir_dialog(state),
        control_id::BTN_DEST_PICK => pick_destination_dialog(state),
        control_id::BTN_TOGGLE_PW => toggle_password_visibility(state),
        control_id::BTN_START => start_operation(state),
        control_id::BTN_VIEWER => open_secure_viewer(state),
        control_id::BTN_CLEAR_ALL => clean_slate_clear(state),
        control_id::BTN_CANCEL => request_cancel(state),
        _ => {}
    }
}

fn source_path_opens_explorer(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && (fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
            || detect_path_archive_candidate(path).is_some())
}

fn toggle_lang_popover(state: &Rc<RefCell<AppState>>) {
    let (existing, recent_deactivate, consumed_gen) = {
        let mut st = state.borrow_mut();
        (
            st.active_lang_popover.take(),
            st.lang_popover_deactivated.take(),
            st.lang_popover_consumed_gen,
        )
    };
    if let Some(pop) = existing {
        let should_stay_closed = pop.is_open() || pop.was_dismissed_by_deactivate();
        let gen = pop.generation();
        pop.close();
        if should_stay_closed {
            state.borrow_mut().lang_popover_consumed_gen = gen;
            return;
        }
    } else if let Some((closed_gen, when)) = recent_deactivate {
        if closed_gen != consumed_gen && when.elapsed() < Duration::from_millis(1_500) {
            state.borrow_mut().lang_popover_consumed_gen = closed_gen;
            return;
        }
    }
    let (hwnd, hinstance, btn_lang, mode, dpi, lang, show_child, next_gen) = {
        let mut st = state.borrow_mut();
        if st.is_busy() {
            return;
        }
        let Some(btn_lang) = st.controls.as_ref().map(|c| c.btn_lang) else {
            return;
        };
        st.lang_popover_gen = st.lang_popover_gen.wrapping_add(1);
        if st.lang_popover_gen == 0 {
            st.lang_popover_gen = 1;
        }
        (
            st.hwnd,
            st.hinstance,
            btn_lang,
            st.theme.mode,
            st.theme.dpi,
            st.lang(),
            st.show_child_viewer,
            st.lang_popover_gen,
        )
    };
    let mut anchor = RECT {
        left: 0,
        top: 0,
        right: 120,
        bottom: 40,
    };
    // SAFETY: Queries screen coordinates of live `btn_lang` with zero borrows held.
    unsafe {
        let _ = GetWindowRect(btn_lang, ptr::from_mut(&mut anchor));
    }
    if let Some(pop) = LangPopover::open(LangPopoverOpenParams {
        hinstance,
        owner: hwnd,
        anchor_screen: anchor,
        mode,
        dpi,
        current_lang: lang,
        show_window: show_child,
        generation: next_gen,
    }) {
        let prev = state.borrow_mut().active_lang_popover.replace(pop);
        drop(prev);
    }
}

fn refresh_main_button_captions(
    h: &ControlHwnds,
    mode: ThemeMode,
    cur_mode: OperationMode,
    is_explorer: bool,
    shred_on: bool,
    pw_revealed: bool,
    new_lang: Lang,
) {
    let pairs: &[(HWND, &str)] = &[
        (h.btn_lang, new_lang.short_code()),
        (h.btn_theme, mode.toggle_button_label_for_lang(new_lang)),
        (h.btn_companion, main_ui::btn_companion(new_lang)),
        (
            h.btn_mode_encrypt,
            main_ui::btn_mode(OperationMode::Encrypt, new_lang),
        ),
        (
            h.btn_mode_decrypt,
            main_ui::btn_mode(OperationMode::Decrypt, new_lang),
        ),
        (
            h.btn_fmt_tfs2,
            main_ui::btn_format(FileFormat::Tfs2, new_lang),
        ),
        (
            h.btn_fmt_tfs1,
            main_ui::btn_format(FileFormat::Tfs1, new_lang),
        ),
        (h.btn_src_file, main_ui::btn_file(new_lang)),
        (h.btn_src_dir, main_ui::btn_folder(new_lang)),
        (h.btn_dest_pick, main_ui::btn_choose(new_lang)),
        (
            h.btn_toggle_pw,
            main_ui::btn_toggle_pw(pw_revealed, new_lang),
        ),
        (h.btn_start, main_ui::btn_mode(cur_mode, new_lang)),
        (h.btn_viewer, main_ui::btn_ram_open(is_explorer, new_lang)),
        (h.btn_clear, main_ui::btn_clear(new_lang)),
        (h.btn_cancel, main_ui::btn_cancel(new_lang)),
    ];
    for &(ctl, text) in pairs {
        if !ctl.is_null() {
            let wide = to_wide_null(text);
            // SAFETY: Validates live child button HWND and updates caption outside any borrow.
            unsafe {
                if IsWindow(ctl) != 0 {
                    let _ = SetWindowTextW(ctl, wide.as_ptr());
                }
            }
        }
    }
    sync_main_shred_check_state(h.chk_shred_source, shred_on, new_lang);
}

fn apply_language(state: &Rc<RefCell<AppState>>, new_lang: Lang) {
    let (prev_pop, hwnd, mode, dpi, busy, src_hwnd, old_lang, closing_or_closed) = {
        let mut st = state.borrow_mut();
        st.lang_popover_deactivated = None;
        let prev_pop = st.active_lang_popover.take();
        let closing_or_closed = st.lifecycle.destroyed
            || st.lifecycle.modal_close == ModalCloseState::DeferredAfterModal;
        (
            prev_pop,
            st.hwnd,
            st.theme.mode,
            st.theme.dpi,
            st.is_busy(),
            st.controls.as_ref().map(|c| c.edit_source),
            st.lang(),
            closing_or_closed,
        )
    };
    drop(prev_pop);

    if closing_or_closed || old_lang == new_lang || hwnd.is_null() {
        return;
    }
    // SAFETY: Validates live MainWindow HWND before mutating global `active_lang()` or child controls.
    if unsafe { IsWindow(hwnd) == 0 } {
        return;
    }

    set_active_lang(new_lang);

    // Rebuild fonts/theme with CJK face selection (`BLK10-EXT-17` safe `old_theme` drop order).
    rebuild_theme(state, mode, dpi, new_lang);

    // Update static redacted OS window title & password placeholders.
    let title_w = to_wide_null(main_window_title(new_lang));
    // SAFETY: Zero borrows held before `SetWindowTextW`.
    unsafe {
        if !hwnd.is_null() && IsWindow(hwnd) != 0 {
            let _ = SetWindowTextW(hwnd, title_w.as_ptr());
        }
    }
    if let Some(ref c) = state.borrow().controls {
        c.field_password
            .set_placeholder(main_ui::pw_placeholder(new_lang));
        c.field_confirm
            .set_placeholder(main_ui::pw_confirm_placeholder(new_lang));
    }

    // Refresh Win32 child button captions for accessibility & tests (`16/16` buttons, `KB-15A-04`).
    let source = src_hwnd.map_or_else(PathBuf::new, read_edit_path);
    let is_explorer = source_path_opens_explorer(&source);
    let (handles_opt, cur_mode, shred_on, pw_revealed) = {
        let st = state.borrow();
        (
            st.controls.as_ref().map(Controls::hwnds),
            st.mode,
            st.shred_source_after_verify,
            st.security.password_revealed,
        )
    };
    if let Some(h) = handles_opt {
        refresh_main_button_captions(
            &h,
            mode,
            cur_mode,
            is_explorer,
            shred_on,
            pw_revealed,
            new_lang,
        );
    }

    // Refresh source hint & idle status texts cleanly in `new_lang`.
    let hint = inspect_source_hint_for_lang(&source, cur_mode, new_lang);
    {
        let mut st = state.borrow_mut();
        st.source_hint = hint;
        if !busy {
            st.progress_text = String::from(main_ui::ready_text(new_lang));
            if st.banner_tone == BannerTone::Neutral {
                st.set_banner(
                    BannerTone::Neutral,
                    main_ui::mode_banner(cur_mode, new_lang),
                );
            }
        }
    }

    sync_controls_and_layout(state);
    propagate_language_to_children(state, new_lang);
}

fn propagate_language_to_children(state: &Rc<RefCell<AppState>>, new_lang: Lang) {
    let comp_hwnd = state
        .borrow()
        .active_companion
        .as_ref()
        .map(CompanionWindow::hwnd);
    if let Some(ch) = comp_hwnd {
        crate::companion::apply_companion_language_by_hwnd(ch, new_lang);
    }
    let exp_hwnd = state
        .borrow()
        .active_explorer
        .as_ref()
        .map(SecureExplorerWindow::hwnd);
    if let Some(eh) = exp_hwnd {
        crate::explorer_window::apply_explorer_language_by_hwnd(eh, new_lang);
    }
    let viewer_hwnd = state
        .borrow()
        .active_viewer
        .as_ref()
        .map(SecureViewerWindow::hwnd);
    if let Some(vh) = viewer_hwnd {
        crate::viewer_window::apply_viewer_language_by_hwnd(vh, new_lang);
    }
}

/// Full atomic clean-slate reset («Очистить» / `Ctrl+Shift+Delete`, `BLK-08B`).
///
/// Refuses to run during active worker/preflight/modal execution; otherwise closes all child
/// windows (`active_explorer`, `active_viewer`, `active_companion`), clears path fields,
/// deterministically zeroizes `VirtualLock` passwords & `pq_vault`, clears Protected Clipboard
/// if owned by `PcCryptor`, and resets hints/progress/status banner.
fn clean_slate_clear(state: &Rc<RefCell<AppState>>) {
    let (hwnd, mode, lang, edits, child_plan, prev_pop) = {
        let mut st = state.borrow_mut();
        if st.is_busy() {
            return;
        }
        st.shred_source_after_verify = false;
        let prev_pop = st.active_lang_popover.take();
        let child_plan = plan_child_window_close(&mut st);
        (
            st.hwnd,
            st.mode,
            st.lang(),
            st.controls.as_ref().map(|c| (c.edit_source, c.edit_dest)),
            child_plan,
            prev_pop,
        )
    };
    drop(prev_pop);

    // 1. Close (or modal-safely wipe & defer-close) all open child windows (`EXT-R5-02`).
    execute_child_window_close(child_plan, false);

    // 2. Clear `Источник` & `Назначение` completely.
    if let Some((src_h, dst_h)) = edits {
        set_edit_path(state, src_h, Path::new(""));
        set_edit_path(state, dst_h, Path::new(""));
    }

    // 3. Zeroize both `VirtualLock` password fields & reset reveal flag back to hidden (`••••`).
    clear_passwords(state);

    // 4. Deterministically zeroize in-RAM imported SendOtherSocials PQ vault (`pq_vault`).
    {
        let st = state.borrow();
        *st.pq_vault.borrow_mut() = None;
    }

    // 5. Clear Protected Clipboard if still owned by `PcCryptor` (foreign clipboard untouched).
    // Never silently swallow `RetryBusy` (`KB-08-03`): warn user and preserve receipt for retry.
    let clip_status = clear_any_owned_protected_clipboard(hwnd);

    // 6. Reset source_hint, progress (0%), and status banner truthfully.
    let clean_hint = inspect_source_hint_for_lang(Path::new(""), mode, lang);
    {
        let mut st = state.borrow_mut();
        st.source_hint = clean_hint;
        st.progress_permille = 0;
        st.progress_tone = BannerTone::Accent;
        st.progress_text = String::from(main_ui::ready_text(lang));
        if clip_status == ClipboardClearStatus::RetryBusy {
            st.set_banner(BannerTone::Warning, main_ui::clear_clip_busy_banner(lang));
        } else {
            st.set_banner(BannerTone::Neutral, main_ui::clear_done_banner(lang));
        }
    }

    scrub_ui_thread_stack();
    sync_controls_and_layout(state);
}

fn open_companion_window(state: &Rc<RefCell<AppState>>) {
    let (src_hwnd, vault_slot, theme_mode, lang, show_child, companion_modal_active) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        (
            st.controls.as_ref().map(|c| c.edit_source),
            Rc::clone(&st.pq_vault),
            st.theme.mode,
            st.lang(),
            st.show_child_viewer,
            st.active_companion
                .as_ref()
                .is_some_and(CompanionWindow::is_modal_active),
        )
    };
    if companion_modal_active {
        set_main_banner_and_repaint(
            state,
            BannerTone::Warning,
            main_ui::close_comp_dialog_first(lang),
        );
        return;
    }
    let source = src_hwnd.map_or_else(PathBuf::new, read_edit_path);
    let prev = state.borrow_mut().active_companion.take();
    if let Some(p) = prev {
        p.close();
    }
    match CompanionWindow::create_with_lang(vault_slot, source, theme_mode, lang, show_child) {
        Ok(comp) => {
            let displaced = state.borrow_mut().active_companion.replace(comp);
            drop(displaced);
        }
        Err(msg) => {
            let mut st = state.borrow_mut();
            st.banner_tone = BannerTone::Error;
            st.banner_text = msg;
        }
    }
    invalidate_all(state);
}

fn set_main_banner_and_repaint(state: &Rc<RefCell<AppState>>, tone: BannerTone, msg: &str) {
    {
        let mut st = state.borrow_mut();
        st.set_banner(tone, msg);
    }
    invalidate_all(state);
}

fn close_active_child_windows(state: &Rc<RefCell<AppState>>) {
    let (prev_viewer, modal_viewer_hwnd, prev_explorer, modal_explorer_hwnd) = {
        let mut st = state.borrow_mut();
        let (pv, mv) = if st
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
        };
        let (pe, me) = if st
            .active_explorer
            .as_ref()
            .is_some_and(SecureExplorerWindow::is_modal_active)
        {
            (
                None,
                st.active_explorer.as_ref().map(SecureExplorerWindow::hwnd),
            )
        } else {
            (st.active_explorer.take(), None)
        };
        (pv, mv, pe, me)
    };
    if let Some(prev) = prev_viewer {
        prev.panic_close();
    } else if let Some(vhwnd) = modal_viewer_hwnd {
        // SAFETY: Requests modal-safe wipe & deferred `WM_CLOSE` outside `AppState` borrow.
        unsafe {
            if !vhwnd.is_null() && IsWindow(vhwnd) != 0 {
                let _ = SendMessageW(vhwnd, WM_CLOSE, 0, 0);
            }
        }
    }
    if let Some(prev) = prev_explorer {
        prev.panic_close();
    } else if let Some(ehwnd) = modal_explorer_hwnd {
        // SAFETY: Requests modal-safe wipe & deferred `WM_CLOSE` outside `AppState` borrow.
        unsafe {
            if !ehwnd.is_null() && IsWindow(ehwnd) != 0 {
                let _ = SendMessageW(ehwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

fn open_secure_viewer(state: &Rc<RefCell<AppState>>) {
    let (src_hwnd, pw_opt, pq_vault, theme_mode, lang, show_child) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        let src_h = st.controls.as_ref().map(|c| c.edit_source);
        let pw = st
            .controls
            .as_ref()
            .map(|c| c.field_password.export_locked_bytes());
        let vault = st.pq_vault.borrow().clone();
        (
            src_h,
            pw,
            vault,
            st.theme.mode,
            st.lang(),
            st.show_child_viewer,
        )
    };

    let source = src_hwnd.map_or_else(PathBuf::new, read_edit_path);
    if source.as_os_str().is_empty() {
        set_main_banner_and_repaint(state, BannerTone::Warning, main_ui::pick_src_for_ram(lang));
        return;
    }

    let Ok(src_meta) = fs::symlink_metadata(&source) else {
        set_main_banner_and_repaint(state, BannerTone::Error, main_ui::src_not_found(lang));
        return;
    };
    if is_reparse_or_symlink(&src_meta) {
        set_main_banner_and_repaint(state, BannerTone::Error, errors_ui::hint_symlink(lang));
        return;
    }

    let Some(password) = pw_opt else {
        return;
    };

    // Unified Entry Point (BLK-07B): folder OR encrypted/plain archive launches SecureExplorerWindow!
    let archive_candidate = if src_meta.is_file() {
        detect_path_archive_candidate(&source)
    } else {
        None
    };
    if archive_candidate == Some(ArchiveFormat::RarUnsupported) {
        set_main_banner_and_repaint(state, BannerTone::Error, rar_unsupported_notice(lang));
        return;
    }
    if src_meta.is_dir() || archive_candidate.is_some() {
        launch_secure_explorer(
            state, source, password, pq_vault, theme_mode, lang, show_child,
        );
        return;
    }

    let is_ssp_with_vault =
        detect_container_kind(&source).ok() == Some(ContainerKind::Ssp1) && pq_vault.is_some();
    if password.is_empty() && !is_ssp_with_vault {
        set_main_banner_and_repaint(
            state,
            BannerTone::Warning,
            main_ui::enter_pw_for_viewer(lang),
        );
        return;
    }

    close_active_child_windows(state);
    clear_passwords(state);

    let outer_name = original_display_name(&source);
    let mut cfg = SecureViewerConfig::new(source, password, theme_mode);
    cfg.pq_vault = pq_vault;
    cfg.show_window = show_child;
    match SecureViewerWindow::create_with_lang(cfg, lang) {
        Ok(viewer) => {
            let tone = viewer.banner_tone();
            let prev = {
                let mut st = state.borrow_mut();
                st.set_banner(tone, &main_ui::viewer_opened_banner(&outer_name, lang));
                st.active_viewer.replace(viewer)
            };
            drop(prev);
            invalidate_all(state);
        }
        Err(msg) => {
            {
                let mut st = state.borrow_mut();
                st.banner_tone = BannerTone::Error;
                st.banner_text = msg;
            }
            invalidate_all(state);
        }
    }
}

fn launch_secure_explorer(
    state: &Rc<RefCell<AppState>>,
    source: PathBuf,
    password: LockedBytes,
    pq_vault: Option<Arc<PqVault>>,
    theme_mode: ThemeMode,
    lang: Lang,
    show_child: bool,
) {
    close_active_child_windows(state);
    clear_passwords(state);

    // Non-secret outer folder or container label only (ZERO inner archive filenames in Main Window!).
    let outer_name = safe_outer_label(&source);
    let mut cfg = SecureExplorerConfig::new(source, password, theme_mode);
    cfg.pq_vault = pq_vault;
    cfg.show_window = show_child;
    match SecureExplorerWindow::create_with_lang(cfg, lang) {
        Ok(explorer) => {
            let tone = explorer.banner_tone();
            let prev = {
                let mut st = state.borrow_mut();
                st.set_banner(tone, &main_ui::explorer_opened_banner(&outer_name, lang));
                st.active_explorer.replace(explorer)
            };
            drop(prev);
            invalidate_all(state);
        }
        Err(msg) => {
            {
                let mut st = state.borrow_mut();
                st.banner_tone = BannerTone::Error;
                st.banner_text = msg;
            }
            invalidate_all(state);
        }
    }
}

fn handle_tab_navigation(state: &Rc<RefCell<AppState>>, reverse: bool) {
    let Some(h) = state.borrow().controls.as_ref().map(Controls::hwnds) else {
        return;
    };
    let candidates = [
        h.btn_companion,
        h.btn_lang,
        h.btn_theme,
        h.btn_mode_encrypt,
        h.btn_mode_decrypt,
        h.btn_fmt_tfs2,
        h.btn_fmt_tfs1,
        h.chk_shred_source,
        h.edit_source,
        h.btn_src_file,
        h.btn_src_dir,
        h.edit_dest,
        h.btn_dest_pick,
        h.field_password,
        h.btn_toggle_pw,
        h.field_confirm,
        h.btn_start,
        h.btn_viewer,
        h.btn_clear,
        h.btn_cancel,
    ];
    let order: Vec<HWND> = candidates
        .into_iter()
        .filter(|&ctl| {
            !ctl.is_null()
                // SAFETY: `IsWindowVisible` / `IsWindowEnabled` are safe on live child HWNDs.
                && unsafe { IsWindowVisible(ctl) != 0 && IsWindowEnabled(ctl) != 0 }
        })
        .collect();
    if order.is_empty() {
        return;
    }

    // SAFETY: Queries current focused HWND on the UI thread with no borrow held.
    let current = unsafe { GetFocus() };
    let next_idx = match order.iter().position(|&ctl| ctl == current) {
        Some(pos) if reverse => {
            if pos == 0 {
                order.len().saturating_sub(1)
            } else {
                pos - 1
            }
        }
        Some(pos) => (pos + 1) % order.len(),
        None if reverse => order.len().saturating_sub(1),
        None => 0,
    };
    if let Some(&target) = order.get(next_idx) {
        // SAFETY: Zero `RefCell` borrows held before `SetFocus`.
        unsafe {
            let _ = SetFocus(target);
        }
    }
}

fn handle_enter_key(state: &Rc<RefCell<AppState>>, focused_hwnd: HWND) {
    let Some(h) = state.borrow().controls.as_ref().map(Controls::hwnds) else {
        return;
    };
    if focused_hwnd == h.edit_source
        || focused_hwnd == h.edit_dest
        || focused_hwnd == h.field_password
        || focused_hwnd == h.field_confirm
    {
        start_operation(state);
        return;
    }
    // SAFETY: Query control ID and enabled state with no borrow held.
    let enabled = !focused_hwnd.is_null() && unsafe { IsWindowEnabled(focused_hwnd) != 0 };
    if enabled {
        // SAFETY: `focused_hwnd` is a verified non-null enabled child control HWND on the UI thread.
        let ctrl_id = u16::try_from(unsafe { GetDlgCtrlID(focused_hwnd) }).unwrap_or(0);
        if ctrl_id != 0 {
            handle_command(state, ctrl_id, u16::try_from(BN_CLICKED).unwrap_or(0));
        }
    }
}

const fn main_btn_spec(
    variant: FluentBtnVariant,
    label: &str,
    parent_bg: u32,
    bold_font: bool,
) -> OwnerButtonSpec<'_> {
    OwnerButtonSpec {
        variant,
        label,
        icon: None,
        parent_bg,
        radius_logical: 7,
        bold_font,
        toggle_switch: None,
    }
}

fn build_main_mode_button_spec(st: &AppState, id: u16) -> Option<OwnerButtonSpec<'_>> {
    let p = &st.theme.palette;
    let lang = st.lang();
    let spec = match id {
        control_id::BTN_MODE_ENCRYPT | control_id::BTN_MODE_DECRYPT => {
            let is_enc = id == control_id::BTN_MODE_ENCRYPT;
            let active = (is_enc && st.mode == OperationMode::Encrypt)
                || (!is_enc && st.mode == OperationMode::Decrypt);
            let var = if active {
                FluentBtnVariant::SegmentActive
            } else {
                FluentBtnVariant::SegmentInactive
            };
            let lbl = main_ui::btn_mode(
                if is_enc {
                    OperationMode::Encrypt
                } else {
                    OperationMode::Decrypt
                },
                lang,
            );
            main_btn_spec(var, lbl, p.subtle_bg, active)
        }
        control_id::BTN_FMT_TFS2 | control_id::BTN_FMT_TFS1 => {
            let is_tfs2 = id == control_id::BTN_FMT_TFS2;
            let active = (is_tfs2 && st.format == FileFormat::Tfs2)
                || (!is_tfs2 && st.format == FileFormat::Tfs1);
            let var = if active {
                FluentBtnVariant::ActiveToggle
            } else {
                FluentBtnVariant::Secondary
            };
            let lbl = main_ui::btn_format(
                if is_tfs2 {
                    FileFormat::Tfs2
                } else {
                    FileFormat::Tfs1
                },
                lang,
            );
            OwnerButtonSpec {
                radius_logical: 15,
                ..main_btn_spec(var, lbl, p.card_bg, active)
            }
        }
        control_id::CHK_SHRED_SOURCE => {
            let shred_bg = if st.shred_source_after_verify {
                p.warning_bg
            } else {
                p.subtle_bg
            };
            OwnerButtonSpec {
                toggle_switch: Some((st.shred_source_after_verify, true)),
                ..main_btn_spec(
                    FluentBtnVariant::Subtle,
                    main_ui::shred_toggle_label(lang),
                    shred_bg,
                    st.shred_source_after_verify,
                )
            }
        }
        _ => return None,
    };
    Some(spec)
}

fn build_main_owner_button_spec(st: &AppState, id: u16) -> Option<OwnerButtonSpec<'_>> {
    if let Some(mode_spec) = build_main_mode_button_spec(st, id) {
        return Some(mode_spec);
    }
    let p = &st.theme.palette;
    let lang = st.lang();
    let spec = match id {
        control_id::BTN_THEME => OwnerButtonSpec {
            icon: Some(FluentIcon::ThemeHalf),
            ..main_btn_spec(
                FluentBtnVariant::Subtle,
                st.theme.mode.toggle_button_label_for_lang(lang),
                p.window_bg,
                false,
            )
        },
        control_id::BTN_LANG => OwnerButtonSpec {
            icon: Some(FluentIcon::Globe),
            ..main_btn_spec(
                FluentBtnVariant::Secondary,
                lang.short_code(),
                p.window_bg,
                true,
            )
        },
        control_id::BTN_COMPANION => main_btn_spec(
            FluentBtnVariant::Secondary,
            main_ui::btn_companion(lang),
            p.window_bg,
            false,
        ),
        control_id::BTN_SRC_FILE => main_btn_spec(
            FluentBtnVariant::Secondary,
            main_ui::btn_file(lang),
            p.card_bg,
            false,
        ),
        control_id::BTN_SRC_DIR => main_btn_spec(
            FluentBtnVariant::Secondary,
            main_ui::btn_folder(lang),
            p.card_bg,
            false,
        ),
        control_id::BTN_DEST_PICK => main_btn_spec(
            FluentBtnVariant::Secondary,
            main_ui::btn_choose(lang),
            p.card_bg,
            false,
        ),
        control_id::BTN_TOGGLE_PW => main_btn_spec(
            FluentBtnVariant::Secondary,
            main_ui::btn_toggle_pw(st.security.password_revealed, lang),
            p.card_bg,
            false,
        ),
        control_id::BTN_START => main_btn_spec(
            FluentBtnVariant::Primary,
            main_ui::btn_mode(st.mode, lang),
            p.card_bg,
            true,
        ),
        control_id::BTN_VIEWER => {
            let is_explorer = st
                .controls
                .as_ref()
                .map(|c| read_edit_path(c.edit_source))
                .is_some_and(|path| source_path_opens_explorer(&path));
            OwnerButtonSpec {
                icon: Some(FluentIcon::Folder),
                ..main_btn_spec(
                    FluentBtnVariant::TintedAccent,
                    main_ui::btn_ram_open(is_explorer, lang),
                    p.card_bg,
                    true,
                )
            }
        }
        control_id::BTN_CLEAR_ALL => main_btn_spec(
            FluentBtnVariant::Secondary,
            main_ui::btn_clear(lang),
            p.card_bg,
            false,
        ),
        control_id::BTN_CANCEL => {
            let active = st.is_worker_active();
            let var = if active {
                FluentBtnVariant::DangerSolid
            } else {
                FluentBtnVariant::Subtle
            };
            main_btn_spec(var, main_ui::btn_cancel(lang), p.card_bg, active)
        }
        _ => return None,
    };
    Some(spec)
}

fn draw_item(state: &Rc<RefCell<AppState>>, dis: &DRAWITEMSTRUCT) {
    let Ok(st) = state.try_borrow() else {
        return;
    };
    let id = u16::try_from(dis.CtlID).unwrap_or(0);
    if let Some(spec) = build_main_owner_button_spec(&st, id) {
        draw_fluent_owner_button(dis, &st.theme, &spec);
    }
}

fn paint_window_to_hdc(state: &Rc<RefCell<AppState>>, hwnd: HWND, hdc: HDC) {
    if hdc.is_null() {
        return;
    }
    let mut client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `hwnd` is live during `WM_PAINT` / `WM_PRINTCLIENT`.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
    }
    if let Ok(st) = state.try_borrow() {
        let (banner_tone, banner_text) = st.effective_banner();
        let snap = PaintSnapshot {
            mode: st.mode,
            busy: st.is_worker_active(),
            capture_protected: st.security.capture_protected,
            shred_source_after_verify: st.shred_source_after_verify,
            source_hint_tone: st.source_hint.tone,
            source_hint_text: &st.source_hint.text,
            progress_permille: st.progress_permille,
            progress_tone: st.progress_tone,
            progress_text: &st.progress_text,
            banner_tone,
            banner_text: &banner_text,
        };
        paint_window_surface(hdc, client, &st.layout, &st.theme, &snap);
    }
}

fn paint_window(state: &Rc<RefCell<AppState>>, hwnd: HWND) {
    // CRT9-L08: Resync dynamic banner height (grow & shrink) before `BeginPaint` if a runtime
    // security degradation appeared or cleared since the last layout pass.
    let _ = resync_main_banner_layout_if_needed(state);
    let mut ps = PAINTSTRUCT {
        hdc: ptr::null_mut(),
        fErase: 0,
        rcPaint: RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        fRestore: 0,
        fIncUpdate: 0,
        rgbReserved: [0u8; 32],
    };
    // SAFETY: Paired `BeginPaint`/`EndPaint` during `WM_PAINT`.
    unsafe {
        let hdc = BeginPaint(hwnd, ptr::from_mut(&mut ps));
        if hdc.is_null() {
            return;
        }
        paint_window_to_hdc(state, hwnd, hdc);
        let _ = EndPaint(hwnd, ptr::from_ref(&ps));
    }
}

fn create_owner_button(parent: HWND, hinstance: HINSTANCE, id: u16, label: &str) -> HWND {
    let class_w = to_wide_null("BUTTON");
    let text_w = to_wide_null(label);
    let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | u32::try_from(BS_OWNERDRAW).unwrap_or(0x0B);
    // SAFETY: Standard Win32 child button creation with valid UTF-16 strings.
    let btn = unsafe {
        CreateWindowExW(
            0,
            class_w.as_ptr(),
            text_w.as_ptr(),
            style,
            0,
            0,
            100,
            30,
            parent,
            usize::from(id) as _,
            hinstance,
            ptr::null(),
        )
    };
    install_button_hover_tracking(btn);
    btn
}

fn create_path_edit(
    parent: HWND,
    hinstance: HINSTANCE,
    id: u16,
    font: windows_sys::Win32::Graphics::Gdi::HFONT,
) -> HWND {
    let class_w = to_wide_null("EDIT");
    let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | u32::try_from(ES_AUTOHSCROLL).unwrap_or(0x80);
    // SAFETY: Standard Win32 child EDIT control creation for non-secret file paths.
    unsafe {
        let hwnd = CreateWindowExW(
            0,
            class_w.as_ptr(),
            ptr::null(),
            style,
            0,
            0,
            200,
            28,
            parent,
            usize::from(id) as _,
            hinstance,
            ptr::null(),
        );
        if !hwnd.is_null() {
            let _ = SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
        }
        hwnd
    }
}

fn place(hwnd: HWND, rect: RECT) {
    if !hwnd.is_null() {
        // SAFETY: Repositions a live child HWND with zero `RefCell` borrows held.
        unsafe {
            let _ = MoveWindow(hwnd, rect.left, rect.top, rect_w(rect), rect_h(rect), 1);
        }
    }
}

fn set_visible(hwnd: HWND, visible: bool) {
    if !hwnd.is_null() {
        // SAFETY: Toggles visibility of a live child HWND with zero `RefCell` borrows held.
        unsafe {
            let _ = ShowWindow(hwnd, if visible { SW_SHOW } else { SW_HIDE });
        }
    }
}

fn set_enabled(hwnd: HWND, enabled: bool) {
    if !hwnd.is_null() {
        // SAFETY: Enables/disables a live child HWND with zero `RefCell` borrows held.
        unsafe {
            let _ = EnableWindow(hwnd, i32::from(enabled));
        }
    }
}

fn read_edit_path(edit_hwnd: HWND) -> PathBuf {
    if edit_hwnd.is_null() {
        return PathBuf::new();
    }
    // SAFETY: Reads UTF-16 text from a live Win32 EDIT control.
    unsafe {
        let len = GetWindowTextLengthW(edit_hwnd);
        if len <= 0 {
            return PathBuf::new();
        }
        let buf_len = usize::try_from(len).unwrap_or(0).saturating_add(1);
        let mut buf = vec![0u16; buf_len];
        let cap = i32::try_from(buf.len()).unwrap_or(0);
        let _ = GetWindowTextW(edit_hwnd, buf.as_mut_ptr(), cap);
        wide_buf_to_path(&buf)
    }
}

/// Win32 window procedure for the `PcCryptor` main window (`PcCryptorMainWnd`).
///
/// # Safety
/// Must only be invoked by Windows as the registered `WNDCLASSEXW::lpfnWndProc` callback on the
/// owning UI thread; `lparam` for `WM_NCCREATE` must point to a live `CREATESTRUCTW` whose
/// `lpCreateParams` points to a stack-resident [`CreateWindowInit`].
unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = lparam as *const CREATESTRUCTW;
        // SAFETY: `cs` is provided by Windows for `WM_NCCREATE`.
        if let Some(cs_ref) = unsafe { cs.as_ref() } {
            let init = cs_ref.lpCreateParams.cast::<CreateWindowInit>();
            // SAFETY: `init` points to stack-owned `CreateWindowInit` alive across `CreateWindowExW`.
            if let Some(init_ref) = unsafe { init.as_mut() } {
                if let Some(rc) = init_ref.state.take() {
                    rc.borrow_mut().hwnd = hwnd;
                    let raw = Rc::into_raw(rc);
                    // SAFETY: Stores owned `Rc` raw pointer in `GWLP_USERDATA` until `WM_NCDESTROY`.
                    unsafe {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
                    }
                }
            }
        }
        // SAFETY: Zero `RefCell` borrows held before `DefWindowProcW`.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    if msg == WM_ERASEBKGND {
        return 1;
    }

    if msg == WM_NCDESTROY {
        // SAFETY: Queries `GWLP_USERDATA` installed in `WM_NCCREATE` on the owning UI thread.
        let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
        if raw != 0 {
            // SAFETY: Reclaims the single `Rc::into_raw` allocation exactly once on `WM_NCDESTROY`.
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let rc = Rc::from_raw(raw as *const RefCell<AppState>);
                drop(rc);
            }
        }
        // SAFETY: Zero `RefCell` borrows held before `DefWindowProcW`.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    if is_blocked_ime_msg(msg) {
        // CRT13-S2-01: Block all 12 `WM_IME_*` messages directly without `DefWindowProcW`
        // fall-through so OS IME/TSF cannot capture mistyped passwords or synthesize
        // `WM_KEYDOWN` (`VK_TAB` / focus shift / `touch_activity()`) on `PcCryptorMainWnd`.
        return 0;
    }

    if msg == WM_SETFOCUS {
        detach_ime_context(hwnd);
        // SAFETY: Zero `RefCell` borrows held before `DefWindowProcW`.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    if msg == WM_INPUTLANGCHANGE {
        // SAFETY: Zero `RefCell` borrows held before `DefWindowProcW`; re-detach IME strictly
        // afterward so input-language switches cannot re-attach an `HIMC` (`CRT13-S2-01`).
        let res = unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        detach_ime_context(hwnd);
        return res;
    }

    let Some(state) = clone_state(hwnd) else {
        // SAFETY: Default window procedure when no `AppState` is attached.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };
    dispatch_main_message(&state, hwnd, msg, wparam, lparam)
}

fn handle_get_min_max_info(state: &Rc<RefCell<AppState>>, lparam: LPARAM) {
    let dpi = state.borrow().theme.dpi;
    let (min_w, min_h) = outer_size_for_client(
        scale_px(MIN_WINDOW_W, dpi),
        scale_px(MIN_WINDOW_H, dpi),
        dpi,
    );
    let mmi = lparam as *mut MINMAXINFO;
    // SAFETY: `mmi` is provided by Windows for `WM_GETMINMAXINFO`.
    if let Some(info) = unsafe { mmi.as_mut() } {
        info.ptMinTrackSize.x = min_w;
        info.ptMinTrackSize.y = min_h;
    }
}

fn handle_dpi_changed(state: &Rc<RefCell<AppState>>, hwnd: HWND, wparam: WPARAM, lparam: LPARAM) {
    let new_dpi = u32::try_from(wparam & 0xFFFF).unwrap_or(96).max(96);
    let (mode, lang, prev_pop) = {
        let mut st = state.borrow_mut();
        st.lang_popover_deactivated = None;
        let prev_pop = st.active_lang_popover.take();
        (st.theme.mode, st.lang(), prev_pop)
    };
    drop(prev_pop);
    rebuild_theme(state, mode, new_dpi, lang);
    update_window_icons_for_dpi(hwnd, new_dpi, |big, small| {
        state
            .try_borrow_mut()
            .ok()
            .map(|mut st| st.dynamic_icons.replace_handles(big, small))
    });
    let (min_w, min_h) = outer_size_for_client(
        scale_px(MIN_WINDOW_W, new_dpi),
        scale_px(MIN_WINDOW_H, new_dpi),
        new_dpi,
    );
    let suggested = lparam as *const RECT;
    // SAFETY: `suggested` is provided by Windows for `WM_DPICHANGED`, and all borrows are dropped.
    if let Some(r) = unsafe { suggested.as_ref() } {
        // SAFETY: Applies OS-suggested DPI rect clamped to min track with zero borrows held (`DEC-009`).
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
}

fn handle_main_vscroll(state: &Rc<RefCell<AppState>>, hwnd: HWND, wparam: WPARAM) {
    let mut client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `hwnd` is live on UI thread.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
    }
    let ch = rect_h(client);
    let changed = {
        let mut st = state.borrow_mut();
        let max_scroll = (st.content_height - ch).max(0);
        let step = scale_px(36, st.theme.dpi);
        let next = compute_next_vscroll_pos(wparam, st.scroll_y, max_scroll, ch, step);
        if next == st.scroll_y {
            false
        } else {
            st.scroll_y = next;
            true
        }
    };
    if changed {
        sync_controls_and_layout(state);
    }
}

fn handle_main_mousewheel(state: &Rc<RefCell<AppState>>, hwnd: HWND, wparam: WPARAM) {
    let hi = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
    let delta = i32::from(i16::from_ne_bytes(hi.to_ne_bytes()));
    if delta == 0 {
        return;
    }
    let mut client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `hwnd` is live on UI thread.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
    }
    let ch = rect_h(client);
    let changed = {
        let mut st = state.borrow_mut();
        let max_scroll = (st.content_height - ch).max(0);
        if max_scroll <= 0 {
            false
        } else {
            let step = scale_px(48, st.theme.dpi);
            let dy = if delta > 0 { -step } else { step };
            let next = st.scroll_y.saturating_add(dy).clamp(0, max_scroll);
            if next == st.scroll_y {
                false
            } else {
                st.scroll_y = next;
                true
            }
        }
    };
    if changed {
        sync_controls_and_layout(state);
    }
}

fn handle_ctlcolor(state: &Rc<RefCell<AppState>>, hdc: HDC, disabled_style: bool) -> LRESULT {
    let (fg, bg, brush) = {
        let st = state.borrow();
        if disabled_style {
            (
                st.theme.palette.disabled_text,
                st.theme.palette.disabled_bg,
                st.theme.disabled_brush,
            )
        } else {
            (
                st.theme.palette.text_primary,
                st.theme.palette.input_bg,
                st.theme.input_brush,
            )
        }
    };
    // SAFETY: `hdc` is provided by Windows for `WM_CTLCOLOREDIT` / `WM_CTLCOLORSTATIC`.
    unsafe {
        let _ = SetTextColor(hdc, fg);
        let _ = SetBkColor(hdc, bg);
    }
    brush as LRESULT
}

fn handle_password_truncated(state: &Rc<RefCell<AppState>>) {
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.set_banner(BannerTone::Warning, main_ui::pw_truncated_banner(lang));
    }
    invalidate_all(state);
}

fn handle_main_session_lock(state: &Rc<RefCell<AppState>>) {
    let (hwnd, preflight_opt, worker_opt, child_plan, prev_pop) = {
        let mut st = state.borrow_mut();
        st.lock_epoch = st.lock_epoch.wrapping_add(1);
        st.shred_source_after_verify = false;
        *st.pq_vault.borrow_mut() = None;
        let prev_pop = st.active_lang_popover.take();
        // Unconditionally cancel & detach BOTH preflight and main worker regardless of
        // `delete_source_after_verify` so no background thread keeps live `LockedBytes` password
        // or `Arc<PqVault>` keys in RAM while Windows is locked (`EXT-R5-01`).
        let preflight_opt = st.preflight.take();
        if let Some(ref preflight) = preflight_opt {
            preflight.cancel.store(true, Ordering::Release);
        }
        let worker_opt = st.worker.take();
        if let Some(ref worker) = worker_opt {
            worker.cancel.store(true, Ordering::Release);
        }
        let child_plan = plan_child_window_close(&mut st);
        (st.hwnd, preflight_opt, worker_opt, child_plan, prev_pop)
    };
    drop(prev_pop);

    let had_active_worker = preflight_opt.is_some() || worker_opt.is_some();

    // Close (or modal-safely wipe & defer-close) all child windows outside `RefCell` (`EXT-R5-02`).
    execute_child_window_close(child_plan, true);

    // Deterministically kill timer & `.join()` both preflight and main workers strictly outside
    // `RefCell` borrow so worker-owned secrets are 100% zeroized BEFORE returning (`EXT-R5-01`).
    join_workers_detached(hwnd, preflight_opt, worker_opt);

    clear_passwords(state);
    let _ = clear_any_owned_protected_clipboard(hwnd);
    scrub_ui_thread_stack();

    if !is_window_live(hwnd, state) {
        return;
    }
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        if had_active_worker {
            st.progress_permille = 0;
            st.progress_tone = BannerTone::Warning;
            st.progress_text = String::from(main_ui::lock_session_prog(lang));
        }
        st.set_banner(BannerTone::Warning, main_ui::lock_session_banner(lang));
    }
    sync_controls_and_layout(state);
}

fn handle_main_wm_close(state: &Rc<RefCell<AppState>>, hwnd: HWND) {
    let modal_active = {
        let mut st = state.borrow_mut();
        if st.lifecycle.is_modal_active() {
            st.lifecycle.modal_close = ModalCloseState::DeferredAfterModal;
            true
        } else {
            false
        }
    };
    if modal_active {
        // Immediately wipe passwords, PQ vault, protected clipboard, workers & child windows
        // without calling `DestroyWindow(hwnd)` underneath an active modal dialog;
        // `ModalGuard::drop` posts deferred `WM_CLOSE` once the modal unwinds (`KB-09-R6-03`).
        handle_main_session_lock(state);
        return;
    }
    stop_and_join_workers_sync(state);
    // SAFETY: All `RefCell` borrows are dropped and `modal_depth == 0` before synchronous
    // `DestroyWindow`.
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
}

fn handle_window_destroy(state: &Rc<RefCell<AppState>>) {
    let hwnd = state.borrow().hwnd;
    // SAFETY: Stops idle auto-lock & post-startup sweep timers on owning UI thread.
    unsafe {
        if !hwnd.is_null() {
            let _ = KillTimer(hwnd, TIMER_IDLE_LOCK_ID);
            let _ = KillTimer(hwnd, TIMER_STARTUP_SWEEP_ID);
        }
    }
    let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
    unregister_session_lock_watch(hwnd);
    stop_and_join_workers_sync(state);
    let should_quit = {
        let mut st = state.borrow_mut();
        st.lifecycle.destroyed = true;
        st.lifecycle.quit_on_destroy
    };
    if should_quit {
        // SAFETY: Posts quit message for the main message loop.
        unsafe {
            PostQuitMessage(0);
        }
    }
}

/// Automatically re-masks revealed password fields when the Main Window loses activation
/// (`WM_ACTIVATE(WA_INACTIVE)`) so Alt+Tab / background windows never expose plaintext (`EXT-FINAL-11`).
fn remask_passwords_on_inactive(state: &Rc<RefCell<AppState>>) {
    let btn_toggle = {
        let mut st = state.borrow_mut();
        if !st.security.password_revealed {
            return;
        }
        st.security.password_revealed = false;
        st.controls.as_ref().map(|c| {
            c.field_password.set_revealed(false);
            c.field_confirm.set_revealed(false);
            c.btn_toggle_pw
        })
    };
    if let Some(toggle_hwnd) = btn_toggle {
        // SAFETY: Repaint «Показать» button after resetting `password_revealed = false`.
        unsafe {
            let _ = InvalidateRect(toggle_hwnd, ptr::null(), 1);
        }
    }
}

/// Handles Main Window minimize (`CRT-18`): clears passwords, wipes `pq_vault`, clears owned
/// Protected Clipboard, and locks/closes any active child Viewer/Explorer/Companion windows.
fn handle_main_minimize(state: &Rc<RefCell<AppState>>, hwnd: HWND) {
    clear_passwords(state);
    let (child_plan, prev_pop) = {
        let mut st = state.borrow_mut();
        *st.pq_vault.borrow_mut() = None;
        let prev_pop = st.active_lang_popover.take();
        (plan_child_window_close(&mut st), prev_pop)
    };
    drop(prev_pop);
    execute_child_window_close(child_plan, true);
    let _ = clear_any_owned_protected_clipboard(hwnd);
    scrub_ui_thread_stack();
}

/// Checks the 300 s idle auto-lock timer on Main Window (`CRT-18`, `KB-14-01`).
///
/// - NEVER force-closes `active_viewer` or `active_explorer`: each child window enforces its own
///   user-configured `AutoClosePreset` / `ExplorerAutoLockPreset` so unsaved Safe TXT edits and
///   active playback/browsing are never silently destroyed.
/// - After 300 s of Main-local inactivity, wipes Main's own password fields.
/// - ONLY after 300 s of true process-wide whole-app inactivity (`shared_ui_idle_elapsed() >= 300 s`)
///   when Companion is not busy: wipes shared `pq_vault`, locks idle Companion in-place, and clears
///   owned Protected Clipboard.
fn handle_main_idle_timer(state: &Rc<RefCell<AppState>>) {
    // CRT9-L08: Detect runtime security degradation banner growth/shrink on idle ticks as well.
    if resync_main_banner_layout_if_needed(state) {
        let hwnd = state.borrow().hwnd;
        if !hwnd.is_null() {
            // SAFETY: Repaints resized banner on owning UI thread.
            unsafe {
                let _ = InvalidateRect(hwnd, ptr::null(), 1);
            }
        }
    }
    let idle_limit = Duration::from_secs(MAIN_IDLE_LOCK_SECS);
    let (hwnd, clear_main_pw, clear_shared_vault, comp_hwnd_to_lock) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        let main_idle = st.last_activity.elapsed() >= idle_limit;
        let app_idle = shared_ui_idle_elapsed() >= idle_limit;
        if !main_idle && !app_idle {
            return;
        }
        let has_main_pw = st
            .controls
            .as_ref()
            .is_some_and(|c| c.field_password.byte_len() > 0 || c.field_confirm.byte_len() > 0);
        let clear_pw = main_idle && has_main_pw;

        let comp_alive = st
            .active_companion
            .as_ref()
            .filter(|c| !c.snapshot().closed);
        let comp_busy = comp_alive.is_some_and(CompanionWindow::is_busy);
        let comp_has_secrets = comp_alive.is_some_and(CompanionWindow::has_idle_lockable_secrets);
        let has_pq_vault = st.pq_vault.borrow().is_some();
        let has_clip = has_owned_protected_clipboard();
        let clear_shared = app_idle && !comp_busy && (has_pq_vault || comp_has_secrets || has_clip);
        let comp_hwnd = if clear_shared {
            comp_alive.map(CompanionWindow::hwnd)
        } else {
            None
        };
        (st.hwnd, clear_pw, clear_shared, comp_hwnd)
    };
    if !clear_main_pw && !clear_shared_vault {
        return;
    }

    {
        let mut st = state.borrow_mut();
        st.lock_epoch = st.lock_epoch.wrapping_add(1);
        st.shred_source_after_verify = false;
        if clear_shared_vault {
            st.last_activity = Instant::now();
        }
    }

    if clear_main_pw {
        clear_passwords(state);
    }
    if clear_shared_vault {
        if let Some(ch) = comp_hwnd_to_lock {
            let _ = lock_companion_for_idle_by_hwnd(ch);
        }
        *state.borrow().pq_vault.borrow_mut() = None;
        let _ = clear_any_owned_protected_clipboard(hwnd);
    }
    scrub_ui_thread_stack();

    if is_window_live(hwnd, state) {
        {
            let mut st = state.borrow_mut();
            let banner = main_ui::idle_lock_banner(clear_main_pw, clear_shared_vault, st.lang());
            st.set_banner(BannerTone::Warning, banner);
        }
        sync_controls_and_layout(state);
    }
}

fn dispatch_main_system_msg(
    state: &Rc<RefCell<AppState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> Option<LRESULT> {
    match msg {
        WM_ACTIVATE => {
            let active_state = u32::try_from(wparam & 0xFFFF).unwrap_or(0);
            if active_state == WA_INACTIVE {
                remask_passwords_on_inactive(state);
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
        WM_WTSSESSION_CHANGE => {
            if is_session_lock_event(wparam) {
                handle_main_session_lock(state);
            }
            Some(0)
        }
        WM_QUERYENDSESSION => Some(1),
        WM_ENDSESSION => {
            if wparam != 0 {
                handle_main_session_lock(state);
                scrub_window_surface_black(hwnd);
                scrub_ui_thread_stack();
            }
            Some(0)
        }
        WM_POWERBROADCAST => {
            if wparam == PBT_APMSUSPEND_EVENT {
                handle_main_session_lock(state);
                scrub_window_surface_black(hwnd);
                scrub_ui_thread_stack();
            }
            Some(1)
        }
        WM_SYSCOMMAND => {
            let sys_cmd = wparam & 0xFFF0;
            if sys_cmd == SC_SCREENSAVE_CMD || (sys_cmd == SC_MONITORPOWER_CMD && lparam != -1) {
                handle_main_session_lock(state);
                scrub_window_surface_black(hwnd);
                scrub_ui_thread_stack();
            }
            None
        }
        WM_GETMINMAXINFO => {
            handle_get_min_max_info(state, lparam);
            Some(0)
        }
        WM_SIZE => {
            if wparam == usize::try_from(SIZE_MINIMIZED).unwrap_or(1) {
                handle_main_minimize(state, hwnd);
                return Some(0);
            }
            sync_controls_and_layout(state);
            Some(0)
        }
        WM_DPICHANGED => {
            handle_dpi_changed(state, hwnd, wparam, lparam);
            Some(0)
        }
        WM_VSCROLL => {
            touch_main_activity(&mut state.borrow_mut());
            handle_main_vscroll(state, hwnd, wparam);
            Some(0)
        }
        WM_MOUSEWHEEL => {
            touch_main_activity(&mut state.borrow_mut());
            handle_main_mousewheel(state, hwnd, wparam);
            Some(0)
        }
        _ => None,
    }
}

fn handle_main_wm_timer(state: &Rc<RefCell<AppState>>, hwnd: HWND, wparam: WPARAM) {
    if wparam == TIMER_STARTUP_SWEEP_ID {
        // SAFETY: Cancels one-shot post-startup sweep timer on owning UI thread (`KB-14I-01`).
        unsafe {
            let _ = KillTimer(hwnd, TIMER_STARTUP_SWEEP_ID);
        }
        let _ = pccryptor_core::sweep_process_threads_dacl();
    } else {
        let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
        if wparam == TIMER_PROGRESS_ID {
            poll_progress(state);
        } else if wparam == TIMER_IDLE_LOCK_ID {
            handle_main_idle_timer(state);
        }
    }
}

fn dispatch_main_app_msg(
    state: &Rc<RefCell<AppState>>,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> Option<LRESULT> {
    match msg {
        WM_APP_PREFLIGHT_DONE => finish_preflight_worker(state),
        WM_APP_WORKER_DONE => finish_worker(state),
        WM_APP_PASSWORD_SUBMIT => {
            touch_main_activity(&mut state.borrow_mut());
            start_operation(state);
        }
        WM_APP_PASSWORD_TAB => {
            touch_main_activity(&mut state.borrow_mut());
            handle_tab_navigation(state, wparam != 0);
        }
        WM_APP_PASSWORD_TRUNCATED => {
            touch_main_activity(&mut state.borrow_mut());
            handle_password_truncated(state);
        }
        WM_APP_PASSWORD_CHANGED => touch_main_activity(&mut state.borrow_mut()),
        WM_APP_LANG_SELECTED => {
            let live_hwnd = {
                let st = state.borrow();
                if st.lifecycle.destroyed
                    || st.lifecycle.modal_close == ModalCloseState::DeferredAfterModal
                    || st.hwnd.is_null()
                {
                    None
                } else {
                    Some(st.hwnd)
                }
            };
            // SAFETY: Validates live MainWindow HWND outside any borrow before updating activity timestamp.
            if live_hwnd.is_some_and(|h| unsafe { IsWindow(h) != 0 }) {
                touch_main_activity(&mut state.borrow_mut());
            }
            let code = u8::try_from(wparam & 0xFF).unwrap_or(0);
            apply_language(state, decode_lang(code));
        }
        WM_APP_LANG_CLOSED => {
            let closed_gen = u32::try_from(lparam).unwrap_or(0);
            let from_deactivate = (wparam & LANG_CLOSED_FLAG_DEACTIVATE) != 0;
            let over_anchor = (wparam & LANG_CLOSED_FLAG_OVER_ANCHOR) != 0;
            let prev = {
                let mut st = state.borrow_mut();
                if from_deactivate
                    && over_anchor
                    && closed_gen != 0
                    && closed_gen != st.lang_popover_consumed_gen
                {
                    st.lang_popover_deactivated = Some((closed_gen, Instant::now()));
                } else {
                    st.lang_popover_deactivated = None;
                }
                if closed_gen == 0
                    || st
                        .active_lang_popover
                        .as_ref()
                        .is_some_and(|p| p.generation() == closed_gen)
                {
                    st.active_lang_popover.take()
                } else {
                    None
                }
            };
            drop(prev);
        }
        _ => return None,
    }
    Some(0)
}

fn dispatch_main_message(
    state: &Rc<RefCell<AppState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(res) = dispatch_main_system_msg(state, hwnd, msg, wparam, lparam) {
        return res;
    }
    if let Some(res) = dispatch_main_app_msg(state, msg, wparam, lparam) {
        return res;
    }
    match msg {
        WM_CREATE => {
            detach_ime_context(hwnd);
            if create_child_controls(state) {
                let _ = register_session_lock_watch(hwnd);
                // SAFETY: Arms periodic idle/DLL-sweep watchdog and one-shot post-startup thread
                // DACL sweep timer on live main HWND (`CRT-18`, `KB-14I-01`).
                unsafe {
                    let _ = SetTimer(hwnd, TIMER_IDLE_LOCK_ID, TIMER_IDLE_LOCK_MS, None);
                    let _ = SetTimer(hwnd, TIMER_STARTUP_SWEEP_ID, TIMER_STARTUP_SWEEP_MS, None);
                }
                0
            } else {
                -1
            }
        }
        WM_DROPFILES => {
            touch_main_activity(&mut state.borrow_mut());
            if let Some(path) = extract_dropped_path(wparam as HDROP) {
                if !state.borrow().is_busy() {
                    apply_selected_source(state, &path);
                }
            }
            0
        }
        WM_COMMAND => {
            touch_main_activity(&mut state.borrow_mut());
            let id = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
            let code = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
            handle_command(state, id, code);
            0
        }
        WM_DRAWITEM => {
            let dis = lparam as *const DRAWITEMSTRUCT;
            // SAFETY: `dis` is valid for the duration of `WM_DRAWITEM`.
            if let Some(dis_ref) = unsafe { dis.as_ref() } {
                draw_item(state, dis_ref);
            }
            1
        }
        WM_CTLCOLOREDIT => handle_ctlcolor(state, wparam as HDC, false),
        WM_CTLCOLORSTATIC => handle_ctlcolor(state, wparam as HDC, true),
        WM_TIMER => {
            handle_main_wm_timer(state, hwnd, wparam);
            0
        }
        WM_PAINT => {
            paint_window(state, hwnd);
            0
        }
        0x0317 | 0x0318 => {
            // CRT6-M2: Never paint live client content on external `WM_PRINT` / `WM_PRINTCLIENT`
            // (`PrintWindow`); return ONLY the zero-trace iconic placeholder surface.
            let mode = state.borrow().theme.mode;
            paint_zero_trace_iconic_to_hdc(hwnd, wparam as HDC, mode);
            0
        }
        WM_CLOSE => {
            handle_main_wm_close(state, hwnd);
            0
        }
        WM_DESTROY => {
            handle_window_destroy(state);
            0
        }
        // SAFETY: Zero `RefCell` borrows held before `DefWindowProcW`.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod crt2_tests {
    use super::*;
    use crate::viewer_security::shared_ui_idle_elapsed;

    #[test]
    fn crt2_l5_main_busy_poll_refreshes_shared_ui_activity() {
        sync_main_busy_shared_activity(true);
        let idle = shared_ui_idle_elapsed();
        assert!(
            idle < Duration::from_secs(2),
            "busy poll must refresh shared UI activity timestamp, got idle={idle:?}"
        );
    }

    #[test]
    fn crt7_l05_main_banner_persists_wda_failure_across_mode_format_shred_and_clear() {
        let app = AppWindow::create_with_lang(
            WindowConfig {
                initial_theme: ThemeMode::Light,
                show_window: false,
                quit_on_destroy: false,
                overwrite_prompt: None,
                shred_confirm_prompt: None,
            },
            Lang::Ru,
        )
        .expect("create main window");
        let state = clone_state(app.hwnd()).expect("main state");

        // Simulate WDA_EXCLUDEFROMCAPTURE failure on Main Window.
        state.borrow_mut().security.capture_protected = false;

        // 1. Mode switch -> WDA warning MUST remain active in snapshot()!
        set_mode(&state, OperationMode::Decrypt);
        let snap1 = app.snapshot().expect("snap1");
        assert_eq!(snap1.banner_tone, BannerTone::Warning);
        assert!(
            snap1.banner_text.contains("WDA_EXCLUDEFROMCAPTURE"),
            "CRT7-L05: switch_mode overwrote WDA warning: {}",
            snap1.banner_text
        );
        assert!(snap1.banner_text.contains("Режим расшифровки"));

        // 2. Switch back & change format -> WDA warning MUST persist!
        set_mode(&state, OperationMode::Encrypt);
        set_format(&state, FileFormat::Tfs1);
        let snap2 = app.snapshot().expect("snap2");
        assert_eq!(snap2.banner_tone, BannerTone::Warning);
        assert!(snap2.banner_text.contains("WDA_EXCLUDEFROMCAPTURE"));
        assert!(snap2.banner_text.contains("TFS1"));

        // 3. Toggle shredder & Clean-Slate Clear -> WDA warning MUST persist!
        toggle_shred_source(&state);
        clean_slate_clear(&state);
        let snap3 = app.snapshot().expect("snap3");
        assert_eq!(snap3.banner_tone, BannerTone::Warning);
        assert!(
            snap3.banner_text.contains("WDA_EXCLUDEFROMCAPTURE"),
            "CRT7-L05: handle_clear overwrote WDA warning: {}",
            snap3.banner_text
        );

        // 4. Error banners still surface as BannerTone::Error without downgrade.
        set_main_banner_and_repaint(&state, BannerTone::Error, "Ошибка теста.");
        let snap4 = app.snapshot().expect("snap4");
        assert_eq!(snap4.banner_tone, BannerTone::Error);
        assert_eq!(snap4.banner_text, "Ошибка теста.");

        // Cleanly close test window.
        app.close();
    }

    #[test]
    fn crt8_l05_crt9_l08_main_banner_grows_and_shrinks_and_resyncs_on_paint_and_idle() {
        let app = AppWindow::create(WindowConfig {
            initial_theme: ThemeMode::Light,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: None,
            shred_confirm_prompt: None,
        })
        .expect("create main window");
        let state = clone_state(app.hwnd()).expect("main state");

        // Resize to compact split width (640x540) so multi-line degradation warnings grow banner.
        // SAFETY: Resizes test-owned hidden Main Window on owning UI thread.
        unsafe {
            let _ = SetWindowPos(
                app.hwnd(),
                ptr::null_mut(),
                0,
                0,
                640,
                540,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        sync_controls_and_layout(&state);
        let base_min_h = state.borrow().last_banner_min_h;
        let base_banner_h = rect_h(state.borrow().layout.status_banner);

        // 1. Simulate long multi-line banner -> must grow cleanly on `invalidate_all`.
        let long_msg = "Внимание: Windows отклонила WDA_EXCLUDEFROMCAPTURE — защита от снимков экрана не активна, показ пароля заблокирован. • Внимание: не удалось заблокировать часть буферов в RAM (VirtualLock). • Предупреждение: часть системных защит процесса не активна.";
        set_main_banner_and_repaint(&state, BannerTone::Warning, long_msg);
        let grown_min_h = state.borrow().last_banner_min_h;
        let grown_banner_h = rect_h(state.borrow().layout.status_banner);
        assert!(
            grown_min_h > base_min_h && grown_banner_h > base_banner_h,
            "CRT9-L08 Main Window banner must grow for long warning (base={base_banner_h}, grown={grown_banner_h})"
        );

        // 2. Clearing back to short status -> must SHRINK back (fixing one-way ratchet!).
        set_main_banner_and_repaint(&state, BannerTone::Neutral, "Готово.");
        let shrunk_min_h = state.borrow().last_banner_min_h;
        let shrunk_banner_h = rect_h(state.borrow().layout.status_banner);
        assert!(
            shrunk_min_h < grown_min_h && shrunk_banner_h < grown_banner_h,
            "CRT9-L08 Main Window banner must shrink back after clearing warning (grown={grown_banner_h}, shrunk={shrunk_banner_h})"
        );

        // 3. Direct runtime degradation state flip WITHOUT `invalidate_all` -> `handle_main_idle_timer`
        //    and `resync_main_banner_layout_if_needed` (called by `paint_window`) MUST resync!
        {
            let mut st = state.borrow_mut();
            st.security.capture_protected = false;
            st.banner_text = String::from(long_msg);
        }
        handle_main_idle_timer(&state);
        assert!(
            rect_h(state.borrow().layout.status_banner) > shrunk_banner_h,
            "CRT9-L08 Main idle timer must resync grown banner on live runtime degradation"
        );

        // Restore short status directly & trigger resync via paint path.
        {
            let mut st = state.borrow_mut();
            st.security.capture_protected = true;
            st.banner_text = String::from("Готово.");
        }
        assert!(
            resync_main_banner_layout_if_needed(&state),
            "CRT9-L08 paint-path resync must detect shrunk banner"
        );
        assert!(
            rect_h(state.borrow().layout.status_banner) < grown_banner_h,
            "CRT9-L08 paint-path resync must shrink banner back"
        );
        assert!(
            !resync_main_banner_layout_if_needed(&state),
            "CRT9-L08 resync must converge immediately with zero oscillation"
        );

        app.close();
    }

    #[test]
    fn crt13_s2_01_main_window_and_buttons_detach_ime_block_wm_ime_and_preserve_edit_and_title() {
        use crate::secure_field::{
            pump_queued_window_messages, query_ime_context_raw, ALL_BLOCKED_WM_IME_MSGS,
            WM_IME_KEYDOWN, WM_IME_KEYUP,
        };
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_SPACE;
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetDlgItem, IsDialogMessageW, WM_KEYUP};

        let app = AppWindow::create(WindowConfig {
            initial_theme: ThemeMode::Light,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: None,
            shred_confirm_prompt: None,
        })
        .expect("create main window");
        let state = clone_state(app.hwnd()).expect("main state");
        let main_hwnd = app.hwnd();

        // 1. MainWindow & subclassed BTN_COMPANION detach IME on creation, WM_SETFOCUS, and
        //    WM_INPUTLANGCHANGE.
        // SAFETY: Queries child button HWND on live `main_hwnd`.
        let btn_companion = unsafe { GetDlgItem(main_hwnd, i32::from(control_id::BTN_COMPANION)) };
        assert!(!btn_companion.is_null(), "BTN_COMPANION must exist");

        assert_eq!(
            query_ime_context_raw(main_hwnd),
            0,
            "CRT13-S2-01: MainWindow must detach IME context on creation"
        );
        assert_eq!(
            query_ime_context_raw(btn_companion),
            0,
            "CRT13-S2-01: MainWindow subclassed BUTTON must detach IME context on creation"
        );
        // SAFETY: Dispatches focus & input-language switch messages to live HWNDs.
        unsafe {
            let _ = SendMessageW(main_hwnd, WM_SETFOCUS, 0, 0);
            let _ = SendMessageW(main_hwnd, WM_INPUTLANGCHANGE, 0, 0x0419_0419);
            let _ = SendMessageW(btn_companion, WM_SETFOCUS, 0, 0);
            let _ = SendMessageW(btn_companion, WM_INPUTLANGCHANGE, 0, 0x0419_0419);
        }
        assert_eq!(
            query_ime_context_raw(main_hwnd),
            0,
            "CRT13-S2-01: MainWindow must remain IME-detached after WM_SETFOCUS & WM_INPUTLANGCHANGE"
        );
        assert_eq!(
            query_ime_context_raw(btn_companion),
            0,
            "CRT13-S2-01: MainWindow BUTTON must remain IME-detached after WM_SETFOCUS & WM_INPUTLANGCHANGE"
        );

        // 2. All 12/12 WM_IME_* return 0 on both MainWindow and subclassed BTN_COMPANION.
        for ime_msg in ALL_BLOCKED_WM_IME_MSGS {
            // SAFETY: Synchronous IME probe against live MainWindow & child BUTTON.
            unsafe {
                assert_eq!(
                    SendMessageW(main_hwnd, ime_msg, usize::from(VK_TAB), 0),
                    0,
                    "CRT13-S2-01: MainWindow must return 0 for IME message 0x{ime_msg:04X}"
                );
                assert_eq!(
                    SendMessageW(btn_companion, ime_msg, usize::from(VK_SPACE), 0),
                    0,
                    "CRT13-S2-01: MainWindow BUTTON must return 0 for IME message 0x{ime_msg:04X}"
                );
            }
        }

        // 3. Posting WM_IME_KEYDOWN(VK_TAB) to MainWindow and pumping through IsDialogMessageW +
        //    dispatch_app_message must synthesize ZERO WM_KEYDOWN, cause ZERO focus shift, and
        //    NEVER reset MainWindow / shared CRT-18 idle clocks.
        let backdate = Duration::from_secs(120);
        if let Some(past) = Instant::now().checked_sub(backdate) {
            state.borrow_mut().last_activity = past;
        }
        backdate_shared_ui_activity_for_test(backdate);
        // SAFETY: Clears any pending messages, posts WM_IME_KEYDOWN(VK_TAB), and pumps queue.
        unsafe {
            let _ = PostMessageW(main_hwnd, WM_IME_KEYDOWN, usize::from(VK_TAB), 0x000F_0001);
            let mut msg: MSG = core::mem::zeroed();
            let focus_before = GetFocus();
            for _ in 0..64 {
                if PeekMessageW(&raw mut msg, main_hwnd, 0, 0, PM_REMOVE) == 0 {
                    break;
                }
                assert_ne!(
                    msg.message, WM_KEYDOWN,
                    "CRT13-S2-01: MainWindow WM_IME_KEYDOWN must NEVER synthesize WM_KEYDOWN"
                );
                if IsDialogMessageW(main_hwnd, &raw mut msg) == 0 {
                    dispatch_app_message(main_hwnd, &msg);
                }
            }
            assert_eq!(
                GetFocus(),
                focus_before,
                "CRT13-S2-01: WM_IME_KEYDOWN(VK_TAB) must not shift focus from MainWindow"
            );
        }
        assert!(
            state.borrow().last_activity.elapsed() >= Duration::from_secs(60),
            "CRT13-S2-01: MainWindow WM_IME_KEYDOWN must NOT reset local last_activity"
        );
        assert!(
            shared_ui_idle_elapsed() >= Duration::from_secs(60),
            "CRT13-S2-01: MainWindow WM_IME_KEYDOWN must NOT reset shared CRT-18 idle clock"
        );

        // 4. Posting WM_IME_KEYDOWN(VK_SPACE) + WM_IME_KEYUP(VK_SPACE) to BTN_COMPANION must NOT
        //    open CompanionWindow, while normal WM_KEYDOWN(VK_SPACE) + WM_KEYUP(VK_SPACE) MUST!
        assert!(state.borrow().active_companion.is_none());
        // SAFETY: Posts blocked IME Space keystrokes to subclassed BTN_COMPANION and pumps.
        unsafe {
            let _ = PostMessageW(
                btn_companion,
                WM_IME_KEYDOWN,
                usize::from(VK_SPACE),
                0x0039_0001,
            );
            let _ = PostMessageW(
                btn_companion,
                WM_IME_KEYUP,
                usize::from(VK_SPACE),
                0xC039_0001,
            );
        }
        pump_queued_window_messages(btn_companion);
        pump_queued_window_messages(main_hwnd);
        assert!(
            state.borrow().active_companion.is_none(),
            "CRT13-S2-01: WM_IME_KEYDOWN/KEYUP(VK_SPACE) on BTN_COMPANION must NOT open CompanionWindow"
        );

        // Normal Space press/release on BTN_COMPANION must still activate CompanionWindow.
        // SAFETY: Sends normal Space key press & release to live subclassed BTN_COMPANION.
        unsafe {
            let _ = SendMessageW(
                btn_companion,
                WM_KEYDOWN,
                usize::from(VK_SPACE),
                0x0039_0001,
            );
            let _ = SendMessageW(btn_companion, WM_KEYUP, usize::from(VK_SPACE), 0xC039_0001);
        }
        assert!(
            state.borrow().active_companion.is_some(),
            "CRT13-S2-01: normal WM_KEYDOWN/KEYUP(VK_SPACE) on BTN_COMPANION must still open CompanionWindow"
        );
        if let Some(comp) = state.borrow_mut().active_companion.take() {
            comp.close();
        }

        // 5. Child non-secret EDIT path inputs (edit_source / edit_dest) & static MainWindow
        //    titlebar remain 100% functional (including Latin & Cyrillic WM_CHAR).
        // SAFETY: Queries live MainWindow OS titlebar via GetWindowTextW.
        let title = unsafe {
            let len = GetWindowTextLengthW(main_hwnd);
            let mut buf = vec![0u16; usize::try_from(len.max(0)).unwrap_or(0) + 1];
            let copied = GetWindowTextW(
                main_hwnd,
                buf.as_mut_ptr(),
                i32::try_from(buf.len()).unwrap_or(0),
            );
            String::from_utf16_lossy(&buf[..usize::try_from(copied.max(0)).unwrap_or(0)])
        };
        assert_eq!(
            title,
            crate::i18n_gui::main_window_title(crate::i18n_gui::active_lang()),
            "CRT13-S2-01: MainWindow OS titlebar must stay intact"
        );

        let (edit_source, edit_dest) = {
            let st = state.borrow();
            let c = st.controls.as_ref().expect("main controls");
            (c.edit_source, c.edit_dest)
        };
        for (label, edit_hwnd) in [("edit_source", edit_source), ("edit_dest", edit_dest)] {
            // SAFETY: Sends standard Latin & Cyrillic WM_CHAR to child non-secret EDIT control.
            unsafe {
                let _ = SendMessageW(edit_hwnd, WM_CHAR, usize::from(b'A'), 0);
                let _ = SendMessageW(edit_hwnd, WM_CHAR, usize::from('Я' as u16), 0);
            }
            // SAFETY: Reads child EDIT text back via GetWindowTextW.
            let txt = unsafe {
                let len = GetWindowTextLengthW(edit_hwnd);
                let mut buf = vec![0u16; usize::try_from(len.max(0)).unwrap_or(0) + 1];
                let copied = GetWindowTextW(
                    edit_hwnd,
                    buf.as_mut_ptr(),
                    i32::try_from(buf.len()).unwrap_or(0),
                );
                String::from_utf16_lossy(&buf[..usize::try_from(copied.max(0)).unwrap_or(0)])
            };
            assert_eq!(
                txt, "AЯ",
                "CRT13-S2-01: non-secret child EDIT {label} must preserve Latin & Cyrillic WM_CHAR"
            );
        }

        app.close();
    }

    #[test]
    fn kb_15a_04_lang_popover_over_anchor_vs_outside_click_toggle_debounce() {
        let app = AppWindow::create_with_lang(
            WindowConfig {
                initial_theme: ThemeMode::Light,
                show_window: false,
                quit_on_destroy: false,
                overwrite_prompt: None,
                shred_confirm_prompt: None,
            },
            Lang::En,
        )
        .expect("create MainWindow");
        let main_hwnd = app.hwnd();
        let state = clone_state(main_hwnd).expect("MainWindow AppState");

        // 1. Real BTN_LANG slow-click path (`WM_APP_LANG_CLOSED` with `DEACTIVATE | OVER_ANCHOR`
        //    delivered before `BN_CLICKED` mouse-up): mouse-up MUST keep popover closed; next click
        //    MUST reopen cleanly.
        app.click_control(control_id::BTN_LANG);
        let gen1 = state
            .borrow()
            .active_lang_popover
            .as_ref()
            .expect("popover gen1 open")
            .generation();
        // Simulate deactivation over anchor button with `WM_APP_LANG_CLOSED` already processed.
        let prev1 = state.borrow_mut().active_lang_popover.take();
        drop(prev1);
        // SAFETY: Dispatches internal `WM_APP_LANG_CLOSED` to live MainWindow on UI thread.
        unsafe {
            let _ = SendMessageW(
                main_hwnd,
                WM_APP_LANG_CLOSED,
                LANG_CLOSED_FLAG_DEACTIVATE | LANG_CLOSED_FLAG_OVER_ANCHOR,
                isize::try_from(gen1).unwrap_or(0),
            );
        }
        assert!(app.lang_popover_hwnd().is_none());
        app.click_control(control_id::BTN_LANG);
        assert!(
            app.lang_popover_hwnd().is_none(),
            "KB-15A-04: BN_CLICKED after WA_INACTIVE over BTN_LANG anchor must NOT immediately reopen"
        );
        app.click_control(control_id::BTN_LANG);
        assert!(
            app.lang_popover_hwnd().is_some(),
            "KB-15A-04: subsequent BTN_LANG click after consumed close must reopen cleanly"
        );

        // 2. Click-outside path (`over_anchor == false`): `WM_APP_LANG_CLOSED` with `DEACTIVATE`
        //    ONLY (no `OVER_ANCHOR` bit) MUST allow immediate reopen on `BTN_LANG` with 0ms delay
        //    (no 250ms blind debounce surprise).
        let gen2 = state
            .borrow()
            .active_lang_popover
            .as_ref()
            .expect("popover gen2 open")
            .generation();
        let prev2 = state.borrow_mut().active_lang_popover.take();
        drop(prev2);
        // SAFETY: Dispatches internal `WM_APP_LANG_CLOSED` without `OVER_ANCHOR` flag.
        unsafe {
            let _ = SendMessageW(
                main_hwnd,
                WM_APP_LANG_CLOSED,
                LANG_CLOSED_FLAG_DEACTIVATE,
                isize::try_from(gen2).unwrap_or(0),
            );
        }
        app.click_control(control_id::BTN_LANG);
        assert!(
            app.lang_popover_hwnd().is_some(),
            "KB-15A-04: clicking BTN_LANG right after click-outside (over_anchor=false) must reopen immediately"
        );

        app.close();
    }
}
