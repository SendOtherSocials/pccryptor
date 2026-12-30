use std::cell::RefCell;
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::ptr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pccryptor_core::{
    decrypt_ssp1_to_memory, decrypt_to_zeroizing_vec_with_legacy, detect_container_kind,
    detect_content_kind, detect_content_kind_full, encrypt_bytes_to_tfs2_atomic,
    list_sibling_encrypted_files, original_display_name, parse_docx, parse_pptx, parse_xlsx,
    path_asserts_authenticated_container, rar_unsupported_notice, virtual_lock_failure_count,
    ArchiveOpenMode, ContainerKind, ContentKind, CryptoError, FileFormat, Lang, LegacyTfs1Policy,
    LockedBytes, PqVault, SecureRandomAccessReader, SecureSeekSource, SecureSubRangeReader,
    DEFAULT_VIEWER_MAX_RAM_BYTES,
};
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, DeleteObject, EndPaint, FillRect, GetDC, GetMonitorInfoW,
    InvalidateRect, MonitorFromWindow, ReleaseDC, UpdateWindow, HDC, HFONT, MONITORINFO,
    MONITOR_DEFAULTTONEAREST, PAINTSTRUCT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, SetFocus, VK_BACK, VK_CONTROL, VK_DELETE, VK_DOWN,
    VK_END, VK_ESCAPE, VK_F11, VK_HOME, VK_LEFT, VK_NEXT, VK_OEM_MINUS, VK_OEM_PLUS, VK_PRIOR,
    VK_RETURN, VK_RIGHT, VK_SHIFT, VK_SPACE, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetWindow,
    GetWindowLongPtrW, GetWindowRect, IsWindow, IsWindowVisible, KillTimer, LoadCursorW,
    PeekMessageW, PostMessageW, RegisterClassExW, SendMessageW, SetTimer, SetWindowLongPtrW,
    SetWindowPos, SetWindowTextW, ShowWindow, TranslateMessage, BN_CLICKED, CREATESTRUCTW,
    CS_DBLCLKS, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, GWLP_USERDATA, GWL_STYLE, GW_OWNER,
    IDC_ARROW, MINMAXINFO, MSG, PM_REMOVE, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOZORDER, SW_SHOW, WA_ACTIVE, WA_INACTIVE, WM_ACTIVATE, WM_CAPTURECHANGED, WM_CHAR,
    WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_DPICHANGED, WM_DWMSENDICONICLIVEPREVIEWBITMAP,
    WM_DWMSENDICONICTHUMBNAIL, WM_ENDSESSION, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN,
    WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCCREATE,
    WM_NCDESTROY, WM_PAINT, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_SETFOCUS, WM_SIZE,
    WM_SYSCOMMAND, WM_TIMER, WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_CLIPCHILDREN,
    WS_OVERLAPPEDWINDOW, WS_POPUP, WTS_SESSION_LOCK,
};
use zeroize::{Zeroize, Zeroizing};

use crate::app_icon::{
    load_app_icons, system_dpi, update_window_icons_for_dpi, DynamicWindowIcons,
};
use crate::dialogs::confirm_yes_no;
use crate::fluent_dib::ScrubbedDib;
use crate::fluent_viewer::{
    compute_fluent_viewer_rects, dispatch_viewer_chrome_click, hit_test_viewer_hover,
    paint_fluent_viewer_chrome, paint_fluent_viewer_curtain, paint_fluent_viewer_popover,
    FluentViewerRects, ViewerCtxBtn, ViewerFluentUi, ViewerHover, ViewerLayoutInput,
    ViewerPaintData, ViewerPaintFlags, ViewerUiAction, FLUENT_VIEWER_DEF_H, FLUENT_VIEWER_DEF_W,
    FLUENT_VIEWER_MIN_H, FLUENT_VIEWER_MIN_W,
};
use crate::fluent_widgets::arm_mouse_leave_tracking;
use crate::i18n_gui::companion_ui;
use crate::i18n_gui::errors_ui::{format_bytes, format_error};
use crate::i18n_gui::{active_lang, explorer_ui, viewer_ui, viewer_window_title};
use crate::image_viewer::{paint_image_canvas, ImageViewerState, ImageZoomMode};
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::media_mf::{
    compute_media_transport_rects, format_duration_ms, paint_media_canvas, scrub_x_to_ms,
    MediaPlayerSession, MediaPlayerSnapshot, SecureMediaInput,
};
use crate::password_gen_overlay::{PasswordGenCommand, PasswordGenOverlay, PasswordGenSnapshot};
use crate::pdf_winrt::WinRtPdfSession;
use crate::secure_field::{detach_ime_context, is_blocked_ime_or_uia_msg, WM_INPUTLANGCHANGE};
use crate::state::{BannerTone, ThemeMode};
use crate::text_canvas::{
    create_mono_font, measure_canvas_metrics, paint_text_canvas, CanvasMetrics, CanvasPaintParams,
    SecureTextDocument, VisualLine,
};
use crate::theme::{apply_titlebar_theme, scale_px, ThemeResources};
use crate::viewer_modes::{
    paint_xlsx_grid, paint_zip_browser, DocxViewerState, PptxViewerState, XlsxViewerState,
    ZipBrowserState,
};
use crate::viewer_security::{
    any_live_security_degraded, apply_dwm_anti_peek, banner_required_lines,
    clear_any_owned_protected_clipboard, clear_clipboard_now, clear_protected_clipboard_if_owned,
    compose_live_security_banner_for_lang, compose_live_security_banner_zeroizing_for_lang,
    copy_protected_utf8, enable_viewer_capture_protection, encode_wide_null_zeroizing,
    invalidate_dwm_iconic_bitmaps, is_session_lock_event, paint_zero_trace_iconic_to_hdc,
    register_session_lock_watch, respond_dwm_iconic_thumbnail, respond_dwm_live_preview,
    scrub_gdi_text_scratch, scrub_ui_thread_stack, scrub_window_surface_black, set_window_topmost,
    touch_shared_ui_activity, unregister_session_lock_watch, AutoClosePreset, ClipboardClearStatus,
    ClipboardReceipt, DwmAntiPeekStatus, StackDecimal, DEFAULT_CLIPBOARD_CLEAR_SECS,
};

/// Win32 `PBT_APMSUSPEND` power-broadcast event (`0x0004`, `EXT-12`, `CRT-08`).
const PBT_APMSUSPEND_EVENT: WPARAM = 0x0004;
/// Win32 `SC_SCREENSAVE` (`0xF140`) and `SC_MONITORPOWER` (`0xF170`) masks (`CRT-18`).
const SC_SCREENSAVE_CMD: WPARAM = 0xF140;
const SC_MONITORPOWER_CMD: WPARAM = 0xF170;

/// Toolbar command IDs for [`SecureViewerWindow`] (exposed for live Win32 integration tests).
pub mod viewer_cmd {
    pub const BTN_PREV: u16 = 301;
    pub const BTN_NEXT: u16 = 302;
    pub const BTN_EDIT: u16 = 303;
    pub const BTN_SAVE: u16 = 304;
    pub const BTN_COPY: u16 = 305;
    pub const BTN_CLEAR_CLIP: u16 = 306;
    pub const BTN_FIND: u16 = 307;
    pub const BTN_WRAP: u16 = 308;
    pub const BTN_TOPMOST: u16 = 309;
    pub const BTN_CURTAIN: u16 = 310;
    pub const BTN_TIMEOUT: u16 = 311;
    pub const BTN_PANIC_CLOSE: u16 = 312;
    pub const BTN_CTX_1: u16 = 313;
    pub const BTN_CTX_2: u16 = 314;
    pub const BTN_CTX_3: u16 = 315;
    pub const BTN_CTX_4: u16 = 316;
    pub const BTN_BACK_ARCHIVE: u16 = 317;
    pub const BTN_PASSGEN: u16 = 318;
}

const VIEWER_WINDOW_STYLE: u32 = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
const VIEWER_MIN_W: i32 = FLUENT_VIEWER_MIN_W;
const VIEWER_MIN_H: i32 = FLUENT_VIEWER_MIN_H;
const VIEWER_DEF_W: i32 = FLUENT_VIEWER_DEF_W;
const VIEWER_DEF_H: i32 = FLUENT_VIEWER_DEF_H;
const TIMER_TICK_ID: usize = 41;
const TIMER_TICK_MS: u32 = 500;
const TIMER_GIF_ID: usize = 42;
const TIMER_GIF_MS: u32 = 30;
const TIMER_MEDIA_ID: usize = 43;
const TIMER_MEDIA_MS: u32 = 33;

const VIEWER_WINDOW_CLASS: &[u16] = &[
    b'P' as u16,
    b'c' as u16,
    b'C' as u16,
    b'r' as u16,
    b'y' as u16,
    b'p' as u16,
    b't' as u16,
    b'o' as u16,
    b'r' as u16,
    b'S' as u16,
    b'e' as u16,
    b'c' as u16,
    b'V' as u16,
    b'i' as u16,
    b'e' as u16,
    b'w' as u16,
    0,
];

/// Strictly static redacted Win32 window title for `PcCryptorSecView` (`CRT5-02`).
///
/// Never exposes decrypted filenames, outer archive labels, or inner entry names to
/// `SetWindowTextW` / `GetWindowTextW` / `Get-Process` / Taskbar / `Alt+Tab`. The active document
/// or entry name is rendered strictly inside the `WDA_EXCLUDEFROMCAPTURE`-protected client header.
pub const VIEWER_TITLE_STATIC: &str = "PcCryptor — Безопасный просмотр";

/// Injectable yes/no prompt for unsaved changes or TFS1->TFS2 upgrade confirmation (used in tests).
pub type ViewerConfirmFn = Box<dyn Fn(&str, &str) -> bool>;
type SharedConfirmFn = Rc<dyn Fn(&str, &str) -> bool>;

/// Decrypted or direct-streaming payload supplied by a [`VirtualGallerySource`] (`BLK-07B`).
pub enum VirtualViewerPayload {
    /// Bounded `VirtualLock`-backed decrypted bytes extracted from an archive in RAM.
    LockedBytes(LockedBytes),
    /// Direct zero-copy `Store` sub-range for streaming media inside seekable `ZIP`/`ZIP64`/`.tar`.
    StreamingSubRange(SecureSubRangeReader<SecureSeekSource>),
}

/// Typed weak-cipher warning attached to a [`VirtualViewerEntry`] (`CRT-14`, `CRT15-S4-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtualEntryCipherWarning {
    None,
    WeakZipCrypto,
}

/// Single archive sibling resolved on demand by [`VirtualEntryLoaderFn`].
pub struct VirtualViewerEntry {
    pub inner_name: Zeroizing<String>,
    pub content_kind: ContentKind,
    pub payload: VirtualViewerPayload,
    /// Effective container format for this entry (accounting for active frame + unwrapped layer).
    pub container_kind: Option<ContainerKind>,
    /// `true` ONLY when every active envelope/unwrapped layer is MAC/AEAD authenticated (`KB-08-02`).
    pub authenticated: bool,
    /// `true` when viewing a plain entry inside an unencrypted opt-in archive.
    pub is_plain_archive: bool,
    /// Explicit weak legacy cipher marker (e.g. PKWARE `ZipCrypto`, `CRT-14`, `CRT15-S4-01`).
    pub cipher_warning: VirtualEntryCipherWarning,
    pub extra_banner: Option<&'static str>,
    /// `true` ONLY for plain entries inside an editable root (`depth == 0`) `TFS2` `.zip` vault;
    /// MUST be `false` for unwrapped nested encrypted containers (`BLK-08C`) or `depth > 0`.
    pub allow_save: bool,
}

/// Callback loading archive sibling `index` strictly into RAM (or `Store` sub-range).
pub type VirtualEntryLoaderFn = Box<dyn Fn(usize) -> Result<VirtualViewerEntry, String>>;
type SharedVirtualLoader = Rc<dyn Fn(usize) -> Result<VirtualViewerEntry, String>>;

/// Callback atomically saving edited UTF-8 bytes for archive sibling `index` (`BLK-07C`).
pub type VirtualEntrySaverFn = Box<dyn Fn(usize, &[u8]) -> Result<String, String>>;
type SharedVirtualSaver = Rc<dyn Fn(usize, &[u8]) -> Result<String, String>>;

/// Virtual sibling gallery descriptor passed from `SecureExplorerWindow` into [`SecureViewerWindow`]
/// so `Left`/`Right` steps across sibling files inside archives with full RAM & GPU scrub.
pub struct VirtualGallerySource {
    pub outer_label: Zeroizing<String>,
    pub container_kind: Option<ContainerKind>,
    pub authenticated: bool,
    pub is_plain_archive: bool,
    pub sibling_count: usize,
    pub initial_index: usize,
    pub loader: VirtualEntryLoaderFn,
    pub saver: Option<VirtualEntrySaverFn>,
}

/// Startup configuration for [`SecureViewerWindow`].
pub struct SecureViewerConfig {
    pub initial_path: PathBuf,
    pub password: LockedBytes,
    pub pq_vault: Option<Arc<PqVault>>,
    pub theme_mode: ThemeMode,
    pub show_window: bool,
    pub max_ram_bytes: usize,
    pub auto_close: AutoClosePreset,
    pub clipboard_clear_secs: u64,
    pub confirm_prompt: Option<ViewerConfirmFn>,
    pub custom_siblings: Option<Vec<PathBuf>>,
    pub virtual_gallery: Option<VirtualGallerySource>,
    pub start_in_edit_mode: bool,
    /// Explicit caller opt-in to open unauthenticated legacy `TFS1` / `SosTfs1` (`CRT-03`).
    /// Strictly `false` by default (fail-closed; prompts user unless forged authenticated extension).
    pub allow_legacy_tfs1: bool,
    pub on_saved: Option<Box<dyn Fn()>>,
}

impl SecureViewerConfig {
    /// Creates a default viewer configuration for `initial_path` and locked `password`.
    #[must_use]
    pub fn new(initial_path: PathBuf, password: LockedBytes, theme_mode: ThemeMode) -> Self {
        Self {
            initial_path,
            password,
            pq_vault: None,
            theme_mode,
            show_window: true,
            max_ram_bytes: DEFAULT_VIEWER_MAX_RAM_BYTES,
            auto_close: AutoClosePreset::Sec120,
            clipboard_clear_secs: DEFAULT_CLIPBOARD_CLEAR_SECS,
            confirm_prompt: None,
            custom_siblings: None,
            virtual_gallery: None,
            start_in_edit_mode: false,
            allow_legacy_tfs1: false,
            on_saved: None,
        }
    }
}

/// Snapshot of OS-level capture/DWM/session/memory hardening flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewerHardeningSnapshot {
    pub virtual_locked: bool,
    pub capture_protected: bool,
    pub dwm_anti_peek: DwmAntiPeekStatus,
    pub session_watch_active: bool,
}

/// Snapshot of privacy curtain, topmost, and inactivity auto-close controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewerPrivacySnapshot {
    pub topmost: bool,
    pub curtain_on_focus_loss: bool,
    pub curtain_active: bool,
    pub auto_close: AutoClosePreset,
    pub inactivity_remaining_secs: Option<u64>,
}

/// Snapshot of Protected Clipboard timer status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewerClipboardSnapshot {
    pub active: bool,
    pub remaining_secs: Option<u64>,
}

/// Snapshot of the loaded in-memory text document & Safe TXT Editor state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewerDocSnapshot {
    pub edit_mode: bool,
    pub dirty: bool,
    pub word_wrap: bool,
    pub line_count: usize,
    pub byte_len: usize,
    pub zoom_pct: u32,
}

/// Active specialized in-memory renderer mode of [`SecureViewerWindow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewerMode {
    #[default]
    Text,
    Image,
    Pdf,
    OfficeDocx,
    OfficeXlsx,
    OfficePptx,
    ZipBrowser,
    Media,
}

/// Snapshot of active image, PDF, Office, ZIP, or streaming Media Foundation renderer state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ViewerMediaSnapshot {
    pub mode: ViewerMode,
    pub image_dims: (u32, u32),
    pub image_rotation_deg: u16,
    pub image_frames: usize,
    pub image_pixel_bytes: usize,
    pub pdf_page: u32,
    pub pdf_page_count: u32,
    pub pdf_zoom_pct: u32,
    pub xlsx_sheet_count: usize,
    pub xlsx_active_sheet: usize,
    pub pptx_slide_count: usize,
    pub pptx_active_slide: usize,
    pub docx_image_count: usize,
    pub zip_entry_count: usize,
    pub zip_viewing_entry: Option<String>,
    pub media_player: MediaPlayerSnapshot,
    pub fullscreen: bool,
}

/// Observable read-only state snapshot of a live [`SecureViewerWindow`] for diagnostics & tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerSnapshot {
    pub path: PathBuf,
    pub display_name: String,
    pub sibling_count: usize,
    pub sibling_index: usize,
    pub format: Option<FileFormat>,
    pub container_kind: Option<ContainerKind>,
    pub authenticated: bool,
    pub content_kind: Option<ContentKind>,
    pub hardening: ViewerHardeningSnapshot,
    pub privacy: ViewerPrivacySnapshot,
    pub clipboard: ViewerClipboardSnapshot,
    pub doc: ViewerDocSnapshot,
    pub media: ViewerMediaSnapshot,
    pub search_open: bool,
    pub search_match_count: usize,
    pub password_gen: Option<PasswordGenSnapshot>,
    pub banner_tone: BannerTone,
    pub banner_text: String,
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

#[derive(Clone, Copy, Default)]
struct ViewerSecurityFlags {
    capture_protected: bool,
    session_watch_active: bool,
    topmost: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewerCloseMode {
    Normal,
    Force,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FocusLossCurtain {
    Enabled,
    Disabled,
}

impl FocusLossCurtain {
    const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }

    const fn toggle(self) -> Self {
        match self {
            Self::Enabled => Self::Disabled,
            Self::Disabled => Self::Enabled,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpaceCharGuard {
    Pass,
    SuppressNext,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurtainLatch {
    None,
    Sticky,
}

impl CurtainLatch {
    const fn is_sticky(self) -> bool {
        matches!(self, Self::Sticky)
    }
}

#[derive(Clone, Copy)]
struct ViewerPrivacyFlags {
    curtain_on_focus_loss: FocusLossCurtain,
    curtain_active: bool,
    /// Latched on `WTS_SESSION_LOCK`, `PBT_APMSUSPEND`, or external/unowned `WA_INACTIVE`;
    /// cleared ONLY on explicit user dismissal so modal close never disarms a lock curtain (`KB-11-05`).
    curtain_latch: CurtainLatch,
    space_char_guard: SpaceCharGuard,
    closed: bool,
    modal_depth: usize,
    close_mode: ViewerCloseMode,
    pending_close_after_modal: bool,
}

/// RAII guard preventing re-entrant modal dialogs (`KB-06-12`), allowing modal-safe
/// inactivity auto-close wipe (`KB-09-R7-02`), and deferring `DestroyWindow` until the
/// nested modal unwinds (`EXT-R5-02`).
struct ViewerModalGuard {
    state: Rc<RefCell<ViewerState>>,
}

impl ViewerModalGuard {
    fn enter(state: &Rc<RefCell<ViewerState>>) -> Option<Self> {
        {
            let mut st = state.borrow_mut();
            if st.privacy.closed
                || st.privacy.pending_close_after_modal
                || st.privacy.modal_depth > 0
            {
                return None;
            }
            st.privacy.modal_depth = st.privacy.modal_depth.saturating_add(1);
        }
        Some(Self {
            state: Rc::clone(state),
        })
    }
}

impl Drop for ViewerModalGuard {
    fn drop(&mut self) {
        let close_hwnd = {
            let mut st = self.state.borrow_mut();
            st.privacy.modal_depth = st.privacy.modal_depth.saturating_sub(1);
            if st.privacy.modal_depth == 0 && st.privacy.pending_close_after_modal {
                // Keep `pending_close_after_modal` sticky across `Drop` until deferred `WM_CLOSE`
                // runs so pre-pump `set_language()` calls cannot repopulate the wiped titlebar
                // (`CRT18-S3-01`).
                st.privacy.close_mode = ViewerCloseMode::Force;
                Some(st.hwnd)
            } else {
                None
            }
        };
        if let Some(hwnd) = close_hwnd {
            if !hwnd.is_null() {
                // SAFETY: Posts deferred `WM_CLOSE` once `modal_depth` unwinds to 0 with zero
                // `RefCell` borrows held so owner HWND is never destroyed mid-modal (`EXT-R5-02`).
                unsafe {
                    if IsWindow(hwnd) != 0 {
                        let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PointerDragMode {
    None,
    TextSelection,
    ImagePan,
    MediaScrub,
}

struct VirtualGalleryState {
    sibling_count: usize,
    is_plain_archive: bool,
    weak_zipcrypto: bool,
    loader: SharedVirtualLoader,
    saver: Option<SharedVirtualSaver>,
    current_entry_writable: bool,
}

/// Sticky security/operational warning active on `ViewerState` that MUST survive live locale
/// switches and re-localize into `new_lang` without downgrading to `BannerTone::Success` (`CRT15-S4-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ViewerStickyBanner {
    None,
    ClipBusyManual,
    ClipRetryBusy,
    Tfs1SaveCancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocumentOrigin {
    Existing,
    NewInRam,
}

impl DocumentOrigin {
    const fn is_new_in_ram(self) -> bool {
        matches!(self, Self::NewInRam)
    }
}

struct ViewerState {
    hwnd: HWND,
    theme: ThemeResources,
    dynamic_icons: DynamicWindowIcons,
    mono_font: HFONT,
    rects: FluentViewerRects,
    fluent_ui: ViewerFluentUi,

    // Encrypted source & folder navigation
    current_path: PathBuf,
    display_name: Zeroizing<String>,
    /// Viewer-only zeroizing decrypted inner filename (e.g. from `.ssp` `META` or archive entry),
    /// NEVER exposed to Win32 `SetWindowTextW`, `ViewerSnapshot`, or `AppWindow::banner_text`.
    inner_display_name: Zeroizing<String>,
    siblings: Vec<PathBuf>,
    sibling_idx: usize,
    virtual_gallery: Option<VirtualGalleryState>,
    password: LockedBytes,
    pq_vault: Option<Arc<PqVault>>,
    max_ram_bytes: usize,
    legacy_tfs1_policy: LegacyTfs1Policy,
    format: Option<FileFormat>,
    container_kind: Option<ContainerKind>,
    authenticated: bool,
    content_kind: Option<ContentKind>,
    original_size: u64,

    // Zero-copy text canvas document
    doc: SecureTextDocument,
    visual_lines: Vec<VisualLine>,
    last_metrics: Option<CanvasMetrics>,

    // Specialized BLK-06B & BLK-06C in-memory renderers
    mode: ViewerMode,
    image_viewer: ImageViewerState,
    pdf_session: Option<WinRtPdfSession>,
    docx_viewer: DocxViewerState,
    xlsx_viewer: XlsxViewerState,
    pptx_viewer: PptxViewerState,
    zip_browser: ZipBrowserState,
    media_session: Option<MediaPlayerSession>,
    fullscreen: bool,
    saved_window_placement: Option<(isize, RECT)>,
    drag_mode: PointerDragMode,
    pan_last_xy: (i32, i32),

    // Inline zeroizing Ctrl+F search bar & Ctrl+G CSPRNG password generator (ZERO Win32 EDIT)
    search_open: bool,
    search_input: Zeroizing<String>,
    doc_origin: DocumentOrigin,
    password_gen: Option<PasswordGenOverlay>,

    // Hardening & privacy controls
    sec: ViewerSecurityFlags,
    dwm_anti_peek: DwmAntiPeekStatus,
    privacy: ViewerPrivacyFlags,
    auto_close: AutoClosePreset,
    last_activity: Instant,
    clipboard_clear_secs: u64,
    clipboard_receipt: Option<ClipboardReceipt>,

    // Banners & lifecycle
    banner_tone: BannerTone,
    banner_text: Zeroizing<String>,
    sticky_banner: ViewerStickyBanner,
    confirm_prompt: Option<SharedConfirmFn>,
    on_saved: Option<Rc<dyn Fn()>>,
}

impl ViewerState {
    const fn lang(&self) -> Lang {
        self.theme.lang
    }

    fn set_banner(&mut self, tone: BannerTone, text: String) {
        if tone == BannerTone::Error || !any_live_security_degraded() {
            self.banner_tone = tone;
            self.banner_text.zeroize();
            self.banner_text = Zeroizing::new(text);
            return;
        }
        let (composed_tone, composed_text) =
            compose_live_security_banner_for_lang(tone, &text, self.lang());
        self.banner_tone = composed_tone;
        self.banner_text.zeroize();
        self.banner_text = Zeroizing::new(composed_text);
    }

    fn set_banner_str(&mut self, tone: BannerTone, text: &str) {
        let (composed_tone, composed_text) =
            compose_live_security_banner_for_lang(tone, text, self.lang());
        self.banner_tone = composed_tone;
        self.banner_text.zeroize();
        self.banner_text = Zeroizing::new(composed_text);
    }

    fn set_banner_zeroizing(&mut self, tone: BannerTone, text: Zeroizing<String>) {
        let (composed_tone, composed_text) =
            compose_live_security_banner_zeroizing_for_lang(tone, text, self.lang());
        self.banner_tone = composed_tone;
        self.banner_text.zeroize();
        self.banner_text = composed_text;
    }

    fn wipe_active_content(&mut self, keep_zip_container: bool) {
        self.doc.wipe_all();
        self.visual_lines.clear();
        self.image_viewer.wipe();
        self.docx_viewer.wipe();
        self.xlsx_viewer.wipe();
        self.pptx_viewer.wipe();
        if !keep_zip_container {
            self.zip_browser.wipe();
        }
        self.search_input.zeroize();
        self.search_input.clear();
        self.search_open = false;
        if let Some(mut pg) = self.password_gen.take() {
            pg.wipe();
        }
        self.inner_display_name.zeroize();
        self.inner_display_name.clear();
        self.banner_text.zeroize();
        self.banner_text.clear();
        self.drag_mode = PointerDragMode::None;
        // CRT7-M4 / CRT8-M1: Stop/join OS WinRT PDF and MF media workers strictly AFTER all
        // in-RAM document/UI/password/archive secrets are already zeroized so a wedged OS
        // PDF worker or codec can never delay Panic Close (`Esc`) / `Win+L` secret erasure.
        if let Some(mut pdf) = self.pdf_session.take() {
            pdf.wipe_and_close();
        }
        if let Some(mut media) = self.media_session.take() {
            media.wipe_and_close();
        }
    }

    fn wipe_all_secrets(&mut self) {
        // CRT7-M4: Zeroize master password, release its locked slot, and clear PQ vault / display
        // names strictly BEFORE `wipe_active_content(false)` (which may perform a bounded join on
        // the MF media worker).
        self.password.zeroize_in_place();
        self.password = LockedBytes::from_slice(&[]);
        self.pq_vault = None;
        self.virtual_gallery = None;
        self.doc_origin = DocumentOrigin::Existing;
        self.on_saved = None;
        self.display_name.zeroize();
        self.display_name.clear();
        self.inner_display_name.zeroize();
        self.inner_display_name.clear();
        self.wipe_active_content(false);
    }

    const fn can_edit_current_document(&self) -> bool {
        if !matches!(self.mode, ViewerMode::Text)
            || !matches!(self.content_kind, Some(ContentKind::Text))
            || self.zip_browser.is_viewing_entry()
        {
            return false;
        }
        if let Some(ref vg) = self.virtual_gallery {
            vg.saver.is_some() && vg.current_entry_writable
        } else {
            matches!(
                self.container_kind,
                Some(ContainerKind::Tfs2 | ContainerKind::Tfs1)
            ) || self.doc_origin.is_new_in_ram()
        }
    }

    const fn total_siblings(&self) -> usize {
        if let Some(ref vg) = self.virtual_gallery {
            vg.sibling_count
        } else {
            self.siblings.len()
        }
    }

    const fn needs_context_bar(&self) -> bool {
        !self.fullscreen && !matches!(self.mode, ViewerMode::Text)
    }

    fn effective_banner(&self) -> (BannerTone, Zeroizing<String>) {
        // WDA_EXCLUDEFROMCAPTURE failure dynamically takes highest priority over every routine
        // edit/copy/save/Ctrl+N banner so screen-capture exposure is never hidden (`BLK10-EXT-08`).
        if !self.sec.capture_protected {
            return (
                BannerTone::Error,
                Zeroizing::new(String::from(viewer_ui::wda_failed_banner(self.lang()))),
            );
        }
        // CRT7-L05: Dynamically compose live security degradation warnings at paint/snapshot time.
        compose_live_security_banner_zeroizing_for_lang(
            self.banner_tone,
            Zeroizing::new(self.banner_text.as_str().to_owned()),
            self.lang(),
        )
    }

    fn shows_security_banner(&self) -> bool {
        if self.fullscreen {
            return false;
        }
        if !self.sec.capture_protected || any_live_security_degraded() {
            return true;
        }
        if self.banner_text.is_empty() {
            return false;
        }
        matches!(self.banner_tone, BannerTone::Warning | BannerTone::Error)
            || !self.authenticated
            || self
                .virtual_gallery
                .as_ref()
                .is_some_and(|vg| vg.is_plain_archive)
    }

    fn container_pill_info(&self) -> (&'static str, BannerTone) {
        let lang = self.lang();
        if self
            .virtual_gallery
            .as_ref()
            .is_some_and(|vg| vg.is_plain_archive)
        {
            return (viewer_ui::pill_plain(lang), BannerTone::Warning);
        }
        if !self.authenticated {
            return match self.container_kind {
                Some(ContainerKind::Tfs1 | ContainerKind::SosTfs1) => {
                    (viewer_ui::pill_tfs1_no_mac(lang), BannerTone::Warning)
                }
                _ => (viewer_ui::pill_no_mac(lang), BannerTone::Warning),
            };
        }
        match self.container_kind {
            Some(ContainerKind::Tfs2) => ("TFS2 ✓", BannerTone::Success),
            Some(ContainerKind::Ssp1) => ("SSP1 PQ", BannerTone::Accent),
            Some(ContainerKind::Age) => ("AGE ✓", BannerTone::Accent),
            _ => match self.format {
                Some(FileFormat::Tfs2) => ("TFS2 ✓", BannerTone::Success),
                Some(FileFormat::Tfs1) => ("TFS1 !", BannerTone::Warning),
                None => ("RAM", BannerTone::Neutral),
            },
        }
    }

    fn layout_input(&self, client_w: i32) -> ViewerLayoutInput {
        let mut bits = 0u16;
        if self.fullscreen {
            bits |= ViewerLayoutInput::FULLSCREEN;
        }
        if self.zip_browser.is_viewing_entry() {
            bits |= ViewerLayoutInput::HAS_BACK_ARCHIVE;
        }
        if self.can_edit_current_document() {
            bits |= ViewerLayoutInput::CAN_EDIT;
        }
        if self.doc.is_edit_mode() {
            bits |= ViewerLayoutInput::IS_EDIT_MODE;
        }
        if matches!(
            self.mode,
            ViewerMode::Text
                | ViewerMode::OfficeDocx
                | ViewerMode::OfficeXlsx
                | ViewerMode::OfficePptx
        ) {
            bits |= ViewerLayoutInput::CAN_COPY | ViewerLayoutInput::CAN_FIND;
        }
        if self.clipboard_receipt.is_some() {
            bits |= ViewerLayoutInput::HAS_CLIPBOARD;
        }
        if self.needs_context_bar() {
            bits |= ViewerLayoutInput::CONTEXT_BAR_VISIBLE;
        }
        if self.shows_security_banner() {
            bits |= ViewerLayoutInput::BANNER_VISIBLE;
            let (_, banner_text) = self.effective_banner();
            let force_multi = !self.sec.capture_protected || any_live_security_degraded();
            let lines = banner_required_lines(
                banner_text.as_str(),
                client_w,
                self.theme.dpi,
                false,
                force_multi,
            );
            if lines >= 3 {
                bits |= ViewerLayoutInput::BANNER_THREE_LINE;
            } else if lines == 2 {
                bits |= ViewerLayoutInput::BANNER_TWO_LINE;
            }
        }
        if self.search_open {
            bits |= ViewerLayoutInput::SEARCH_OPEN;
        }
        ViewerLayoutInput::new(bits)
    }

    fn active_search_match_count(&self) -> usize {
        if self.mode == ViewerMode::OfficeXlsx {
            self.xlsx_viewer.search_match_count()
        } else {
            self.doc.search_match_count()
        }
    }

    fn active_search_match_index(&self) -> Option<usize> {
        if self.mode == ViewerMode::OfficeXlsx {
            self.xlsx_viewer.active_match_index()
        } else {
            self.doc.active_match_index()
        }
    }

    fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
        touch_shared_ui_activity();
    }

    fn inactivity_remaining_secs(&self, now: Instant) -> Option<u64> {
        let total = self.auto_close.duration()?;
        let elapsed = now.saturating_duration_since(self.last_activity);
        let rem = total.saturating_sub(elapsed);
        if rem.is_zero() {
            Some(0)
        } else {
            Some(rem.as_secs() + u64::from(rem.subsec_nanos() > 0))
        }
    }
}

impl Drop for ViewerState {
    fn drop(&mut self) {
        self.wipe_all_secrets();
        if !self.mono_font.is_null() {
            // SAFETY: Releases owned monospace `HFONT`.
            unsafe {
                let _ = DeleteObject(self.mono_font.cast());
            }
            self.mono_font = ptr::null_mut();
        }
    }
}

fn apply_initial_viewer_hardening_and_dpi(
    hwnd: HWND,
    state: &Rc<RefCell<ViewerState>>,
) -> ThemeMode {
    detach_ime_context(hwnd);
    let capture_ok = enable_viewer_capture_protection(hwnd);
    let dwm_status = apply_dwm_anti_peek(hwnd);
    let session_ok = register_session_lock_watch(hwnd);
    // SAFETY: Query monitor DPI for `hwnd`.
    let actual_dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);

    let (theme_mode, need_dpi_resize) = {
        let mut st = state.borrow_mut();
        st.sec.capture_protected = capture_ok;
        st.dwm_anti_peek = dwm_status;
        st.sec.session_watch_active = session_ok;
        let resized = if actual_dpi == st.theme.dpi {
            false
        } else {
            let mode = st.theme.mode;
            let lang = st.lang();
            st.theme = ThemeResources::new_for_lang(mode, actual_dpi, lang);
            rebuild_mono_font(&mut st);
            true
        };
        (st.theme.mode, resized)
    };
    if need_dpi_resize {
        let (scaled_w, scaled_h) = outer_viewer_size(
            scale_px(VIEWER_DEF_W, actual_dpi),
            scale_px(VIEWER_DEF_H, actual_dpi),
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
    theme_mode
}

struct ViewerCreateInit {
    state: Option<Rc<RefCell<ViewerState>>>,
}

/// Owned handle to a hardened, zero-trace native Win32 Secure Viewer & Safe TXT Editor window.
pub struct SecureViewerWindow {
    hwnd: HWND,
    state: Rc<RefCell<ViewerState>>,
}

impl SecureViewerWindow {
    /// Creates the hardened Secure Viewer window using the active GUI locale.
    ///
    /// # Errors
    /// Returns a localized error message if Win32 window creation fails.
    pub fn create(config: SecureViewerConfig) -> Result<Self, String> {
        Self::create_with_lang(config, active_lang())
    }

    /// Creates the hardened Secure Viewer window in explicit `lang`, applies capture/DWM/session
    /// protection, and decrypts `config.initial_path` strictly into `VirtualLock`-ed RAM (`0` B disk).
    ///
    /// # Errors
    /// Returns a localized error message if Win32 window creation fails.
    pub fn create_with_lang(config: SecureViewerConfig, lang: Lang) -> Result<Self, String> {
        // SAFETY: Current module handle.
        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        register_viewer_class(hinstance);

        let initial_dpi = 96u32;
        let show_window = config.show_window;
        let start_in_edit_mode = config.start_in_edit_mode;
        let display_name = config.virtual_gallery.as_ref().map_or_else(
            || original_display_name(&config.initial_path),
            |vg| vg.outer_label.as_str().to_owned(),
        );
        let state = build_initial_viewer_state_for_lang(
            hinstance,
            initial_dpi,
            &display_name,
            config,
            lang,
        );

        let mut init = ViewerCreateInit {
            state: Some(Rc::clone(&state)),
        };
        let title_w = encode_wide_null_zeroizing(viewer_window_title(lang));
        let (outer_w, outer_h) = outer_viewer_size(VIEWER_DEF_W, VIEWER_DEF_H, initial_dpi);

        // SAFETY: `init` lives across synchronous `CreateWindowExW`.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                VIEWER_WINDOW_CLASS.as_ptr(),
                title_w.as_ptr(),
                VIEWER_WINDOW_STYLE,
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
            return Err(String::from(viewer_ui::err_create_window(lang)));
        }

        // Apply all A2 hardening protections immediately before decrypting a single byte!
        let theme_mode = apply_initial_viewer_hardening_and_dpi(hwnd, &state);
        apply_titlebar_theme(hwnd, theme_mode);
        let _ = pccryptor_core::sweep_process_threads_dacl();

        // Decrypt initial file strictly into locked RAM (or initialize new in-RAM .txt document).
        load_current_file(&state);
        if start_in_edit_mode {
            let mut st = state.borrow_mut();
            let cur_lang = st.lang();
            if st.can_edit_current_document() {
                st.doc.set_edit_mode(true);
                if st.doc_origin.is_new_in_ram() {
                    st.set_banner_str(BannerTone::Accent, viewer_ui::banner_new_ram_txt(cur_lang));
                } else {
                    st.set_banner_str(BannerTone::Accent, viewer_ui::banner_edit_enabled(cur_lang));
                }
            }
        }
        sync_viewer_layout(&state);

        // Arm inactivity & clipboard auto-clear timer.
        // SAFETY: Owning UI thread timer on live `hwnd`.
        unsafe {
            let _ = SetTimer(hwnd, TIMER_TICK_ID, TIMER_TICK_MS, None);
        }

        if show_window {
            // SAFETY: Shows the already-hardened viewer window.
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = UpdateWindow(hwnd);
                let _ = SetFocus(hwnd);
            }
        }
        // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned during
        // Viewer creation, Media Foundation/WinRT PDF open, or `ShowWindow`.
        let _ = pccryptor_core::sweep_process_threads_dacl();

        Ok(Self { hwnd, state })
    }

    /// Returns the active display locale of this Secure Viewer window.
    #[must_use]
    pub fn current_lang(&self) -> Lang {
        self.state.borrow().lang()
    }

    /// Live-switches the Secure Viewer UI locale (`0` disk/registry writes, static redacted title).
    pub fn set_language(&self, lang: Lang) {
        apply_viewer_language(&self.state, lang);
    }

    /// Returns the native Win32 handle of the Secure Viewer window.
    #[must_use]
    pub const fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Renders the Secure Viewer client surface directly into a caller-provided GDI `HDC` for
    /// in-process visual verification suites (`CRT6-M2`), without exposing decrypted documents,
    /// images, or passwords through external Win32 `WM_PRINT` / `WM_PRINTCLIENT` messages.
    ///
    /// # Safety
    /// `hdc` must be a valid writable Win32 GDI device context matching the window client bounds.
    pub unsafe fn render_client_to_hdc(&self, hdc: HDC) {
        paint_viewer_to_hdc(&self.state, self.hwnd, hdc);
    }

    /// Returns whether the viewer's Privacy Curtain is currently active.
    #[must_use]
    pub(crate) fn is_curtain_active(&self) -> bool {
        self.state.borrow().privacy.curtain_active
    }

    /// Returns the current effective banner severity tone (reflecting WDA and live degradation).
    #[must_use]
    pub fn banner_tone(&self) -> BannerTone {
        self.state.borrow().effective_banner().0
    }

    /// Returns a read-only observable snapshot of the viewer security and document state.
    #[must_use]
    pub fn snapshot(&self) -> ViewerSnapshot {
        let st = self.state.borrow();
        let now = Instant::now();
        let image_dims = match st.mode {
            ViewerMode::Pdf => st
                .pdf_session
                .as_ref()
                .map_or((0, 0), |p| p.page_image.effective_dimensions()),
            ViewerMode::OfficeDocx => st.docx_viewer.embedded_image.effective_dimensions(),
            ViewerMode::OfficePptx => st.pptx_viewer.embedded_image.effective_dimensions(),
            _ => st.image_viewer.effective_dimensions(),
        };
        let image_pixel_bytes = st
            .image_viewer
            .total_pixel_bytes()
            .saturating_add(
                st.pdf_session
                    .as_ref()
                    .map_or(0, |p| p.page_image.total_pixel_bytes()),
            )
            .saturating_add(st.docx_viewer.embedded_image.total_pixel_bytes())
            .saturating_add(st.pptx_viewer.embedded_image.total_pixel_bytes());
        let media_player = st
            .media_session
            .as_ref()
            .map_or_default(MediaPlayerSession::snapshot);
        let virtual_locked = match st.mode {
            ViewerMode::Media => media_player.caps.virtual_locked,
            _ => st.doc.is_virtual_locked(),
        };
        let (banner_tone, banner_text) = st.effective_banner();
        ViewerSnapshot {
            path: st.current_path.clone(),
            display_name: st.display_name.as_str().to_owned(),
            sibling_count: st.total_siblings(),
            sibling_index: st.sibling_idx,
            format: st.format,
            container_kind: st.container_kind,
            authenticated: st.authenticated,
            content_kind: st.content_kind,
            hardening: ViewerHardeningSnapshot {
                virtual_locked,
                capture_protected: st.sec.capture_protected,
                dwm_anti_peek: st.dwm_anti_peek,
                session_watch_active: st.sec.session_watch_active,
            },
            privacy: ViewerPrivacySnapshot {
                topmost: st.sec.topmost,
                curtain_on_focus_loss: st.privacy.curtain_on_focus_loss.is_enabled(),
                curtain_active: st.privacy.curtain_active,
                auto_close: st.auto_close,
                inactivity_remaining_secs: st.inactivity_remaining_secs(now),
            },
            clipboard: ViewerClipboardSnapshot {
                active: st.clipboard_receipt.is_some(),
                remaining_secs: st.clipboard_receipt.map(|r| r.remaining_secs(now)),
            },
            doc: ViewerDocSnapshot {
                edit_mode: st.doc.is_edit_mode(),
                dirty: st.doc.is_dirty(),
                word_wrap: st.doc.word_wrap(),
                line_count: st.doc.line_count(),
                byte_len: st.doc.byte_len(),
                zoom_pct: st.doc.zoom_pct(),
            },
            media: ViewerMediaSnapshot {
                mode: st.mode,
                image_dims,
                image_rotation_deg: st.image_viewer.rotation().degrees(),
                image_frames: st.image_viewer.frame_count(),
                image_pixel_bytes,
                pdf_page: st
                    .pdf_session
                    .as_ref()
                    .map_or(0, WinRtPdfSession::current_page),
                pdf_page_count: st
                    .pdf_session
                    .as_ref()
                    .map_or(0, WinRtPdfSession::page_count),
                pdf_zoom_pct: st.pdf_session.as_ref().map_or(0, WinRtPdfSession::zoom_pct),
                xlsx_sheet_count: st.xlsx_viewer.sheet_count(),
                xlsx_active_sheet: st.xlsx_viewer.active_sheet_index(),
                pptx_slide_count: st.pptx_viewer.slide_count(),
                pptx_active_slide: st.pptx_viewer.current_slide_index(),
                docx_image_count: st.docx_viewer.image_count(),
                zip_entry_count: st.zip_browser.entries().len(),
                zip_viewing_entry: st.zip_browser.active_entry_name().map(str::to_owned),
                media_player,
                fullscreen: st.fullscreen,
            },
            search_open: st.search_open,
            search_match_count: st.active_search_match_count(),
            password_gen: st.password_gen.as_ref().map(PasswordGenOverlay::snapshot),
            banner_tone,
            banner_text: banner_text.as_str().to_owned(),
            closed: st.privacy.closed,
        }
    }

    /// Returns a `Zeroizing<String>` copy of the currently loaded text (for verification tests).
    #[must_use]
    pub fn document_text_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(self.state.borrow().doc.as_str().to_owned())
    }

    /// Returns a `Zeroizing<String>` copy of the currently selected `.xlsx` cell (for tests).
    #[must_use]
    pub fn selected_xlsx_cell_zeroizing(&self) -> Zeroizing<String> {
        self.state.borrow().xlsx_viewer.selected_cell_text()
    }

    /// Opens the archive entry at `index` inside the active in-memory `.zip` viewer (for tests).
    pub fn open_zip_entry_at(&self, index: usize) {
        open_zip_entry(&self.state, Some(index));
    }

    /// Dispatches a live `WM_TIMER(TIMER_GIF_ID)` tick for deterministic animated GIF tests.
    pub fn pump_gif_timer(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Triggers real `WM_TIMER` for animated GIF frame check on live window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_TIMER, TIMER_GIF_ID, 0);
                }
            }
        }
    }

    /// Dispatches a live `WM_TIMER(TIMER_MEDIA_ID)` tick for deterministic media tests.
    pub fn pump_media_timer(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Triggers real `WM_TIMER` for Media Foundation repaint check on live window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_TIMER, TIMER_MEDIA_ID, 0);
                }
            }
        }
    }

    /// Seeks the active streaming media player directly to `target_ms` (used in live tests).
    pub fn media_seek_ms(&self, target_ms: u64) {
        {
            let mut st = self.state.borrow_mut();
            st.touch_activity();
            if let Some(ref media) = st.media_session {
                media.seek_ms(target_ms);
            }
        }
        invalidate_viewer(&self.state);
    }

    /// Returns the client-area scrub track rectangle for live Win32 mouse scrub tests.
    #[must_use]
    pub fn media_scrub_track_rect(&self) -> RECT {
        let st = self.state.borrow();
        compute_media_transport_rects(st.rects.canvas, st.theme.dpi).scrub_track
    }

    /// Returns the active animated GIF frame index (`0` for non-animated images).
    #[must_use]
    pub fn image_current_frame(&self) -> usize {
        self.state.borrow().image_viewer.current_frame_index()
    }

    /// Dispatches a toolbar button command (`viewer_cmd::*`) via real Win32 `WM_COMMAND`.
    pub fn click_command(&self, cmd_id: u16) {
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches `WM_COMMAND` (`BN_CLICKED = 0`) to live viewer window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_COMMAND, usize::from(cmd_id), 0);
                }
            }
        }
    }

    /// Opens the offline OS CSPRNG password generator overlay (`Ctrl+G`, for live tests).
    pub fn open_password_generator(&self) {
        open_password_generator_overlay(&self.state);
    }

    /// Sets the target length (`12..=64`) on the active `Ctrl+G` password generator overlay.
    pub fn password_gen_set_length(&self, len: usize) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(ref mut pg) = st.password_gen {
                pg.set_length(len);
                st.touch_activity();
            }
        }
        invalidate_viewer(&self.state);
    }

    /// Inserts the generated password into the `Zeroizing` text document and closes the overlay.
    pub fn password_gen_insert(&self) {
        apply_password_gen_command(&self.state, PasswordGenCommand::Insert);
    }

    /// Copies the generated password into the Protected Clipboard (`CanIncludeInClipboardHistory=0`).
    pub fn password_gen_copy_protected(&self) {
        apply_password_gen_command(&self.state, PasswordGenCommand::CopyProtected);
    }

    /// Sends a real `WM_CHAR` message to the viewer window (types into editor or search bar).
    pub fn send_char(&self, ch: char) {
        if self.hwnd.is_null() {
            return;
        }
        let mut units = [0u16; 2];
        for unit in ch.encode_utf16(&mut units) {
            // SAFETY: Sends `WM_CHAR` to live viewer window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_CHAR, usize::from(*unit), 0);
                }
            }
        }
    }

    /// Sends a synthetic `WM_KEYDOWN` message (or runs explicit `Ctrl+S`/`Ctrl+F`/`Esc` actions).
    pub fn send_keydown(&self, vk: u16) {
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches `WM_KEYDOWN` to live viewer window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_KEYDOWN, usize::from(vk), 0);
                }
            }
        }
    }

    /// Programmatically sets the in-memory `Ctrl+F` search query and opens the search bar.
    pub fn set_search_query(&self, query: &str) {
        {
            let mut st = self.state.borrow_mut();
            st.search_open = true;
            st.search_input.zeroize();
            st.search_input.clear();
            if query.len() > st.search_input.capacity() {
                st.search_input = Zeroizing::new(String::with_capacity(query.len().max(264)));
            }
            st.search_input.push_str(query);
            if st.mode == ViewerMode::OfficeXlsx {
                st.xlsx_viewer.set_search_query(query);
            } else {
                st.doc.set_search_query(query);
            }
            st.touch_activity();
        }
        sync_viewer_layout(&self.state);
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

    /// Simulates a real Win32 `WM_WTSSESSION_CHANGE(WTS_SESSION_LOCK)` event (for lock tests).
    pub fn trigger_session_lock(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Sends `WM_WTSSESSION_CHANGE` with `WTS_SESSION_LOCK (0x7)`.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
            }
        }
    }

    /// Dismisses the privacy curtain (equivalent to clicking the active window).
    pub fn dismiss_curtain(&self) {
        {
            let mut st = self.state.borrow_mut();
            st.privacy.curtain_active = false;
            st.privacy.curtain_latch = CurtainLatch::None;
            if st.mode == ViewerMode::Media {
                if let Some(ref media) = st.media_session {
                    media.refresh_current_frame();
                }
            }
            st.touch_activity();
        }
        invalidate_viewer(&self.state);
    }

    /// Forces inactivity expiry and processes a timer tick (for deterministic auto-close tests).
    pub fn force_inactivity_timeout_now(&self) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(secs) = st.auto_close.seconds() {
                if let Some(past) = Instant::now().checked_sub(Duration::from_secs(secs + 2)) {
                    st.last_activity = past;
                }
            }
        }
        if !self.hwnd.is_null() {
            // SAFETY: Triggers real `WM_TIMER` tick on live window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_TIMER, TIMER_TICK_ID, 0);
                }
            }
        }
    }

    /// Returns `true` when the Fluent Viewer Privacy Popover is currently open.
    #[must_use]
    pub fn has_open_popup(&self) -> bool {
        self.state.borrow().fluent_ui.privacy_open
    }

    /// Returns the current ZIP browser `(selected_idx, scroll_row)` for live Win32 scroll tests (`EXT-FINAL-13`).
    #[must_use]
    pub fn zip_browser_scroll_state(&self) -> (usize, usize) {
        let st = self.state.borrow();
        (st.zip_browser.selected_index(), st.zip_browser.scroll_row())
    }

    /// Returns the current XLSX viewer `(selected_row, selected_col, scroll_row, scroll_col)` (`EXT-FINAL-13`).
    #[must_use]
    pub fn xlsx_scroll_state(&self) -> (usize, usize, usize, usize) {
        let st = self.state.borrow();
        let (sel_r, sel_c) = st.xlsx_viewer.selected_pos();
        let (scr_r, scr_c) = st.xlsx_viewer.scroll_pos();
        (sel_r, sel_c, scr_r, scr_c)
    }

    /// Returns the live Viewer client rect & DPI (for exact curtain CTA hit-test verification).
    #[must_use]
    pub fn client_rect_and_dpi(&self) -> (RECT, u32) {
        let st = self.state.borrow();
        (st.rects.client, st.theme.dpi)
    }

    /// Forces clipboard timer expiry and processes a timer tick (for deterministic clipboard tests).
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
            // SAFETY: Triggers real `WM_TIMER` tick on live window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_TIMER, TIMER_TICK_ID, 0);
                }
            }
        }
    }

    /// Pumps pending Win32 messages without blocking.
    pub fn pump_pending_messages(&self) {
        let mut msg = MSG {
            hwnd: ptr::null_mut(),
            message: 0,
            wParam: 0,
            lParam: 0,
            time: 0,
            pt: windows_sys::Win32::Foundation::POINT { x: 0, y: 0 },
        };
        // SAFETY: Standard non-blocking message drain on UI thread.
        unsafe {
            while PeekMessageW(ptr::from_mut(&mut msg), ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                let _ = TranslateMessage(ptr::from_ref(&msg));
                let _ = DispatchMessageW(ptr::from_ref(&msg));
            }
        }
    }

    /// Sends a normal user `WM_CLOSE` (respecting unsaved-edit confirmation and modal guards).
    pub fn send_wm_close(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Sends `WM_CLOSE` only if the Win32 window is still alive.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_CLOSE, 0, 0);
                }
            }
        }
    }

    /// Returns whether a blocking Win32 confirmation dialog is currently active on this Viewer.
    #[must_use]
    pub fn is_modal_active(&self) -> bool {
        self.state.borrow().privacy.modal_depth > 0
    }

    /// Installs or replaces the confirmation prompt hook (used by live modal Win32 tests).
    pub fn set_confirm_prompt(&self, prompt: Option<ViewerConfirmFn>) {
        self.state.borrow_mut().confirm_prompt = prompt.map(Rc::from);
    }

    /// Arms forced close mode and returns the live HWND for modal-safe parent `WM_CLOSE` (`EXT-R5-02`).
    ///
    /// Clears dirty-edit prompt state so parent windows can dispatch modal-safe `WM_CLOSE` strictly
    /// outside their own `RefCell` borrow without dropping or destroying an active modal owner.
    #[must_use]
    pub fn prepare_force_close_modal_safe(&self) -> HWND {
        let mut st = self.state.borrow_mut();
        st.privacy.close_mode = ViewerCloseMode::Force;
        let enc = st.doc.encoding();
        st.doc.set_edit_mode(false);
        st.doc.mark_saved(enc);
        self.hwnd
    }

    /// Immediately wipes all RAM buffers, clipboard, and display surface (`EXT-R5-02`).
    ///
    /// Destroys the window immediately when idle, or arms deferred `WM_CLOSE` via
    /// [`ViewerModalGuard`] when a blocking modal dialog is active.
    pub fn request_force_close_modal_safe(&self) {
        let hwnd = self.prepare_force_close_modal_safe();
        if !hwnd.is_null() {
            // SAFETY: Sends `WM_CLOSE` with zero `RefCell` borrows held; `handle_viewer_close`
            // runs full RAM/surface cleanup immediately and defers `DestroyWindow` when modal.
            unsafe {
                if IsWindow(hwnd) != 0 {
                    let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
                }
            }
        }
    }

    /// Immediately wipes all RAM buffers, clears owned clipboard, scrubs surface black, and closes
    /// (deferring `DestroyWindow` until modal unwind if a blocking modal dialog is active).
    pub fn panic_close(mut self) {
        self.close_internal(true);
    }

    fn close_internal(&mut self, force_immediate: bool) {
        let hwnd = self.hwnd;
        self.hwnd = ptr::null_mut();
        if hwnd.is_null() {
            return;
        }
        if force_immediate {
            let mut st = self.state.borrow_mut();
            st.privacy.close_mode = ViewerCloseMode::Force;
            let enc = st.doc.encoding();
            st.doc.set_edit_mode(false);
            st.doc.mark_saved(enc);
        }
        // SAFETY: Sends `WM_CLOSE` only if the Win32 window is still alive.
        unsafe {
            if IsWindow(hwnd) != 0 {
                let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

impl Drop for SecureViewerWindow {
    fn drop(&mut self) {
        self.close_internal(true);
    }
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        pccryptor_core::ZeroizedPathKey::from_ntfs_path(&a.to_string_lossy())
            == pccryptor_core::ZeroizedPathKey::from_ntfs_path(&b.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn register_viewer_class(hinstance: HINSTANCE) {
    // SAFETY: Standard Win32 class registration (`RegisterClassExW` is idempotent for same name).
    let cursor = unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) };
    let (h_icon, h_icon_sm) = load_app_icons(hinstance);
    let wc = WNDCLASSEXW {
        cbSize: u32::try_from(core::mem::size_of::<WNDCLASSEXW>()).unwrap_or(80),
        style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
        lpfnWndProc: Some(viewer_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: h_icon,
        hCursor: cursor,
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: VIEWER_WINDOW_CLASS.as_ptr(),
        hIconSm: h_icon_sm,
    };
    // SAFETY: Valid `WNDCLASSEXW` struct.
    unsafe {
        let _ = RegisterClassExW(ptr::from_ref(&wc));
    }
}

fn outer_viewer_size(client_w: i32, client_h: i32, dpi: u32) -> (i32, i32) {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    // SAFETY: Computes outer window frame dimensions for `dpi`.
    unsafe {
        let _ = AdjustWindowRectExForDpi(ptr::from_mut(&mut rc), VIEWER_WINDOW_STYLE, 0, 0, dpi);
    }
    (rect_w(rc), rect_h(rc))
}

fn rebuild_mono_font(st: &mut ViewerState) {
    if !st.mono_font.is_null() {
        // SAFETY: Replaces owned monospace font.
        unsafe {
            let _ = DeleteObject(st.mono_font.cast());
        }
    }
    st.mono_font = create_mono_font(st.theme.dpi, st.doc.zoom_pct());
}

fn clone_viewer_state(hwnd: HWND) -> Option<Rc<RefCell<ViewerState>>> {
    if hwnd.is_null() {
        return None;
    }
    // SAFETY: `GWLP_USERDATA` stores a live `Rc::into_raw` pointer until `WM_NCDESTROY`.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return None;
    }
    let ptr_rc = raw as *const RefCell<ViewerState>;
    // SAFETY: Temporarily reconstitutes `Rc`, clones it, and forgets original so refcount stays balanced.
    unsafe {
        let borrowed = Rc::from_raw(ptr_rc);
        let cloned = Rc::clone(&borrowed);
        let _ = Rc::into_raw(borrowed);
        Some(cloned)
    }
}

fn resolve_viewer_gallery_and_siblings(
    initial_path: &Path,
    virtual_gallery: Option<VirtualGallerySource>,
    custom_siblings: Option<Vec<PathBuf>>,
) -> (
    Vec<PathBuf>,
    usize,
    Option<VirtualGalleryState>,
    Option<ContainerKind>,
    bool,
) {
    if let Some(vg) = virtual_gallery {
        let idx = vg.initial_index.min(vg.sibling_count.saturating_sub(1));
        let state = VirtualGalleryState {
            sibling_count: vg.sibling_count,
            is_plain_archive: vg.is_plain_archive,
            weak_zipcrypto: false,
            loader: Rc::from(vg.loader),
            saver: vg.saver.map(Rc::from),
            current_entry_writable: false,
        };
        return (
            Vec::new(),
            idx,
            Some(state),
            vg.container_kind,
            vg.authenticated,
        );
    }
    let sibs = custom_siblings
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            list_sibling_encrypted_files(initial_path)
                .unwrap_or_else(|_| vec![initial_path.to_path_buf()])
        });
    let idx = sibs
        .iter()
        .position(|p| paths_equal(p, initial_path))
        .unwrap_or(0);
    (sibs, idx, None, None, false)
}

#[cfg(test)]
fn build_initial_viewer_state(
    hinstance: HINSTANCE,
    initial_dpi: u32,
    display_name: &str,
    config: SecureViewerConfig,
) -> Rc<RefCell<ViewerState>> {
    build_initial_viewer_state_for_lang(hinstance, initial_dpi, display_name, config, active_lang())
}

fn build_initial_viewer_state_for_lang(
    _hinstance: HINSTANCE,
    initial_dpi: u32,
    display_name: &str,
    config: SecureViewerConfig,
    lang: Lang,
) -> Rc<RefCell<ViewerState>> {
    let theme = ThemeResources::new_for_lang(config.theme_mode, initial_dpi, lang);
    let mono_font = create_mono_font(initial_dpi, crate::text_canvas::DEFAULT_ZOOM_PCT);
    let doc_origin = if config.start_in_edit_mode
        && config.virtual_gallery.is_none()
        && !config.initial_path.exists()
    {
        DocumentOrigin::NewInRam
    } else {
        DocumentOrigin::Existing
    };
    let (siblings, sibling_idx, virtual_gallery, container_kind, authenticated) =
        resolve_viewer_gallery_and_siblings(
            &config.initial_path,
            config.virtual_gallery,
            config.custom_siblings,
        );

    Rc::new(RefCell::new(ViewerState {
        hwnd: ptr::null_mut(),
        theme,
        dynamic_icons: DynamicWindowIcons::default(),
        mono_font,
        rects: FluentViewerRects::default(),
        fluent_ui: ViewerFluentUi::default(),
        current_path: config.initial_path,
        display_name: Zeroizing::new(display_name.to_owned()),
        inner_display_name: Zeroizing::new(String::new()),
        siblings,
        sibling_idx,
        virtual_gallery,
        password: config.password,
        pq_vault: config.pq_vault,
        max_ram_bytes: config.max_ram_bytes,
        legacy_tfs1_policy: LegacyTfs1Policy::from_bool(config.allow_legacy_tfs1),
        format: None,
        container_kind,
        authenticated,
        content_kind: None,
        original_size: 0,
        doc: SecureTextDocument::new(),
        visual_lines: Vec::new(),
        last_metrics: None,
        mode: ViewerMode::Text,
        image_viewer: ImageViewerState::new(),
        pdf_session: None,
        docx_viewer: DocxViewerState::new(),
        xlsx_viewer: XlsxViewerState::new(),
        pptx_viewer: PptxViewerState::new(),
        zip_browser: ZipBrowserState::new(),
        media_session: None,
        fullscreen: false,
        saved_window_placement: None,
        drag_mode: PointerDragMode::None,
        pan_last_xy: (0, 0),
        search_open: false,
        search_input: Zeroizing::new(String::with_capacity(264)),
        doc_origin,
        password_gen: None,
        sec: ViewerSecurityFlags::default(),
        dwm_anti_peek: DwmAntiPeekStatus::default(),
        privacy: ViewerPrivacyFlags {
            curtain_on_focus_loss: FocusLossCurtain::Enabled,
            curtain_active: false,
            curtain_latch: CurtainLatch::None,
            space_char_guard: SpaceCharGuard::Pass,
            closed: false,
            modal_depth: 0,
            close_mode: ViewerCloseMode::Normal,
            pending_close_after_modal: false,
        },
        auto_close: config.auto_close,
        last_activity: {
            touch_shared_ui_activity();
            Instant::now()
        },
        clipboard_clear_secs: config.clipboard_clear_secs.max(1),
        clipboard_receipt: None,
        banner_tone: BannerTone::Neutral,
        banner_text: Zeroizing::new(String::from(viewer_ui::banner_decrypting(lang))),
        sticky_banner: ViewerStickyBanner::None,
        confirm_prompt: config.confirm_prompt.map(Rc::from),
        on_saved: config.on_saved.map(Rc::from),
    }))
}

fn apply_viewer_language(state: &Rc<RefCell<ViewerState>>, new_lang: Lang) {
    let (hwnd, mode, dpi, old_lang, closing_or_closed) = {
        let st = state.borrow();
        (
            st.hwnd,
            st.theme.mode,
            st.theme.dpi,
            st.lang(),
            st.privacy.closed || st.privacy.pending_close_after_modal,
        )
    };
    if closing_or_closed || old_lang == new_lang || hwnd.is_null() {
        return;
    }
    // SAFETY: Validates live Secure Viewer HWND before updating theme or titlebar.
    if unsafe { IsWindow(hwnd) == 0 } {
        return;
    }

    let old_theme = {
        let mut st = state.borrow_mut();
        let prev = core::mem::replace(
            &mut st.theme,
            ThemeResources::new_for_lang(mode, dpi, new_lang),
        );
        match st.mode {
            ViewerMode::OfficeDocx => {
                if let Some(formatted) = st.docx_viewer.formatted_text_for_lang(new_lang) {
                    st.doc.load_decrypted_bytes(formatted.as_bytes());
                }
            }
            ViewerMode::OfficePptx => {
                let slide_text = st.pptx_viewer.current_slide_text_for_lang(new_lang);
                st.doc.load_decrypted_bytes(slide_text.as_bytes());
            }
            _ => {}
        }
        // CRT15-S4-01 / KB-15A2R1-01 / KB-15A2R1-02: Re-localize active viewer banners with strict
        // security priority: `!capture_protected` > `weak_zipcrypto` (`CRT-14`) > `clip_busy*`
        // (`BLK10-EXT-05`) > `tfs1_save_cancelled` > `NewInRam` > `is_plain_archive` > post-load
        // (including `ViewerMode::ZipBrowser` so `SosTfs1` keeps its no-MAC warning and `TFS2` stays
        // `BannerTone::Success`), and NEVER silently downgrade `BannerTone::Warning` to `Success`!
        let prev_tone = st.banner_tone;
        if !st.sec.capture_protected {
            st.set_banner_str(BannerTone::Error, viewer_ui::wda_failed_banner(new_lang));
        } else if prev_tone != BannerTone::Error {
            if st
                .virtual_gallery
                .as_ref()
                .is_some_and(|vg| vg.weak_zipcrypto)
            {
                st.set_banner_str(
                    BannerTone::Warning,
                    pccryptor_core::weak_zipcrypto_banner(new_lang),
                );
            } else if st.sticky_banner == ViewerStickyBanner::ClipBusyManual {
                st.set_banner_str(BannerTone::Warning, viewer_ui::clip_busy_manual(new_lang));
            } else if st.sticky_banner == ViewerStickyBanner::ClipRetryBusy {
                st.set_banner_str(BannerTone::Warning, companion_ui::clip_retry_busy(new_lang));
            } else if st.sticky_banner == ViewerStickyBanner::Tfs1SaveCancelled {
                st.set_banner_str(
                    BannerTone::Warning,
                    viewer_ui::tfs1_save_cancelled(new_lang),
                );
            } else if st.doc_origin.is_new_in_ram() {
                if virtual_lock_failure_count() > 0 || !st.doc.is_virtual_locked() {
                    st.set_banner_str(
                        BannerTone::Warning,
                        viewer_ui::banner_new_ram_txt_vlock_exhausted(new_lang),
                    );
                } else if any_live_security_degraded() {
                    st.set_banner_str(
                        BannerTone::Warning,
                        viewer_ui::banner_new_ram_txt_short(new_lang),
                    );
                } else {
                    st.set_banner_str(BannerTone::Accent, viewer_ui::banner_new_ram_txt(new_lang));
                }
            } else if st
                .virtual_gallery
                .as_ref()
                .is_some_and(|vg| vg.is_plain_archive)
            {
                if let Some(plain_banner) = ArchiveOpenMode::PlainOptIn.persistent_banner(new_lang)
                {
                    st.set_banner_str(BannerTone::Warning, plain_banner);
                }
            } else {
                let saved_text = if prev_tone == BannerTone::Warning {
                    Some(st.banner_text.as_str().to_owned())
                } else {
                    None
                };
                apply_post_load_banner(&mut st, Ok(()));
                if let Some(prev_warn) = saved_text {
                    if !matches!(st.banner_tone, BannerTone::Warning | BannerTone::Error) {
                        st.set_banner(BannerTone::Warning, prev_warn);
                    }
                }
            }
        }
        prev
    };
    drop(old_theme);

    set_viewer_title(hwnd, viewer_window_title(new_lang));
    sync_viewer_layout(state);
    invalidate_dwm_iconic_bitmaps(hwnd);
}

/// Live-switches an open Secure Viewer window's locale by HWND outside any caller borrow.
pub(crate) fn apply_viewer_language_by_hwnd(hwnd: HWND, new_lang: Lang) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: Validates live HWND on owning UI thread before reading `GWLP_USERDATA`.
    if unsafe { IsWindow(hwnd) == 0 } {
        return;
    }
    if let Some(state) = clone_viewer_state(hwnd) {
        apply_viewer_language(&state, new_lang);
    }
}

fn stop_gif_timer(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: Cancels animated GIF timer on live `hwnd` if active.
        unsafe {
            let _ = KillTimer(hwnd, TIMER_GIF_ID);
        }
    }
}

fn start_gif_timer(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: Arms 30ms animated GIF frame timer on live `hwnd`.
        unsafe {
            let _ = SetTimer(hwnd, TIMER_GIF_ID, TIMER_GIF_MS, None);
        }
    }
}

fn stop_media_timer(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: Cancels streaming media repaint timer on live `hwnd` if active.
        unsafe {
            let _ = KillTimer(hwnd, TIMER_MEDIA_ID);
        }
    }
}

fn start_media_timer(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: Arms 33ms (~30 fps) media frame & scrub repaint timer on live `hwnd`.
        unsafe {
            let _ = SetTimer(hwnd, TIMER_MEDIA_ID, TIMER_MEDIA_MS, None);
        }
    }
}

fn set_viewer_title(hwnd: HWND, title: &str) {
    let title_w = encode_wide_null_zeroizing(title);
    // SAFETY: Validates live HWND and updates window title strictly with static redacted `VIEWER_TITLE_STATIC` (or `""` on teardown); buffer zeroized on drop (`CRT5-02`).
    unsafe {
        if !hwnd.is_null() && IsWindow(hwnd) != 0 {
            let _ = SetWindowTextW(hwnd, title_w.as_ptr());
        }
    }
}

fn load_office_payload(
    state: &Rc<RefCell<ViewerState>>,
    kind: ContentKind,
    payload: &[u8],
) -> Result<(), String> {
    let lang = state.borrow().lang();
    match kind {
        ContentKind::OfficeDocx => {
            let parsed = parse_docx(payload)
                .map_err(|e| String::from(viewer_ui::format_office_error(&e, lang)))?;
            let mut st = state.borrow_mut();
            let formatted = st.docx_viewer.load_for_lang(parsed, lang);
            st.doc.load_decrypted_bytes(formatted.as_bytes());
            st.mode = ViewerMode::OfficeDocx;
            Ok(())
        }
        ContentKind::OfficeXlsx => {
            let wb = parse_xlsx(payload)
                .map_err(|e| String::from(viewer_ui::format_office_error(&e, lang)))?;
            let mut st = state.borrow_mut();
            st.xlsx_viewer.load(wb);
            st.mode = ViewerMode::OfficeXlsx;
            Ok(())
        }
        ContentKind::OfficePptx => {
            let pres = parse_pptx(payload)
                .map_err(|e| String::from(viewer_ui::format_office_error(&e, lang)))?;
            let mut st = state.borrow_mut();
            st.pptx_viewer.load(pres);
            let slide_text = st.pptx_viewer.current_slide_text_for_lang(lang);
            st.doc.load_decrypted_bytes(slide_text.as_bytes());
            st.mode = ViewerMode::OfficePptx;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn load_decrypted_payload(
    state: &Rc<RefCell<ViewerState>>,
    item_name: &str,
    kind: ContentKind,
    payload: &[u8],
    from_zip: bool,
) -> Result<(), String> {
    let (hwnd, lang) = {
        let st = state.borrow();
        (st.hwnd, st.lang())
    };
    stop_gif_timer(hwnd);
    stop_media_timer(hwnd);

    match kind {
        ContentKind::Text => {
            let mut st = state.borrow_mut();
            st.mode = ViewerMode::Text;
            st.doc.load_decrypted_bytes(payload);
            Ok(())
        }
        ContentKind::Image => {
            let mut img = ImageViewerState::new();
            img.load_from_memory_for_lang(payload, lang)?;
            let animated = img.is_animated();
            {
                let mut st = state.borrow_mut();
                st.image_viewer = img;
                st.mode = ViewerMode::Image;
            }
            if animated {
                start_gif_timer(hwnd);
            }
            Ok(())
        }
        ContentKind::Pdf => {
            let pdf = WinRtPdfSession::open_from_memory(payload)?;
            let mut st = state.borrow_mut();
            st.pdf_session = Some(pdf);
            st.mode = ViewerMode::Pdf;
            Ok(())
        }
        ContentKind::OfficeDocx | ContentKind::OfficeXlsx | ContentKind::OfficePptx => {
            load_office_payload(state, kind, payload)
        }
        ContentKind::ZipArchive => {
            if from_zip {
                return Err(String::from(viewer_ui::err_nested_zip_blocked(lang)));
            }
            let mut zb = ZipBrowserState::new();
            zb.load_from_bytes_for_lang(payload, item_name, lang)?;
            let mut st = state.borrow_mut();
            st.zip_browser = zb;
            st.mode = ViewerMode::ZipBrowser;
            Ok(())
        }
        ContentKind::SevenZArchive | ContentKind::TarArchive => {
            Err(String::from(viewer_ui::err_open_in_explorer(lang)))
        }
        ContentKind::RarArchive => Err(String::from(rar_unsupported_notice(lang))),
        ContentKind::Video | ContentKind::Audio => {
            load_decrypted_media_payload(state, hwnd, item_name, kind, payload)
        }
        ContentKind::BinaryUnknown => {
            let size_str = format_bytes(payload.len() as u64, lang);
            let kind_str = kind.label_for_lang(lang);
            let (p1, p2, p4) = viewer_ui::binary_preview_parts(lang);
            let p3 = " • ";
            let mut info = Zeroizing::new(String::with_capacity(
                p1.len()
                    + item_name.len()
                    + p2.len()
                    + size_str.len()
                    + p3.len()
                    + kind_str.len()
                    + p4.len(),
            ));
            info.push_str(p1);
            info.push_str(item_name);
            info.push_str(p2);
            info.push_str(&size_str);
            info.push_str(p3);
            info.push_str(kind_str);
            info.push_str(p4);
            let mut st = state.borrow_mut();
            st.mode = ViewerMode::Text;
            st.doc.load_decrypted_bytes(info.as_bytes());
            Ok(())
        }
    }
}

fn load_decrypted_media_payload(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    item_name: &str,
    kind: ContentKind,
    payload: &[u8],
) -> Result<(), String> {
    let locked = LockedBytes::from_slice(payload);
    let session = MediaPlayerSession::open(
        SecureMediaInput::LockedMemory(locked),
        Zeroizing::new(item_name.to_owned()),
        kind,
    )?;
    {
        let mut st = state.borrow_mut();
        st.media_session = Some(session);
        st.mode = ViewerMode::Media;
    }
    start_media_timer(hwnd);
    Ok(())
}

fn apply_post_load_banner(st: &mut ViewerState, load_res: Result<(), String>) {
    let lang = st.lang();
    if let Err(err_msg) = load_res {
        st.wipe_active_content(false);
        st.mode = ViewerMode::Text;
        st.set_banner(BannerTone::Error, err_msg);
        return;
    }
    if !st.sec.capture_protected {
        st.set_banner_str(BannerTone::Error, viewer_ui::wda_failed_banner(lang));
    } else if !st.authenticated {
        let msg = if st.container_kind == Some(ContainerKind::SosTfs1) {
            viewer_ui::banner_sos_tfs1(lang)
        } else {
            viewer_ui::banner_legacy_tfs1(lang)
        };
        st.set_banner_str(BannerTone::Warning, msg);
    } else if any_live_security_degraded() {
        // CRT-01 / CRT5-01 / CRT6-L02 / CRT6-L05: Independently compose all active VirtualLock,
        // Process/Thread DACL, and startup-mitigation warnings onto the viewer banner.
        st.set_banner_str(
            BannerTone::Warning,
            viewer_ui::banner_wda_mac_ok_short(lang),
        );
    } else if st.container_kind == Some(ContainerKind::Ssp1) {
        st.set_banner_str(BannerTone::Success, viewer_ui::banner_ssp1_ok(lang));
    } else if st.container_kind == Some(ContainerKind::Age) {
        st.set_banner_str(BannerTone::Success, viewer_ui::banner_age_ok(lang));
    } else if st.mode == ViewerMode::Text && !st.doc.is_virtual_locked() {
        st.set_banner_str(
            BannerTone::Warning,
            viewer_ui::banner_tfs2_vlock_limited(lang),
        );
    } else if st.mode == ViewerMode::Media {
        let streaming = st
            .media_session
            .as_ref()
            .is_some_and(|m| m.snapshot().is_streaming_random_access());
        let vlocked = st
            .media_session
            .as_ref()
            .is_some_and(|m| m.snapshot().caps.virtual_locked);
        if streaming && vlocked {
            st.set_banner_str(
                BannerTone::Success,
                viewer_ui::banner_media_stream_vlock(lang),
            );
        } else if streaming {
            st.set_banner_str(
                BannerTone::Warning,
                viewer_ui::banner_media_stream_no_vlock(lang),
            );
        } else {
            st.set_banner_str(BannerTone::Success, viewer_ui::banner_media_ram_ok(lang));
        }
    } else {
        st.set_banner_str(BannerTone::Success, viewer_ui::banner_tfs2_ok(lang));
    }
}

fn open_streaming_media_file(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    reader: SecureRandomAccessReader,
    display_name: String,
    kind: ContentKind,
) {
    let fmt = reader.format();
    let auth = reader.is_authenticated();
    let orig_size = reader.original_size();
    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        st.format = Some(fmt);
        st.container_kind = Some(match fmt {
            FileFormat::Tfs2 => ContainerKind::Tfs2,
            FileFormat::Tfs1 => ContainerKind::Tfs1,
        });
        st.authenticated = auth;
        st.content_kind = Some(kind);
        st.original_size = orig_size;
    }
    let open_res = MediaPlayerSession::open(
        SecureMediaInput::RandomAccess(reader),
        Zeroizing::new(display_name),
        kind,
    );
    let load_res = match open_res {
        Ok(session) => {
            {
                let mut st = state.borrow_mut();
                st.media_session = Some(session);
                st.mode = ViewerMode::Media;
            }
            start_media_timer(hwnd);
            Ok(())
        }
        Err(msg) => Err(msg),
    };
    let mut st = state.borrow_mut();
    apply_post_load_banner(&mut st, load_res);
}

fn load_virtual_entry_payload(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    inner_name: &str,
    kind: ContentKind,
    payload: VirtualViewerPayload,
) -> Result<(), String> {
    match payload {
        VirtualViewerPayload::LockedBytes(mut locked) => {
            let size = locked.len() as u64;
            {
                let mut st = state.borrow_mut();
                st.touch_activity();
                st.content_kind = Some(kind);
                st.original_size = size;
            }
            let res = load_decrypted_payload(state, inner_name, kind, locked.as_bytes(), true);
            locked.zeroize_in_place();
            res
        }
        VirtualViewerPayload::StreamingSubRange(sub) => {
            let size = sub.len();
            {
                let mut st = state.borrow_mut();
                st.touch_activity();
                st.content_kind = Some(kind);
                st.original_size = size;
            }
            match MediaPlayerSession::open(
                SecureMediaInput::SubRange(sub),
                Zeroizing::new(inner_name.to_owned()),
                kind,
            ) {
                Ok(session) => {
                    {
                        let mut st = state.borrow_mut();
                        st.media_session = Some(session);
                        st.mode = ViewerMode::Media;
                    }
                    start_media_timer(hwnd);
                    Ok(())
                }
                Err(msg) => Err(msg),
            }
        }
    }
}

fn load_virtual_gallery_item(state: &Rc<RefCell<ViewerState>>) {
    let (hwnd, idx, loader) = {
        let mut st = state.borrow_mut();
        st.wipe_active_content(false);
        st.mode = ViewerMode::Text;
        st.format = None;
        st.container_kind = None;
        st.authenticated = false;
        st.content_kind = None;
        st.original_size = 0;
        st.sticky_banner = ViewerStickyBanner::None;
        let loader = {
            let Some(ref mut vg) = st.virtual_gallery else {
                return;
            };
            vg.current_entry_writable = false;
            vg.weak_zipcrypto = false;
            Rc::clone(&vg.loader)
        };
        (st.hwnd, st.sibling_idx, loader)
    };
    stop_gif_timer(hwnd);
    stop_media_timer(hwnd);
    scrub_window_surface_black(hwnd);
    // Keep Win32 window title strictly static (`CRT5-02`: 0 filenames in SetWindowTextW!).
    let cur_lang = state.borrow().lang();
    set_viewer_title(hwnd, viewer_window_title(cur_lang));

    match loader(idx) {
        Ok(entry) => {
            let kind = entry.content_kind;
            let extra_banner = entry.extra_banner;
            let inner_name = entry.inner_name;
            let allow_save = entry.allow_save;
            let entry_is_plain = entry.is_plain_archive;
            let entry_is_weak_zipcrypto =
                entry.cipher_warning == VirtualEntryCipherWarning::WeakZipCrypto;
            {
                let mut st = state.borrow_mut();
                st.container_kind = entry.container_kind;
                st.authenticated = entry.authenticated;
                st.format = entry.container_kind.map(|k| match k {
                    ContainerKind::Tfs1 | ContainerKind::SosTfs1 => FileFormat::Tfs1,
                    ContainerKind::Tfs2 | ContainerKind::Ssp1 | ContainerKind::Age => {
                        FileFormat::Tfs2
                    }
                });
                if let Some(ref mut vg) = st.virtual_gallery {
                    vg.is_plain_archive = entry_is_plain;
                    vg.weak_zipcrypto = entry_is_weak_zipcrypto;
                }
            }
            let load_res =
                load_virtual_entry_payload(state, hwnd, inner_name.as_str(), kind, entry.payload);

            let mut st = state.borrow_mut();
            if let Some(ref mut vg) = st.virtual_gallery {
                vg.current_entry_writable = load_res.is_ok() && allow_save;
            }
            if st.doc.is_edit_mode() && !st.can_edit_current_document() {
                st.doc.set_edit_mode(false);
            }
            apply_virtual_gallery_banner(
                &mut st,
                inner_name,
                load_res,
                extra_banner,
                entry_is_plain,
            );
        }
        Err(err_msg) => {
            let mut st = state.borrow_mut();
            st.touch_activity();
            st.set_banner(BannerTone::Error, err_msg);
        }
    }

    if state.borrow().fullscreen && state.borrow().mode != ViewerMode::Media {
        set_fullscreen(state, false);
    }
}

fn apply_virtual_gallery_banner(
    st: &mut ViewerState,
    inner_name: Zeroizing<String>,
    load_res: Result<(), String>,
    extra_banner: Option<&'static str>,
    is_plain: bool,
) {
    let lang = st.lang();
    if load_res.is_ok() {
        st.inner_display_name = inner_name;
    }
    if let Err(err_msg) = load_res {
        st.wipe_active_content(false);
        st.mode = ViewerMode::Text;
        st.set_banner(BannerTone::Error, err_msg);
    } else if !st.sec.capture_protected {
        st.set_banner_str(BannerTone::Error, viewer_ui::wda_failed_banner(lang));
    } else if let Some(warn) = extra_banner {
        st.set_banner_str(BannerTone::Warning, warn);
    } else if is_plain {
        if let Some(plain) = ArchiveOpenMode::PlainOptIn.persistent_banner(lang) {
            st.set_banner_str(BannerTone::Warning, plain);
        }
    } else {
        apply_post_load_banner(st, Ok(()));
    }
}

fn load_new_ram_document(state: &Rc<RefCell<ViewerState>>) {
    let (hwnd, lang) = {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.wipe_active_content(false);
        st.mode = ViewerMode::Text;
        st.format = Some(FileFormat::Tfs2);
        st.container_kind = Some(ContainerKind::Tfs2);
        st.authenticated = true;
        st.content_kind = Some(ContentKind::Text);
        st.original_size = 0;
        st.sticky_banner = ViewerStickyBanner::None;
        st.display_name = Zeroizing::new(original_display_name(&st.current_path));
        st.doc.load_decrypted_bytes(b"");
        st.doc.set_edit_mode(true);
        if !st.sec.capture_protected {
            st.set_banner_str(BannerTone::Error, viewer_ui::wda_failed_banner(lang));
        } else if virtual_lock_failure_count() > 0 || !st.doc.is_virtual_locked() {
            st.set_banner_str(
                BannerTone::Warning,
                viewer_ui::banner_new_ram_txt_vlock_exhausted(lang),
            );
        } else if any_live_security_degraded() {
            st.set_banner_str(
                BannerTone::Warning,
                viewer_ui::banner_new_ram_txt_short(lang),
            );
        } else {
            st.set_banner_str(BannerTone::Accent, viewer_ui::banner_new_ram_txt(lang));
        }
        (st.hwnd, lang)
    };
    stop_gif_timer(hwnd);
    stop_media_timer(hwnd);
    set_viewer_title(hwnd, viewer_window_title(lang));
}

fn load_current_file(state: &Rc<RefCell<ViewerState>>) {
    if state.borrow().virtual_gallery.is_some() {
        load_virtual_gallery_item(state);
        return;
    }
    let is_new_ram_doc = {
        let st = state.borrow();
        st.doc_origin.is_new_in_ram() && !st.current_path.exists()
    };
    if is_new_ram_doc {
        load_new_ram_document(state);
        return;
    }
    let (hwnd, path, max_ram, allow_legacy, pw_copy, pq_vault, display_name) = {
        let mut st = state.borrow_mut();
        // Scrub previous plaintext document, pixels, PDF, Office & ZIP buffers BEFORE decrypting next!
        st.wipe_active_content(false);
        st.mode = ViewerMode::Text;
        st.format = None;
        st.container_kind = None;
        st.authenticated = false;
        st.content_kind = None;
        st.original_size = 0;
        st.sticky_banner = ViewerStickyBanner::None;
        st.display_name = Zeroizing::new(original_display_name(&st.current_path));
        (
            st.hwnd,
            st.current_path.clone(),
            st.max_ram_bytes,
            st.legacy_tfs1_policy.is_allowed(),
            LockedBytes::from_slice(st.password.as_bytes()),
            st.pq_vault.clone(),
            st.display_name.as_str().to_owned(),
        )
    };
    stop_gif_timer(hwnd);
    stop_media_timer(hwnd);
    scrub_window_surface_black(hwnd);
    let cur_lang = state.borrow().lang();
    set_viewer_title(hwnd, viewer_window_title(cur_lang));

    let detected_container = detect_container_kind(&path).ok();
    if detected_container == Some(ContainerKind::Ssp1) {
        drop(pw_copy);
        load_ssp1_file(state, &path, max_ram, pq_vault.as_deref(), display_name);
        return;
    }

    let is_tfs_container = matches!(
        detected_container,
        Some(ContainerKind::Tfs2 | ContainerKind::Tfs1) | None
    );
    let pre_kind = detect_content_kind(&path, &[]);
    if is_tfs_container && matches!(pre_kind, ContentKind::Video | ContentKind::Audio) {
        load_tfs_streaming_media(
            state,
            hwnd,
            &path,
            allow_legacy,
            pw_copy,
            display_name,
            pre_kind,
        );
        return;
    }

    decrypt_and_load_memory_file(
        state,
        hwnd,
        &path,
        max_ram,
        allow_legacy,
        pw_copy,
        &display_name,
    );
}

fn decrypt_and_load_memory_file(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    path: &Path,
    max_ram: usize,
    allow_legacy: bool,
    pw_copy: LockedBytes,
    display_name: &str,
) {
    let mut decrypted =
        decrypt_to_zeroizing_vec_with_legacy(path, pw_copy.as_bytes(), max_ram, allow_legacy, None);
    if matches!(
        decrypted,
        Err(CryptoError::LegacyFormatOptInRequired { .. })
    ) && !allow_legacy
        && confirm_legacy_tfs1_viewer_open(state, path)
    {
        decrypted =
            decrypt_to_zeroizing_vec_with_legacy(path, pw_copy.as_bytes(), max_ram, true, None);
    }

    match decrypted {
        Ok(mut mem) => {
            drop(pw_copy);
            let kind = mem.content_kind();
            {
                let mut st = state.borrow_mut();
                st.touch_activity();
                st.format = Some(mem.format());
                st.container_kind = Some(mem.container_kind());
                st.authenticated = mem.is_authenticated();
                st.content_kind = Some(kind);
                st.original_size = mem.original_size();
            }
            let load_res = load_decrypted_payload(state, display_name, kind, mem.as_bytes(), false);
            mem.zeroize_now();
            drop(mem);

            let mut st = state.borrow_mut();
            apply_post_load_banner(&mut st, load_res);
        }
        Err(CryptoError::MemoryLimitExceeded {
            size_bytes,
            limit_bytes,
        }) => {
            if try_open_large_media_stream(
                state,
                hwnd,
                path,
                allow_legacy,
                pw_copy,
                display_name.to_owned(),
            ) {
                return;
            }
            let err = CryptoError::MemoryLimitExceeded {
                size_bytes,
                limit_bytes,
            };
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.touch_activity();
            st.set_banner(BannerTone::Error, format_error(&err, lang));
        }
        Err(err) => {
            drop(pw_copy);
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.touch_activity();
            st.set_banner(BannerTone::Error, format_error(&err, lang));
        }
    }
    if state.borrow().fullscreen && state.borrow().mode != ViewerMode::Media {
        set_fullscreen(state, false);
    }
}

/// Prompts the user before opening an unauthenticated legacy `TFS1` / `SosTfs1` file (`CRT-03`).
/// Always returns `false` if the filename extension claims an authenticated format (`.tfs2`/`.ssp`/`.age`).
fn confirm_legacy_tfs1_viewer_open(state: &Rc<RefCell<ViewerState>>, path: &Path) -> bool {
    if path_asserts_authenticated_container(path) {
        return false;
    }
    let lang = state.borrow().lang();
    ask_confirm(
        state,
        viewer_ui::tfs1_open_confirm_title(lang),
        viewer_ui::tfs1_open_confirm_body(lang),
    )
}

fn load_tfs_streaming_media(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    path: &Path,
    allow_legacy: bool,
    pw_copy: LockedBytes,
    display_name: String,
    pre_kind: ContentKind,
) {
    let mut ra_res =
        SecureRandomAccessReader::open_with_legacy(path, pw_copy.as_bytes(), allow_legacy, None);
    if matches!(ra_res, Err(CryptoError::LegacyFormatOptInRequired { .. }))
        && !allow_legacy
        && confirm_legacy_tfs1_viewer_open(state, path)
    {
        ra_res = SecureRandomAccessReader::open_with_legacy(path, pw_copy.as_bytes(), true, None);
    }
    drop(pw_copy);
    match ra_res {
        Ok(reader) => {
            open_streaming_media_file(state, hwnd, reader, display_name, pre_kind);
        }
        Err(err) => {
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.touch_activity();
            st.set_banner(BannerTone::Error, format_error(&err, lang));
        }
    }
    if state.borrow().fullscreen && state.borrow().mode != ViewerMode::Media {
        set_fullscreen(state, false);
    }
}

fn load_ssp1_file(
    state: &Rc<RefCell<ViewerState>>,
    path: &Path,
    max_ram: usize,
    pq_vault: Option<&PqVault>,
    display_name: String,
) {
    let Some(vault) = pq_vault else {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.touch_activity();
        st.set_banner_str(
            BannerTone::Error,
            viewer_ui::err_ssp1_unlock_companion(lang),
        );
        return;
    };
    let key_refs = vault.own_keypairs();
    match decrypt_ssp1_to_memory(path, &key_refs, max_ram, None) {
        Ok((mut mem, mut meta)) => {
            let has_inner = !meta.filename.is_empty();
            let effective_name = Zeroizing::new(if has_inner {
                core::mem::take(&mut meta.filename)
            } else {
                display_name
            });
            drop(meta);
            let kind = mem.content_kind();
            {
                let mut st = state.borrow_mut();
                st.touch_activity();
                // Keep `st.display_name` strictly at outer container name (`KB-06-R4-03`);
                // never expose decrypted inner SSP1 filename to Win32 title, ViewerSnapshot, or AppWindow.
                st.inner_display_name.zeroize();
                st.inner_display_name.clear();
                st.format = Some(mem.format());
                st.container_kind = Some(mem.container_kind());
                st.authenticated = mem.is_authenticated();
                st.content_kind = Some(kind);
                st.original_size = mem.original_size();
            }
            let load_res =
                load_decrypted_payload(state, &effective_name, kind, mem.as_bytes(), false);
            mem.zeroize_now();
            drop(mem);
            let mut st = state.borrow_mut();
            if load_res.is_ok() && has_inner {
                st.inner_display_name = effective_name;
            }
            apply_post_load_banner(&mut st, load_res);
        }
        Err(err) => {
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.touch_activity();
            st.set_banner(BannerTone::Error, format_error(&err, lang));
        }
    }
    if state.borrow().fullscreen && state.borrow().mode != ViewerMode::Media {
        set_fullscreen(state, false);
    }
}

fn try_open_large_media_stream(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    path: &Path,
    allow_legacy: bool,
    pw_copy: LockedBytes,
    display_name: String,
) -> bool {
    let mut ra_res =
        SecureRandomAccessReader::open_with_legacy(path, pw_copy.as_bytes(), allow_legacy, None);
    if matches!(ra_res, Err(CryptoError::LegacyFormatOptInRequired { .. }))
        && !allow_legacy
        && confirm_legacy_tfs1_viewer_open(state, path)
    {
        ra_res = SecureRandomAccessReader::open_with_legacy(path, pw_copy.as_bytes(), true, None);
    }
    drop(pw_copy);
    if let Ok(mut reader) = ra_res {
        let mut head = Zeroizing::new([0u8; 64]);
        let n = std::io::Read::read(&mut reader, &mut head[..]).unwrap_or(0);
        let _ = std::io::Seek::seek(&mut reader, std::io::SeekFrom::Start(0));
        let detected = detect_content_kind_full(path, head.get(..n).unwrap_or(&[]));
        drop(head);
        if matches!(detected, ContentKind::Video | ContentKind::Audio) {
            open_streaming_media_file(state, hwnd, reader, display_name, detected);
            if state.borrow().fullscreen && state.borrow().mode != ViewerMode::Media {
                set_fullscreen(state, false);
            }
            return true;
        }
        reader.wipe();
    }
    false
}

fn open_zip_entry(state: &Rc<RefCell<ViewerState>>, explicit_index: Option<usize>) {
    let (hwnd, extract_res) = {
        let mut st = state.borrow_mut();
        if !st.zip_browser.is_loaded() {
            return;
        }
        st.touch_activity();
        st.wipe_active_content(true);
        let lang = st.lang();
        let res = match explicit_index {
            Some(idx) => st.zip_browser.extract_entry_at_for_lang(idx, lang),
            None => st.zip_browser.extract_selected_for_lang(lang),
        };
        (st.hwnd, res)
    };
    stop_gif_timer(hwnd);
    stop_media_timer(hwnd);
    scrub_window_surface_black(hwnd);

    match extract_res {
        Ok((entry_name, mut locked_entry)) => {
            let entry_kind =
                detect_content_kind_full(Path::new(entry_name.as_str()), locked_entry.as_bytes());
            let load_res = load_decrypted_payload(
                state,
                &entry_name,
                entry_kind,
                locked_entry.as_bytes(),
                true,
            );
            locked_entry.zeroize_in_place();
            drop(locked_entry);

            // Keep Win32 window title strictly static (`VIEWER_TITLE_STATIC`) — NEVER pass outer
            // archive labels or decrypted inner ZIP entry names to SetWindowTextW (`KB-06-R3-02` / `CRT5-02`).
            let mut st = state.borrow_mut();
            let lang = st.lang();
            match load_res {
                Ok(()) => {
                    st.content_kind = Some(entry_kind);
                    if !st.sec.capture_protected {
                        st.set_banner_str(BannerTone::Error, viewer_ui::wda_failed_banner(lang));
                    } else if any_live_security_degraded() {
                        st.set_banner_str(BannerTone::Warning, viewer_ui::zip_view_short(lang));
                    } else {
                        let (p1, p2, p3) = viewer_ui::zip_view_parts(lang);
                        let kind_lbl = entry_kind.label_for_lang(lang);
                        let mut banner = Zeroizing::new(String::with_capacity(
                            p1.len() + entry_name.len() + p2.len() + kind_lbl.len() + p3.len(),
                        ));
                        banner.push_str(p1);
                        banner.push_str(&entry_name);
                        banner.push_str(p2);
                        banner.push_str(kind_lbl);
                        banner.push_str(p3);
                        st.set_banner_zeroizing(BannerTone::Accent, banner);
                    }
                }
                Err(err_msg) => {
                    st.wipe_active_content(true);
                    st.zip_browser.clear_active_entry();
                    st.mode = ViewerMode::ZipBrowser;
                    st.content_kind = Some(ContentKind::ZipArchive);
                    st.set_banner(BannerTone::Error, err_msg);
                }
            }
        }
        Err(err_msg) => {
            let mut st = state.borrow_mut();
            st.zip_browser.clear_active_entry();
            st.mode = ViewerMode::ZipBrowser;
            st.content_kind = Some(ContentKind::ZipArchive);
            st.set_banner(BannerTone::Error, err_msg);
        }
    }
    sync_viewer_layout(state);
}

fn return_to_zip_archive(state: &Rc<RefCell<ViewerState>>) {
    let hwnd = {
        let mut st = state.borrow_mut();
        if !st.zip_browser.is_loaded() {
            return;
        }
        st.touch_activity();
        st.wipe_active_content(true);
        st.zip_browser.clear_active_entry();
        st.mode = ViewerMode::ZipBrowser;
        st.content_kind = Some(ContentKind::ZipArchive);
        let lang = st.lang();
        st.set_banner_str(BannerTone::Neutral, viewer_ui::zip_returned_banner(lang));
        st.hwnd
    };
    stop_gif_timer(hwnd);
    stop_media_timer(hwnd);
    scrub_window_surface_black(hwnd);
    if state.borrow().fullscreen {
        set_fullscreen(state, false);
    } else {
        sync_viewer_layout(state);
    }
}

fn context_button_specs(st: &ViewerState) -> [ViewerCtxBtn; 4] {
    let lang = st.lang();
    match st.mode {
        ViewerMode::Image => [
            ViewerCtxBtn::shown(viewer_ui::ctx_fit_100(lang), true, false),
            ViewerCtxBtn::shown(viewer_ui::ctx_rotate_90(lang), true, false),
            ViewerCtxBtn::shown(viewer_ui::ctx_zoom_in(lang), true, false),
            ViewerCtxBtn::shown(viewer_ui::ctx_zoom_out(lang), true, false),
        ],
        ViewerMode::Pdf => {
            let cur = st
                .pdf_session
                .as_ref()
                .map_or(0, WinRtPdfSession::current_page);
            let cnt = st
                .pdf_session
                .as_ref()
                .map_or(0, WinRtPdfSession::page_count);
            [
                ViewerCtxBtn::shown(viewer_ui::ctx_prev_page(lang), cur > 0, false),
                ViewerCtxBtn::shown(viewer_ui::ctx_next_page(lang), cur + 1 < cnt, false),
                ViewerCtxBtn::shown(viewer_ui::ctx_zoom_in(lang), cnt > 0, false),
                ViewerCtxBtn::shown(viewer_ui::ctx_zoom_out(lang), cnt > 0, false),
            ]
        }
        ViewerMode::OfficeXlsx => {
            let multi = st.xlsx_viewer.sheet_count() > 1;
            [
                ViewerCtxBtn::shown(viewer_ui::ctx_prev_sheet(lang), multi, false),
                ViewerCtxBtn::shown(viewer_ui::ctx_next_sheet(lang), multi, false),
                ViewerCtxBtn::shown(
                    viewer_ui::ctx_copy_cell(lang),
                    st.xlsx_viewer.sheet_count() > 0,
                    false,
                ),
                ViewerCtxBtn::hidden(),
            ]
        }
        ViewerMode::OfficePptx => {
            let cur = st.pptx_viewer.current_slide_index();
            let cnt = st.pptx_viewer.slide_count();
            [
                ViewerCtxBtn::shown(viewer_ui::ctx_prev_slide(lang), cur > 0, false),
                ViewerCtxBtn::shown(viewer_ui::ctx_next_slide(lang), cur + 1 < cnt, false),
                ViewerCtxBtn::hidden(),
                ViewerCtxBtn::hidden(),
            ]
        }
        ViewerMode::OfficeDocx => {
            let imgs = st.docx_viewer.image_count();
            let btn = match imgs.cmp(&1) {
                Ordering::Greater => {
                    ViewerCtxBtn::shown(viewer_ui::ctx_next_img(lang), true, false)
                }
                Ordering::Equal => ViewerCtxBtn::shown(viewer_ui::ctx_img_one(lang), false, false),
                Ordering::Less => ViewerCtxBtn::shown(viewer_ui::ctx_no_imgs(lang), false, false),
            };
            [
                btn,
                ViewerCtxBtn::hidden(),
                ViewerCtxBtn::hidden(),
                ViewerCtxBtn::hidden(),
            ]
        }
        ViewerMode::ZipBrowser => [
            ViewerCtxBtn::shown(
                viewer_ui::ctx_open_file(lang),
                !st.zip_browser.entries().is_empty(),
                true,
            ),
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
        ],
        ViewerMode::Media => media_context_button_specs(st),
        ViewerMode::Text => [
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
        ],
    }
}

fn media_context_button_specs(st: &ViewerState) -> [ViewerCtxBtn; 4] {
    let lang = st.lang();
    let snap = st
        .media_session
        .as_ref()
        .map_or_default(MediaPlayerSession::snapshot);
    [
        ViewerCtxBtn::shown(
            viewer_ui::ctx_media_play(snap.playing, lang),
            snap.loaded,
            true,
        ),
        ViewerCtxBtn::shown(
            viewer_ui::ctx_media_mute(snap.muted, lang),
            snap.loaded,
            false,
        ),
        ViewerCtxBtn::shown(
            viewer_ui::ctx_media_speed(snap.speed, lang),
            snap.loaded,
            false,
        ),
        ViewerCtxBtn::shown(
            viewer_ui::ctx_media_fullscreen(st.fullscreen, lang),
            snap.loaded,
            false,
        ),
    ]
}

fn format_context_meta(st: &ViewerState) -> String {
    let lang = st.lang();
    match st.mode {
        ViewerMode::Image => {
            let (w, h) = st.image_viewer.effective_dimensions();
            let zoom = st.image_viewer.zoom_mode().label_for_lang(lang);
            viewer_ui::format_meta_image(w, h, &zoom, lang)
        }
        ViewerMode::Pdf => {
            let cur = st
                .pdf_session
                .as_ref()
                .map_or(0, WinRtPdfSession::current_page);
            let cnt = st
                .pdf_session
                .as_ref()
                .map_or(0, WinRtPdfSession::page_count);
            let zoom = st
                .pdf_session
                .as_ref()
                .map_or(100, WinRtPdfSession::zoom_pct);
            viewer_ui::format_meta_pdf(cur + 1, cnt, zoom, lang)
        }
        ViewerMode::OfficeXlsx => viewer_ui::format_meta_xlsx(
            st.xlsx_viewer.active_sheet_index() + 1,
            st.xlsx_viewer.sheet_count().max(1),
            lang,
        ),
        ViewerMode::OfficePptx => viewer_ui::format_meta_pptx(
            st.pptx_viewer.current_slide_index() + 1,
            st.pptx_viewer.slide_count().max(1),
            lang,
        ),
        ViewerMode::OfficeDocx => viewer_ui::format_meta_docx(st.docx_viewer.image_count(), lang),
        ViewerMode::Media => String::from(viewer_ui::meta_media(lang)),
        ViewerMode::ZipBrowser => String::from(viewer_ui::meta_zip(lang)),
        ViewerMode::Text => String::new(),
    }
}

fn split_text_and_embedded_rects(st: &ViewerState) -> (RECT, Option<RECT>) {
    let has_embed = (st.mode == ViewerMode::OfficeDocx
        && st.docx_viewer.embedded_image.has_image())
        || (st.mode == ViewerMode::OfficePptx && st.pptx_viewer.embedded_image.has_image());
    if !has_embed {
        return (st.rects.canvas, None);
    }
    let cw = rect_w(st.rects.canvas);
    let ch = rect_h(st.rects.canvas);
    if cw < 320 || ch <= 0 {
        return (st.rects.canvas, None);
    }
    let gap = scale_px(4, st.theme.dpi);
    let left_w = ((cw - gap) * 62) / 100;
    let text_rc = rect_xywh(st.rects.canvas.left, st.rects.canvas.top, left_w, ch);
    let img_x = text_rc.right + gap;
    let img_w = (st.rects.canvas.right - img_x).max(1);
    let img_rc = rect_xywh(img_x, st.rects.canvas.top, img_w, ch);
    (text_rc, Some(img_rc))
}

fn expected_viewer_banner_h(input: ViewerLayoutInput, dpi: u32) -> i32 {
    if input.get(ViewerLayoutInput::FULLSCREEN) || !input.get(ViewerLayoutInput::BANNER_VISIBLE) {
        0
    } else if input.get(ViewerLayoutInput::BANNER_THREE_LINE) {
        scale_px(72, dpi)
    } else if input.get(ViewerLayoutInput::BANNER_TWO_LINE) {
        scale_px(52, dpi)
    } else {
        scale_px(32, dpi)
    }
}

fn resync_viewer_dynamic_rects(st: &mut ViewerState, cw: i32, ch: i32) -> bool {
    if cw <= 0 || ch <= 0 {
        return false;
    }
    let input = st.layout_input(cw);
    let expected_banner_h = expected_viewer_banner_h(input, st.theme.dpi);
    let search_vis =
        !input.get(ViewerLayoutInput::FULLSCREEN) && input.get(ViewerLayoutInput::SEARCH_OPEN);
    let search_was_vis = rect_h(st.rects.search_bar) > 0;
    let ctx_vis = !input.get(ViewerLayoutInput::FULLSCREEN)
        && input.get(ViewerLayoutInput::CONTEXT_BAR_VISIBLE);
    let ctx_was_vis = rect_h(st.rects.context_bar) > 0;
    if expected_banner_h == rect_h(st.rects.banner_bar)
        && search_vis == search_was_vis
        && ctx_vis == ctx_was_vis
        && rect_w(st.rects.client) == cw
        && rect_h(st.rects.client) == ch
    {
        return false;
    }
    let ctx_btns = context_button_specs(st);
    st.rects = compute_fluent_viewer_rects(cw, ch, st.theme.dpi, input, &ctx_btns);
    if st.mode == ViewerMode::ZipBrowser {
        let vis_rows = ZipBrowserState::visible_rows_for_viewport(st.rects.canvas, st.theme.dpi);
        st.zip_browser.scroll_by(0, vis_rows);
    } else if st.mode == ViewerMode::OfficeXlsx {
        let (vis_rows, vis_cols) =
            XlsxViewerState::visible_grid_dims(st.rects.canvas, st.theme.dpi);
        st.xlsx_viewer.ensure_selected_visible(vis_rows, vis_cols);
    }
    true
}

fn invalidate_viewer_hwnd(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: Invalidates single-surface DIB viewer window with zero borrows held.
        unsafe {
            let _ = InvalidateRect(hwnd, ptr::null(), 0);
        }
    }
}

fn sync_viewer_layout(state: &Rc<RefCell<ViewerState>>) {
    let hwnd = state.borrow().hwnd;
    if hwnd.is_null() {
        return;
    }
    let mut rc = empty_rect();
    // SAFETY: Queries client area of live `hwnd`.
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
        let ctx_btns = context_button_specs(&st);
        st.rects = compute_fluent_viewer_rects(cw, ch, st.theme.dpi, input, &ctx_btns);

        // Re-clamp mode scroll offsets to the new viewport dimensions (`EXT-P2-08`).
        if st.mode == ViewerMode::ZipBrowser {
            let vis_rows =
                ZipBrowserState::visible_rows_for_viewport(st.rects.canvas, st.theme.dpi);
            st.zip_browser.scroll_by(0, vis_rows);
        } else if st.mode == ViewerMode::OfficeXlsx {
            let (vis_rows, vis_cols) =
                XlsxViewerState::visible_grid_dims(st.rects.canvas, st.theme.dpi);
            st.xlsx_viewer.ensure_selected_visible(vis_rows, vis_cols);
        }

        let (text_rc, _) = split_text_and_embedded_rects(&st);
        // SAFETY: Measures font metrics on client DC and immediately releases DC.
        let metrics = unsafe {
            let hdc = GetDC(hwnd);
            if hdc.is_null() {
                CanvasMetrics {
                    char_width: 8,
                    line_height: 18,
                    gutter_width: 48,
                    text_pad_x: 10,
                    visible_rows: 20,
                    visible_cols: 80,
                }
            } else {
                let measured = measure_canvas_metrics(
                    hdc,
                    st.mono_font,
                    text_rc,
                    st.doc.line_count(),
                    st.doc.show_line_numbers(),
                    st.theme.dpi,
                );
                let _ = ReleaseDC(hwnd, hdc);
                measured
            }
        };
        st.visual_lines = st.doc.build_visual_lines(metrics.visible_cols);
        st.last_metrics = Some(metrics);
    }
    invalidate_viewer_hwnd(hwnd);
}

fn set_fullscreen(state: &Rc<RefCell<ViewerState>>, enable: bool) {
    let (hwnd, already, saved_opt) = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        (st.hwnd, st.fullscreen, st.saved_window_placement)
    };
    if hwnd.is_null() || already == enable {
        return;
    }

    if enable {
        // SAFETY: Queries current window style, outer rect, and nearest monitor rect.
        let (orig_style, orig_rect, target_rect) = unsafe {
            let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
            let mut wr = empty_rect();
            let _ = GetWindowRect(hwnd, ptr::from_mut(&mut wr));
            let mut mi = MONITORINFO {
                cbSize: u32::try_from(core::mem::size_of::<MONITORINFO>()).unwrap_or(40),
                rcMonitor: empty_rect(),
                rcWork: empty_rect(),
                dwFlags: 0,
            };
            let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            let target = if !mon.is_null() && GetMonitorInfoW(mon, ptr::from_mut(&mut mi)) != 0 {
                mi.rcMonitor
            } else {
                wr
            };
            (style, wr, target)
        };
        {
            let mut st = state.borrow_mut();
            st.saved_window_placement = Some((orig_style, orig_rect));
            st.fullscreen = true;
        }
        let overlapped = isize::try_from(WS_OVERLAPPEDWINDOW).unwrap_or_default();
        let popup = isize::try_from(WS_POPUP).unwrap_or_default();
        let fs_style = (orig_style & !overlapped) | popup;
        // SAFETY: Switches window to borderless fullscreen matching monitor bounds.
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, fs_style);
            let _ = SetWindowPos(
                hwnd,
                ptr::null_mut(),
                target_rect.left,
                target_rect.top,
                rect_w(target_rect),
                rect_h(target_rect),
                SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    } else {
        let default_style = isize::try_from(VIEWER_WINDOW_STYLE).unwrap_or_default();
        let restore = saved_opt.unwrap_or((default_style, empty_rect()));
        {
            let mut st = state.borrow_mut();
            st.fullscreen = false;
            st.saved_window_placement = None;
        }
        // SAFETY: Restores previous overlapped style & window placement.
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, restore.0);
            if rect_w(restore.1) > 0 && rect_h(restore.1) > 0 {
                let _ = SetWindowPos(
                    hwnd,
                    ptr::null_mut(),
                    restore.1.left,
                    restore.1.top,
                    rect_w(restore.1),
                    rect_h(restore.1),
                    SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            } else {
                let _ = SetWindowPos(
                    hwnd,
                    ptr::null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
        }
    }

    // Re-apply and re-verify WDA_EXCLUDEFROMCAPTURE after every style/fullscreen transition!
    let capture_ok = enable_viewer_capture_protection(hwnd);
    apply_fullscreen_wda_result(state, hwnd, enable, capture_ok);
}

fn restore_window_from_fullscreen(hwnd: HWND, restore: (isize, RECT)) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: Restores previous overlapped style & window placement on live `hwnd`.
    unsafe {
        let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, restore.0);
        if rect_w(restore.1) > 0 && rect_h(restore.1) > 0 {
            let _ = SetWindowPos(
                hwnd,
                ptr::null_mut(),
                restore.1.left,
                restore.1.top,
                rect_w(restore.1),
                rect_h(restore.1),
                SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        } else {
            let _ = SetWindowPos(
                hwnd,
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
}

fn apply_fullscreen_wda_result(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    entering_fullscreen: bool,
    capture_ok: bool,
) {
    apply_fullscreen_wda_result_with_reapply(
        state,
        hwnd,
        entering_fullscreen,
        capture_ok,
        enable_viewer_capture_protection,
    );
}

fn apply_fullscreen_wda_result_with_reapply<F>(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    entering_fullscreen: bool,
    capture_ok: bool,
    reapply_wda: F,
) where
    F: FnOnce(HWND) -> bool,
{
    let revert_placement = {
        let mut st = state.borrow_mut();
        st.sec.capture_protected = capture_ok;
        if let Some(ref mut pg) = st.password_gen {
            pg.set_wda_active(capture_ok);
        }
        if !capture_ok && entering_fullscreen && st.fullscreen {
            // CRT8-L03: Fail closed when Windows rejects WDA_EXCLUDEFROMCAPTURE in fullscreen:
            // revert immediately to overlapped windowed mode so the Error banner (`>= 52 px`) is
            // visible right away instead of hidden behind a 0 px fullscreen chrome.
            let default_style = isize::try_from(VIEWER_WINDOW_STYLE).unwrap_or_default();
            let restore = st
                .saved_window_placement
                .take()
                .unwrap_or((default_style, empty_rect()));
            st.fullscreen = false;
            let lang = st.lang();
            st.set_banner_str(
                BannerTone::Error,
                viewer_ui::wda_failed_fullscreen_revert(lang),
            );
            Some(restore)
        } else {
            if !capture_ok {
                let lang = st.lang();
                st.set_banner_str(BannerTone::Error, viewer_ui::wda_failed_display_mode(lang));
            }
            None
        }
    };
    if let Some(restore) = revert_placement {
        restore_window_from_fullscreen(hwnd, restore);
        // CRT9-L06: Re-apply WDA_EXCLUDEFROMCAPTURE after restoring overlapped windowed style,
        // update `capture_protected` and `password_gen`, and allow the fullscreen-revert Error
        // banner to display visibly whenever windowed WDA recovers.
        let restored_capture_ok = reapply_wda(hwnd);
        let mut st = state.borrow_mut();
        st.sec.capture_protected = restored_capture_ok;
        if let Some(ref mut pg) = st.password_gen {
            pg.set_wda_active(restored_capture_ok);
        }
    }
    sync_viewer_layout(state);
    if hwnd.is_null() {
        let mut st = state.borrow_mut();
        let cw = rect_w(st.rects.client);
        let ch = rect_h(st.rects.client);
        let _ = resync_viewer_dynamic_rects(&mut st, cw, ch);
    }
}

fn toggle_fullscreen(state: &Rc<RefCell<ViewerState>>) {
    let currently_fs = state.borrow().fullscreen;
    set_fullscreen(state, !currently_fs);
}

fn invalidate_viewer(state: &Rc<RefCell<ViewerState>>) {
    let (hwnd, layout_changed) = {
        let mut st = state.borrow_mut();
        let cw = rect_w(st.rects.client);
        let ch = rect_h(st.rects.client);
        let changed = resync_viewer_dynamic_rects(&mut st, cw, ch);
        (st.hwnd, changed)
    };
    if layout_changed && !hwnd.is_null() {
        sync_viewer_layout(state);
        return;
    }
    invalidate_viewer_hwnd(hwnd);
}

fn ask_confirm(state: &Rc<RefCell<ViewerState>>, title: &str, msg: &str) -> bool {
    let Some(_modal_guard) = ViewerModalGuard::enter(state) else {
        return false;
    };
    let (hwnd, custom) = {
        let st = state.borrow();
        (st.hwnd, st.confirm_prompt.clone())
    };
    custom.map_or_else(|| confirm_yes_no(hwnd, title, msg), |cb| cb(title, msg))
}

fn save_virtual_gallery_document(
    state: &Rc<RefCell<ViewerState>>,
    saver: &SharedVirtualSaver,
    sibling_idx: usize,
) {
    let (locked_bytes, actual_encoding) = {
        let st = state.borrow();
        st.doc.export_for_save()
    };
    let save_res = saver(sibling_idx, locked_bytes.as_bytes());
    drop(locked_bytes);
    let on_saved = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        match save_res {
            Ok(msg) => {
                st.doc.mark_saved(actual_encoding);
                st.doc_origin = DocumentOrigin::Existing;
                st.set_banner(BannerTone::Success, msg);
                st.on_saved.clone()
            }
            Err(err_msg) => {
                st.set_banner(BannerTone::Error, err_msg);
                None
            }
        }
    };
    if let Some(cb) = on_saved {
        cb();
    }
    sync_viewer_layout(state);
}

fn save_document_atomic(state: &Rc<RefCell<ViewerState>>) {
    let (can_save, is_tfs1, path, display_name, virtual_saver, sibling_idx) = {
        let st = state.borrow();
        let can_save =
            st.can_edit_current_document() && (st.doc.is_dirty() || st.doc_origin.is_new_in_ram());
        (
            can_save,
            st.format == Some(FileFormat::Tfs1),
            st.current_path.clone(),
            st.display_name.clone(),
            st.virtual_gallery.as_ref().and_then(|vg| vg.saver.clone()),
            st.sibling_idx,
        )
    };
    if !can_save {
        return;
    }

    if let Some(saver) = virtual_saver {
        save_virtual_gallery_document(state, &saver, sibling_idx);
        return;
    }

    if is_tfs1 {
        let lang = state.borrow().lang();
        let upgrade_ok = ask_confirm(
            state,
            viewer_ui::tfs1_upgrade_title(lang),
            &viewer_ui::format_tfs1_upgrade_body(display_name.as_str(), lang),
        );
        if state.borrow().privacy.closed {
            return;
        }
        if !upgrade_ok {
            let mut st = state.borrow_mut();
            let cur_lang = st.lang();
            st.sticky_banner = ViewerStickyBanner::Tfs1SaveCancelled;
            st.set_banner_str(
                BannerTone::Warning,
                viewer_ui::tfs1_save_cancelled(cur_lang),
            );
            drop(st);
            invalidate_viewer(state);
            return;
        }
    }

    let (locked_bytes, actual_encoding, pw_copy) = {
        let st = state.borrow();
        let (bytes, enc) = st.doc.export_for_save();
        (bytes, enc, LockedBytes::from_slice(st.password.as_bytes()))
    };

    let save_res = encrypt_bytes_to_tfs2_atomic(
        locked_bytes.as_bytes(),
        &path,
        pw_copy.as_bytes(),
        true,
        None,
    );
    drop(locked_bytes);
    drop(pw_copy);

    let on_saved = {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.touch_activity();
        match save_res {
            Ok(_) => {
                st.doc.mark_saved(actual_encoding);
                st.doc_origin = DocumentOrigin::Existing;
                if st.sticky_banner == ViewerStickyBanner::Tfs1SaveCancelled {
                    st.sticky_banner = ViewerStickyBanner::None;
                }
                st.format = Some(FileFormat::Tfs2);
                st.container_kind = Some(ContainerKind::Tfs2);
                st.authenticated = true;
                st.set_banner(
                    BannerTone::Success,
                    viewer_ui::format_saved_tfs2(actual_encoding.label(), lang),
                );
                st.on_saved.clone()
            }
            Err(err) => {
                let err_s = format_error(&err, lang);
                st.set_banner(
                    BannerTone::Error,
                    viewer_ui::format_save_failed(&err_s, lang),
                );
                None
            }
        }
    };
    if let Some(cb) = on_saved {
        cb();
    }
    sync_viewer_layout(state);
}

fn copy_selection_or_line(state: &Rc<RefCell<ViewerState>>) {
    let (hwnd, text_z, clear_secs, is_xlsx) = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        let is_xlsx = st.mode == ViewerMode::OfficeXlsx;
        let txt = if is_xlsx {
            st.xlsx_viewer.selected_cell_text()
        } else {
            st.doc
                .selected_text()
                .unwrap_or_else(|| st.doc.current_line_text())
        };
        (st.hwnd, txt, st.clipboard_clear_secs, is_xlsx)
    };
    if text_z.is_empty() {
        {
            let mut st = state.borrow_mut();
            let lang = st.lang();
            st.set_banner_str(
                BannerTone::Neutral,
                if is_xlsx {
                    viewer_ui::copy_empty_cell(lang)
                } else {
                    viewer_ui::copy_empty_line(lang)
                },
            );
        }
        invalidate_viewer(state);
        return;
    }

    let copy_res = copy_protected_utf8(hwnd, &text_z, Duration::from_secs(clear_secs));
    drop(text_z);

    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        match copy_res {
            Ok(receipt) => {
                st.clipboard_receipt = Some(receipt);
                if matches!(
                    st.sticky_banner,
                    ViewerStickyBanner::ClipBusyManual | ViewerStickyBanner::ClipRetryBusy
                ) {
                    st.sticky_banner = ViewerStickyBanner::None;
                }
                st.set_banner(
                    BannerTone::Accent,
                    viewer_ui::format_copied_protected(clear_secs, lang),
                );
            }
            Err(msg) => {
                st.set_banner_str(BannerTone::Error, msg);
            }
        }
    }
    sync_viewer_layout(state);
}

fn switch_sibling(state: &Rc<RefCell<ViewerState>>, delta: isize) {
    let (has_dirty, count, cur_idx, lang) = {
        let st = state.borrow();
        (
            st.doc.is_dirty(),
            st.total_siblings(),
            st.sibling_idx,
            st.lang(),
        )
    };
    if count <= 1 {
        return;
    }
    if has_dirty {
        let discard = ask_confirm(
            state,
            viewer_ui::unsaved_title(lang),
            viewer_ui::unsaved_switch_body(lang),
        );
        if !discard || state.borrow().privacy.closed {
            return;
        }
    }

    let next_idx = if delta < 0 {
        if cur_idx == 0 {
            count - 1
        } else {
            cur_idx - 1
        }
    } else {
        (cur_idx + 1) % count
    };

    {
        let mut st = state.borrow_mut();
        if st.virtual_gallery.is_some() {
            st.sibling_idx = next_idx;
        } else if let Some(next_path) = st.siblings.get(next_idx).cloned() {
            st.sibling_idx = next_idx;
            st.current_path = next_path;
        }
    }
    load_current_file(state);
    sync_viewer_layout(state);
}

fn toggle_edit_mode(state: &Rc<RefCell<ViewerState>>) {
    {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        if st.can_edit_current_document() {
            let next = !st.doc.is_edit_mode();
            st.doc.set_edit_mode(next);
            if next {
                st.set_banner_str(BannerTone::Accent, viewer_ui::banner_edit_enabled(lang));
            } else {
                st.set_banner_str(BannerTone::Neutral, viewer_ui::banner_read_only(lang));
            }
        }
    }
    sync_viewer_layout(state);
}

fn open_password_generator_overlay(state: &Rc<RefCell<ViewerState>>) {
    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ViewerHover::None;
        let can_insert = st.can_edit_current_document() && st.doc.is_edit_mode();
        let wda_active = st.sec.capture_protected;
        if let Some(mut prev) = st.password_gen.take() {
            prev.wipe();
        }
        st.password_gen = Some(PasswordGenOverlay::new_with_capture_status(
            can_insert, wda_active,
        ));
    }
    invalidate_viewer(state);
}

fn toggle_password_generator(state: &Rc<RefCell<ViewerState>>) {
    let was_open = state.borrow().password_gen.is_some();
    if was_open {
        let hwnd = {
            let mut st = state.borrow_mut();
            st.fluent_ui.close_popups();
            st.fluent_ui.hover = ViewerHover::None;
            if let Some(mut pg) = st.password_gen.take() {
                pg.wipe();
            }
            st.touch_activity();
            st.hwnd
        };
        scrub_gdi_text_scratch(hwnd);
        scrub_ui_thread_stack();
        invalidate_viewer(state);
    } else {
        open_password_generator_overlay(state);
    }
}

fn apply_password_gen_command(state: &Rc<RefCell<ViewerState>>, cmd: PasswordGenCommand) {
    match cmd {
        PasswordGenCommand::None => {}
        PasswordGenCommand::Redraw => invalidate_viewer(state),
        PasswordGenCommand::Close => {
            let hwnd = {
                let mut st = state.borrow_mut();
                if let Some(mut pg) = st.password_gen.take() {
                    pg.wipe();
                }
                st.touch_activity();
                st.hwnd
            };
            scrub_gdi_text_scratch(hwnd);
            scrub_ui_thread_stack();
            invalidate_viewer(state);
        }
        PasswordGenCommand::Insert => {
            let (inserted, hwnd) = {
                let mut st = state.borrow_mut();
                st.touch_activity();
                let pw = st
                    .password_gen
                    .as_ref()
                    .and_then(PasswordGenOverlay::current_password_locked);
                let ok = if let Some(pw) = pw {
                    if st.can_edit_current_document() && st.doc.is_edit_mode() {
                        core::str::from_utf8(pw.as_bytes()).is_ok_and(|s| st.doc.insert_str(s))
                    } else {
                        false
                    }
                } else {
                    false
                };
                if ok {
                    if let Some(mut pg) = st.password_gen.take() {
                        pg.wipe();
                    }
                    let lang = st.lang();
                    st.set_banner_str(BannerTone::Success, viewer_ui::pwgen_inserted(lang));
                }
                (ok, st.hwnd)
            };
            scrub_gdi_text_scratch(hwnd);
            scrub_ui_thread_stack();
            if inserted {
                sync_viewer_layout(state);
            } else {
                invalidate_viewer(state);
            }
        }
        PasswordGenCommand::CopyProtected => {
            let (hwnd, clear_secs, lang, pw_opt) = {
                let mut st = state.borrow_mut();
                st.touch_activity();
                (
                    st.hwnd,
                    st.clipboard_clear_secs,
                    st.lang(),
                    st.password_gen
                        .as_ref()
                        .and_then(PasswordGenOverlay::current_password_locked),
                )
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
                match copy_res {
                    Ok(receipt) => {
                        st.clipboard_receipt = Some(receipt);
                        if matches!(
                            st.sticky_banner,
                            ViewerStickyBanner::ClipBusyManual | ViewerStickyBanner::ClipRetryBusy
                        ) {
                            st.sticky_banner = ViewerStickyBanner::None;
                        }
                        if let Some(mut pg) = st.password_gen.take() {
                            pg.wipe();
                        }
                        st.set_banner(
                            BannerTone::Accent,
                            viewer_ui::format_pwgen_copied(clear_secs, lang),
                        );
                    }
                    Err(msg) => st.set_banner_str(BannerTone::Error, msg),
                }
            }
            scrub_gdi_text_scratch(hwnd);
            scrub_ui_thread_stack();
            sync_viewer_layout(state);
        }
    }
}

fn toggle_find_bar(state: &Rc<RefCell<ViewerState>>) {
    {
        let mut st = state.borrow_mut();
        let searchable = matches!(
            st.mode,
            ViewerMode::Text
                | ViewerMode::OfficeDocx
                | ViewerMode::OfficeXlsx
                | ViewerMode::OfficePptx
        );
        if !searchable {
            return;
        }
        if st.search_open {
            st.search_open = false;
            st.search_input.zeroize();
            st.search_input.clear();
            st.doc.clear_search();
            st.xlsx_viewer.set_search_query("");
        } else {
            st.search_open = true;
        }
    }
    sync_viewer_layout(state);
}

#[derive(Clone, Copy)]
enum PdfAction {
    PrevPage,
    NextPage,
    FirstPage,
    LastPage,
    ZoomIn,
    ZoomOut,
    ZoomReset,
}

fn run_pdf_action(state: &Rc<RefCell<ViewerState>>, action: PdfAction) {
    let err_opt = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        let Some(ref mut pdf) = st.pdf_session else {
            return;
        };
        let res = match action {
            PdfAction::PrevPage => pdf.prev_page().map(|_| ()),
            PdfAction::NextPage => pdf.next_page().map(|_| ()),
            PdfAction::FirstPage => pdf.go_to_page(0),
            PdfAction::LastPage => pdf.go_to_page(pdf.page_count().saturating_sub(1)),
            PdfAction::ZoomIn => pdf.zoom_in(),
            PdfAction::ZoomOut => pdf.zoom_out(),
            PdfAction::ZoomReset => pdf.zoom_reset(),
        };
        res.err()
    };
    if let Some(msg) = err_opt {
        let mut st = state.borrow_mut();
        st.set_banner(BannerTone::Error, msg);
    }
    sync_viewer_layout(state);
}

fn step_pptx_slide(state: &Rc<RefCell<ViewerState>>, forward: bool) {
    let changed = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        let moved = if forward {
            st.pptx_viewer.next_slide()
        } else {
            st.pptx_viewer.prev_slide()
        };
        if moved {
            let lang = st.lang();
            let txt = st.pptx_viewer.current_slide_text_for_lang(lang);
            st.doc.load_decrypted_bytes(txt.as_bytes());
        }
        moved
    };
    if changed {
        sync_viewer_layout(state);
    }
}

fn handle_context_button(state: &Rc<RefCell<ViewerState>>, cmd_id: u16) {
    let mode = state.borrow().mode;
    match (mode, cmd_id) {
        (ViewerMode::Image, viewer_cmd::BTN_CTX_1) => {
            state.borrow_mut().image_viewer.toggle_fit_or_actual();
            invalidate_viewer(state);
        }
        (ViewerMode::Image, viewer_cmd::BTN_CTX_2) => {
            state.borrow_mut().image_viewer.rotate_cw();
            invalidate_viewer(state);
        }
        (ViewerMode::Image, viewer_cmd::BTN_CTX_3) => {
            state.borrow_mut().image_viewer.zoom_in();
            invalidate_viewer(state);
        }
        (ViewerMode::Image, viewer_cmd::BTN_CTX_4) => {
            state.borrow_mut().image_viewer.zoom_out();
            invalidate_viewer(state);
        }
        (ViewerMode::Pdf, viewer_cmd::BTN_CTX_1) => run_pdf_action(state, PdfAction::PrevPage),
        (ViewerMode::Pdf, viewer_cmd::BTN_CTX_2) => run_pdf_action(state, PdfAction::NextPage),
        (ViewerMode::Pdf, viewer_cmd::BTN_CTX_3) => run_pdf_action(state, PdfAction::ZoomIn),
        (ViewerMode::Pdf, viewer_cmd::BTN_CTX_4) => run_pdf_action(state, PdfAction::ZoomOut),
        (ViewerMode::OfficeXlsx, viewer_cmd::BTN_CTX_1) => {
            state.borrow_mut().xlsx_viewer.prev_sheet();
            invalidate_viewer(state);
        }
        (ViewerMode::OfficeXlsx, viewer_cmd::BTN_CTX_2) => {
            state.borrow_mut().xlsx_viewer.next_sheet();
            invalidate_viewer(state);
        }
        (ViewerMode::OfficeXlsx, viewer_cmd::BTN_CTX_3) => copy_selection_or_line(state),
        (ViewerMode::OfficePptx, viewer_cmd::BTN_CTX_1) => step_pptx_slide(state, false),
        (ViewerMode::OfficePptx, viewer_cmd::BTN_CTX_2) => step_pptx_slide(state, true),
        (ViewerMode::OfficeDocx, viewer_cmd::BTN_CTX_1) => {
            state.borrow_mut().docx_viewer.next_image();
            invalidate_viewer(state);
        }
        (ViewerMode::ZipBrowser, viewer_cmd::BTN_CTX_1) => open_zip_entry(state, None),
        (ViewerMode::Media, viewer_cmd::BTN_CTX_1) => {
            if let Some(ref media) = state.borrow().media_session {
                media.toggle_play_pause();
            }
            invalidate_viewer(state);
        }
        (ViewerMode::Media, viewer_cmd::BTN_CTX_2) => {
            if let Some(ref media) = state.borrow().media_session {
                media.toggle_mute();
            }
            invalidate_viewer(state);
        }
        (ViewerMode::Media, viewer_cmd::BTN_CTX_3) => {
            if let Some(ref media) = state.borrow().media_session {
                let _ = media.cycle_speed();
            }
            invalidate_viewer(state);
        }
        (ViewerMode::Media, viewer_cmd::BTN_CTX_4) => toggle_fullscreen(state),
        _ => {}
    }
}

fn handle_viewer_clear_clip_cmd(state: &Rc<RefCell<ViewerState>>) {
    let hwnd = state.borrow().hwnd;
    if clear_clipboard_now(hwnd) {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.clipboard_receipt = None;
        if matches!(
            st.sticky_banner,
            ViewerStickyBanner::ClipBusyManual | ViewerStickyBanner::ClipRetryBusy
        ) {
            st.sticky_banner = ViewerStickyBanner::None;
        }
        st.set_banner_str(BannerTone::Neutral, viewer_ui::clip_cleared_manual(lang));
    } else {
        // Fail closed (`BLK10-EXT-05`, `CRT15-S4-01`): keep `clipboard_receipt` armed and record
        // sticky warning so live locale switches never downgrade it to green Success.
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.sticky_banner = ViewerStickyBanner::ClipBusyManual;
        st.set_banner_str(BannerTone::Warning, viewer_ui::clip_busy_manual(lang));
    }
    sync_viewer_layout(state);
}

fn restore_viewer_focus_if_visible(state: &Rc<RefCell<ViewerState>>) {
    // Return keyboard focus to the live visible canvas window so shortcuts & typing work
    // immediately without grabbing focus when closed, pending-close, modal-blocked, or hidden.
    let (hwnd, focus_allowed) = {
        let st = state.borrow();
        (
            st.hwnd,
            !st.privacy.closed
                && !st.privacy.pending_close_after_modal
                && st.privacy.modal_depth == 0,
        )
    };
    if !hwnd.is_null() && focus_allowed {
        // SAFETY: Returns focus to live, visible top-level viewer window.
        unsafe {
            if IsWindow(hwnd) != 0 && IsWindowVisible(hwnd) != 0 {
                let _ = SetFocus(hwnd);
            }
        }
    }
}

fn handle_viewer_command(state: &Rc<RefCell<ViewerState>>, cmd_id: u16) {
    let modal_panic = {
        let mut st = state.borrow_mut();
        if st.privacy.closed || st.privacy.pending_close_after_modal {
            return;
        }
        // Exempt `BTN_PANIC_CLOSE` from `modal_depth > 0` skip so urgent wipe/close works even
        // while a Viewer modal (`TFS1->TFS2` save or dirty-discard confirm) is open (`EXT-14`).
        if st.privacy.modal_depth > 0 {
            cmd_id == viewer_cmd::BTN_PANIC_CLOSE
        } else {
            // Privacy Curtain blocks ALL commands except immediate Panic Close (`BLK10-EXT-02`).
            if st.privacy.curtain_active && cmd_id != viewer_cmd::BTN_PANIC_CLOSE {
                return;
            }
            // CRT7-L07: Active PasswordGenOverlay is modal; gate ALL non-panic commands
            // (including `toggle_fullscreen`, navigation, and edit) while open.
            if st.password_gen.is_some() && cmd_id != viewer_cmd::BTN_PANIC_CLOSE {
                return;
            }
            st.touch_activity();
            // Close stale Privacy Popover on navigation/modal/search/edit commands (`KB-10-05`),
            // keeping only inline Privacy-popover toggle switches open while user clicks inside it.
            if !matches!(
                cmd_id,
                viewer_cmd::BTN_CURTAIN
                    | viewer_cmd::BTN_TOPMOST
                    | viewer_cmd::BTN_WRAP
                    | viewer_cmd::BTN_TIMEOUT
            ) {
                st.fluent_ui.close_popups();
                st.fluent_ui.hover = ViewerHover::None;
            }
            false
        }
    };
    if modal_panic {
        request_viewer_close(state, true);
        return;
    }
    if state.borrow().privacy.modal_depth > 0 {
        return;
    }

    match cmd_id {
        viewer_cmd::BTN_PREV => switch_sibling(state, -1),
        viewer_cmd::BTN_NEXT => switch_sibling(state, 1),
        viewer_cmd::BTN_EDIT => toggle_edit_mode(state),
        viewer_cmd::BTN_SAVE => save_document_atomic(state),
        viewer_cmd::BTN_COPY => copy_selection_or_line(state),
        viewer_cmd::BTN_CLEAR_CLIP => handle_viewer_clear_clip_cmd(state),
        viewer_cmd::BTN_PASSGEN => toggle_password_generator(state),
        viewer_cmd::BTN_FIND => toggle_find_bar(state),
        viewer_cmd::BTN_WRAP => {
            state.borrow_mut().doc.toggle_word_wrap();
            sync_viewer_layout(state);
        }
        viewer_cmd::BTN_TOPMOST => {
            let (hwnd, next) = {
                let mut st = state.borrow_mut();
                st.sec.topmost = !st.sec.topmost;
                (st.hwnd, st.sec.topmost)
            };
            let _ = set_window_topmost(hwnd, next);
            invalidate_viewer(state);
        }
        viewer_cmd::BTN_CURTAIN => {
            {
                let mut st = state.borrow_mut();
                st.privacy.curtain_on_focus_loss = st.privacy.curtain_on_focus_loss.toggle();
            }
            invalidate_viewer(state);
        }
        viewer_cmd::BTN_TIMEOUT => {
            {
                let mut st = state.borrow_mut();
                st.auto_close = st.auto_close.next();
                st.touch_activity();
            }
            invalidate_viewer(state);
        }
        viewer_cmd::BTN_PANIC_CLOSE => request_viewer_close(state, false),
        viewer_cmd::BTN_BACK_ARCHIVE => return_to_zip_archive(state),
        viewer_cmd::BTN_CTX_1
        | viewer_cmd::BTN_CTX_2
        | viewer_cmd::BTN_CTX_3
        | viewer_cmd::BTN_CTX_4 => handle_context_button(state, cmd_id),
        _ => {}
    }

    restore_viewer_focus_if_visible(state);
}

fn request_viewer_close(state: &Rc<RefCell<ViewerState>>, force: bool) {
    if !force && state.borrow().doc.is_dirty() {
        let lang = state.borrow().lang();
        let discard = ask_confirm(
            state,
            viewer_ui::unsaved_title(lang),
            viewer_ui::unsaved_close_body(lang),
        );
        if !discard || state.borrow().privacy.closed {
            return;
        }
    }
    let hwnd = {
        let mut st = state.borrow_mut();
        st.privacy.close_mode = ViewerCloseMode::Force;
        st.hwnd
    };
    if !hwnd.is_null() {
        // SAFETY: Triggers `WM_CLOSE` which performs full cleanup & zeroization.
        unsafe {
            if IsWindow(hwnd) != 0 {
                let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

fn finalize_viewer_cleanup(state: &Rc<RefCell<ViewerState>>, hwnd: HWND) {
    // SAFETY: Stops timers and unregisters WTS session lock watch.
    unsafe {
        let _ = KillTimer(hwnd, TIMER_TICK_ID);
        let _ = KillTimer(hwnd, TIMER_GIF_ID);
        let _ = KillTimer(hwnd, TIMER_MEDIA_ID);
    }
    unregister_session_lock_watch(hwnd);

    let mut receipt = state.borrow_mut().clipboard_receipt.take();
    let _ = clear_protected_clipboard_if_owned(hwnd, &mut receipt);

    // CRT7-M4: Clear caption and black-out visible pixels BEFORE `wipe_all_secrets()` so
    // Panic Close / `WTS_SESSION_LOCK` blanks the display immediately even if an MF codec
    // worker stalls until its bounded join deadline (`KB-06-R3-02`, `CRT-30`).
    set_viewer_title(hwnd, "");
    scrub_window_surface_black(hwnd);

    {
        let mut st = state.borrow_mut();
        st.privacy.closed = true;
        st.sticky_banner = ViewerStickyBanner::None;
        st.wipe_all_secrets();
    }

    // Scrub GDI font/text scratch and visible display framebuffer again after full wipe (`CRT-30`).
    scrub_gdi_text_scratch(hwnd);
    scrub_window_surface_black(hwnd);
    // Overwrite residual GDI/LPK/UI stack frames left by recent WM_PAINT ExtTextOutW calls.
    scrub_ui_thread_stack();
    let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
}

fn is_key_down(vk: u16) -> bool {
    // SAFETY: Queries synchronous key state on UI thread.
    unsafe { (GetKeyState(i32::from(vk)).cast_unsigned() & 0x8000) != 0 }
}

fn handle_ctrl_zoom(state: &Rc<RefCell<ViewerState>>, dir: i8) {
    let mode = state.borrow().mode;
    match mode {
        ViewerMode::Image => {
            {
                let mut st = state.borrow_mut();
                match dir.cmp(&0) {
                    Ordering::Greater => st.image_viewer.zoom_in(),
                    Ordering::Less => st.image_viewer.zoom_out(),
                    Ordering::Equal => st.image_viewer.set_fit(),
                }
                st.touch_activity();
            }
            invalidate_viewer(state);
        }
        ViewerMode::Pdf => {
            let act = match dir.cmp(&0) {
                Ordering::Greater => PdfAction::ZoomIn,
                Ordering::Less => PdfAction::ZoomOut,
                Ordering::Equal => PdfAction::ZoomReset,
            };
            run_pdf_action(state, act);
        }
        _ => {
            {
                let mut st = state.borrow_mut();
                match dir.cmp(&0) {
                    Ordering::Greater => st.doc.zoom_in(),
                    Ordering::Less => st.doc.zoom_out(),
                    Ordering::Equal => st.doc.zoom_reset(),
                }
                rebuild_mono_font(&mut st);
                st.touch_activity();
            }
            sync_viewer_layout(state);
        }
    }
}

fn handle_ctrl_shortcut(state: &Rc<RefCell<ViewerState>>, vk: u16) -> bool {
    let handled = matches!(
        vk,
        0x46 | 0x47 | 0x53 | 0x43 | 0x41 | 0x5A | 0x59 | 0x6B | 0x6D | 0x30 | 0x60
    ) || vk == VK_OEM_PLUS
        || vk == VK_OEM_MINUS;
    if !handled {
        return false;
    }
    {
        let mut st = state.borrow_mut();
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ViewerHover::None;
    }
    match vk {
        0x46 => handle_viewer_command(state, viewer_cmd::BTN_FIND),
        0x47 => toggle_password_generator(state),
        0x53 => save_document_atomic(state),
        0x43 => copy_selection_or_line(state),
        0x41 => {
            {
                let mut st = state.borrow_mut();
                st.doc.select_all();
                st.touch_activity();
            }
            invalidate_viewer(state);
        }
        0x5A => {
            {
                let mut st = state.borrow_mut();
                let _ = st.doc.undo();
                st.touch_activity();
            }
            sync_viewer_layout(state);
        }
        0x59 => {
            {
                let mut st = state.borrow_mut();
                let _ = st.doc.redo();
                st.touch_activity();
            }
            sync_viewer_layout(state);
        }
        v if v == VK_OEM_PLUS || v == 0x6B => handle_ctrl_zoom(state, 1),
        v if v == VK_OEM_MINUS || v == 0x6D => handle_ctrl_zoom(state, -1),
        0x30 | 0x60 => handle_ctrl_zoom(state, 0),
        _ => return false,
    }
    true
}

fn handle_search_keydown(state: &Rc<RefCell<ViewerState>>, vk: u16, shift: bool) -> bool {
    match vk {
        v if v == VK_RETURN => {
            {
                let mut st = state.borrow_mut();
                if st.mode == ViewerMode::OfficeXlsx {
                    if shift {
                        st.xlsx_viewer.prev_search_match();
                    } else {
                        st.xlsx_viewer.next_search_match();
                    }
                } else {
                    let _ = if shift {
                        st.doc.prev_search_match()
                    } else {
                        st.doc.next_search_match()
                    };
                    let vis_rows = st.last_metrics.map_or(20, |m| m.visible_rows);
                    let vl = st.visual_lines.clone();
                    st.doc.ensure_caret_visible(&vl, vis_rows);
                }
                st.touch_activity();
            }
            invalidate_viewer(state);
            true
        }
        v if v == VK_BACK => {
            {
                let mut st = state.borrow_mut();
                let _ = st.search_input.pop();
                let q = Zeroizing::new(st.search_input.as_str().to_owned());
                if st.mode == ViewerMode::OfficeXlsx {
                    st.xlsx_viewer.set_search_query(&q);
                } else {
                    st.doc.set_search_query(&q);
                }
                st.touch_activity();
            }
            invalidate_viewer(state);
            true
        }
        _ => false,
    }
}

fn handle_media_player_keydown(state: &Rc<RefCell<ViewerState>>, vk: u16) -> bool {
    let mut handled = true;
    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        let Some(ref media) = st.media_session else {
            return false;
        };
        match vk {
            v if v == VK_SPACE => media.toggle_play_pause(),
            v if v == VK_LEFT => media.seek_relative_ms(-5_000),
            v if v == VK_RIGHT => media.seek_relative_ms(5_000),
            v if v == VK_UP => media.adjust_volume(5),
            v if v == VK_DOWN => media.adjust_volume(-5),
            0x4D => media.toggle_mute(),
            0x53 => {
                let _ = media.cycle_speed();
            }
            v if v == VK_HOME => media.seek_ms(0),
            _ => handled = false,
        }
    }
    if handled {
        invalidate_viewer(state);
    }
    handled
}

fn handle_xlsx_keydown(state: &Rc<RefCell<ViewerState>>, vk: u16) -> bool {
    let mut handled = true;
    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        let (vis_rows, vis_cols) =
            XlsxViewerState::visible_grid_dims(st.rects.canvas, st.theme.dpi);
        let page_rows = isize::try_from(vis_rows.max(1)).unwrap_or(10);
        match vk {
            v if v == VK_LEFT => {
                st.xlsx_viewer
                    .move_selection_in_viewport(0, -1, vis_rows, vis_cols);
            }
            v if v == VK_RIGHT => {
                st.xlsx_viewer
                    .move_selection_in_viewport(0, 1, vis_rows, vis_cols);
            }
            v if v == VK_UP => {
                st.xlsx_viewer
                    .move_selection_in_viewport(-1, 0, vis_rows, vis_cols);
            }
            v if v == VK_DOWN => {
                st.xlsx_viewer
                    .move_selection_in_viewport(1, 0, vis_rows, vis_cols);
            }
            v if v == VK_PRIOR => {
                st.xlsx_viewer
                    .move_selection_in_viewport(-page_rows, 0, vis_rows, vis_cols);
            }
            v if v == VK_NEXT => {
                st.xlsx_viewer
                    .move_selection_in_viewport(page_rows, 0, vis_rows, vis_cols);
            }
            v if v == VK_HOME => {
                st.xlsx_viewer
                    .move_selection_in_viewport(0, isize::MIN / 2, vis_rows, vis_cols);
            }
            v if v == VK_END => {
                st.xlsx_viewer
                    .move_selection_in_viewport(0, isize::MAX / 2, vis_rows, vis_cols);
            }
            _ => handled = false,
        }
    }
    if handled {
        invalidate_viewer(state);
    }
    handled
}

fn handle_zip_browser_keydown(state: &Rc<RefCell<ViewerState>>, vk: u16) -> bool {
    if vk == VK_RETURN {
        open_zip_entry(state, None);
        return true;
    }
    let mut handled = true;
    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        let vis_rows = ZipBrowserState::visible_rows_for_viewport(st.rects.canvas, st.theme.dpi);
        let page_rows = isize::try_from(vis_rows.max(1)).unwrap_or(10);
        match vk {
            v if v == VK_UP => st.zip_browser.move_selection_in_viewport(-1, vis_rows),
            v if v == VK_DOWN => st.zip_browser.move_selection_in_viewport(1, vis_rows),
            v if v == VK_PRIOR => {
                st.zip_browser
                    .move_selection_in_viewport(-page_rows, vis_rows);
            }
            v if v == VK_NEXT => {
                st.zip_browser
                    .move_selection_in_viewport(page_rows, vis_rows);
            }
            v if v == VK_HOME => {
                st.zip_browser
                    .move_selection_in_viewport(isize::MIN / 2, vis_rows);
            }
            v if v == VK_END => {
                st.zip_browser
                    .move_selection_in_viewport(isize::MAX / 2, vis_rows);
            }
            _ => handled = false,
        }
    }
    if handled {
        invalidate_viewer(state);
    }
    handled
}

fn handle_media_keydown(state: &Rc<RefCell<ViewerState>>, mode: ViewerMode, vk: u16) -> bool {
    match mode {
        ViewerMode::Image => {
            if vk == VK_LEFT || vk == VK_RIGHT {
                let step_gallery = {
                    let st = state.borrow();
                    st.image_viewer.zoom_mode() == ImageZoomMode::Fit && st.total_siblings() > 1
                };
                if step_gallery {
                    switch_sibling(state, if vk == VK_LEFT { -1 } else { 1 });
                    return true;
                }
            }
            let mut handled = true;
            {
                let mut st = state.borrow_mut();
                st.touch_activity();
                match vk {
                    v if v == VK_LEFT => st.image_viewer.pan_by(40, 0),
                    v if v == VK_RIGHT => st.image_viewer.pan_by(-40, 0),
                    v if v == VK_UP => st.image_viewer.pan_by(0, 40),
                    v if v == VK_DOWN => st.image_viewer.pan_by(0, -40),
                    0x52 => st.image_viewer.rotate_cw(),
                    v if v == VK_SPACE => st.image_viewer.toggle_fit_or_actual(),
                    _ => handled = false,
                }
            }
            if handled {
                invalidate_viewer(state);
            }
            handled
        }
        ViewerMode::Pdf => {
            let act = match vk {
                v if v == VK_PRIOR || v == VK_LEFT || v == VK_UP => Some(PdfAction::PrevPage),
                v if v == VK_NEXT || v == VK_RIGHT || v == VK_DOWN => Some(PdfAction::NextPage),
                v if v == VK_HOME => Some(PdfAction::FirstPage),
                v if v == VK_END => Some(PdfAction::LastPage),
                _ => None,
            };
            if let Some(a) = act {
                run_pdf_action(state, a);
                return true;
            }
            false
        }
        ViewerMode::OfficeXlsx => handle_xlsx_keydown(state, vk),
        ViewerMode::OfficePptx => match vk {
            v if v == VK_PRIOR || v == VK_LEFT => {
                step_pptx_slide(state, false);
                true
            }
            v if v == VK_NEXT || v == VK_RIGHT => {
                step_pptx_slide(state, true);
                true
            }
            _ => false,
        },
        ViewerMode::ZipBrowser => handle_zip_browser_keydown(state, vk),
        ViewerMode::Media => handle_media_player_keydown(state, vk),
        ViewerMode::Text | ViewerMode::OfficeDocx => false,
    }
}

fn handle_curtain_keydown(state: &Rc<RefCell<ViewerState>>, vk: u16) -> bool {
    if !state.borrow().privacy.curtain_active {
        return false;
    }
    if vk == VK_RETURN || vk == VK_SPACE {
        {
            let mut st = state.borrow_mut();
            st.privacy.curtain_active = false;
            st.privacy.curtain_latch = CurtainLatch::None;
            st.privacy.space_char_guard = if vk == VK_SPACE {
                SpaceCharGuard::SuppressNext
            } else {
                SpaceCharGuard::Pass
            };
            if st.mode == ViewerMode::Media {
                if let Some(ref media) = st.media_session {
                    media.refresh_current_frame();
                }
            }
            st.touch_activity();
        }
        invalidate_viewer(state);
    }
    true
}

fn handle_viewer_escape(state: &Rc<RefCell<ViewerState>>) {
    if state.borrow().fluent_ui.privacy_open {
        state.borrow_mut().fluent_ui.close_popups();
        invalidate_viewer(state);
        return;
    }
    if state.borrow().fullscreen {
        set_fullscreen(state, false);
        return;
    }
    if state.borrow().search_open {
        toggle_find_bar(state);
        state.borrow_mut().touch_activity();
        return;
    }
    request_viewer_close(state, false);
}

fn dismiss_viewer_popups_and_repaint(state: &Rc<RefCell<ViewerState>>) {
    let had_popup = {
        let mut st = state.borrow_mut();
        let had = st.fluent_ui.privacy_open;
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ViewerHover::None;
        had
    };
    if had_popup {
        invalidate_viewer(state);
    }
}

fn handle_viewer_doc_keydown(state: &Rc<RefCell<ViewerState>>, vk: u16, shift: bool) {
    let mut need_layout = false;
    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        let page = isize::try_from(st.last_metrics.map_or(20, |m| m.visible_rows)).unwrap_or(20);
        match vk {
            v if v == VK_LEFT => st.doc.move_left(shift),
            v if v == VK_RIGHT => st.doc.move_right(shift),
            v if v == VK_UP => st.doc.move_vertical(-1, shift),
            v if v == VK_DOWN => st.doc.move_vertical(1, shift),
            v if v == VK_HOME => st.doc.move_home(shift),
            v if v == VK_END => st.doc.move_end(shift),
            v if v == VK_PRIOR => st.doc.move_vertical(-page, shift),
            v if v == VK_NEXT => st.doc.move_vertical(page, shift),
            v if v == VK_BACK => {
                need_layout = st.doc.backspace();
            }
            v if v == VK_DELETE => {
                need_layout = st.doc.delete_forward();
            }
            v if v == VK_RETURN => {
                need_layout = st.doc.insert_char('\n');
            }
            _ => return,
        }
        st.fluent_ui.close_popups();
        st.fluent_ui.hover = ViewerHover::None;
        let vis_rows = st.last_metrics.map_or(20, |m| m.visible_rows);
        let vl = st.visual_lines.clone();
        st.doc.ensure_caret_visible(&vl, vis_rows);
    }

    if need_layout {
        sync_viewer_layout(state);
    } else {
        invalidate_viewer(state);
    }
}

fn handle_viewer_keydown(state: &Rc<RefCell<ViewerState>>, vk: u16) {
    let ctrl = is_key_down(VK_CONTROL);
    let shift = is_key_down(VK_SHIFT);

    // Privacy Curtain strictly supersedes PasswordGenOverlay, Privacy Popover, and shortcuts (`KB-10-01`).
    if state.borrow().privacy.curtain_active {
        if vk == VK_ESCAPE {
            state.borrow_mut().fluent_ui.close_popups();
            request_viewer_close(state, false);
        } else {
            let _ = handle_curtain_keydown(state, vk);
        }
        return;
    }

    if state.borrow().password_gen.is_some() {
        let cmd = {
            let mut st = state.borrow_mut();
            st.touch_activity();
            st.password_gen
                .as_mut()
                .map_or(PasswordGenCommand::None, |pg| pg.handle_keydown(vk))
        };
        apply_password_gen_command(state, cmd);
        return;
    }

    if vk == VK_ESCAPE {
        handle_viewer_escape(state);
        return;
    }

    if vk == VK_F11 {
        let can_fs = {
            let st = state.borrow();
            st.fullscreen
                || matches!(
                    st.mode,
                    ViewerMode::Media | ViewerMode::Image | ViewerMode::Pdf
                )
        };
        if can_fs {
            state.borrow_mut().fluent_ui.close_popups();
            toggle_fullscreen(state);
            return;
        }
    }

    if ctrl && handle_ctrl_shortcut(state, vk) {
        return;
    }

    let (search_open, mode, viewing_zip, is_editing) = {
        let st = state.borrow();
        (
            st.search_open,
            st.mode,
            st.zip_browser.is_viewing_entry(),
            st.doc.is_edit_mode(),
        )
    };
    if search_open && handle_search_keydown(state, vk, shift) {
        dismiss_viewer_popups_and_repaint(state);
        return;
    }
    if vk == VK_BACK && viewing_zip && !is_editing {
        state.borrow_mut().fluent_ui.close_popups();
        return_to_zip_archive(state);
        return;
    }
    if handle_media_keydown(state, mode, vk) {
        dismiss_viewer_popups_and_repaint(state);
        return;
    }

    handle_viewer_doc_keydown(state, vk, shift);
}

fn handle_viewer_char(state: &Rc<RefCell<ViewerState>>, ch_u16: u16) {
    if ch_u16 < 0x20 && ch_u16 != u16::from(b'\t') {
        return;
    }
    let Some(ch) = char::from_u32(u32::from(ch_u16)) else {
        return;
    };

    let mut need_layout = false;
    {
        let mut st = state.borrow_mut();
        if st.privacy.space_char_guard == SpaceCharGuard::SuppressNext {
            st.privacy.space_char_guard = SpaceCharGuard::Pass;
            if ch_u16 == 0x20 {
                return;
            }
        }
        if st.privacy.curtain_active
            || st.privacy.closed
            || st.privacy.modal_depth > 0
            || st.password_gen.is_some()
        {
            return;
        }
        st.touch_activity();
        if st.search_open {
            if !ch.is_control() && st.search_input.len().saturating_add(ch.len_utf8()) <= 256 {
                st.search_input.push(ch);
                let q = Zeroizing::new(st.search_input.as_str().to_owned());
                if st.mode == ViewerMode::OfficeXlsx {
                    st.xlsx_viewer.set_search_query(&q);
                } else {
                    st.doc.set_search_query(&q);
                    let vis_rows = st.last_metrics.map_or(20, |m| m.visible_rows);
                    let vl = st.visual_lines.clone();
                    st.doc.ensure_caret_visible(&vl, vis_rows);
                }
            }
        } else if st.mode == ViewerMode::Text && st.doc.is_edit_mode() {
            need_layout = st.doc.insert_char(ch);
        }
    }

    if need_layout {
        sync_viewer_layout(state);
    } else {
        invalidate_viewer(state);
    }
}

fn handle_gif_timer(state: &Rc<RefCell<ViewerState>>) {
    let (hwnd, canvas_rc, advanced) = {
        let mut st = state.borrow_mut();
        if st.privacy.curtain_active || st.mode != ViewerMode::Image {
            return;
        }
        let changed = st.image_viewer.advance_animation_if_due(Instant::now());
        (st.hwnd, st.rects.canvas, changed)
    };
    if advanced && !hwnd.is_null() {
        // SAFETY: Invalidates only the canvas rectangle for smooth animated GIF repaint.
        unsafe {
            let _ = InvalidateRect(hwnd, ptr::from_ref(&canvas_rc), 0);
        }
    }
}

fn handle_media_timer(state: &Rc<RefCell<ViewerState>>) {
    let (hwnd, canvas_rc, status_rc, repaint) = {
        let st = state.borrow();
        if st.privacy.curtain_active || st.mode != ViewerMode::Media {
            return;
        }
        let need = st
            .media_session
            .as_ref()
            .is_some_and(MediaPlayerSession::take_needs_repaint);
        (st.hwnd, st.rects.canvas, st.rects.status_bar, need)
    };
    if repaint && !hwnd.is_null() {
        touch_shared_ui_activity();
        // SAFETY: Invalidates media canvas and bottom status bar for live playback updates.
        unsafe {
            let _ = InvalidateRect(hwnd, ptr::from_ref(&canvas_rc), 0);
            if rect_h(status_rc) > 0 {
                let _ = InvalidateRect(hwnd, ptr::from_ref(&status_rc), 0);
            }
        }
    }
}

fn handle_viewer_timer(state: &Rc<RefCell<ViewerState>>) {
    let now = Instant::now();
    let (hwnd, closed, clip_expired, inactivity_expired) = {
        let st = state.borrow();
        let clip_exp = st.clipboard_receipt.is_some_and(|r| r.is_expired(now));
        let inact_exp = st.inactivity_remaining_secs(now) == Some(0);
        (st.hwnd, st.privacy.closed, clip_exp, inact_exp)
    };
    if closed {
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
                    if matches!(
                        st.sticky_banner,
                        ViewerStickyBanner::ClipBusyManual | ViewerStickyBanner::ClipRetryBusy
                    ) {
                        st.sticky_banner = ViewerStickyBanner::None;
                    }
                    st.set_banner_str(BannerTone::Neutral, companion_ui::clip_auto_cleared(lang));
                }
                ClipboardClearStatus::OverwrittenByOther => {
                    if matches!(
                        st.sticky_banner,
                        ViewerStickyBanner::ClipBusyManual | ViewerStickyBanner::ClipRetryBusy
                    ) {
                        st.sticky_banner = ViewerStickyBanner::None;
                    }
                    st.set_banner_str(BannerTone::Neutral, companion_ui::clip_overwritten(lang));
                }
                ClipboardClearStatus::RetryBusy => {
                    st.sticky_banner = ViewerStickyBanner::ClipRetryBusy;
                    st.set_banner_str(BannerTone::Warning, companion_ui::clip_retry_busy(lang));
                }
                ClipboardClearStatus::NothingToClear => {}
            }
        }
        sync_viewer_layout(state);
    }

    if inactivity_expired {
        // Modal-safe auto-close (`KB-09-R7-02`): immediately wipes RAM/clipboard/media/title/
        // framebuffer via `finalize_viewer_cleanup` even while `modal_depth > 0`, deferring
        // `DestroyWindow` until `ViewerModalGuard::drop` unwinds.
        request_viewer_close(state, true);
        return;
    }

    // Repaint header (for live clipboard countdown pill) and status bar countdown cleanly;
    // resync full layout immediately if dynamic security banner height changed (`KB-14G-02`).
    let (header_rc, status_rc, has_clip, need_layout_resync) = {
        let mut st = state.borrow_mut();
        let cw = rect_w(st.rects.client);
        let ch = rect_h(st.rects.client);
        let drifted = resync_viewer_dynamic_rects(&mut st, cw, ch);
        (
            st.rects.header_bar,
            st.rects.status_bar,
            st.clipboard_receipt.is_some(),
            drifted,
        )
    };
    if need_layout_resync {
        sync_viewer_layout(state);
        return;
    }
    if !hwnd.is_null() {
        // SAFETY: Invalidates only the status bar (and header if clipboard countdown is active).
        unsafe {
            let _ = InvalidateRect(hwnd, ptr::from_ref(&status_rc), 0);
            if has_clip {
                let _ = InvalidateRect(hwnd, ptr::from_ref(&header_rc), 0);
            }
        }
    }
}

fn build_viewer_paint_flags(st: &ViewerState) -> ViewerPaintFlags {
    let can_edit = st.can_edit_current_document();
    let can_copy = matches!(
        st.mode,
        ViewerMode::Text | ViewerMode::OfficeDocx | ViewerMode::OfficeXlsx | ViewerMode::OfficePptx
    );
    let can_wrap = matches!(
        st.mode,
        ViewerMode::Text | ViewerMode::OfficeDocx | ViewerMode::OfficePptx
    );
    let mut bits = 0u32;
    if st.fullscreen {
        bits |= ViewerPaintFlags::FULLSCREEN;
    }
    if st.sec.capture_protected {
        bits |= ViewerPaintFlags::CAPTURE_PROTECTED;
    }
    if st.privacy.curtain_on_focus_loss.is_enabled() {
        bits |= ViewerPaintFlags::CURTAIN_ENABLED;
    }
    if st.privacy.curtain_active {
        bits |= ViewerPaintFlags::CURTAIN_ACTIVE;
    }
    if st.sec.topmost {
        bits |= ViewerPaintFlags::TOPMOST;
    }
    if st.doc.word_wrap() {
        bits |= ViewerPaintFlags::WORD_WRAP;
    }
    if can_wrap {
        bits |= ViewerPaintFlags::CAN_WRAP;
    }
    if can_edit {
        bits |= ViewerPaintFlags::CAN_EDIT;
    }
    if st.doc.is_edit_mode() {
        bits |= ViewerPaintFlags::IS_EDIT_MODE;
    }
    if can_edit && st.doc.is_edit_mode() && (st.doc.is_dirty() || st.doc_origin.is_new_in_ram()) {
        bits |= ViewerPaintFlags::CAN_SAVE;
    }
    if can_copy {
        bits |= ViewerPaintFlags::CAN_COPY | ViewerPaintFlags::CAN_FIND;
    }
    if st.search_open {
        bits |= ViewerPaintFlags::SEARCH_OPEN;
    }
    if st.zip_browser.is_viewing_entry() {
        bits |= ViewerPaintFlags::HAS_BACK_ARCHIVE;
    }
    if st.shows_security_banner() {
        bits |= ViewerPaintFlags::BANNER_VISIBLE;
    }
    ViewerPaintFlags::new(bits)
}

fn with_viewer_paint_data<R>(st: &ViewerState, f: impl FnOnce(&ViewerPaintData<'_>) -> R) -> R {
    let now = Instant::now();
    let (badge_lbl, badge_tone) = st.container_pill_info();
    let ctx_btns = context_button_specs(st);
    let ctx_meta = format_context_meta(st);
    let active_entry = st.zip_browser.active_entry_name();
    let shown_base = if st.inner_display_name.is_empty() {
        st.display_name.as_str()
    } else {
        st.inner_display_name.as_str()
    };
    let mut title_buf = Zeroizing::new(String::with_capacity(
        shown_base.len() + active_entry.map_or(0, |s| s.len() + 3),
    ));
    title_buf.push_str(shown_base);
    if let Some(ent) = active_entry {
        title_buf.push_str(" / ");
        title_buf.push_str(ent);
    }
    let status_left = format_mode_status_part(st);
    let (banner_tone, banner_text) = st.effective_banner();
    let data = ViewerPaintData {
        theme: &st.theme,
        rects: &st.rects,
        ui: st.fluent_ui,
        flags: build_viewer_paint_flags(st),
        sibling_index: st.sibling_idx,
        sibling_total: st.total_siblings(),
        title: title_buf.as_str(),
        container_badge_label: badge_lbl,
        container_badge_tone: badge_tone,
        clip_rem_secs: st.clipboard_receipt.map(|r| r.remaining_secs(now)),
        ctx_btns,
        ctx_meta_text: &ctx_meta,
        banner_tone,
        banner_text: banner_text.as_str(),
        search_input: st.search_input.as_str(),
        search_match_cur: st.active_search_match_index().map_or(0, |i| i + 1),
        search_match_total: st.active_search_match_count(),
        auto_close: st.auto_close,
        auto_close_rem_secs: st.inactivity_remaining_secs(now),
        status_left: status_left.as_str(),
    };
    f(&data)
}

fn paint_viewer_to_hdc(state: &Rc<RefCell<ViewerState>>, hwnd: HWND, hdc: HDC) {
    if hdc.is_null() {
        return;
    }
    let mut client = empty_rect();
    // SAFETY: `hwnd` and `hdc` are valid during `WM_PAINT` / `WM_PRINTCLIENT`.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
        if let Ok(mut st) = state.try_borrow_mut() {
            paint_viewer_surface(hdc, client, &mut st);
        }
    }
}

fn paint_viewer_window(state: &Rc<RefCell<ViewerState>>, hwnd: HWND) {
    let mut ps = PAINTSTRUCT {
        hdc: ptr::null_mut(),
        fErase: 0,
        rcPaint: empty_rect(),
        fRestore: 0,
        fIncUpdate: 0,
        rgbReserved: [0u8; 32],
    };
    // SAFETY: Paired `BeginPaint`/`EndPaint`.
    unsafe {
        let hdc = BeginPaint(hwnd, ptr::from_mut(&mut ps));
        if hdc.is_null() {
            return;
        }
        paint_viewer_to_hdc(state, hwnd, hdc);
        let _ = EndPaint(hwnd, ptr::from_ref(&ps));
    }
}

/// # Safety
/// `hdc` must be a valid GDI device context from `BeginPaint` and `st` resources must be live.
unsafe fn paint_viewer_active_mode(hdc: HDC, st: &mut ViewerState) {
    let palette = st.theme.palette;
    let canvas = st.rects.canvas;
    match st.mode {
        ViewerMode::Image => {
            paint_image_canvas(hdc, canvas, &mut st.image_viewer, &palette);
        }
        ViewerMode::Pdf => {
            if let Some(ref mut pdf) = st.pdf_session {
                paint_image_canvas(hdc, canvas, &mut pdf.page_image, &palette);
            } else if let Some(metrics) = st.last_metrics {
                let params = CanvasPaintParams {
                    viewport: canvas,
                    doc: &st.doc,
                    visual_lines: &st.visual_lines,
                    metrics: &metrics,
                    font: st.mono_font,
                    palette: &palette,
                    show_caret: false,
                };
                paint_text_canvas(hdc, &params);
            }
        }
        ViewerMode::OfficeXlsx => {
            paint_xlsx_grid(hdc, canvas, &st.xlsx_viewer, &st.theme, st.mono_font);
        }
        ViewerMode::ZipBrowser => {
            paint_zip_browser(hdc, canvas, &st.zip_browser, &st.theme, st.mono_font);
        }
        ViewerMode::Media => {
            if let Some(ref media) = st.media_session {
                paint_media_canvas(hdc, canvas, media, &st.theme, st.fullscreen);
            }
        }
        ViewerMode::OfficeDocx | ViewerMode::OfficePptx | ViewerMode::Text => {
            let (text_rc, embed_rc) = split_text_and_embedded_rects(st);
            if let Some(metrics) = st.last_metrics {
                let params = CanvasPaintParams {
                    viewport: text_rc,
                    doc: &st.doc,
                    visual_lines: &st.visual_lines,
                    metrics: &metrics,
                    font: st.mono_font,
                    palette: &palette,
                    show_caret: st.mode == ViewerMode::Text && st.doc.is_edit_mode(),
                };
                paint_text_canvas(hdc, &params);
            }
            if let Some(img_rc) = embed_rc {
                let sep_rc = rect_xywh(
                    text_rc.right,
                    canvas.top,
                    (img_rc.left - text_rc.right).max(1),
                    rect_h(canvas),
                );
                fill_solid(hdc, sep_rc, palette.border);
                if st.mode == ViewerMode::OfficeDocx {
                    paint_image_canvas(hdc, img_rc, &mut st.docx_viewer.embedded_image, &palette);
                } else {
                    paint_image_canvas(hdc, img_rc, &mut st.pptx_viewer.embedded_image, &palette);
                }
            }
        }
    }
}

/// # Safety
/// `target_hdc` must be a valid GDI device context from `BeginPaint` and `st` resources must be live.
unsafe fn paint_viewer_surface(target_hdc: HDC, client: RECT, st: &mut ViewerState) {
    let cw = rect_w(client);
    let ch = rect_h(client);
    if cw <= 0 || ch <= 0 {
        return;
    }
    // KB-14G-02: Resync banner/search/context bar rects immediately before painting if live
    // security degradation or banner visibility changed without an intervening `WM_SIZE`.
    if resync_viewer_dynamic_rects(st, cw, ch) {
        let (text_rc, _) = split_text_and_embedded_rects(st);
        let metrics = measure_canvas_metrics(
            target_hdc,
            st.mono_font,
            text_rc,
            st.doc.line_count(),
            st.doc.show_line_numbers(),
            st.theme.dpi,
        );
        st.visual_lines = st.doc.build_visual_lines(metrics.visible_cols);
        st.last_metrics = Some(metrics);
    }
    // SAFETY: `target_hdc` is live during `WM_PAINT`; `ScrubbedDib` zeroizes pixels on `Drop`.
    let Some(mut dib) = (unsafe { ScrubbedDib::new(target_hdc, cw, ch) }) else {
        return;
    };

    // Privacy Curtain covers the ENTIRE client surface (zero decrypted title, search bar, banner,
    // status bar, PasswordGenOverlay, or Privacy Popover visible; `KB-10-01`).
    if st.privacy.curtain_active {
        with_viewer_paint_data(st, |data| {
            // SAFETY: `dib` owns a live 32-bpp DIB and memory DC (`BLK10-EXT-01`).
            unsafe {
                paint_fluent_viewer_curtain(&mut dib, data);
            }
        });
    } else {
        with_viewer_paint_data(st, |data| {
            // SAFETY: `dib` owns a live 32-bpp DIB and memory DC (`BLK10-EXT-01`).
            unsafe {
                paint_fluent_viewer_chrome(&mut dib, data);
            }
        });

        // SAFETY: `dib.hdc()` is valid for this paint pass and marks `gdi_dirty`.
        unsafe {
            paint_viewer_active_mode(dib.hdc(), st);
        }
        if let Some(ref pg) = st.password_gen {
            // SAFETY: `dib` owns a live 32-bpp DIB and memory DC; `canvas()` auto-flushes GDI.
            unsafe {
                pg.paint_on_dib(&mut dib, st.rects.canvas, &st.theme);
            }
        }
        if st.fluent_ui.privacy_open {
            with_viewer_paint_data(st, |data| {
                // SAFETY: `dib` owns a live 32-bpp DIB and memory DC; `canvas()` auto-flushes GDI.
                unsafe {
                    paint_fluent_viewer_popover(&mut dib, data);
                }
            });
        }
    }

    // SAFETY: Presents complete frame to `target_hdc`; `dib` zeroizes immediately on drop.
    unsafe {
        dib.present_to(target_hdc, 0, 0);
    }
}

fn format_media_status_part(st: &ViewerState) -> String {
    let lang = st.lang();
    let Some(ref media) = st.media_session else {
        return String::from(viewer_ui::status_media_unloaded(lang));
    };
    let snap = media.snapshot();
    let info = media.info();
    let pos = format_duration_ms(snap.position_ms);
    let dur = format_duration_ms(snap.duration_ms);
    viewer_ui::format_media_status_line(&snap, info.audio_sample_rate, &pos, &dur, lang)
}

fn format_xlsx_status_part(st: &ViewerState) -> Zeroizing<String> {
    let idx_s = StackDecimal::from_usize(st.xlsx_viewer.active_sheet_index() + 1);
    let cnt_s = StackDecimal::from_usize(st.xlsx_viewer.sheet_count().max(1));
    let sheet_name = st.xlsx_viewer.active_sheet_name_for_lang(st.lang());
    let cell_ref = st.xlsx_viewer.selected_cell_ref();
    let (p1, p3, p4) = viewer_ui::xlsx_status_parts(st.lang());
    let p2 = "/";
    let cap = p1.len()
        + idx_s.as_str().len()
        + p2.len()
        + cnt_s.as_str().len()
        + p3.len()
        + sheet_name.len()
        + p4.len()
        + cell_ref.len();
    let mut out = Zeroizing::new(String::with_capacity(cap));
    out.push_str(p1);
    out.push_str(idx_s.as_str());
    out.push_str(p2);
    out.push_str(cnt_s.as_str());
    out.push_str(p3);
    out.push_str(sheet_name);
    out.push_str(p4);
    out.push_str(&cell_ref);
    out
}

fn format_zip_status_part(st: &ViewerState) -> Zeroizing<String> {
    let cnt_s = StackDecimal::from_usize(st.zip_browser.entries().len());
    let sel = st
        .zip_browser
        .selected_entry()
        .map_or("—", |e| e.name.as_str());
    let (p1, p2) = viewer_ui::zip_status_parts(st.lang());
    let cap = p1.len() + cnt_s.as_str().len() + p2.len() + sel.len();
    let mut out = Zeroizing::new(String::with_capacity(cap));
    out.push_str(p1);
    out.push_str(cnt_s.as_str());
    out.push_str(p2);
    out.push_str(sel);
    out
}

fn format_mode_status_part(st: &ViewerState) -> Zeroizing<String> {
    let lang = st.lang();
    match st.mode {
        ViewerMode::Image => {
            let (w, h) = st.image_viewer.effective_dimensions();
            let anim = st.image_viewer.is_animated().then(|| {
                (
                    st.image_viewer.current_frame_index() + 1,
                    st.image_viewer.frame_count(),
                )
            });
            let zoom_s = st.image_viewer.zoom_mode().label_for_lang(lang);
            Zeroizing::new(viewer_ui::format_image_status(
                st.image_viewer.format_label_for_lang(lang),
                w,
                h,
                &zoom_s,
                st.image_viewer.rotation().degrees(),
                anim,
                lang,
            ))
        }
        ViewerMode::Pdf => {
            let cur = st
                .pdf_session
                .as_ref()
                .map_or(0, WinRtPdfSession::current_page);
            let cnt = st
                .pdf_session
                .as_ref()
                .map_or(0, WinRtPdfSession::page_count);
            let zoom = st
                .pdf_session
                .as_ref()
                .map_or(100, WinRtPdfSession::zoom_pct);
            Zeroizing::new(viewer_ui::format_pdf_status(cur + 1, cnt, zoom, lang))
        }
        ViewerMode::OfficeXlsx => format_xlsx_status_part(st),
        ViewerMode::OfficePptx => Zeroizing::new(viewer_ui::format_pptx_status(
            st.pptx_viewer.current_slide_index() + 1,
            st.pptx_viewer.slide_count().max(1),
            lang,
        )),
        ViewerMode::OfficeDocx => {
            let (line, col) = st.doc.caret_line_col();
            Zeroizing::new(viewer_ui::format_docx_status(
                st.docx_viewer.image_count(),
                line,
                col,
                lang,
            ))
        }
        ViewerMode::ZipBrowser => format_zip_status_part(st),
        ViewerMode::Media => Zeroizing::new(format_media_status_part(st)),
        ViewerMode::Text => {
            let (line, col) = st.doc.caret_line_col();
            Zeroizing::new(viewer_ui::format_text_status(
                st.doc.encoding().label(),
                st.doc.line_ending().label(),
                line,
                col,
                st.doc.zoom_pct(),
                st.doc.is_dirty(),
                lang,
            ))
        }
    }
}

/// # Safety
/// `hdc` must be a valid GDI device context owned by the active paint cycle.
unsafe fn fill_solid(hdc: HDC, rc: RECT, color: u32) {
    let brush = CreateSolidBrush(color);
    if !brush.is_null() {
        let _ = FillRect(hdc, ptr::from_ref(&rc), brush);
        let _ = DeleteObject(brush.cast());
    }
}

fn lparam_xy(lparam: LPARAM) -> (i32, i32) {
    let raw = usize::from_ne_bytes(lparam.to_ne_bytes());
    let lo = u16::try_from(raw & 0xFFFF).unwrap_or(0);
    let hi = u16::try_from((raw >> 16) & 0xFFFF).unwrap_or(0);
    let x = i16::from_ne_bytes(lo.to_ne_bytes());
    let y = i16::from_ne_bytes(hi.to_ne_bytes());
    (i32::from(x), i32::from(y))
}

/// # Safety
/// Standard Win32 `WNDPROC` invoked by the OS with a valid `hwnd` and message parameters.
unsafe extern "system" fn viewer_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = lparam as *const CREATESTRUCTW;
        if let Some(cs_ref) = cs.as_ref() {
            let init = cs_ref.lpCreateParams.cast::<ViewerCreateInit>();
            if let Some(init_ref) = init.as_mut() {
                if let Some(rc) = init_ref.state.take() {
                    rc.borrow_mut().hwnd = hwnd;
                    let raw = Rc::into_raw(rc);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
                }
            }
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    // CRT11-L01: Block UIA/MSAA (`WM_GETOBJECT`) and all `WM_IME_*` messages so Windows IME/TSF
    // never composes or caches decrypted Safe TXT edits or in-RAM search queries.
    if is_blocked_ime_or_uia_msg(msg) {
        return 0;
    }

    if msg == WM_ERASEBKGND {
        return 1;
    }

    if msg == WM_NCDESTROY {
        let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        if raw != 0 {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let rc = Rc::from_raw(raw as *const RefCell<ViewerState>);
            drop(rc);
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    let Some(state) = clone_viewer_state(hwnd) else {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    };

    dispatch_viewer_message(&state, hwnd, msg, wparam, lparam)
}

fn handle_viewer_dpichanged(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    wparam: WPARAM,
    lparam: LPARAM,
) {
    let new_dpi = u32::try_from(wparam & 0xFFFF).unwrap_or(96).max(96);
    {
        let mut st = state.borrow_mut();
        let mode = st.theme.mode;
        let lang = st.lang();
        st.theme = ThemeResources::new_for_lang(mode, new_dpi, lang);
        rebuild_mono_font(&mut st);
    }
    update_window_icons_for_dpi(hwnd, new_dpi, |big, small| {
        state
            .try_borrow_mut()
            .ok()
            .map(|mut st| st.dynamic_icons.replace_handles(big, small))
    });
    let (min_w, min_h) = outer_viewer_size(
        scale_px(VIEWER_MIN_W, new_dpi),
        scale_px(VIEWER_MIN_H, new_dpi),
        new_dpi,
    );
    let suggested = lparam as *const RECT;
    // SAFETY: Valid suggested rect from Windows.
    if let Some(r) = unsafe { suggested.as_ref() } {
        // SAFETY: Applies OS-suggested DPI rect clamped to min track with zero borrows held (`EXT-36`, `DEC-009`).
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
    sync_viewer_layout(state);
    invalidate_dwm_iconic_bitmaps(hwnd);
}

fn handle_viewer_mousewheel(state: &Rc<RefCell<ViewerState>>, wparam: WPARAM) {
    {
        let st = state.borrow();
        if st.privacy.curtain_active || st.password_gen.is_some() || st.fluent_ui.privacy_open {
            return;
        }
    }
    let wheel_raw = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
    let delta = i16::from_ne_bytes(wheel_raw.to_ne_bytes());
    let steps: isize = if delta > 0 { -3 } else { 3 };
    let ctrl = is_key_down(VK_CONTROL);
    let shift = is_key_down(VK_SHIFT);
    let mode = state.borrow().mode;

    if mode == ViewerMode::Pdf {
        let act = if ctrl {
            if delta > 0 {
                PdfAction::ZoomIn
            } else {
                PdfAction::ZoomOut
            }
        } else if delta > 0 {
            PdfAction::PrevPage
        } else {
            PdfAction::NextPage
        };
        run_pdf_action(state, act);
        return;
    }

    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        match mode {
            ViewerMode::Image => {
                if delta > 0 {
                    st.image_viewer.zoom_in();
                } else {
                    st.image_viewer.zoom_out();
                }
            }
            ViewerMode::OfficeXlsx => {
                if shift {
                    st.xlsx_viewer.scroll_by(0, steps);
                } else {
                    st.xlsx_viewer.scroll_by(steps, 0);
                }
            }
            ViewerMode::ZipBrowser => {
                let vis_rows =
                    ZipBrowserState::visible_rows_for_viewport(st.rects.canvas, st.theme.dpi);
                st.zip_browser.scroll_by(steps, vis_rows);
            }
            ViewerMode::Media => {
                if let Some(ref media) = st.media_session {
                    media.adjust_volume(if delta > 0 { 5 } else { -5 });
                }
            }
            _ => {
                let max_y = st
                    .visual_lines
                    .len()
                    .saturating_sub(st.last_metrics.map_or(1, |m| m.visible_rows));
                if shift {
                    st.doc.scroll_by_cols(steps * 2);
                } else {
                    st.doc.scroll_by_lines(steps, max_y);
                }
            }
        }
    }
    invalidate_viewer(state);
}

fn handle_media_lbuttondown(st: &mut ViewerState, x: i32, y: i32) -> bool {
    let mr = compute_media_transport_rects(st.rects.canvas, st.theme.dpi);
    let pad = scale_px(10, st.theme.dpi);
    let on_scrub = y >= mr.transport_bar.top
        && y <= mr.scrub_track.bottom + pad
        && x >= mr.scrub_track.left
        && x <= mr.scrub_track.right;
    if on_scrub {
        if let Some(ref media) = st.media_session {
            let dur = media.info().duration_ms;
            let target = scrub_x_to_ms(mr.scrub_track, x, dur);
            media.seek_ms(target);
            st.drag_mode = PointerDragMode::MediaScrub;
            return true;
        }
        return false;
    }
    if y >= mr.video_area.top && y < mr.video_area.bottom {
        if let Some(ref media) = st.media_session {
            media.toggle_play_pause();
        }
    }
    false
}

fn apply_viewer_ui_action(state: &Rc<RefCell<ViewerState>>, act: ViewerUiAction) {
    match act {
        ViewerUiAction::Redraw => invalidate_viewer(state),
        ViewerUiAction::Command(cmd) => handle_viewer_command(state, cmd),
        ViewerUiAction::SetAutoClose(preset) => {
            {
                let mut st = state.borrow_mut();
                st.auto_close = preset;
                st.touch_activity();
            }
            invalidate_viewer(state);
        }
        ViewerUiAction::ResumeCurtain => {
            {
                let mut st = state.borrow_mut();
                st.privacy.curtain_active = false;
                st.privacy.curtain_latch = CurtainLatch::None;
                if st.mode == ViewerMode::Media {
                    if let Some(ref media) = st.media_session {
                        media.refresh_current_frame();
                    }
                }
            }
            invalidate_viewer(state);
        }
    }
}

fn handle_viewer_lbuttondown(state: &Rc<RefCell<ViewerState>>, hwnd: HWND, lparam: LPARAM) {
    let (x, y) = lparam_xy(lparam);
    // SAFETY: Focuses viewer window & captures mouse for drag selection or image pan.
    unsafe {
        let _ = SetFocus(hwnd);
    }
    let (curtain_active, pg_open) = {
        let st = state.borrow();
        (st.privacy.curtain_active, st.password_gen.is_some())
    };
    // Privacy Curtain strictly supersedes `PasswordGenOverlay` and `PrivacyPopover` (`KB-10-01`).
    if !curtain_active && pg_open {
        let cmd = {
            let mut st = state.borrow_mut();
            st.touch_activity();
            let canvas = st.rects.canvas;
            let dpi = st.theme.dpi;
            st.password_gen
                .as_mut()
                .map_or(PasswordGenCommand::None, |pg| {
                    pg.handle_click(canvas, dpi, x, y)
                })
        };
        apply_password_gen_command(state, cmd);
        return;
    }

    let chrome_act = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        let mut ui_next = st.fluent_ui;
        let act = with_viewer_paint_data(&st, |data| {
            dispatch_viewer_chrome_click(data, &mut ui_next, x, y)
        });
        st.fluent_ui = ui_next;
        act
    };
    if let Some(act) = chrome_act {
        apply_viewer_ui_action(state, act);
        return;
    }

    let need_capture = {
        let mut st = state.borrow_mut();
        if y >= st.rects.canvas.top && y < st.rects.canvas.bottom {
            match st.mode {
                ViewerMode::Image | ViewerMode::Pdf => {
                    st.drag_mode = PointerDragMode::ImagePan;
                    st.pan_last_xy = (x, y);
                    true
                }
                ViewerMode::OfficeXlsx => {
                    let vp = st.rects.canvas;
                    let dpi = st.theme.dpi;
                    let _ = st.xlsx_viewer.hit_test_click(vp, dpi, x, y);
                    false
                }
                ViewerMode::ZipBrowser => {
                    let vp = st.rects.canvas;
                    let dpi = st.theme.dpi;
                    let _ = st.zip_browser.hit_test_click(vp, dpi, y);
                    false
                }
                ViewerMode::Media => handle_media_lbuttondown(&mut st, x, y),
                ViewerMode::Text | ViewerMode::OfficeDocx | ViewerMode::OfficePptx => {
                    let (text_rc, _) = split_text_and_embedded_rects(&st);
                    if x >= text_rc.left && x < text_rc.right {
                        if let Some(metrics) = st.last_metrics {
                            let off = st.doc.hit_test(text_rc, &metrics, &st.visual_lines, x, y);
                            st.doc.set_caret(off, is_key_down(VK_SHIFT));
                            st.drag_mode = PointerDragMode::TextSelection;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
            }
        } else {
            false
        }
    };
    if need_capture {
        // SAFETY: Captures mouse until `WM_LBUTTONUP`.
        unsafe {
            let _ = SetCapture(hwnd);
        }
    }
    invalidate_viewer(state);
}

fn handle_viewer_lbuttondblclk(state: &Rc<RefCell<ViewerState>>, hwnd: HWND, lparam: LPARAM) {
    // Route double-clicks over `PasswordGenOverlay` or `PrivacyPopover` directly to single-click
    // handling so rapid `+`/`−` or toggle clicks never leak through to the canvas (`BLK10-EXT-10`).
    let route_to_click = {
        let st = state.borrow();
        !st.privacy.curtain_active && (st.password_gen.is_some() || st.fluent_ui.privacy_open)
    };
    if route_to_click {
        handle_viewer_lbuttondown(state, hwnd, lparam);
        return;
    }
    let (_x, y) = lparam_xy(lparam);
    let (mode, clicked_zip_idx, toggle_media_fs) = {
        let mut st = state.borrow_mut();
        if st.privacy.curtain_active {
            return;
        }
        st.touch_activity();
        if y < st.rects.canvas.top || y >= st.rects.canvas.bottom {
            return;
        }
        match st.mode {
            ViewerMode::Image => {
                st.image_viewer.toggle_fit_or_actual();
                (ViewerMode::Image, None, false)
            }
            ViewerMode::ZipBrowser => {
                let vp = st.rects.canvas;
                let dpi = st.theme.dpi;
                let idx = st.zip_browser.hit_test_click(vp, dpi, y);
                (ViewerMode::ZipBrowser, idx, false)
            }
            ViewerMode::Media => {
                let mr = compute_media_transport_rects(st.rects.canvas, st.theme.dpi);
                let in_video = y >= mr.video_area.top && y < mr.video_area.bottom;
                (ViewerMode::Media, None, in_video)
            }
            other => (other, None, false),
        }
    };
    if mode == ViewerMode::ZipBrowser {
        if let Some(idx) = clicked_zip_idx {
            open_zip_entry(state, Some(idx));
        }
    } else if toggle_media_fs {
        toggle_fullscreen(state);
    } else if mode == ViewerMode::Image {
        invalidate_viewer(state);
    }
}

fn handle_viewer_mousemove(state: &Rc<RefCell<ViewerState>>, hwnd: HWND, lparam: LPARAM) {
    let (blocked, release_cap, drag_mode) = {
        let mut st = state.borrow_mut();
        if st.privacy.curtain_active || st.privacy.closed {
            let was_dragging = st.drag_mode != PointerDragMode::None;
            st.drag_mode = PointerDragMode::None;
            (true, was_dragging, PointerDragMode::None)
        } else {
            (false, false, st.drag_mode)
        }
    };
    if blocked {
        if release_cap {
            // SAFETY: Releases captured mouse outside `RefCell` borrow (`BLK10-EXT-02`).
            unsafe {
                let _ = ReleaseCapture();
            }
        }
        return;
    }
    let (x, y) = lparam_xy(lparam);
    match drag_mode {
        PointerDragMode::ImagePan => {
            {
                let mut st = state.borrow_mut();
                let (lx, ly) = st.pan_last_xy;
                let dx = x - lx;
                let dy = y - ly;
                st.pan_last_xy = (x, y);
                match st.mode {
                    ViewerMode::Image => st.image_viewer.pan_by(dx, dy),
                    ViewerMode::Pdf => {
                        if let Some(ref mut pdf) = st.pdf_session {
                            pdf.page_image.pan_by(dx, dy);
                        }
                    }
                    _ => {}
                }
            }
            invalidate_viewer(state);
        }
        PointerDragMode::MediaScrub => {
            {
                let mut st = state.borrow_mut();
                let mr = compute_media_transport_rects(st.rects.canvas, st.theme.dpi);
                if let Some(ref media) = st.media_session {
                    let dur = media.info().duration_ms;
                    let target = scrub_x_to_ms(mr.scrub_track, x, dur);
                    media.seek_ms(target);
                }
                st.touch_activity();
            }
            invalidate_viewer(state);
        }
        PointerDragMode::TextSelection => {
            {
                let mut st = state.borrow_mut();
                let (text_rc, _) = split_text_and_embedded_rects(&st);
                if let Some(metrics) = st.last_metrics {
                    let off = st.doc.hit_test(text_rc, &metrics, &st.visual_lines, x, y);
                    st.doc.set_caret(off, true);
                }
            }
            invalidate_viewer(state);
        }
        PointerDragMode::None => {
            arm_mouse_leave_tracking(hwnd);
            let changed = {
                let mut st = state.borrow_mut();
                if st.password_gen.is_some() {
                    false
                } else {
                    let next =
                        with_viewer_paint_data(&st, |data| hit_test_viewer_hover(data, x, y));
                    if next == st.fluent_ui.hover {
                        false
                    } else {
                        st.fluent_ui.hover = next;
                        true
                    }
                }
            };
            if changed {
                invalidate_viewer(state);
            }
        }
    }
}

fn handle_viewer_mouseleave(state: &Rc<RefCell<ViewerState>>) {
    let changed = {
        let mut st = state.borrow_mut();
        if st.fluent_ui.hover == ViewerHover::None {
            false
        } else {
            st.fluent_ui.hover = ViewerHover::None;
            true
        }
    };
    if changed {
        invalidate_viewer(state);
    }
}

fn handle_viewer_session_change(state: &Rc<RefCell<ViewerState>>, hwnd: HWND, wparam: WPARAM) {
    if is_session_lock_event(wparam) {
        let (release_cap, modal_active) = {
            let mut st = state.borrow_mut();
            st.fluent_ui.close_popups();
            st.fluent_ui.hover = ViewerHover::None;
            st.privacy.curtain_active = true;
            st.privacy.curtain_latch = CurtainLatch::Sticky;
            st.privacy.close_mode = ViewerCloseMode::Force;
            let was_dragging = st.drag_mode != PointerDragMode::None;
            st.drag_mode = PointerDragMode::None;
            (was_dragging, st.privacy.modal_depth > 0)
        };
        if release_cap {
            // SAFETY: Releases active mouse drag capture on session lock/suspend (`EXT-32`).
            unsafe {
                let _ = ReleaseCapture();
            }
        }
        // CRT-08 / CRT-18: Full plaintext/key/media/clipboard/surface/stack wipe BEFORE
        // hibernate, session lock, screensaver, or monitor sleep (not curtain-only!).
        finalize_viewer_cleanup(state, hwnd);
        let _ = clear_any_owned_protected_clipboard(hwnd);
        if modal_active {
            state.borrow_mut().privacy.pending_close_after_modal = true;
            invalidate_viewer(state);
        } else {
            // SAFETY: Zero borrows held and `modal_depth == 0`; destroys wiped viewer HWND.
            unsafe {
                if !hwnd.is_null() && IsWindow(hwnd) != 0 {
                    let _ = DestroyWindow(hwnd);
                }
            }
        }
    }
}

fn handle_viewer_minmaxinfo(state: &Rc<RefCell<ViewerState>>, lparam: LPARAM) {
    let dpi = state.borrow().theme.dpi;
    let (min_w, min_h) = outer_viewer_size(
        scale_px(VIEWER_MIN_W, dpi),
        scale_px(VIEWER_MIN_H, dpi),
        dpi,
    );
    let mmi = lparam as *mut MINMAXINFO;
    // SAFETY: Valid `MINMAXINFO` pointer from Windows.
    if let Some(info) = unsafe { mmi.as_mut() } {
        info.ptMinTrackSize.x = min_w;
        info.ptMinTrackSize.y = min_h;
    }
}

fn handle_viewer_activate(
    state: &Rc<RefCell<ViewerState>>,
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
        let (engage, had_popup, release_cap) = {
            let mut st = state.borrow_mut();
            // Do not overwrite pre-close `curtain_active` during `DestroyWindow` teardown so parent
            // `SecureExplorerWindow` can accurately distinguish an active vs curtained child close.
            if st.privacy.closed {
                return;
            }
            let had = st.fluent_ui.privacy_open;
            st.fluent_ui.close_popups();
            st.fluent_ui.hover = ViewerHover::None;
            st.privacy.space_char_guard = SpaceCharGuard::Pass;
            let was_dragging = st.drag_mode != PointerDragMode::None;
            st.drag_mode = PointerDragMode::None;
            let is_own_modal_open = st.privacy.modal_depth > 0 && activating_is_owned_modal;
            let en = st.privacy.curtain_on_focus_loss.is_enabled();
            if en {
                st.privacy.curtain_active = true;
                if !is_own_modal_open {
                    st.privacy.curtain_latch = CurtainLatch::Sticky;
                }
                if let Some(ref media) = st.media_session {
                    media.pause_and_wipe_buffers();
                }
            }
            (en, had, was_dragging)
        };
        if release_cap {
            // SAFETY: Releases active mouse drag capture on focus loss.
            unsafe {
                let _ = ReleaseCapture();
            }
        }
        if engage {
            scrub_window_surface_black(hwnd);
            invalidate_viewer(state);
        } else if had_popup {
            invalidate_viewer(state);
        }
    } else if active_state == WA_ACTIVE && lparam != 0 {
        let deactivating = lparam as HWND;
        // SAFETY: Queries Win32 owner of the closing HWND with zero `RefCell` borrows held (`KB-11-05`).
        let deactivating_is_owned_modal =
            unsafe { !deactivating.is_null() && GetWindow(deactivating, GW_OWNER) == hwnd };
        // Restore seamlessly ONLY when returning via `WA_ACTIVE` from Viewer's own owned modal
        // dialog (`modal_depth > 0 && GW_OWNER == hwnd`) AND no sticky lock/external curtain latch
        // or deferred close fired while the modal was open (`BLK10-EXT-02`, `KB-11-05`).
        let restored = {
            let mut st = state.borrow_mut();
            if st.privacy.curtain_active
                && !st.privacy.curtain_latch.is_sticky()
                && !st.privacy.closed
                && !st.privacy.pending_close_after_modal
                && st.privacy.modal_depth > 0
                && deactivating_is_owned_modal
            {
                st.privacy.curtain_active = false;
                true
            } else {
                false
            }
        };
        if restored {
            invalidate_viewer(state);
        }
    }
}

fn handle_viewer_wm_command(state: &Rc<RefCell<ViewerState>>, wparam: WPARAM) {
    let id = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
    let code = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
    if code == u16::try_from(BN_CLICKED).unwrap_or(0) {
        handle_viewer_command(state, id);
    }
}

fn handle_viewer_lbuttonup(state: &Rc<RefCell<ViewerState>>) {
    let was_captured = {
        let mut st = state.borrow_mut();
        let active = st.drag_mode != PointerDragMode::None;
        st.drag_mode = PointerDragMode::None;
        active
    };
    if was_captured {
        // SAFETY: Paired with `SetCapture`.
        unsafe {
            let _ = ReleaseCapture();
        }
    }
}

fn dispatch_viewer_input(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> Option<LRESULT> {
    // Guard keyboard and pointer input while a modal dialog is active or after close begins
    // so queued/programmatic VK_ESCAPE or mouse events cannot bypass ViewerModalGuard (`KB-06-R3-03`).
    if matches!(
        msg,
        WM_KEYDOWN | WM_CHAR | WM_MOUSEWHEEL | WM_LBUTTONDOWN | WM_LBUTTONDBLCLK | WM_MOUSEMOVE
    ) {
        let blocked = {
            let st = state.borrow();
            st.privacy.modal_depth > 0 || st.privacy.closed
        };
        if blocked {
            return Some(0);
        }
    }
    match msg {
        WM_KEYDOWN => handle_viewer_keydown(state, u16::try_from(wparam & 0xFFFF).unwrap_or(0)),
        WM_CHAR => handle_viewer_char(state, u16::try_from(wparam & 0xFFFF).unwrap_or(0)),
        WM_MOUSEWHEEL => handle_viewer_mousewheel(state, wparam),
        WM_LBUTTONDOWN => handle_viewer_lbuttondown(state, hwnd, lparam),
        WM_LBUTTONDBLCLK => handle_viewer_lbuttondblclk(state, hwnd, lparam),
        WM_MOUSEMOVE => handle_viewer_mousemove(state, hwnd, lparam),
        WM_MOUSELEAVE => handle_viewer_mouseleave(state),
        WM_LBUTTONUP => handle_viewer_lbuttonup(state),
        _ => return None,
    }
    Some(0)
}

fn handle_viewer_close(state: &Rc<RefCell<ViewerState>>, hwnd: HWND) {
    let (close_mode, is_dirty, modal_active) = {
        let st = state.borrow();
        (
            st.privacy.close_mode,
            st.doc.is_dirty(),
            st.privacy.modal_depth > 0,
        )
    };
    if modal_active {
        if close_mode == ViewerCloseMode::Force {
            // Immediately wipe RAM/clipboard/media/title/surface/stack and defer `DestroyWindow`
            // until `ViewerModalGuard::drop` unwinds `modal_depth` to 0 (`EXT-R5-02`).
            finalize_viewer_cleanup(state, hwnd);
            state.borrow_mut().privacy.pending_close_after_modal = true;
        }
        return;
    }
    if close_mode != ViewerCloseMode::Force && is_dirty {
        let lang = state.borrow().lang();
        let discard = ask_confirm(
            state,
            viewer_ui::unsaved_title(lang),
            viewer_ui::unsaved_close_body(lang),
        );
        if !discard || state.borrow().privacy.closed {
            return;
        }
    }
    finalize_viewer_cleanup(state, hwnd);
    // SAFETY: Zero borrows held and `modal_depth == 0` before `DestroyWindow`.
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
}

fn handle_viewer_syscommand(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let sys_cmd = wparam & 0xFFF0;
    if sys_cmd == SC_SCREENSAVE_CMD || (sys_cmd == SC_MONITORPOWER_CMD && lparam != -1) {
        handle_viewer_session_change(
            state,
            hwnd,
            usize::try_from(WTS_SESSION_LOCK).unwrap_or(7) as WPARAM,
        );
    }
    // SAFETY: Forward to `DefWindowProcW` only if HWND is still alive (zero borrows held).
    unsafe {
        if !hwnd.is_null() && IsWindow(hwnd) != 0 {
            DefWindowProcW(hwnd, msg, wparam, lparam)
        } else {
            0
        }
    }
}

fn dispatch_viewer_system_message(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> Option<LRESULT> {
    match msg {
        WM_CREATE => {
            detach_ime_context(hwnd);
            Some(0)
        }
        WM_SETFOCUS => {
            detach_ime_context(hwnd);
            // SAFETY: Zero borrows held before `DefWindowProcW`.
            Some(unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) })
        }
        WM_INPUTLANGCHANGE => {
            // SAFETY: Zero borrows held before `DefWindowProcW`; re-detach IME strictly afterward
            // so input-language switches cannot re-attach an `HIMC` (`CRT11-L01`).
            let res = unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            detach_ime_context(hwnd);
            Some(res)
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
            handle_viewer_session_change(state, hwnd, wparam);
            Some(0)
        }
        WM_QUERYENDSESSION => Some(1),
        WM_ENDSESSION => {
            if wparam != 0 {
                finalize_viewer_cleanup(state, hwnd);
                let _ = clear_any_owned_protected_clipboard(hwnd);
                scrub_ui_thread_stack();
            }
            Some(0)
        }
        WM_POWERBROADCAST => {
            if wparam == PBT_APMSUSPEND_EVENT {
                handle_viewer_session_change(
                    state,
                    hwnd,
                    usize::try_from(WTS_SESSION_LOCK).unwrap_or(7) as WPARAM,
                );
            }
            Some(1)
        }
        WM_SYSCOMMAND => Some(handle_viewer_syscommand(state, hwnd, msg, wparam, lparam)),
        0x0317 | 0x0318 => {
            // CRT6-M2: Never paint live decrypted viewer content on external `WM_PRINT` /
            // `WM_PRINTCLIENT` (`PrintWindow`); return ONLY the zero-trace iconic surface.
            let mode = state.borrow().theme.mode;
            paint_zero_trace_iconic_to_hdc(hwnd, wparam as HDC, mode);
            Some(0)
        }
        _ => None,
    }
}

fn dispatch_viewer_message(
    state: &Rc<RefCell<ViewerState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(res) = dispatch_viewer_input(state, hwnd, msg, wparam, lparam) {
        return res;
    }
    if let Some(res) = dispatch_viewer_system_message(state, hwnd, msg, wparam, lparam) {
        return res;
    }
    match msg {
        WM_GETMINMAXINFO => {
            handle_viewer_minmaxinfo(state, lparam);
            0
        }
        WM_SIZE => {
            sync_viewer_layout(state);
            0
        }
        WM_DPICHANGED => {
            handle_viewer_dpichanged(state, hwnd, wparam, lparam);
            0
        }
        WM_ACTIVATE => {
            handle_viewer_activate(state, hwnd, wparam, lparam);
            0
        }
        WM_CAPTURECHANGED => {
            state.borrow_mut().drag_mode = PointerDragMode::None;
            0
        }
        WM_COMMAND => {
            handle_viewer_wm_command(state, wparam);
            0
        }
        WM_TIMER => {
            let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
            if wparam == TIMER_TICK_ID {
                handle_viewer_timer(state);
            } else if wparam == TIMER_GIF_ID {
                handle_gif_timer(state);
            } else if wparam == TIMER_MEDIA_ID {
                handle_media_timer(state);
            }
            0
        }
        WM_PAINT => {
            paint_viewer_window(state, hwnd);
            0
        }
        WM_CLOSE => {
            handle_viewer_close(state, hwnd);
            0
        }
        WM_DESTROY => {
            finalize_viewer_cleanup(state, hwnd);
            0
        }
        // SAFETY: Zero borrows held before `DefWindowProcW`.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blk10_ext08_wda_failure_banner_supersedes_routine_banners_dynamically() {
        let cfg = SecureViewerConfig::new(
            PathBuf::from("demo_wda_check.txt.tfs2"),
            LockedBytes::from_slice(b"dummy-pass"),
            ThemeMode::Light,
        );
        let state = build_initial_viewer_state(ptr::null_mut(), 96, "demo_wda_check.txt", cfg);
        {
            let mut st = state.borrow_mut();
            st.sec.capture_protected = false;
            st.set_banner_str(BannerTone::Success, "Скопировано в защищённый буфер.");
            assert_eq!(st.effective_banner().0, BannerTone::Error);
            assert!(
                st.effective_banner().1.contains("WDA_EXCLUDEFROMCAPTURE"),
                "WDA failure banner must dynamically supersede routine success banners"
            );
            assert!(
                st.shows_security_banner(),
                "WDA failure banner must remain visible even after routine banners"
            );

            st.set_banner_str(BannerTone::Accent, "Режим правки включён.");
            assert_eq!(st.effective_banner().0, BannerTone::Error);
            assert!(st.effective_banner().1.contains("WDA_EXCLUDEFROMCAPTURE"));

            // Once capture_protected is true, normal banner is surfaced again.
            st.sec.capture_protected = true;
            assert_eq!(st.effective_banner().0, BannerTone::Accent);
            assert_eq!(st.effective_banner().1.as_str(), "Режим правки включён.");
        }
    }

    #[test]
    fn crt7_l07_password_gen_gates_non_panic_commands_and_propagates_wda_on_fullscreen() {
        let cfg = SecureViewerConfig::new(
            PathBuf::from("demo_pg_gate.txt.tfs2"),
            LockedBytes::from_slice(b"dummy-pass"),
            ThemeMode::Light,
        );
        let state = build_initial_viewer_state(ptr::null_mut(), 96, "demo_pg_gate.txt", cfg);
        {
            let mut st = state.borrow_mut();
            st.sec.capture_protected = true;
            st.password_gen = Some(PasswordGenOverlay::new_with_capture_status(false, true));
        }

        // Non-panic commands (BTN_WRAP / BTN_TOPMOST / BTN_TIMEOUT / BTN_CTX_4) MUST be gated
        // while `PasswordGenOverlay` is open (`CRT7-L07`).
        let wrap_before = state.borrow().doc.word_wrap();
        let topmost_before = state.borrow().sec.topmost;
        let timeout_before = state.borrow().auto_close;
        handle_viewer_command(&state, viewer_cmd::BTN_WRAP);
        handle_viewer_command(&state, viewer_cmd::BTN_TOPMOST);
        handle_viewer_command(&state, viewer_cmd::BTN_TIMEOUT);
        handle_viewer_command(&state, viewer_cmd::BTN_CTX_4);
        {
            let st = state.borrow();
            assert_eq!(st.doc.word_wrap(), wrap_before);
            assert_eq!(st.sec.topmost, topmost_before);
            assert_eq!(st.auto_close, timeout_before);
            assert!(!st.fullscreen);
            assert!(st.password_gen.is_some());
        }

        // Fullscreen transition on a real, freshly destroyed (non-null, invalid) HWND exercises
        // `set_fullscreen` end-to-end and makes `enable_viewer_capture_protection` return `false`,
        // which MUST propagate `wda_active = false` into any active `PasswordGenOverlay`.
        let class_w = encode_wide_null_zeroizing("STATIC");
        let title_w = encode_wide_null_zeroizing("");
        // SAFETY: Creating and immediately destroying a hidden Win32 STATIC window produces a
        // non-null destroyed HWND whose `SetWindowDisplayAffinity` call deterministically fails.
        let destroyed_hwnd = unsafe {
            let h = CreateWindowExW(
                0,
                class_w.as_ptr(),
                title_w.as_ptr(),
                0,
                0,
                0,
                1,
                1,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            );
            assert!(!h.is_null(), "failed to allocate temporary STATIC HWND");
            let _ = DestroyWindow(h);
            h
        };
        state.borrow_mut().hwnd = destroyed_hwnd;
        set_fullscreen(&state, true);
        {
            let st = state.borrow();
            assert!(!st.sec.capture_protected);
            let pg_snap = st.password_gen.as_ref().expect("pg").snapshot();
            assert_eq!(
                pg_snap.preview_state,
                crate::password_gen_overlay::PasswordPreviewState::MaskedNoWda,
                "CRT7-L07: set_fullscreen must propagate capture_ok into PasswordGenOverlay::set_wda_active"
            );
        }
    }

    #[test]
    fn crt7_m4_wipe_all_secrets_clears_password_display_and_content() {
        let cfg = SecureViewerConfig::new(
            PathBuf::from("demo_wipe_order.txt.tfs2"),
            LockedBytes::from_slice(b"TopSecretMasterPass!99"),
            ThemeMode::Light,
        );
        let state = build_initial_viewer_state(ptr::null_mut(), 96, "demo_wipe_order.txt", cfg);
        {
            let mut st = state.borrow_mut();
            st.inner_display_name = Zeroizing::new(String::from("inner_secret.txt"));
            st.set_banner_str(BannerTone::Warning, "Sensitive banner");
            assert!(!st.password.is_empty());
            st.wipe_all_secrets();
            assert!(st.password.is_empty());
            assert!(st.pq_vault.is_none());
            assert!(st.display_name.is_empty());
            assert!(st.inner_display_name.is_empty());
            assert!(st.banner_text.is_empty());
        }
    }

    #[test]
    fn kb_14g_02_invalidate_viewer_and_paint_resync_banner_height_without_wm_size() {
        use windows_sys::Win32::Graphics::Gdi::{
            CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, SelectObject,
        };

        for dpi in [96u32, 144] {
            let cw = scale_px(640, dpi);
            let ch = scale_px(540, dpi);
            let cfg = SecureViewerConfig::new(
                PathBuf::from("demo_dynamic_banner.txt.tfs2"),
                LockedBytes::from_slice(b"dummy-pass"),
                ThemeMode::Light,
            );
            let state =
                build_initial_viewer_state(ptr::null_mut(), dpi, "demo_dynamic_banner.txt", cfg);
            {
                let mut st = state.borrow_mut();
                st.sec.capture_protected = true;
                st.authenticated = true;
                st.set_banner_str(BannerTone::Neutral, "");
                let input = st.layout_input(cw);
                let ctx_btns = context_button_specs(&st);
                st.rects = compute_fluent_viewer_rects(cw, ch, dpi, input, &ctx_btns);
                assert_eq!(
                    rect_h(st.rects.banner_bar),
                    0,
                    "initial healthy authenticated viewer starts with 0 px banner_bar at dpi={dpi}"
                );
            }

            // 1. Dynamic WDA failure mid-session + `invalidate_viewer()` WITHOUT `WM_SIZE` MUST
            // grow `banner_bar` from `0 px` to multi-line wrapped height (`>= scale_px(52, dpi)`).
            state.borrow_mut().sec.capture_protected = false;
            invalidate_viewer(&state);
            {
                let st = state.borrow();
                assert!(
                    rect_h(st.rects.banner_bar) >= scale_px(52, dpi),
                    "KB-14G-02: invalidate_viewer must grow banner_bar from 0 to >=2-line height without WM_SIZE at dpi={dpi}, got {}",
                    rect_h(st.rects.banner_bar)
                );
                assert!(
                    st.rects.canvas.top >= st.rects.banner_bar.bottom,
                    "canvas must shift down cleanly below grown banner_bar"
                );
            }

            // 2. Routine Warning banner update + `invalidate_viewer()` WITHOUT `WM_SIZE` grows
            // from `0 px` cleanly, and clearing restores `0 px`.
            {
                let mut st = state.borrow_mut();
                st.sec.capture_protected = true;
                st.set_banner_str(BannerTone::Neutral, "");
            }
            invalidate_viewer(&state);
            assert_eq!(
                rect_h(state.borrow().rects.banner_bar),
                0,
                "cleared neutral banner must collapse banner_bar back to 0 px"
            );

            state.borrow_mut().set_banner_str(
                BannerTone::Warning,
                "Сохранение отменено: файл TFS1 не был перезаписан без подтверждения перехода на TFS2.",
            );
            invalidate_viewer(&state);
            assert!(
                rect_h(state.borrow().rects.banner_bar) >= scale_px(52, dpi),
                "KB-14G-02: long warning banner at 640 px must grow to >=2-line height via invalidate_viewer"
            );

            // 3. `paint_viewer_surface()` direct OS repaint starting from stale `0 px` banner_bar
            // MUST also resync `st.rects.banner_bar` before painting.
            {
                let mut st = state.borrow_mut();
                st.set_banner_str(BannerTone::Neutral, "");
                let input = st.layout_input(cw);
                let ctx_btns = context_button_specs(&st);
                st.rects = compute_fluent_viewer_rects(cw, ch, dpi, input, &ctx_btns);
                assert_eq!(rect_h(st.rects.banner_bar), 0);
                st.sec.capture_protected = false;

                // SAFETY: Allocates temporary off-screen memory DC + DIB bitmap and frees them cleanly.
                unsafe {
                    let screen_dc = GetDC(ptr::null_mut());
                    assert!(!screen_dc.is_null());
                    let mem_dc = CreateCompatibleDC(screen_dc);
                    assert!(!mem_dc.is_null());
                    let bmp = CreateCompatibleBitmap(screen_dc, cw, ch);
                    assert!(!bmp.is_null());
                    let old = SelectObject(mem_dc, bmp.cast());
                    paint_viewer_surface(mem_dc, rect_xywh(0, 0, cw, ch), &mut st);
                    let _ = SelectObject(mem_dc, old);
                    let _ = DeleteObject(bmp.cast());
                    let _ = DeleteDC(mem_dc);
                    let _ = ReleaseDC(ptr::null_mut(), screen_dc);
                }
                assert!(
                    rect_h(st.rects.banner_bar) >= scale_px(52, dpi),
                    "KB-14G-02: paint_viewer_surface must resync stale 0 px banner_bar before painting at dpi={dpi}, got {}",
                    rect_h(st.rects.banner_bar)
                );
            }
        }
    }

    #[test]
    fn crt8_m1_viewer_wipe_active_content_wipes_in_ram_secrets_before_bounded_pdf_join() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        use std::sync::{Arc, Condvar, Mutex};

        let stall_gate = Arc::new((Mutex::new(false), Condvar::new()));
        let stall_bg = Arc::clone(&stall_gate);
        let aborted = Arc::new(AtomicBool::new(false));
        let owned_pdf = Arc::new(Mutex::new(Zeroizing::new(Vec::new())));

        let worker = std::thread::spawn(move || {
            let (lock, cv) = &*stall_bg;
            let mut released = lock.lock().expect("lock gate");
            while !*released {
                released = cv.wait(released).expect("wait gate");
            }
        });

        let cfg = SecureViewerConfig::new(
            PathBuf::from("secret_pdf_order.pdf.tfs2"),
            LockedBytes::from_slice(b"viewer-master-pw"),
            ThemeMode::Light,
        );
        let state = build_initial_viewer_state(ptr::null_mut(), 96, "secret_pdf_order.pdf", cfg);
        {
            let mut st = state.borrow_mut();
            st.doc
                .load_decrypted_bytes(b"LINE_ONE\nLINE_TWO\nSECRET_TEXT_MUST_WIPE_FIRST");
            assert_eq!(st.doc.line_count(), 3);
            st.search_input = Zeroizing::new(String::from("SECRET_SEARCH_QUERY"));
            st.password_gen = Some(PasswordGenOverlay::new_with_capture_status(false, true));
            st.inner_display_name = Zeroizing::new(String::from("inner_secret.pdf"));
            st.banner_text = Zeroizing::new(String::from("SECRET_BANNER"));
            st.pdf_session = Some(WinRtPdfSession::new_stalled_for_test(
                b"CRT8_M1_VIEWER_PDF_PAYLOAD",
                Arc::clone(&aborted),
                Arc::clone(&owned_pdf),
                worker,
            ));

            let started = Instant::now();
            st.wipe_active_content(false);
            let elapsed = started.elapsed();

            assert!(
                elapsed <= Duration::from_millis(1800),
                "CRT8-M1: wipe_active_content must return bounded even with stalled PDF worker, took {elapsed:?}"
            );
            assert!(st.pdf_session.is_none());
            assert!(aborted.load(AtomicOrdering::Acquire));
            assert!(owned_pdf.lock().expect("lock owned_pdf").is_empty());
            assert_eq!(st.doc.line_count(), 1);
            assert!(st.search_input.is_empty());
            assert!(st.password_gen.is_none());
            assert!(st.inner_display_name.is_empty());
            assert!(st.banner_text.is_empty());
        }

        {
            let (lock, cv) = &*stall_gate;
            let mut released = lock.lock().expect("unlock gate");
            *released = true;
            cv.notify_all();
        }
    }

    #[test]
    fn crt8_l03_fullscreen_wda_rejection_fails_closed_to_windowed_with_visible_error_banner() {
        for dpi in [96u32, 144] {
            let cw = scale_px(640, dpi);
            let ch = scale_px(540, dpi);

            // Outcome 1 (CRT9-L06): fullscreen WDA fails -> reverts to windowed -> windowed WDA
            // recovers (`true`): capture protection & password_gen re-armed AND fullscreen-revert
            // Error banner renders visibly (not shadowed by `VIEWER_WDA_FAILED_BANNER_RU`).
            let cfg_rec = SecureViewerConfig::new(
                PathBuf::from("fullscreen_wda_rec.mp4.tfs2"),
                LockedBytes::from_slice(b"dummy-pass"),
                ThemeMode::Dark,
            );
            let state_rec =
                build_initial_viewer_state(ptr::null_mut(), dpi, "fullscreen_wda_rec.mp4", cfg_rec);
            {
                let mut st = state_rec.borrow_mut();
                st.sec.capture_protected = true;
                st.fullscreen = true;
                st.password_gen = Some(PasswordGenOverlay::new_with_capture_status(false, true));
                let default_style = isize::try_from(VIEWER_WINDOW_STYLE).unwrap_or_default();
                st.saved_window_placement = Some((default_style, rect_xywh(40, 40, cw, ch)));
                let input = st.layout_input(cw);
                let ctx_btns = context_button_specs(&st);
                st.rects = compute_fluent_viewer_rects(cw, ch, dpi, input, &ctx_btns);
                assert_eq!(rect_h(st.rects.banner_bar), 0);
            }
            let mut reapply_called = false;
            apply_fullscreen_wda_result_with_reapply(
                &state_rec,
                ptr::null_mut(),
                true,
                false,
                |_| {
                    reapply_called = true;
                    true
                },
            );
            assert!(
                reapply_called,
                "CRT9-L06: windowed WDA must be re-applied after fullscreen revert"
            );
            {
                let st = state_rec.borrow();
                assert!(!st.fullscreen);
                assert!(st.saved_window_placement.is_none());
                assert!(
                    st.sec.capture_protected,
                    "CRT9-L06: capture_protected must be true when windowed WDA recovers"
                );
                assert!(st.shows_security_banner());
                let (tone, text) = st.effective_banner();
                assert_eq!(tone, BannerTone::Error);
                assert_eq!(
                    text.as_str(),
                    crate::i18n_gui::viewer_ui::wda_failed_fullscreen_revert(
                        crate::i18n_gui::active_lang()
                    ),
                    "CRT9-L06: fullscreen-revert Error banner must be visible when windowed WDA recovers, got: {}",
                    text.as_str()
                );
                assert!(
                    rect_h(st.rects.banner_bar) >= scale_px(52, dpi),
                    "CRT9-L06: fullscreen-revert Error banner must be >= 52 logical px at dpi={dpi}"
                );
            }

            // Outcome 2 (CRT8-L03 / CRT9-L06): fullscreen WDA fails -> reverts to windowed ->
            // windowed WDA ALSO remains failed (`false`): capture_protected stays honestly false
            // and persistent WDA Error banner stays visible.
            let cfg = SecureViewerConfig::new(
                PathBuf::from("fullscreen_wda.mp4.tfs2"),
                LockedBytes::from_slice(b"dummy-pass"),
                ThemeMode::Dark,
            );
            let state = build_initial_viewer_state(ptr::null_mut(), dpi, "fullscreen_wda.mp4", cfg);
            {
                let mut st = state.borrow_mut();
                st.sec.capture_protected = true;
                st.fullscreen = true;
                st.password_gen = Some(PasswordGenOverlay::new_with_capture_status(false, true));
                let default_style = isize::try_from(VIEWER_WINDOW_STYLE).unwrap_or_default();
                st.saved_window_placement = Some((default_style, rect_xywh(40, 40, cw, ch)));
                let input = st.layout_input(cw);
                let ctx_btns = context_button_specs(&st);
                st.rects = compute_fluent_viewer_rects(cw, ch, dpi, input, &ctx_btns);
                assert_eq!(rect_h(st.rects.banner_bar), 0);
            }

            apply_fullscreen_wda_result_with_reapply(&state, ptr::null_mut(), true, false, |_| {
                false
            });

            let st = state.borrow();
            assert!(
                !st.fullscreen,
                "CRT8-L03: WDA failure on fullscreen entry MUST revert fullscreen=false"
            );
            assert!(
                st.saved_window_placement.is_none(),
                "CRT8-L03: saved_window_placement must be consumed on revert"
            );
            assert!(
                !st.sec.capture_protected,
                "CRT8-L03: capture_protected must stay honestly false when windowed WDA also fails"
            );
            assert!(
                st.shows_security_banner(),
                "CRT8-L03: security banner must be visible immediately after revert"
            );
            let (tone, text) = st.effective_banner();
            assert_eq!(tone, BannerTone::Error);
            assert!(text.contains("WDA_EXCLUDEFROMCAPTURE"));
            assert!(
                rect_h(st.rects.banner_bar) >= scale_px(52, dpi),
                "CRT8-L03: visible WDA Error banner must be >= 52 logical px at dpi={dpi}, got {}",
                rect_h(st.rects.banner_bar)
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn crt11_l01_viewer_detaches_ime_blocks_wm_getobject_and_wm_ime_msgs_while_preserving_wm_char()
    {
        use crate::secure_field::{
            pump_queued_window_messages, query_ime_context_raw, ALL_BLOCKED_WM_IME_MSGS,
            WM_GETOBJECT, WM_IME_KEYDOWN,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let enc_path = dir.path().join("ime_note.txt.tfs2");
        let pw = b"Crt11L01ViewerPass#2026";
        pccryptor_core::encrypt_bytes_to_tfs2_atomic(b"Initial", &enc_path, pw, true, None)
            .expect("encrypt tfs2");

        let mut cfg =
            SecureViewerConfig::new(enc_path, LockedBytes::from_slice(pw), ThemeMode::Light);
        cfg.show_window = false;
        cfg.start_in_edit_mode = true;
        let viewer = SecureViewerWindow::create(cfg).expect("open viewer");
        let hwnd = viewer.hwnd();
        assert!(!hwnd.is_null());

        // 1. IME context detached on creation, WM_SETFOCUS, and WM_INPUTLANGCHANGE.
        assert_eq!(
            query_ime_context_raw(hwnd),
            0,
            "CRT11-L01: Viewer must have detached IME context (ImmGetContext == 0) on creation"
        );
        // SAFETY: `hwnd` is a live Viewer window on this test thread.
        unsafe {
            let _ = SendMessageW(hwnd, WM_SETFOCUS, 0, 0);
            let _ = SendMessageW(hwnd, WM_INPUTLANGCHANGE, 0, 0);
        }
        assert_eq!(
            query_ime_context_raw(hwnd),
            0,
            "CRT11-L01: Viewer must remain IME-detached after WM_SETFOCUS & WM_INPUTLANGCHANGE"
        );

        // 2. WM_GETOBJECT and all 12 WM_IME_* messages return 0, NEVER modify search/document
        //    text, and WM_IME_KEYDOWN(VK_ESCAPE) NEVER closes Viewer (`CRT12-S2-01`).
        {
            let mut st = viewer.state.borrow_mut();
            st.privacy.curtain_active = false;
            st.search_open = true;
            st.search_input.clear();
        }
        // SAFETY: `hwnd` is a live Viewer window on this test thread.
        unsafe {
            assert_eq!(SendMessageW(hwnd, WM_GETOBJECT, 0, -4isize), 0);
            for ime_msg in ALL_BLOCKED_WM_IME_MSGS {
                assert_eq!(
                    SendMessageW(hwnd, ime_msg, usize::from(b'Z'), 0),
                    0,
                    "CRT12-S2-01: Viewer must return 0 for IME message 0x{ime_msg:04X}"
                );
            }
            assert_eq!(SendMessageW(hwnd, WM_IME_KEYDOWN, 0x41, 0x001E_0001), 0);
            let _ = PostMessageW(hwnd, WM_IME_KEYDOWN, 0x41, 0x001E_0001);
            assert_eq!(
                SendMessageW(hwnd, WM_IME_KEYDOWN, usize::from(VK_ESCAPE), 0x0001_0001),
                0
            );
            let _ = PostMessageW(hwnd, WM_IME_KEYDOWN, usize::from(VK_ESCAPE), 0x0001_0001);
        }
        pump_queued_window_messages(hwnd);
        // SAFETY: Checks that blocked `WM_IME_KEYDOWN(VK_ESCAPE)` did not close the live Viewer HWND.
        let still_alive = unsafe { IsWindow(hwnd) };
        assert_ne!(
            still_alive, 0,
            "CRT12-S2-01: WM_IME_KEYDOWN(VK_ESCAPE) must NOT close SecureViewerWindow"
        );
        assert_eq!(
            viewer.state.borrow().search_input.as_str(),
            "",
            "CRT12-S2-01: WM_IME_* & queued WM_IME_KEYDOWN must NEVER enter Viewer search input"
        );

        // 3. Normal Latin & Cyrillic WM_CHAR input still works cleanly (both search & text edit).
        // SAFETY: `hwnd` is a live Viewer window on this test thread.
        unsafe {
            let _ = SendMessageW(hwnd, WM_CHAR, usize::from(b'Q'), 0);
            let _ = SendMessageW(hwnd, WM_CHAR, usize::from('Ж' as u16), 0);
        }
        assert_eq!(
            viewer.state.borrow().search_input.as_str(),
            "QЖ",
            "CRT11-L01: Normal Latin/Cyrillic WM_CHAR must continue working on Viewer"
        );

        viewer.panic_close();
    }
}
