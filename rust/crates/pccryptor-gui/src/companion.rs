use std::cell::RefCell;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pccryptor_core::{
    encrypt_age_file_atomic_with_shred, encrypt_file_to_sos_tfs1_compat_atomic_with_shred,
    encrypt_ssp1_file_atomic_with_shred, is_reparse_or_symlink, legacy_tfs1_no_mac_shred_notice,
    shred_storage_notice_short, validate_path_ancestors_no_symlinks, AgeEncryptTarget,
    ContactTrustState, CryptoError, Lang, LockedBytes, PqKeyPair, PqSuite, PqVault, PublicKeyCard,
    Ssp1EncryptOptions, VaultOwnKey, VaultPeerContact, CONTENT_TYPE_FILE,
    DEFAULT_AGE_SCRYPT_WORK_FACTOR,
};
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, InvalidateRect, UpdateWindow, HDC, PAINTSTRUCT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::DRAWITEMSTRUCT;
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetKeyState, IsWindowEnabled, SetFocus, VK_CONTROL, VK_DELETE, VK_ESCAPE,
    VK_MENU, VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetDlgItem,
    GetWindowLongPtrW, IsWindow, KillTimer, LoadCursorW, MoveWindow, PeekMessageW, PostMessageW,
    RegisterClassExW, SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    TranslateMessage, BN_CLICKED, BS_OWNERDRAW, CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW,
    CW_USEDEFAULT, GWLP_USERDATA, IDC_ARROW, MINMAXINFO, MSG, PM_REMOVE, SIZE_MINIMIZED,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SW_SHOW, WA_INACTIVE, WM_ACTIVATE, WM_APP, WM_CLOSE,
    WM_COMMAND, WM_CREATE, WM_DESTROY, WM_DPICHANGED, WM_DRAWITEM,
    WM_DWMSENDICONICLIVEPREVIEWBITMAP, WM_DWMSENDICONICTHUMBNAIL, WM_ENDSESSION, WM_ERASEBKGND,
    WM_GETMINMAXINFO, WM_KEYDOWN, WM_MOUSEWHEEL, WM_NCCREATE, WM_NCDESTROY, WM_PAINT,
    WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_SETFOCUS, WM_SIZE, WM_SYSCOMMAND, WM_TIMER,
    WM_VSCROLL, WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_CHILD, WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};
use zeroize::{Zeroize, Zeroizing};

use crate::app_icon::{
    load_app_icons, system_dpi, update_window_icons_for_dpi, DynamicWindowIcons,
};
use crate::dialogs::{confirm_yes_no, pick_open_file, pick_save_file, to_wide_null};
use crate::fluent_dib::ScrubbedDib;
use crate::fluent_widgets::{
    draw_fluent_owner_button, draw_zeroizing_text_single, draw_zeroizing_text_wrapped, inset_rect,
    install_button_hover_tracking, paint_fluent_pill, FluentAlign, FluentBtnVariant,
    OwnerButtonSpec,
};
use crate::i18n_gui::errors_ui::format_error as format_error_for_lang;
use crate::i18n_gui::{active_lang, companion_ui, companion_window_title};
use crate::layout::{
    apply_vertical_scroll_bar, compute_next_vscroll_pos, rect_h, rect_w, rect_xywh, shift_rect_y,
};
use crate::secure_field::{
    detach_ime_context, is_blocked_ime_or_uia_msg, SecurePasswordField, WM_APP_PASSWORD_CHANGED,
    WM_APP_PASSWORD_SUBMIT, WM_APP_PASSWORD_TAB, WM_APP_PASSWORD_TRUNCATED, WM_INPUTLANGCHANGE,
};
use crate::state::{BannerTone, ShredSourceOption, ThemeMode};
use crate::theme::{apply_titlebar_theme, scale_px, ThemeResources};
use crate::viewer_security::{
    any_live_security_degraded, apply_dwm_anti_peek, backdate_shared_ui_activity_for_test,
    clear_any_owned_protected_clipboard, clear_protected_clipboard_if_owned,
    compose_live_security_banner_for_lang, copy_protected_utf8, enable_viewer_capture_protection,
    is_session_lock_event, measure_wrapped_banner_box_height, paint_zero_trace_iconic_to_hdc,
    register_session_lock_watch, respond_dwm_iconic_thumbnail, respond_dwm_live_preview,
    scrub_ui_thread_stack, scrub_window_surface_black, shared_ui_idle_elapsed,
    touch_shared_ui_activity, unregister_session_lock_watch, ClipboardClearStatus,
    ClipboardReceipt,
};

/// Command IDs for [`CompanionWindow`] (exposed for live Win32 tests).
pub mod companion_cmd {
    pub const BTN_GEN_PQA: u16 = 401;
    pub const BTN_GEN_PQB: u16 = 402;
    pub const BTN_IMPORT_SSBK: u16 = 403;
    pub const BTN_EXPORT_SSBK: u16 = 404;
    pub const BTN_LOCK_VAULT: u16 = 405;
    pub const BTN_COPY_PUBKEY: u16 = 406;
    pub const BTN_COPY_FP: u16 = 407;
    pub const BTN_IMPORT_PEER: u16 = 408;
    pub const BTN_ENC_SSP: u16 = 409;
    pub const BTN_ENC_AGE: u16 = 410;
    pub const BTN_ENC_SOS_TFS1: u16 = 411;
    pub const BTN_CLOSE: u16 = 412;
    pub const FIELD_COMP_PASSWORD: u16 = 413;
    pub const BTN_CLEAR_ALL: u16 = 414;
    pub const CHK_SHRED_SOURCE: u16 = 415;
}

/// Static Russian caption for the Companion opt-in shredder toggle (OFF by default).
pub const COMP_SHRED_CHECKBOX_OFF_RU: &str = "[ ] Удалить исходный файл после проверки (шреддер)";
/// Static Russian caption for the Companion opt-in shredder toggle when enabled.
pub const COMP_SHRED_CHECKBOX_ON_RU: &str = "[✓] Удалить исходный файл после проверки (шреддер)";

/// Win32 `PBT_APMSUSPEND` power-broadcast event (`0x0004`, `EXT-12`).
const PBT_APMSUSPEND_EVENT: WPARAM = 0x0004;
/// Win32 `SC_SCREENSAVE` (`0xF140`) and `SC_MONITORPOWER` (`0xF170`) masks (`CRT-18`).
const SC_SCREENSAVE_CMD: WPARAM = 0xF140;
const SC_MONITORPOWER_CMD: WPARAM = 0xF170;

const COMP_WINDOW_STYLE: u32 = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VSCROLL;
/// Minimum logical client width (96 DPI, `DEC-009` `SPLIT-SCREEN-ALL-SCREENS`: Windows `50/50`
/// Snap & `25%` compact `640×540` with zero clipping/overlap across `96..=192` DPI).
pub const COMP_MIN_W: i32 = 640;
/// Minimum logical client height (96 DPI, `DEC-009`: adaptive vertical scroll activates cleanly
/// whenever height is below full 3-card + footer content height).
pub const COMP_MIN_H: i32 = 540;
/// Default logical client width at 96 DPI.
pub const COMP_DEF_W: i32 = 804;
/// Default logical client height at 96 DPI.
pub const COMP_DEF_H: i32 = 692;

/// Dynamically computed DPI-scaled Fluent layout rectangles for [`CompanionWindow`] (`BLK-08A`/`09B`/`10`/`DEC-009`).
#[derive(Clone, Copy)]
pub struct CompanionLayout {
    pub header: RECT,
    pub badge_wda: RECT,
    pub card_vault: RECT,
    pub vault_box: RECT,
    pub vault_divider_y: i32,
    pub card_password: RECT,
    pub pw_label: RECT,
    pub pw_field: RECT,
    pub card_encrypt: RECT,
    pub btn_row1: [RECT; 4],
    pub btn_row2: [RECT; 4],
    pub btn_row3: [RECT; 5],
    pub shred_box: RECT,
    pub chk_shred_source: RECT,
    pub shred_notice: RECT,
    pub status_bar: RECT,
    /// Full unclipped content height (`bottom_most + pad`) for adaptive `WS_VSCROLL` (`DEC-009`).
    pub content_height: i32,
}

impl CompanionLayout {
    /// Returns a copy of all layout rectangles shifted vertically by `dy` (e.g. `-scroll_y`).
    #[must_use]
    pub const fn shifted_y(self, dy: i32) -> Self {
        if dy == 0 {
            return self;
        }
        Self {
            header: shift_rect_y(self.header, dy),
            badge_wda: shift_rect_y(self.badge_wda, dy),
            card_vault: shift_rect_y(self.card_vault, dy),
            vault_box: shift_rect_y(self.vault_box, dy),
            vault_divider_y: self.vault_divider_y + dy,
            card_password: shift_rect_y(self.card_password, dy),
            pw_label: shift_rect_y(self.pw_label, dy),
            pw_field: shift_rect_y(self.pw_field, dy),
            card_encrypt: shift_rect_y(self.card_encrypt, dy),
            btn_row1: [
                shift_rect_y(self.btn_row1[0], dy),
                shift_rect_y(self.btn_row1[1], dy),
                shift_rect_y(self.btn_row1[2], dy),
                shift_rect_y(self.btn_row1[3], dy),
            ],
            btn_row2: [
                shift_rect_y(self.btn_row2[0], dy),
                shift_rect_y(self.btn_row2[1], dy),
                shift_rect_y(self.btn_row2[2], dy),
                shift_rect_y(self.btn_row2[3], dy),
            ],
            btn_row3: [
                shift_rect_y(self.btn_row3[0], dy),
                shift_rect_y(self.btn_row3[1], dy),
                shift_rect_y(self.btn_row3[2], dy),
                shift_rect_y(self.btn_row3[3], dy),
                shift_rect_y(self.btn_row3[4], dy),
            ],
            shred_box: shift_rect_y(self.shred_box, dy),
            chk_shred_source: shift_rect_y(self.chk_shred_source, dy),
            shred_notice: shift_rect_y(self.shred_notice, dy),
            status_bar: shift_rect_y(self.status_bar, dy),
            content_height: self.content_height,
        }
    }
}

const fn comp_row4(
    inner_x: i32,
    inner_w: i32,
    gap: i32,
    y: i32,
    btn_h: i32,
    compact_2x2: bool,
) -> ([RECT; 4], i32) {
    if compact_2x2 {
        let col_w = (inner_w - gap) / 2;
        let right_w = inner_w - col_w - gap;
        let y2 = y + btn_h + gap;
        let rects = [
            rect_xywh(inner_x, y, col_w, btn_h),
            rect_xywh(inner_x + col_w + gap, y, right_w, btn_h),
            rect_xywh(inner_x, y2, col_w, btn_h),
            rect_xywh(inner_x + col_w + gap, y2, right_w, btn_h),
        ];
        return (rects, y2 + btn_h);
    }
    let col_w = (inner_w - gap * 3) / 4;
    let rects = [
        rect_xywh(inner_x, y, col_w, btn_h),
        rect_xywh(inner_x + (col_w + gap), y, col_w, btn_h),
        rect_xywh(inner_x + (col_w + gap) * 2, y, col_w, btn_h),
        rect_xywh(
            inner_x + (col_w + gap) * 3,
            y,
            inner_w - (col_w + gap) * 3,
            btn_h,
        ),
    ];
    (rects, y + btn_h)
}

struct CompEncryptFooterRects {
    card_encrypt: RECT,
    btn_row3: [RECT; 5],
    shred_box: RECT,
    chk_shred_source: RECT,
    shred_notice: RECT,
    status_bar: RECT,
    content_height: i32,
}

fn compute_companion_encrypt_and_footer(
    client_w: i32,
    client_h: i32,
    c3_y: i32,
    dpi: u32,
    min_status_h_override: i32,
) -> CompEncryptFooterRects {
    let pad = scale_px(18, dpi);
    let cpad = scale_px(14, dpi);
    let gap = scale_px(8, dpi);
    let sec_gap = scale_px(10, dpi);
    let content_w = (client_w - pad * 2).max(scale_px(360, dpi));
    let inner_x = pad + cpad;
    let inner_w = (content_w - cpad * 2).max(scale_px(260, dpi));
    let compact = content_w < scale_px(700, dpi);
    let enc_h = scale_px(34, dpi);
    let col_w3 = (inner_w - gap * 2) / 3;
    let r3_y = c3_y + cpad;
    let enc0 = rect_xywh(inner_x, r3_y, col_w3, enc_h);
    let enc1 = rect_xywh(inner_x + col_w3 + gap, r3_y, col_w3, enc_h);
    let enc2 = rect_xywh(
        inner_x + (col_w3 + gap) * 2,
        r3_y,
        inner_w - (col_w3 + gap) * 2,
        enc_h,
    );

    let shred_top = enc0.bottom + scale_px(10, dpi);
    let (bx, by) = (scale_px(8, dpi), scale_px(6, dpi));
    let bw = (inner_w - bx * 2).max(scale_px(160, dpi));
    let chk_shred_source = rect_xywh(inner_x + bx, shred_top + by, bw, scale_px(30, dpi));
    let notice_h = if compact {
        scale_px(54, dpi)
    } else {
        scale_px(40, dpi)
    };
    let shred_notice = rect_xywh(
        inner_x + bx,
        chk_shred_source.bottom + scale_px(4, dpi),
        bw,
        notice_h,
    );
    let shred_box = rect_xywh(
        inner_x,
        shred_top,
        inner_w,
        (shred_notice.bottom - shred_top) + by,
    );
    let card_encrypt = rect_xywh(pad, c3_y, content_w, (shred_box.bottom - c3_y) + cpad);

    let footer_y = card_encrypt.bottom + sec_gap;
    let (clear_w, close_w) = (scale_px(106, dpi), scale_px(96, dpi));
    let base_status_h = scale_px(64, dpi).max(min_status_h_override);
    let (status_bar, clear_btn, close_btn, footer_bottom) = if compact {
        let sb = rect_xywh(pad, footer_y, content_w, base_status_h);
        let fbtn_y = sb.bottom + gap;
        let close = rect_xywh(pad + content_w - close_w, fbtn_y, close_w, enc_h);
        let clear = rect_xywh(close.left - gap - clear_w, fbtn_y, clear_w, enc_h);
        (sb, clear, close, close.bottom)
    } else {
        let footer_h = (client_h - pad - footer_y).max(base_status_h);
        let fbtn_y = footer_y + (footer_h - enc_h) / 2;
        let close = rect_xywh(pad + content_w - close_w, fbtn_y, close_w, enc_h);
        let clear = rect_xywh(close.left - gap - clear_w, fbtn_y, clear_w, enc_h);
        let sb = rect_xywh(
            pad,
            footer_y,
            (clear.left - gap - pad).max(scale_px(180, dpi)),
            footer_h,
        );
        (sb, clear, close, sb.bottom)
    };
    let content_height = footer_bottom + pad;

    CompEncryptFooterRects {
        card_encrypt,
        btn_row3: [enc0, enc1, enc2, clear_btn, close_btn],
        shred_box,
        chk_shred_source,
        shred_notice,
        status_bar,
        content_height,
    }
}

/// Returns the pixel width of `status_bar` for `(client_w, dpi)` (`CRT8-L05`).
#[must_use]
pub fn companion_status_width(client_w: i32, dpi: u32) -> i32 {
    let pad = scale_px(18, dpi);
    let gap = scale_px(8, dpi);
    let content_w = (client_w - pad * 2).max(scale_px(360, dpi));
    if content_w < scale_px(700, dpi) {
        content_w
    } else {
        let clear_w = scale_px(106, dpi);
        let close_w = scale_px(96, dpi);
        (content_w - close_w - clear_w - gap * 2).max(scale_px(180, dpi))
    }
}

/// Computes DPI-scaled Fluent 3-card + Footer rectangles for [`CompanionWindow`].
#[must_use]
pub fn compute_companion_layout(client_w: i32, client_h: i32, dpi: u32) -> CompanionLayout {
    compute_companion_layout_with_status_h(client_w, client_h, dpi, 0)
}

/// Computes DPI-scaled Fluent 3-card + Footer rectangles allowing `status_bar` to grow
/// dynamically to `min_status_h_override` for multi-line degradation warnings (`CRT8-L05`).
#[must_use]
pub fn compute_companion_layout_with_status_h(
    client_w: i32,
    client_h: i32,
    dpi: u32,
    min_status_h_override: i32,
) -> CompanionLayout {
    let pad = scale_px(18, dpi);
    let cpad = scale_px(14, dpi);
    let gap = scale_px(8, dpi);
    let sec_gap = scale_px(10, dpi);
    let content_w = (client_w - pad * 2).max(scale_px(360, dpi));
    let inner_x = pad + cpad;
    let inner_w = (content_w - cpad * 2).max(scale_px(260, dpi));
    let compact = content_w < scale_px(700, dpi);

    let badge_w = scale_px(142, dpi);
    let (header, badge_wda, header_bottom) = if compact {
        let hdr = rect_xywh(pad, pad, content_w, scale_px(30, dpi));
        let badge = rect_xywh(
            pad,
            hdr.bottom + scale_px(6, dpi),
            badge_w,
            scale_px(28, dpi),
        );
        (hdr, badge, badge.bottom)
    } else {
        let badge = rect_xywh(
            pad + content_w - badge_w,
            pad + scale_px(4, dpi),
            badge_w,
            scale_px(28, dpi),
        );
        let hdr = rect_xywh(
            pad,
            pad,
            (badge.left - pad - gap).max(scale_px(200, dpi)),
            scale_px(36, dpi),
        );
        (hdr, badge, hdr.bottom.max(badge.bottom))
    };

    // Card 1 — Хранилище PQ-ключей (VirtualLock)
    let c1_y = header_bottom + sec_gap;
    let vault_h = scale_px(if compact { 108 } else { 94 }, dpi);
    let vault_box = rect_xywh(inner_x, c1_y + cpad, inner_w, vault_h);
    let btn_h = scale_px(32, dpi);
    let (btn_row1, row1_bottom) = comp_row4(
        inner_x,
        inner_w,
        gap,
        vault_box.bottom + scale_px(8, dpi),
        btn_h,
        compact,
    );
    let vault_divider_y = row1_bottom + scale_px(8, dpi);
    let (btn_row2, row2_bottom) = comp_row4(
        inner_x,
        inner_w,
        gap,
        vault_divider_y + scale_px(9, dpi),
        btn_h,
        compact,
    );
    let card_vault = rect_xywh(pad, c1_y, content_w, (row2_bottom - c1_y) + cpad);

    // Card 2 — Пароль (.ssbk / .age / TFS1)
    let c2_y = card_vault.bottom + sec_gap;
    let pw_y = c2_y + cpad;
    let pw_lbl_w = scale_px(236, dpi);
    let pw_label = rect_xywh(
        inner_x,
        pw_y + scale_px(5, dpi),
        pw_lbl_w,
        scale_px(24, dpi),
    );
    let pw_field = rect_xywh(
        inner_x + pw_lbl_w + gap,
        pw_y,
        (inner_w - pw_lbl_w - gap).max(scale_px(120, dpi)),
        scale_px(34, dpi),
    );
    let card_password = rect_xywh(pad, c2_y, content_w, (pw_field.bottom - c2_y) + cpad);

    // Card 3 — Шифрование файла + Soft Shredder Box + Footer
    let ef = compute_companion_encrypt_and_footer(
        client_w,
        client_h,
        card_password.bottom + sec_gap,
        dpi,
        min_status_h_override,
    );

    CompanionLayout {
        header,
        badge_wda,
        card_vault,
        vault_box,
        vault_divider_y,
        card_password,
        pw_label,
        pw_field,
        card_encrypt: ef.card_encrypt,
        btn_row1,
        btn_row2,
        btn_row3: ef.btn_row3,
        shred_box: ef.shred_box,
        chk_shred_source: ef.chk_shred_source,
        shred_notice: ef.shred_notice,
        status_bar: ef.status_bar,
        content_height: ef.content_height,
    }
}
const TIMER_COMP_CLIP_ID: usize = 9401;
const TIMER_COMP_WORKER_ID: usize = 9402;
const TIMER_COMP_WORKER_MS: u32 = 50;
const TIMER_COMP_IDLE_ID: usize = 9403;
const TIMER_COMP_IDLE_MS: u32 = 500;
const COMP_IDLE_LOCK_SECS: u64 = 300;
const WM_APP_COMP_WORKER_DONE: u32 = WM_APP + 51;
const MAX_PEER_SSPK_BYTES: u64 = 1024 * 1024;

const COMP_WINDOW_CLASS: &[u16] = &[
    b'P' as u16,
    b'c' as u16,
    b'C' as u16,
    b'r' as u16,
    b'y' as u16,
    b'p' as u16,
    b't' as u16,
    b'o' as u16,
    b'r' as u16,
    b'C' as u16,
    b'o' as u16,
    b'm' as u16,
    b'p' as u16,
    b'W' as u16,
    b'n' as u16,
    b'd' as u16,
    0,
];

/// Shared in-memory `SendOtherSocials` PQ vault slot (strictly locked RAM, never written plaintext).
pub type SharedPqVault = Rc<RefCell<Option<Arc<PqVault>>>>;

/// Observable snapshot of the [`CompanionWindow`] state for diagnostics and live Win32 tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionSnapshot {
    pub capture_protected: bool,
    pub vault_unlocked: bool,
    pub own_key_count: usize,
    pub peer_count: usize,
    pub primary_pubkey_ascii: Option<String>,
    pub primary_fingerprint_ascii: Option<String>,
    pub shred_source_after_verify: ShredSourceOption,
    pub status_tone: BannerTone,
    pub status_text: String,
    pub closed: bool,
}

/// Generates a new PQ keypair (`PQ-A` or `PQ-B`), inserts it into `vault_slot`, and atomically
/// saves the encrypted `.ssbk` backup if `save_path` is provided.
///
/// # Errors
/// Returns [`CryptoError`] on RNG, vault serialization, or atomic I/O failure.
pub fn generate_pq_key_in_vault(
    vault_slot: &SharedPqVault,
    suite: PqSuite,
    alias: &str,
    save_path: Option<(&Path, &[u8], bool)>,
) -> Result<PublicKeyCard, CryptoError> {
    let kp = PqKeyPair::generate(suite)?;
    let card = kp.public_card().clone();
    let now_ms = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(0);

    let mut next_vault = clone_or_empty_vault(vault_slot);
    next_vault.own_keys.push(VaultOwnKey {
        alias: alias.to_owned(),
        created_at_epoch_ms: now_ms,
        keypair: kp,
    });
    if let Some((path, password, overwrite)) = save_path {
        let _ = next_vault.export_ssbk_atomic(path, password, overwrite)?;
    }
    *vault_slot.borrow_mut() = Some(Arc::new(next_vault));
    Ok(card)
}

/// Imports and unlocks an encrypted `.ssbk` backup strictly into RAM (`SharedPqVault`).
///
/// # Errors
/// Returns [`CryptoError`] on wrong password, tampered `.ssbk`, or I/O error.
pub fn unlock_ssbk_vault(
    vault_slot: &SharedPqVault,
    path: &Path,
    password: &[u8],
) -> Result<(usize, usize), CryptoError> {
    let vault = PqVault::import_ssbk(path, password)?;
    let counts = (vault.own_keys.len(), vault.peers.len());
    *vault_slot.borrow_mut() = Some(Arc::new(vault));
    Ok(counts)
}

/// Exports the currently unlocked in-memory vault atomically to a password-encrypted `.ssbk` file.
///
/// # Errors
/// Returns [`CryptoError`] if the vault is locked or atomic save fails.
pub fn export_unlocked_ssbk_vault(
    vault_slot: &SharedPqVault,
    path: &Path,
    password: &[u8],
    overwrite: bool,
) -> Result<u64, CryptoError> {
    let vault = vault_slot
        .borrow()
        .clone()
        .ok_or(CryptoError::NoMatchingKey)?;
    vault.export_ssbk_atomic(path, password, overwrite)
}

fn open_regular_sspk_no_follow(path: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Win32 `FILE_FLAG_OPEN_REPARSE_POINT`: prevents CreateFileW from silently traversing a
        // TOCTOU-swapped leaf symlink/reparse point (`EXT-R5-04`).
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

/// Imports a peer public key card (`.sspk` binary or `SOSPK1:` ASCII) into the in-memory vault.
///
/// Enforces ancestor symlink/NTFS-junction rejection (`validate_path_ancestors_no_symlinks`) and
/// `FILE_FLAG_OPEN_REPARSE_POINT` handle verification (`EXT-R5-04`).
///
/// # Errors
/// Returns [`CryptoError`] on symlink/junction, I/O, or malformed `SSPK1` key card.
pub fn import_peer_sspk_file(
    vault_slot: &SharedPqVault,
    path: &Path,
    alias: &str,
) -> Result<PublicKeyCard, CryptoError> {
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
    let file = open_regular_sspk_no_follow(path)?;
    let fmeta = file.metadata()?;
    if is_reparse_or_symlink(&fmeta) {
        return Err(CryptoError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    if !fmeta.is_file() {
        return Err(CryptoError::NotARegularFile);
    }
    if fmeta.len() > MAX_PEER_SSPK_BYTES {
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: fmeta.len(),
            limit_bytes: MAX_PEER_SSPK_BYTES,
        });
    }
    let cap = usize::try_from(fmeta.len().min(MAX_PEER_SSPK_BYTES))
        .map_err(|_| CryptoError::SizeOverflow)?;
    let mut raw = Zeroizing::new(Vec::with_capacity(cap));
    file.take(MAX_PEER_SSPK_BYTES.saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_PEER_SSPK_BYTES {
        raw.zeroize();
        return Err(CryptoError::MemoryLimitExceeded {
            size_bytes: raw.len() as u64,
            limit_bytes: MAX_PEER_SSPK_BYTES,
        });
    }
    let card = PublicKeyCard::decode_sspk1_auto(&raw)?;
    let now_ms = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(0);
    let mut next_vault = clone_or_empty_vault(vault_slot);
    next_vault.peers.push(VaultPeerContact {
        contact_id: card.key_id_hex(),
        display_name: alias.to_owned(),
        card: card.clone(),
        trust_state: ContactTrustState::Unverified,
        previous_fingerprint_hex: None,
        updated_at_epoch_ms: now_ms,
    });
    *vault_slot.borrow_mut() = Some(Arc::new(next_vault));
    Ok(card)
}

/// Encrypts `source` atomically into `.ssp` for all peer contacts (or own keys if no peers imported).
///
/// # Errors
/// Returns [`CryptoError`] if no recipient keys exist or encryption fails.
pub fn encrypt_file_to_ssp_with_vault(
    vault_slot: &SharedPqVault,
    source: &Path,
    dest: &Path,
    overwrite: bool,
) -> Result<usize, CryptoError> {
    encrypt_file_to_ssp_with_vault_and_shred(vault_slot, source, dest, overwrite, false)
}

/// Encrypts `source` atomically into `.ssp` with opt-in post-AEAD-verification source shredding.
///
/// # Errors
/// Returns [`CryptoError`] if no recipient keys exist, encryption fails, or verification/shred fails.
pub fn encrypt_file_to_ssp_with_vault_and_shred(
    vault_slot: &SharedPqVault,
    source: &Path,
    dest: &Path,
    overwrite: bool,
    delete_source_after_verify: bool,
) -> Result<usize, CryptoError> {
    let vault = vault_slot
        .borrow()
        .clone()
        .ok_or(CryptoError::NoMatchingKey)?;
    encrypt_file_to_ssp_with_arc_vault(
        &vault,
        source,
        dest,
        overwrite,
        delete_source_after_verify,
        None,
    )
}

fn encrypt_file_to_ssp_with_arc_vault(
    vault: &PqVault,
    source: &Path,
    dest: &Path,
    overwrite: bool,
    delete_source_after_verify: bool,
    cancel: Option<&AtomicBool>,
) -> Result<usize, CryptoError> {
    let mut cards: Vec<&PublicKeyCard> = vault.peers.iter().map(|p| &p.card).collect();
    if cards.is_empty() {
        cards = vault
            .own_keys
            .iter()
            .map(|k| k.keypair.public_card())
            .collect();
    }
    if cards.is_empty() {
        return Err(CryptoError::NoMatchingKey);
    }
    let fname = source.file_name().map_or_else(
        || String::from("file.bin"),
        |n| n.to_string_lossy().into_owned(),
    );
    let opts = Ssp1EncryptOptions {
        recipients: &cards,
        content_type: CONTENT_TYPE_FILE,
        include_recipient_hint: true,
        filename: &fname,
        mime_type: "application/octet-stream",
        overwrite,
    };
    encrypt_ssp1_file_atomic_with_shred(source, dest, &opts, delete_source_after_verify, cancel)?;
    Ok(cards.len())
}

fn clone_or_empty_vault(vault_slot: &SharedPqVault) -> PqVault {
    let Some(existing) = vault_slot.borrow().clone() else {
        return PqVault::default();
    };
    let mut out = PqVault {
        own_keys: Vec::with_capacity(existing.own_keys.len()),
        peers: existing.peers.clone(),
        replay_cache: existing.replay_cache.clone(),
    };
    for own in &existing.own_keys {
        if let Ok(kp) =
            PqKeyPair::from_seed_slice(own.keypair.suite(), own.keypair.seed_locked().as_array())
        {
            out.own_keys.push(VaultOwnKey {
                alias: own.alias.clone(),
                created_at_epoch_ms: own.created_at_epoch_ms,
                keypair: kp,
            });
        }
    }
    out
}

#[derive(Clone, Copy)]
struct CompHwnds {
    gen_pqa: HWND,
    gen_pqb: HWND,
    import_ssbk: HWND,
    export_ssbk: HWND,
    lock_vault: HWND,
    copy_pub: HWND,
    copy_fp: HWND,
    import_peer: HWND,
    enc_ssp: HWND,
    enc_age: HWND,
    enc_sos_tfs1: HWND,
    clear_btn: HWND,
    close_btn: HWND,
    chk_shred_source: HWND,
}

struct CompControls {
    hwnds: CompHwnds,
    field_pw: SecurePasswordField,
}

impl Default for CompanionLayout {
    fn default() -> Self {
        compute_companion_layout(COMP_DEF_W, COMP_DEF_H, 96)
    }
}

/// Optional confirmation prompt hook for [`CompanionWindow`] (used in live Win32 tests).
pub type CompanionConfirmFn = Box<dyn Fn(&str, &str) -> bool>;
type SharedCompConfirmFn = Rc<dyn Fn(&str, &str) -> bool>;

enum CompWorkerOutcome {
    ImportSsbk(Result<PqVault, CryptoError>),
    ExportSsbk(Result<u64, CryptoError>),
    EncryptSsp {
        shred: bool,
        res: Result<usize, CryptoError>,
    },
    EncryptAge {
        shred: bool,
        res: Result<u64, CryptoError>,
    },
    EncryptSosTfs1 {
        shred: bool,
        res: Result<u64, CryptoError>,
    },
}

struct CompWorkerState {
    cancel: Arc<AtomicBool>,
    start_lock_epoch: u64,
    result: Arc<Mutex<Option<CompWorkerOutcome>>>,
    handle: Option<JoinHandle<()>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompLastOpStatus {
    IdleOrFailed,
    Succeeded,
}

impl CompLastOpStatus {
    const fn is_succeeded(self) -> bool {
        matches!(self, Self::Succeeded)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CompLifecycle {
    Open,
    PendingCloseAfterModal,
    Closed,
}

struct CompState {
    hwnd: HWND,
    hinstance: HINSTANCE,
    theme: ThemeResources,
    dynamic_icons: DynamicWindowIcons,
    vault_slot: SharedPqVault,
    source_path: PathBuf,
    controls: Option<CompControls>,
    layout: CompanionLayout,
    scroll_y: i32,
    content_height: i32,
    last_status_min_h: i32,
    in_status_resync: bool,
    capture_protected: bool,
    shred_source_after_verify: bool,
    confirm_prompt: Option<SharedCompConfirmFn>,
    status_tone: BannerTone,
    status_text: String,
    clipboard_receipt: Option<ClipboardReceipt>,
    modal_depth: usize,
    lock_epoch: u64,
    worker: Option<CompWorkerState>,
    last_op_status: CompLastOpStatus,
    lifecycle: CompLifecycle,
    last_activity: Instant,
}

impl CompState {
    const fn lang(&self) -> Lang {
        self.theme.lang
    }

    const fn is_worker_active(&self) -> bool {
        self.worker.is_some()
    }

    const fn is_closed(&self) -> bool {
        matches!(self.lifecycle, CompLifecycle::Closed)
    }

    const fn is_closing_or_closed(&self) -> bool {
        !matches!(self.lifecycle, CompLifecycle::Open)
    }

    const fn is_busy(&self) -> bool {
        self.is_closing_or_closed() || self.modal_depth > 0 || self.is_worker_active()
    }

    const fn is_aborted_since(&self, start_lock_epoch: u64) -> bool {
        self.is_closing_or_closed() || self.lock_epoch != start_lock_epoch
    }

    fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
        touch_shared_ui_activity();
    }

    fn set_status(&mut self, tone: BannerTone, text: &str) {
        let (composed_tone, composed_text) =
            compose_live_security_banner_for_lang(tone, text, self.lang());
        self.status_tone = composed_tone;
        self.status_text = composed_text;
    }

    fn set_status_owned(&mut self, tone: BannerTone, text: String) {
        if tone != BannerTone::Error && any_live_security_degraded() {
            let (composed_tone, composed_text) =
                compose_live_security_banner_for_lang(tone, &text, self.lang());
            self.status_tone = composed_tone;
            self.status_text = composed_text;
        } else {
            self.status_tone = tone;
            self.status_text = text;
        }
    }

    /// Dynamically composes the companion status bar so WDA rejection and any runtime
    /// `VirtualLock` / Process-or-Thread DACL / startup-mitigation degradation persist across
    /// every non-Error companion status update (`CRT7-L05`).
    fn effective_status(&self) -> (BannerTone, String) {
        let lang = self.lang();
        if self.status_tone == BannerTone::Error {
            return (BannerTone::Error, self.status_text.clone());
        }
        if !self.capture_protected {
            let trimmed = self.status_text.trim();
            let wda_msg = companion_ui::wda_failed_status(lang);
            let base = if trimmed.contains("WDA_EXCLUDEFROMCAPTURE") {
                trimmed.to_owned()
            } else if trimmed.is_empty() {
                String::from(wda_msg)
            } else {
                format!("{wda_msg} • {trimmed}")
            };
            return compose_live_security_banner_for_lang(BannerTone::Warning, &base, lang);
        }
        compose_live_security_banner_for_lang(self.status_tone, &self.status_text, lang)
    }

    fn has_idle_lockable_secrets(&self) -> bool {
        let has_pw = self
            .controls
            .as_ref()
            .is_some_and(|c| c.field_pw.byte_len() > 0);
        has_pw || self.vault_slot.borrow().is_some() || self.clipboard_receipt.is_some()
    }
}

struct CompModalGuard {
    state: Rc<RefCell<CompState>>,
}

impl CompModalGuard {
    fn enter(state: &Rc<RefCell<CompState>>) -> Option<Self> {
        {
            let mut st = state.borrow_mut();
            if st.is_busy() {
                return None;
            }
            st.modal_depth = st.modal_depth.saturating_add(1);
        }
        sync_comp_enabled_state(state);
        Some(Self {
            state: Rc::clone(state),
        })
    }
}

impl Drop for CompModalGuard {
    fn drop(&mut self) {
        let close_hwnd = {
            let mut st = self.state.borrow_mut();
            st.modal_depth = st.modal_depth.saturating_sub(1);
            if st.modal_depth == 0 && st.lifecycle == CompLifecycle::PendingCloseAfterModal {
                Some(st.hwnd)
            } else {
                None
            }
        };
        if let Some(hwnd) = close_hwnd {
            if !hwnd.is_null() {
                // SAFETY: Posts deferred `WM_CLOSE` once `modal_depth` unwinds to 0 with zero
                // `RefCell` borrows held so owner HWND is never torn down mid-modal (`EXT-R3-03`).
                unsafe {
                    if IsWindow(hwnd) != 0 {
                        let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    }
                }
            }
            return;
        }
        sync_comp_enabled_state(&self.state);
    }
}

fn apply_initial_comp_dpi(hwnd: HWND, state: &Rc<RefCell<CompState>>, capture_ok: bool) {
    // SAFETY: Query monitor DPI for `hwnd`.
    let actual_dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    let (need_dpi_resize, old_theme) = {
        let mut st = state.borrow_mut();
        let lang = st.lang();
        st.capture_protected = capture_ok;
        if !capture_ok {
            // CRT-29: Fail-closed warning & reveal block when WDA_EXCLUDEFROMCAPTURE fails.
            st.set_status(BannerTone::Warning, companion_ui::wda_failed_status(lang));
        } else if any_live_security_degraded() {
            // CRT-01 / CRT5-01 / CRT6-L02 / CRT6-L05: Independently compose all active
            // VirtualLock, Process/Thread DACL, and startup-mitigation warnings.
            st.set_status(BannerTone::Warning, "");
        }
        if actual_dpi == st.theme.dpi {
            (false, None)
        } else {
            let mode = st.theme.mode;
            let prev = core::mem::replace(
                &mut st.theme,
                ThemeResources::new_for_lang(mode, actual_dpi, lang),
            );
            let palette = st.theme.palette;
            let font_body = st.theme.font_body;
            if let Some(ref c) = st.controls {
                c.field_pw.apply_theme(palette, font_body, actual_dpi);
            }
            (true, Some(prev))
        }
    };
    // Drop previous `ThemeResources` strictly AFTER child controls detached (`EXT-06`).
    drop(old_theme);
    if need_dpi_resize {
        let (scaled_w, scaled_h) = outer_comp_size(
            scale_px(COMP_DEF_W, actual_dpi),
            scale_px(COMP_DEF_H, actual_dpi),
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
}

struct CompCreateInit {
    state: Option<Rc<RefCell<CompState>>>,
}

/// Hardened native Win32 `SendOtherSocials` PC Companion window (`WDA_EXCLUDEFROMCAPTURE`,
/// `VirtualLock` password field, in-memory `PqVault`, `.ssp` / `.age` / opt-in `sos-tfs1`).
pub struct CompanionWindow {
    hwnd: HWND,
    state: Rc<RefCell<CompState>>,
}

impl CompanionWindow {
    /// Creates and optionally shows the hardened `SendOtherSocials` PC Companion window using the
    /// active GUI locale.
    ///
    /// # Errors
    /// Returns a localized error message if Win32 window creation fails.
    pub fn create(
        vault_slot: SharedPqVault,
        source_path: PathBuf,
        theme_mode: ThemeMode,
        show_window: bool,
    ) -> Result<Self, String> {
        Self::create_with_lang(
            vault_slot,
            source_path,
            theme_mode,
            active_lang(),
            show_window,
        )
    }

    /// Creates and optionally shows the hardened `SendOtherSocials` PC Companion window pinned to
    /// explicit `lang`.
    ///
    /// # Errors
    /// Returns a localized error message if Win32 window creation fails.
    pub fn create_with_lang(
        vault_slot: SharedPqVault,
        source_path: PathBuf,
        theme_mode: ThemeMode,
        lang: Lang,
        show_window: bool,
    ) -> Result<Self, String> {
        // SAFETY: Current executable module handle.
        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        SecurePasswordField::register_class(hinstance);
        register_comp_class(hinstance);

        let initial_dpi = 96u32;
        let state = Rc::new(RefCell::new(CompState {
            hwnd: ptr::null_mut(),
            hinstance,
            theme: ThemeResources::new_for_lang(theme_mode, initial_dpi, lang),
            dynamic_icons: DynamicWindowIcons::default(),
            vault_slot,
            source_path,
            controls: None,
            layout: CompanionLayout::default(),
            scroll_y: 0,
            content_height: 0,
            last_status_min_h: 0,
            in_status_resync: false,
            capture_protected: false,
            shred_source_after_verify: false,
            confirm_prompt: None,
            status_tone: BannerTone::Neutral,
            status_text: String::from(companion_ui::initial_status(lang)),
            clipboard_receipt: None,
            modal_depth: 0,
            lock_epoch: 0,
            worker: None,
            last_op_status: CompLastOpStatus::IdleOrFailed,
            lifecycle: CompLifecycle::Open,
            last_activity: {
                touch_shared_ui_activity();
                Instant::now()
            },
        }));
        let mut init = CompCreateInit {
            state: Some(Rc::clone(&state)),
        };

        let title_w = to_wide_null(companion_window_title(lang));
        let (outer_w, outer_h) = outer_comp_size(COMP_DEF_W, COMP_DEF_H, initial_dpi);

        // SAFETY: `init` remains alive across synchronous `CreateWindowExW`.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                COMP_WINDOW_CLASS.as_ptr(),
                title_w.as_ptr(),
                COMP_WINDOW_STYLE,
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
            return Err(String::from(companion_ui::err_create_window(lang)));
        }

        detach_ime_context(hwnd);
        let capture_ok = enable_viewer_capture_protection(hwnd);
        let _ = apply_dwm_anti_peek(hwnd);
        let _ = register_session_lock_watch(hwnd);
        apply_initial_comp_dpi(hwnd, &state, capture_ok);
        apply_titlebar_theme(hwnd, theme_mode);
        sync_comp_layout(&state);

        if show_window {
            // SAFETY: Shows the already capture-protected companion window.
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = UpdateWindow(hwnd);
                let _ = SetFocus(hwnd);
            }
        }
        // KB-14I-01: Harden any `LdrpThreadPool` (`SKIP_THREAD_ATTACH`) workers spawned during Companion init.
        let _ = pccryptor_core::sweep_process_threads_dacl();
        Ok(Self { hwnd, state })
    }

    /// Live-switches the Companion window locale (fonts, OS title, child captions, neutral banner).
    pub fn set_language(&self, new_lang: Lang) {
        apply_comp_language(&self.state, new_lang);
    }

    /// Returns the active GUI locale stored in this Companion window.
    #[must_use]
    pub fn current_lang(&self) -> Lang {
        self.state.borrow().lang()
    }

    /// Returns the native Win32 handle of this `CompanionWindow`.
    #[must_use]
    pub const fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Renders the companion client surface directly into a caller-provided GDI `HDC` for
    /// in-process visual verification suites (`CRT6-M2`), without exposing client pixels through
    /// external Win32 `WM_PRINT` / `WM_PRINTCLIENT` messages.
    ///
    /// # Safety
    /// `hdc` must be a valid writable Win32 GDI device context matching the window client bounds.
    pub unsafe fn render_client_to_hdc(&self, hdc: HDC) {
        paint_comp_to_hdc(&self.state, self.hwnd, hdc);
    }

    /// Returns the HWND of the companion's locked `SecurePasswordField` (for live Win32 tests).
    #[must_use]
    pub fn password_field_hwnd(&self) -> Option<HWND> {
        self.state
            .borrow()
            .controls
            .as_ref()
            .map(|c| c.field_pw.hwnd())
    }

    /// Returns the HWND of child button `id` (`companion_cmd::*`, for live Win32 tests).
    #[must_use]
    pub fn button_hwnd(&self, id: u16) -> Option<HWND> {
        if self.hwnd.is_null() {
            return None;
        }
        // SAFETY: Queries live child control handle by ID on the owning UI thread.
        let ctl = unsafe { GetDlgItem(self.hwnd, i32::from(id)) };
        if ctl.is_null() {
            None
        } else {
            Some(ctl)
        }
    }

    /// Returns a read-only observable snapshot for diagnostics and live Win32 tests.
    #[must_use]
    pub fn snapshot(&self) -> CompanionSnapshot {
        let st = self.state.borrow();
        let (unlocked, own_cnt, peer_cnt, pk, fp) =
            st.vault_slot
                .borrow()
                .as_ref()
                .map_or((false, 0, 0, None, None), |v| {
                    let first = v.own_keys.first().map(|k| k.keypair.public_card());
                    (
                        true,
                        v.own_keys.len(),
                        v.peers.len(),
                        first.map(PublicKeyCard::encode_sspk1_ascii),
                        first.map(PublicKeyCard::encode_ssfp1_ascii),
                    )
                });
        let (status_tone, status_text) = st.effective_status();
        CompanionSnapshot {
            capture_protected: st.capture_protected,
            vault_unlocked: unlocked,
            own_key_count: own_cnt,
            peer_count: peer_cnt,
            primary_pubkey_ascii: pk,
            primary_fingerprint_ascii: fp,
            shred_source_after_verify: ShredSourceOption::from_bool(st.shred_source_after_verify),
            status_tone,
            status_text,
            closed: st.is_closed(),
        }
    }

    /// Installs a custom confirmation hook for live Win32 tests (bypassing blocking `MessageBoxW`).
    pub fn set_confirm_prompt(&self, prompt: Option<CompanionConfirmFn>) {
        self.state.borrow_mut().confirm_prompt = prompt.map(Rc::from);
    }

    /// Returns whether a nested Win32 modal dialog is currently active on this Companion window.
    #[must_use]
    pub fn is_modal_active(&self) -> bool {
        self.state.borrow().modal_depth > 0
    }

    /// Starts background Companion `.ssbk` import from `src` (`EXT-R3-02`, cancellable PBKDF2).
    #[must_use]
    pub fn start_import_ssbk_from(&self, src: &Path) -> bool {
        start_comp_import_ssbk(&self.state, self.hwnd, src)
    }

    /// Executes Companion `.ssbk` import from `src` on the background worker and waits for completion.
    #[must_use]
    pub fn execute_import_ssbk_from(&self, src: &Path) -> bool {
        if !self.start_import_ssbk_from(src) {
            return false;
        }
        let _ = self.wait_for_worker(Duration::from_secs(60));
        self.state.borrow().last_op_status.is_succeeded()
    }

    /// Starts background Companion `.ssbk` export to `dst` after overwrite confirmation (`EXT-05..07`).
    #[must_use]
    pub fn start_export_ssbk_to(&self, dst: &Path) -> bool {
        start_comp_export_ssbk(&self.state, self.hwnd, dst)
    }

    /// Executes Companion `.ssbk` export to `dst` on the background worker and waits for completion.
    #[must_use]
    pub fn execute_export_ssbk_to(&self, dst: &Path) -> bool {
        if !self.start_export_ssbk_to(dst) {
            return false;
        }
        let _ = self.wait_for_worker(Duration::from_secs(60));
        self.state.borrow().last_op_status.is_succeeded()
    }

    /// Starts background Companion `.ssp` encryption to `(src, dst)` (`EXT-05..07`).
    #[must_use]
    pub fn start_encrypt_ssp_to(&self, src: &Path, dst: &Path) -> bool {
        start_comp_encrypt_ssp(&self.state, self.hwnd, src, dst)
    }

    /// Executes Companion `.ssp` encryption to an explicit `(src, dst)` on the background worker
    /// and waits for completion via the live Win32 message loop.
    #[must_use]
    pub fn execute_encrypt_ssp_to(&self, src: &Path, dst: &Path) -> bool {
        if !self.start_encrypt_ssp_to(src, dst) {
            return false;
        }
        let _ = self.wait_for_worker(Duration::from_secs(60));
        self.state.borrow().last_op_status.is_succeeded()
    }

    /// Starts background Companion `.age` passphrase encryption to `(src, dst)` (`EXT-05..07`).
    #[must_use]
    pub fn start_encrypt_age_to(&self, src: &Path, dst: &Path) -> bool {
        start_comp_encrypt_age(&self.state, self.hwnd, src, dst)
    }

    /// Executes Companion `.age` passphrase encryption to an explicit `(src, dst)` on the
    /// background worker and waits for completion via the live Win32 message loop.
    #[must_use]
    pub fn execute_encrypt_age_to(&self, src: &Path, dst: &Path) -> bool {
        if !self.start_encrypt_age_to(src, dst) {
            return false;
        }
        let _ = self.wait_for_worker(Duration::from_secs(60));
        self.state.borrow().last_op_status.is_succeeded()
    }

    /// Starts background Companion `SendOtherSocials TFS1` encryption to `(src, dst)` (`EXT-05..07`).
    #[must_use]
    pub fn start_encrypt_sos_tfs1_to(&self, src: &Path, dst: &Path) -> bool {
        start_comp_encrypt_sos_tfs1(&self.state, self.hwnd, src, dst)
    }

    /// Executes Companion `SendOtherSocials TFS1` encryption to an explicit `(src, dst)` on the
    /// background worker and waits for completion via the live Win32 message loop.
    #[must_use]
    pub fn execute_encrypt_sos_tfs1_to(&self, src: &Path, dst: &Path) -> bool {
        if !self.start_encrypt_sos_tfs1_to(src, dst) {
            return false;
        }
        let _ = self.wait_for_worker(Duration::from_secs(60));
        self.state.borrow().last_op_status.is_succeeded()
    }

    /// Returns whether a Companion background crypto/export worker is currently running.
    #[must_use]
    pub fn is_worker_running(&self) -> bool {
        self.state.borrow().is_worker_active()
    }

    /// Returns whether Companion currently has an active worker, open modal, or is closing.
    #[must_use]
    pub(crate) fn is_busy(&self) -> bool {
        self.state.borrow().is_busy()
    }

    /// Returns whether Companion holds password, unlocked PQ vault, or protected clipboard state.
    #[must_use]
    pub(crate) fn has_idle_lockable_secrets(&self) -> bool {
        self.state.borrow().has_idle_lockable_secrets()
    }

    /// Requests cooperative cancellation of the currently active Companion background worker.
    pub fn cancel_worker(&self) {
        cancel_comp_worker(&self.state);
    }

    /// Dispatches `WM_WTSSESSION_CHANGE(WTS_SESSION_LOCK)` to the live Companion window (`EXT-R3-03`),
    /// wiping passwords, PQ keys, clipboard, and synchronously joining any active background worker.
    pub fn notify_session_lock(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK = 0x7`) to live HWND.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
            }
        }
    }

    /// Simulates `WM_WTSSESSION_CHANGE(WTS_SESSION_LOCK)` on the live Companion window (`EXT-05`).
    pub fn trigger_session_lock(&self) {
        self.notify_session_lock();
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

    /// Pumps Win32 messages until the active Companion background worker finishes or `timeout` elapses.
    #[must_use]
    pub fn wait_for_worker(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.is_worker_running() && Instant::now() < deadline {
            self.pump_pending_messages();
            poll_comp_worker_once(&self.state, self.hwnd);
            if !self.is_worker_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.pump_pending_messages();
        !self.is_worker_running()
    }

    /// Triggers a Companion command (`companion_cmd::*`) via real Win32 `WM_COMMAND`.
    pub fn click_command(&self, id: u16) {
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches `WM_COMMAND` to live window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_COMMAND, usize::from(id), 0);
                }
            }
        }
    }

    /// Types password characters into the companion's locked `SecurePasswordField`.
    pub fn type_password(&self, text: &str) {
        let pw_hwnd = self
            .state
            .borrow()
            .controls
            .as_ref()
            .map(|c| c.field_pw.hwnd());
        if let Some(h) = pw_hwnd {
            for ch in text.chars() {
                SecurePasswordField::send_char_to_hwnd(h, ch);
            }
        }
    }

    /// Returns current byte length stored in the companion's locked password field.
    #[must_use]
    pub fn password_byte_len(&self) -> usize {
        self.state
            .borrow()
            .controls
            .as_ref()
            .map_or(0, |c| c.field_pw.byte_len())
    }

    /// Sets whether characters in the companion's locked password field are revealed (`EXT-P2-11`, `CRT-29`).
    pub fn set_password_revealed(&self, revealed: bool) {
        let blocked_by_wda = {
            let mut st = self.state.borrow_mut();
            st.touch_activity();
            if revealed && !st.capture_protected {
                true
            } else {
                if let Some(ref c) = st.controls {
                    c.field_pw.set_revealed(revealed);
                }
                false
            }
        };
        if blocked_by_wda {
            let lang = self.state.borrow().lang();
            // CRT9-L08: Route through `set_comp_status` so dynamic status-bar layout resync runs.
            set_comp_status(
                &self.state,
                BannerTone::Warning,
                String::from(companion_ui::reveal_blocked_wda(lang)),
            );
        }
    }

    /// Returns whether characters in the companion's locked password field are currently revealed.
    #[must_use]
    pub fn is_password_revealed(&self) -> bool {
        self.state
            .borrow()
            .controls
            .as_ref()
            .is_some_and(|c| c.field_pw.is_revealed())
    }

    /// Returns whether the companion window currently holds an active protected clipboard receipt.
    #[must_use]
    pub fn has_clipboard_receipt(&self) -> bool {
        self.state.borrow().clipboard_receipt.is_some()
    }

    /// Returns whether the companion window's remembered source path is empty.
    #[must_use]
    pub fn source_path_is_empty(&self) -> bool {
        self.state.borrow().source_path.as_os_str().is_empty()
    }

    /// Returns whether the child button `id` (`companion_cmd::*`) is currently enabled.
    #[must_use]
    pub fn is_button_enabled(&self, id: u16) -> bool {
        if self.hwnd.is_null() {
            return false;
        }
        // SAFETY: Queries child button enabled state on owning UI thread.
        unsafe {
            let ctl = GetDlgItem(self.hwnd, i32::from(id));
            !ctl.is_null() && IsWindowEnabled(ctl) != 0
        }
    }

    /// Returns current window DPI stored in companion theme resources.
    #[must_use]
    pub fn current_dpi(&self) -> u32 {
        self.state.borrow().theme.dpi
    }

    /// Sends a real Win32 `WM_SIZE(SIZE_MINIMIZED)` to verify password scrubbing on minimize.
    pub fn trigger_minimize(&self) {
        if !self.hwnd.is_null() {
            // SAFETY: Dispatches `WM_SIZE` with `SIZE_MINIMIZED` to live companion window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(
                        self.hwnd,
                        WM_SIZE,
                        usize::try_from(SIZE_MINIMIZED).unwrap_or(1),
                        0,
                    );
                }
            }
        }
    }

    /// Forces clipboard timer expiry and triggers `WM_TIMER` (for deterministic auto-clear tests).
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
                    let _ = SendMessageW(self.hwnd, WM_TIMER, TIMER_COMP_CLIP_ID, 0);
                }
            }
        }
    }

    /// Forces Companion-local 300 s idle expiry WITHOUT backdating process-wide shared UI activity,
    /// then dispatches a live `WM_TIMER` tick (`KB-14-01`).
    pub fn force_comp_only_idle_tick_now(&self) {
        {
            let mut st = self.state.borrow_mut();
            if let Some(past) =
                Instant::now().checked_sub(Duration::from_secs(COMP_IDLE_LOCK_SECS + 5))
            {
                st.last_activity = past;
            }
        }
        if !self.hwnd.is_null() {
            // SAFETY: Triggers real `WM_TIMER` tick for idle auto-lock on live companion window.
            unsafe {
                if IsWindow(self.hwnd) != 0 {
                    let _ = SendMessageW(self.hwnd, WM_TIMER, TIMER_COMP_IDLE_ID, 0);
                }
            }
        }
    }

    /// Forces 300 s whole-app idle auto-lock expiry and triggers a live `WM_TIMER` tick (`CRT-18`, `KB-14-01`).
    pub fn force_idle_lock_timeout_now(&self) {
        backdate_shared_ui_activity_for_test(Duration::from_secs(COMP_IDLE_LOCK_SECS + 5));
        self.force_comp_only_idle_tick_now();
    }

    /// Closes and scrubs the companion window.
    pub fn close(mut self) {
        self.close_internal();
    }

    fn close_internal(&mut self) {
        let hwnd = self.hwnd;
        self.hwnd = ptr::null_mut();
        if hwnd.is_null() {
            return;
        }
        // SAFETY: Sends `WM_CLOSE` only while Win32 window is live; NEVER calls `DestroyWindow`
        // unconditionally when `modal_depth > 0` (`EXT-R3-03`) — `WM_CLOSE` wipes secrets and
        // marks `pending_close_after_modal = true` so `CompModalGuard::drop` closes safely.
        unsafe {
            if IsWindow(hwnd) != 0 {
                let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

impl Drop for CompanionWindow {
    fn drop(&mut self) {
        self.close_internal();
    }
}

fn register_comp_class(hinstance: HINSTANCE) {
    // SAFETY: Standard system arrow cursor.
    let cursor = unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) };
    let (h_icon, h_icon_sm) = load_app_icons(hinstance);
    let wc = WNDCLASSEXW {
        cbSize: u32::try_from(core::mem::size_of::<WNDCLASSEXW>()).unwrap_or(80),
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(comp_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: h_icon,
        hCursor: cursor,
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: COMP_WINDOW_CLASS.as_ptr(),
        hIconSm: h_icon_sm,
    };
    // SAFETY: Valid `WNDCLASSEXW`.
    unsafe {
        let _ = RegisterClassExW(ptr::from_ref(&wc));
    }
}

fn outer_comp_size(client_w: i32, client_h: i32, dpi: u32) -> (i32, i32) {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    // SAFETY: Computes frame size for `dpi`.
    unsafe {
        let _ = AdjustWindowRectExForDpi(ptr::from_mut(&mut rc), COMP_WINDOW_STYLE, 0, 0, dpi);
    }
    (rect_w(rc), rect_h(rc))
}

fn clone_comp_state(hwnd: HWND) -> Option<Rc<RefCell<CompState>>> {
    if hwnd.is_null() {
        return None;
    }
    // SAFETY: `GWLP_USERDATA` stores a live `Rc::into_raw` pointer until `WM_NCDESTROY`.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return None;
    }
    let ptr_rc = raw as *const RefCell<CompState>;
    // SAFETY: Reconstitutes `Rc`, clones it, and forgets original so refcount stays balanced.
    unsafe {
        let borrowed = Rc::from_raw(ptr_rc);
        let cloned = Rc::clone(&borrowed);
        let _ = Rc::into_raw(borrowed);
        Some(cloned)
    }
}

fn create_comp_btn(parent: HWND, hinstance: HINSTANCE, id: u16, label: &str) -> HWND {
    let cls = to_wide_null("BUTTON");
    let text = to_wide_null(label);
    // SAFETY: Creates owner-drawn child button.
    let btn = unsafe {
        CreateWindowExW(
            0,
            cls.as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | u32::try_from(BS_OWNERDRAW).unwrap_or(11),
            0,
            0,
            120,
            32,
            parent,
            usize::from(id) as _,
            hinstance,
            ptr::null(),
        )
    };
    install_button_hover_tracking(btn);
    btn
}

fn create_comp_buttons(hwnd: HWND, hinstance: HINSTANCE, lang: Lang) -> CompHwnds {
    let mk = |id, label| create_comp_btn(hwnd, hinstance, id, label);
    CompHwnds {
        gen_pqa: mk(companion_cmd::BTN_GEN_PQA, companion_ui::btn_gen_pqa(lang)),
        gen_pqb: mk(companion_cmd::BTN_GEN_PQB, companion_ui::btn_gen_pqb(lang)),
        import_ssbk: mk(
            companion_cmd::BTN_IMPORT_SSBK,
            companion_ui::btn_import_ssbk(lang),
        ),
        export_ssbk: mk(
            companion_cmd::BTN_EXPORT_SSBK,
            companion_ui::btn_export_ssbk(lang),
        ),
        lock_vault: mk(
            companion_cmd::BTN_LOCK_VAULT,
            companion_ui::btn_lock_vault(lang),
        ),
        copy_pub: mk(
            companion_cmd::BTN_COPY_PUBKEY,
            companion_ui::btn_copy_pubkey(lang),
        ),
        copy_fp: mk(companion_cmd::BTN_COPY_FP, companion_ui::btn_copy_fp(lang)),
        import_peer: mk(
            companion_cmd::BTN_IMPORT_PEER,
            companion_ui::btn_import_peer(lang),
        ),
        enc_ssp: mk(companion_cmd::BTN_ENC_SSP, companion_ui::btn_enc_ssp(lang)),
        enc_age: mk(companion_cmd::BTN_ENC_AGE, companion_ui::btn_enc_age(lang)),
        enc_sos_tfs1: mk(
            companion_cmd::BTN_ENC_SOS_TFS1,
            companion_ui::btn_enc_sos_tfs1(lang),
        ),
        clear_btn: mk(companion_cmd::BTN_CLEAR_ALL, companion_ui::btn_clear(lang)),
        close_btn: mk(companion_cmd::BTN_CLOSE, companion_ui::btn_close(lang)),
        chk_shred_source: mk(
            companion_cmd::CHK_SHRED_SOURCE,
            companion_ui::shred_checkbox_caption(false, lang),
        ),
    }
}

fn create_comp_controls(state: &Rc<RefCell<CompState>>) -> bool {
    let (hwnd, hinstance, palette, font_body, dpi, lang) = {
        let st = state.borrow();
        (
            st.hwnd,
            st.hinstance,
            st.theme.palette,
            st.theme.font_body,
            st.theme.dpi,
            st.lang(),
        )
    };
    let Some(field_pw) = SecurePasswordField::create(
        hwnd,
        hinstance,
        usize::from(companion_cmd::FIELD_COMP_PASSWORD),
        companion_ui::pw_placeholder(lang),
        palette,
        font_body,
        dpi,
    ) else {
        return false;
    };
    let hwnds = create_comp_buttons(hwnd, hinstance, lang);
    state.borrow_mut().controls = Some(CompControls { hwnds, field_pw });
    true
}

fn apply_comp_language(state: &Rc<RefCell<CompState>>, new_lang: Lang) {
    let (hwnd, old_lang, mode, dpi, closing_or_closed, busy, worker_active, shred_on) = {
        let st = state.borrow();
        (
            st.hwnd,
            st.lang(),
            st.theme.mode,
            st.theme.dpi,
            st.is_closing_or_closed(),
            st.is_busy(),
            st.is_worker_active(),
            st.shred_source_after_verify,
        )
    };
    if closing_or_closed || old_lang == new_lang || hwnd.is_null() {
        return;
    }
    // SAFETY: Validates live Companion HWND before rebuilding theme or mutating child controls (`CRT18-S3-01`).
    if unsafe { IsWindow(hwnd) == 0 } {
        return;
    }

    let (old_theme, hwnds_opt) = {
        let mut st = state.borrow_mut();
        let prev = core::mem::replace(
            &mut st.theme,
            ThemeResources::new_for_lang(mode, dpi, new_lang),
        );
        let palette = st.theme.palette;
        let font_body = st.theme.font_body;
        if let Some(ref c) = st.controls {
            c.field_pw.apply_theme(palette, font_body, dpi);
            c.field_pw
                .set_placeholder(companion_ui::pw_placeholder(new_lang));
        }
        if !busy && st.status_tone == BannerTone::Neutral {
            st.set_status(BannerTone::Neutral, companion_ui::initial_status(new_lang));
        }
        (prev, st.controls.as_ref().map(|c| c.hwnds))
    };
    drop(old_theme);

    let title_w = to_wide_null(companion_window_title(new_lang));
    // SAFETY: Updates static redacted Companion OS titlebar strictly outside any `RefCell` borrow.
    unsafe {
        if IsWindow(hwnd) != 0 {
            let _ =
                windows_sys::Win32::UI::WindowsAndMessaging::SetWindowTextW(hwnd, title_w.as_ptr());
        }
    }
    if let Some(h) = hwnds_opt {
        let close_lbl = if worker_active {
            companion_ui::btn_cancel(new_lang)
        } else {
            companion_ui::btn_close(new_lang)
        };
        let pairs: &[(HWND, &str)] = &[
            (h.gen_pqa, companion_ui::btn_gen_pqa(new_lang)),
            (h.gen_pqb, companion_ui::btn_gen_pqb(new_lang)),
            (h.import_ssbk, companion_ui::btn_import_ssbk(new_lang)),
            (h.export_ssbk, companion_ui::btn_export_ssbk(new_lang)),
            (h.lock_vault, companion_ui::btn_lock_vault(new_lang)),
            (h.copy_pub, companion_ui::btn_copy_pubkey(new_lang)),
            (h.copy_fp, companion_ui::btn_copy_fp(new_lang)),
            (h.import_peer, companion_ui::btn_import_peer(new_lang)),
            (h.enc_ssp, companion_ui::btn_enc_ssp(new_lang)),
            (h.enc_age, companion_ui::btn_enc_age(new_lang)),
            (h.enc_sos_tfs1, companion_ui::btn_enc_sos_tfs1(new_lang)),
            (h.clear_btn, companion_ui::btn_clear(new_lang)),
            (h.close_btn, close_lbl),
        ];
        for &(ctl, text) in pairs {
            if !ctl.is_null() {
                let wide = to_wide_null(text);
                // SAFETY: Validates live child button HWND and updates Win32 caption outside any borrow.
                unsafe {
                    if IsWindow(ctl) != 0 {
                        let _ = windows_sys::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                            ctl,
                            wide.as_ptr(),
                        );
                    }
                }
            }
        }
        sync_comp_shred_check_state(h.chk_shred_source, shred_on, new_lang);
    }
    sync_comp_layout(state);
}

/// Live-switches an open Companion window's locale by HWND outside any caller `AppState` borrow.
pub(crate) fn apply_companion_language_by_hwnd(hwnd: HWND, new_lang: Lang) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: Validates live HWND on owning UI thread before reading `GWLP_USERDATA`.
    if unsafe { IsWindow(hwnd) == 0 } {
        return;
    }
    if let Some(state) = clone_comp_state(hwnd) {
        apply_comp_language(&state, new_lang);
    }
}

fn sync_comp_layout(state: &Rc<RefCell<CompState>>) {
    let (hwnd, dpi, cur_scroll_y, font_small, status_text) = {
        let st = state.borrow();
        let (_, status_text) = st.effective_status();
        (
            st.hwnd,
            st.theme.dpi,
            st.scroll_y,
            st.theme.font_small,
            status_text,
        )
    };
    if hwnd.is_null() {
        return;
    }
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: COMP_DEF_W,
        bottom: COMP_DEF_H,
    };
    // SAFETY: Queries live client rect.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut rc));
    }
    let mut cw = rect_w(rc);
    let mut ch = rect_h(rc);
    if cw <= 0 || ch <= 0 {
        return;
    }
    // Synchronize adaptive `WS_VSCROLL` (with dynamic wrapped status-bar height for multi-warning
    // degradation banners, `CRT8-L05` / `CRT9-L08`) and re-read client width once if scrollbar toggled (`DEC-009`).
    let pad_x = scale_px(10, dpi);
    let pad_y = scale_px(6, dpi);
    let mut final_status_h = measure_wrapped_banner_box_height(
        font_small,
        &status_text,
        companion_status_width(cw, dpi),
        pad_x,
        pad_y,
        0,
        dpi,
    );
    let mut raw_layout = compute_companion_layout_with_status_h(cw, ch, dpi, final_status_h);
    let mut scroll_y = apply_vertical_scroll_bar(hwnd, raw_layout.content_height, ch, cur_scroll_y);
    // SAFETY: Queries live client rect after scroll info update.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut rc));
    }
    let cw2 = rect_w(rc);
    let ch2 = rect_h(rc);
    if cw2 > 0 && ch2 > 0 && (cw2 != cw || ch2 != ch) {
        cw = cw2;
        ch = ch2;
        final_status_h = measure_wrapped_banner_box_height(
            font_small,
            &status_text,
            companion_status_width(cw, dpi),
            pad_x,
            pad_y,
            0,
            dpi,
        );
        raw_layout = compute_companion_layout_with_status_h(cw, ch, dpi, final_status_h);
        scroll_y = apply_vertical_scroll_bar(hwnd, raw_layout.content_height, ch, scroll_y);
    }
    let layout = raw_layout.shifted_y(-scroll_y);

    let (hwnds_opt, pw_hwnd_opt) = {
        let mut st = state.borrow_mut();
        st.scroll_y = scroll_y;
        st.content_height = raw_layout.content_height;
        st.last_status_min_h = final_status_h;
        st.layout = layout;
        (
            st.controls.as_ref().map(|c| c.hwnds),
            st.controls.as_ref().map(|c| c.field_pw.hwnd()),
        )
    };

    if let Some(pw_h) = pw_hwnd_opt {
        place_comp(pw_h, layout.pw_field);
    }
    if let Some(h) = hwnds_opt {
        place_comp(h.gen_pqa, layout.btn_row1[0]);
        place_comp(h.gen_pqb, layout.btn_row1[1]);
        place_comp(h.import_ssbk, layout.btn_row1[2]);
        place_comp(h.export_ssbk, layout.btn_row1[3]);

        place_comp(h.lock_vault, layout.btn_row2[0]);
        place_comp(h.copy_pub, layout.btn_row2[1]);
        place_comp(h.copy_fp, layout.btn_row2[2]);
        place_comp(h.import_peer, layout.btn_row2[3]);

        place_comp(h.enc_ssp, layout.btn_row3[0]);
        place_comp(h.enc_age, layout.btn_row3[1]);
        place_comp(h.enc_sos_tfs1, layout.btn_row3[2]);
        place_comp(h.clear_btn, layout.btn_row3[3]);
        place_comp(h.close_btn, layout.btn_row3[4]);
        place_comp(h.chk_shred_source, layout.chk_shred_source);
    }
    sync_comp_enabled_state(state);
    // SAFETY: Invalidates live window for repaint.
    unsafe {
        let _ = InvalidateRect(hwnd, ptr::null(), 0);
    }
}

fn sync_comp_enabled_state(state: &Rc<RefCell<CompState>>) {
    let (hwnds_opt, unlocked, busy, worker_active, closed, modal_active) = {
        let st = state.borrow();
        let unlocked = st.vault_slot.borrow().is_some();
        (
            st.controls.as_ref().map(|c| c.hwnds),
            unlocked,
            st.is_busy(),
            st.is_worker_active(),
            st.is_closing_or_closed(),
            st.modal_depth > 0,
        )
    };
    if let Some(h) = hwnds_opt {
        set_comp_enabled(h.gen_pqa, !busy);
        set_comp_enabled(h.gen_pqb, !busy);
        set_comp_enabled(h.import_ssbk, !busy);
        set_comp_enabled(h.export_ssbk, !busy && unlocked);
        set_comp_enabled(h.lock_vault, !busy && unlocked);
        set_comp_enabled(h.copy_pub, !busy && unlocked);
        set_comp_enabled(h.copy_fp, !busy && unlocked);
        set_comp_enabled(h.import_peer, !busy);
        set_comp_enabled(h.enc_ssp, !busy && unlocked);
        set_comp_enabled(h.enc_age, !busy);
        set_comp_enabled(h.enc_sos_tfs1, !busy);
        set_comp_enabled(h.clear_btn, !busy);
        // Keep `BTN_CLOSE` enabled while a worker runs so it acts as a live Cancel button (`EXT-07`).
        set_comp_enabled(
            h.close_btn,
            !closed && !modal_active && (!busy || worker_active),
        );
        set_comp_enabled(h.chk_shred_source, !busy);
        let (shred_on, lang) = {
            let st = state.borrow();
            (st.shred_source_after_verify, st.lang())
        };
        sync_comp_shred_check_state(h.chk_shred_source, shred_on, lang);
    }
}

fn sync_comp_shred_check_state(chk_hwnd: HWND, checked: bool, lang: Lang) {
    if chk_hwnd.is_null() {
        return;
    }
    let wide = to_wide_null(companion_ui::shred_checkbox_caption(checked, lang));
    // SAFETY: Validates live checkbox HWND before syncing `BM_SETCHECK` and Win32 caption.
    unsafe {
        if IsWindow(chk_hwnd) != 0 {
            let _ = SendMessageW(chk_hwnd, 0x00F1, usize::from(checked), 0);
            let _ = windows_sys::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                chk_hwnd,
                wide.as_ptr(),
            );
        }
    }
}

fn place_comp(ctl: HWND, r: RECT) {
    // SAFETY: Moves child control on UI thread.
    unsafe {
        let _ = MoveWindow(ctl, r.left, r.top, rect_w(r), rect_h(r), 1);
    }
}

fn set_comp_enabled(ctl: HWND, enabled: bool) {
    // SAFETY: Toggles child button enabled state.
    unsafe {
        let _ = EnableWindow(ctl, i32::from(enabled));
    }
}

fn handle_comp_command(state: &Rc<RefCell<CompState>>, id: u16) {
    let (hwnd, busy, worker_active) = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        (st.hwnd, st.is_busy(), st.is_worker_active())
    };
    if id == companion_cmd::BTN_CLOSE && worker_active {
        cancel_comp_worker(state);
        return;
    }
    if busy {
        return;
    }
    match id {
        companion_cmd::BTN_GEN_PQA => handle_comp_gen_key(state, PqSuite::PqA),
        companion_cmd::BTN_GEN_PQB => handle_comp_gen_key(state, PqSuite::PqB),
        companion_cmd::BTN_IMPORT_SSBK => handle_comp_import_ssbk(state, hwnd),
        companion_cmd::BTN_EXPORT_SSBK => handle_comp_export_ssbk(state, hwnd),
        companion_cmd::BTN_LOCK_VAULT => {
            let lang = state.borrow().lang();
            *state.borrow().vault_slot.borrow_mut() = None;
            set_comp_status(
                state,
                BannerTone::Neutral,
                String::from(companion_ui::keys_wiped(lang)),
            );
            sync_comp_layout(state);
        }
        companion_cmd::BTN_COPY_PUBKEY => handle_comp_copy_public(state, hwnd, true),
        companion_cmd::BTN_COPY_FP => handle_comp_copy_public(state, hwnd, false),
        companion_cmd::BTN_IMPORT_PEER => handle_comp_import_peer(state, hwnd),
        companion_cmd::BTN_ENC_SSP => handle_comp_encrypt_ssp(state, hwnd),
        companion_cmd::BTN_ENC_AGE => handle_comp_encrypt_age(state, hwnd),
        companion_cmd::BTN_ENC_SOS_TFS1 => handle_comp_encrypt_sos_tfs1(state, hwnd),
        companion_cmd::CHK_SHRED_SOURCE => handle_comp_toggle_shred(state),
        companion_cmd::BTN_CLEAR_ALL => handle_comp_clear_all(state, hwnd),
        companion_cmd::BTN_CLOSE => {
            // SAFETY: Sends `WM_CLOSE` to close the companion window.
            unsafe {
                let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
        _ => {}
    }
}

fn handle_comp_toggle_shred(state: &Rc<RefCell<CompState>>) {
    let (enabled, chk_hwnd, lang) = {
        let mut st = state.borrow_mut();
        st.shred_source_after_verify = !st.shred_source_after_verify;
        (
            st.shred_source_after_verify,
            st.controls
                .as_ref()
                .map_or(ptr::null_mut(), |c| c.hwnds.chk_shred_source),
            st.lang(),
        )
    };
    sync_comp_shred_check_state(chk_hwnd, enabled, lang);
    let tone = if enabled {
        BannerTone::Warning
    } else {
        BannerTone::Neutral
    };
    set_comp_status(
        state,
        tone,
        String::from(companion_ui::shred_toggle_status(enabled, lang)),
    );
    sync_comp_layout(state);
}

fn ask_comp_confirm(state: &Rc<RefCell<CompState>>, hwnd: HWND, title: &str, msg: &str) -> bool {
    let custom = state.borrow().confirm_prompt.clone();
    custom.map_or_else(|| confirm_yes_no(hwnd, title, msg), |cb| cb(title, msg))
}

fn handle_comp_clear_all(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (mut receipt, lang) = {
        let mut st = state.borrow_mut();
        if st.is_busy() {
            return;
        }
        let lang = st.lang();
        st.source_path.clear();
        st.shred_source_after_verify = false;
        if let Some(ref c) = st.controls {
            c.field_pw.clear();
        }
        *st.vault_slot.borrow_mut() = None;
        (st.clipboard_receipt.take(), lang)
    };
    // SAFETY: Cancels companion clipboard timer if running.
    unsafe {
        let _ = KillTimer(hwnd, TIMER_COMP_CLIP_ID);
    }
    let local_status = clear_protected_clipboard_if_owned(hwnd, &mut receipt);
    let global_status = if local_status == ClipboardClearStatus::RetryBusy {
        ClipboardClearStatus::RetryBusy
    } else {
        clear_any_owned_protected_clipboard(hwnd)
    };
    let clip_busy = local_status == ClipboardClearStatus::RetryBusy
        || global_status == ClipboardClearStatus::RetryBusy;
    if clip_busy {
        if let Some(rem) = receipt {
            state.borrow_mut().clipboard_receipt = Some(rem);
            // SAFETY: Re-arm companion auto-clear timer so busy clipboard is retried automatically.
            unsafe {
                let _ = SetTimer(hwnd, TIMER_COMP_CLIP_ID, 1000, None);
            }
        }
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::clear_clip_busy(lang)),
        );
    } else {
        set_comp_status(
            state,
            BannerTone::Neutral,
            String::from(companion_ui::clear_done(lang)),
        );
    }
    scrub_ui_thread_stack();
    sync_comp_layout(state);
}

fn apply_comp_virtual_lock_warning(
    tone: BannerTone,
    msg: String,
    lang: Lang,
) -> (BannerTone, String) {
    // CRT2-L3 / KB-14E-02 / CRT6-L02 / CRT6-L05: Independently compose VirtualLock,
    // Process/Thread DACL, and critical startup-mitigation warnings after operations.
    if tone == BannerTone::Error || !any_live_security_degraded() {
        return (tone, msg);
    }
    compose_live_security_banner_for_lang(tone, &msg, lang)
}

fn handle_comp_gen_key(state: &Rc<RefCell<CompState>>, suite: PqSuite) {
    let (vault_slot, lang) = {
        let st = state.borrow();
        (Rc::clone(&st.vault_slot), st.lang())
    };
    match generate_pq_key_in_vault(&vault_slot, suite, "PC Primary", None) {
        Ok(card) => {
            let (tone, msg) = apply_comp_virtual_lock_warning(
                BannerTone::Success,
                companion_ui::format_key_generated(
                    suite.display_name(),
                    &card.encode_ssfp1_ascii(),
                    lang,
                ),
                lang,
            );
            set_comp_status(state, tone, msg);
        }
        Err(err) => set_comp_status(state, BannerTone::Error, format_error_for_lang(&err, lang)),
    }
    sync_comp_layout(state);
}

fn has_comp_password(state: &Rc<RefCell<CompState>>) -> bool {
    state
        .borrow()
        .controls
        .as_ref()
        .is_some_and(|c| c.field_pw.byte_len() > 0)
}

fn clear_comp_password(state: &Rc<RefCell<CompState>>) {
    if let Some(ref c) = state.borrow().controls {
        c.field_pw.clear();
    }
}

fn confirm_comp_overwrite_if_exists(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    dst: &Path,
    start_lock_epoch: u64,
) -> Option<bool> {
    if fs::symlink_metadata(dst).is_err() {
        return Some(false);
    }
    let lang = state.borrow().lang();
    let prompt = companion_ui::format_overwrite_prompt(dst, lang);
    let approved = ask_comp_confirm(state, hwnd, companion_ui::title_overwrite(lang), &prompt);
    let aborted = state.borrow().is_aborted_since(start_lock_epoch);
    if aborted {
        clear_comp_password(state);
        return None;
    }
    if !approved {
        clear_comp_password(state);
        set_comp_status(
            state,
            BannerTone::Neutral,
            String::from(companion_ui::overwrite_cancelled(lang)),
        );
        return None;
    }
    Some(true)
}

fn spawn_comp_worker<F>(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    start_lock_epoch: u64,
    busy_status: String,
    job: F,
) -> bool
where
    F: FnOnce(&AtomicBool) -> CompWorkerOutcome + Send + 'static,
{
    let cancel = Arc::new(AtomicBool::new(false));
    let result_slot = Arc::new(Mutex::new(None));
    let worker_cancel = Arc::clone(&cancel);
    let worker_result = Arc::clone(&result_slot);
    let hwnd_raw = hwnd as usize;

    let spawn_res = thread::Builder::new()
        .name(String::from("pccryptor-comp-worker"))
        .spawn(move || {
            let _ = pccryptor_core::harden_current_thread_dacl();
            let outcome = job(worker_cancel.as_ref());
            if let Ok(mut guard) = worker_result.lock() {
                *guard = Some(outcome);
            }
            // SAFETY: Non-blocking `PostMessageW` wakes Companion UI thread cleanly.
            unsafe {
                let _ = PostMessageW(hwnd_raw as HWND, WM_APP_COMP_WORKER_DONE, 0, 0);
            }
        });

    let Ok(handle) = spawn_res else {
        let lang = state.borrow().lang();
        set_comp_status(
            state,
            BannerTone::Error,
            String::from(companion_ui::err_spawn_worker(lang)),
        );
        sync_comp_enabled_state(state);
        return false;
    };

    {
        let mut st = state.borrow_mut();
        st.last_op_status = CompLastOpStatus::IdleOrFailed;
        st.worker = Some(CompWorkerState {
            cancel,
            start_lock_epoch,
            result: result_slot,
            handle: Some(handle),
        });
        st.set_status_owned(BannerTone::Accent, busy_status);
    }
    // SAFETY: Arms 50 ms worker completion fallback timer on live Companion HWND.
    unsafe {
        let _ = SetTimer(hwnd, TIMER_COMP_WORKER_ID, TIMER_COMP_WORKER_MS, None);
    }
    sync_comp_layout(state);
    true
}

fn cancel_comp_worker(state: &Rc<RefCell<CompState>>) {
    let (signalled, lang) = {
        let st = state.borrow();
        let sig = st.worker.as_ref().is_some_and(|worker| {
            worker.cancel.store(true, Ordering::Release);
            true
        });
        (sig, st.lang())
    };
    if signalled {
        // CRT9-L08: Route through `set_comp_status` so dynamic status-bar layout resync runs.
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::cancelling_status(lang)),
        );
    }
}

fn poll_comp_worker_once(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (has_worker, ready) = {
        let st = state.borrow();
        let has_worker = st.worker.is_some();
        let ready = st.worker.as_ref().is_some_and(|w| {
            w.result.lock().is_ok_and(|g| g.is_some())
                || w.handle.as_ref().is_some_and(JoinHandle::is_finished)
        });
        (has_worker, ready)
    };
    // CRT2-L5: Keep shared cross-window activity alive while a Companion background job runs
    // so Companion's 300s idle timer never evicts the shared `PqVault` mid-operation.
    if has_worker {
        touch_shared_ui_activity();
    }
    if ready {
        finish_comp_worker(state, hwnd);
    }
}

fn apply_comp_worker_outcome(
    state: &Rc<RefCell<CompState>>,
    outcome: Option<CompWorkerOutcome>,
    lang: Lang,
) -> (bool, BannerTone, String) {
    if let Some(CompWorkerOutcome::ImportSsbk(Ok(vault))) = outcome {
        let own = vault.own_keys.len();
        let peers = vault.peers.len();
        *state.borrow().vault_slot.borrow_mut() = Some(Arc::new(vault));
        return (
            true,
            BannerTone::Success,
            companion_ui::format_ssbk_unlocked(own, peers, lang),
        );
    }
    format_comp_worker_outcome(outcome, lang)
}

fn format_comp_worker_outcome(
    outcome: Option<CompWorkerOutcome>,
    lang: Lang,
) -> (bool, BannerTone, String) {
    match outcome {
        Some(CompWorkerOutcome::ImportSsbk(Ok(_))) => (
            true,
            BannerTone::Success,
            String::from(companion_ui::ssbk_unlocked_short(lang)),
        ),
        Some(CompWorkerOutcome::ExportSsbk(Ok(bytes))) => (
            true,
            BannerTone::Success,
            companion_ui::format_ssbk_exported(bytes, lang),
        ),
        Some(CompWorkerOutcome::EncryptSsp {
            shred,
            res: Ok(cnt),
        }) => (
            true,
            BannerTone::Success,
            companion_ui::format_ssp_encrypted(cnt, shred, lang),
        ),
        Some(CompWorkerOutcome::EncryptAge {
            shred,
            res: Ok(bytes),
        }) => (
            true,
            BannerTone::Success,
            companion_ui::format_age_encrypted(bytes, shred, lang),
        ),
        Some(CompWorkerOutcome::EncryptSosTfs1 {
            shred,
            res: Ok(bytes),
        }) => (
            true,
            BannerTone::Warning,
            companion_ui::format_sos_tfs1_encrypted(bytes, shred, lang),
        ),
        Some(
            CompWorkerOutcome::ImportSsbk(Err(CryptoError::Cancelled))
            | CompWorkerOutcome::ExportSsbk(Err(CryptoError::Cancelled))
            | CompWorkerOutcome::EncryptSsp {
                res: Err(CryptoError::Cancelled),
                ..
            }
            | CompWorkerOutcome::EncryptAge {
                res: Err(CryptoError::Cancelled),
                ..
            }
            | CompWorkerOutcome::EncryptSosTfs1 {
                res: Err(CryptoError::Cancelled),
                ..
            },
        ) => (
            false,
            BannerTone::Warning,
            format_error_for_lang(&CryptoError::Cancelled, lang),
        ),
        Some(
            CompWorkerOutcome::ImportSsbk(Err(err))
            | CompWorkerOutcome::ExportSsbk(Err(err))
            | CompWorkerOutcome::EncryptSsp { res: Err(err), .. }
            | CompWorkerOutcome::EncryptAge { res: Err(err), .. }
            | CompWorkerOutcome::EncryptSosTfs1 { res: Err(err), .. },
        ) => (false, BannerTone::Error, format_error_for_lang(&err, lang)),
        None => (
            false,
            BannerTone::Error,
            String::from(companion_ui::err_worker_empty(lang)),
        ),
    }
}

fn join_comp_worker_detached(hwnd: HWND, worker_opt: Option<CompWorkerState>) {
    if !hwnd.is_null() {
        // SAFETY: Stops Companion worker fallback timer with zero `RefCell` borrow held.
        unsafe {
            let _ = KillTimer(hwnd, TIMER_COMP_WORKER_ID);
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

fn finish_comp_worker(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let worker_opt = state.borrow_mut().worker.take();
    // SAFETY: Stops worker fallback timer with zero `RefCell` borrow held.
    unsafe {
        let _ = KillTimer(hwnd, TIMER_COMP_WORKER_ID);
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
            st.is_closing_or_closed(),
            st.lock_epoch != worker.start_lock_epoch,
        )
    };
    let outcome = worker.result.lock().ok().and_then(|mut g| g.take());
    if closed || locked_mid_op {
        drop(outcome);
        scrub_ui_thread_stack();
        if !closed {
            state.borrow_mut().last_op_status = CompLastOpStatus::IdleOrFailed;
            sync_comp_layout(state);
        }
        return;
    }

    let lang = state.borrow().lang();
    let (succeeded, tone, msg) = apply_comp_worker_outcome(state, outcome, lang);
    let (tone, msg) = apply_comp_virtual_lock_warning(tone, msg, lang);
    {
        let mut st = state.borrow_mut();
        st.touch_activity();
        st.last_op_status = if succeeded {
            CompLastOpStatus::Succeeded
        } else {
            CompLastOpStatus::IdleOrFailed
        };
    }
    scrub_ui_thread_stack();
    set_comp_status(state, tone, msg);
    sync_comp_layout(state);
}

fn handle_comp_session_lock(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (mut receipt, worker_opt) = {
        let mut st = state.borrow_mut();
        st.lock_epoch = st.lock_epoch.wrapping_add(1);
        st.shred_source_after_verify = false;
        st.last_op_status = CompLastOpStatus::IdleOrFailed;
        if let Some(ref c) = st.controls {
            c.field_pw.clear();
        }
        *st.vault_slot.borrow_mut() = None;
        let worker_opt = st.worker.take();
        if let Some(ref worker) = worker_opt {
            worker.cancel.store(true, Ordering::Release);
        }
        (st.clipboard_receipt.take(), worker_opt)
    };
    // SAFETY: Cancels companion clipboard timer on workstation lock.
    unsafe {
        let _ = KillTimer(hwnd, TIMER_COMP_CLIP_ID);
    }
    let _ = clear_protected_clipboard_if_owned(hwnd, &mut receipt);
    let _ = clear_any_owned_protected_clipboard(hwnd);
    // Synchronously join cancelled worker strictly outside `RefCell` borrow so its `LockedBytes`
    // password & `Arc<PqVault>` are 100% zeroized BEFORE `handle_comp_session_lock` returns (`EXT-R3-03`).
    join_comp_worker_detached(hwnd, worker_opt);
    scrub_window_surface_black(hwnd);
    scrub_ui_thread_stack();
    let lang = state.borrow().lang();
    set_comp_status(
        state,
        BannerTone::Warning,
        String::from(companion_ui::session_locked(lang)),
    );
    sync_comp_layout(state);
}

fn handle_comp_import_ssbk(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        (st.lock_epoch, st.lang())
    };
    if !has_comp_password(state) {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_import_ssbk(lang)),
        );
        return;
    }
    let chosen = {
        let Some(_modal) = CompModalGuard::enter(state) else {
            return;
        };
        pick_open_file(hwnd, companion_ui::pick_open_ssbk(lang))
    };
    let Some(path) = chosen else {
        clear_comp_password(state);
        return;
    };
    if state.borrow().is_aborted_since(start_lock_epoch) {
        clear_comp_password(state);
        return;
    }
    let _ = start_comp_import_ssbk(state, hwnd, &path);
}

fn start_comp_import_ssbk(state: &Rc<RefCell<CompState>>, hwnd: HWND, src: &Path) -> bool {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return false;
        }
        (st.lock_epoch, st.lang())
    };
    if !has_comp_password(state) {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_import_ssbk(lang)),
        );
        return false;
    }
    let pw = export_comp_password(state);
    if pw.is_empty() {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::pw_cleared_during_pick(lang)),
        );
        return false;
    }
    let src_owned = src.to_path_buf();
    spawn_comp_worker(
        state,
        hwnd,
        start_lock_epoch,
        String::from(companion_ui::busy_unlock_ssbk(lang)),
        move |cancel| {
            let res = PqVault::import_ssbk_cancellable(&src_owned, pw.as_bytes(), Some(cancel));
            drop(pw);
            CompWorkerOutcome::ImportSsbk(res)
        },
    )
}

fn handle_comp_export_ssbk(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    // Check zero-copy password presence BEFORE `pick_save_file` (`EXT-05`): never export
    // `LockedBytes` across a blocking file dialog where `WM_SIZE(SIZE_MINIMIZED)` or
    // `WTS_SESSION_LOCK` must wipe RAM to 0 hits!
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        (st.lock_epoch, st.lang())
    };
    if !has_comp_password(state) {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_export_ssbk(lang)),
        );
        return;
    }
    let chosen = {
        let Some(_modal) = CompModalGuard::enter(state) else {
            return;
        };
        pick_save_file(
            hwnd,
            companion_ui::pick_save_ssbk(lang),
            Path::new("pccryptor_pq_backup.ssbk"),
        )
    };
    let Some(path) = chosen else {
        clear_comp_password(state);
        return;
    };
    if state.borrow().is_aborted_since(start_lock_epoch) {
        clear_comp_password(state);
        return;
    }
    let _ = start_comp_export_ssbk(state, hwnd, &path);
}

fn start_comp_export_ssbk(state: &Rc<RefCell<CompState>>, hwnd: HWND, dst: &Path) -> bool {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return false;
        }
        (st.lock_epoch, st.lang())
    };
    if !has_comp_password(state) {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_export_ssbk(lang)),
        );
        return false;
    }
    let confirmed_overwrite = {
        let Some(_modal) = CompModalGuard::enter(state) else {
            return false;
        };
        let Some(ov) = confirm_comp_overwrite_if_exists(state, hwnd, dst, start_lock_epoch) else {
            return false;
        };
        ov
    };
    if state.borrow().is_aborted_since(start_lock_epoch) {
        clear_comp_password(state);
        return false;
    }
    let vault_opt = state.borrow().vault_slot.borrow().clone();
    let Some(vault) = vault_opt else {
        clear_comp_password(state);
        set_comp_status(
            state,
            BannerTone::Error,
            format_error_for_lang(&CryptoError::NoMatchingKey, lang),
        );
        return false;
    };
    let pw = export_comp_password(state);
    if pw.is_empty() {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::pw_cleared_during_confirm(lang)),
        );
        return false;
    }
    let dst_owned = dst.to_path_buf();
    spawn_comp_worker(
        state,
        hwnd,
        start_lock_epoch,
        String::from(companion_ui::busy_export_ssbk(lang)),
        move |cancel| {
            let res = vault.export_ssbk_atomic_cancellable(
                &dst_owned,
                pw.as_bytes(),
                confirmed_overwrite,
                Some(cancel),
            );
            drop(pw);
            drop(vault);
            CompWorkerOutcome::ExportSsbk(res)
        },
    )
}

fn handle_comp_copy_public(state: &Rc<RefCell<CompState>>, hwnd: HWND, copy_pubkey: bool) {
    let (text_opt, lang) = {
        let st = state.borrow();
        let txt = st.vault_slot.borrow().as_ref().and_then(|v| {
            v.own_keys.first().map(|k| {
                if copy_pubkey {
                    k.keypair.public_card().encode_sspk1_ascii()
                } else {
                    k.keypair.public_card().encode_ssfp1_ascii()
                }
            })
        });
        (txt, st.lang())
    };
    if let Some(text) = text_opt {
        match copy_protected_utf8(hwnd, &text, Duration::from_secs(30)) {
            Ok(receipt) => {
                state.borrow_mut().clipboard_receipt = Some(receipt);
                // SAFETY: Starts 1s auto-clear timer for companion's protected clipboard receipt.
                unsafe {
                    let _ = SetTimer(hwnd, TIMER_COMP_CLIP_ID, 1_000, None);
                }
                set_comp_status(
                    state,
                    BannerTone::Success,
                    String::from(companion_ui::copied_protected(lang)),
                );
            }
            Err(msg) => set_comp_status(state, BannerTone::Error, msg.to_owned()),
        }
    }
}

fn handle_comp_import_peer(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        (st.lock_epoch, st.lang())
    };
    let Some(_modal) = CompModalGuard::enter(state) else {
        return;
    };
    if let Some(path) = pick_open_file(hwnd, companion_ui::pick_open_peer(lang)) {
        if state.borrow().is_aborted_since(start_lock_epoch) {
            return;
        }
        let vault_slot = Rc::clone(&state.borrow().vault_slot);
        let alias = path.file_stem().map_or_else(
            || String::from("Contact"),
            |s| s.to_string_lossy().into_owned(),
        );
        match import_peer_sspk_file(&vault_slot, &path, &alias) {
            Ok(card) => set_comp_status(
                state,
                BannerTone::Success,
                companion_ui::format_peer_added(&alias, &card.encode_ssfp1_ascii(), lang),
            ),
            Err(err) => {
                set_comp_status(state, BannerTone::Error, format_error_for_lang(&err, lang));
            }
        }
        sync_comp_layout(state);
    }
}

fn handle_comp_encrypt_ssp(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        (st.lock_epoch, st.lang())
    };
    let picked = {
        let Some(_modal) = CompModalGuard::enter(state) else {
            return;
        };
        let Some(src) = resolve_source_or_pick(state, hwnd) else {
            return;
        };
        if state.borrow().is_aborted_since(start_lock_epoch) {
            return;
        }
        let default_dst = src.with_extension("ssp");
        let Some(dst) = pick_save_file(hwnd, companion_ui::pick_save_ssp(lang), &default_dst)
        else {
            return;
        };
        (src, dst)
    };
    if state.borrow().is_aborted_since(start_lock_epoch) {
        clear_comp_password(state);
        return;
    }
    let _ = start_comp_encrypt_ssp(state, hwnd, &picked.0, &picked.1);
}

fn start_comp_encrypt_ssp(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    src: &Path,
    dst: &Path,
) -> bool {
    let (shred, start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return false;
        }
        (st.shred_source_after_verify, st.lock_epoch, st.lang())
    };
    let confirmed_overwrite = {
        let Some(_modal) = CompModalGuard::enter(state) else {
            return false;
        };
        let Some(ov) = confirm_comp_overwrite_if_exists(state, hwnd, dst, start_lock_epoch) else {
            return false;
        };
        if shred {
            let prompt = companion_ui::format_shred_prompt(
                src,
                companion_ui::ssp_shred_clause(lang),
                None,
                lang,
            );
            let approved = ask_comp_confirm(
                state,
                hwnd,
                companion_ui::title_confirm_shred(lang),
                &prompt,
            );
            let (aborted, shred_now) = {
                let st = state.borrow();
                (
                    st.is_aborted_since(start_lock_epoch),
                    st.shred_source_after_verify,
                )
            };
            if aborted || !shred_now {
                clear_comp_password(state);
                return false;
            }
            if !approved {
                clear_comp_password(state);
                set_comp_status(
                    state,
                    BannerTone::Neutral,
                    String::from(companion_ui::ssp_cancelled_shred(lang)),
                );
                return false;
            }
        }
        ov
    };
    {
        let st = state.borrow();
        if st.is_aborted_since(start_lock_epoch) || (shred && !st.shred_source_after_verify) {
            drop(st);
            clear_comp_password(state);
            return false;
        }
    }
    let vault_opt = state.borrow().vault_slot.borrow().clone();
    let Some(vault) = vault_opt else {
        clear_comp_password(state);
        set_comp_status(
            state,
            BannerTone::Error,
            format_error_for_lang(&CryptoError::NoMatchingKey, lang),
        );
        return false;
    };
    let src_owned = src.to_path_buf();
    let dst_owned = dst.to_path_buf();
    spawn_comp_worker(
        state,
        hwnd,
        start_lock_epoch,
        String::from(companion_ui::busy_enc_ssp(lang)),
        move |cancel| {
            let res = encrypt_file_to_ssp_with_arc_vault(
                &vault,
                &src_owned,
                &dst_owned,
                confirmed_overwrite,
                shred,
                Some(cancel),
            );
            drop(vault);
            CompWorkerOutcome::EncryptSsp { shred, res }
        },
    )
}

fn handle_comp_encrypt_age(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        (st.lock_epoch, st.lang())
    };
    if !has_comp_password(state) {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_age(lang)),
        );
        return;
    }
    let picked = {
        let Some(_modal) = CompModalGuard::enter(state) else {
            return;
        };
        let Some(src) = resolve_source_or_pick(state, hwnd) else {
            clear_comp_password(state);
            return;
        };
        if state.borrow().is_aborted_since(start_lock_epoch) {
            clear_comp_password(state);
            return;
        }
        let default_dst = src.with_extension("age");
        let Some(dst) = pick_save_file(hwnd, companion_ui::pick_save_age(lang), &default_dst)
        else {
            clear_comp_password(state);
            return;
        };
        (src, dst)
    };
    if state.borrow().is_aborted_since(start_lock_epoch) {
        clear_comp_password(state);
        return;
    }
    let _ = start_comp_encrypt_age(state, hwnd, &picked.0, &picked.1);
}

fn confirm_comp_age_modals(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    src: &Path,
    dst: &Path,
    shred: bool,
    start_lock_epoch: u64,
) -> Option<bool> {
    let _modal = CompModalGuard::enter(state)?;
    let lang = state.borrow().lang();
    let ov = confirm_comp_overwrite_if_exists(state, hwnd, dst, start_lock_epoch)?;
    if shred {
        let prompt = companion_ui::format_shred_prompt(
            src,
            companion_ui::age_shred_clause(lang),
            None,
            lang,
        );
        let approved = ask_comp_confirm(
            state,
            hwnd,
            companion_ui::title_confirm_shred(lang),
            &prompt,
        );
        let (aborted, shred_now) = {
            let st = state.borrow();
            (
                st.is_aborted_since(start_lock_epoch),
                st.shred_source_after_verify,
            )
        };
        if aborted || !shred_now {
            clear_comp_password(state);
            return None;
        }
        if !approved {
            clear_comp_password(state);
            set_comp_status(
                state,
                BannerTone::Neutral,
                String::from(companion_ui::age_cancelled_shred(lang)),
            );
            return None;
        }
    }
    Some(ov)
}

pub(crate) fn start_comp_encrypt_age_for_hwnd(hwnd: HWND, src: &Path, dst: &Path) -> bool {
    let Some(state) = clone_comp_state(hwnd) else {
        return false;
    };
    start_comp_encrypt_age(&state, hwnd, src, dst)
}

fn start_comp_encrypt_age(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    src: &Path,
    dst: &Path,
) -> bool {
    let (shred, start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return false;
        }
        (st.shred_source_after_verify, st.lock_epoch, st.lang())
    };
    if !has_comp_password(state) {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_age(lang)),
        );
        return false;
    }
    let Some(confirmed_overwrite) =
        confirm_comp_age_modals(state, hwnd, src, dst, shred, start_lock_epoch)
    else {
        return false;
    };
    {
        let st = state.borrow();
        if st.is_aborted_since(start_lock_epoch) || (shred && !st.shred_source_after_verify) {
            drop(st);
            clear_comp_password(state);
            return false;
        }
    }
    let pw = export_comp_password(state);
    if pw.is_empty() {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_age(lang)),
        );
        return false;
    }
    let src_owned = src.to_path_buf();
    let dst_owned = dst.to_path_buf();
    spawn_comp_worker(
        state,
        hwnd,
        start_lock_epoch,
        String::from(companion_ui::busy_enc_age(lang)),
        move |cancel| {
            let target = AgeEncryptTarget::Passphrase {
                passphrase: pw.as_bytes(),
                work_factor: DEFAULT_AGE_SCRYPT_WORK_FACTOR,
            };
            let res = encrypt_age_file_atomic_with_shred(
                &src_owned,
                &dst_owned,
                &target,
                false,
                confirmed_overwrite,
                shred,
                Some(cancel),
            );
            drop(pw);
            CompWorkerOutcome::EncryptAge { shred, res }
        },
    )
}

fn handle_comp_encrypt_sos_tfs1(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return;
        }
        (st.lock_epoch, st.lang())
    };
    if !has_comp_password(state) {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_sos_tfs1(lang)),
        );
        return;
    }
    let picked = {
        let Some(_modal) = CompModalGuard::enter(state) else {
            return;
        };
        let Some(src) = resolve_source_or_pick(state, hwnd) else {
            clear_comp_password(state);
            return;
        };
        if state.borrow().is_aborted_since(start_lock_epoch) {
            clear_comp_password(state);
            return;
        }
        let default_dst = src.with_extension("zip");
        let Some(dst) = pick_save_file(hwnd, companion_ui::pick_save_sos_tfs1(lang), &default_dst)
        else {
            clear_comp_password(state);
            return;
        };
        (src, dst)
    };
    if state.borrow().is_aborted_since(start_lock_epoch) {
        clear_comp_password(state);
        return;
    }
    let _ = start_comp_encrypt_sos_tfs1(state, hwnd, &picked.0, &picked.1);
}

fn confirm_comp_sos_tfs1_modals(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    src: &Path,
    dst: &Path,
    shred: bool,
    start_lock_epoch: u64,
) -> Option<bool> {
    let _modal = CompModalGuard::enter(state)?;
    let lang = state.borrow().lang();
    let ov = confirm_comp_overwrite_if_exists(state, hwnd, dst, start_lock_epoch)?;
    let prompt = if shred {
        companion_ui::format_shred_prompt(
            src,
            companion_ui::sos_tfs1_shred_clause(lang),
            Some(legacy_tfs1_no_mac_shred_notice(lang)),
            lang,
        )
    } else {
        String::from(companion_ui::sos_tfs1_no_mac_prompt(lang))
    };
    let title = if shred {
        companion_ui::title_tfs1_shred(lang)
    } else {
        companion_ui::title_tfs1_compat(lang)
    };
    let approved = ask_comp_confirm(state, hwnd, title, &prompt);
    let (aborted, shred_now) = {
        let st = state.borrow();
        (
            st.is_aborted_since(start_lock_epoch),
            st.shred_source_after_verify,
        )
    };
    if aborted || (shred && !shred_now) {
        clear_comp_password(state);
        return None;
    }
    if !approved {
        clear_comp_password(state);
        set_comp_status(
            state,
            BannerTone::Neutral,
            String::from(companion_ui::sos_tfs1_cancelled(lang)),
        );
        return None;
    }
    Some(ov)
}

fn start_comp_encrypt_sos_tfs1(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    src: &Path,
    dst: &Path,
) -> bool {
    let (shred, start_lock_epoch, lang) = {
        let st = state.borrow();
        if st.is_busy() {
            return false;
        }
        (st.shred_source_after_verify, st.lock_epoch, st.lang())
    };
    if !has_comp_password(state) {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_sos_tfs1(lang)),
        );
        return false;
    }
    let Some(confirmed_overwrite) =
        confirm_comp_sos_tfs1_modals(state, hwnd, src, dst, shred, start_lock_epoch)
    else {
        return false;
    };
    {
        let st = state.borrow();
        if st.is_aborted_since(start_lock_epoch) || (shred && !st.shred_source_after_verify) {
            drop(st);
            clear_comp_password(state);
            return false;
        }
    }
    let pw = export_comp_password(state);
    if pw.is_empty() {
        set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::need_pw_sos_tfs1(lang)),
        );
        return false;
    }
    let src_owned = src.to_path_buf();
    let dst_owned = dst.to_path_buf();
    spawn_comp_worker(
        state,
        hwnd,
        start_lock_epoch,
        String::from(companion_ui::busy_enc_sos_tfs1(lang)),
        move |cancel| {
            let res = encrypt_file_to_sos_tfs1_compat_atomic_with_shred(
                &src_owned,
                &dst_owned,
                pw.as_bytes(),
                confirmed_overwrite,
                shred,
                Some(cancel),
            );
            drop(pw);
            CompWorkerOutcome::EncryptSosTfs1 { shred, res }
        },
    )
}

fn resolve_source_or_pick(state: &Rc<RefCell<CompState>>, hwnd: HWND) -> Option<PathBuf> {
    let (existing, lang) = {
        let st = state.borrow();
        (st.source_path.clone(), st.lang())
    };
    if existing.is_file() {
        return Some(existing);
    }
    pick_open_file(hwnd, companion_ui::pick_file_encrypt(lang))
}

fn export_comp_password(state: &Rc<RefCell<CompState>>) -> LockedBytes {
    let res = state.borrow().controls.as_ref().map_or_else(
        || LockedBytes::from_slice(&[]),
        |c| {
            let exported = c.field_pw.export_locked_bytes();
            c.field_pw.clear();
            exported
        },
    );
    res
}

fn resync_comp_status_layout_if_needed(state: &Rc<RefCell<CompState>>) -> bool {
    let needs_resync = {
        let st = state.borrow();
        if st.in_status_resync || st.hwnd.is_null() {
            false
        } else {
            let mut rc = RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            // SAFETY: Queries live client width on owning UI thread.
            unsafe {
                let _ = GetClientRect(st.hwnd, ptr::from_mut(&mut rc));
            }
            let cw = rect_w(rc);
            let cur_h = rect_h(st.layout.status_bar);
            if cw <= 0 || cur_h <= 0 {
                false
            } else {
                let (_, eff_text) = st.effective_status();
                let req_h = measure_wrapped_banner_box_height(
                    st.theme.font_small,
                    &eff_text,
                    companion_status_width(cw, st.theme.dpi),
                    scale_px(10, st.theme.dpi),
                    scale_px(6, st.theme.dpi),
                    0,
                    st.theme.dpi,
                );
                // CRT9-L08: Bidirectional grow + shrink resync keyed on `last_status_min_h`.
                req_h != st.last_status_min_h || req_h > cur_h
            }
        }
    };
    if !needs_resync {
        return false;
    }
    state.borrow_mut().in_status_resync = true;
    sync_comp_layout(state);
    state.borrow_mut().in_status_resync = false;
    true
}

fn set_comp_status(state: &Rc<RefCell<CompState>>, tone: BannerTone, text: String) {
    let hwnd = {
        let mut st = state.borrow_mut();
        st.set_status_owned(tone, text);
        st.hwnd
    };
    if resync_comp_status_layout_if_needed(state) {
        return;
    }
    // SAFETY: Triggers repaint of status banner.
    unsafe {
        let _ = InvalidateRect(hwnd, ptr::null(), 0);
    }
}

fn handle_comp_password_truncated(state: &Rc<RefCell<CompState>>) {
    let lang = {
        let mut st = state.borrow_mut();
        st.touch_activity();
        st.lang()
    };
    // CRT8-L06: Surface explicit warning banner + repaint when pasted password exceeds 4096 bytes
    // (mirroring Main Window `window.rs::handle_password_truncated`).
    set_comp_status(
        state,
        BannerTone::Warning,
        String::from(companion_ui::pw_truncated(lang)),
    );
}

fn comp_vault_summary(st: &CompState) -> (u32, u32, String, String) {
    let pal = &st.theme.palette;
    let lang = st.lang();
    st.vault_slot.borrow().as_ref().map_or_else(
        || {
            (
                pal.subtle_bg,
                pal.text_muted,
                String::from(companion_ui::vault_locked_pill(lang)),
                String::from(companion_ui::vault_locked_desc(lang)),
            )
        },
        |v| {
            let first_fp = v.own_keys.first().map_or_else(
                || String::from("—"),
                |k| k.keypair.public_card().encode_ssfp1_ascii(),
            );
            (
                pal.success_bg,
                pal.success_text,
                companion_ui::format_vault_unlocked_pill(v.own_keys.len(), v.peers.len(), lang),
                companion_ui::format_vault_unlocked_desc(
                    v.own_keys.len(),
                    v.peers.len(),
                    v.replay_cache.len(),
                    &first_fp,
                    lang,
                ),
            )
        },
    )
}

fn paint_comp_shapes(
    dib: &mut ScrubbedDib,
    st: &CompState,
    vault_pill_rc: RECT,
    vault_pill_fill: u32,
    status_tone: BannerTone,
) {
    let pal = &st.theme.palette;
    let dpi = st.theme.dpi;
    let l = st.layout;
    let r12 = f32::from(i16::try_from(scale_px(12, dpi)).unwrap_or(12));
    let r9 = f32::from(i16::try_from(scale_px(9, dpi)).unwrap_or(9));
    let r8 = f32::from(i16::try_from(scale_px(8, dpi)).unwrap_or(8));

    let mut canvas = dib.canvas();
    canvas.clear(pal.window_bg);

    let (wda_fill, wda_dot) = if st.capture_protected {
        (pal.success_bg, pal.dot_ok)
    } else {
        (pal.warning_bg, pal.dot_warn)
    };
    paint_fluent_pill(&mut canvas, l.badge_wda, wda_fill, None);
    let dot_rad = f32::from(i16::try_from(scale_px(4, dpi)).unwrap_or(4));
    let wda_dot_x = f32::from(i16::try_from(l.badge_wda.left + scale_px(14, dpi)).unwrap_or(14));
    let wda_dot_y =
        f32::from(i16::try_from(l.badge_wda.top + rect_h(l.badge_wda) / 2).unwrap_or(14));
    canvas.fill_circle(wda_dot_x, wda_dot_y, dot_rad, wda_dot);

    for card in [l.card_vault, l.card_password, l.card_encrypt] {
        canvas.fill_bordered_rounded_rect(card, r12, pal.card_bg, pal.border, 1.0);
    }
    paint_fluent_pill(&mut canvas, vault_pill_rc, vault_pill_fill, None);
    canvas.draw_hline(
        l.vault_box.left,
        l.vault_box.right,
        l.vault_divider_y,
        pal.divider,
    );

    let (shred_bg, shred_border) = if st.shred_source_after_verify {
        (pal.warning_bg, pal.warning_border)
    } else {
        (pal.subtle_bg, pal.divider)
    };
    canvas.fill_bordered_rounded_rect(l.shred_box, r9, shred_bg, shred_border, 1.0);
    let (st_fill, _) = pal.banner_colors(status_tone);
    canvas.fill_bordered_rounded_rect(l.status_bar, r8, st_fill, pal.border, 1.0);
}

/// # Safety
/// `mem_hdc` must be a live GDI memory DC and `st.theme.font_small` must be valid.
unsafe fn paint_comp_vault_summary(
    mem_hdc: HDC,
    st: &CompState,
    vault_pill_rc: RECT,
    summary_rc: RECT,
    vault_summary: &str,
) {
    let pal = &st.theme.palette;
    let dpi = st.theme.dpi;
    let l = st.layout;
    if let Some((head, fp_line)) = vault_summary
        .rsplit_once('\n')
        .filter(|(_, tail)| tail.contains("SOSFP1:"))
    {
        let head_h_logical = if rect_w(l.vault_box) < scale_px(640, dpi) {
            60
        } else {
            44
        };
        let split_y = (l.vault_box.top + scale_px(head_h_logical, dpi))
            .max(vault_pill_rc.bottom + scale_px(6, dpi))
            .min(l.vault_box.bottom);
        let head_rc = RECT {
            left: summary_rc.left,
            top: summary_rc.top,
            right: summary_rc.right,
            bottom: split_y,
        };
        let fp_rc = RECT {
            left: l.vault_box.left,
            top: split_y,
            right: l.vault_box.right,
            bottom: l.vault_box.bottom,
        };
        // SAFETY: Caller guarantees live `mem_hdc` and `st.theme.font_small`.
        unsafe {
            draw_zeroizing_text_wrapped(
                mem_hdc,
                head_rc,
                head,
                st.theme.font_small,
                pal.text_muted,
                FluentAlign::Left,
            );
            draw_zeroizing_text_wrapped(
                mem_hdc,
                fp_rc,
                fp_line,
                st.theme.font_small,
                pal.text_muted,
                FluentAlign::Left,
            );
        }
    } else {
        // SAFETY: Caller guarantees live `mem_hdc` and `st.theme.font_small`.
        unsafe {
            draw_zeroizing_text_wrapped(
                mem_hdc,
                summary_rc,
                vault_summary,
                st.theme.font_small,
                pal.text_muted,
                FluentAlign::Left,
            );
        }
    }
}

/// # Safety
/// `dib` must own a live memory DC and `st.theme` fonts must be live during `WM_PAINT`.
unsafe fn paint_comp_texts(
    dib: &mut ScrubbedDib,
    st: &CompState,
    vault_pill_rc: RECT,
    vault_pill_ink: u32,
    vault_pill_txt: &str,
    vault_summary: &str,
    status: (BannerTone, &str),
) {
    let (status_tone, status_text) = status;
    let pal = &st.theme.palette;
    let dpi = st.theme.dpi;
    let lang = st.lang();
    let l = st.layout;
    let mem_hdc = dib.hdc();
    let (wda_ink, wda_txt) = if st.capture_protected {
        (pal.success_text, companion_ui::wda_badge(true, lang))
    } else {
        (pal.warning_text, companion_ui::wda_badge(false, lang))
    };
    let wda_txt_rc = RECT {
        left: l.badge_wda.left + scale_px(22, dpi),
        top: l.badge_wda.top,
        right: l.badge_wda.right - scale_px(8, dpi),
        bottom: l.badge_wda.bottom,
    };
    let notice_color = if st.shred_source_after_verify {
        pal.warning_text
    } else {
        pal.text_muted
    };
    let (_, status_ink) = pal.banner_colors(status_tone);
    let summary_rc = RECT {
        left: l.vault_box.left,
        top: l.vault_box.top + scale_px(2, dpi),
        right: (vault_pill_rc.left - scale_px(8, dpi)).max(l.vault_box.left + 120),
        bottom: l.vault_box.bottom,
    };
    let hdr_font = if rect_w(l.header) < scale_px(640, dpi) {
        st.theme.font_modal_title
    } else {
        st.theme.font_title
    };
    // SAFETY: Caller guarantees live `dib` DC and `st.theme` fonts.
    unsafe {
        draw_zeroizing_text_single(
            mem_hdc,
            l.header,
            companion_ui::header_title(lang),
            hdr_font,
            pal.text_primary,
            FluentAlign::Left,
        );
        draw_zeroizing_text_single(
            mem_hdc,
            wda_txt_rc,
            wda_txt,
            st.theme.font_badge,
            wda_ink,
            FluentAlign::Left,
        );
        draw_zeroizing_text_single(
            mem_hdc,
            vault_pill_rc,
            vault_pill_txt,
            st.theme.font_badge,
            vault_pill_ink,
            FluentAlign::Center,
        );
        paint_comp_vault_summary(mem_hdc, st, vault_pill_rc, summary_rc, vault_summary);
        draw_zeroizing_text_single(
            mem_hdc,
            l.pw_label,
            companion_ui::pw_label(lang),
            st.theme.font_body,
            pal.text_primary,
            FluentAlign::Left,
        );
        draw_zeroizing_text_wrapped(
            mem_hdc,
            inset_rect(l.shred_notice, scale_px(4, dpi), 0),
            shred_storage_notice_short(lang),
            st.theme.font_small,
            notice_color,
            FluentAlign::Left,
        );
        draw_zeroizing_text_wrapped(
            mem_hdc,
            inset_rect(l.status_bar, scale_px(10, dpi), scale_px(6, dpi)),
            status_text,
            st.theme.font_small,
            status_ink,
            FluentAlign::Left,
        );
    }
}

fn paint_comp_to_hdc(state: &Rc<RefCell<CompState>>, hwnd: HWND, hdc: HDC) {
    if hdc.is_null() {
        return;
    }
    let Ok(st) = state.try_borrow() else {
        return;
    };
    let mut client = RECT {
        left: 0,
        top: 0,
        right: COMP_DEF_W,
        bottom: COMP_DEF_H,
    };
    // SAFETY: Queries live client rect for DIB sizing.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
    }
    let (cw, ch) = (rect_w(client), rect_h(client));
    if cw > 0 && ch > 0 {
        // SAFETY: `hdc` is live during `WM_PAINT`/`WM_PRINTCLIENT`; `ScrubbedDib` zeroizes on drop.
        if let Some(mut dib) = unsafe { ScrubbedDib::new(hdc, cw, ch) } {
            let (pill_fill, pill_ink, pill_txt, summary) = comp_vault_summary(&st);
            let pill_w = scale_px(196, st.theme.dpi);
            let pill_rc = rect_xywh(
                st.layout.vault_box.right - pill_w,
                st.layout.vault_box.top,
                pill_w,
                scale_px(22, st.theme.dpi),
            );
            let (status_tone, status_text) = st.effective_status();
            paint_comp_shapes(&mut dib, &st, pill_rc, pill_fill, status_tone);
            // SAFETY: `dib` and `hdc` are valid during `WM_PAINT`/`WM_PRINTCLIENT`.
            unsafe {
                paint_comp_texts(
                    &mut dib,
                    &st,
                    pill_rc,
                    pill_ink,
                    &pill_txt,
                    &summary,
                    (status_tone, &status_text),
                );
                dib.present_to(hdc, 0, 0);
            }
        }
    }
}

fn paint_comp(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    // CRT9-L08: Resync dynamic status-bar height (grow & shrink) before `BeginPaint` on live
    // security degradation transitions.
    let _ = resync_comp_status_layout_if_needed(state);
    // SAFETY: `PAINTSTRUCT` is a plain C POD struct valid when all-zero initialized before `BeginPaint`.
    let mut ps: PAINTSTRUCT = unsafe { core::mem::zeroed() };
    // SAFETY: Standard Win32 paint cycle.
    let hdc = unsafe { BeginPaint(hwnd, ptr::from_mut(&mut ps)) };
    if hdc.is_null() {
        return;
    }
    paint_comp_to_hdc(state, hwnd, hdc);
    // SAFETY: Finishes paint cycle.
    unsafe {
        let _ = EndPaint(hwnd, ptr::from_ref(&ps));
    }
}

const fn comp_btn_spec(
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

const fn resolve_comp_static_btn(
    id: u16,
    lang: Lang,
    p: &crate::theme::Palette,
) -> Option<(FluentBtnVariant, &'static str, u32, bool)> {
    let tuple = match id {
        companion_cmd::BTN_GEN_PQA => (
            FluentBtnVariant::Primary,
            companion_ui::btn_gen_pqa(lang),
            p.card_bg,
            true,
        ),
        companion_cmd::BTN_GEN_PQB => (
            FluentBtnVariant::Primary,
            companion_ui::btn_gen_pqb(lang),
            p.card_bg,
            true,
        ),
        companion_cmd::BTN_IMPORT_SSBK => (
            FluentBtnVariant::Secondary,
            companion_ui::btn_import_ssbk(lang),
            p.card_bg,
            false,
        ),
        companion_cmd::BTN_EXPORT_SSBK => (
            FluentBtnVariant::Secondary,
            companion_ui::btn_export_ssbk(lang),
            p.card_bg,
            false,
        ),
        companion_cmd::BTN_LOCK_VAULT => (
            FluentBtnVariant::DangerGhost,
            companion_ui::btn_lock_vault(lang),
            p.card_bg,
            false,
        ),
        companion_cmd::BTN_COPY_PUBKEY => (
            FluentBtnVariant::Subtle,
            companion_ui::btn_copy_pubkey(lang),
            p.card_bg,
            false,
        ),
        companion_cmd::BTN_COPY_FP => (
            FluentBtnVariant::Subtle,
            companion_ui::btn_copy_fp(lang),
            p.card_bg,
            false,
        ),
        companion_cmd::BTN_IMPORT_PEER => (
            FluentBtnVariant::Secondary,
            companion_ui::btn_import_peer(lang),
            p.card_bg,
            false,
        ),
        companion_cmd::BTN_ENC_SSP => (
            FluentBtnVariant::Primary,
            companion_ui::btn_enc_ssp(lang),
            p.card_bg,
            true,
        ),
        companion_cmd::BTN_ENC_AGE => (
            FluentBtnVariant::Secondary,
            companion_ui::btn_enc_age(lang),
            p.card_bg,
            false,
        ),
        companion_cmd::BTN_ENC_SOS_TFS1 => (
            FluentBtnVariant::Secondary,
            companion_ui::btn_enc_sos_tfs1(lang),
            p.card_bg,
            false,
        ),
        companion_cmd::BTN_CLEAR_ALL => (
            FluentBtnVariant::Secondary,
            companion_ui::btn_clear(lang),
            p.window_bg,
            false,
        ),
        _ => return None,
    };
    Some(tuple)
}

const fn resolve_comp_button_spec(st: &CompState, id: u16) -> Option<OwnerButtonSpec<'static>> {
    let p = &st.theme.palette;
    let lang = st.lang();
    if let Some((var, lbl, bg, bold)) = resolve_comp_static_btn(id, lang, p) {
        return Some(comp_btn_spec(var, lbl, bg, bold));
    }
    match id {
        companion_cmd::BTN_CLOSE => {
            let active = st.is_worker_active();
            let (v, l) = if active {
                (
                    FluentBtnVariant::DangerSolid,
                    companion_ui::btn_cancel(lang),
                )
            } else {
                (FluentBtnVariant::Subtle, companion_ui::btn_close(lang))
            };
            Some(comp_btn_spec(v, l, p.window_bg, active))
        }
        companion_cmd::CHK_SHRED_SOURCE => {
            let shred_bg = if st.shred_source_after_verify {
                p.warning_bg
            } else {
                p.subtle_bg
            };
            Some(OwnerButtonSpec {
                toggle_switch: Some((st.shred_source_after_verify, true)),
                ..comp_btn_spec(
                    FluentBtnVariant::Subtle,
                    companion_ui::shred_toggle_label(lang),
                    shred_bg,
                    st.shred_source_after_verify,
                )
            })
        }
        _ => None,
    }
}

fn draw_comp_button(state: &Rc<RefCell<CompState>>, dis: &DRAWITEMSTRUCT) {
    let st = state.borrow();
    let id = u16::try_from(dis.CtlID).unwrap_or(0);
    if let Some(spec) = resolve_comp_button_spec(&st, id) {
        draw_fluent_owner_button(dis, &st.theme, &spec);
    }
}

fn handle_comp_timer(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let (expired, lang) = {
        let st = state.borrow();
        (
            st.clipboard_receipt
                .is_some_and(|r| r.is_expired(Instant::now())),
            st.lang(),
        )
    };
    if !expired {
        return;
    }
    let mut receipt = state.borrow_mut().clipboard_receipt.take();
    let status = clear_protected_clipboard_if_owned(hwnd, &mut receipt);
    state.borrow_mut().clipboard_receipt = receipt;
    if receipt.is_none() {
        // SAFETY: Stops companion clipboard timer once cleared or overwritten.
        unsafe {
            let _ = KillTimer(hwnd, TIMER_COMP_CLIP_ID);
        }
    }
    match status {
        ClipboardClearStatus::Cleared => set_comp_status(
            state,
            BannerTone::Neutral,
            String::from(companion_ui::clip_auto_cleared(lang)),
        ),
        ClipboardClearStatus::OverwrittenByOther => set_comp_status(
            state,
            BannerTone::Neutral,
            String::from(companion_ui::clip_overwritten(lang)),
        ),
        ClipboardClearStatus::RetryBusy => set_comp_status(
            state,
            BannerTone::Warning,
            String::from(companion_ui::clip_retry_busy(lang)),
        ),
        ClipboardClearStatus::NothingToClear => {}
    }
}

fn handle_comp_dpichanged(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    wparam: WPARAM,
    lparam: LPARAM,
) {
    let new_dpi = u32::try_from(wparam & 0xFFFF).unwrap_or(96).max(96);
    // Keep `old_theme` alive until strictly AFTER `field_pw.apply_theme(...)` detaches from old
    // `HFONT`, and update `WM_SETICON` strictly outside any `RefCell` borrow (`BLK10-EXT-17`).
    let old_theme = {
        let mut st = state.borrow_mut();
        let mode = st.theme.mode;
        let lang = st.lang();
        let prev = core::mem::replace(
            &mut st.theme,
            ThemeResources::new_for_lang(mode, new_dpi, lang),
        );
        let palette = st.theme.palette;
        let font_body = st.theme.font_body;
        if let Some(ref c) = st.controls {
            c.field_pw.apply_theme(palette, font_body, new_dpi);
        }
        prev
    };
    drop(old_theme);
    update_window_icons_for_dpi(hwnd, new_dpi, |big, small| {
        state
            .try_borrow_mut()
            .ok()
            .map(|mut st| st.dynamic_icons.replace_handles(big, small))
    });
    let (min_w, min_h) = outer_comp_size(
        scale_px(COMP_MIN_W, new_dpi),
        scale_px(COMP_MIN_H, new_dpi),
        new_dpi,
    );
    let suggested = lparam as *const RECT;
    // SAFETY: Valid suggested rect from Windows on `WM_DPICHANGED`.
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
    sync_comp_layout(state);
}

fn handle_comp_vscroll(state: &Rc<RefCell<CompState>>, hwnd: HWND, wparam: WPARAM) {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries live client rect on UI thread.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut rc));
    }
    let ch = rect_h(rc);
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
        sync_comp_layout(state);
    }
}

fn handle_comp_mousewheel(state: &Rc<RefCell<CompState>>, hwnd: HWND, wparam: WPARAM) {
    let hi = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
    let delta = i32::from(i16::from_ne_bytes(hi.to_ne_bytes()));
    if delta == 0 {
        return;
    }
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries live client rect on UI thread.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut rc));
    }
    let ch = rect_h(rc);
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
        sync_comp_layout(state);
    }
}

fn finalize_comp_cleanup(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    unregister_session_lock_watch(hwnd);
    // SAFETY: Cancels companion clipboard & idle timers if running.
    unsafe {
        let _ = KillTimer(hwnd, TIMER_COMP_CLIP_ID);
        let _ = KillTimer(hwnd, TIMER_COMP_IDLE_ID);
    }
    let (mut receipt, worker_opt) = {
        let mut st = state.borrow_mut();
        st.lifecycle = CompLifecycle::Closed;
        st.lock_epoch = st.lock_epoch.wrapping_add(1);
        st.shred_source_after_verify = false;
        if let Some(ref c) = st.controls {
            c.field_pw.clear();
        }
        // CRT-18: Clear shared PQ vault in RAM on Companion close so unlocked private keys
        // never outlive the Companion window unexpectedly.
        *st.vault_slot.borrow_mut() = None;
        let w = st.worker.take();
        if let Some(ref worker) = w {
            worker.cancel.store(true, Ordering::Release);
        }
        (st.clipboard_receipt.take(), w)
    };
    join_comp_worker_detached(hwnd, worker_opt);
    let _ = clear_protected_clipboard_if_owned(hwnd, &mut receipt);
    let _ = clear_any_owned_protected_clipboard(hwnd);
    let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
    scrub_ui_thread_stack();
}

/// Executes in-place idle lock on Companion (`CRT-18`, `KB-14-01`): wipes Companion password,
/// shared `pq_vault`, and protected clipboard without destroying the window.
fn execute_comp_idle_lock(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let mut receipt = {
        let mut st = state.borrow_mut();
        st.last_activity = Instant::now();
        st.lock_epoch = st.lock_epoch.wrapping_add(1);
        st.shred_source_after_verify = false;
        if let Some(ref c) = st.controls {
            c.field_pw.clear();
        }
        *st.vault_slot.borrow_mut() = None;
        st.clipboard_receipt.take()
    };
    // SAFETY: Stops clipboard countdown timer if running.
    unsafe {
        let _ = KillTimer(hwnd, TIMER_COMP_CLIP_ID);
    }
    let _ = clear_protected_clipboard_if_owned(hwnd, &mut receipt);
    let _ = clear_any_owned_protected_clipboard(hwnd);
    scrub_ui_thread_stack();
    let lang = state.borrow().lang();
    set_comp_status(
        state,
        BannerTone::Warning,
        String::from(companion_ui::idle_locked(lang)),
    );
    sync_comp_layout(state);
}

/// Locks an idle Companion window in-place by HWND strictly outside any caller `AppState` borrow
/// (`KB-14-01`). Returns `true` if Companion was alive, not busy, and locked cleanly.
pub(crate) fn lock_companion_for_idle_by_hwnd(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    // SAFETY: Validates live HWND on owning UI thread before reading `GWLP_USERDATA`.
    if unsafe { IsWindow(hwnd) == 0 } {
        return false;
    }
    let Some(state) = clone_comp_state(hwnd) else {
        return false;
    };
    let can_lock = {
        let st = state.borrow();
        !st.is_busy()
    };
    if !can_lock {
        return false;
    }
    execute_comp_idle_lock(&state, hwnd);
    true
}

/// Checks the 300 s idle auto-lock timer on Companion Window (`CRT-18`, `KB-14-01`).
/// Requires BOTH Companion-local inactivity AND process-wide whole-app inactivity `>= 300 s`
/// before wiping shared `pq_vault` and locking Companion, so active `.ssp` viewing/decryption
/// in Main, Explorer, or Viewer never loses unlocked PQ keys mid-session.
fn handle_comp_idle_timer(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    // CRT9-L08: Detect runtime security degradation banner growth/shrink on idle ticks as well.
    let _ = resync_comp_status_layout_if_needed(state);
    let idle_limit = Duration::from_secs(COMP_IDLE_LOCK_SECS);
    let should_lock = {
        let st = state.borrow();
        if st.is_busy()
            || st.last_activity.elapsed() < idle_limit
            || shared_ui_idle_elapsed() < idle_limit
        {
            false
        } else {
            st.has_idle_lockable_secrets()
        }
    };
    if !should_lock {
        return;
    }
    execute_comp_idle_lock(state, hwnd);
}

fn handle_comp_getminmaxinfo(state: &Rc<RefCell<CompState>>, lparam: LPARAM) {
    let dpi = state.borrow().theme.dpi;
    let (min_w, min_h) = outer_comp_size(scale_px(COMP_MIN_W, dpi), scale_px(COMP_MIN_H, dpi), dpi);
    let mmi = lparam as *mut MINMAXINFO;
    // SAFETY: `mmi` is provided by Windows for `WM_GETMINMAXINFO`.
    if let Some(info) = unsafe { mmi.as_mut() } {
        info.ptMinTrackSize.x = min_w;
        info.ptMinTrackSize.y = min_h;
    }
}

fn handle_comp_keydown(state: &Rc<RefCell<CompState>>, hwnd: HWND, wparam: WPARAM) -> bool {
    let vk = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
    if vk == VK_ESCAPE && state.borrow().is_worker_active() {
        cancel_comp_worker(state);
        return true;
    }
    // SAFETY: Queries modifier key states on UI thread (guard against AltGr).
    let ctrl = unsafe { (GetKeyState(i32::from(VK_CONTROL)).cast_unsigned() & 0x8000) != 0 };
    let shift = unsafe { (GetKeyState(i32::from(VK_SHIFT)).cast_unsigned() & 0x8000) != 0 };
    let alt = unsafe { (GetKeyState(i32::from(VK_MENU)).cast_unsigned() & 0x8000) != 0 };
    if vk == VK_DELETE && ctrl && shift && !alt {
        handle_comp_clear_all(state, hwnd);
        return true;
    }
    false
}

/// Attaches the `Rc<RefCell<CompState>>` pointer into `GWLP_USERDATA` during `WM_NCCREATE` and
/// forwards to `DefWindowProcW` so Win32 commits `CREATESTRUCTW::lpszName` (`CRT10-L03`).
///
/// # Safety
/// Must only be called from `comp_wnd_proc` on `WM_NCCREATE` with Windows-supplied `lparam`
/// pointing to a valid `CREATESTRUCTW` whose `lpCreateParams` points to a stack [`CompCreateInit`].
unsafe fn handle_comp_nccreate(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let cs = lparam as *const CREATESTRUCTW;
    if !cs.is_null() {
        let init = (*cs).lpCreateParams.cast::<CompCreateInit>();
        if !init.is_null() {
            if let Some(st) = (*init).state.take() {
                st.borrow_mut().hwnd = hwnd;
                let raw = Rc::into_raw(st);
                let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
            }
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Reclaims the `Rc<RefCell<CompState>>` stored in `GWLP_USERDATA` once during `WM_NCDESTROY`.
///
/// # Safety
/// Must only be called from `comp_wnd_proc` on `WM_NCDESTROY` on the owning UI thread; the
/// raw pointer in `GWLP_USERDATA` was installed by [`handle_comp_nccreate`] and is zeroed first.
unsafe fn handle_comp_ncdestroy(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let raw = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    if raw != 0 {
        let st = Rc::from_raw(raw as *const RefCell<CompState>);
        st.borrow_mut().lifecycle = CompLifecycle::Closed;
        drop(st);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn handle_comp_wm_close(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    if state.borrow().modal_depth > 0 {
        state.borrow_mut().lifecycle = CompLifecycle::PendingCloseAfterModal;
        handle_comp_session_lock(state, hwnd);
        return;
    }
    finalize_comp_cleanup(state, hwnd);
    scrub_window_surface_black(hwnd);
    // SAFETY: Destroys window cleanly with zero active nested modals.
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
}

fn dispatch_comp_system_msg(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> Option<LRESULT> {
    match msg {
        WM_ACTIVATE => {
            let active_state = u32::try_from(wparam & 0xFFFF).unwrap_or(0);
            if active_state == WA_INACTIVE {
                if let Some(ref c) = state.borrow().controls {
                    c.field_pw.set_revealed(false);
                }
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
                handle_comp_session_lock(state, hwnd);
            }
            Some(0)
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                handle_comp_session_lock(state, hwnd);
            }
            Some(0)
        }
        WM_POWERBROADCAST => {
            if wparam == PBT_APMSUSPEND_EVENT {
                handle_comp_session_lock(state, hwnd);
            }
            Some(1)
        }
        WM_SYSCOMMAND => {
            let sys_cmd = wparam & 0xFFF0;
            if sys_cmd == SC_SCREENSAVE_CMD || (sys_cmd == SC_MONITORPOWER_CMD && lparam != -1) {
                handle_comp_session_lock(state, hwnd);
            }
            None
        }
        WM_GETMINMAXINFO => {
            handle_comp_getminmaxinfo(state, lparam);
            Some(0)
        }
        WM_DPICHANGED => {
            handle_comp_dpichanged(state, hwnd, wparam, lparam);
            Some(0)
        }
        WM_VSCROLL => {
            state.borrow_mut().touch_activity();
            handle_comp_vscroll(state, hwnd, wparam);
            Some(0)
        }
        WM_MOUSEWHEEL => {
            state.borrow_mut().touch_activity();
            handle_comp_mousewheel(state, hwnd, wparam);
            Some(0)
        }
        _ => None,
    }
}

fn handle_comp_minimize(state: &Rc<RefCell<CompState>>, hwnd: HWND) {
    let mut receipt = {
        let mut st = state.borrow_mut();
        if let Some(ref c) = st.controls {
            c.field_pw.clear();
        }
        *st.vault_slot.borrow_mut() = None;
        st.clipboard_receipt.take()
    };
    let _ = clear_protected_clipboard_if_owned(hwnd, &mut receipt);
    let _ = clear_any_owned_protected_clipboard(hwnd);
    scrub_ui_thread_stack();
}

/// Win32 window procedure for the `SendOtherSocials` PC Companion window (`PcCryptorCompWnd`).
///
/// # Safety
/// Must only be invoked by Windows as the registered `WNDCLASSEXW::lpfnWndProc` callback on the
/// owning UI thread with valid Win32 message parameters.
unsafe extern "system" fn comp_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        return handle_comp_nccreate(hwnd, msg, wparam, lparam);
    }
    if msg == WM_NCDESTROY {
        return handle_comp_ncdestroy(hwnd, msg, wparam, lparam);
    }
    if is_blocked_ime_or_uia_msg(msg) {
        // CRT13-S2-01: Block `WM_GETOBJECT` and all 12 `WM_IME_*` messages directly without
        // `DefWindowProcW` fall-through so OS IME/TSF cannot capture mistyped passphrases,
        // scrape UIA, or synthesize `WM_KEYDOWN` (`touch_activity()` / `VK_ESCAPE` /
        // `Ctrl+Shift+Delete`) on `PcCryptorCompWnd`.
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

    let Some(state) = clone_comp_state(hwnd) else {
        // SAFETY: Default window procedure when no state attached.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };
    dispatch_comp_message(&state, hwnd, msg, wparam, lparam)
}

fn dispatch_comp_message(
    state: &Rc<RefCell<CompState>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(res) = dispatch_comp_system_msg(state, hwnd, msg, wparam, lparam) {
        return res;
    }

    match msg {
        WM_CREATE => {
            detach_ime_context(hwnd);
            if !create_comp_controls(state) {
                return -1;
            }
            // SAFETY: Arms 500 ms periodic idle auto-lock & KB-14I-01 DLL-load thread-DACL watchdog
            // on live companion HWND (`CRT-18`, `KB-14I-01`, `CRT10-L03`).
            unsafe {
                let _ = SetTimer(hwnd, TIMER_COMP_IDLE_ID, TIMER_COMP_IDLE_MS, None);
            }
            0
        }
        WM_QUERYENDSESSION | WM_ERASEBKGND => 1,
        WM_APP_COMP_WORKER_DONE => {
            finish_comp_worker(state, hwnd);
            0
        }
        WM_KEYDOWN => {
            state.borrow_mut().touch_activity();
            if handle_comp_keydown(state, hwnd, wparam) {
                return 0;
            }
            // SAFETY: Default key handling.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_APP_PASSWORD_CHANGED | WM_APP_PASSWORD_SUBMIT | WM_APP_PASSWORD_TAB => {
            state.borrow_mut().touch_activity();
            0
        }
        WM_APP_PASSWORD_TRUNCATED => {
            handle_comp_password_truncated(state);
            0
        }
        WM_SIZE => {
            if wparam == usize::try_from(SIZE_MINIMIZED).unwrap_or(1) {
                handle_comp_minimize(state, hwnd);
                return 0;
            }
            sync_comp_layout(state);
            0
        }
        WM_TIMER => {
            let _ = pccryptor_core::sweep_process_threads_dacl_if_dll_loaded();
            if wparam == TIMER_COMP_CLIP_ID {
                handle_comp_timer(state, hwnd);
            } else if wparam == TIMER_COMP_WORKER_ID {
                poll_comp_worker_once(state, hwnd);
            } else if wparam == TIMER_COMP_IDLE_ID {
                handle_comp_idle_timer(state, hwnd);
            }
            0
        }
        WM_PAINT => {
            paint_comp(state, hwnd);
            0
        }
        0x0317 | 0x0318 => {
            // CRT6-M2: Never paint live client content on external `WM_PRINT` / `WM_PRINTCLIENT`
            // (`PrintWindow`); return ONLY the zero-trace iconic placeholder surface.
            let mode = state.borrow().theme.mode;
            paint_zero_trace_iconic_to_hdc(hwnd, wparam as HDC, mode);
            0
        }
        WM_DRAWITEM => {
            let dis = lparam as *const DRAWITEMSTRUCT;
            if !dis.is_null() {
                // SAFETY: Valid `DRAWITEMSTRUCT` for owner-drawn button.
                draw_comp_button(state, unsafe { &*dis });
            }
            1
        }
        WM_COMMAND => {
            let id = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
            let notify = u16::try_from((wparam >> 16) & 0xFFFF).unwrap_or(0);
            if notify == u16::try_from(BN_CLICKED).unwrap_or(0) {
                handle_comp_command(state, id);
            }
            0
        }
        WM_CLOSE => {
            handle_comp_wm_close(state, hwnd);
            0
        }
        WM_DESTROY => {
            finalize_comp_cleanup(state, hwnd);
            0
        }
        // SAFETY: Default handling for unhandled messages.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod crt7_tests {
    use super::*;

    #[test]
    fn crt7_l05_companion_status_persists_wda_failure_across_updates() {
        let vault_slot: SharedPqVault = Rc::new(RefCell::new(None));
        let comp = CompanionWindow::create_with_lang(
            vault_slot,
            PathBuf::new(),
            ThemeMode::Light,
            Lang::Ru,
            false,
        )
        .expect("create companion");

        // Simulate WDA_EXCLUDEFROMCAPTURE rejection.
        comp.state.borrow_mut().capture_protected = false;
        set_comp_status(
            &comp.state,
            BannerTone::Neutral,
            String::from("Поля очищены."),
        );
        let snap1 = comp.snapshot();
        assert_eq!(snap1.status_tone, BannerTone::Warning);
        assert!(
            snap1.status_text.contains("WDA_EXCLUDEFROMCAPTURE"),
            "CRT7-L05: set_comp_status overwrote WDA warning: {}",
            snap1.status_text
        );
        assert!(snap1.status_text.contains("Поля очищены."));

        // Error status still surfaces cleanly as BannerTone::Error.
        set_comp_status(
            &comp.state,
            BannerTone::Error,
            String::from("Ошибка открытия .ssbk."),
        );
        let snap2 = comp.snapshot();
        assert_eq!(snap2.status_tone, BannerTone::Error);
        assert_eq!(snap2.status_text, "Ошибка открытия .ssbk.");

        comp.close();
    }

    #[test]
    fn crt8_l06_companion_surfaces_warning_on_wm_app_password_truncated() {
        let vault_slot: SharedPqVault = Rc::new(RefCell::new(None));
        let comp = CompanionWindow::create_with_lang(
            vault_slot,
            PathBuf::new(),
            ThemeMode::Light,
            Lang::Ru,
            false,
        )
        .expect("create companion");

        // SAFETY: Dispatches `WM_APP_PASSWORD_TRUNCATED` to live Companion HWND on owning UI thread.
        unsafe {
            let _ = SendMessageW(comp.hwnd(), WM_APP_PASSWORD_TRUNCATED, 0, 0);
        }
        let snap = comp.snapshot();
        assert_eq!(snap.status_tone, BannerTone::Warning);
        assert!(
            snap.status_text.contains("4096") && snap.status_text.contains("обрезан"),
            "CRT8-L06: CompanionWindow must warn on WM_APP_PASSWORD_TRUNCATED, got: {}",
            snap.status_text
        );

        comp.close();
    }

    #[test]
    fn crt8_l05_crt9_l08_companion_status_grows_shrinks_and_resyncs_on_paint_idle_and_reveal() {
        let vault_slot: SharedPqVault = Rc::new(RefCell::new(None));
        let comp = CompanionWindow::create(vault_slot, PathBuf::new(), ThemeMode::Light, false)
            .expect("create companion");

        // Resize to compact 640x540 split width so multi-line warnings require growth.
        // SAFETY: Resizes hidden test Companion HWND on owning UI thread.
        unsafe {
            let _ = SetWindowPos(
                comp.hwnd(),
                ptr::null_mut(),
                0,
                0,
                640,
                540,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        sync_comp_layout(&comp.state);
        set_comp_status(&comp.state, BannerTone::Neutral, String::from("Готово."));
        let base_min_h = comp.state.borrow().last_status_min_h;
        let base_h = rect_h(comp.state.borrow().layout.status_bar);

        // 1. Long multi-warning status grows status_bar cleanly.
        let long_msg = "Внимание: Windows отклонила WDA_EXCLUDEFROMCAPTURE — защита от снимков экрана не активна, показ пароля заблокирован. • Внимание: не удалось заблокировать часть буферов в RAM (VirtualLock). • Предупреждение: часть системных защит процесса не активна.";
        set_comp_status(&comp.state, BannerTone::Warning, String::from(long_msg));
        let grown_min_h = comp.state.borrow().last_status_min_h;
        let grown_h = rect_h(comp.state.borrow().layout.status_bar);
        assert!(
            grown_min_h > base_min_h && grown_h > base_h,
            "CRT9-L08 Companion status_bar must grow (base={base_h}, grown={grown_h})"
        );

        // 2. Clearing warning shrinks status_bar back cleanly (no one-way ratchet!).
        set_comp_status(&comp.state, BannerTone::Neutral, String::from("Готово."));
        let shrunk_min_h = comp.state.borrow().last_status_min_h;
        let shrunk_h = rect_h(comp.state.borrow().layout.status_bar);
        assert!(
            shrunk_min_h < grown_min_h && shrunk_h < grown_h,
            "CRT9-L08 Companion status_bar must shrink back (grown={grown_h}, shrunk={shrunk_h})"
        );

        // 3. `set_password_revealed(true)` while WDA is inactive routes through `set_comp_status`
        //    and grows status_bar!
        comp.state.borrow_mut().capture_protected = false;
        comp.set_password_revealed(true);
        assert!(
            comp.state.borrow().last_status_min_h > shrunk_min_h,
            "CRT9-L08 set_password_revealed blocked-by-WDA must resync status_bar height"
        );

        // 4. Direct runtime degradation state flip -> idle timer & paint resync detect grow+shrink.
        comp.state.borrow_mut().status_text = String::from(long_msg);
        handle_comp_idle_timer(&comp.state, comp.hwnd());
        assert!(
            rect_h(comp.state.borrow().layout.status_bar) > shrunk_h,
            "CRT9-L08 Companion idle timer must resync grown status_bar"
        );
        {
            let mut st = comp.state.borrow_mut();
            st.capture_protected = true;
            st.status_text = String::from("Готово.");
        }
        assert!(
            resync_comp_status_layout_if_needed(&comp.state),
            "CRT9-L08 Companion paint-path resync must detect shrunk status_bar"
        );
        assert!(
            rect_h(comp.state.borrow().layout.status_bar) < grown_h,
            "CRT9-L08 Companion paint-path resync must shrink status_bar back"
        );
        assert!(
            !resync_comp_status_layout_if_needed(&comp.state),
            "CRT9-L08 Companion resync must converge immediately with zero oscillation"
        );

        comp.close();
    }

    #[test]
    fn crt10_l03_companion_window_commits_exact_os_title_via_defwindowproc_in_nccreate() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowTextLengthW, GetWindowTextW};

        let vault_slot: SharedPqVault = Rc::new(RefCell::new(None));
        let comp = CompanionWindow::create_with_lang(
            vault_slot,
            PathBuf::new(),
            ThemeMode::Light,
            Lang::Ru,
            false,
        )
        .expect("create companion");

        // SAFETY: Queries live Companion HWND title on owning UI thread.
        let len = unsafe { GetWindowTextLengthW(comp.hwnd()) };
        assert!(
            len > 0,
            "CRT10-L03 Companion OS window title must be non-empty (GetWindowTextLengthW={len})"
        );
        let mut buf = vec![0u16; usize::try_from(len).expect("positive len") + 1];
        // SAFETY: `buf` has space for `len + 1` UTF-16 code units including NUL terminator.
        let copied = unsafe {
            GetWindowTextW(
                comp.hwnd(),
                buf.as_mut_ptr(),
                i32::try_from(buf.len()).expect("i32 len"),
            )
        };
        let title = String::from_utf16_lossy(&buf[..usize::try_from(copied).expect("copied")]);
        assert_eq!(
            title, "PcCryptor — ПК-компаньон SendOtherSocials (PQ / .age / TFS1)",
            "CRT10-L03 Companion OS titlebar mismatch"
        );

        comp.close();
    }

    #[test]
    fn crt13_s2_01_companion_detaches_ime_blocks_wm_ime_uia_and_prevents_idle_reset_or_btn_click() {
        use crate::secure_field::{
            pump_queued_window_messages, query_ime_context_raw, ALL_BLOCKED_WM_IME_MSGS,
            WM_GETOBJECT, WM_IME_KEYDOWN, WM_IME_KEYUP,
        };
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_SPACE;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetWindowTextLengthW, GetWindowTextW, WM_KEYUP,
        };

        let vault_slot: SharedPqVault = Rc::new(RefCell::new(None));
        let comp = CompanionWindow::create_with_lang(
            vault_slot,
            PathBuf::new(),
            ThemeMode::Light,
            Lang::Ru,
            false,
        )
        .expect("create companion");
        let comp_hwnd = comp.hwnd();
        // SAFETY: Queries child `BTN_CLOSE` HWND on live `comp_hwnd`.
        let btn_close = unsafe { GetDlgItem(comp_hwnd, i32::from(companion_cmd::BTN_CLOSE)) };
        assert!(!btn_close.is_null(), "Companion BTN_CLOSE must exist");

        // 1. IME detached on creation, WM_SETFOCUS, and WM_INPUTLANGCHANGE for both
        //    CompanionWindow and subclassed BTN_CLOSE.
        assert_eq!(
            query_ime_context_raw(comp_hwnd),
            0,
            "CRT13-S2-01: CompanionWindow must detach IME context on creation"
        );
        assert_eq!(
            query_ime_context_raw(btn_close),
            0,
            "CRT13-S2-01: Companion BTN_CLOSE must detach IME context on creation"
        );
        // SAFETY: Sends focus & input-language switch messages to live Companion HWNDs.
        unsafe {
            let _ = SendMessageW(comp_hwnd, WM_SETFOCUS, 0, 0);
            let _ = SendMessageW(comp_hwnd, WM_INPUTLANGCHANGE, 0, 0x0419_0419);
            let _ = SendMessageW(btn_close, WM_SETFOCUS, 0, 0);
            let _ = SendMessageW(btn_close, WM_INPUTLANGCHANGE, 0, 0x0419_0419);
        }
        assert_eq!(
            query_ime_context_raw(comp_hwnd),
            0,
            "CRT13-S2-01: CompanionWindow must stay IME-detached after WM_SETFOCUS & WM_INPUTLANGCHANGE"
        );
        assert_eq!(
            query_ime_context_raw(btn_close),
            0,
            "CRT13-S2-01: Companion BTN_CLOSE must stay IME-detached after WM_SETFOCUS & WM_INPUTLANGCHANGE"
        );

        // 2. WM_GETOBJECT returns 0 on CompanionWindow, and all 12/12 WM_IME_* return 0 on both
        //    CompanionWindow and subclassed BTN_CLOSE.
        // SAFETY: Synchronous UIA & IME probes against live Companion HWNDs.
        unsafe {
            assert_eq!(
                SendMessageW(comp_hwnd, WM_GETOBJECT, 0, -4isize),
                0,
                "CRT13-S2-01: CompanionWindow must return 0 for WM_GETOBJECT"
            );
            for ime_msg in ALL_BLOCKED_WM_IME_MSGS {
                assert_eq!(
                    SendMessageW(comp_hwnd, ime_msg, usize::from(VK_ESCAPE), 0),
                    0,
                    "CRT13-S2-01: CompanionWindow must return 0 for IME message 0x{ime_msg:04X}"
                );
                assert_eq!(
                    SendMessageW(btn_close, ime_msg, usize::from(VK_SPACE), 0),
                    0,
                    "CRT13-S2-01: Companion BTN_CLOSE must return 0 for IME message 0x{ime_msg:04X}"
                );
            }
        }

        // 3. Backdate both local and shared CRT-18 idle clocks, then post WM_IME_KEYDOWN
        //    (VK_ESCAPE & 'A') to CompanionWindow and WM_IME_KEYDOWN/KEYUP(VK_SPACE) to BTN_CLOSE:
        //    must cause ZERO touch_activity() reset and MUST NOT close CompanionWindow!
        let backdate = Duration::from_secs(120);
        if let Some(past) = Instant::now().checked_sub(backdate) {
            comp.state.borrow_mut().last_activity = past;
        }
        backdate_shared_ui_activity_for_test(backdate);

        // SAFETY: Posts blocked IME keystrokes to CompanionWindow and BTN_CLOSE.
        unsafe {
            let _ = PostMessageW(
                comp_hwnd,
                WM_IME_KEYDOWN,
                usize::from(VK_ESCAPE),
                0x0001_0001,
            );
            let _ = PostMessageW(comp_hwnd, WM_IME_KEYDOWN, 0x41, 0x001E_0001);
            let _ = PostMessageW(
                btn_close,
                WM_IME_KEYDOWN,
                usize::from(VK_SPACE),
                0x0039_0001,
            );
            let _ = PostMessageW(btn_close, WM_IME_KEYUP, usize::from(VK_SPACE), 0xC039_0001);
        }
        pump_queued_window_messages(btn_close);
        pump_queued_window_messages(comp_hwnd);

        // SAFETY: Queries whether `comp_hwnd` is still alive after IME probes.
        assert_ne!(
            unsafe { IsWindow(comp_hwnd) },
            0,
            "CRT13-S2-01: WM_IME_KEYDOWN(VK_ESCAPE) / BTN_CLOSE WM_IME_KEYDOWN(VK_SPACE) must NOT close Companion"
        );
        assert!(
            comp.state.borrow().last_activity.elapsed() >= Duration::from_secs(60),
            "CRT13-S2-01: WM_IME_KEYDOWN must NOT reset Companion local last_activity"
        );
        assert!(
            shared_ui_idle_elapsed() >= Duration::from_secs(60),
            "CRT13-S2-01: WM_IME_KEYDOWN must NOT reset shared CRT-18 idle clock"
        );

        // 4. Companion password field still accepts normal Latin & Cyrillic WM_CHAR and OS title
        //    remains intact.
        {
            let st = comp.state.borrow();
            let field_pw = &st.controls.as_ref().expect("comp controls").field_pw;
            field_pw.send_char('A');
            field_pw.send_char('Я');
            assert_eq!(
                field_pw.export_locked_bytes().as_bytes(),
                "AЯ".as_bytes(),
                "CRT13-S2-01: Companion SecurePasswordField must preserve normal Latin & Cyrillic input"
            );
        }
        // SAFETY: Queries live Companion OS titlebar via GetWindowTextW.
        let title = unsafe {
            let len = GetWindowTextLengthW(comp_hwnd);
            let mut buf = vec![0u16; usize::try_from(len.max(0)).unwrap_or(0) + 1];
            let copied = GetWindowTextW(
                comp_hwnd,
                buf.as_mut_ptr(),
                i32::try_from(buf.len()).unwrap_or(0),
            );
            String::from_utf16_lossy(&buf[..usize::try_from(copied.max(0)).unwrap_or(0)])
        };
        assert_eq!(
            title, "PcCryptor — ПК-компаньон SendOtherSocials (PQ / .age / TFS1)",
            "CRT13-S2-01: Companion OS titlebar must stay intact"
        );

        // 5. Normal WM_KEYDOWN/WM_KEYUP(VK_SPACE) on BTN_CLOSE must still close Companion cleanly!
        // SAFETY: Sends normal Space press/release to subclassed BTN_CLOSE.
        unsafe {
            let _ = SendMessageW(btn_close, WM_KEYDOWN, usize::from(VK_SPACE), 0x0039_0001);
            let _ = SendMessageW(btn_close, WM_KEYUP, usize::from(VK_SPACE), 0xC039_0001);
        }
        // SAFETY: Verifies Companion window closed via normal BTN_CLOSE Space activation.
        assert_eq!(
            unsafe { IsWindow(comp_hwnd) },
            0,
            "CRT13-S2-01: normal WM_KEYDOWN/KEYUP(VK_SPACE) on BTN_CLOSE must still close Companion"
        );
    }
}
