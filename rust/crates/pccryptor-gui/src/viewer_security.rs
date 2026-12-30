use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GlobalFree, BOOL, HWND, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateDIBSection, CreateSolidBrush, DeleteObject, ExtTextOutW, FillRect, GdiFlush, GetDC,
    GetTextExtentExPointW, GetTextMetricsW, ReleaseDC, SelectObject, SetTextColor, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, ETO_CLIPPED, ETO_IGNORELANGUAGE, HBITMAP, HDC, HFONT,
    TEXTMETRICW,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Memory::{
    GlobalAlloc, GlobalFlags, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetClientRect, GetWindowDisplayAffinity, SetWindowDisplayAffinity, SetWindowPos,
    HWND_NOTOPMOST, HWND_TOPMOST, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, WDA_EXCLUDEFROMCAPTURE,
    WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
};
use zeroize::{Zeroize, Zeroizing};

const DWMWA_FORCE_ICONIC_REPRESENTATION_ATTR: u32 = 7;
const DWMWA_HAS_ICONIC_BITMAP_ATTR: u32 = 10;
const DWMWA_DISALLOW_PEEK_ATTR: u32 = 12;
const NOTIFY_FOR_THIS_SESSION_VAL: u32 = 0;

type DwmSetWindowAttributeFn = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
type DwmInvalidateIconicBitmapsFn = unsafe extern "system" fn(HWND) -> i32;
type DwmSetIconicThumbnailFn = unsafe extern "system" fn(HWND, HBITMAP, u32) -> i32;
type DwmSetIconicLivePreviewBitmapFn =
    unsafe extern "system" fn(HWND, HBITMAP, *const POINT, u32) -> i32;
type WtsRegisterSessionNotificationFn = unsafe extern "system" fn(HWND, u32) -> BOOL;
type WtsUnRegisterSessionNotificationFn = unsafe extern "system" fn(HWND) -> BOOL;

struct DwmApi {
    set_window_attribute: Option<DwmSetWindowAttributeFn>,
    invalidate_iconic_bitmaps: Option<DwmInvalidateIconicBitmapsFn>,
    set_iconic_thumbnail: Option<DwmSetIconicThumbnailFn>,
    set_iconic_live_preview_bitmap: Option<DwmSetIconicLivePreviewBitmapFn>,
}

struct WtsApi {
    register_session_notification: Option<WtsRegisterSessionNotificationFn>,
    unregister_session_notification: Option<WtsUnRegisterSessionNotificationFn>,
}

static DWM_API: OnceLock<DwmApi> = OnceLock::new();
static WTS_API: OnceLock<WtsApi> = OnceLock::new();

/// Loads `dwmapi.dll` strictly from `%SystemRoot%\System32` (`CRT-05`), eliminating static PE IAT
/// import of non-`KnownDLL` `dwmapi.dll`.
fn dwm_api() -> &'static DwmApi {
    DWM_API.get_or_init(|| {
        const DWMAPI_W: &[u16] = &[
            b'd' as u16,
            b'w' as u16,
            b'm' as u16,
            b'a' as u16,
            b'p' as u16,
            b'i' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        // SAFETY: Loads system `dwmapi.dll` exclusively from `%SystemRoot%\System32` and resolves
        // exact Win32 ABI function pointers via `GetProcAddress`.
        unsafe {
            let hmod = LoadLibraryExW(
                DWMAPI_W.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            let _ = pccryptor_core::sweep_process_threads_dacl();
            if hmod.is_null() {
                return DwmApi {
                    set_window_attribute: None,
                    invalidate_iconic_bitmaps: None,
                    set_iconic_thumbnail: None,
                    set_iconic_live_preview_bitmap: None,
                };
            }
            let set_window_attribute =
                GetProcAddress(hmod, c"DwmSetWindowAttribute".as_ptr().cast()).map(|p| {
                    let raw: *const c_void = p as *const c_void;
                    core::mem::transmute::<*const c_void, DwmSetWindowAttributeFn>(raw)
                });
            let invalidate_iconic_bitmaps =
                GetProcAddress(hmod, c"DwmInvalidateIconicBitmaps".as_ptr().cast()).map(|p| {
                    let raw: *const c_void = p as *const c_void;
                    core::mem::transmute::<*const c_void, DwmInvalidateIconicBitmapsFn>(raw)
                });
            let set_iconic_thumbnail =
                GetProcAddress(hmod, c"DwmSetIconicThumbnail".as_ptr().cast()).map(|p| {
                    let raw: *const c_void = p as *const c_void;
                    core::mem::transmute::<*const c_void, DwmSetIconicThumbnailFn>(raw)
                });
            let set_iconic_live_preview_bitmap =
                GetProcAddress(hmod, c"DwmSetIconicLivePreviewBitmap".as_ptr().cast()).map(|p| {
                    let raw: *const c_void = p as *const c_void;
                    core::mem::transmute::<*const c_void, DwmSetIconicLivePreviewBitmapFn>(raw)
                });
            DwmApi {
                set_window_attribute,
                invalidate_iconic_bitmaps,
                set_iconic_thumbnail,
                set_iconic_live_preview_bitmap,
            }
        }
    })
}

/// Loads `wtsapi32.dll` strictly from `%SystemRoot%\System32` (`CRT-05`), eliminating static PE IAT
/// import of non-`KnownDLL` `wtsapi32.dll`.
fn wts_api() -> &'static WtsApi {
    WTS_API.get_or_init(|| {
        const WTSAPI32_W: &[u16] = &[
            b'w' as u16,
            b't' as u16,
            b's' as u16,
            b'a' as u16,
            b'p' as u16,
            b'i' as u16,
            b'3' as u16,
            b'2' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        // SAFETY: Loads system `wtsapi32.dll` exclusively from `%SystemRoot%\System32` and resolves
        // exact Win32 ABI function pointers via `GetProcAddress`.
        unsafe {
            let hmod = LoadLibraryExW(
                WTSAPI32_W.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            let _ = pccryptor_core::sweep_process_threads_dacl();
            if hmod.is_null() {
                return WtsApi {
                    register_session_notification: None,
                    unregister_session_notification: None,
                };
            }
            let register_session_notification =
                GetProcAddress(hmod, c"WTSRegisterSessionNotification".as_ptr().cast()).map(|p| {
                    let raw: *const c_void = p as *const c_void;
                    core::mem::transmute::<*const c_void, WtsRegisterSessionNotificationFn>(raw)
                });
            let unregister_session_notification = GetProcAddress(
                hmod,
                c"WTSUnRegisterSessionNotification".as_ptr().cast(),
            )
            .map(|p| {
                let raw: *const c_void = p as *const c_void;
                core::mem::transmute::<*const c_void, WtsUnRegisterSessionNotificationFn>(raw)
            });
            WtsApi {
                register_session_notification,
                unregister_session_notification,
            }
        }
    })
}

/// Invokes System32-pinned `dwmapi.dll!DwmSetWindowAttribute` (`CRT-05`).
///
/// # Safety
/// Caller must pass a valid `hwnd` and `pv_attribute` pointing to `cb_attribute` readable bytes.
pub(crate) unsafe fn dwm_set_window_attribute(
    hwnd: HWND,
    attr: u32,
    pv_attribute: *const c_void,
    cb_attribute: u32,
) -> i32 {
    dwm_api().set_window_attribute.map_or(-1, |f| {
        // SAFETY: Forwarded with caller-guaranteed pointer and size validity.
        unsafe { f(hwnd, attr, pv_attribute, cb_attribute) }
    })
}

/// Standard Win32 `CF_UNICODETEXT` clipboard format identifier (`13`).
const CF_UNICODETEXT_FMT: u32 = 13;

/// Win32 `GMEM_INVALID_HANDLE` sentinel returned by `GlobalFlags` for invalid/freed handles.
const GMEM_INVALID_HANDLE: u32 = 0x8000;
/// Win32 `GMEM_DISCARDED` flag (`0x4000`) indicating a discarded movable memory object.
const GMEM_DISCARDED_FLAG: u32 = 0x4000;
/// Win32 `GMEM_LOCKCOUNT` mask (`0x00FF`) reporting active `GlobalLock` reference count.
const GMEM_LOCKCOUNT_MASK: u32 = 0x00FF;

/// Default protected clipboard auto-clear timeout (20 seconds, per `CHG-001` / `DEC-002`).
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 20;

/// Inactivity auto-close presets for the Secure Viewer window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoClosePreset {
    Sec60,
    #[default]
    Sec120,
    Sec300,
    Off,
}

impl AutoClosePreset {
    /// Returns the inactivity duration or `None` when disabled.
    #[must_use]
    pub const fn duration(self) -> Option<Duration> {
        match self {
            Self::Sec60 => Some(Duration::from_secs(60)),
            Self::Sec120 => Some(Duration::from_secs(120)),
            Self::Sec300 => Some(Duration::from_secs(300)),
            Self::Off => None,
        }
    }

    /// Returns the total timeout in seconds, or `None` when disabled.
    #[must_use]
    pub const fn seconds(self) -> Option<u64> {
        match self {
            Self::Sec60 => Some(60),
            Self::Sec120 => Some(120),
            Self::Sec300 => Some(300),
            Self::Off => None,
        }
    }

    /// Cycles through `120с -> 300с -> Выкл -> 60с -> 120с`.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Sec60 => Self::Sec120,
            Self::Sec120 => Self::Sec300,
            Self::Sec300 => Self::Off,
            Self::Off => Self::Sec60,
        }
    }

    /// Concise Russian toolbar label for the preset (kept for backward compatibility).
    #[must_use]
    pub const fn label_ru(self) -> &'static str {
        self.label(pccryptor_core::Lang::Ru)
    }

    /// Concise localized toolbar label for the preset across Top-8 locales.
    #[must_use]
    pub const fn label(self, lang: pccryptor_core::Lang) -> &'static str {
        crate::i18n_gui::auto_close_preset_label(self, lang)
    }
}

/// DWM anti-peek hardening outcome reported in the viewer security snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DwmAntiPeekStatus {
    pub force_iconic: bool,
    pub has_iconic_bitmap: bool,
    pub disallow_peek: bool,
}

impl DwmAntiPeekStatus {
    /// Returns `true` when all three DWM anti-peek attributes were accepted by Windows.
    #[must_use]
    pub const fn all_active(self) -> bool {
        self.force_iconic && self.has_iconic_bitmap && self.disallow_peek
    }
}

/// Enables `WDA_EXCLUDEFROMCAPTURE` and empirically verifies the OS accepted it via
/// `GetWindowDisplayAffinity`.
#[must_use]
pub(crate) fn enable_viewer_capture_protection(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    // SAFETY: `hwnd` is a valid top-level window on the calling UI thread.
    unsafe {
        if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) == 0 {
            return false;
        }
        let mut actual = 0u32;
        GetWindowDisplayAffinity(hwnd, ptr::from_mut(&mut actual)) != 0
            && actual == WDA_EXCLUDEFROMCAPTURE
    }
}

/// Applies DWM anti-peek attributes (`DWMWA_FORCE_ICONIC_REPRESENTATION`,
/// `DWMWA_HAS_ICONIC_BITMAP`, `DWMWA_DISALLOW_PEEK`) so Alt+Tab, Taskbar hover, and Win+Tab
/// thumbnails never capture plaintext content.
#[must_use]
pub(crate) fn apply_dwm_anti_peek(hwnd: HWND) -> DwmAntiPeekStatus {
    if hwnd.is_null() {
        return DwmAntiPeekStatus::default();
    }
    let enabled: BOOL = 1;
    let size = u32::try_from(core::mem::size_of::<BOOL>()).unwrap_or(4);
    // SAFETY: `enabled` is a stack `BOOL` matching `size` for each System32-pinned DWM attribute.
    unsafe {
        let force_iconic = dwm_set_window_attribute(
            hwnd,
            DWMWA_FORCE_ICONIC_REPRESENTATION_ATTR,
            ptr::from_ref(&enabled).cast(),
            size,
        ) == 0;
        let has_iconic_bitmap = dwm_set_window_attribute(
            hwnd,
            DWMWA_HAS_ICONIC_BITMAP_ATTR,
            ptr::from_ref(&enabled).cast(),
            size,
        ) == 0;
        let disallow_peek = dwm_set_window_attribute(
            hwnd,
            DWMWA_DISALLOW_PEEK_ATTR,
            ptr::from_ref(&enabled).cast(),
            size,
        ) == 0;
        DwmAntiPeekStatus {
            force_iconic,
            has_iconic_bitmap,
            disallow_peek,
        }
    }
}

/// Requests DWM to re-query `WM_DWMSENDICONICTHUMBNAIL` / `WM_DWMSENDICONICLIVEPREVIEWBITMAP`
/// after a dynamic Light/Dark theme switch so Taskbar/Alt+Tab previews stay synchronized
/// (`BLK10-EXT-24`).
pub(crate) fn invalidate_dwm_iconic_bitmaps(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    if let Some(f) = dwm_api().invalidate_iconic_bitmaps {
        // SAFETY: Standard System32-pinned DWM call on live top-level window handle.
        unsafe {
            let _ = f(hwnd);
        }
    }
}

/// Supplies a calm zero-trace theme-matched `HBITMAP` with centered `B3-1` brand artwork in
/// response to `WM_DWMSENDICONICTHUMBNAIL` so Windows Taskbar / Alt+Tab previews never display
/// decrypted text, filenames, or images (`DESIGN-SPEC-V2.2-FLUENT` §10.4).
pub(crate) fn respond_dwm_iconic_thumbnail(
    hwnd: HWND,
    max_w: u32,
    max_h: u32,
    mode: crate::state::ThemeMode,
) {
    if hwnd.is_null() {
        return;
    }
    // Respect DWM's strict `<= max` upper bound even if Windows queries `< 32 px` (`BLK10-EXT-24`).
    let w = i32::try_from(max_w.clamp(1, 512)).unwrap_or(200);
    let h = i32::try_from(max_h.clamp(1, 512)).unwrap_or(120);
    if let Some((hbmp, bits_ptr, byte_len)) = create_locked_placeholder_dib(w, h, mode) {
        // SAFETY: `hbmp` is a valid 32-bpp DIB created above and freed immediately after DWM copies it.
        unsafe {
            if let Some(f) = dwm_api().set_iconic_thumbnail {
                let _ = f(hwnd, hbmp, 0);
            }
            if !bits_ptr.is_null() && byte_len > 0 {
                core::slice::from_raw_parts_mut(bits_ptr, byte_len).zeroize();
            }
            let _ = DeleteObject(hbmp.cast());
        }
    }
}

/// Supplies a calm zero-trace theme-matched `HBITMAP` with centered `B3-1` brand artwork in
/// response to `WM_DWMSENDICONICLIVEPREVIEWBITMAP` so Aero Peek never reveals decrypted content.
pub(crate) fn respond_dwm_live_preview(hwnd: HWND, mode: crate::state::ThemeMode) {
    if hwnd.is_null() {
        return;
    }
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 320,
        bottom: 200,
    };
    // SAFETY: `hwnd` is a live window handle.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut rc));
    }
    let w = (rc.right - rc.left).clamp(64, 1920);
    let h = (rc.bottom - rc.top).clamp(64, 1080);
    if let Some((hbmp, bits_ptr, byte_len)) = create_locked_placeholder_dib(w, h, mode) {
        // SAFETY: `hbmp` is a valid 32-bpp DIB freed immediately after DWM copies it.
        unsafe {
            if let Some(f) = dwm_api().set_iconic_live_preview_bitmap {
                let _ = f(hwnd, hbmp, ptr::null(), 0);
            }
            if !bits_ptr.is_null() && byte_len > 0 {
                core::slice::from_raw_parts_mut(bits_ptr, byte_len).zeroize();
            }
            let _ = DeleteObject(hbmp.cast());
        }
    }
}

fn create_locked_placeholder_dib(
    width: i32,
    height: i32,
    mode: crate::state::ThemeMode,
) -> Option<(HBITMAP, *mut u8, usize)> {
    let w_usize = usize::try_from(width).ok()?;
    let h_usize = usize::try_from(height).ok()?;
    let pixel_count = w_usize.checked_mul(h_usize)?;
    let byte_len = pixel_count.checked_mul(4)?;

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: u32::try_from(core::mem::size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
            biWidth: width,
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [windows_sys::Win32::Graphics::Gdi::RGBQUAD {
            rgbBlue: 0,
            rgbGreen: 0,
            rgbRed: 0,
            rgbReserved: 0,
        }],
    };

    let mut raw_bits: *mut c_void = ptr::null_mut();
    // SAFETY: Allocates a 32-bpp top-down DIB section; pixels are filled deterministically.
    let hbmp = unsafe {
        CreateDIBSection(
            ptr::null_mut(),
            ptr::from_ref(&bmi),
            DIB_RGB_COLORS,
            ptr::from_mut(&mut raw_bits),
            ptr::null_mut(),
            0,
        )
    };
    if hbmp.is_null() || raw_bits.is_null() {
        if !hbmp.is_null() {
            // SAFETY: Cleanup partially created bitmap handle.
            unsafe {
                let _ = DeleteObject(hbmp.cast());
            }
        }
        return None;
    }

    let bits = raw_bits.cast::<u8>();
    // SAFETY: `CreateDIBSection` guarantees `width * height * 4` bytes of valid BGRA pixels.
    let slice = unsafe { core::slice::from_raw_parts_mut(bits, byte_len) };
    paint_zero_trace_iconic_surface(slice, w_usize, h_usize, mode);
    Some((hbmp, bits, byte_len))
}

/// Renders the safe zero-trace DWM iconic thumbnail surface (calm theme background + `1 px`
/// subtle border + centered `B3-1` public brand mark; ZERO decrypted filenames or previews).
pub fn paint_zero_trace_iconic_surface(
    slice: &mut [u8],
    w_usize: usize,
    h_usize: usize,
    mode: crate::state::ThemeMode,
) {
    let palette = crate::theme::Palette::for_mode(mode);
    let w = i32::try_from(w_usize).unwrap_or(0);
    let h = i32::try_from(h_usize).unwrap_or(0);
    let mut canvas = crate::fluent_dib::DibCanvas::new(slice, w_usize, h_usize);
    canvas.clear(palette.window_bg);
    canvas.draw_hline(0, w, 0, palette.border);
    canvas.draw_hline(0, w, h - 1, palette.border);
    canvas.draw_vline(0, 0, h, palette.border);
    canvas.draw_vline(w - 1, 0, h, palette.border);

    let icon_side = ((w.min(h) * 42) / 100)
        .clamp(24, 96)
        .min(w.min(h).saturating_sub(8));
    if icon_side >= 16 {
        let left = (w - icon_side) / 2;
        let top = (h - icon_side) / 2;
        let dst = RECT {
            left,
            top,
            right: left + icon_side,
            bottom: top + icon_side,
        };
        if let Some(brand) = crate::app_icon::brand_icon_rgba() {
            canvas.blit_rgba_scaled(dst, brand.width, brand.height, &brand.rgba);
        } else {
            crate::fluent_icons::draw_icon(
                &mut canvas,
                crate::fluent_icons::FluentIcon::ShieldCheck,
                dst,
                palette.accent_text,
            );
        }
    }
}

/// Paints the safe zero-trace iconic surface directly into a target Win32 `HDC` (`CRT6-M2`),
/// used unconditionally for `WM_PRINT` (`0x0317`) and `WM_PRINTCLIENT` (`0x0318`) across all
/// top-level windows so `PrintWindow` / external GDI print scrapers never capture decrypted
/// documents, filenames, archive trees, or passwords even when `WDA_EXCLUDEFROMCAPTURE` is
/// unavailable.
pub(crate) fn paint_zero_trace_iconic_to_hdc(hwnd: HWND, hdc: HDC, mode: crate::state::ThemeMode) {
    if hwnd.is_null() || hdc.is_null() {
        return;
    }
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client bounds of live top-level `hwnd`.
    if unsafe { GetClientRect(hwnd, ptr::from_mut(&mut rc)) } == 0 {
        return;
    }
    let w = (rc.right - rc.left).clamp(1, 8192);
    let h = (rc.bottom - rc.top).clamp(1, 8192);
    let (Ok(w_usize), Ok(h_usize)) = (usize::try_from(w), usize::try_from(h)) else {
        return;
    };
    // SAFETY: `hdc` is a caller-supplied live GDI device context during `WM_PRINT`/`WM_PRINTCLIENT`.
    let Some(mut dib) = (unsafe { crate::fluent_dib::ScrubbedDib::new(hdc, w, h) }) else {
        return;
    };
    paint_zero_trace_iconic_surface(dib.pixels_mut(), w_usize, h_usize, mode);
    // SAFETY: Blits scrubbed zero-trace surface to `hdc`; `ScrubbedDib` wipes on drop.
    unsafe {
        dib.present_to(hdc, 0, 0);
    }
}

/// Composes security degradation warnings onto any non-Error banner (`CRT6-L02`, `CRT6-L05`,
/// `CRT7-L06`) in `lang`.
///
/// Prepends concise, high-signal degradation prefixes (`VirtualLock`, `DACL`, startup mitigations)
/// **before** routine/legacy text so degradation alerts can never be masked behind trailing
/// ellipses even in narrow Split-Screen windows.
#[must_use]
pub fn compose_security_degradation_banner_for_lang(
    tone: crate::state::BannerTone,
    text: &str,
    vlock_degraded: bool,
    dacl_degraded: bool,
    missing_startup_mitigations: u32,
    lang: pccryptor_core::Lang,
) -> (crate::state::BannerTone, String) {
    use crate::state::BannerTone;

    if tone == BannerTone::Error {
        return (tone, text.to_owned());
    }

    let trimmed = text.trim();
    let mut parts: Vec<String> = Vec::with_capacity(3);
    if vlock_degraded && !trimmed.contains("VirtualLock") {
        parts.push(String::from(crate::i18n_gui::security_vlock_degraded(lang)));
    }
    if dacl_degraded && !trimmed.contains("DACL") {
        parts.push(String::from(crate::i18n_gui::security_dacl_degraded(lang)));
    }
    let mit_key = crate::i18n_gui::security_mitigations_dedup_key(lang);
    if missing_startup_mitigations != 0 && !trimmed.contains(mit_key) {
        parts.push(crate::i18n_gui::security_mitigations_degraded(
            missing_startup_mitigations,
            lang,
        ));
    }

    if parts.is_empty() {
        return (tone, text.to_owned());
    }

    let warn_prefix = crate::i18n_gui::security_warning_prefix(lang);
    let prefix = parts.join(" • ");
    let composed = if trimmed.is_empty() {
        format!("{warn_prefix}: {prefix}.")
    } else {
        format!("{warn_prefix}: {prefix} • {trimmed}")
    };
    (BannerTone::Warning, composed)
}

/// Russian compatibility wrapper around [`compose_security_degradation_banner_for_lang`].
#[must_use]
pub fn compose_security_degradation_banner(
    tone: crate::state::BannerTone,
    text: &str,
    vlock_degraded: bool,
    dacl_degraded: bool,
    missing_startup_mitigations: u32,
) -> (crate::state::BannerTone, String) {
    compose_security_degradation_banner_for_lang(
        tone,
        text,
        vlock_degraded,
        dacl_degraded,
        missing_startup_mitigations,
        pccryptor_core::Lang::Ru,
    )
}

/// Computes the adaptive number of wrapped text lines (`1`, `2`, or `3`) required to render
/// `banner_text` without horizontal or vertical clipping at `(client_w, dpi)` (`CRT7-L06`).
#[must_use]
pub fn banner_required_lines(
    banner_text: &str,
    client_w: i32,
    dpi: u32,
    has_dismiss_btn: bool,
    force_multiline: bool,
) -> u8 {
    let chars = banner_text.chars().count();
    if chars == 0 {
        return 1;
    }
    let eff_dpi = dpi.max(96);
    let logical_w = (i64::from(client_w.max(320)) * 96) / i64::from(eff_dpi);
    let chrome_reserve = if has_dismiss_btn { 132i64 } else { 52i64 };
    let avail_logical_w = (logical_w - chrome_reserve).max(160);
    // Conservative Cyrillic `Segoe UI 13 px` word-wrap budget (~8.5 logical px/char).
    let chars_per_line = usize::try_from((avail_logical_w * 2 / 17).max(20)).unwrap_or(20);
    let est_lines = chars.div_ceil(chars_per_line);
    if est_lines >= 3 {
        3
    } else if force_multiline || est_lines == 2 {
        2
    } else {
        1
    }
}

/// Measures the wrapped Win32 GDI box height needed for a multi-line banner (`CRT8-L05`).
///
/// Uses `DrawTextW(DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX)` with horizontal padding `pad_x`
/// and vertical padding `pad_y`, returning at least `min_h`.
#[must_use]
pub fn measure_wrapped_banner_box_height(
    font: windows_sys::Win32::Graphics::Gdi::HFONT,
    text: &str,
    box_w: i32,
    pad_x: i32,
    pad_y: i32,
    min_h: i32,
    dpi: u32,
) -> i32 {
    use windows_sys::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DrawTextW, SelectObject, DT_CALCRECT, DT_EDITCONTROL,
        DT_LEFT, DT_NOPREFIX, DT_WORDBREAK,
    };

    if text.is_empty() {
        return min_h;
    }
    let text_w = (box_w - pad_x.saturating_mul(2)).max(crate::theme::scale_px(80, dpi));
    let safety_pad = crate::theme::scale_px(4, dpi);
    if !font.is_null() {
        // CRT9-L08: Pre-sized `Zeroizing<Vec<u16>>` so measured banner text never lingers in heap.
        let mut wide = Zeroizing::new(Vec::with_capacity(text.len()));
        wide.extend(text.encode_utf16());
        if let Ok(wlen) = i32::try_from(wide.len()) {
            // SAFETY: Allocates temporary off-screen memory DC, selects live `font`, measures
            // wrapped text height via `DrawTextW(DT_CALCRECT)`, restores old font, and deletes DC.
            let measured = unsafe {
                let mem_dc = CreateCompatibleDC(ptr::null_mut());
                if mem_dc.is_null() {
                    0
                } else {
                    let old_font = SelectObject(mem_dc, font.cast());
                    let mut calc = RECT {
                        left: 0,
                        top: 0,
                        right: text_w,
                        bottom: 0,
                    };
                    let h = DrawTextW(
                        mem_dc,
                        wide.as_ptr(),
                        wlen,
                        ptr::from_mut(&mut calc),
                        DT_CALCRECT | DT_LEFT | DT_WORDBREAK | DT_EDITCONTROL | DT_NOPREFIX,
                    );
                    if !old_font.is_null() {
                        let _ = SelectObject(mem_dc, old_font);
                    }
                    let _ = DeleteDC(mem_dc);
                    h
                }
            };
            if measured > 0 {
                return measured
                    .saturating_add(pad_y.saturating_mul(2))
                    .saturating_add(safety_pad)
                    .max(min_h);
            }
        }
    }

    // Fallback conservative estimate when no live GDI font/DC is available.
    let eff_dpi = dpi.max(96);
    let logical_w = (i64::from(text_w) * 96) / i64::from(eff_dpi);
    let chars_per_line = usize::try_from((logical_w * 2 / 15).max(16)).unwrap_or(16);
    let lines = text.chars().count().div_ceil(chars_per_line).max(1);
    let lines_i32 = i32::try_from(lines).unwrap_or(8).min(12);
    let line_h = crate::theme::scale_px(18, dpi);
    lines_i32
        .saturating_mul(line_h)
        .saturating_add(pad_y.saturating_mul(2))
        .saturating_add(safety_pad)
        .max(min_h)
}

/// Composes live process security degradation flags (`VirtualLock`, Process/Thread DACL, critical
/// startup mitigations) onto a banner in `lang` (`CRT6-L02`, `CRT6-L05`).
#[must_use]
pub fn compose_live_security_banner_for_lang(
    tone: crate::state::BannerTone,
    text: &str,
    lang: pccryptor_core::Lang,
) -> (crate::state::BannerTone, String) {
    compose_security_degradation_banner_for_lang(
        tone,
        text,
        pccryptor_core::virtual_lock_failure_count() > 0,
        pccryptor_core::process_dacl_hardening_failed()
            || pccryptor_core::thread_dacl_failure_count() > 0,
        pccryptor_core::missing_critical_startup_mitigations(),
        lang,
    )
}

/// Composes live process security degradation flags onto a banner using the active GUI locale.
#[must_use]
pub fn compose_live_security_banner(
    tone: crate::state::BannerTone,
    text: &str,
) -> (crate::state::BannerTone, String) {
    compose_live_security_banner_for_lang(tone, text, crate::i18n_gui::active_lang())
}

/// `Zeroizing<String>` variant of [`compose_live_security_banner_for_lang`] (`CRT6-L02`, `CRT6-L05`).
///
/// Keeps decrypted inner archive/viewer names inside `Zeroizing` storage while appending warnings.
#[must_use]
pub fn compose_live_security_banner_zeroizing_for_lang(
    tone: crate::state::BannerTone,
    mut text: Zeroizing<String>,
    lang: pccryptor_core::Lang,
) -> (crate::state::BannerTone, Zeroizing<String>) {
    let vlock_degraded = pccryptor_core::virtual_lock_failure_count() > 0;
    let dacl_degraded = pccryptor_core::process_dacl_hardening_failed()
        || pccryptor_core::thread_dacl_failure_count() > 0;
    let missing = pccryptor_core::missing_critical_startup_mitigations();
    if tone == crate::state::BannerTone::Error
        || (!vlock_degraded && !dacl_degraded && missing == 0)
    {
        return (tone, text);
    }
    let (out_tone, composed) = compose_security_degradation_banner_for_lang(
        tone,
        text.as_str(),
        vlock_degraded,
        dacl_degraded,
        missing,
        lang,
    );
    text.zeroize();
    (out_tone, Zeroizing::new(composed))
}

/// `Zeroizing<String>` variant of [`compose_live_security_banner`] using the active GUI locale.
#[must_use]
pub fn compose_live_security_banner_zeroizing(
    tone: crate::state::BannerTone,
    text: Zeroizing<String>,
) -> (crate::state::BannerTone, Zeroizing<String>) {
    compose_live_security_banner_zeroizing_for_lang(tone, text, crate::i18n_gui::active_lang())
}

/// Returns `true` when any live runtime security hardening guarantee (`VirtualLock`, Process/Thread
/// DACL, or critical startup mitigations) is degraded (`CRT6-L02`, `CRT6-L05`).
#[must_use]
pub fn any_live_security_degraded() -> bool {
    pccryptor_core::virtual_lock_failure_count() > 0
        || pccryptor_core::process_dacl_hardening_failed()
        || pccryptor_core::thread_dacl_failure_count() > 0
        || pccryptor_core::missing_critical_startup_mitigations() != 0
}

/// Registers the viewer HWND for Windows session lock notifications (`WM_WTSSESSION_CHANGE`).
#[must_use]
pub(crate) fn register_session_lock_watch(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    wts_api().register_session_notification.is_some_and(|f| {
        // SAFETY: Standard System32-pinned Win32 session notification registration on UI thread.
        unsafe { f(hwnd, NOTIFY_FOR_THIS_SESSION_VAL) != 0 }
    })
}

/// Unregisters the viewer HWND from Windows session lock notifications.
pub(crate) fn unregister_session_lock_watch(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    if let Some(f) = wts_api().unregister_session_notification {
        // SAFETY: Paired with `register_session_lock_watch` before window destruction.
        unsafe {
            let _ = f(hwnd);
        }
    }
}

/// Returns `true` when `WM_WTSSESSION_CHANGE` `wparam` indicates workstation lock, logoff, or
/// session disconnect (`EXT-12`).
#[must_use]
pub fn is_session_lock_event(wparam: WPARAM) -> bool {
    let event = u32::try_from(wparam).unwrap_or(0);
    event == WTS_SESSION_LOCK
        || event == WTS_SESSION_LOGOFF
        || event == WTS_CONSOLE_DISCONNECT
        || event == WTS_REMOTE_DISCONNECT
}

/// Toggles `HWND_TOPMOST` / `HWND_NOTOPMOST` («Поверх всех окон»).
#[must_use]
pub(crate) fn set_window_topmost(hwnd: HWND, topmost: bool) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let insert_after = if topmost {
        HWND_TOPMOST
    } else {
        HWND_NOTOPMOST
    };
    // SAFETY: Updates window z-order without stealing focus or resizing.
    unsafe {
        SetWindowPos(
            hwnd,
            insert_after,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        ) != 0
    }
}

/// Returns `true` when `wide` contains code units requiring complex BiDi/Uniscribe shaping or
/// Windows GDI font-linking (CJK ideographs, Kana, Hangul, CJK punctuation/compatibility,
/// fullwidth/halfwidth forms, or non-BMP UTF-16 surrogates).
#[must_use]
pub(crate) fn needs_complex_shaping(wide: &[u16]) -> bool {
    wide.iter().any(|&cu| {
        matches!(
            cu,
            0x0300..=0x036F
                | 0x0590..=0x08FF
                | 0x0900..=0x109F
                | 0x1780..=0x17FF
                | 0x1800..=0x1AFF
                | 0x1DC0..=0x1DFF
                | 0x200C..=0x200F
                | 0x202A..=0x202E
                | 0x2066..=0x2069
                | 0x20D0..=0x20FF
                | 0x2E80..=0x9FFF
                | 0xAC00..=0xD7AF
                | 0xD800..=0xDFFF
                | 0xF900..=0xFAFF
                | 0xFB1D..=0xFDFF
                | 0xFE00..=0xFE6F
                | 0xFE70..=0xFEFF
                | 0xFF00..=0xFFEF
        )
    })
}

/// Returns `ExtTextOutW` flags with `ETO_IGNORELANGUAGE` (`0x1000`) enabled for non-complex text
/// so `LPK.DLL`/Uniscribe never allocates unzeroized UTF-16LE filename/content copies on
/// `GetProcessHeap()` (`KB-11-01`).
#[must_use]
pub(crate) fn ext_text_out_clipped_flags(wide: &[u16]) -> u32 {
    if needs_complex_shaping(wide) {
        ETO_CLIPPED
    } else {
        ETO_CLIPPED | ETO_IGNORELANGUAGE
    }
}

#[cfg(test)]
static GDI_SCRUB_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) fn test_gdi_scrub_call_count() -> usize {
    GDI_SCRUB_CALLS.load(std::sync::atomic::Ordering::SeqCst)
}

/// Overwrites GDI/LPK/TEB text scratch buffers across representative LFH size buckets with
/// neutral spaces using an empty clip rect (0 visible pixels painted) (`KB-11-01`, `EXT-FINAL-09`).
pub(crate) fn scrub_gdi_text_scratch(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    #[cfg(test)]
    GDI_SCRUB_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let zero_rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Acquires client DC, runs GDI/LPK text scratch overwrite across common LFH buckets
    // with an empty clip rect (`0` visible pixels drawn), flushes GDI, and releases DC.
    unsafe {
        let hdc = GetDC(hwnd);
        if hdc.is_null() {
            return;
        }
        scrub_gdi_text_scratch_dc(hdc, &zero_rc);
        let _ = GdiFlush();
        let _ = ReleaseDC(hwnd, hdc);
    }
}

/// # Safety
/// `hdc` must be a valid GDI device context and `clip_rc` a valid clip rectangle.
unsafe fn scrub_gdi_text_scratch_dc(hdc: HDC, clip_rc: &RECT) {
    let spaces = [0x0020u16; 256];
    let mut dummy_fit: i32 = 0;
    let mut dummy_sz = SIZE { cx: 0, cy: 0 };
    for len in [16u32, 32, 48, 64, 80, 96, 128, 160, 192, 256] {
        let len_i32 = i32::try_from(len).unwrap_or(16);
        // SAFETY: Caller guarantees `hdc` and `clip_rc` are valid; `spaces` holds 256 UTF-16 units.
        unsafe {
            let _ = GetTextExtentExPointW(
                hdc,
                spaces.as_ptr(),
                len_i32,
                4096,
                ptr::from_mut(&mut dummy_fit),
                ptr::null_mut(),
                ptr::from_mut(&mut dummy_sz),
            );
            let _ = ExtTextOutW(
                hdc,
                0,
                0,
                ETO_CLIPPED,
                ptr::from_ref(clip_rc),
                spaces.as_ptr(),
                len,
                ptr::null(),
            );
        }
    }
    // SAFETY: Overwrites non-LPK fast-path scratch buffer with neutral spaces.
    unsafe {
        let _ = ExtTextOutW(
            hdc,
            0,
            0,
            ETO_CLIPPED | ETO_IGNORELANGUAGE,
            ptr::from_ref(clip_rc),
            spaces.as_ptr(),
            256,
            ptr::null(),
        );
    }
}

/// Paints a solid black frame directly onto the window surface and flushes GDI so the last
/// visible decrypted frame is overwritten before file switch or window destroy. Also overwrites
/// GDI/LPK/TEB text scratch buffers across representative LFH size buckets with neutral spaces
/// before the black fill (`KB-11-01`).
pub(crate) fn scrub_window_surface_black(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Acquires window client DC, overwrites GDI/LPK text scratch buffers across common
    // LFH bucket lengths with spaces, paints solid black, flushes, and releases every handle.
    unsafe {
        if GetClientRect(hwnd, ptr::from_mut(&mut rc)) == 0 {
            return;
        }
        let hdc = GetDC(hwnd);
        if hdc.is_null() {
            return;
        }
        scrub_gdi_text_scratch_dc(hdc, &rc);
        let black = CreateSolidBrush(0x0000_0000);
        if !black.is_null() {
            let _ = FillRect(hdc, ptr::from_ref(&rc), black);
            let _ = DeleteObject(black.cast());
        }
        let _ = GdiFlush();
        let _ = ReleaseDC(hwnd, hdc);
    }
}

#[inline(never)]
fn scrub_ui_stack_frame(depth: usize) {
    let mut stack_pad = [0u8; 16 * 1024];
    stack_pad.zeroize();
    let _ = core::hint::black_box(&stack_pad);
    if depth > 0 {
        scrub_ui_stack_frame(depth - 1);
    }
}

/// Overwrites 48 KiB of the current UI thread's call stack with volatile zeros so temporary
/// UTF-16/UTF-8 stack frames left by Win32 `ExtTextOutW` / `gdi32full` / `lpk` calls are scrubbed
/// immediately after wiping viewer secrets (`KB-06-R3-01`).
#[inline(never)]
pub(crate) fn scrub_ui_thread_stack() {
    scrub_ui_stack_frame(2);
}

/// Ownership receipt for a Protected Clipboard write (tracks `GetClipboardSequenceNumber()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardReceipt {
    pub sequence_number: u32,
    pub copied_at: Instant,
    pub clear_after: Duration,
    pub byte_len: usize,
}

impl ClipboardReceipt {
    /// Returns remaining seconds before automatic clipboard wipe.
    #[must_use]
    pub fn remaining_secs(self, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.copied_at);
        let rem = self.clear_after.saturating_sub(elapsed);
        if rem.is_zero() {
            0
        } else {
            rem.as_secs() + u64::from(rem.subsec_nanos() > 0)
        }
    }

    /// Returns `true` when the auto-clear deadline has expired.
    #[must_use]
    pub fn is_expired(self, now: Instant) -> bool {
        now.saturating_duration_since(self.copied_at) >= self.clear_after
    }
}

/// Copies UTF-8 text to the Windows clipboard with anti-history and anti-cloud markers.
///
/// Sets `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`,
/// and `CanUploadToCloudClipboard = 0`.
///
/// # Errors
/// Returns a Russian error description if clipboard access or global memory allocation fails.
/// Result of attempting an owned protected-clipboard clear (`KB-06-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClipboardClearStatus {
    /// Clipboard still belonged to this receipt and was emptied cleanly.
    Cleared,
    /// Another application overwrote the clipboard; receipt was retired without erasing user data.
    OverwrittenByOther,
    /// Clipboard is still owned by this receipt, but `OpenClipboard`/`EmptyClipboard` failed
    /// transiently; receipt is preserved for automatic retry on the next tick.
    RetryBusy,
    /// No active receipt was registered.
    NothingToClear,
}

/// Maximum bounded `OpenClipboard` attempts on transient Windows clipboard contention (`KB-08-03`).
const CLIPBOARD_OPEN_MAX_ATTEMPTS: usize = 10;
/// Delay between `OpenClipboard` retry attempts (10 attempts = max ~135 ms wait).
const CLIPBOARD_OPEN_RETRY_DELAY_MS: u64 = 15;

/// Attempts `OpenClipboard(owner)` with bounded backoff retry so transient Windows clipboard
/// observers (Clipboard History, Defender, RDP cliprdr) never cause false failures (`KB-08-03`).
///
/// # Safety
/// Caller must pair a `true` return value with `CloseClipboard()`.
pub(crate) unsafe fn open_clipboard_with_retry(owner: HWND) -> bool {
    for attempt in 0..CLIPBOARD_OPEN_MAX_ATTEMPTS {
        if OpenClipboard(owner) != 0 {
            return true;
        }
        if attempt + 1 < CLIPBOARD_OPEN_MAX_ATTEMPTS {
            std::thread::sleep(Duration::from_millis(CLIPBOARD_OPEN_RETRY_DELAY_MS));
        }
    }
    false
}

/// Process-wide latest Protected Clipboard receipt so Main Window / Companion «Очистить»
/// can deterministically clear any PcCryptor-owned clipboard entry without touching foreign data.
static LAST_PROTECTED_CLIPBOARD: Mutex<Option<ClipboardReceipt>> = Mutex::new(None);

/// Monotonic process-wide UI activity baseline and offset (milliseconds) shared across Main,
/// Companion, Explorer, Viewer, and `SecurePasswordField` (`KB-14-01`).
static SHARED_UI_ACTIVITY_EPOCH: OnceLock<Instant> = OnceLock::new();
static SHARED_UI_LAST_ACTIVITY_MS: AtomicI64 = AtomicI64::new(0);

fn shared_ui_now_offset_ms() -> i64 {
    let epoch = SHARED_UI_ACTIVITY_EPOCH.get_or_init(Instant::now);
    i64::try_from(epoch.elapsed().as_millis()).unwrap_or(i64::MAX)
}

/// Records recent user activity across any `PcCryptor` window on a monotonic process-wide clock
/// so sibling idle timers never wipe active `pq_vault` keys or interrupt live sessions (`KB-14-01`).
pub fn touch_shared_ui_activity() {
    SHARED_UI_LAST_ACTIVITY_MS.store(shared_ui_now_offset_ms(), Ordering::Release);
}

/// Returns the monotonic duration elapsed since the most recent user interaction in any
/// `PcCryptor` window (`KB-14-01`).
#[must_use]
pub fn shared_ui_idle_elapsed() -> Duration {
    let now_ms = shared_ui_now_offset_ms();
    let last_ms = SHARED_UI_LAST_ACTIVITY_MS.load(Ordering::Acquire);
    let diff_ms = now_ms.saturating_sub(last_ms).max(0);
    Duration::from_millis(u64::try_from(diff_ms).unwrap_or(u64::MAX))
}

/// Backdates the shared process-wide UI activity clock by `elapsed` for deterministic live Win32
/// idle auto-lock tests (`KB-14-01`).
pub fn backdate_shared_ui_activity_for_test(elapsed: Duration) {
    let now_ms = shared_ui_now_offset_ms();
    let delta_ms = i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX);
    SHARED_UI_LAST_ACTIVITY_MS.store(now_ms.saturating_sub(delta_ms), Ordering::Release);
}
/// Lock-free mirror of the latest owned clipboard sequence number for crash-safe wiping (`CRT-02`).
static EMERGENCY_CLIPBOARD_ACTIVE: AtomicBool = AtomicBool::new(false);
static EMERGENCY_CLIPBOARD_SEQ: AtomicU32 = AtomicU32::new(0);

/// Crash-safe, lock-free emergency clipboard scrubber registered with
/// `pccryptor_core::register_emergency_wipe_hook` (`CRT-02`).
///
/// Clears the Windows clipboard ONLY if our latest owned sequence number still matches; never
/// acquires any `Mutex` so it cannot deadlock inside a panic hook or unhandled exception filter.
pub fn emergency_clear_protected_clipboard() {
    if !EMERGENCY_CLIPBOARD_ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let expected_seq = EMERGENCY_CLIPBOARD_SEQ.load(Ordering::Acquire);
    // SAFETY: Single non-blocking Win32 clipboard transaction checking sequence number inside lock.
    unsafe {
        if GetClipboardSequenceNumber() != expected_seq {
            return;
        }
        if OpenClipboard(ptr::null_mut()) != 0 {
            if GetClipboardSequenceNumber() == expected_seq {
                let _ = EmptyClipboard();
            }
            let _ = CloseClipboard();
        }
    }
}

/// Copies UTF-8 text into the Windows clipboard with anti-history, anti-cloud, and anti-monitor
/// exclusion markers, returning a [`ClipboardReceipt`] bound to `GetClipboardSequenceNumber()`.
///
/// Fails closed: if ANY protection marker cannot be registered or written, empties the clipboard
/// before closing and returns `Err(...)`.
///
/// # Errors
/// Returns a Russian diagnostic message if the Windows clipboard cannot be opened, written, or
/// marked with all required protection formats.
pub(crate) fn copy_protected_utf8(
    _owner: HWND,
    text_utf8: &str,
    clear_after: Duration,
) -> Result<ClipboardReceipt, &'static str> {
    let lang = crate::i18n_gui::active_lang();
    let exact_units = text_utf8.encode_utf16().count().saturating_add(1);
    let mut wide = Zeroizing::new(Vec::<u16>::with_capacity(exact_units));
    wide.extend(text_utf8.encode_utf16());
    wide.push(0);

    let fmt_exclude = register_wide_format("ExcludeClipboardContentFromMonitorProcessing");
    let fmt_history = register_wide_format("CanIncludeInClipboardHistory");
    let fmt_cloud = register_wide_format("CanUploadToCloudClipboard");
    if fmt_exclude == 0 || fmt_history == 0 || fmt_cloud == 0 {
        return Err(crate::i18n_gui::clip_err_markers(lang));
    }

    // SAFETY: Standard Win32 clipboard transaction with deterministic `CloseClipboard`, fail-closed
    // `EmptyClipboard` on any marker error, and zeroization of temporary UTF-16 buffer.
    // Note: pass `NULL` to `OpenClipboard` (non-delayed rendering) so `user32` copies the payload
    // into kernel `win32k` without caching our scrubbed client-side `HGLOBAL` for same-process
    // `GetClipboardData` calls (preserving both 0-residue heap scrubbing AND in-app paste!).
    unsafe {
        if !open_clipboard_with_retry(ptr::null_mut()) {
            return Err(crate::i18n_gui::clip_err_open(lang));
        }
        let result = (|| -> Result<(), &'static str> {
            if EmptyClipboard() == 0 {
                return Err(crate::i18n_gui::clip_err_empty(lang));
            }
            let bytes = wide.len().saturating_mul(core::mem::size_of::<u16>());
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if hmem.is_null() {
                return Err(crate::i18n_gui::clip_err_alloc(lang));
            }
            let locked = GlobalLock(hmem);
            if locked.is_null() {
                let _ = GlobalFree(hmem);
                return Err(crate::i18n_gui::clip_err_lock(lang));
            }
            ptr::copy_nonoverlapping(wide.as_ptr(), locked.cast::<u16>(), wide.len());
            let _ = GlobalUnlock(hmem);

            if SetClipboardData(CF_UNICODETEXT_FMT, hmem).is_null() {
                scrub_global_memory(hmem, bytes);
                let _ = GlobalFree(hmem);
                return Err(crate::i18n_gui::clip_err_set(lang));
            }
            // On Windows NT, `user32!SetClipboardData` synchronously copies `CF_UNICODETEXT` into
            // kernel `win32k` clipboard memory while retaining the client-side `HGLOBAL` on
            // `GetProcessHeap()` until a later `EmptyClipboard()` calls `GlobalFree()` without
            // zeroing it (leaving the UTF-16LE secret in RAM on backwards heap coalescing, LFH
            // reuse, or external clipboard overwrite). Scrub the client-side `HGLOBAL` immediately
            // while still holding the `OpenClipboard` lock so 0 secret bytes remain on our heap.
            scrub_global_memory(hmem, bytes);

            if !set_clipboard_dword(fmt_exclude, 1)
                || !set_clipboard_dword(fmt_history, 0)
                || !set_clipboard_dword(fmt_cloud, 0)
            {
                let _ = EmptyClipboard();
                return Err(crate::i18n_gui::clip_err_apply_markers(lang));
            }

            Ok(())
        })();
        let _ = CloseClipboard();

        result?;
        // Read sequence number strictly AFTER CloseClipboard() because Windows may finalize
        // synthesized formats / increment the sequence counter when closing the clipboard.
        let seq = GetClipboardSequenceNumber();
        let receipt = ClipboardReceipt {
            sequence_number: seq,
            copied_at: Instant::now(),
            clear_after,
            byte_len: text_utf8.len(),
        };
        if let Ok(mut guard) = LAST_PROTECTED_CLIPBOARD.lock() {
            *guard = Some(receipt);
        }
        EMERGENCY_CLIPBOARD_SEQ.store(seq, Ordering::Release);
        EMERGENCY_CLIPBOARD_ACTIVE.store(true, Ordering::Release);
        Ok(receipt)
    }
}

/// Acquires the clipboard lock and re-verifies `GetClipboardSequenceNumber() == expected_seq`
/// strictly INSIDE `OpenClipboard` immediately before calling `EmptyClipboard()`, closing the
/// retry-window TOCTOU race where a foreign app copies new data mid-retry (`EXT-FINAL-29`).
fn clear_clipboard_if_seq_matches_locked(owner: HWND, expected_seq: u32) -> ClipboardClearStatus {
    // SAFETY: Paired `open_clipboard_with_retry` / `CloseClipboard`; sequence number is verified
    // atomically while holding the system clipboard lock before `EmptyClipboard`.
    unsafe {
        if !open_clipboard_with_retry(owner) {
            return ClipboardClearStatus::RetryBusy;
        }
        let seq_inside = GetClipboardSequenceNumber();
        if seq_inside != expected_seq {
            let _ = CloseClipboard();
            return ClipboardClearStatus::OverwrittenByOther;
        }
        let ok = EmptyClipboard() != 0;
        let _ = CloseClipboard();
        if ok {
            ClipboardClearStatus::Cleared
        } else {
            ClipboardClearStatus::RetryBusy
        }
    }
}

/// Clears the Windows clipboard ONLY if `GetClipboardSequenceNumber()` still matches the receipt
/// written by `copy_protected_utf8`, preventing accidental erasure of newer unrelated clipboard
/// data and preserving the receipt on transient `OpenClipboard` contention (`KB-06-08`, `EXT-FINAL-29`).
pub(crate) fn clear_protected_clipboard_if_owned(
    owner: HWND,
    receipt: &mut Option<ClipboardReceipt>,
) -> ClipboardClearStatus {
    let Some(active) = *receipt else {
        return ClipboardClearStatus::NothingToClear;
    };
    // Fast lock-free pre-check before touching OpenClipboard.
    // SAFETY: Queries global clipboard sequence number without locking the clipboard.
    let current_seq = unsafe { GetClipboardSequenceNumber() };
    if current_seq != active.sequence_number {
        *receipt = None;
        retire_global_receipt_if_seq(active.sequence_number);
        return ClipboardClearStatus::OverwrittenByOther;
    }
    let status = clear_clipboard_if_seq_matches_locked(owner, active.sequence_number);
    match status {
        ClipboardClearStatus::Cleared | ClipboardClearStatus::OverwrittenByOther => {
            *receipt = None;
            retire_global_receipt_if_seq(active.sequence_number);
        }
        ClipboardClearStatus::RetryBusy | ClipboardClearStatus::NothingToClear => {}
    }
    status
}

/// Returns `true` if `PcCryptor` currently owns the active Windows clipboard sequence number.
/// Automatically retires stale receipts if another application already overwrote the clipboard.
#[must_use]
pub(crate) fn has_owned_protected_clipboard() -> bool {
    let active_seq = LAST_PROTECTED_CLIPBOARD
        .lock()
        .ok()
        .and_then(|g| g.map(|r| r.sequence_number));
    let Some(expected_seq) = active_seq else {
        return false;
    };
    // SAFETY: Queries global clipboard sequence number without locking the clipboard.
    let current_seq = unsafe { GetClipboardSequenceNumber() };
    if current_seq != expected_seq {
        retire_global_receipt_if_seq(expected_seq);
        return false;
    }
    true
}

/// Clears the Windows clipboard if the latest process-wide Protected Clipboard receipt written by
/// `PcCryptor` is still the active clipboard owner (leaves foreign clipboard contents untouched).
pub(crate) fn clear_any_owned_protected_clipboard(owner: HWND) -> ClipboardClearStatus {
    let mut receipt = LAST_PROTECTED_CLIPBOARD
        .lock()
        .ok()
        .and_then(|mut g| g.take());
    let status = clear_protected_clipboard_if_owned(owner, &mut receipt);
    if let Some(remaining) = receipt {
        if let Ok(mut guard) = LAST_PROTECTED_CLIPBOARD.lock() {
            if guard.is_none() {
                *guard = Some(remaining);
            }
        }
    }
    status
}

fn retire_global_receipt_if_seq(seq: u32) {
    if let Ok(mut guard) = LAST_PROTECTED_CLIPBOARD.lock() {
        if guard.is_some_and(|r| r.sequence_number == seq) {
            *guard = None;
        }
    }
    if EMERGENCY_CLIPBOARD_SEQ.load(Ordering::Acquire) == seq {
        EMERGENCY_CLIPBOARD_ACTIVE.store(false, Ordering::Release);
    }
}

/// Unconditionally empties the Windows clipboard (used by the explicit «Очистить буфер» button).
#[must_use]
pub(crate) fn clear_clipboard_now(owner: HWND) -> bool {
    // SAFETY: Paired `open_clipboard_with_retry` / `CloseClipboard`.
    unsafe {
        if !open_clipboard_with_retry(owner) {
            return false;
        }
        let ok = EmptyClipboard() != 0;
        let _ = CloseClipboard();
        if ok {
            if let Ok(mut guard) = LAST_PROTECTED_CLIPBOARD.lock() {
                *guard = None;
            }
            EMERGENCY_CLIPBOARD_ACTIVE.store(false, Ordering::Release);
        }
        ok
    }
}

fn register_wide_format(name: &str) -> u32 {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    // SAFETY: `wide` is NUL-terminated UTF-16.
    unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
}

/// Scrubs a client-side movable Win32 `HGLOBAL` strictly while holding the `OpenClipboard` lock
/// (`CRT-28`, `BLK10-EXT-03`), guarding against invalid, discarded, or externally locked handles.
///
/// # Safety
/// Caller MUST currently hold the Win32 clipboard lock (`OpenClipboard`) and have unlocked `hmem`
/// first; `hmem` may be null or any movable Win32 `HGLOBAL` from the current process heap.
pub(crate) unsafe fn scrub_global_memory(hmem: *mut c_void, max_bytes: usize) {
    if hmem.is_null() || max_bytes == 0 {
        return;
    }
    let flags = GlobalFlags(hmem);
    if flags == GMEM_INVALID_HANDLE
        || (flags & GMEM_DISCARDED_FLAG) != 0
        || (flags & GMEM_LOCKCOUNT_MASK) != 0
    {
        return;
    }
    let scrub_len = GlobalSize(hmem).min(max_bytes);
    if scrub_len == 0 {
        return;
    }
    let locked = GlobalLock(hmem);
    if !locked.is_null() {
        core::slice::from_raw_parts_mut(locked.cast::<u8>(), scrub_len).zeroize();
        let _ = GlobalUnlock(hmem);
    }
}

/// # Safety
/// Caller must currently hold the Win32 clipboard open via `OpenClipboard`.
unsafe fn set_clipboard_dword(format: u32, value: u32) -> bool {
    let hmem = GlobalAlloc(GMEM_MOVEABLE, core::mem::size_of::<u32>());
    if hmem.is_null() {
        return false;
    }
    let locked = GlobalLock(hmem);
    if locked.is_null() {
        let _ = GlobalFree(hmem);
        return false;
    }
    ptr::write(locked.cast::<u32>(), value);
    let _ = GlobalUnlock(hmem);
    if SetClipboardData(format, hmem).is_null() {
        let _ = GlobalFree(hmem);
        return false;
    }
    true
}

/// Horizontal alignment for zeroizing single-line GDI text drawing (`KB-06-R3-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextHAlign {
    Left,
    Center,
    Right,
}

/// Zero-heap-allocation stack buffer for decimal `usize` formatting (used to compute exact
/// `String::with_capacity(...)` without any intermediate `format!` reallocation).
#[derive(Debug, Clone, Copy)]
pub(crate) struct StackDecimal {
    buf: [u8; 20],
    start: usize,
}

impl StackDecimal {
    #[must_use]
    pub(crate) fn from_usize(mut value: usize) -> Self {
        let mut buf = [0u8; 20];
        let mut idx = buf.len();
        if value == 0 {
            idx -= 1;
            if let Some(slot) = buf.get_mut(idx) {
                *slot = b'0';
            }
            return Self { buf, start: idx };
        }
        while value > 0 && idx > 0 {
            idx -= 1;
            let digit = u8::try_from(value % 10).unwrap_or(0);
            if let Some(slot) = buf.get_mut(idx) {
                *slot = b'0' + digit;
            }
            value /= 10;
        }
        Self { buf, start: idx }
    }

    #[must_use]
    pub(crate) fn as_str(&self) -> &str {
        self.buf
            .get(self.start..)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("0")
    }
}

/// Encodes `text` as a NUL-terminated UTF-16LE buffer with exact pre-computed capacity inside
/// [`Zeroizing`] so no reallocations or unzeroized heap remnants occur (`KB-06-R3-02`).
#[must_use]
pub(crate) fn encode_wide_null_zeroizing(text: &str) -> Zeroizing<Vec<u16>> {
    let exact_units = text.encode_utf16().count().saturating_add(1);
    let mut wide = Zeroizing::new(Vec::<u16>::with_capacity(exact_units));
    wide.extend(text.encode_utf16());
    wide.push(0);
    wide
}

/// # Safety
/// `hdc` must be a valid GDI device context with the target font selected.
unsafe fn truncate_wide_with_ellipsis(
    hdc: HDC,
    wide: &mut Zeroizing<Vec<u16>>,
    wide_len_i32: i32,
    max_w: i32,
) -> i32 {
    const ELLIPSIS: [u16; 3] = [0x002E, 0x002E, 0x002E];

    let mut ell_sz = SIZE { cx: 0, cy: 0 };
    let _ = GetTextExtentExPointW(
        hdc,
        ELLIPSIS.as_ptr(),
        3,
        max_w,
        ptr::null_mut(),
        ptr::null_mut(),
        ptr::from_mut(&mut ell_sz),
    );
    let avail_w = max_w.saturating_sub(ell_sz.cx).max(0);
    let mut prefix_fit: i32 = 0;
    let mut prefix_sz = SIZE { cx: 0, cy: 0 };
    if avail_w > 0
        && GetTextExtentExPointW(
            hdc,
            wide.as_ptr(),
            wide_len_i32,
            avail_w,
            ptr::from_mut(&mut prefix_fit),
            ptr::null_mut(),
            ptr::from_mut(&mut prefix_sz),
        ) != 0
    {
        let mut keep = usize::try_from(prefix_fit.max(0))
            .unwrap_or(0)
            .min(wide.len().saturating_sub(1));
        if keep
            .checked_sub(1)
            .and_then(|i| wide.get(i))
            .is_some_and(|&cu| (0xD800..=0xDBFF).contains(&cu))
        {
            keep = keep.saturating_sub(1);
        }
        if let Some(tail) = wide.get_mut(keep..) {
            tail.zeroize();
        }
        wide.truncate(keep);
        wide.extend_from_slice(&ELLIPSIS);
        prefix_sz.cx.saturating_add(ell_sz.cx)
    } else {
        wide.zeroize();
        wide.clear();
        wide.extend_from_slice(&ELLIPSIS);
        ell_sz.cx
    }
}

/// Renders single-line text strictly via `ExtTextOutW(..., ETO_CLIPPED, ...)` from a pre-allocated
/// `Zeroizing<Vec<u16>>` buffer, performing vertical centering (`GetTextMetricsW`) and optional
/// `"..."` truncation (`GetTextExtentExPointW`) purely inside our zeroized buffer so `USER32!DrawTextW`
/// (`DT_END_ELLIPSIS`) NEVER allocates unzeroized UTF-16LE copies on the process heap (`KB-06-R3-01`).
///
/// # Safety
/// Caller must pass a valid Win32 `HDC` and `HFONT`.
pub(crate) unsafe fn draw_zeroizing_single_line(
    hdc: HDC,
    rc: RECT,
    text: &str,
    font: HFONT,
    color: u32,
    align: TextHAlign,
) {
    const MAX_SINGLE_LINE_UTF16: usize = 4096;
    const ELLIPSIS: [u16; 3] = [0x002E, 0x002E, 0x002E];

    let max_w = rc.right.saturating_sub(rc.left);
    let rc_h = rc.bottom.saturating_sub(rc.top);
    if max_w <= 0 || rc_h <= 0 || text.is_empty() {
        return;
    }

    let raw_units = text.encode_utf16().count();
    let capped_units = raw_units.min(MAX_SINGLE_LINE_UTF16);
    // Reserve +6 extra code units so neither cap-ellipsis nor width-ellipsis can ever reallocate.
    let mut wide = Zeroizing::new(Vec::<u16>::with_capacity(capped_units.saturating_add(6)));
    for cu in text.encode_utf16().take(capped_units) {
        wide.push(cu);
    }
    if raw_units > MAX_SINGLE_LINE_UTF16 {
        if wide
            .last()
            .is_some_and(|&cu| (0xD800..=0xDBFF).contains(&cu))
        {
            if let Some(slot) = wide.last_mut() {
                *slot = 0;
            }
            let _ = wide.pop();
        }
        wide.extend_from_slice(&ELLIPSIS);
    }

    let old = SelectObject(hdc, font.cast());
    let _ = SetTextColor(hdc, color);

    let mut tm: TEXTMETRICW = core::mem::zeroed();
    let _ = GetTextMetricsW(hdc, ptr::from_mut(&mut tm));
    let text_h = tm.tmHeight.max(1);
    let y = rc.top + (rc_h - text_h) / 2;

    let mut fit_count: i32 = 0;
    let mut full_sz = SIZE { cx: 0, cy: 0 };
    let wide_len_i32 = i32::try_from(wide.len()).unwrap_or(i32::MAX);
    let measured = GetTextExtentExPointW(
        hdc,
        wide.as_ptr(),
        wide_len_i32,
        max_w,
        ptr::from_mut(&mut fit_count),
        ptr::null_mut(),
        ptr::from_mut(&mut full_sz),
    ) != 0;

    let draw_w = if measured && fit_count < wide_len_i32 {
        truncate_wide_with_ellipsis(hdc, &mut wide, wide_len_i32, max_w)
    } else {
        full_sz.cx
    };

    let x = match align {
        TextHAlign::Left => rc.left,
        TextHAlign::Center => rc.left + ((max_w - draw_w) / 2).max(0),
        TextHAlign::Right => (rc.right - draw_w).max(rc.left),
    };
    if let Ok(len_u32) = u32::try_from(wide.len()) {
        let eto_flags = ext_text_out_clipped_flags(&wide);
        let _ = ExtTextOutW(
            hdc,
            x,
            y,
            eto_flags,
            ptr::from_ref(&rc),
            wide.as_ptr(),
            len_u32,
            ptr::null(),
        );
    }
    let _ = SelectObject(hdc, old);
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::DataExchange::{GetClipboardData, IsClipboardFormatAvailable};

    #[test]
    fn auto_close_preset_cycle_and_labels() {
        assert_eq!(AutoClosePreset::default(), AutoClosePreset::Sec120);
        assert_eq!(AutoClosePreset::Sec120.seconds(), Some(120));
        assert_eq!(AutoClosePreset::Sec120.next(), AutoClosePreset::Sec300);
        assert_eq!(AutoClosePreset::Sec300.next(), AutoClosePreset::Off);
        assert_eq!(AutoClosePreset::Off.next(), AutoClosePreset::Sec60);
        assert_eq!(AutoClosePreset::Sec60.next(), AutoClosePreset::Sec120);
        assert_eq!(AutoClosePreset::Off.duration(), None);
        assert!(AutoClosePreset::Sec120.label_ru().contains("120"));
    }

    #[test]
    fn session_lock_event_filter_matches_expected_codes() {
        assert!(is_session_lock_event(WTS_SESSION_LOCK as usize));
        assert!(is_session_lock_event(WTS_CONSOLE_DISCONNECT as usize));
        assert!(is_session_lock_event(WTS_REMOTE_DISCONNECT as usize));
        assert!(!is_session_lock_event(0x8)); // WTS_SESSION_UNLOCK
    }

    static CLIPBOARD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn protected_clipboard_sets_anti_history_markers_and_clears_safely() {
        let _guard = CLIPBOARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let receipt = copy_protected_utf8(
            ptr::null_mut(),
            "PCCRYPTOR_CLIP_TEST_42",
            Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
        )
        .expect("copy_protected_utf8");
        assert!(receipt.remaining_secs(Instant::now()) >= 1);

        let fmt_exclude = register_wide_format("ExcludeClipboardContentFromMonitorProcessing");
        let fmt_history = register_wide_format("CanIncludeInClipboardHistory");
        let fmt_cloud = register_wide_format("CanUploadToCloudClipboard");

        // SAFETY: Serialized by `CLIPBOARD_TEST_LOCK`; inspects live clipboard handles before unlocking/closing.
        unsafe {
            assert_ne!(IsClipboardFormatAvailable(CF_UNICODETEXT_FMT), 0);
            assert_ne!(IsClipboardFormatAvailable(fmt_exclude), 0);
            assert_ne!(IsClipboardFormatAvailable(fmt_history), 0);
            assert_ne!(IsClipboardFormatAvailable(fmt_cloud), 0);

            // Inspect UTF-16LE payload & DWORD values for history/cloud markers (must both be 0).
            assert!(open_clipboard_with_retry(ptr::null_mut()));
            let htext = GetClipboardData(CF_UNICODETEXT_FMT);
            assert!(!htext.is_null());
            let text_bytes = GlobalSize(htext);
            let ptext = GlobalLock(htext).cast::<u16>();
            assert!(!ptext.is_null());
            let units =
                core::slice::from_raw_parts(ptext, text_bytes / core::mem::size_of::<u16>());
            let nul_pos = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            assert_eq!(
                String::from_utf16_lossy(&units[..nul_pos]),
                "PCCRYPTOR_CLIP_TEST_42"
            );
            let _ = GlobalUnlock(htext);
            scrub_global_memory(htext, text_bytes);

            for fmt in [fmt_history, fmt_cloud] {
                let h = GetClipboardData(fmt);
                assert!(!h.is_null());
                let p = GlobalLock(h);
                assert!(!p.is_null());
                let val = ptr::read(p.cast::<u32>());
                let _ = GlobalUnlock(h);
                assert_eq!(val, 0);
            }
            let _ = CloseClipboard();
        }

        let mut opt = Some(receipt);
        assert_eq!(
            clear_protected_clipboard_if_owned(ptr::null_mut(), &mut opt),
            ClipboardClearStatus::Cleared
        );
        assert!(opt.is_none());
        assert_eq!(
            clear_protected_clipboard_if_owned(ptr::null_mut(), &mut opt),
            ClipboardClearStatus::NothingToClear
        );
        // SAFETY: Queries clipboard format availability after clearing owned clipboard.
        unsafe {
            assert_eq!(IsClipboardFormatAvailable(CF_UNICODETEXT_FMT), 0);
        }
    }

    #[test]
    fn protected_clipboard_retires_receipt_when_overwritten_by_other() {
        let _guard = CLIPBOARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let receipt = copy_protected_utf8(
            ptr::null_mut(),
            "PCCRYPTOR_CLIP_OWNED_1",
            Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
        )
        .expect("copy_protected_utf8");
        // Overwrite clipboard with another value so sequence number changes.
        let other = copy_protected_utf8(
            ptr::null_mut(),
            "PCCRYPTOR_CLIP_OTHER_2",
            Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
        )
        .expect("second copy");
        let mut stale = Some(receipt);
        assert_eq!(
            clear_protected_clipboard_if_owned(ptr::null_mut(), &mut stale),
            ClipboardClearStatus::OverwrittenByOther
        );
        assert!(stale.is_none());
        // The newer clipboard content must still be present until its own receipt clears it.
        let mut active = Some(other);
        assert_eq!(
            clear_protected_clipboard_if_owned(ptr::null_mut(), &mut active),
            ClipboardClearStatus::Cleared
        );
    }

    #[test]
    fn scrub_global_memory_zeroes_client_hglobal_without_corrupting_kernel_clipboard() {
        let _guard = CLIPBOARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let secret = "PCCRYPTOR_HGLOBAL_SCRUB_918273!";
        let wide = encode_wide_null_zeroizing(secret);
        let bytes = wide.len() * core::mem::size_of::<u16>();

        // SAFETY: Serialized by `CLIPBOARD_TEST_LOCK`; validates client-side HGLOBAL zeroing after `SetClipboardData`.
        unsafe {
            assert!(open_clipboard_with_retry(ptr::null_mut()));
            assert_ne!(EmptyClipboard(), 0);
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
            assert!(!hmem.is_null());
            let p = GlobalLock(hmem);
            assert!(!p.is_null());
            ptr::copy_nonoverlapping(wide.as_ptr(), p.cast::<u16>(), wide.len());
            let _ = GlobalUnlock(hmem);

            assert!(!SetClipboardData(CF_UNICODETEXT_FMT, hmem).is_null());
            scrub_global_memory(hmem, bytes);

            // Client-side HGLOBAL on GetProcessHeap() MUST be all-zeros immediately!
            if GlobalFlags(hmem) != GMEM_INVALID_HANDLE {
                let check = GlobalLock(hmem);
                assert!(!check.is_null());
                let slice = core::slice::from_raw_parts(check.cast::<u8>(), bytes);
                assert!(
                    slice.iter().all(|&b| b == 0),
                    "client-side clipboard HGLOBAL retained non-zero secret bytes"
                );
                let _ = GlobalUnlock(hmem);
            }
            let _ = CloseClipboard();

            // Kernel clipboard MUST still return the exact original UTF-16LE text!
            assert!(open_clipboard_with_retry(ptr::null_mut()));
            let hread = GetClipboardData(CF_UNICODETEXT_FMT);
            assert!(!hread.is_null());
            let read_bytes = GlobalSize(hread);
            let pread = GlobalLock(hread).cast::<u16>();
            assert!(!pread.is_null());
            let units =
                core::slice::from_raw_parts(pread, read_bytes / core::mem::size_of::<u16>());
            let nul_pos = units.iter().position(|&u| u == 0).unwrap_or(units.len());
            assert_eq!(String::from_utf16_lossy(&units[..nul_pos]), secret);
            let _ = GlobalUnlock(hread);
            scrub_global_memory(hread, read_bytes);

            let _ = EmptyClipboard();
            let _ = CloseClipboard();
        }
    }

    #[test]
    fn stack_decimal_and_encode_wide_null_zeroizing() {
        assert_eq!(StackDecimal::from_usize(0).as_str(), "0");
        assert_eq!(StackDecimal::from_usize(7).as_str(), "7");
        assert_eq!(StackDecimal::from_usize(123_456).as_str(), "123456");
        assert_eq!(
            StackDecimal::from_usize(usize::MAX).as_str(),
            usize::MAX.to_string()
        );
        let wide = encode_wide_null_zeroizing("Тест ABC");
        assert_eq!(*wide.last().expect("nul"), 0);
        assert_eq!(wide.len(), "Тест ABC".encode_utf16().count() + 1);
    }

    #[test]
    fn draw_zeroizing_single_line_renders_visible_glyphs_ascii_cyrillic_and_bidi() {
        use crate::fluent_dib::ScrubbedDib;
        use crate::state::ThemeMode;
        use crate::theme::ThemeResources;

        let ascii: Vec<u16> = "PcCryptor v2.2.1".encode_utf16().collect();
        let cyr: Vec<u16> = "Зашифровать файл".encode_utf16().collect();
        let bidi: Vec<u16> = "مرحبا بالعالم".encode_utf16().collect();
        assert_eq!(
            ext_text_out_clipped_flags(&ascii),
            ETO_CLIPPED | ETO_IGNORELANGUAGE
        );
        assert_eq!(
            ext_text_out_clipped_flags(&cyr),
            ETO_CLIPPED | ETO_IGNORELANGUAGE
        );
        assert_eq!(ext_text_out_clipped_flags(&bidi), ETO_CLIPPED);
        assert_eq!(ETO_IGNORELANGUAGE, 0x1000);

        let theme = ThemeResources::new(ThemeMode::Light, 96);
        let rc = RECT {
            left: 0,
            top: 0,
            right: 240,
            bottom: 36,
        };
        for sample in ["PcCryptor v2.2.1", "Зашифровать файл", "مرحبا بالعالم"]
        {
            // SAFETY: Allocates a memory DIB over the screen DC, paints a solid white background,
            // draws `sample` in dark ink via `draw_zeroizing_single_line`, flushes GDI, and verifies
            // non-background ink pixels were actually rendered (prevents `ETO_PDY` blank-text bug).
            let ink_pixels = unsafe {
                let screen = GetDC(ptr::null_mut());
                assert!(!screen.is_null());
                let mut dib = ScrubbedDib::new(screen, 240, 36).expect("dib");
                let _ = ReleaseDC(ptr::null_mut(), screen);
                let white = CreateSolidBrush(0x00FF_FFFF);
                let _ = FillRect(dib.hdc(), ptr::from_ref(&rc), white);
                let _ = DeleteObject(white.cast());
                draw_zeroizing_single_line(
                    dib.hdc(),
                    rc,
                    sample,
                    theme.font_body,
                    0x0010_1010,
                    TextHAlign::Left,
                );
                let _ = GdiFlush();
                dib.pixels()
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .filter(|px| px[0] < 0xF0 || px[1] < 0xF0 || px[2] < 0xF0)
                    .count()
            };
            assert!(
                ink_pixels >= 40,
                "draw_zeroizing_single_line produced blank output ({ink_pixels} ink pixels) for {sample:?}"
            );
        }
    }

    #[test]
    fn ext_final_29_locked_clipboard_seq_recheck_refuses_to_clear_foreign_data() {
        let _guard = CLIPBOARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let foreign = copy_protected_utf8(
            ptr::null_mut(),
            "FOREIGN_DATA_MUST_SURVIVE",
            Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
        )
        .expect("copy foreign");

        // Simulate a stale expected sequence number inside the OpenClipboard critical section.
        let stale_seq = foreign.sequence_number.wrapping_sub(1);
        let status = clear_clipboard_if_seq_matches_locked(ptr::null_mut(), stale_seq);
        assert_eq!(status, ClipboardClearStatus::OverwrittenByOther);

        // Foreign clipboard payload must remain completely intact.
        // SAFETY: Queries clipboard format availability under `CLIPBOARD_TEST_LOCK`.
        unsafe {
            assert_ne!(IsClipboardFormatAvailable(CF_UNICODETEXT_FMT), 0);
        }

        // Cleanup using the true active sequence number.
        let mut active = Some(foreign);
        assert_eq!(
            clear_protected_clipboard_if_owned(ptr::null_mut(), &mut active),
            ClipboardClearStatus::Cleared
        );
    }

    #[test]
    fn kb_14_01_shared_ui_activity_clock_tracks_backdate_and_touch_monotonically() {
        backdate_shared_ui_activity_for_test(Duration::from_secs(305));
        assert!(
            shared_ui_idle_elapsed() >= Duration::from_secs(300),
            "backdated shared UI idle clock must report >= 300 s"
        );
        touch_shared_ui_activity();
        assert!(
            shared_ui_idle_elapsed() < Duration::from_secs(5),
            "fresh touch_shared_ui_activity must reset shared idle elapsed near 0"
        );
    }

    #[test]
    fn crt6_l02_l05_compose_security_degradation_banner_never_masks_dacl_or_mitigations() {
        use crate::state::BannerTone;

        // 1. Legacy TFS1 + VirtualLock + DACL + startup mitigation failures must ALL appear together.
        let (tone, msg) = compose_security_degradation_banner(
            BannerTone::Warning,
            "Устаревший формат TFS1 (без MAC).",
            true,
            true,
            0x0000_0040,
        );
        assert_eq!(tone, BannerTone::Warning);
        assert!(msg.contains("TFS1"));
        assert!(msg.contains("VirtualLock"));
        assert!(msg.contains("DACL"));
        assert!(msg.contains("0x00000040"));

        // 2. Save-success banner must promote to Warning and append DACL when degraded.
        let (tone_s, msg_s) = compose_security_degradation_banner(
            BannerTone::Success,
            "Изменения атомарно сохранены из RAM в TFS2.",
            false,
            true,
            0,
        );
        assert_eq!(tone_s, BannerTone::Warning);
        assert!(msg_s.contains("TFS2"));
        assert!(msg_s.contains("DACL"));

        // 3. Error banner (e.g., WDA rejected or I/O failure) must stay Error unchanged.
        let (tone_e, msg_e) = compose_security_degradation_banner(
            BannerTone::Error,
            "Ошибка расшифровки.",
            true,
            true,
            0x0000_0001,
        );
        assert_eq!(tone_e, BannerTone::Error);
        assert_eq!(msg_e, "Ошибка расшифровки.");

        // 4. Clean state leaves Success/Neutral untouched.
        let (tone_ok, msg_ok) = compose_security_degradation_banner(
            BannerTone::Success,
            "Защита активна.",
            false,
            false,
            0,
        );
        assert_eq!(tone_ok, BannerTone::Success);
        assert_eq!(msg_ok, "Защита активна.");
    }

    #[test]
    fn crt7_l06_multi_warning_banners_prepend_degradation_and_fit_gdi_96_to_192_dpi_and_640px() {
        use crate::fluent_explorer::{compute_fluent_explorer_rects, ExplorerLayoutInput};
        use crate::fluent_viewer::{compute_fluent_viewer_rects, ViewerCtxBtn, ViewerLayoutInput};
        use crate::layout::{rect_h, rect_w};
        use crate::state::{BannerTone, ThemeMode};
        use crate::theme::{scale_px, ThemeResources};
        use windows_sys::Win32::Graphics::Gdi::{
            CreateCompatibleDC, DeleteDC, DrawTextW, SelectObject, DT_CALCRECT, DT_LEFT,
            DT_NOPREFIX, DT_WORDBREAK,
        };

        let scenarios = [
            (
                "TFS1 + DACL",
                compose_security_degradation_banner(
                    BannerTone::Warning,
                    "Устаревший формат TFS1 (без MAC): правильность пароля и целостность не проверяются.",
                    false,
                    true,
                    0,
                )
                .1,
            ),
            (
                "VirtualLock + DACL",
                compose_security_degradation_banner(BannerTone::Warning, "", true, true, 0).1,
            ),
            (
                "Save + DACL",
                compose_security_degradation_banner(
                    BannerTone::Success,
                    "Изменения атомарно сохранены из RAM в TFS2.",
                    false,
                    true,
                    0,
                )
                .1,
            ),
            (
                "Full Multi-Warning",
                compose_security_degradation_banner(
                    BannerTone::Warning,
                    "Устаревший формат TFS1 (без MAC): целостность не проверяется.",
                    true,
                    true,
                    0x0000_0040,
                )
                .1,
            ),
        ];

        // 1. Degradation prefixes MUST appear BEFORE routine/legacy text.
        assert!(
            scenarios[0].1.find("DACL").expect("DACL") < scenarios[0].1.find("TFS1").expect("TFS1"),
            "CRT7-L06: DACL prefix must precede TFS1 text: {}",
            scenarios[0].1
        );
        assert!(
            scenarios[2].1.find("DACL").expect("DACL") < scenarios[2].1.find("TFS2").expect("TFS2"),
            "CRT7-L06: DACL prefix must precede Save text: {}",
            scenarios[2].1
        );

        // 2. Real Win32 GDI `DrawTextW(DT_CALCRECT | DT_WORDBREAK)` across 96..=192 DPI and
        //    both standard (1100/1140) and 640 px Split-Screen widths -> 0 vertical/horizontal clip!
        let ctx_hidden = [ViewerCtxBtn::hidden(); 4];
        for dpi in [96u32, 120, 144, 192] {
            let theme = ThemeResources::new(ThemeMode::Light, dpi);
            // SAFETY: Allocates memory DC compatible with screen for GDI text measurement.
            let mem_dc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
            assert!(!mem_dc.is_null());
            // SAFETY: Selects live `font_small` owned by `theme`.
            let old_font = unsafe { SelectObject(mem_dc, theme.font_small.cast()) };

            for logical_w in [640i32, 1100] {
                let cw = scale_px(logical_w, dpi);
                let ch = scale_px(600, dpi);
                for (name, msg) in &scenarios {
                    let wide: Vec<u16> = msg.encode_utf16().collect();
                    let wlen = i32::try_from(wide.len()).expect("len");

                    // Viewer banner geometry
                    let v_lines = banner_required_lines(msg, cw, dpi, false, true);
                    let mut v_bits = ViewerLayoutInput::BANNER_VISIBLE;
                    if v_lines >= 3 {
                        v_bits |= ViewerLayoutInput::BANNER_THREE_LINE;
                    } else if v_lines == 2 {
                        v_bits |= ViewerLayoutInput::BANNER_TWO_LINE;
                    }
                    let v_rects = compute_fluent_viewer_rects(
                        cw,
                        ch,
                        dpi,
                        ViewerLayoutInput::new(v_bits),
                        &ctx_hidden,
                    );
                    let v_ic_right = scale_px(14, dpi) + scale_px(14, dpi);
                    let v_txt_w =
                        (v_rects.banner_bar.right - v_ic_right - scale_px(22, dpi)).max(40);
                    let v_avail_h = rect_h(v_rects.banner_bar) - scale_px(8, dpi);
                    let mut v_calc = RECT {
                        left: 0,
                        top: 0,
                        right: v_txt_w,
                        bottom: 0,
                    };
                    // SAFETY: Valid memory DC and UTF-16 buffer for `DrawTextW(DT_CALCRECT)`.
                    let v_h = unsafe {
                        DrawTextW(
                            mem_dc,
                            wide.as_ptr(),
                            wlen,
                            ptr::from_mut(&mut v_calc),
                            DT_CALCRECT | DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
                        )
                    };
                    assert!(
                        v_h > 0 && v_h <= v_avail_h,
                        "CRT7-L06 Viewer clip ({name}, dpi={dpi}, w={logical_w}): measured_h={v_h} > avail_h={v_avail_h} (bar_h={}, txt_w={v_txt_w}, lines={v_lines})",
                        rect_h(v_rects.banner_bar)
                    );

                    // Explorer banner geometry (non-dismissible security degradation banner)
                    let e_lines = banner_required_lines(msg, cw, dpi, false, true);
                    let mut e_bits = ExplorerLayoutInput::BANNER_VISIBLE;
                    if e_lines >= 3 {
                        e_bits |= ExplorerLayoutInput::BANNER_THREE_LINE;
                    } else if e_lines == 2 {
                        e_bits |= ExplorerLayoutInput::BANNER_TWO_LINE;
                    }
                    let e_rects = compute_fluent_explorer_rects(
                        cw,
                        ch,
                        dpi,
                        ExplorerLayoutInput::new(e_bits),
                    );
                    let e_ic_right = scale_px(14, dpi) + scale_px(15, dpi);
                    let e_right = e_rects.banner_bar.right - scale_px(14, dpi);
                    let e_txt_w = (e_right - (e_ic_right + scale_px(8, dpi))).max(24);
                    let e_avail_h = rect_h(e_rects.banner_bar) - scale_px(8, dpi);
                    let mut e_calc = RECT {
                        left: 0,
                        top: 0,
                        right: e_txt_w,
                        bottom: 0,
                    };
                    // SAFETY: Valid memory DC and UTF-16 buffer for `DrawTextW(DT_CALCRECT)`.
                    let e_h = unsafe {
                        DrawTextW(
                            mem_dc,
                            wide.as_ptr(),
                            wlen,
                            ptr::from_mut(&mut e_calc),
                            DT_CALCRECT | DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
                        )
                    };
                    assert!(
                        e_h > 0 && e_h <= e_avail_h && rect_w(e_rects.banner_bar) == cw,
                        "CRT7-L06 Explorer clip ({name}, dpi={dpi}, w={logical_w}): measured_h={e_h} > avail_h={e_avail_h} (bar_h={}, txt_w={e_txt_w}, lines={e_lines})",
                        rect_h(e_rects.banner_bar)
                    );
                }
            }

            // SAFETY: Restores previous font and frees memory DC cleanly.
            unsafe {
                if !old_font.is_null() {
                    let _ = SelectObject(mem_dc, old_font);
                }
                let _ = DeleteDC(mem_dc);
            }
        }
    }

    #[test]
    fn crt8_l05_main_and_companion_multi_warning_banners_fit_gdi_627_to_640px_across_96_to_192_dpi()
    {
        use crate::companion::{companion_status_width, compute_companion_layout_with_status_h};
        use crate::layout::{main_banner_width, rect_h, rect_w, LayoutRects};
        use crate::state::{BannerTone, ThemeMode};
        use crate::theme::{scale_px, ThemeResources};
        use pccryptor_core::OperationMode;
        use windows_sys::Win32::Graphics::Gdi::{
            CreateCompatibleDC, DeleteDC, DrawTextW, SelectObject, DT_CALCRECT, DT_LEFT,
            DT_NOPREFIX, DT_WORDBREAK,
        };

        let wda_main_base = "Внимание: Windows отклонила WDA_EXCLUDEFROMCAPTURE — защита от снимков экрана не активна, показ пароля заблокирован. • Готово. Поля, ключи сессии, окна и буфер обмена очищены.";
        let wda_trunc_base = "Внимание: Windows отклонила WDA_EXCLUDEFROMCAPTURE — защита от снимков экрана не активна, показ пароля заблокирован. • Внимание: вставленный пароль превышает максимальный размер 4096 байт и был обрезан.";
        let scenarios = [
            (
                "WDA + VirtualLock + DACL + Mitigations + Clear",
                compose_security_degradation_banner(
                    BannerTone::Warning,
                    wda_main_base,
                    true,
                    true,
                    0x0000_0040,
                )
                .1,
            ),
            (
                "WDA + VirtualLock + DACL + Truncated Password",
                compose_security_degradation_banner(
                    BannerTone::Warning,
                    wda_trunc_base,
                    true,
                    true,
                    0x0000_0040,
                )
                .1,
            ),
            (
                "VirtualLock + DACL + TFS1",
                compose_security_degradation_banner(
                    BannerTone::Warning,
                    "Устаревший формат TFS1 (без MAC): целостность не проверяется.",
                    true,
                    true,
                    0,
                )
                .1,
            ),
        ];

        for dpi in [96u32, 120, 144, 192] {
            let theme = ThemeResources::new(ThemeMode::Light, dpi);
            // SAFETY: Allocates memory DC compatible with screen for GDI text measurement.
            let mem_dc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
            assert!(!mem_dc.is_null());
            // SAFETY: Selects live `font_small` owned by `theme`.
            let old_font = unsafe { SelectObject(mem_dc, theme.font_small.cast()) };

            for logical_w in [627i32, 640, 800, 1100] {
                let cw = scale_px(logical_w, dpi);
                let ch = scale_px(540, dpi);
                for (name, msg) in &scenarios {
                    let wide: Vec<u16> = msg.encode_utf16().collect();
                    let wlen = i32::try_from(wide.len()).expect("len");

                    // 1. Main AppWindow (`layout.rs` / `paint.rs` inset 12x8)
                    let m_box_w = main_banner_width(cw, dpi);
                    let m_min_h = measure_wrapped_banner_box_height(
                        theme.font_small,
                        msg,
                        m_box_w,
                        scale_px(12, dpi),
                        scale_px(8, dpi),
                        0,
                        dpi,
                    );
                    let m_layout = LayoutRects::compute_with_banner_height(
                        cw,
                        ch,
                        dpi,
                        OperationMode::Encrypt,
                        m_min_h,
                    );
                    let m_txt_w = (rect_w(m_layout.status_banner) - scale_px(24, dpi)).max(40);
                    let m_avail_h = rect_h(m_layout.status_banner) - scale_px(16, dpi);
                    let mut m_calc = RECT {
                        left: 0,
                        top: 0,
                        right: m_txt_w,
                        bottom: 0,
                    };
                    // SAFETY: Valid memory DC and UTF-16 buffer for `DrawTextW(DT_CALCRECT)`.
                    let m_h = unsafe {
                        DrawTextW(
                            mem_dc,
                            wide.as_ptr(),
                            wlen,
                            ptr::from_mut(&mut m_calc),
                            DT_CALCRECT | DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
                        )
                    };
                    assert!(
                        m_h > 0 && m_h <= m_avail_h,
                        "CRT8-L05 AppWindow clip ({name}, dpi={dpi}, w={logical_w}): measured_h={m_h} > avail_h={m_avail_h} (banner_h={}, txt_w={m_txt_w})",
                        rect_h(m_layout.status_banner)
                    );
                    assert!(
                        m_layout.status_banner.bottom <= m_layout.card_action.bottom,
                        "CRT8-L05 AppWindow status_banner escaped card_action at dpi={dpi}, w={logical_w}"
                    );

                    // 2. CompanionWindow (`companion.rs` inset 10x6)
                    let c_box_w = companion_status_width(cw, dpi);
                    let c_min_h = measure_wrapped_banner_box_height(
                        theme.font_small,
                        msg,
                        c_box_w,
                        scale_px(10, dpi),
                        scale_px(6, dpi),
                        0,
                        dpi,
                    );
                    let c_layout = compute_companion_layout_with_status_h(cw, ch, dpi, c_min_h);
                    let c_txt_w = (rect_w(c_layout.status_bar) - scale_px(20, dpi)).max(40);
                    let c_avail_h = rect_h(c_layout.status_bar) - scale_px(12, dpi);
                    let mut c_calc = RECT {
                        left: 0,
                        top: 0,
                        right: c_txt_w,
                        bottom: 0,
                    };
                    // SAFETY: Valid memory DC and UTF-16 buffer for `DrawTextW(DT_CALCRECT)`.
                    let c_h = unsafe {
                        DrawTextW(
                            mem_dc,
                            wide.as_ptr(),
                            wlen,
                            ptr::from_mut(&mut c_calc),
                            DT_CALCRECT | DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
                        )
                    };
                    assert!(
                        c_h > 0 && c_h <= c_avail_h,
                        "CRT8-L05 CompanionWindow clip ({name}, dpi={dpi}, w={logical_w}): measured_h={c_h} > avail_h={c_avail_h} (status_h={}, txt_w={c_txt_w})",
                        rect_h(c_layout.status_bar)
                    );
                }
            }

            // SAFETY: Restores previous font and frees memory DC cleanly.
            unsafe {
                if !old_font.is_null() {
                    let _ = SelectObject(mem_dc, old_font);
                }
                let _ = DeleteDC(mem_dc);
            }
        }
    }

    #[test]
    fn blk15a_needs_complex_shaping_enables_cjk_font_linking_while_keeping_latin_cyrillic_isolated()
    {
        for plain in [
            "PcCryptor v2.3.0 ASCII password!@#123",
            "Русский текст — Ёё Проверка",
            "Deutsch äöüß • Français éèêç • Español ñ¡¿ • Português ãõç",
            "••••••••••••",
        ] {
            let wide: Vec<u16> = plain.encode_utf16().collect();
            assert!(
                !needs_complex_shaping(&wide),
                "Latin/Cyrillic/bullet line must keep fast non-LPK path: {plain:?}"
            );
            assert_eq!(
                ext_text_out_clipped_flags(&wide),
                ETO_CLIPPED | ETO_IGNORELANGUAGE
            );
        }

        for cjk in [
            "简体中文 (zh-CN)",
            "日本語 (ja)",
            "ひらがな・カタカナ",
            "한국어 테스트",
            "全角括弧（テスト）",
            "兼容字\u{F900}與\u{FE30}",
            "ExtB \u{20000}",
        ] {
            let wide: Vec<u16> = cjk.encode_utf16().collect();
            assert!(
                needs_complex_shaping(&wide),
                "CJK/Kana/Hangul/Fullwidth line must allow GDI font-linking: {cjk:?}"
            );
            assert_eq!(ext_text_out_clipped_flags(&wide), ETO_CLIPPED);
        }
    }
}
