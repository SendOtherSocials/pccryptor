use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, EnumFontFamiliesExW, GetDC, ReleaseDC,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, FF_DONTCARE, FW_BOLD,
    FW_NORMAL, FW_SEMIBOLD, HBRUSH, HFONT, HPEN, LOGFONTW, OUT_DEFAULT_PRECIS, PS_SOLID,
    TEXTMETRICW,
};

use pccryptor_core::Lang;

use crate::i18n_gui::active_lang;
use crate::state::{BannerTone, ThemeMode};

const DWMWA_USE_IMMERSIVE_DARK_MODE_ATTR: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE_ATTR: u32 = 33;
const DWMWCP_ROUND_VAL: i32 = 2;

static HAS_SEGOE_UI_VARIABLE: OnceLock<bool> = OnceLock::new();
static HAS_CASCADIA_MONO: OnceLock<bool> = OnceLock::new();
static HAS_YAHEI_UI: OnceLock<bool> = OnceLock::new();
static HAS_YAHEI: OnceLock<bool> = OnceLock::new();
static HAS_YU_GOTHIC_UI: OnceLock<bool> = OnceLock::new();
static HAS_MEIRYO_UI: OnceLock<bool> = OnceLock::new();

/// Packs RGB bytes into a Win32 `COLORREF` (`0x00BB_GGRR`).
#[must_use]
pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

/// Computes the WCAG 2.1 contrast ratio (`1.0 ..= 21.0`) between two Win32 `COLORREF` colors.
#[must_use]
pub fn wcag_contrast_ratio(fg: u32, bg: u32) -> f64 {
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn relative_luminance(color: u32) -> f64 {
    let r = channel_linear(color & 0xFF);
    let g = channel_linear((color >> 8) & 0xFF);
    let b = channel_linear((color >> 16) & 0xFF);
    0.0722f64.mul_add(b, 0.2126f64.mul_add(r, 0.7152 * g))
}

fn channel_linear(byte: u32) -> f64 {
    let s = f64::from(byte) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

/// Variant A («Спокойный Флюент») color palette for Light & Dark modes (`DESIGN-SPEC-V2.2-FLUENT` §3).
///
/// Every active text/background pair satisfies WCAG 2.1 AA (`>= 4.5:1`), and `border_focus` plus
/// every semantic icon category satisfies WCAG 1.4.11 (`>= 3.0:1`).
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub window_bg: u32,
    pub sidebar_bg: u32,
    pub card_bg: u32,
    pub card_elev_bg: u32,
    pub input_bg: u32,
    pub subtle_bg: u32,
    pub hover_bg: u32,
    pub pressed_bg: u32,
    pub border: u32,
    pub border_strong: u32,
    pub divider: u32,
    pub border_focus: u32,
    pub text_primary: u32,
    pub text_muted: u32,
    pub text_on_accent: u32,
    pub accent: u32,
    pub accent_hover: u32,
    pub accent_pressed: u32,
    pub accent_bg: u32,
    pub accent_text: u32,
    pub secondary_bg: u32,
    pub secondary_hover: u32,
    pub secondary_pressed: u32,
    pub selection_bg: u32,
    pub selection_bar: u32,
    pub danger: u32,
    pub danger_hover: u32,
    pub danger_pressed: u32,
    pub danger_bg: u32,
    pub danger_text: u32,
    pub disabled_bg: u32,
    pub disabled_text: u32,
    pub success_bg: u32,
    pub success_text: u32,
    pub warning_bg: u32,
    pub warning_text: u32,
    pub warning_border: u32,
    pub error_bg: u32,
    pub error_text: u32,
    pub progress_track: u32,
    pub switch_off_track: u32,
    pub dot_ok: u32,
    pub dot_warn: u32,
    pub scrim_rgba: [u8; 4],
    pub shadow_rgba: [u8; 4],
    // Semantic file-icon container tints (§3.2)
    pub ic_folder_bg: u32,
    pub ic_folder_fg: u32,
    pub ic_doc_bg: u32,
    pub ic_doc_fg: u32,
    pub ic_pdf_bg: u32,
    pub ic_pdf_fg: u32,
    pub ic_img_bg: u32,
    pub ic_img_fg: u32,
    pub ic_media_bg: u32,
    pub ic_media_fg: u32,
}

impl Palette {
    /// Returns the exact Variant A («Спокойный Флюент») WCAG 2.1 AA palette for `mode`.
    #[must_use]
    pub const fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Light => Self::light(),
            ThemeMode::Dark => Self::dark(),
        }
    }

    const fn light() -> Self {
        Self {
            window_bg: rgb(243, 246, 250),
            sidebar_bg: rgb(247, 249, 252),
            card_bg: rgb(255, 255, 255),
            card_elev_bg: rgb(255, 255, 255),
            input_bg: rgb(255, 255, 255),
            subtle_bg: rgb(237, 242, 247),
            hover_bg: rgb(229, 237, 246),
            pressed_bg: rgb(215, 227, 240),
            border: rgb(220, 228, 238),
            border_strong: rgb(184, 198, 214),
            divider: rgb(230, 236, 243),
            border_focus: rgb(0, 103, 192),
            text_primary: rgb(24, 34, 48),
            text_muted: rgb(82, 96, 113),
            text_on_accent: rgb(255, 255, 255),
            accent: rgb(0, 103, 192),
            accent_hover: rgb(0, 87, 163),
            accent_pressed: rgb(0, 73, 138),
            accent_bg: rgb(230, 242, 252),
            accent_text: rgb(0, 87, 163),
            secondary_bg: rgb(255, 255, 255),
            secondary_hover: rgb(237, 242, 247),
            secondary_pressed: rgb(222, 232, 243),
            selection_bg: rgb(220, 235, 251),
            selection_bar: rgb(0, 103, 192),
            danger: rgb(196, 43, 28),
            danger_hover: rgb(169, 35, 22),
            danger_pressed: rgb(146, 28, 17),
            danger_bg: rgb(253, 236, 235),
            danger_text: rgb(163, 34, 22),
            disabled_bg: rgb(235, 239, 245),
            disabled_text: rgb(126, 137, 151),
            success_bg: rgb(230, 245, 236),
            success_text: rgb(17, 102, 56),
            warning_bg: rgb(254, 244, 219),
            warning_text: rgb(138, 75, 0),
            warning_border: rgb(242, 210, 139),
            error_bg: rgb(253, 236, 235),
            error_text: rgb(163, 34, 22),
            progress_track: rgb(228, 235, 243),
            switch_off_track: rgb(108, 122, 140),
            dot_ok: rgb(22, 163, 74),
            dot_warn: rgb(217, 119, 6),
            scrim_rgba: [15, 23, 42, 87],
            shadow_rgba: [15, 23, 42, 36],
            ic_folder_bg: rgb(253, 243, 215),
            ic_folder_fg: rgb(154, 100, 0),
            ic_doc_bg: rgb(228, 238, 254),
            ic_doc_fg: rgb(29, 78, 216),
            ic_pdf_bg: rgb(253, 232, 232),
            ic_pdf_fg: rgb(185, 28, 28),
            ic_img_bg: rgb(225, 246, 238),
            ic_img_fg: rgb(4, 120, 87),
            ic_media_bg: rgb(238, 232, 254),
            ic_media_fg: rgb(109, 40, 217),
        }
    }

    const fn dark() -> Self {
        Self {
            window_bg: rgb(27, 31, 38),
            sidebar_bg: rgb(32, 37, 46),
            card_bg: rgb(36, 42, 51),
            card_elev_bg: rgb(43, 50, 61),
            input_bg: rgb(30, 36, 44),
            subtle_bg: rgb(45, 53, 64),
            hover_bg: rgb(51, 60, 73),
            pressed_bg: rgb(60, 70, 85),
            border: rgb(54, 64, 78),
            border_strong: rgb(74, 86, 104),
            divider: rgb(47, 55, 68),
            border_focus: rgb(110, 198, 255),
            text_primary: rgb(239, 243, 248),
            text_muted: rgb(162, 176, 194),
            text_on_accent: rgb(255, 255, 255),
            accent: rgb(12, 106, 188),
            accent_hover: rgb(16, 120, 206),
            accent_pressed: rgb(9, 90, 162),
            accent_bg: rgb(25, 50, 74),
            accent_text: rgb(110, 198, 255),
            secondary_bg: rgb(43, 50, 61),
            secondary_hover: rgb(54, 63, 77),
            secondary_pressed: rgb(64, 74, 90),
            selection_bg: rgb(35, 60, 89),
            selection_bar: rgb(110, 198, 255),
            danger: rgb(186, 46, 35),
            danger_hover: rgb(204, 56, 44),
            danger_pressed: rgb(158, 36, 27),
            danger_bg: rgb(71, 33, 34),
            danger_text: rgb(255, 155, 149),
            disabled_bg: rgb(38, 44, 54),
            disabled_text: rgb(132, 145, 163),
            success_bg: rgb(23, 56, 39),
            success_text: rgb(115, 230, 168),
            warning_bg: rgb(69, 51, 18),
            warning_text: rgb(251, 201, 104),
            warning_border: rgb(109, 80, 27),
            error_bg: rgb(71, 33, 34),
            error_text: rgb(255, 155, 149),
            progress_track: rgb(45, 53, 64),
            switch_off_track: rgb(122, 136, 154),
            dot_ok: rgb(74, 222, 128),
            dot_warn: rgb(251, 191, 36),
            scrim_rgba: [6, 9, 14, 158],
            shadow_rgba: [0, 0, 0, 112],
            ic_folder_bg: rgb(66, 54, 22),
            ic_folder_fg: rgb(250, 204, 21),
            ic_doc_bg: rgb(28, 47, 77),
            ic_doc_fg: rgb(147, 197, 253),
            ic_pdf_bg: rgb(71, 33, 35),
            ic_pdf_fg: rgb(252, 165, 165),
            ic_img_bg: rgb(22, 56, 46),
            ic_img_fg: rgb(110, 231, 183),
            ic_media_bg: rgb(49, 36, 77),
            ic_media_fg: rgb(196, 181, 253),
        }
    }

    /// Returns `(background, foreground)` colors for a banner tone.
    #[must_use]
    pub const fn banner_colors(&self, tone: BannerTone) -> (u32, u32) {
        match tone {
            BannerTone::Neutral => (self.subtle_bg, self.text_primary),
            BannerTone::Accent => (self.accent_bg, self.accent_text),
            BannerTone::Success => (self.success_bg, self.success_text),
            BannerTone::Warning => (self.warning_bg, self.warning_text),
            BannerTone::Error => (self.danger_bg, self.danger_text),
        }
    }

    /// Selects the highest-contrast WCAG 1.4.11 (`>= 3.0:1`) toggle-switch thumb color for
    /// `track_color` (`BLK10-EXT-06`): compares white `text_on_accent` against a dark thumb
    /// (`window_bg` in Dark, `text_primary` in Light) and picks whichever maximizes contrast.
    #[must_use]
    pub fn toggle_thumb_color(&self, track_color: u32) -> u32 {
        let dark_thumb = if relative_luminance(self.window_bg) < 0.2 {
            self.window_bg
        } else {
            self.text_primary
        };
        if wcag_contrast_ratio(dark_thumb, track_color)
            > wcag_contrast_ratio(self.text_on_accent, track_color)
        {
            dark_thumb
        } else {
            self.text_on_accent
        }
    }
}

/// RAII owner of all GDI brushes, pens, and DPI-scaled Fluent fonts for the active theme.
///
/// Guarantees deterministic `DeleteObject` cleanup on theme switch, language switch, DPI change,
/// and window close (`17` owned GDI handles, `0` leaks).
pub struct ThemeResources {
    pub mode: ThemeMode,
    pub dpi: u32,
    pub lang: Lang,
    pub palette: Palette,
    pub window_brush: HBRUSH,
    pub sidebar_brush: HBRUSH,
    pub card_brush: HBRUSH,
    pub input_brush: HBRUSH,
    pub subtle_brush: HBRUSH,
    pub disabled_brush: HBRUSH,
    pub border_pen: HPEN,
    pub focus_pen: HPEN,
    pub font_title: HFONT,
    pub font_modal_title: HFONT,
    pub font_section: HFONT,
    pub font_body: HFONT,
    pub font_small: HFONT,
    pub font_badge: HFONT,
    pub font_mono: HFONT,
    pub font_cjk_zh: HFONT,
    pub font_cjk_ja: HFONT,
}

impl ThemeResources {
    /// Creates all GDI brushes, pens, and DPI-scaled Fluent fonts for `mode`, `dpi`, and the
    /// active GUI locale.
    #[must_use]
    pub fn new(mode: ThemeMode, dpi: u32) -> Self {
        Self::new_for_lang(mode, dpi, active_lang())
    }

    /// Creates all GDI brushes, pens, and DPI-scaled Fluent fonts tailored to `lang`
    /// (`Microsoft YaHei UI` for `zh-CN`, `Yu Gothic UI`/`Meiryo UI` for `ja`, `Segoe UI` for
    /// Latin/Cyrillic), plus dedicated CJK endonym fonts for zero-tofu Language Switcher rows.
    #[must_use]
    pub fn new_for_lang(mode: ThemeMode, dpi: u32, lang: Lang) -> Self {
        let palette = Palette::for_mode(mode);
        let safe_dpi = dpi.max(96);

        // SAFETY: Win32 GDI creation functions return valid handles or null on OOM; every created
        // handle is owned by `ThemeResources` and released once in `Drop`.
        unsafe {
            Self {
                mode,
                dpi: safe_dpi,
                lang,
                palette,
                window_brush: CreateSolidBrush(palette.window_bg),
                sidebar_brush: CreateSolidBrush(palette.sidebar_bg),
                card_brush: CreateSolidBrush(palette.card_bg),
                input_brush: CreateSolidBrush(palette.input_bg),
                subtle_brush: CreateSolidBrush(palette.subtle_bg),
                disabled_brush: CreateSolidBrush(palette.disabled_bg),
                border_pen: CreatePen(PS_SOLID, 1, palette.border),
                focus_pen: CreatePen(PS_SOLID, 2, palette.border_focus),
                font_title: create_ui_font_for_lang(22, FW_BOLD, safe_dpi, lang),
                font_modal_title: create_ui_font_for_lang(17, FW_SEMIBOLD, safe_dpi, lang),
                font_section: create_ui_font_for_lang(14, FW_SEMIBOLD, safe_dpi, lang),
                font_body: create_ui_font_for_lang(14, FW_NORMAL, safe_dpi, lang),
                font_small: create_ui_font_for_lang(13, FW_NORMAL, safe_dpi, lang),
                font_badge: create_ui_font_for_lang(12, FW_SEMIBOLD, safe_dpi, lang),
                font_mono: create_mono_font(16, FW_NORMAL, safe_dpi),
                font_cjk_zh: create_ui_font_for_lang(14, FW_NORMAL, safe_dpi, Lang::ZhCn),
                font_cjk_ja: create_ui_font_for_lang(14, FW_NORMAL, safe_dpi, Lang::Ja),
            }
        }
    }

    /// Returns a crisp zero-tofu `HFONT` for rendering the native endonym of `lang`.
    #[must_use]
    pub const fn endonym_font(&self, lang: Lang) -> HFONT {
        match lang {
            Lang::ZhCn => self.font_cjk_zh,
            Lang::Ja => self.font_cjk_ja,
            _ => self.font_body,
        }
    }
}

impl Drop for ThemeResources {
    fn drop(&mut self) {
        let objects: [*mut core::ffi::c_void; 17] = [
            self.window_brush.cast(),
            self.sidebar_brush.cast(),
            self.card_brush.cast(),
            self.input_brush.cast(),
            self.subtle_brush.cast(),
            self.disabled_brush.cast(),
            self.border_pen.cast(),
            self.focus_pen.cast(),
            self.font_title.cast(),
            self.font_modal_title.cast(),
            self.font_section.cast(),
            self.font_body.cast(),
            self.font_small.cast(),
            self.font_badge.cast(),
            self.font_mono.cast(),
            self.font_cjk_zh.cast(),
            self.font_cjk_ja.cast(),
        ];
        for obj in objects {
            if !obj.is_null() {
                // SAFETY: Each handle was created by `ThemeResources::new_for_lang` and is deleted once here.
                unsafe {
                    let _ = DeleteObject(obj);
                }
            }
        }
    }
}

/// Applies the Windows 10/11 immersive dark/light title bar AND Windows 11 rounded corners
/// (`DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND`, gracefully ignored on Windows 10).
pub(crate) fn apply_titlebar_theme(hwnd: HWND, mode: ThemeMode) {
    let dark: i32 = i32::from(mode == ThemeMode::Dark);
    let corner_pref: i32 = DWMWCP_ROUND_VAL;
    let size = u32::try_from(core::mem::size_of::<i32>()).unwrap_or(4);
    // SAFETY: `dark` and `corner_pref` are valid stack `i32`s for synchronous System32-pinned DWM
    // attribute calls (`CRT-05`); unsupported Windows 10 builds return non-zero HRESULT ignored.
    unsafe {
        let _ = crate::viewer_security::dwm_set_window_attribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE_ATTR,
            core::ptr::from_ref(&dark).cast(),
            size,
        );
        let _ = crate::viewer_security::dwm_set_window_attribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE_ATTR,
            core::ptr::from_ref(&corner_pref).cast(),
            size,
        );
    }
}

/// Scales a logical 96-DPI pixel measurement to `dpi`.
#[must_use]
pub fn scale_px(logical_px: i32, dpi: u32) -> i32 {
    let safe_dpi = i64::from(dpi.max(96));
    let scaled = (i64::from(logical_px) * safe_dpi + 48) / 96;
    i32::try_from(scaled).unwrap_or(logical_px)
}

/// Returns the best installed monospace font face name (`"Cascadia Mono"` on Win11, else `"Consolas"`).
#[must_use]
pub fn preferred_mono_font_face_w() -> &'static [u16] {
    const CASCADIA: &[u16] = &[
        b'C' as u16,
        b'a' as u16,
        b's' as u16,
        b'c' as u16,
        b'a' as u16,
        b'd' as u16,
        b'i' as u16,
        b'a' as u16,
        b' ' as u16,
        b'M' as u16,
        b'o' as u16,
        b'n' as u16,
        b'o' as u16,
        0,
    ];
    const CONSOLAS: &[u16] = &[
        b'C' as u16,
        b'o' as u16,
        b'n' as u16,
        b's' as u16,
        b'o' as u16,
        b'l' as u16,
        b'a' as u16,
        b's' as u16,
        0,
    ];
    if *HAS_CASCADIA_MONO.get_or_init(|| probe_font_installed(CASCADIA)) {
        CASCADIA
    } else {
        CONSOLAS
    }
}

fn preferred_ui_font_face_w() -> &'static [u16] {
    const SEGOE_VAR: &[u16] = &[
        b'S' as u16,
        b'e' as u16,
        b'g' as u16,
        b'o' as u16,
        b'e' as u16,
        b' ' as u16,
        b'U' as u16,
        b'I' as u16,
        b' ' as u16,
        b'V' as u16,
        b'a' as u16,
        b'r' as u16,
        b'i' as u16,
        b'a' as u16,
        b'b' as u16,
        b'l' as u16,
        b'e' as u16,
        b' ' as u16,
        b'T' as u16,
        b'e' as u16,
        b'x' as u16,
        b't' as u16,
        0,
    ];
    const SEGOE_UI: &[u16] = &[
        b'S' as u16,
        b'e' as u16,
        b'g' as u16,
        b'o' as u16,
        b'e' as u16,
        b' ' as u16,
        b'U' as u16,
        b'I' as u16,
        0,
    ];
    if *HAS_SEGOE_UI_VARIABLE.get_or_init(|| probe_font_installed(SEGOE_VAR)) {
        SEGOE_VAR
    } else {
        SEGOE_UI
    }
}

/// # Safety
/// Win32 `EnumFontFamiliesExW` callback invoked synchronously while `lparam` points to `bool`.
unsafe extern "system" fn enum_font_found_cb(
    _lf: *const LOGFONTW,
    _tm: *const TEXTMETRICW,
    _font_type: u32,
    lparam: LPARAM,
) -> i32 {
    let flag = lparam as *mut bool;
    if !flag.is_null() {
        // SAFETY: `lparam` points to stack `found: bool` inside `probe_font_installed`.
        unsafe {
            *flag = true;
        }
    }
    0 // Stop enumeration after first match.
}

fn probe_font_installed(face_null_terminated: &[u16]) -> bool {
    let mut lf: LOGFONTW = LOGFONTW {
        lfHeight: 0,
        lfWidth: 0,
        lfEscapement: 0,
        lfOrientation: 0,
        lfWeight: 0,
        lfItalic: 0,
        lfUnderline: 0,
        lfStrikeOut: 0,
        lfCharSet: DEFAULT_CHARSET,
        lfOutPrecision: 0,
        lfClipPrecision: 0,
        lfQuality: 0,
        lfPitchAndFamily: 0,
        lfFaceName: [0u16; 32],
    };
    let copy_len = face_null_terminated.len().min(lf.lfFaceName.len());
    if let (Some(dst), Some(src)) = (
        lf.lfFaceName.get_mut(..copy_len),
        face_null_terminated.get(..copy_len),
    ) {
        dst.copy_from_slice(src);
    }
    let mut found = false;
    // SAFETY: Queries installed local GDI font table without disk/network access; `found` lives
    // on the stack across the synchronous `EnumFontFamiliesExW` call.
    unsafe {
        let hdc = GetDC(core::ptr::null_mut());
        if !hdc.is_null() {
            let _ = EnumFontFamiliesExW(
                hdc,
                core::ptr::from_ref(&lf),
                Some(enum_font_found_cb),
                core::ptr::from_mut(&mut found) as LPARAM,
                0,
            );
            let _ = ReleaseDC(core::ptr::null_mut(), hdc);
        }
    }
    found
}

/// Returns the best installed UI font face name tailored to `lang` (`Microsoft YaHei UI` for
/// `zh-CN`, `Yu Gothic UI`/`Meiryo UI` for `ja`, `Segoe UI Variable Text`/`Segoe UI` for
/// Latin/Cyrillic).
#[must_use]
pub fn preferred_ui_font_face_w_for_lang(lang: Lang) -> &'static [u16] {
    const YAHEI_UI: &[u16] = &[
        b'M' as u16,
        b'i' as u16,
        b'c' as u16,
        b'r' as u16,
        b'o' as u16,
        b's' as u16,
        b'o' as u16,
        b'f' as u16,
        b't' as u16,
        b' ' as u16,
        b'Y' as u16,
        b'a' as u16,
        b'H' as u16,
        b'e' as u16,
        b'i' as u16,
        b' ' as u16,
        b'U' as u16,
        b'I' as u16,
        0,
    ];
    const YAHEI: &[u16] = &[
        b'M' as u16,
        b'i' as u16,
        b'c' as u16,
        b'r' as u16,
        b'o' as u16,
        b's' as u16,
        b'o' as u16,
        b'f' as u16,
        b't' as u16,
        b' ' as u16,
        b'Y' as u16,
        b'a' as u16,
        b'H' as u16,
        b'e' as u16,
        b'i' as u16,
        0,
    ];
    const YU_GOTHIC_UI: &[u16] = &[
        b'Y' as u16,
        b'u' as u16,
        b' ' as u16,
        b'G' as u16,
        b'o' as u16,
        b't' as u16,
        b'h' as u16,
        b'i' as u16,
        b'c' as u16,
        b' ' as u16,
        b'U' as u16,
        b'I' as u16,
        0,
    ];
    const MEIRYO_UI: &[u16] = &[
        b'M' as u16,
        b'e' as u16,
        b'i' as u16,
        b'r' as u16,
        b'y' as u16,
        b'o' as u16,
        b' ' as u16,
        b'U' as u16,
        b'I' as u16,
        0,
    ];
    match lang {
        Lang::ZhCn => {
            if *HAS_YAHEI_UI.get_or_init(|| probe_font_installed(YAHEI_UI)) {
                YAHEI_UI
            } else if *HAS_YAHEI.get_or_init(|| probe_font_installed(YAHEI)) {
                YAHEI
            } else {
                preferred_ui_font_face_w()
            }
        }
        Lang::Ja => {
            if *HAS_YU_GOTHIC_UI.get_or_init(|| probe_font_installed(YU_GOTHIC_UI)) {
                YU_GOTHIC_UI
            } else if *HAS_MEIRYO_UI.get_or_init(|| probe_font_installed(MEIRYO_UI)) {
                MEIRYO_UI
            } else {
                preferred_ui_font_face_w()
            }
        }
        _ => preferred_ui_font_face_w(),
    }
}

/// # Safety
/// Calls Win32 `CreateFontW` with a valid static null-terminated UTF-16 face name; caller owns the returned `HFONT`.
unsafe fn create_ui_font_for_lang(
    logical_height_px: i32,
    weight: u32,
    dpi: u32,
    lang: Lang,
) -> HFONT {
    // SAFETY: `preferred_ui_font_face_w_for_lang` returns a valid NUL-terminated static UTF-16 face.
    unsafe {
        create_font_with_face(
            preferred_ui_font_face_w_for_lang(lang),
            logical_height_px,
            weight,
            dpi,
        )
    }
}

/// # Safety
/// Calls Win32 `CreateFontW` with a valid static null-terminated UTF-16 monospace face name; caller owns the returned `HFONT`.
pub(crate) unsafe fn create_mono_font(logical_height_px: i32, weight: u32, dpi: u32) -> HFONT {
    // SAFETY: `preferred_mono_font_face_w()` returns a valid NUL-terminated static UTF-16 face.
    unsafe { create_font_with_face(preferred_mono_font_face_w(), logical_height_px, weight, dpi) }
}

/// # Safety
/// `face` must be a valid NUL-terminated UTF-16 font family name.
unsafe fn create_font_with_face(
    face: &[u16],
    logical_height_px: i32,
    weight: u32,
    dpi: u32,
) -> HFONT {
    let height = -scale_px(logical_height_px, dpi);
    let weight_i32 = i32::try_from(weight).unwrap_or(400);
    // SAFETY: Caller guarantees `face` is NUL-terminated UTF-16.
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight_i32,
            0,
            0,
            0,
            u32::from(DEFAULT_CHARSET),
            u32::from(OUT_DEFAULT_PRECIS),
            u32::from(CLIP_DEFAULT_PRECIS),
            u32::from(CLEARTYPE_QUALITY),
            u32::from(DEFAULT_PITCH | FF_DONTCARE),
            face.as_ptr(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wcag_2_1_aa_contrast_all_active_pairs_light_and_dark() {
        for mode in [ThemeMode::Light, ThemeMode::Dark] {
            let p = Palette::for_mode(mode);

            // D-QA-01: All active text pairs >= 4.5:1 (rest, hover, pressed, selected, semantic).
            let text_pairs: &[(&str, u32, u32)] = &[
                ("text_primary / window_bg", p.text_primary, p.window_bg),
                ("text_primary / sidebar_bg", p.text_primary, p.sidebar_bg),
                ("text_primary / card_bg", p.text_primary, p.card_bg),
                (
                    "text_primary / card_elev_bg",
                    p.text_primary,
                    p.card_elev_bg,
                ),
                ("text_primary / input_bg", p.text_primary, p.input_bg),
                ("text_primary / subtle_bg", p.text_primary, p.subtle_bg),
                ("text_primary / hover_bg", p.text_primary, p.hover_bg),
                ("text_primary / pressed_bg", p.text_primary, p.pressed_bg),
                (
                    "text_primary / secondary_bg",
                    p.text_primary,
                    p.secondary_bg,
                ),
                (
                    "text_primary / secondary_hover",
                    p.text_primary,
                    p.secondary_hover,
                ),
                (
                    "text_primary / secondary_pressed",
                    p.text_primary,
                    p.secondary_pressed,
                ),
                (
                    "text_primary / selection_bg",
                    p.text_primary,
                    p.selection_bg,
                ),
                ("text_muted / window_bg", p.text_muted, p.window_bg),
                ("text_muted / sidebar_bg", p.text_muted, p.sidebar_bg),
                ("text_muted / card_bg", p.text_muted, p.card_bg),
                ("text_muted / card_elev_bg", p.text_muted, p.card_elev_bg),
                ("text_muted / input_bg", p.text_muted, p.input_bg),
                ("text_muted / subtle_bg", p.text_muted, p.subtle_bg),
                ("text_muted / hover_bg", p.text_muted, p.hover_bg),
                ("text_muted / selection_bg", p.text_muted, p.selection_bg),
                ("text_on_accent / accent", p.text_on_accent, p.accent),
                (
                    "text_on_accent / accent_hover",
                    p.text_on_accent,
                    p.accent_hover,
                ),
                (
                    "text_on_accent / accent_pressed",
                    p.text_on_accent,
                    p.accent_pressed,
                ),
                ("accent_text / accent_bg", p.accent_text, p.accent_bg),
                ("accent_text / card_bg", p.accent_text, p.card_bg),
                ("accent_text / window_bg", p.accent_text, p.window_bg),
                ("text_on_accent / danger", p.text_on_accent, p.danger),
                (
                    "text_on_accent / danger_hover",
                    p.text_on_accent,
                    p.danger_hover,
                ),
                (
                    "text_on_accent / danger_pressed",
                    p.text_on_accent,
                    p.danger_pressed,
                ),
                ("danger_text / danger_bg", p.danger_text, p.danger_bg),
                ("danger_text / card_bg", p.danger_text, p.card_bg),
                ("danger_text / window_bg", p.danger_text, p.window_bg),
                ("success_text / success_bg", p.success_text, p.success_bg),
                ("warning_text / warning_bg", p.warning_text, p.warning_bg),
                (
                    "warning_text / warning_border",
                    p.warning_text,
                    p.warning_border,
                ),
                ("warning_text / card_bg", p.warning_text, p.card_bg),
            ];
            for &(name, fg, bg) in text_pairs {
                let ratio = wcag_contrast_ratio(fg, bg);
                assert!(
                    ratio >= 4.5,
                    "{mode:?} pair `{name}` failed WCAG 2.1 AA: {ratio:.2}:1 (< 4.5:1)"
                );
            }

            for tone in [
                BannerTone::Neutral,
                BannerTone::Accent,
                BannerTone::Success,
                BannerTone::Warning,
                BannerTone::Error,
            ] {
                let (bg, fg) = p.banner_colors(tone);
                let ratio = wcag_contrast_ratio(fg, bg);
                assert!(
                    ratio >= 4.5,
                    "{mode:?} BannerTone::{tone:?} failed WCAG 2.1 AA: {ratio:.2}:1 (< 4.5:1)"
                );
            }

            // D-QA-01: Focus ring and all semantic icon tile categories >= 3.0:1 (WCAG 1.4.11).
            let ui_pairs: &[(&str, u32, u32)] = &[
                ("border_focus / card_bg", p.border_focus, p.card_bg),
                ("border_focus / window_bg", p.border_focus, p.window_bg),
                ("border_focus / input_bg", p.border_focus, p.input_bg),
                (
                    "selection_bar / selection_bg",
                    p.selection_bar,
                    p.selection_bg,
                ),
                (
                    "ic_folder_fg / ic_folder_bg",
                    p.ic_folder_fg,
                    p.ic_folder_bg,
                ),
                ("ic_doc_fg / ic_doc_bg", p.ic_doc_fg, p.ic_doc_bg),
                ("ic_pdf_fg / ic_pdf_bg", p.ic_pdf_fg, p.ic_pdf_bg),
                ("ic_img_fg / ic_img_bg", p.ic_img_fg, p.ic_img_bg),
                ("ic_media_fg / ic_media_bg", p.ic_media_fg, p.ic_media_bg),
                (
                    "accent_text / accent_bg (vault)",
                    p.accent_text,
                    p.accent_bg,
                ),
                ("text_muted / subtle_bg (text)", p.text_muted, p.subtle_bg),
                (
                    "toggle_thumb / accent",
                    p.toggle_thumb_color(p.accent),
                    p.accent,
                ),
                (
                    "toggle_thumb / dot_warn",
                    p.toggle_thumb_color(p.dot_warn),
                    p.dot_warn,
                ),
                (
                    "toggle_thumb / switch_off_track",
                    p.toggle_thumb_color(p.switch_off_track),
                    p.switch_off_track,
                ),
                ("switch_off_track / card_bg", p.switch_off_track, p.card_bg),
                (
                    "switch_off_track / subtle_bg",
                    p.switch_off_track,
                    p.subtle_bg,
                ),
                (
                    "switch_off_track / card_elev_bg",
                    p.switch_off_track,
                    p.card_elev_bg,
                ),
            ];
            for &(name, fg, bg) in ui_pairs {
                let ratio = wcag_contrast_ratio(fg, bg);
                assert!(
                    ratio >= 3.0,
                    "{mode:?} UI/icon pair `{name}` failed WCAG 1.4.11: {ratio:.2}:1 (< 3.0:1)"
                );
            }
            if mode == ThemeMode::Dark {
                assert_eq!(
                    p.toggle_thumb_color(p.dot_warn),
                    p.window_bg,
                    "Dark Shredder toggle switch must use dark thumb on bright dot_warn"
                );
            }

            // BLK10-EXT-06: Every non-disabled Fluent button variant/state with an explicit
            // background MUST satisfy WCAG 2.1 AA >= 4.5:1 across both Light and Dark themes.
            for variant in [
                crate::fluent_widgets::FluentBtnVariant::Primary,
                crate::fluent_widgets::FluentBtnVariant::Secondary,
                crate::fluent_widgets::FluentBtnVariant::Subtle,
                crate::fluent_widgets::FluentBtnVariant::ActiveToggle,
                crate::fluent_widgets::FluentBtnVariant::TintedAccent,
                crate::fluent_widgets::FluentBtnVariant::DangerSolid,
                crate::fluent_widgets::FluentBtnVariant::DangerGhost,
                crate::fluent_widgets::FluentBtnVariant::SegmentActive,
                crate::fluent_widgets::FluentBtnVariant::SegmentInactive,
            ] {
                for state in [
                    crate::fluent_widgets::FluentBtnState::Rest,
                    crate::fluent_widgets::FluentBtnState::Hover,
                    crate::fluent_widgets::FluentBtnState::Pressed,
                ] {
                    let colors = crate::fluent_widgets::resolve_btn_colors(&p, variant, state);
                    if let Some(bg) = colors.bg {
                        let ratio = wcag_contrast_ratio(colors.fg, bg);
                        assert!(
                            ratio >= 4.5,
                            "{mode:?} {variant:?}/{state:?} failed WCAG 2.1 AA: {ratio:.2}:1 (< 4.5:1)"
                        );
                    }
                }
            }
        }
    }
}
