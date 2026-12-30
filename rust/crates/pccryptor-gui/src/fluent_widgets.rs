use std::ptr;

use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    DrawTextW, GetTextExtentPoint32W, InvalidateRect, SelectObject, SetBkMode, SetTextColor,
    DT_CENTER, DT_EDITCONTROL, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_WORDBREAK, HDC, HFONT,
    TRANSPARENT,
};
use windows_sys::Win32::UI::Controls::{
    DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED, WM_MOUSELEAVE,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{WM_MOUSEMOVE, WM_NCDESTROY, WM_SETFOCUS};
use zeroize::Zeroizing;

use crate::fluent_dib::{DibCanvas, ScrubbedDib};
use crate::fluent_icons::{draw_icon, FluentIcon};
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::secure_field::{detach_ime_context, is_blocked_ime_msg, WM_INPUTLANGCHANGE};
use crate::theme::{scale_px, Palette, ThemeResources};
use crate::viewer_security::{draw_zeroizing_single_line, TextHAlign};

/// Fluent button visual variant (`DESIGN-SPEC-V2.2-FLUENT` §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FluentBtnVariant {
    Primary,
    Secondary,
    Subtle,
    ActiveToggle,
    TintedAccent,
    DangerSolid,
    DangerGhost,
    SegmentActive,
    SegmentInactive,
}

/// Interactive state for custom-painted Fluent buttons and rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FluentBtnState {
    Rest,
    Hover,
    Pressed,
    Disabled,
}

/// Horizontal text alignment for GDI `DrawTextW`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FluentAlign {
    Left,
    Center,
    Right,
}

/// Resolved colors for a Fluent button in a specific state.
#[derive(Debug, Clone, Copy)]
pub struct FluentBtnColors {
    pub bg: Option<COLORREF>,
    pub fg: COLORREF,
    pub border: Option<COLORREF>,
}

/// Resolves exact WCAG 2.1 AA button colors per §7.1.
#[must_use]
pub const fn resolve_btn_colors(
    palette: &Palette,
    variant: FluentBtnVariant,
    state: FluentBtnState,
) -> FluentBtnColors {
    if matches!(state, FluentBtnState::Disabled) {
        return resolve_disabled_btn_colors(palette, variant);
    }
    match variant {
        FluentBtnVariant::Primary | FluentBtnVariant::Secondary | FluentBtnVariant::Subtle => {
            resolve_standard_btn_colors(palette, variant, state)
        }
        FluentBtnVariant::ActiveToggle
        | FluentBtnVariant::TintedAccent
        | FluentBtnVariant::DangerSolid
        | FluentBtnVariant::DangerGhost
        | FluentBtnVariant::SegmentActive
        | FluentBtnVariant::SegmentInactive => resolve_semantic_btn_colors(palette, variant, state),
    }
}

const fn resolve_disabled_btn_colors(
    palette: &Palette,
    variant: FluentBtnVariant,
) -> FluentBtnColors {
    match variant {
        FluentBtnVariant::Subtle
        | FluentBtnVariant::DangerGhost
        | FluentBtnVariant::SegmentInactive => FluentBtnColors {
            bg: None,
            fg: palette.disabled_text,
            border: None,
        },
        _ => FluentBtnColors {
            bg: Some(palette.disabled_bg),
            fg: palette.disabled_text,
            border: Some(palette.border),
        },
    }
}

const fn resolve_standard_btn_colors(
    palette: &Palette,
    variant: FluentBtnVariant,
    state: FluentBtnState,
) -> FluentBtnColors {
    match variant {
        FluentBtnVariant::Primary => {
            let bg = match state {
                FluentBtnState::Hover => palette.accent_hover,
                FluentBtnState::Pressed => palette.accent_pressed,
                _ => palette.accent,
            };
            FluentBtnColors {
                bg: Some(bg),
                fg: palette.text_on_accent,
                border: None,
            }
        }
        FluentBtnVariant::Secondary => {
            let (bg, border) = match state {
                FluentBtnState::Hover => (palette.secondary_hover, palette.border_strong),
                FluentBtnState::Pressed => (palette.secondary_pressed, palette.border_strong),
                _ => (palette.secondary_bg, palette.border),
            };
            FluentBtnColors {
                bg: Some(bg),
                fg: palette.text_primary,
                border: Some(border),
            }
        }
        _ => {
            let bg = match state {
                FluentBtnState::Hover => Some(palette.hover_bg),
                FluentBtnState::Pressed => Some(palette.pressed_bg),
                _ => None,
            };
            FluentBtnColors {
                bg,
                fg: palette.text_primary,
                border: None,
            }
        }
    }
}

const fn resolve_semantic_btn_colors(
    palette: &Palette,
    variant: FluentBtnVariant,
    state: FluentBtnState,
) -> FluentBtnColors {
    match variant {
        FluentBtnVariant::ActiveToggle | FluentBtnVariant::TintedAccent => {
            let bg = match state {
                FluentBtnState::Hover => palette.selection_bg,
                FluentBtnState::Pressed => palette.pressed_bg,
                _ => palette.accent_bg,
            };
            let border = if matches!(variant, FluentBtnVariant::TintedAccent) {
                Some(palette.accent)
            } else {
                None
            };
            FluentBtnColors {
                bg: Some(bg),
                fg: palette.accent_text,
                border,
            }
        }
        FluentBtnVariant::DangerSolid => {
            let bg = match state {
                FluentBtnState::Hover => palette.danger_hover,
                FluentBtnState::Pressed => palette.danger_pressed,
                _ => palette.danger,
            };
            FluentBtnColors {
                bg: Some(bg),
                fg: palette.text_on_accent,
                border: None,
            }
        }
        FluentBtnVariant::DangerGhost => {
            let bg = match state {
                FluentBtnState::Hover | FluentBtnState::Pressed => Some(palette.danger_bg),
                _ => None,
            };
            FluentBtnColors {
                bg,
                fg: palette.danger_text,
                border: None,
            }
        }
        FluentBtnVariant::SegmentActive => {
            let bg = match state {
                FluentBtnState::Hover => palette.card_elev_bg,
                FluentBtnState::Pressed => palette.subtle_bg,
                _ => palette.card_bg,
            };
            FluentBtnColors {
                bg: Some(bg),
                fg: palette.text_primary,
                border: Some(palette.border),
            }
        }
        _ => {
            let (bg, fg) = match state {
                FluentBtnState::Hover => (Some(palette.hover_bg), palette.text_primary),
                FluentBtnState::Pressed => (Some(palette.pressed_bg), palette.text_primary),
                _ => (None, palette.text_muted),
            };
            FluentBtnColors {
                bg,
                fg,
                border: None,
            }
        }
    }
}

/// Paints the anti-aliased rounded background, hairline, and optional focus ring for a Fluent button.
/// Returns the resolved foreground ink color for text and icons.
pub fn paint_fluent_button_bg(
    canvas: &mut DibCanvas<'_>,
    rect: RECT,
    radius: f32,
    variant: FluentBtnVariant,
    state: FluentBtnState,
    focused: bool,
    palette: &Palette,
) -> COLORREF {
    let colors = resolve_btn_colors(palette, variant, state);
    match (colors.bg, colors.border) {
        (Some(bg), Some(border)) => {
            canvas.fill_bordered_rounded_rect(rect, radius, bg, border, 1.0);
        }
        (Some(bg), None) => {
            canvas.fill_rounded_rect(rect, radius, bg);
        }
        (None, Some(border)) => {
            canvas.stroke_rounded_rect(rect, radius, border, 1.0);
        }
        (None, None) => {}
    }
    if focused && !matches!(state, FluentBtnState::Disabled) {
        canvas.stroke_rounded_rect(rect, radius, palette.border_focus, 2.0);
    }
    colors.fg
}

/// Paints a full-pill badge background (radius = height / 2) with optional 1 px hairline.
pub fn paint_fluent_pill(
    canvas: &mut DibCanvas<'_>,
    rect: RECT,
    fill: COLORREF,
    border: Option<COLORREF>,
) {
    let rad = f32::from(i16::try_from(rect_h(rect)).unwrap_or(20)) * 0.5;
    if let Some(border_col) = border {
        canvas.fill_bordered_rounded_rect(rect, rad, fill, border_col, 1.0);
    } else {
        canvas.fill_rounded_rect(rect, rad, fill);
    }
}

/// Paints a rounded elevated popover/context-menu/modal shell with feathered drop shadow.
pub fn paint_elevated_card_shell(
    canvas: &mut DibCanvas<'_>,
    rect: RECT,
    radius: f32,
    spread_px: f32,
    palette: &Palette,
) {
    canvas.draw_soft_shadow(rect, radius, spread_px, 2.5, palette.shadow_rgba);
    canvas.fill_bordered_rounded_rect(
        rect,
        radius,
        palette.card_elev_bg,
        palette.border_strong,
        1.0,
    );
}

/// Returns an inset rectangle clamped cleanly so `right >= left` and `bottom >= top`.
#[must_use]
pub const fn inset_rect(r: RECT, dx: i32, dy: i32) -> RECT {
    let left = r.left + dx;
    let top = r.top + dy;
    let right = if r.right - dx > left {
        r.right - dx
    } else {
        left
    };
    let bottom = if r.bottom - dy > top {
        r.bottom - dy
    } else {
        top
    };
    RECT {
        left,
        top,
        right,
        bottom,
    }
}

/// Returns `true` when `(x, y)` lies inside `r`.
#[must_use]
pub const fn pt_in_rect(r: RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

/// Encodes UTF-8 `text` into a single pre-sized `Zeroizing<Vec<u16>>` with ZERO heap
/// reallocations (since UTF-16 code unit count is always `<= text.len()` UTF-8 bytes) so no
/// unzeroized secret UTF-16LE fragments can ever be left in the allocator freelist (`KB-06-R3-01`).
fn encode_utf16_zeroizing_no_realloc(text: &str) -> Zeroizing<Vec<u16>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(text.len()));
    for unit in text.encode_utf16() {
        buf.push(unit);
    }
    buf
}

/// Measures the single-line pixel width of UTF-8 `text` on `hdc` using a `Zeroizing` UTF-16 buffer.
///
/// # Safety
/// `hdc` and `font` must be valid live GDI handles during the active paint cycle.
pub unsafe fn measure_zeroizing_text_width(hdc: HDC, font: HFONT, text: &str) -> i32 {
    if text.is_empty() || hdc.is_null() {
        return 0;
    }
    let mut stack_buf = Zeroizing::new([0u16; 256]);
    let mut stack_len = 0usize;
    let mut overflow = false;
    for unit in text.encode_utf16() {
        if let Some(slot) = stack_buf.get_mut(stack_len) {
            *slot = unit;
            stack_len += 1;
        } else {
            overflow = true;
            break;
        }
    }
    let mut sz = SIZE { cx: 0, cy: 0 };
    // SAFETY: Caller guarantees `hdc` and `font` are valid live GDI handles.
    unsafe {
        let old = if font.is_null() {
            ptr::null_mut()
        } else {
            SelectObject(hdc, font.cast())
        };
        if overflow {
            let heap_buf = encode_utf16_zeroizing_no_realloc(text);
            let len = i32::try_from(heap_buf.len()).unwrap_or(0);
            let _ = GetTextExtentPoint32W(hdc, heap_buf.as_ptr(), len, ptr::from_mut(&mut sz));
        } else {
            let len = i32::try_from(stack_len).unwrap_or(0);
            let _ = GetTextExtentPoint32W(hdc, stack_buf.as_ptr(), len, ptr::from_mut(&mut sz));
        }
        if !old.is_null() {
            let _ = SelectObject(hdc, old);
        }
    }
    sz.cx.max(0)
}

/// Renders single-line UTF-8 text onto `hdc` via `ExtTextOutW` from a `Zeroizing<Vec<u16>>` buffer.
///
/// Avoids `USER32!DrawTextW` (`DT_END_ELLIPSIS`) process-heap allocations (`KB-06-R3-01`).
///
/// # Safety
/// `hdc` and `font` must be valid live GDI handles during the active paint cycle.
pub unsafe fn draw_zeroizing_text_single(
    hdc: HDC,
    rect: RECT,
    text: &str,
    font: HFONT,
    color: COLORREF,
    align: FluentAlign,
) {
    if hdc.is_null() || text.is_empty() {
        return;
    }
    if rect.right <= rect.left || rect.bottom <= rect.top {
        return;
    }
    let h_align = match align {
        FluentAlign::Left => TextHAlign::Left,
        FluentAlign::Center => TextHAlign::Center,
        FluentAlign::Right => TextHAlign::Right,
    };
    // SAFETY: Caller guarantees `hdc` and `font` are live GDI handles.
    unsafe {
        let _ = SetBkMode(hdc, i32::try_from(TRANSPARENT).unwrap_or(1));
        draw_zeroizing_single_line(hdc, rect, text, font, color, h_align);
    }
}

/// Renders multi-line word-wrapped UTF-8 text onto `hdc` using a `Zeroizing` UTF-16 buffer.
///
/// # Safety
/// `hdc` and `font` must be valid live GDI handles during the active paint cycle.
pub unsafe fn draw_zeroizing_text_wrapped(
    hdc: HDC,
    mut rect: RECT,
    text: &str,
    font: HFONT,
    color: COLORREF,
    align: FluentAlign,
) {
    if text.is_empty() || rect.right <= rect.left || rect.bottom <= rect.top {
        return;
    }
    let align_flag = match align {
        FluentAlign::Left => DT_LEFT,
        FluentAlign::Center => DT_CENTER,
        FluentAlign::Right => DT_RIGHT,
    };
    let flags = align_flag | DT_WORDBREAK | DT_EDITCONTROL | DT_NOPREFIX;
    let wide = encode_utf16_zeroizing_no_realloc(text);
    let len = i32::try_from(wide.len()).unwrap_or(0);

    // SAFETY: Caller guarantees `hdc` and `font` are live GDI handles.
    unsafe {
        let _ = SetBkMode(hdc, i32::try_from(TRANSPARENT).unwrap_or(1));
        let old = if font.is_null() {
            ptr::null_mut()
        } else {
            SelectObject(hdc, font.cast())
        };
        let _ = SetTextColor(hdc, color);
        let _ = DrawTextW(hdc, wide.as_ptr(), len, ptr::from_mut(&mut rect), flags);
        if !old.is_null() {
            let _ = SelectObject(hdc, old);
        }
    }
}

/// Arms `WM_MOUSELEAVE` tracking on `hwnd` so hover highlights clear cleanly when cursor leaves.
pub(crate) fn arm_mouse_leave_tracking(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    let mut tme = TRACKMOUSEEVENT {
        cbSize: u32::try_from(core::mem::size_of::<TRACKMOUSEEVENT>()).unwrap_or(24),
        dwFlags: TME_LEAVE,
        hwndTrack: hwnd,
        dwHoverTime: 0,
    };
    // SAFETY: Valid `TRACKMOUSEEVENT` struct for live `hwnd`.
    unsafe {
        let _ = TrackMouseEvent(ptr::from_mut(&mut tme));
    }
}

const HOVER_SUBCLASS_ID: usize = 0x5043_4856; // "PCHV"
const BM_GETCHECK_MSG: u32 = 0x00F0;
const BM_SETCHECK_MSG: u32 = 0x00F1;

/// Per-button hover and toggle-check tracking state attached via `SetWindowSubclass` for
/// owner-drawn Win32 `BUTTON`s (Main Window & Companion), cleanly freed on `WM_NCDESTROY`
/// (`0` leaks). Answers `BM_SETCHECK` / `BM_GETCHECK` natively for accessibility & verification
/// (`EXT-20`).
struct HoverSubclassData {
    hovered: bool,
    checked: bool,
}

/// Installs lightweight `WM_MOUSEMOVE` / `WM_MOUSELEAVE` hover tracking and `BM_GETCHECK` /
/// `BM_SETCHECK` state tracking on an owner-drawn `BUTTON`.
pub(crate) fn install_button_hover_tracking(btn_hwnd: HWND) {
    if btn_hwnd.is_null() {
        return;
    }
    let data = Box::new(HoverSubclassData {
        hovered: false,
        checked: false,
    });
    let raw = Box::into_raw(data);
    // SAFETY: Installs `comctl32` window subclass; `raw` is reclaimed once on `WM_NCDESTROY`
    // or immediately if `SetWindowSubclass` fails.
    let ok = unsafe {
        SetWindowSubclass(
            btn_hwnd,
            Some(button_hover_subclass_proc),
            HOVER_SUBCLASS_ID,
            raw as usize,
        ) != 0
    };
    if ok {
        detach_ime_context(btn_hwnd);
    } else {
        // SAFETY: Reclaim box if subclass registration failed.
        unsafe {
            drop(Box::from_raw(raw));
        }
    }
}

/// Queries whether an owner-drawn `BUTTON` currently has the cursor over it.
#[must_use]
pub(crate) fn is_button_hovered(btn_hwnd: HWND) -> bool {
    if btn_hwnd.is_null() {
        return false;
    }
    let mut pt = windows_sys::Win32::Foundation::POINT { x: 0, y: 0 };
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries current cursor position and live button screen rect.
    unsafe {
        if windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos(ptr::from_mut(&mut pt)) == 0 {
            return false;
        }
        if windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(
            btn_hwnd,
            ptr::from_mut(&mut rc),
        ) == 0
        {
            return false;
        }
    }
    pt_in_rect(rc, pt.x, pt.y)
}

/// # Safety
/// Win32 `SUBCLASSPROC` installed strictly by [`install_button_hover_tracking`].
unsafe extern "system" fn button_hover_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _uid_subclass: usize,
    dw_ref_data: usize,
) -> LRESULT {
    if is_blocked_ime_msg(msg) {
        // CRT13-S2-01: Block all 12 `WM_IME_*` messages before `DefSubclassProc` so OS IME/TSF
        // cannot capture stray keystrokes or synthesize `WM_KEYDOWN`/`WM_KEYUP` (`VK_SPACE`)
        // clicks on subclassed owner-drawn `BUTTON` controls.
        return 0;
    }
    if msg == WM_SETFOCUS {
        detach_ime_context(hwnd);
        // SAFETY: Forwards focus along the `comctl32` subclass chain so normal keyboard focus and
        // Space/Enter activation stay intact.
        return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
    }
    if msg == WM_INPUTLANGCHANGE {
        // SAFETY: Forwards language change along the `comctl32` subclass chain, then re-detaches
        // IME so input-language switches cannot re-attach an `HIMC` (`CRT13-S2-01`).
        let res = unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
        detach_ime_context(hwnd);
        return res;
    }
    let data_ptr = dw_ref_data as *mut HoverSubclassData;
    if !data_ptr.is_null() {
        if msg == WM_MOUSEMOVE {
            // SAFETY: `data_ptr` is live on the UI thread until `WM_NCDESTROY`.
            let need_repaint = unsafe {
                let was = (*data_ptr).hovered;
                (*data_ptr).hovered = true;
                !was
            };
            if need_repaint {
                arm_mouse_leave_tracking(hwnd);
                // SAFETY: Triggers redraw for Fluent hover state.
                unsafe {
                    let _ = InvalidateRect(hwnd, ptr::null(), 0);
                }
            }
        } else if msg == WM_MOUSELEAVE {
            // SAFETY: Clears hover flag when cursor leaves button bounds.
            let need_repaint = unsafe {
                let was = (*data_ptr).hovered;
                (*data_ptr).hovered = false;
                was
            };
            if need_repaint {
                // SAFETY: Triggers redraw back to rest state.
                unsafe {
                    let _ = InvalidateRect(hwnd, ptr::null(), 0);
                }
            }
        } else if msg == BM_SETCHECK_MSG {
            // SAFETY: `data_ptr` is live on the UI thread until `WM_NCDESTROY`.
            unsafe {
                (*data_ptr).checked = wparam != 0;
            }
            return 0;
        } else if msg == BM_GETCHECK_MSG {
            // SAFETY: `data_ptr` is live on the UI thread until `WM_NCDESTROY`.
            let is_checked = unsafe { (*data_ptr).checked };
            return LRESULT::from(is_checked);
        } else if msg == WM_NCDESTROY {
            // SAFETY: Detaches subclass and reclaims `Box<HoverSubclassData>` exactly once.
            unsafe {
                let _ =
                    RemoveWindowSubclass(hwnd, Some(button_hover_subclass_proc), HOVER_SUBCLASS_ID);
                drop(Box::from_raw(data_ptr));
            }
        }
    }
    // SAFETY: Forwards message along the `comctl32` subclass chain.
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}

/// Visual configuration for rendering an owner-drawn Fluent Win32 `BUTTON` into a transient
/// scrubbed 32-bpp DIB (zero square corner halos on rounded cards/tracks!).
pub struct OwnerButtonSpec<'a> {
    pub variant: FluentBtnVariant,
    pub label: &'a str,
    pub icon: Option<FluentIcon>,
    pub parent_bg: COLORREF,
    pub radius_logical: i32,
    pub bold_font: bool,
    pub toggle_switch: Option<(bool, bool)>, // (is_on, is_warn) for Fluent toggle-row buttons
}

/// Renders an owner-drawn `BUTTON` (`WM_DRAWITEM`) via a transient anti-aliased `ScrubbedDib`
/// pre-filled with `spec.parent_bg` so rounded corners blend seamlessly with zero halos.
pub(crate) fn draw_fluent_owner_button(
    dis: &DRAWITEMSTRUCT,
    theme: &ThemeResources,
    spec: &OwnerButtonSpec<'_>,
) {
    let w = rect_w(dis.rcItem);
    let h = rect_h(dis.rcItem);
    if w <= 0 || h <= 0 || dis.hDC.is_null() {
        return;
    }

    let disabled = (dis.itemState & ODS_DISABLED) != 0;
    let pressed = (dis.itemState & ODS_SELECTED) != 0;
    let focused = (dis.itemState & ODS_FOCUS) != 0;
    let hovered = !disabled && is_button_hovered(dis.hwndItem);
    let btn_state = if disabled {
        FluentBtnState::Disabled
    } else if pressed {
        FluentBtnState::Pressed
    } else if hovered {
        FluentBtnState::Hover
    } else {
        FluentBtnState::Rest
    };

    // SAFETY: `dis.hDC` is a valid device context during `WM_DRAWITEM`.
    let Some(mut dib) = (unsafe { ScrubbedDib::new(dis.hDC, w, h) }) else {
        return;
    };

    let local = rect_xywh(0, 0, w, h);
    let dpi = theme.dpi;
    let radius = f32::from(i16::try_from(scale_px(spec.radius_logical, dpi)).unwrap_or(7));
    let p = &theme.palette;

    if let Some((is_on, is_warn)) = spec.toggle_switch {
        draw_toggle_button_contents(
            &mut dib,
            local,
            theme,
            spec,
            ToggleRenderArgs {
                state: btn_state,
                focused,
                is_on,
                is_warn,
            },
        );
    } else {
        let fg = {
            let mut canvas = dib.canvas();
            canvas.clear(spec.parent_bg);
            let fg = paint_fluent_button_bg(
                &mut canvas,
                local,
                radius,
                spec.variant,
                btn_state,
                focused,
                p,
            );
            if let Some(ic) = spec.icon {
                let ic_sz = scale_px(15, dpi);
                let ic_x = scale_px(12, dpi);
                let ic_y = (h - ic_sz) / 2;
                draw_icon(&mut canvas, ic, rect_xywh(ic_x, ic_y, ic_sz, ic_sz), fg);
            }
            fg
        };

        let text_rc = if spec.icon.is_some() {
            let left_pad = scale_px(32, dpi);
            let right_pad = scale_px(10, dpi);
            rect_xywh(left_pad, 0, (w - left_pad - right_pad).max(12), h)
        } else {
            inset_rect(local, scale_px(8, dpi), 0)
        };
        let font = if spec.bold_font {
            theme.font_section
        } else {
            theme.font_body
        };
        // SAFETY: `dib.hdc()` and `font` are valid during this draw call.
        unsafe {
            draw_zeroizing_text_single(
                dib.hdc(),
                text_rc,
                spec.label,
                font,
                fg,
                FluentAlign::Center,
            );
        }
    }

    // SAFETY: `dis.hDC` is valid for `WM_DRAWITEM`; `dib` zeroizes pixels immediately on drop.
    unsafe {
        dib.present_to(dis.hDC, dis.rcItem.left, dis.rcItem.top);
    }
}

#[derive(Clone, Copy)]
struct ToggleRenderArgs {
    state: FluentBtnState,
    focused: bool,
    is_on: bool,
    is_warn: bool,
}

fn draw_toggle_button_contents(
    dib: &mut ScrubbedDib,
    local: RECT,
    theme: &ThemeResources,
    spec: &OwnerButtonSpec<'_>,
    args: ToggleRenderArgs,
) {
    let w = rect_w(local);
    let h = rect_h(local);
    let dpi = theme.dpi;
    let p = &theme.palette;
    let sw_w = scale_px(36, dpi);
    let sw_h = scale_px(20, dpi);
    let pad_x = scale_px(8, dpi);
    let sw_rc = rect_xywh(pad_x, (h - sw_h) / 2, sw_w, sw_h);
    let badge_w = scale_px(46, dpi);
    let badge_h = scale_px(20, dpi);
    let badge_rc = rect_xywh(w - pad_x - badge_w, (h - badge_h) / 2, badge_w, badge_h);
    let pill_label = crate::i18n_gui::toggle_pill_label_for_lang(args.is_on, theme.lang);

    let (bg, fg, pill_fill, pill_ink, pill_txt) = if matches!(args.state, FluentBtnState::Disabled)
    {
        (
            spec.parent_bg,
            p.disabled_text,
            p.disabled_bg,
            p.disabled_text,
            pill_label,
        )
    } else if args.is_on {
        let bg = if matches!(args.state, FluentBtnState::Hover | FluentBtnState::Pressed) {
            p.warning_bg
        } else {
            spec.parent_bg
        };
        (
            bg,
            p.warning_text,
            p.warning_border,
            p.warning_text,
            pill_label,
        )
    } else {
        let bg = match args.state {
            FluentBtnState::Hover => p.hover_bg,
            FluentBtnState::Pressed => p.pressed_bg,
            _ => spec.parent_bg,
        };
        (bg, p.text_primary, p.card_bg, p.text_muted, pill_label)
    };

    let rad = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    {
        let mut canvas = dib.canvas();
        canvas.clear(spec.parent_bg);
        if bg != spec.parent_bg {
            canvas.fill_rounded_rect(local, rad, bg);
        }
        if args.focused && !matches!(args.state, FluentBtnState::Disabled) {
            canvas.stroke_rounded_rect(local, rad, p.border_focus, 2.0);
        }
        canvas.draw_toggle_switch(sw_rc, args.is_on, args.is_warn, p);
        paint_fluent_pill(
            &mut canvas,
            badge_rc,
            pill_fill,
            if args.is_on { None } else { Some(p.border) },
        );
    }

    let lbl_left = sw_rc.right + scale_px(10, dpi);
    let lbl_rc = rect_xywh(lbl_left, 0, (badge_rc.left - lbl_left - pad_x).max(16), h);
    let font = if args.is_on {
        theme.font_section
    } else {
        theme.font_small
    };
    // SAFETY: `dib.hdc()` and theme fonts are live during this paint pass.
    unsafe {
        draw_zeroizing_text_single(dib.hdc(), lbl_rc, spec.label, font, fg, FluentAlign::Left);
        draw_zeroizing_text_single(
            dib.hdc(),
            badge_rc,
            pill_txt,
            theme.font_badge,
            pill_ink,
            FluentAlign::Center,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, SendMessageW, BS_OWNERDRAW, WS_POPUP,
    };

    #[test]
    fn comctl32_hover_subclass_links_and_runs_cleanly_at_runtime() {
        let cls: Vec<u16> = "BUTTON\0".encode_utf16().collect();
        let txt: Vec<u16> = "OK\0".encode_utf16().collect();
        // SAFETY: Creates a hidden test-only BUTTON HWND to verify live `comctl32`
        // `SetWindowSubclass` / `DefSubclassProc` / `RemoveWindowSubclass` linking & lifecycle.
        unsafe {
            let hinst = GetModuleHandleW(ptr::null());
            let hwnd = CreateWindowExW(
                0,
                cls.as_ptr(),
                txt.as_ptr(),
                WS_POPUP | u32::try_from(BS_OWNERDRAW).unwrap_or(11),
                0,
                0,
                80,
                30,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW(BUTTON) failed");
            install_button_hover_tracking(hwnd);
            let _ = SendMessageW(hwnd, WM_MOUSEMOVE, 0, 0);
            let _ = SendMessageW(hwnd, WM_MOUSELEAVE, 0, 0);
            let _ = DestroyWindow(hwnd);
        }
    }

    #[test]
    fn ext_final_31_disabled_toggle_pill_label_matches_is_on_state() {
        use crate::i18n_gui::toggle_pill_label_for_lang;
        use pccryptor_core::Lang;
        assert_eq!(toggle_pill_label_for_lang(true, Lang::Ru), "Вкл");
        assert_eq!(toggle_pill_label_for_lang(false, Lang::Ru), "Выкл");
        assert_eq!(toggle_pill_label_for_lang(true, Lang::En), "On");
        assert_eq!(toggle_pill_label_for_lang(false, Lang::En), "Off");
    }

    #[test]
    fn crt13_s2_01_subclassed_button_detaches_ime_blocks_wm_ime_and_preserves_space_activation() {
        use crate::secure_field::{
            pump_queued_window_messages, query_ime_context_raw, ALL_BLOCKED_WM_IME_MSGS,
            WM_IME_KEYDOWN, WM_IME_KEYUP,
        };
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_SPACE;
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_KEYDOWN, WM_KEYUP};

        const BM_GETSTATE_MSG: u32 = 0x00F2;
        const BST_PUSHED_BIT: isize = 0x0004;

        let parent_cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let cls: Vec<u16> = "BUTTON\0".encode_utf16().collect();
        let txt: Vec<u16> = "OK\0".encode_utf16().collect();
        // SAFETY: Creates a hidden test-only parent with a `WS_CHILD | WS_VISIBLE` owner-drawn
        // BUTTON HWND (mirroring real MainWindow/Companion buttons without flashing on screen)
        // to verify `CRT13-S2-01` IME detachment, 12/12 `WM_IME_*` blocking, zero synthetic Space
        // press, and intact normal `WM_KEYDOWN`/`WM_KEYUP` (`VK_SPACE`) activation.
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::{WS_CHILD, WS_VISIBLE};
            let hinst = GetModuleHandleW(ptr::null());
            let parent = CreateWindowExW(
                0,
                parent_cls.as_ptr(),
                ptr::null(),
                WS_POPUP,
                0,
                0,
                120,
                60,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                ptr::null(),
            );
            assert!(!parent.is_null(), "CreateWindowExW(STATIC parent) failed");
            let hwnd = CreateWindowExW(
                0,
                cls.as_ptr(),
                txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | u32::try_from(BS_OWNERDRAW).unwrap_or(11),
                0,
                0,
                80,
                30,
                parent,
                ptr::null_mut(),
                hinst,
                ptr::null(),
            );
            assert!(!hwnd.is_null(), "CreateWindowExW(BUTTON) failed");
            install_button_hover_tracking(hwnd);

            assert_eq!(
                query_ime_context_raw(hwnd),
                0,
                "CRT13-S2-01: subclassed BUTTON must detach IME context on install"
            );
            let _ = SendMessageW(hwnd, WM_SETFOCUS, 0, 0);
            let _ = SendMessageW(hwnd, WM_INPUTLANGCHANGE, 0, 0x0419_0419);
            assert_eq!(
                query_ime_context_raw(hwnd),
                0,
                "CRT13-S2-01: subclassed BUTTON must stay IME-detached after WM_SETFOCUS & WM_INPUTLANGCHANGE"
            );

            for ime_msg in ALL_BLOCKED_WM_IME_MSGS {
                assert_eq!(
                    SendMessageW(hwnd, ime_msg, usize::from(VK_SPACE), 0),
                    0,
                    "CRT13-S2-01: subclassed BUTTON must return 0 for IME message 0x{ime_msg:04X}"
                );
            }

            // Posting WM_IME_KEYDOWN(VK_SPACE) must NOT synthesize WM_KEYDOWN(VK_SPACE) / pushed state.
            let _ = PostMessageW(hwnd, WM_IME_KEYDOWN, usize::from(VK_SPACE), 0x0039_0001);
            pump_queued_window_messages(hwnd);
            assert_eq!(
                SendMessageW(hwnd, BM_GETSTATE_MSG, 0, 0) & BST_PUSHED_BIT,
                0,
                "CRT13-S2-01: WM_IME_KEYDOWN(VK_SPACE) must never depress subclassed BUTTON"
            );
            let _ = PostMessageW(hwnd, WM_IME_KEYUP, usize::from(VK_SPACE), 0xC039_0001);
            pump_queued_window_messages(hwnd);

            // Normal WM_KEYDOWN(VK_SPACE) + WM_KEYUP(VK_SPACE) must keep working 100%.
            let _ = SendMessageW(hwnd, WM_KEYDOWN, usize::from(VK_SPACE), 0x0039_0001);
            assert_ne!(
                SendMessageW(hwnd, BM_GETSTATE_MSG, 0, 0) & BST_PUSHED_BIT,
                0,
                "CRT13-S2-01: normal WM_KEYDOWN(VK_SPACE) must still depress subclassed BUTTON"
            );
            let _ = SendMessageW(hwnd, WM_KEYUP, usize::from(VK_SPACE), 0xC039_0001);
            assert_eq!(
                SendMessageW(hwnd, BM_GETSTATE_MSG, 0, 0) & BST_PUSHED_BIT,
                0,
                "CRT13-S2-01: normal WM_KEYUP(VK_SPACE) must release subclassed BUTTON"
            );

            let _ = DestroyWindow(parent);
        }
    }
}
