//! Hardened custom Win32 Top-8 Language Switcher popover (`BLK-15A`, `DEC-025`, `v2.3.0`).
//!
//! Security & Fluent invariants:
//! - Custom `WS_POPUP` overlay (`PcCryptorLangPopoverWnd`) owned by `MainWindow` (`0` Win32
//!   `TrackPopupMenu` / `COMBOBOX` / `LISTBOX` / `EDIT` controls).
//! - `WDA_EXCLUDEFROMCAPTURE` + DWM anti-peek + zero-trace `WM_PRINT` / `WM_PRINTCLIENT`.
//! - `12/12 WM_IME_*` + `WM_GETOBJECT` blocked (`return 0`) and IMM32 context detached on
//!   `WM_CREATE`, `WM_SETFOCUS`, and `WM_INPUTLANGCHANGE`.
//! - Renders into transient `ScrubbedDib` using `theme.endonym_font(lang)` so `"简体中文"` and
//!   `"日本語"` render with zero tofu boxes regardless of the currently active UI locale.
//! - Zero disk writes and zero registry writes (`0` portable-dir pollution).

use std::cell::{Cell, RefCell};
use std::ptr;
use std::rc::Rc;

use pccryptor_core::{Lang, ALL_LANGS};
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, GetMonitorInfoW, InvalidateRect, MonitorFromRect, UpdateWindow, HDC,
    MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT,
};
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SetFocus, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_RETURN, VK_SPACE, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GetClientRect, GetCursorPos, GetWindowLongPtrW,
    IsWindow, LoadCursorW, PostMessageW, RegisterClassExW, SetWindowLongPtrW, ShowWindow,
    CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, IDC_ARROW, SW_SHOW, WA_INACTIVE,
    WM_ACTIVATE, WM_APP, WM_CREATE, WM_DWMSENDICONICLIVEPREVIEWBITMAP, WM_DWMSENDICONICTHUMBNAIL,
    WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCCREATE, WM_NCDESTROY, WM_PAINT,
    WM_SETFOCUS, WNDCLASSEXW, WS_CLIPSIBLINGS, WS_EX_TOOLWINDOW, WS_POPUP,
};

use crate::fluent_dib::ScrubbedDib;
use crate::fluent_icons::{draw_icon, FluentIcon};
use crate::fluent_widgets::{
    arm_mouse_leave_tracking, draw_zeroizing_text_single, paint_elevated_card_shell, pt_in_rect,
    FluentAlign,
};
use crate::i18n_gui::{encode_lang, lang_popover_header};
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::secure_field::{detach_ime_context, is_blocked_ime_or_uia_msg, WM_INPUTLANGCHANGE};
use crate::state::ThemeMode;
use crate::theme::{scale_px, ThemeResources};
use crate::viewer_security::{
    apply_dwm_anti_peek, enable_viewer_capture_protection, paint_zero_trace_iconic_to_hdc,
    respond_dwm_iconic_thumbnail, respond_dwm_live_preview, scrub_window_surface_black,
};

/// Custom message posted to `MainWindow` when the user chooses a locale (`wparam = encode_lang`).
pub(crate) const WM_APP_LANG_SELECTED: u32 = WM_APP + 77;
/// Custom message posted to `MainWindow` when `LangPopover` closes without changing language.
/// `wparam` bit `0`: closed by `WM_ACTIVATE(WA_INACTIVE)`; bit `1`: cursor was inside anchor rect.
/// `lparam`: non-zero popover generation ID (`KB-15A-04`).
pub(crate) const WM_APP_LANG_CLOSED: u32 = WM_APP + 78;
pub(crate) const LANG_CLOSED_FLAG_DEACTIVATE: usize = 1;
pub(crate) const LANG_CLOSED_FLAG_OVER_ANCHOR: usize = 2;

const WM_PRINT_MSG: u32 = 0x0317;
const WM_PRINTCLIENT_MSG: u32 = 0x0318;

const LANG_POPOVER_CLASS: &[u16] = &[
    b'P' as u16,
    b'c' as u16,
    b'C' as u16,
    b'r' as u16,
    b'y' as u16,
    b'p' as u16,
    b't' as u16,
    b'o' as u16,
    b'r' as u16,
    b'L' as u16,
    b'a' as u16,
    b'n' as u16,
    b'g' as u16,
    b'P' as u16,
    b'o' as u16,
    b'p' as u16,
    b'o' as u16,
    b'v' as u16,
    b'e' as u16,
    b'r' as u16,
    b'W' as u16,
    b'n' as u16,
    b'd' as u16,
    0,
];

struct PopoverState {
    owner: HWND,
    anchor_screen: RECT,
    generation: u32,
    dismissed_by_deactivate: Rc<Cell<bool>>,
    theme: ThemeResources,
    active_lang: Lang,
    selected_idx: usize,
    hovered_idx: Option<usize>,
    notified_close: bool,
}

struct PopoverCreateInit {
    state: Option<Rc<RefCell<PopoverState>>>,
}

#[derive(Clone, Copy)]
struct PopoverMetrics {
    pad: i32,
    header_h: i32,
    row_h: i32,
    width: i32,
    height: i32,
}

impl PopoverMetrics {
    fn compute(dpi: u32) -> Self {
        let pad = scale_px(8, dpi);
        let header_h = scale_px(24, dpi);
        let row_h = scale_px(32, dpi);
        let width = scale_px(252, dpi);
        let rows = i32::try_from(ALL_LANGS.len()).unwrap_or(8);
        let height = pad * 2 + header_h + scale_px(4, dpi) + row_h * rows;
        Self {
            pad,
            header_h,
            row_h,
            width,
            height,
        }
    }

    fn row_rect(self, idx: usize) -> RECT {
        let idx_i32 = i32::try_from(idx).unwrap_or(0);
        let top =
            self.pad + self.header_h + scale_px(4, 96).max(self.pad / 2) + idx_i32 * self.row_h;
        rect_xywh(self.pad, top, self.width - self.pad * 2, self.row_h)
    }

    fn hit_test_row(self, x: i32, y: i32) -> Option<usize> {
        (0..ALL_LANGS.len()).find(|&idx| pt_in_rect(self.row_rect(idx), x, y))
    }
}

/// Parameters for opening a hardened Top-8 Language Switcher popup (`LangPopover::open`).
#[derive(Clone, Copy)]
pub(crate) struct LangPopoverOpenParams {
    pub(crate) hinstance: HINSTANCE,
    pub(crate) owner: HWND,
    pub(crate) anchor_screen: RECT,
    pub(crate) mode: ThemeMode,
    pub(crate) dpi: u32,
    pub(crate) current_lang: Lang,
    pub(crate) show_window: bool,
    pub(crate) generation: u32,
}

/// Owned handle to a live Top-8 Language Switcher popup (`PcCryptorLangPopoverWnd`).
pub struct LangPopover {
    hwnd: HWND,
    generation: u32,
    dismissed_by_deactivate: Rc<Cell<bool>>,
}

impl LangPopover {
    /// Registers the custom `PcCryptorLangPopoverWnd` Win32 class idempotently.
    pub(crate) fn register_class(hinstance: HINSTANCE) {
        // SAFETY: Registers a static class name with `lang_popover_wnd_proc`; duplicate calls
        // harmlessly fail with `ERROR_CLASS_ALREADY_EXISTS`.
        unsafe {
            let wc = WNDCLASSEXW {
                cbSize: u32::try_from(core::mem::size_of::<WNDCLASSEXW>()).unwrap_or(80),
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(lang_popover_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: ptr::null_mut(),
                hCursor: LoadCursorW(ptr::null_mut(), IDC_ARROW),
                hbrBackground: ptr::null_mut(),
                lpszMenuName: ptr::null(),
                lpszClassName: LANG_POPOVER_CLASS.as_ptr(),
                hIconSm: ptr::null_mut(),
            };
            let _ = RegisterClassExW(ptr::from_ref(&wc));
        }
    }

    /// Creates and displays a hardened Language Switcher popover anchored below `anchor_screen`.
    #[must_use]
    pub(crate) fn open(params: LangPopoverOpenParams) -> Option<Self> {
        let LangPopoverOpenParams {
            hinstance,
            owner,
            anchor_screen,
            mode,
            dpi,
            current_lang,
            show_window,
            generation,
        } = params;
        Self::register_class(hinstance);
        let safe_dpi = dpi.max(96);
        let metrics = PopoverMetrics::compute(safe_dpi);
        let (x, y) = clamp_popover_origin(anchor_screen, metrics.width, metrics.height, safe_dpi);

        let initial_idx = ALL_LANGS
            .iter()
            .position(|&l| l == current_lang)
            .unwrap_or(0);
        let dismissed_by_deactivate = Rc::new(Cell::new(false));
        let state = Rc::new(RefCell::new(PopoverState {
            owner,
            anchor_screen,
            generation,
            dismissed_by_deactivate: Rc::clone(&dismissed_by_deactivate),
            theme: ThemeResources::new_for_lang(mode, safe_dpi, current_lang),
            active_lang: current_lang,
            selected_idx: initial_idx,
            hovered_idx: None,
            notified_close: false,
        }));
        let mut init = PopoverCreateInit { state: Some(state) };

        // SAFETY: `init` lives on stack across synchronous `CreateWindowExW`; ownership moves into
        // `GWLP_USERDATA` in `WM_NCCREATE` and is reclaimed once in `WM_NCDESTROY`.
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                LANG_POPOVER_CLASS.as_ptr(),
                ptr::null(),
                WS_POPUP | WS_CLIPSIBLINGS,
                x,
                y,
                metrics.width,
                metrics.height,
                owner,
                ptr::null_mut(),
                hinstance,
                ptr::from_mut(&mut init).cast(),
            )
        };
        if hwnd.is_null() {
            return None;
        }

        detach_ime_context(hwnd);
        let _ = enable_viewer_capture_protection(hwnd);
        let _ = apply_dwm_anti_peek(hwnd);
        if show_window {
            // SAFETY: Shows and focuses the newly created popup on the UI thread.
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = SetFocus(hwnd);
                let _ = UpdateWindow(hwnd);
            }
        }
        Some(Self {
            hwnd,
            generation,
            dismissed_by_deactivate,
        })
    }

    /// Returns the live Win32 HWND of the popover.
    #[must_use]
    pub const fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Returns the unique generation ID assigned when this popover was opened (`KB-15A-04`).
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Returns `true` if this popover closed due to `WM_ACTIVATE(WA_INACTIVE)` (`KB-15A-04`).
    #[must_use]
    pub fn was_dismissed_by_deactivate(&self) -> bool {
        self.dismissed_by_deactivate.get()
    }

    /// Returns `true` while the popup HWND is still alive.
    #[must_use]
    pub fn is_open(&self) -> bool {
        // SAFETY: Queries window validity for owned HWND.
        !self.hwnd.is_null() && unsafe { IsWindow(self.hwnd) != 0 }
    }

    /// Closes the popover cleanly and scrubs its surface.
    pub fn close(&self) {
        if self.is_open() {
            scrub_window_surface_black(self.hwnd);
            // SAFETY: Destroys owned popup HWND on the UI thread.
            unsafe {
                let _ = DestroyWindow(self.hwnd);
            }
        }
    }

    /// Renders the popover client area directly into `hdc` for in-process visual inspection.
    ///
    /// # Safety
    /// `hdc` must be a valid writable Win32 GDI device context matching the popover bounds.
    pub unsafe fn render_client_to_hdc(&self, hdc: HDC) {
        if let Some(state) = clone_state(self.hwnd) {
            paint_popover_to_hdc(&state, self.hwnd, hdc);
        }
    }
}

impl Drop for LangPopover {
    fn drop(&mut self) {
        self.close();
    }
}

fn clamp_popover_origin(anchor: RECT, pop_w: i32, pop_h: i32, dpi: u32) -> (i32, i32) {
    let gap = scale_px(4, dpi);
    let mut x = anchor.right - pop_w;
    let mut y = anchor.bottom + gap;

    let mut mi = MONITORINFO {
        cbSize: u32::try_from(core::mem::size_of::<MONITORINFO>()).unwrap_or(40),
        rcMonitor: RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        },
        rcWork: RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        },
        dwFlags: 0,
    };
    // SAFETY: Queries monitor work area containing `anchor` so popup never clips off-screen.
    let has_mon = unsafe {
        let hmon = MonitorFromRect(ptr::from_ref(&anchor), MONITOR_DEFAULTTONEAREST);
        !hmon.is_null() && GetMonitorInfoW(hmon, ptr::from_mut(&mut mi)) != 0
    };
    if has_mon {
        let work = mi.rcWork;
        let margin = scale_px(6, dpi);
        if x + pop_w > work.right - margin {
            x = work.right - margin - pop_w;
        }
        if x < work.left + margin {
            x = work.left + margin;
        }
        if y + pop_h > work.bottom - margin {
            let above = anchor.top - gap - pop_h;
            y = if above >= work.top + margin {
                above
            } else {
                (work.bottom - margin - pop_h).max(work.top + margin)
            };
        }
    }
    (x, y)
}

fn clone_state(hwnd: HWND) -> Option<Rc<RefCell<PopoverState>>> {
    if hwnd.is_null() {
        return None;
    }
    // SAFETY: `GWLP_USERDATA` holds a valid `Rc<RefCell<PopoverState>>` between `WM_NCCREATE`
    // and `WM_NCDESTROY`.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return None;
    }
    let ptr_rc = raw as *const RefCell<PopoverState>;
    // SAFETY: Increment refcount without taking ownership so `WM_NCDESTROY` reclaims the original.
    unsafe {
        Rc::increment_strong_count(ptr_rc);
        Some(Rc::from_raw(ptr_rc))
    }
}

fn paint_popover_backdrop(dib: &mut ScrubbedDib, st: &PopoverState, cw: i32, ch: i32) {
    let dpi = st.theme.dpi;
    let p = &st.theme.palette;
    let metrics = PopoverMetrics::compute(dpi);
    let r10 = f32::from(i16::try_from(scale_px(10, dpi)).unwrap_or(10));
    let r6 = f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6));

    let mut canvas = dib.canvas();
    canvas.clear(p.window_bg);
    let shell = rect_xywh(0, 0, cw, ch);
    paint_elevated_card_shell(&mut canvas, shell, r10, 0.0, p);

    for (idx, &lang) in ALL_LANGS.iter().enumerate() {
        let row = metrics.row_rect(idx);
        let is_active = lang == st.active_lang;
        let is_selected = idx == st.selected_idx;
        let is_hovered = st.hovered_idx == Some(idx);

        if is_selected {
            canvas.fill_rounded_rect(row, r6, p.selection_bg);
            let bar_w = scale_px(3, dpi).max(2);
            let bar_inset = scale_px(6, dpi);
            let bar_rc = rect_xywh(
                row.left + scale_px(2, dpi),
                row.top + bar_inset,
                bar_w,
                (rect_h(row) - bar_inset * 2).max(4),
            );
            canvas.fill_rounded_rect(bar_rc, 1.5, p.selection_bar);
        } else if is_hovered {
            canvas.fill_rounded_rect(row, r6, p.hover_bg);
        }

        if is_active {
            let ck_sz = scale_px(14, dpi);
            let ck_rc = rect_xywh(
                row.left + scale_px(10, dpi),
                row.top + (rect_h(row) - ck_sz) / 2,
                ck_sz,
                ck_sz,
            );
            draw_icon(&mut canvas, FluentIcon::CheckMark, ck_rc, p.accent_text);
        }
    }
}

fn paint_popover_to_hdc(state: &Rc<RefCell<PopoverState>>, hwnd: HWND, target_hdc: HDC) {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client bounds of live popup HWND.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut rc));
    }
    let cw = rect_w(rc);
    let ch = rect_h(rc);
    if cw <= 0 || ch <= 0 || target_hdc.is_null() {
        return;
    }
    // SAFETY: Creates transient scrubbed DIB zeroized on drop.
    let Some(mut dib) = (unsafe { ScrubbedDib::new(target_hdc, cw, ch) }) else {
        return;
    };

    let st = state.borrow();
    let dpi = st.theme.dpi;
    let p = &st.theme.palette;
    let metrics = PopoverMetrics::compute(dpi);
    paint_popover_backdrop(&mut dib, &st, cw, ch);

    let hdr_rc = rect_xywh(
        metrics.pad + scale_px(8, dpi),
        metrics.pad,
        metrics.width - metrics.pad * 2 - scale_px(16, dpi),
        metrics.header_h,
    );
    // SAFETY: `dib.hdc()` and all `st.theme` fonts (including CJK `endonym_font`) are valid.
    unsafe {
        draw_zeroizing_text_single(
            dib.hdc(),
            hdr_rc,
            lang_popover_header(st.active_lang),
            st.theme.font_badge,
            p.text_muted,
            FluentAlign::Left,
        );

        let tag_w = scale_px(48, dpi);
        let text_left_off = scale_px(30, dpi);
        let right_pad = scale_px(10, dpi);
        for (idx, &lang) in ALL_LANGS.iter().enumerate() {
            let row = metrics.row_rect(idx);
            let is_active = lang == st.active_lang;
            let name_rc = RECT {
                left: row.left + text_left_off,
                top: row.top,
                right: (row.right - tag_w - right_pad).max(row.left + text_left_off + 20),
                bottom: row.bottom,
            };
            let tag_rc = RECT {
                left: row.right - tag_w - right_pad,
                top: row.top,
                right: row.right - right_pad,
                bottom: row.bottom,
            };
            let ink = if is_active {
                p.accent_text
            } else {
                p.text_primary
            };
            draw_zeroizing_text_single(
                dib.hdc(),
                name_rc,
                lang.endonym(),
                st.theme.endonym_font(lang),
                ink,
                FluentAlign::Left,
            );
            draw_zeroizing_text_single(
                dib.hdc(),
                tag_rc,
                lang.bcp47(),
                st.theme.font_badge,
                p.text_muted,
                FluentAlign::Right,
            );
        }
        dib.present_to(target_hdc, 0, 0);
    }
}

fn commit_selection(state: &Rc<RefCell<PopoverState>>, hwnd: HWND, idx: usize) {
    let Some(&chosen) = ALL_LANGS.get(idx) else {
        return;
    };
    let owner = {
        let mut st = state.borrow_mut();
        st.notified_close = true;
        st.owner
    };
    if !owner.is_null() {
        // SAFETY: Posts selected locale code to live owner `MainWindow` on UI thread.
        unsafe {
            if IsWindow(owner) != 0 {
                let _ = PostMessageW(
                    owner,
                    WM_APP_LANG_SELECTED,
                    usize::from(encode_lang(chosen)),
                    0,
                );
            }
        }
    }
    scrub_window_surface_black(hwnd);
    // SAFETY: Destroys popup after posting selection message.
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
}

fn dismiss_popover(state: &Rc<RefCell<PopoverState>>, hwnd: HWND) {
    dismiss_popover_with_reason(state, hwnd, false, false);
}

fn dismiss_popover_with_reason(
    state: &Rc<RefCell<PopoverState>>,
    hwnd: HWND,
    from_deactivate: bool,
    over_anchor: bool,
) {
    let (owner, generation) = {
        let mut st = state.borrow_mut();
        if from_deactivate {
            st.dismissed_by_deactivate.set(true);
        }
        if st.notified_close {
            (ptr::null_mut(), st.generation)
        } else {
            st.notified_close = true;
            (st.owner, st.generation)
        }
    };
    if !owner.is_null() {
        let mut flags = 0usize;
        if from_deactivate {
            flags |= LANG_CLOSED_FLAG_DEACTIVATE;
            if over_anchor {
                flags |= LANG_CLOSED_FLAG_OVER_ANCHOR;
            }
        }
        // SAFETY: Notifies live owner `MainWindow` that the popover closed.
        unsafe {
            if IsWindow(owner) != 0 {
                let _ = PostMessageW(
                    owner,
                    WM_APP_LANG_CLOSED,
                    flags,
                    isize::try_from(generation).unwrap_or(0),
                );
            }
        }
    }
    scrub_window_surface_black(hwnd);
    // SAFETY: Destroys popup on UI thread.
    unsafe {
        if IsWindow(hwnd) != 0 {
            let _ = DestroyWindow(hwnd);
        }
    }
}

fn is_cursor_inside_rect(rc: RECT) -> bool {
    let mut pt = POINT { x: 0, y: 0 };
    // SAFETY: Queries current desktop pointer coordinates into stack `POINT`.
    let ok = unsafe { GetCursorPos(ptr::from_mut(&mut pt)) != 0 };
    ok && pt_in_rect(rc, pt.x, pt.y)
}

fn decode_cursor_point(lparam: LPARAM) -> POINT {
    let low_u16 = u16::try_from(lparam & 0xFFFF).unwrap_or(0);
    let high_u16 = u16::try_from((lparam >> 16) & 0xFFFF).unwrap_or(0);
    let x = i32::from(i16::from_ne_bytes(low_u16.to_ne_bytes()));
    let y = i32::from(i16::from_ne_bytes(high_u16.to_ne_bytes()));
    POINT { x, y }
}

fn handle_popover_nccreate(hwnd: HWND, lparam: LPARAM) {
    let cs = lparam as *const CREATESTRUCTW;
    if cs.is_null() {
        return;
    }
    // SAFETY: `lpCreateParams` points to stack `PopoverCreateInit` in `LangPopover::open`.
    let init_ptr = unsafe { (*cs).lpCreateParams.cast::<PopoverCreateInit>() };
    if init_ptr.is_null() {
        return;
    }
    // SAFETY: `PopoverCreateInit` lives on the stack of `LangPopover::open` for the duration of
    // synchronous `CreateWindowExW` and is taken at most once here.
    let taken = unsafe { (*init_ptr).state.take() };
    if let Some(rc) = taken {
        let raw = Rc::into_raw(rc) as isize;
        // SAFETY: Stores owned `Rc` pointer in `GWLP_USERDATA`; reclaimed once on `WM_NCDESTROY`.
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw);
        }
    }
}

fn handle_popover_paint(hwnd: HWND) {
    // SAFETY: `PAINTSTRUCT` is a plain Win32 C struct initialized by `BeginPaint`.
    let mut ps: PAINTSTRUCT = unsafe { core::mem::zeroed() };
    // SAFETY: Paired `BeginPaint` / `EndPaint` on owning UI thread.
    let hdc = unsafe { BeginPaint(hwnd, ptr::from_mut(&mut ps)) };
    if let Some(state) = clone_state(hwnd) {
        paint_popover_to_hdc(&state, hwnd, hdc);
    }
    // SAFETY: Completes the `BeginPaint` cycle on the owning UI thread.
    unsafe {
        let _ = EndPaint(hwnd, ptr::from_ref(&ps));
    }
}

fn handle_popover_mouse_move(hwnd: HWND, lparam: LPARAM) {
    let Some(state) = clone_state(hwnd) else {
        return;
    };
    let pt = decode_cursor_point(lparam);
    let changed = {
        let mut st = state.borrow_mut();
        let hit = PopoverMetrics::compute(st.theme.dpi).hit_test_row(pt.x, pt.y);
        let prev_h = st.hovered_idx;
        let prev_s = st.selected_idx;
        st.hovered_idx = hit;
        if let Some(idx) = hit {
            st.selected_idx = idx;
        }
        prev_h != st.hovered_idx || prev_s != st.selected_idx
    };
    arm_mouse_leave_tracking(hwnd);
    if changed {
        // SAFETY: Redraws updated hover/selection highlight.
        unsafe {
            let _ = InvalidateRect(hwnd, ptr::null(), 0);
        }
    }
}

fn handle_popover_ncdestroy(hwnd: HWND) {
    // SAFETY: Reclaims the single `Rc<RefCell<PopoverState>>` placed in `GWLP_USERDATA`.
    unsafe {
        let raw = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        if raw != 0 {
            let rc = Rc::from_raw(raw as *const RefCell<PopoverState>);
            let (owner, generation) = {
                let mut st = rc.borrow_mut();
                if st.notified_close {
                    (ptr::null_mut(), st.generation)
                } else {
                    st.notified_close = true;
                    (st.owner, st.generation)
                }
            };
            if !owner.is_null() && IsWindow(owner) != 0 {
                let _ = PostMessageW(
                    owner,
                    WM_APP_LANG_CLOSED,
                    0,
                    isize::try_from(generation).unwrap_or(0),
                );
            }
            drop(rc);
        }
    }
}

/// # Safety
/// Win32 window procedure for `PcCryptorLangPopoverWnd`.
unsafe extern "system" fn lang_popover_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if is_blocked_ime_or_uia_msg(msg) {
        return 0;
    }

    match msg {
        WM_NCCREATE => {
            handle_popover_nccreate(hwnd, lparam);
            // SAFETY: Standard Win32 `WM_NCCREATE` continuation.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CREATE | WM_SETFOCUS => {
            detach_ime_context(hwnd);
            0
        }
        WM_INPUTLANGCHANGE => {
            // SAFETY: Forwards message then immediately re-detaches IME.
            let res = unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            detach_ime_context(hwnd);
            res
        }
        WM_ERASEBKGND => 1,
        WM_PRINT_MSG | WM_PRINTCLIENT_MSG => {
            let mode = clone_state(hwnd).map_or(ThemeMode::Light, |st| st.borrow().theme.mode);
            paint_zero_trace_iconic_to_hdc(hwnd, wparam as HDC, mode);
            1
        }
        WM_DWMSENDICONICTHUMBNAIL => {
            let mode = clone_state(hwnd).map_or(ThemeMode::Light, |st| st.borrow().theme.mode);
            let max_w = u32::try_from((lparam >> 16) & 0xFFFF).unwrap_or(200);
            let max_h = u32::try_from(lparam & 0xFFFF).unwrap_or(120);
            respond_dwm_iconic_thumbnail(hwnd, max_w, max_h, mode);
            0
        }
        WM_DWMSENDICONICLIVEPREVIEWBITMAP => {
            let mode = clone_state(hwnd).map_or(ThemeMode::Light, |st| st.borrow().theme.mode);
            respond_dwm_live_preview(hwnd, mode);
            0
        }
        WM_PAINT => {
            handle_popover_paint(hwnd);
            0
        }
        WM_MOUSEMOVE => {
            handle_popover_mouse_move(hwnd, lparam);
            0
        }
        WM_MOUSELEAVE => {
            if let Some(state) = clone_state(hwnd) {
                if state.borrow_mut().hovered_idx.take().is_some() {
                    // SAFETY: Redraws without hover highlight.
                    unsafe {
                        let _ = InvalidateRect(hwnd, ptr::null(), 0);
                    }
                }
            }
            0
        }
        WM_LBUTTONUP => {
            if let Some(state) = clone_state(hwnd) {
                let pt = decode_cursor_point(lparam);
                let dpi = state.borrow().theme.dpi;
                if let Some(idx) = PopoverMetrics::compute(dpi).hit_test_row(pt.x, pt.y) {
                    commit_selection(&state, hwnd, idx);
                } else {
                    dismiss_popover(&state, hwnd);
                }
            }
            0
        }
        WM_KEYDOWN => {
            handle_popover_keydown(hwnd, wparam);
            0
        }
        WM_ACTIVATE => {
            let state_code = u32::try_from(wparam & 0xFFFF).unwrap_or(0);
            if state_code == WA_INACTIVE {
                if let Some(state) = clone_state(hwnd) {
                    let over_anchor = is_cursor_inside_rect(state.borrow().anchor_screen);
                    dismiss_popover_with_reason(&state, hwnd, true, over_anchor);
                }
            }
            0
        }
        WM_NCDESTROY => {
            handle_popover_ncdestroy(hwnd);
            0
        }
        // SAFETY: Standard Win32 default message processing.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn handle_popover_keydown(hwnd: HWND, wparam: WPARAM) {
    let Some(state) = clone_state(hwnd) else {
        return;
    };
    let vk = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
    let last_idx = ALL_LANGS.len().saturating_sub(1);
    match vk {
        VK_ESCAPE => dismiss_popover(&state, hwnd),
        VK_RETURN | VK_SPACE => {
            let idx = state.borrow().selected_idx;
            commit_selection(&state, hwnd, idx);
        }
        VK_UP => {
            {
                let mut st = state.borrow_mut();
                st.selected_idx = if st.selected_idx == 0 {
                    last_idx
                } else {
                    st.selected_idx.saturating_sub(1)
                };
            }
            // SAFETY: Repaints new keyboard focus row.
            unsafe {
                let _ = InvalidateRect(hwnd, ptr::null(), 0);
            }
        }
        VK_DOWN => {
            {
                let mut st = state.borrow_mut();
                st.selected_idx = if st.selected_idx >= last_idx {
                    0
                } else {
                    st.selected_idx.saturating_add(1)
                };
            }
            // SAFETY: Repaints new keyboard focus row.
            unsafe {
                let _ = InvalidateRect(hwnd, ptr::null(), 0);
            }
        }
        VK_HOME => {
            state.borrow_mut().selected_idx = 0;
            // SAFETY: Repaints first row selection.
            unsafe {
                let _ = InvalidateRect(hwnd, ptr::null(), 0);
            }
        }
        VK_END => {
            state.borrow_mut().selected_idx = last_idx;
            // SAFETY: Repaints last row selection.
            unsafe {
                let _ = InvalidateRect(hwnd, ptr::null(), 0);
            }
        }
        _ => {}
    }
}
