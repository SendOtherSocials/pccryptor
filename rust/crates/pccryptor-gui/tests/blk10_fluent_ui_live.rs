//! `BLK-10` Live Fluent UI Multi-DPI Zero-Clipping (`D-QA-02`), Embedded Icon & Zero-Trace DWM
//! Thumbnail (`D-QA-07`), and Live Visual Evidence PNG Capture Suite (`evidence/blk-10/`).

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::ptr;
use std::rc::Rc;

use image::{Rgba, RgbaImage};
use pccryptor_core::{
    build_zip_in_memory, encrypt_age_file_atomic, encrypt_bytes_to_tfs1_atomic,
    encrypt_bytes_to_tfs2_atomic, AgeEncryptTarget, LockedBytes, OperationMode,
    SHRED_STORAGE_NOTICE_SHORT_RU,
};
use pccryptor_gui::app_icon::{
    brand_icon_rgba, PCCRYPTOR_ICO_BYTES, PCCRYPTOR_ICO_EXPECTED_SHA256,
};
use pccryptor_gui::companion::{
    companion_cmd, compute_companion_layout, CompanionWindow, COMP_MIN_H, COMP_MIN_W,
};
use pccryptor_gui::explorer_ops::{
    compute_delete_confirm_layout, compute_text_input_layout, DeleteTarget,
};
use pccryptor_gui::explorer_window::{
    compute_password_prompt_layout, explorer_cmd, SecureExplorerConfig, SecureExplorerWindow,
};
use pccryptor_gui::fluent_dib::ScrubbedDib;
use pccryptor_gui::fluent_explorer::{
    compute_context_menu, compute_create_popover, compute_fluent_explorer_rects,
    compute_more_popover, compute_overlay_cta_rect, compute_security_popover, ExplorerLayoutInput,
    FLUENT_EXPLORER_DEF_H, FLUENT_EXPLORER_DEF_W, FLUENT_EXPLORER_MIN_H, FLUENT_EXPLORER_MIN_W,
};
use pccryptor_gui::fluent_viewer::{
    compute_fluent_viewer_rects, compute_viewer_curtain_cta, compute_viewer_privacy_popover,
    ViewerCtxBtn, ViewerLayoutInput, FLUENT_VIEWER_DEF_H, FLUENT_VIEWER_DEF_W, FLUENT_VIEWER_MIN_H,
    FLUENT_VIEWER_MIN_W,
};
use pccryptor_gui::fluent_widgets::inset_rect;
use pccryptor_gui::layout::{
    rect_h, rect_w, rect_xywh, LayoutRects, DEFAULT_WINDOW_H, DEFAULT_WINDOW_W, MIN_WINDOW_H,
    MIN_WINDOW_W,
};
use pccryptor_gui::password_gen_overlay::{
    compute_password_gen_layout, PASSWORD_GEN_WRAP_THRESHOLD,
};
use pccryptor_gui::state::{BannerTone, ThemeMode};
use pccryptor_gui::theme::{scale_px, ThemeResources};
use pccryptor_gui::viewer_security::paint_zero_trace_iconic_surface;
use pccryptor_gui::viewer_window::{viewer_cmd, SecureViewerConfig, SecureViewerWindow};
use pccryptor_gui::window::{control_id, AppWindow, WindowConfig};
use tempfile::tempdir;
use windows_sys::Win32::Foundation::{GlobalFree, BOOL, HWND, LPARAM, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DrawTextW, GetDC, GetTextExtentPoint32W, GetTextMetricsW,
    MapWindowPoints, ReleaseDC, SelectObject, SetBkMode, SetViewportOrgEx, DT_CALCRECT, DT_LEFT,
    DT_NOPREFIX, DT_PATH_ELLIPSIS, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, HFONT, TEXTMETRICW,
    TRANSPARENT,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODA_DRAWENTIRE, ODS_DISABLED, ODT_BUTTON};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    IsWindowEnabled, SetActiveWindow, VK_BACK, VK_DOWN, VK_ESCAPE, VK_F2, VK_F4, VK_LEFT,
    VK_RETURN, VK_RIGHT, VK_SPACE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GetClassLongPtrW, GetClassNameW, GetClientRect, GetDlgCtrlID, GetDlgItem,
    GetParent, GetSystemMetrics, GetWindowLongPtrW, GetWindowRect, GetWindowTextW, IsWindow,
    SendMessageW, SetWindowPos, SetWindowTextW, ShowWindow, GCLP_HICON, GCLP_HICONSM, GWL_STYLE,
    ICON_BIG, ICON_SMALL, SB_LINEDOWN, SB_TOP, SM_CXMAXTRACK, SM_CYMAXTRACK, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SW_SHOWNOACTIVATE, WA_CLICKACTIVE, WA_INACTIVE,
    WM_ACTIVATE, WM_CHAR, WM_COMMAND, WM_CTLCOLOREDIT, WM_DPICHANGED, WM_DRAWITEM, WM_ENDSESSION,
    WM_GETFONT, WM_GETICON, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_PASTE, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SYSKEYDOWN,
    WM_VSCROLL, WM_WTSSESSION_CHANGE, WS_VISIBLE,
};

#[link(name = "user32")]
extern "system" {
    fn GetGuiResources(hprocess: *mut core::ffi::c_void, uiflags: u32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
}

const GR_GDIOBJECTS: u32 = 0;
const GR_USEROBJECTS: u32 = 1;
const WTS_SESSION_LOGOFF_EVENT: WPARAM = 0x6;

const DPIS: [u32; 5] = [96, 120, 144, 168, 192];
const WM_PRINT_MSG: u32 = 0x0317;
const WM_PRINTCLIENT_MSG: u32 = 0x0318;
const PRF_CLIENT_FLAG: LPARAM = 0x0000_0004;

trait CapturableWindow {
    fn win_hwnd(&self) -> HWND;
    /// # Safety
    /// `hdc` must be a valid writable Win32 GDI device context matching the window client bounds.
    unsafe fn render_client(&self, hdc: windows_sys::Win32::Graphics::Gdi::HDC);
}

impl CapturableWindow for AppWindow {
    fn win_hwnd(&self) -> HWND {
        self.hwnd()
    }
    unsafe fn render_client(&self, hdc: windows_sys::Win32::Graphics::Gdi::HDC) {
        // SAFETY: Caller guarantees live writable `hdc`.
        unsafe { self.render_client_to_hdc(hdc) }
    }
}

impl CapturableWindow for CompanionWindow {
    fn win_hwnd(&self) -> HWND {
        self.hwnd()
    }
    unsafe fn render_client(&self, hdc: windows_sys::Win32::Graphics::Gdi::HDC) {
        // SAFETY: Caller guarantees live writable `hdc`.
        unsafe { self.render_client_to_hdc(hdc) }
    }
}

impl CapturableWindow for SecureExplorerWindow {
    fn win_hwnd(&self) -> HWND {
        self.hwnd()
    }
    unsafe fn render_client(&self, hdc: windows_sys::Win32::Graphics::Gdi::HDC) {
        // SAFETY: Caller guarantees live writable `hdc`.
        unsafe { self.render_client_to_hdc(hdc) }
    }
}

impl CapturableWindow for SecureViewerWindow {
    fn win_hwnd(&self) -> HWND {
        self.hwnd()
    }
    unsafe fn render_client(&self, hdc: windows_sys::Win32::Graphics::Gdi::HDC) {
        // SAFETY: Caller guarantees live writable `hdc`.
        unsafe { self.render_client_to_hdc(hdc) }
    }
}

fn measure_gdi_text(font: HFONT, text: &str) -> (i32, i32) {
    let wide: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: Standard Win32 memory DC text measurement with live `font`.
    unsafe {
        let hdc = CreateCompatibleDC(ptr::null_mut());
        assert!(!hdc.is_null(), "CreateCompatibleDC failed");
        let old = SelectObject(hdc, font.cast());
        let mut sz = SIZE { cx: 0, cy: 0 };
        let len = i32::try_from(wide.len()).expect("len fits i32");
        assert_ne!(
            GetTextExtentPoint32W(hdc, wide.as_ptr(), len, ptr::from_mut(&mut sz)),
            0,
            "GetTextExtentPoint32W failed"
        );
        let mut tm: TEXTMETRICW = core::mem::zeroed();
        assert_ne!(GetTextMetricsW(hdc, ptr::from_mut(&mut tm)), 0);
        let _ = SelectObject(hdc, old);
        let _ = DeleteDC(hdc);
        (sz.cx, sz.cy.max(tm.tmHeight))
    }
}

fn measure_wrapped_gdi_height(font: HFONT, text: &str, max_width: i32) -> i32 {
    let wide: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: Standard Win32 `DrawTextW(DT_CALCRECT | DT_WORDBREAK)` measurement on memory DC.
    unsafe {
        let hdc = CreateCompatibleDC(ptr::null_mut());
        assert!(!hdc.is_null(), "CreateCompatibleDC failed");
        let old = SelectObject(hdc, font.cast());
        let mut rc = rect_xywh(0, 0, max_width.max(16), 0);
        let len = i32::try_from(wide.len()).expect("len fits i32");
        let h = DrawTextW(
            hdc,
            wide.as_ptr(),
            len,
            ptr::from_mut(&mut rc),
            DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT,
        );
        let _ = SelectObject(hdc, old);
        let _ = DeleteDC(hdc);
        h.max(rect_h(rc))
    }
}

fn assert_contained(parent_name: &str, parent: RECT, child_name: &str, child: RECT, dpi: u32) {
    assert!(
        child.left >= parent.left
            && child.top >= parent.top
            && child.right <= parent.right
            && child.bottom <= parent.bottom,
        "dpi={dpi}: `{child_name}` ({},{},{},{}) escapes `{parent_name}` ({},{},{},{})",
        child.left,
        child.top,
        child.right,
        child.bottom,
        parent.left,
        parent.top,
        parent.right,
        parent.bottom
    );
}

fn assert_non_overlapping(na: &str, a: RECT, nb: &str, b: RECT, dpi: u32) {
    let separated =
        a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top;
    assert!(
        separated,
        "dpi={dpi}: `{na}` ({},{},{},{}) overlaps `{nb}` ({},{},{},{})",
        a.left, a.top, a.right, a.bottom, b.left, b.top, b.right, b.bottom
    );
}

fn assert_text_fits_rect(
    label: &str,
    font: HFONT,
    text: &str,
    rc: RECT,
    horiz_inset: i32,
    dpi: u32,
) {
    let (tw, th) = measure_gdi_text(font, text);
    let avail_w = rect_w(rc) - horiz_inset * 2;
    let avail_h = rect_h(rc);
    assert!(
        tw <= avail_w,
        "dpi={dpi}: `{label}` text width {tw}px > avail rect width {avail_w}px for `{text}`"
    );
    assert!(
        th <= avail_h,
        "dpi={dpi}: `{label}` text height {th}px > rect height {avail_h}px for `{text}`"
    );
}

fn assert_pairwise_disjoint(
    items: &[(&str, RECT)],
    container_name: &str,
    container: RECT,
    dpi: u32,
) {
    for &(name, r) in items {
        assert!(
            rect_w(r) > 0 && rect_h(r) > 0,
            "dpi={dpi}: `{name}` has non-positive dimensions ({}x{})",
            rect_w(r),
            rect_h(r)
        );
        assert_contained(container_name, container, name, r, dpi);
    }
    for (i, &(na, ra)) in items.iter().enumerate() {
        for &(nb, rb) in items.iter().skip(i + 1) {
            assert_non_overlapping(na, ra, nb, rb, dpi);
        }
    }
}

fn check_explorer_dpi(dpi: u32, theme: &ThemeResources) {
    for (lw, lh) in [
        (FLUENT_EXPLORER_MIN_W, FLUENT_EXPLORER_MIN_H),
        (800, 600),
        (920, 600),
        (FLUENT_EXPLORER_DEF_W, FLUENT_EXPLORER_DEF_H),
    ] {
        let cw = scale_px(lw, dpi);
        let ch = scale_px(lh, dpi);
        let client = rect_xywh(0, 0, cw, ch);
        let all_bits = ExplorerLayoutInput::TREE_VISIBLE
            | ExplorerLayoutInput::FILTER_STRIP_OPEN
            | ExplorerLayoutInput::BANNER_VISIBLE
            | ExplorerLayoutInput::BANNER_DISMISSIBLE
            | ExplorerLayoutInput::SHRED_ORIGINALS;
        let r = compute_fluent_explorer_rects(cw, ch, dpi, ExplorerLayoutInput::new(all_bits));

        // Vertical bands strictly contained & disjoint.
        assert_pairwise_disjoint(
            &[
                ("nav_bar", r.nav_bar),
                ("cmd_bar", r.cmd_bar),
                ("filter_bar", r.filter_bar),
                ("banner_bar", r.banner_bar),
                ("shred_bar", r.shred_bar),
                ("body", r.body),
                ("status_bar", r.status_bar),
            ],
            "explorer.client",
            client,
            dpi,
        );

        // Row 1 controls.
        assert_pairwise_disjoint(
            &[
                ("btn_back", r.btn_back),
                ("btn_up", r.btn_up),
                ("btn_tree", r.btn_tree),
                ("breadcrumb_track", r.breadcrumb_track),
                ("search_box", r.search_box),
            ],
            "explorer.nav_bar",
            r.nav_bar,
            dpi,
        );

        // Row 2 command bar buttons.
        assert_pairwise_disjoint(
            &[
                ("btn_create", r.btn_create),
                ("btn_add_files", r.btn_add_files),
                ("btn_extract", r.btn_extract),
                ("btn_rename", r.btn_rename),
                ("btn_delete", r.btn_delete),
                ("btn_security", r.btn_security),
                ("btn_more", r.btn_more),
                ("btn_close", r.btn_close),
            ],
            "explorer.cmd_bar",
            r.cmd_bar,
            dpi,
        );

        // Row 3 filter chips + recursive toggle.
        assert_pairwise_disjoint(
            &[
                ("f0", r.filter_chips[0]),
                ("f1", r.filter_chips[1]),
                ("f2", r.filter_chips[2]),
                ("f3", r.filter_chips[3]),
                ("f4", r.filter_chips[4]),
                ("f5", r.filter_chips[5]),
                ("chk_recursive", r.chk_recursive),
            ],
            "explorer.filter_bar",
            r.filter_bar,
            dpi,
        );

        // Body panes + visible column headers (`DEC-009`: tree auto-collapses below 760 logical px).
        let mut body_items: Vec<(&str, RECT)> = Vec::new();
        if lw >= 760 {
            assert!(
                rect_w(r.tree_pane) > 0,
                "dpi={dpi}: tree pane must be visible at {lw}px"
            );
            body_items.push(("tree_pane", r.tree_pane));
        } else {
            assert_eq!(
                rect_w(r.tree_pane),
                0,
                "dpi={dpi}: tree pane must auto-collapse at compact {lw}px"
            );
        }
        body_items.push(("list_header", r.list_header));
        body_items.push(("list_body", r.list_body));
        assert_pairwise_disjoint(&body_items, "explorer.body", r.body, dpi);

        let col_names = ["col0", "col1", "col2", "col3"];
        let visible_cols: Vec<(&str, RECT)> = r
            .col_rects
            .iter()
            .enumerate()
            .filter(|(_, rc)| rect_w(**rc) > 0)
            .map(|(idx, rc)| (col_names[idx], *rc))
            .collect();
        assert!(visible_cols.len() >= 2);
        assert_pairwise_disjoint(&visible_cols, "explorer.list_header", r.list_header, dpi);

        // GDI text fit for ALL Row 2 Command Bar buttons (icon + label + chevron).
        let cmd_text_checks = [
            (
                "explorer.btn_create",
                theme.font_section,
                "Создать",
                r.btn_create,
                scale_px(8 + 14 + 4, dpi),
                scale_px(5 + 12 + 2, dpi),
            ),
            (
                "explorer.btn_add_files",
                theme.font_small,
                "Добавить файлы",
                r.btn_add_files,
                scale_px(8 + 14 + 4, dpi),
                scale_px(7, dpi),
            ),
            (
                "explorer.btn_extract",
                theme.font_small,
                "Извлечь",
                r.btn_extract,
                scale_px(8 + 14 + 4, dpi),
                scale_px(7, dpi),
            ),
            (
                "explorer.btn_rename",
                theme.font_small,
                "Переименовать",
                r.btn_rename,
                scale_px(8 + 14 + 4, dpi),
                scale_px(7, dpi),
            ),
            (
                "explorer.btn_delete",
                theme.font_small,
                "Удалить",
                r.btn_delete,
                scale_px(8 + 14 + 4, dpi),
                scale_px(7, dpi),
            ),
            (
                "explorer.btn_security",
                theme.font_small,
                "Защита",
                r.btn_security,
                scale_px(8 + 11 + 14 + 4, dpi),
                scale_px(5 + 12 + 2, dpi),
            ),
            (
                "explorer.btn_more",
                theme.font_small,
                "Ещё",
                r.btn_more,
                scale_px(8 + 14 + 4, dpi),
                scale_px(7, dpi),
            ),
            (
                "explorer.btn_close",
                theme.font_small,
                "Закрыть",
                r.btn_close,
                scale_px(8 + 14 + 4, dpi),
                scale_px(7, dpi),
            ),
            (
                "explorer.btn_close (BUSY)",
                theme.font_section,
                "Отмена",
                r.btn_close,
                scale_px(8 + 14 + 4, dpi),
                scale_px(7, dpi),
            ),
        ];
        for (name, font, text, rc, left_res, right_res) in cmd_text_checks {
            let text_rc = rect_xywh(
                rc.left + left_res,
                rc.top,
                (rect_w(rc) - left_res - right_res).max(0),
                rect_h(rc),
            );
            assert_text_fits_rect(name, font, text, text_rc, 0, dpi);
        }

        // GDI text fit for Filter Chips, Columns, and Shred Off.
        let chip_labels = ["Все", "Текст", "Фото", "Документы", "Медиа", "Архивы"];
        for (idx, &lbl) in chip_labels.iter().enumerate() {
            assert_text_fits_rect(
                &format!("explorer.chip[{idx}]"),
                theme.font_small,
                lbl,
                r.filter_chips[idx],
                scale_px(3, dpi),
                dpi,
            );
        }
        assert_text_fits_rect(
            "explorer.shred_off",
            theme.font_badge,
            "Выкл",
            r.btn_shred_off,
            scale_px(2, dpi),
            dpi,
        );
        for (idx, col_lbl) in ["Имя ▼", "Формат ▼", "Размер ▼", "Изменён ▼"]
            .iter()
            .enumerate()
        {
            if rect_w(r.col_rects[idx]) <= 0 {
                continue;
            }
            assert_text_fits_rect(
                &format!("explorer.col[{idx}]"),
                theme.font_section,
                col_lbl,
                r.col_rects[idx],
                scale_px(6, dpi),
                dpi,
            );
        }

        // All 3 Popovers strictly contained & disjoint.
        let p_create = compute_create_popover(&r, dpi);
        assert_contained("client", client, "create_pop.card", p_create.card, dpi);
        assert_pairwise_disjoint(
            &[
                ("c0", p_create.rows[0]),
                ("c1", p_create.rows[1]),
                ("c2", p_create.rows[2]),
            ],
            "create_pop.card",
            p_create.card,
            dpi,
        );

        let p_sec = compute_security_popover(&r, dpi);
        assert_contained("client", client, "sec_pop.card", p_sec.card, dpi);
        assert_pairwise_disjoint(
            &[
                ("header", p_sec.header),
                ("curtain", p_sec.row_curtain),
                ("autolock", p_sec.row_autolock),
                ("shred", p_sec.row_shred),
                ("passgen", p_sec.row_passgen),
                ("curtain_now", p_sec.row_curtain_now),
                ("lock", p_sec.row_lock),
            ],
            "sec_pop.card",
            p_sec.card,
            dpi,
        );
        assert_contained(
            "sec_pop.header",
            p_sec.header,
            "wda_pill",
            p_sec.wda_pill,
            dpi,
        );
        // BLK10-EXT-07: Both active and fail-closed WDA pill labels must fit cleanly across DPIs.
        for wda_lbl in ["WDA активна", "WDA недоступна"] {
            assert_text_fits_rect(
                "sec_pop.wda_pill",
                theme.font_badge,
                wda_lbl,
                p_sec.wda_pill,
                scale_px(2, dpi),
                dpi,
            );
        }
        assert_pairwise_disjoint(
            &[
                ("al0", p_sec.autolock_chips[0]),
                ("al1", p_sec.autolock_chips[1]),
                ("al2", p_sec.autolock_chips[2]),
                ("al3", p_sec.autolock_chips[3]),
            ],
            "sec_pop.row_autolock",
            p_sec.row_autolock,
            dpi,
        );
        for (idx, lbl) in ["Выкл", "2 мин", "5 мин", "15 мин"].iter().enumerate() {
            assert_text_fits_rect(
                &format!("sec_pop.al[{idx}]"),
                theme.font_badge,
                lbl,
                p_sec.autolock_chips[idx],
                scale_px(2, dpi),
                dpi,
            );
        }

        let p_more = compute_more_popover(&r, dpi);
        assert_contained("client", client, "more_pop.card", p_more.card, dpi);
        assert_pairwise_disjoint(
            &[
                ("m0", p_more.rows[0]),
                ("m1", p_more.rows[1]),
                ("m2", p_more.rows[2]),
                ("m3", p_more.rows[3]),
            ],
            "more_pop.card",
            p_more.card,
            dpi,
        );

        // Right-Click Context Menu clamping across corners & center.
        for (ax, ay) in [(4, 4), (cw / 2, ch / 2), (cw - 2, ch - 2)] {
            let ctx = compute_context_menu(client, ax, ay, dpi);
            assert_contained("client", client, "ctx_menu.card", ctx.card, dpi);
            assert_pairwise_disjoint(
                &[
                    ("ctx0", ctx.rows[0]),
                    ("ctx1", ctx.rows[1]),
                    ("ctx2", ctx.rows[2]),
                    ("ctx3", ctx.rows[3]),
                    ("ctx4", ctx.rows[4]),
                ],
                "ctx_menu.card",
                ctx.card,
                dpi,
            );
        }

        // Full-client Curtain/Lock hero CTA fits cleanly inside client rect (`KB-10-01`).
        let hero_cta = compute_overlay_cta_rect(client, dpi, true);
        assert_contained("explorer.client", client, "hero_cta", hero_cta, dpi);
    }
}

fn check_viewer_dpi(dpi: u32, theme: &ThemeResources) {
    let ctx_sets: [[ViewerCtxBtn; 4]; 5] = [
        [
            ViewerCtxBtn::shown("По окну / 100%", true, false),
            ViewerCtxBtn::shown("Повернуть 90°", true, false),
            ViewerCtxBtn::shown("−", true, false),
            ViewerCtxBtn::shown("+", true, false),
        ],
        [
            ViewerCtxBtn::shown("‹ Стр.", true, false),
            ViewerCtxBtn::shown("Стр. ›", true, false),
            ViewerCtxBtn::shown("−", true, false),
            ViewerCtxBtn::shown("+", true, false),
        ],
        [
            ViewerCtxBtn::shown("▶ Воспр.", true, true),
            ViewerCtxBtn::shown("Без звука", true, false),
            ViewerCtxBtn::shown("Скор.: 1.0x", true, false),
            ViewerCtxBtn::shown("Полный экран (F11)", true, false),
        ],
        [
            ViewerCtxBtn::shown("⏸ Пауза", true, true),
            ViewerCtxBtn::shown("Звук вкл", true, false),
            ViewerCtxBtn::shown("Скор.: 2.0x", true, false),
            ViewerCtxBtn::shown("Полный экран (F11)", true, false),
        ],
        [
            ViewerCtxBtn::shown("Открыть файл", true, true),
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
        ],
    ];

    for (lw, lh) in [
        (FLUENT_VIEWER_MIN_W, FLUENT_VIEWER_MIN_H),
        (800, 600),
        (880, 560),
        (FLUENT_VIEWER_DEF_W, FLUENT_VIEWER_DEF_H),
    ] {
        let cw = scale_px(lw, dpi);
        let ch = scale_px(lh, dpi);
        let client = rect_xywh(0, 0, cw, ch);
        let bits = ViewerLayoutInput::HAS_BACK_ARCHIVE
            | ViewerLayoutInput::CAN_EDIT
            | ViewerLayoutInput::IS_EDIT_MODE
            | ViewerLayoutInput::CAN_COPY
            | ViewerLayoutInput::CAN_FIND
            | ViewerLayoutInput::HAS_CLIPBOARD
            | ViewerLayoutInput::CONTEXT_BAR_VISIBLE
            | ViewerLayoutInput::BANNER_VISIBLE
            | ViewerLayoutInput::SEARCH_OPEN;

        for ctx_set in &ctx_sets {
            let r = compute_fluent_viewer_rects(cw, ch, dpi, ViewerLayoutInput::new(bits), ctx_set);
            assert_pairwise_disjoint(
                &[
                    ("header_bar", r.header_bar),
                    ("context_bar", r.context_bar),
                    ("banner_bar", r.banner_bar),
                    ("search_bar", r.search_bar),
                    ("canvas", r.canvas),
                    ("status_bar", r.status_bar),
                ],
                "viewer.client",
                client,
                dpi,
            );
            assert_pairwise_disjoint(
                &[
                    ("btn_back_archive", r.btn_back_archive),
                    ("stepper_pill", r.stepper_pill),
                    ("btn_edit", r.btn_edit),
                    ("btn_save", r.btn_save),
                    ("btn_copy", r.btn_copy),
                    ("btn_clear_clip", r.btn_clear_clip),
                    ("btn_find", r.btn_find),
                    ("btn_privacy", r.btn_privacy),
                    ("btn_close", r.btn_close),
                ],
                "viewer.header_bar",
                r.header_bar,
                dpi,
            );
            assert_text_fits_rect(
                "viewer.btn_save",
                theme.font_section,
                "Сохранить",
                r.btn_save,
                scale_px(3, dpi),
                dpi,
            );
            assert_text_fits_rect(
                "viewer.btn_clear_clip",
                theme.font_badge,
                "Буфер: 20с ✕",
                r.btn_clear_clip,
                scale_px(3, dpi),
                dpi,
            );
            // BLK10-EXT-07: Check ALL container_pill labels (including longest `"TFS1 без MAC"`).
            if rect_w(r.container_pill) > 0 {
                for pill_lbl in ["TFS2 ✓", "TFS1 без MAC", "SSP1 PQ", "AGE ✓", "Открытый"]
                {
                    assert_text_fits_rect(
                        "viewer.container_pill",
                        theme.font_badge,
                        pill_lbl,
                        r.container_pill,
                        scale_px(2, dpi),
                        dpi,
                    );
                }
            }
            let mut visible_ctx: Vec<(&str, RECT)> = Vec::new();
            let ctx_names = ["ctx0", "ctx1", "ctx2", "ctx3"];
            for (idx, spec) in ctx_set.iter().enumerate() {
                if !spec.visible {
                    continue;
                }
                visible_ctx.push((ctx_names[idx], r.ctx_btns[idx]));
                // BLK10-EXT-07: Primary ctx buttons paint with `font_section`, secondary with `font_small`.
                let font = if spec.primary {
                    theme.font_section
                } else {
                    theme.font_small
                };
                assert_text_fits_rect(
                    &format!("viewer.ctx[{idx}]({})", spec.label),
                    font,
                    spec.label,
                    r.ctx_btns[idx],
                    scale_px(6, dpi),
                    dpi,
                );
            }
            assert_pairwise_disjoint(&visible_ctx, "viewer.context_bar", r.context_bar, dpi);
            assert_pairwise_disjoint(
                &[
                    ("search_box", r.search_box),
                    ("search_close", r.search_close),
                ],
                "viewer.search_bar",
                r.search_bar,
                dpi,
            );

            // Privacy Popover + Curtain CTA.
            let pop = compute_viewer_privacy_popover(&r, dpi);
            assert_contained("client", client, "viewer_pop.card", pop.card, dpi);
            let hdr_txt_rc = rect_xywh(
                pop.header.left + scale_px(4, dpi),
                pop.header.top,
                (pop.wda_pill.left - pop.header.left - scale_px(8, dpi)).max(0),
                rect_h(pop.header),
            );
            assert_text_fits_rect(
                "viewer_pop.header_title",
                theme.font_section,
                "Приватность просмотра",
                hdr_txt_rc,
                0,
                dpi,
            );
            // BLK10-EXT-07: Both active and fail-closed WDA pill labels must fit cleanly.
            for wda_lbl in ["WDA активна", "WDA недоступна"] {
                assert_text_fits_rect(
                    "viewer_pop.wda_pill",
                    theme.font_badge,
                    wda_lbl,
                    pop.wda_pill,
                    scale_px(2, dpi),
                    dpi,
                );
            }
            assert_pairwise_disjoint(
                &[
                    ("header", pop.header),
                    ("curtain", pop.row_curtain),
                    ("topmost", pop.row_topmost),
                    ("wrap", pop.row_wrap),
                    ("timeout", pop.row_timeout),
                    ("passgen", pop.row_passgen),
                    ("clear_clip", pop.row_clear_clip),
                ],
                "viewer_pop.card",
                pop.card,
                dpi,
            );
            for (idx, lbl) in ["60 с", "120 с", "300 с", "Выкл"].iter().enumerate() {
                assert_text_fits_rect(
                    &format!("viewer_pop.to[{idx}]"),
                    theme.font_badge,
                    lbl,
                    pop.timeout_chips[idx],
                    scale_px(2, dpi),
                    dpi,
                );
            }
            let cta = compute_viewer_curtain_cta(r.canvas, dpi);
            assert_contained("viewer.canvas", r.canvas, "curtain_cta", cta, dpi);
            let full_cta = compute_viewer_curtain_cta(client, dpi);
            assert_contained("viewer.client", client, "curtain_cta_full", full_cta, dpi);
        }
    }
}

#[test]
fn blk10_dqa02_all_windows_popovers_context_menu_and_shred_zero_clipping_96_120_144_192_dpi() {
    for dpi in DPIS {
        for mode in [ThemeMode::Light, ThemeMode::Dark] {
            let theme = ThemeResources::new(mode, dpi);
            check_explorer_dpi(dpi, &theme);
            check_viewer_dpi(dpi, &theme);

            // Main Window Fluent wrapped Shredder notice + 40x40 B3-1 brand icon fit.
            let ml = LayoutRects::compute(
                scale_px(MIN_WINDOW_W, dpi),
                scale_px(MIN_WINDOW_H, dpi),
                dpi,
                OperationMode::Encrypt,
            );
            assert_eq!(rect_w(ml.brand_icon), scale_px(40, dpi));
            assert_eq!(rect_h(ml.brand_icon), scale_px(40, dpi));
            let theme_lbl_rc = rect_xywh(
                ml.btn_theme.left + scale_px(32, dpi),
                ml.btn_theme.top,
                rect_w(ml.btn_theme) - scale_px(42, dpi),
                rect_h(ml.btn_theme),
            );
            for lbl in ["Тёмная тема", "Светлая тема"] {
                assert_text_fits_rect("main.btn_theme", theme.font_body, lbl, theme_lbl_rc, 0, dpi);
            }
            assert_text_fits_rect(
                "main.btn_companion",
                theme.font_body,
                "Компаньон SOS",
                ml.btn_companion,
                scale_px(8, dpi),
                dpi,
            );
            let viewer_lbl_rc = rect_xywh(
                ml.btn_viewer.left + scale_px(32, dpi),
                ml.btn_viewer.top,
                rect_w(ml.btn_viewer) - scale_px(42, dpi),
                rect_h(ml.btn_viewer),
            );
            assert_text_fits_rect(
                "main.btn_viewer",
                theme.font_section,
                "Проводник в RAM...",
                viewer_lbl_rc,
                0,
                dpi,
            );
            let main_notice_w = rect_w(ml.lbl_shred_notice) - scale_px(8, dpi);
            let main_notice_h = measure_wrapped_gdi_height(
                theme.font_small,
                SHRED_STORAGE_NOTICE_SHORT_RU,
                main_notice_w,
            );
            assert!(
                main_notice_h <= rect_h(ml.lbl_shred_notice),
                "dpi={dpi}: Main Window Shredder notice clipped ({main_notice_h}px > {}px)",
                rect_h(ml.lbl_shred_notice)
            );
            let ml_def = LayoutRects::compute(
                scale_px(DEFAULT_WINDOW_W, dpi),
                scale_px(DEFAULT_WINDOW_H, dpi),
                dpi,
                OperationMode::Encrypt,
            );
            assert!(rect_h(ml_def.status_banner) >= scale_px(70, dpi));

            // Companion wrapped Shredder notice fit.
            let cl =
                compute_companion_layout(scale_px(COMP_MIN_W, dpi), scale_px(COMP_MIN_H, dpi), dpi);
            let comp_notice_w = rect_w(cl.shred_notice) - scale_px(8, dpi);
            let comp_notice_h = measure_wrapped_gdi_height(
                theme.font_small,
                SHRED_STORAGE_NOTICE_SHORT_RU,
                comp_notice_w,
            );
            assert!(
                comp_notice_h <= rect_h(cl.shred_notice),
                "dpi={dpi}: Companion Shredder notice clipped ({comp_notice_h}px > {}px)",
                rect_h(cl.shred_notice)
            );

            // BLK10-EXT-21 + BLK10-EXT-25 + DEC-009: All 4 DIB modals at compact 640x540 across 96..=192 DPI.
            let compact_client = rect_xywh(0, 0, scale_px(640, dpi), scale_px(540, dpi));
            let pg = compute_password_gen_layout(compact_client, dpi, true);
            assert_contained(
                "compact_640x540",
                compact_client,
                "passgen.card",
                pg.card,
                dpi,
            );
            let worst_pw = "W".repeat(64);
            assert!(worst_pw.len() > PASSWORD_GEN_WRAP_THRESHOLD);
            let (top_half, bot_half) = worst_pw.split_at(worst_pw.len() / 2);
            let pw_inner = inset_rect(pg.pw_box, scale_px(10, dpi), scale_px(4, dpi));
            let half_h = (rect_h(pw_inner) / 2).max(1);
            let top_rc = rect_xywh(pw_inner.left, pw_inner.top, rect_w(pw_inner), half_h);
            let bot_rc = rect_xywh(
                pw_inner.left,
                pw_inner.top + half_h,
                rect_w(pw_inner),
                rect_h(pw_inner) - half_h,
            );
            assert_text_fits_rect("passgen.64W_top", theme.font_mono, top_half, top_rc, 0, dpi);
            assert_text_fits_rect("passgen.64W_bot", theme.font_mono, bot_half, bot_rc, 0, dpi);

            let pp = compute_password_prompt_layout(
                compact_client,
                dpi,
                "Введите пароль для вложенного архива (VirtualLock RAM)",
            );
            assert_contained(
                "compact_640x540",
                compact_client,
                "pwprompt.card",
                pp.card,
                dpi,
            );
            assert!(
                pp.btn_cancel.right < pp.btn_ok.left,
                "dpi={dpi}: PasswordPromptOverlay must keep Cancel left of OK (§8.5)"
            );

            let ti = compute_text_input_layout(
                compact_client,
                dpi,
                "Введите имя файла (например: notes.txt) — 0 байт открытого текста на диске",
            );
            assert_contained(
                "compact_640x540",
                compact_client,
                "textinput.card",
                ti.card,
                dpi,
            );
            assert!(
                ti.btn_cancel.right < ti.btn_ok.left,
                "dpi={dpi}: BLK10-EXT-25 TextInputOverlay must keep Cancel left of Primary (§8.5)"
            );

            let del_target = DeleteTarget::DiskFile {
                path: std::path::PathBuf::from("secret.tfs2"),
                display_label: zeroize::Zeroizing::new(String::from("secret.tfs2")),
            };
            let dc = compute_delete_confirm_layout(compact_client, dpi, &del_target, true);
            assert_contained(
                "compact_640x540",
                compact_client,
                "delconfirm.card",
                dc.card,
                dpi,
            );
            assert!(
                dc.btn_cancel.right < dc.btn_delete.left,
                "dpi={dpi}: BLK10-EXT-25 DeleteConfirmOverlay must keep Cancel left of Danger (§8.5)"
            );
        }
    }
}

#[test]
fn blk10_dqa07_embedded_ico_parity_and_dwm_zero_trace_iconic_thumbnail() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let canonical_ico = repo_root
        .join("docs")
        .join("design")
        .join("assets")
        .join("pccryptor.ico");
    let canonical_bytes = fs::read(&canonical_ico).expect("read canonical B3-1 pccryptor.ico");
    assert_eq!(canonical_bytes.len(), 57_900);
    assert_eq!(
        canonical_bytes.as_slice(),
        PCCRYPTOR_ICO_BYTES,
        "GUI embedded pccryptor.ico drifted from canonical docs/design/assets/pccryptor.ico"
    );
    assert_eq!(PCCRYPTOR_ICO_EXPECTED_SHA256.len(), 64);

    let icon = brand_icon_rgba().expect("brand_icon_rgba must decode");
    assert_eq!((icon.width, icon.height), (128, 128));

    for mode in [ThemeMode::Light, ThemeMode::Dark] {
        for (w, h) in [(200usize, 120usize), (320usize, 200usize)] {
            let mut bgra = vec![0u8; w * h * 4];
            paint_zero_trace_iconic_surface(&mut bgra, w, h, mode);
            // Center pixel must differ from background (proving centered B3-1 artwork is painted).
            let bg_sample = &bgra[8..11];
            let center_idx = ((h / 2) * w + (w / 2)) * 4;
            let center_sample = &bgra[center_idx..center_idx + 3];
            assert_ne!(
                bg_sample, center_sample,
                "DWM iconic thumbnail ({w}x{h}, {mode:?}) must display centered B3-1 artwork"
            );
        }
    }
}

struct ChildCaptureCtx {
    parent: HWND,
    mem_hdc: windows_sys::Win32::Graphics::Gdi::HDC,
}

/// # Safety
/// Win32 `EnumChildWindows` callback; `lparam` points to live `ChildCaptureCtx`.
unsafe extern "system" fn capture_direct_child(child: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &*(lparam as *const ChildCaptureCtx);
    let style = GetWindowLongPtrW(child, GWL_STYLE);
    if GetParent(child) != ctx.parent || (style & (WS_VISIBLE as isize)) == 0 {
        return 1;
    }
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if GetWindowRect(child, ptr::from_mut(&mut rc)) == 0 {
        return 1;
    }
    let _ = MapWindowPoints(
        ptr::null_mut(),
        ctx.parent,
        ptr::from_mut(&mut rc).cast(),
        2,
    );
    let cw = rect_w(rc);
    let ch = rect_h(rc);
    if cw <= 0 || ch <= 0 {
        return 1;
    }

    let mut class_buf = [0u16; 64];
    let clen = GetClassNameW(child, class_buf.as_mut_ptr(), 64);
    let class_name = if clen > 0 {
        String::from_utf16_lossy(&class_buf[..usize::try_from(clen).unwrap_or(0)])
    } else {
        String::new()
    };

    let mut old_org = POINT { x: 0, y: 0 };
    let _ = SetViewportOrgEx(ctx.mem_hdc, rc.left, rc.top, ptr::from_mut(&mut old_org));

    if class_name.eq_ignore_ascii_case("Button") {
        let ctl_id = u32::try_from(GetDlgCtrlID(child)).unwrap_or(0);
        let item_state = if IsWindowEnabled(child) == 0 {
            ODS_DISABLED
        } else {
            0
        };
        let dis = DRAWITEMSTRUCT {
            CtlType: ODT_BUTTON,
            CtlID: ctl_id,
            itemID: 0,
            itemAction: ODA_DRAWENTIRE,
            itemState: item_state,
            hwndItem: child,
            hDC: ctx.mem_hdc,
            rcItem: rect_xywh(0, 0, cw, ch),
            itemData: 0,
        };
        let _ = SendMessageW(
            ctx.parent,
            WM_DRAWITEM,
            ctl_id as WPARAM,
            ptr::from_ref(&dis) as LPARAM,
        );
    } else if class_name.eq_ignore_ascii_case("Edit") {
        let _ = SendMessageW(
            ctx.parent,
            WM_CTLCOLOREDIT,
            ctx.mem_hdc as WPARAM,
            child as LPARAM,
        );
        let hfont = SendMessageW(child, WM_GETFONT, 0, 0) as HFONT;
        let old_f = if hfont.is_null() {
            ptr::null_mut()
        } else {
            SelectObject(ctx.mem_hdc, hfont.cast())
        };
        let _ = SetBkMode(ctx.mem_hdc, i32::try_from(TRANSPARENT).unwrap_or(1));
        let mut txt_buf = [0u16; 512];
        let tlen = GetWindowTextW(child, txt_buf.as_mut_ptr(), 512);
        if tlen > 0 {
            let mut trc = rect_xywh(0, 0, cw, ch);
            let _ = DrawTextW(
                ctx.mem_hdc,
                txt_buf.as_ptr(),
                tlen,
                ptr::from_mut(&mut trc),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_PATH_ELLIPSIS | DT_NOPREFIX,
            );
        }
        if !old_f.is_null() {
            let _ = SelectObject(ctx.mem_hdc, old_f);
        }
    } else if !pccryptor_gui::secure_field::SecurePasswordField::render_child_hwnd_to_hdc(
        child,
        ctx.mem_hdc,
    ) {
        let _ = SendMessageW(
            child,
            WM_PRINTCLIENT_MSG,
            ctx.mem_hdc as WPARAM,
            PRF_CLIENT_FLAG,
        );
    }

    let _ = SetViewportOrgEx(ctx.mem_hdc, old_org.x, old_org.y, ptr::null_mut());
    1
}

fn capture_window_to_png(win: &dyn CapturableWindow, out_path: &Path) {
    let hwnd = win.win_hwnd();
    let mut client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client area and renders live Win32 window + children into scrubbed 32-bpp DIB.
    unsafe {
        assert_ne!(GetClientRect(hwnd, ptr::from_mut(&mut client)), 0);
        let cw = rect_w(client);
        let ch = rect_h(client);
        assert!(cw > 0 && ch > 0, "window client area must be non-empty");
        let screen_dc = GetDC(ptr::null_mut());
        assert!(!screen_dc.is_null());
        let mut dib = ScrubbedDib::new(screen_dc, cw, ch).expect("create capture ScrubbedDib");
        let _ = ReleaseDC(ptr::null_mut(), screen_dc);

        win.render_client(dib.hdc());

        let ctx = ChildCaptureCtx {
            parent: hwnd,
            mem_hdc: dib.hdc(),
        };
        let _ = EnumChildWindows(
            hwnd,
            Some(capture_direct_child),
            ptr::from_ref(&ctx) as LPARAM,
        );

        let (w_u, h_u) = (
            u32::try_from(cw).expect("cw fits u32"),
            u32::try_from(ch).expect("ch fits u32"),
        );
        let bgra = dib.pixels();
        let mut img = RgbaImage::new(w_u, h_u);
        for (idx, chunk) in bgra.as_chunks::<4>().0.iter().enumerate() {
            let x = u32::try_from(idx % (w_u as usize)).expect("x");
            let y = u32::try_from(idx / (w_u as usize)).expect("y");
            img.put_pixel(x, y, Rgba([chunk[2], chunk[1], chunk[0], 255]));
        }
        img.save(out_path)
            .unwrap_or_else(|e| panic!("failed to save {}: {e}", out_path.display()));
    }
}

fn pack_xy(x: i32, y: i32) -> LPARAM {
    (((y & 0xFFFF) << 16) | (x & 0xFFFF)) as LPARAM
}

fn click_point(hwnd: HWND, x: i32, y: i32) {
    let lp = pack_xy(x, y);
    // SAFETY: Standard mouse click simulation on live test HWND.
    unsafe {
        let _ = SendMessageW(hwnd, WM_LBUTTONDOWN, 1, lp);
        let _ = SendMessageW(hwnd, WM_LBUTTONUP, 0, lp);
    }
}

fn right_click_point(hwnd: HWND, x: i32, y: i32) {
    let lp = ((y & 0xFFFF) << 16) | (x & 0xFFFF);
    // SAFETY: Standard right-click simulation on live test HWND.
    unsafe {
        let _ = SendMessageW(hwnd, WM_RBUTTONUP, 0, lp as LPARAM);
    }
}

fn rect_center(r: RECT) -> (i32, i32) {
    ((r.left + r.right) / 2, (r.top + r.bottom) / 2)
}

fn capture_main_window_shots(out_dir: &Path, vault_dir: &Path) {
    let sample_src = vault_dir.join("Documents_Backup.zip.tfs2");
    for (mode, fname) in [
        (ThemeMode::Light, "main_light.png"),
        (ThemeMode::Dark, "main_dark.png"),
    ] {
        let app = AppWindow::create(WindowConfig {
            initial_theme: mode,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: Some(Box::new(|_| true)),
            shred_confirm_prompt: Some(Box::new(|_| true)),
        })
        .expect("create AppWindow");
        app.set_source_path(&sample_src);
        // Display a sanitized host-independent demo path inside the captured screenshots (0 host username leaks).
        let src_demo: Vec<u16> = "D:\\CloudBackup\\PersonalVault_2026\\Documents_2026.zip\0"
            .encode_utf16()
            .collect();
        let dst_demo: Vec<u16> = "D:\\CloudBackup\\PersonalVault_2026\\Documents_2026.zip.tfs2\0"
            .encode_utf16()
            .collect();
        // SAFETY: Standard Win32 calls on live test `AppWindow` and child `EDIT`/`SecureField` HWNDs.
        unsafe {
            let src_edit = GetDlgItem(app.hwnd(), i32::from(control_id::EDIT_SOURCE));
            let dst_edit = GetDlgItem(app.hwnd(), i32::from(control_id::EDIT_DEST));
            let _ = SetWindowTextW(src_edit, src_demo.as_ptr());
            let _ = SetWindowTextW(dst_edit, dst_demo.as_ptr());
            let pw_hwnd = GetDlgItem(app.hwnd(), i32::from(control_id::FIELD_PASSWORD));
            let cf_hwnd = GetDlgItem(app.hwnd(), i32::from(control_id::FIELD_CONFIRM));
            for ch in "DemoPass#2026!".encode_utf16() {
                let _ = SendMessageW(pw_hwnd, WM_CHAR, ch as WPARAM, 0);
                let _ = SendMessageW(cf_hwnd, WM_CHAR, ch as WPARAM, 0);
            }
        }
        capture_window_to_png(&app, &out_dir.join(fname));

        if mode == ThemeMode::Light {
            // SAFETY: Standard Win32 BN_CLICKED command toggle on live test AppWindow.
            unsafe {
                let _ = SendMessageW(
                    app.hwnd(),
                    WM_COMMAND,
                    usize::from(control_id::CHK_SHRED_SOURCE),
                    0,
                );
            }
            capture_window_to_png(&app, &out_dir.join("main_shred_on_light.png"));
        }
        app.close();
    }
}

fn capture_explorer_and_modal_shots(out_dir: &Path, vault_dir: &Path, pw: &[u8]) {
    // 1. Light Explorer + Create popover + Security popover + Shredder/Filter bar + Modals.
    let mut cfg_l = SecureExplorerConfig::new(
        vault_dir.to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    cfg_l.show_window = false;
    let exp_l = SecureExplorerWindow::create(cfg_l).expect("create Explorer Light");
    let hwnd_l = exp_l.hwnd();
    let mut cr_l = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Standard Win32 DPI and client-rect query on live test `SecureExplorerWindow`.
    let dpi_l = unsafe {
        let _ = GetClientRect(hwnd_l, ptr::from_mut(&mut cr_l));
        GetDpiForWindow(hwnd_l)
    }
    .max(96);
    let rects_l = compute_fluent_explorer_rects(
        rect_w(cr_l),
        rect_h(cr_l),
        dpi_l,
        ExplorerLayoutInput::new(ExplorerLayoutInput::TREE_VISIBLE),
    );
    capture_window_to_png(&exp_l, &out_dir.join("explorer_light.png"));

    // Security popover (`● 🛡 Защита ▾`)
    let (sx, sy) = rect_center(rects_l.btn_security);
    click_point(hwnd_l, sx, sy);
    capture_window_to_png(&exp_l, &out_dir.join("explorer_popovers_light.png"));
    // SAFETY: Standard Win32 Escape key message to dismiss popover on live test window.
    unsafe {
        let _ = SendMessageW(hwnd_l, WM_KEYDOWN, usize::from(VK_ESCAPE), 0);
    }

    // Create popover (`+ Создать ▾`)
    let (cx, cy) = rect_center(rects_l.btn_create);
    click_point(hwnd_l, cx, cy);
    capture_window_to_png(&exp_l, &out_dir.join("explorer_create_popover_light.png"));
    // SAFETY: Standard Win32 Escape key message to dismiss popover on live test window.
    unsafe {
        let _ = SendMessageW(hwnd_l, WM_KEYDOWN, usize::from(VK_ESCAPE), 0);
    }

    // Shredder bar ON + Filter strip open
    exp_l.set_shred_source_after_verify(true);
    exp_l.click_command(explorer_cmd::BTN_FIND);
    capture_window_to_png(&exp_l, &out_dir.join("explorer_shred_bar_light.png"));
    exp_l.set_shred_source_after_verify(false);
    exp_l.send_keydown(VK_ESCAPE);

    // Modal 1: PasswordGenOverlay (Light)
    exp_l.open_password_generator();
    capture_window_to_png(&exp_l, &out_dir.join("modal_password_gen_light.png"));
    exp_l.send_keydown(VK_ESCAPE);

    // Modal 2: TextInputOverlay (Light)
    exp_l.click_command(explorer_cmd::BTN_NEW_TXT);
    for ch in "finances_2026.txt".chars() {
        exp_l.send_char(ch);
    }
    capture_window_to_png(&exp_l, &out_dir.join("modal_text_input_light.png"));
    exp_l.send_keydown(VK_ESCAPE);

    // Modal 3: DeleteConfirmOverlay (Light)
    let names_l = exp_l.row_display_names_zeroizing();
    let file_idx_l = names_l
        .iter()
        .position(|n| n.as_str().contains("Documents_Backup"))
        .unwrap_or(0);
    exp_l.select_row(file_idx_l);
    exp_l.open_delete_confirm_for_selected();
    capture_window_to_png(&exp_l, &out_dir.join("modal_delete_confirm_light.png"));
    exp_l.send_keydown(VK_ESCAPE);
    exp_l.panic_close();

    // 2. Dark Explorer + More popover + Right-Click Context Menu + PasswordPromptOverlay.
    let mut cfg_d = SecureExplorerConfig::new(
        vault_dir.to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg_d.show_window = false;
    let exp_d = SecureExplorerWindow::create(cfg_d).expect("create Explorer Dark");
    let hwnd_d = exp_d.hwnd();
    let mut cr_d = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Standard Win32 DPI and client-rect query on live test `SecureExplorerWindow`.
    let dpi_d = unsafe {
        let _ = GetClientRect(hwnd_d, ptr::from_mut(&mut cr_d));
        GetDpiForWindow(hwnd_d)
    }
    .max(96);
    let rects_d = compute_fluent_explorer_rects(
        rect_w(cr_d),
        rect_h(cr_d),
        dpi_d,
        ExplorerLayoutInput::new(ExplorerLayoutInput::TREE_VISIBLE),
    );
    capture_window_to_png(&exp_d, &out_dir.join("explorer_dark.png"));

    // More popover (`⋯ Ещё`)
    let (mx, my) = rect_center(rects_d.btn_more);
    click_point(hwnd_d, mx, my);
    capture_window_to_png(&exp_d, &out_dir.join("explorer_more_popover_dark.png"));
    // SAFETY: Standard Win32 Escape key message to dismiss popover on live test window.
    unsafe {
        let _ = SendMessageW(hwnd_d, WM_KEYDOWN, usize::from(VK_ESCAPE), 0);
    }

    // Right-Click Context Menu over row 2
    let ctx_x = rects_d.list_body.left + scale_px(180, dpi_d);
    let ctx_y = rects_d.list_body.top + scale_px(56, dpi_d);
    right_click_point(hwnd_d, ctx_x, ctx_y);
    capture_window_to_png(&exp_d, &out_dir.join("explorer_context_menu_dark.png"));
    // SAFETY: Standard Win32 Escape key message to dismiss context menu on live test window.
    unsafe {
        let _ = SendMessageW(hwnd_d, WM_KEYDOWN, usize::from(VK_ESCAPE), 0);
    }

    // Modal 4: PasswordPromptOverlay (Dark) — open separately-passworded encrypted file.
    let names_d = exp_d.row_display_names_zeroizing();
    let sep_idx = names_d
        .iter()
        .position(|n| n.as_str().contains("separate_key_archive"))
        .unwrap_or(0);
    exp_d.activate_row(sep_idx);
    for ch in "SeparateVault".chars() {
        exp_d.send_char(ch);
    }
    capture_window_to_png(&exp_d, &out_dir.join("modal_password_prompt_dark.png"));
    exp_d.panic_close();
}

fn capture_viewer_shots(out_dir: &Path, sample_txt_tfs2: &Path, pw: &[u8]) {
    // 1. Viewer Light (Text + TFS2 MAC OK + live Protected Clipboard countdown pill)
    let mut cfg_l = SecureViewerConfig::new(
        sample_txt_tfs2.to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    cfg_l.show_window = false;
    let viewer_l = SecureViewerWindow::create(cfg_l).expect("create Viewer Light");
    viewer_l.click_command(viewer_cmd::BTN_COPY);
    capture_window_to_png(&viewer_l, &out_dir.join("viewer_text_light.png"));
    viewer_l.panic_close();

    // 2. Viewer Dark (Text + Search bar + Privacy Popover)
    let mut cfg_d = SecureViewerConfig::new(
        sample_txt_tfs2.to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg_d.show_window = false;
    let viewer_d = SecureViewerWindow::create(cfg_d).expect("create Viewer Dark");
    let hwnd_d = viewer_d.hwnd();
    viewer_d.click_command(viewer_cmd::BTN_FIND);
    for ch in "Threefish".chars() {
        viewer_d.send_char(ch);
    }
    capture_window_to_png(&viewer_d, &out_dir.join("viewer_dark.png"));

    // Open `● 🛡 Защита ▾` Viewer Privacy Popover
    let mut cr_d = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Standard Win32 DPI and client-rect query on live test `SecureViewerWindow`.
    let dpi_d = unsafe {
        let _ = GetClientRect(hwnd_d, ptr::from_mut(&mut cr_d));
        GetDpiForWindow(hwnd_d)
    }
    .max(96);
    let vrects = compute_fluent_viewer_rects(
        rect_w(cr_d),
        rect_h(cr_d),
        dpi_d,
        ViewerLayoutInput::new(
            ViewerLayoutInput::CAN_EDIT
                | ViewerLayoutInput::CAN_COPY
                | ViewerLayoutInput::CAN_FIND
                | ViewerLayoutInput::SEARCH_OPEN,
        ),
        &[ViewerCtxBtn::hidden(); 4],
    );
    let (px, py) = rect_center(vrects.btn_privacy);
    click_point(hwnd_d, px, py);
    capture_window_to_png(&viewer_d, &out_dir.join("viewer_privacy_popover_dark.png"));
    viewer_d.panic_close();
}

fn capture_companion_shots(out_dir: &Path, sample_file: &Path) {
    for (mode, fname, shred_on) in [
        (ThemeMode::Light, "companion_light.png", false),
        (ThemeMode::Dark, "companion_dark.png", true),
    ] {
        let vault_slot = Rc::new(RefCell::new(None));
        let comp = CompanionWindow::create(
            Rc::clone(&vault_slot),
            sample_file.to_path_buf(),
            mode,
            false,
        )
        .expect("create Companion");
        comp.click_command(companion_cmd::BTN_GEN_PQB);
        comp.type_password("VaultBackup#2026!");
        if shred_on {
            comp.click_command(companion_cmd::CHK_SHRED_SOURCE);
        }
        capture_window_to_png(&comp, &out_dir.join(fname));
        comp.close();
    }
}

fn capture_dwm_iconic_thumbnails(out_dir: &Path) {
    let (tw, th, pad) = (240usize, 144usize, 16usize);
    let total_w = tw * 2 + pad * 3;
    let total_h = th + pad * 2;
    let mut sheet = RgbaImage::from_pixel(
        u32::try_from(total_w).expect("w"),
        u32::try_from(total_h).expect("h"),
        Rgba([120, 128, 138, 255]),
    );
    for (slot, mode) in [ThemeMode::Light, ThemeMode::Dark].iter().enumerate() {
        let mut bgra = vec![0u8; tw * th * 4];
        paint_zero_trace_iconic_surface(&mut bgra, tw, th, *mode);
        let ox = pad + slot * (tw + pad);
        for y in 0..th {
            for x in 0..tw {
                let off = (y * tw + x) * 4;
                sheet.put_pixel(
                    u32::try_from(ox + x).expect("x"),
                    u32::try_from(pad + y).expect("y"),
                    Rgba([bgra[off + 2], bgra[off + 1], bgra[off], 255]),
                );
            }
        }
    }
    sheet
        .save(out_dir.join("dwm_iconic_thumbnails_light_dark.png"))
        .expect("save dwm iconic sheet");
}

fn capture_window_bgra(win: &dyn CapturableWindow) -> (i32, i32, Vec<u8>) {
    let hwnd = win.win_hwnd();
    let mut client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client area and renders live Win32 window into scrubbed 32-bpp DIB.
    unsafe {
        assert_ne!(GetClientRect(hwnd, ptr::from_mut(&mut client)), 0);
        let cw = rect_w(client);
        let ch = rect_h(client);
        assert!(cw > 0 && ch > 0, "window client area must be non-empty");
        let screen_dc = GetDC(ptr::null_mut());
        assert!(!screen_dc.is_null());
        let mut dib = ScrubbedDib::new(screen_dc, cw, ch).expect("create capture ScrubbedDib");
        let _ = ReleaseDC(ptr::null_mut(), screen_dc);
        win.render_client(dib.hdc());
        (cw, ch, dib.pixels().to_vec())
    }
}

fn capture_wm_print_msg_bgra(hwnd: HWND, msg: u32) -> (i32, i32, Vec<u8>) {
    let mut client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Sends external `WM_PRINT`/`WM_PRINTCLIENT` into a temporary `ScrubbedDib`.
    unsafe {
        assert_ne!(GetClientRect(hwnd, ptr::from_mut(&mut client)), 0);
        let cw = rect_w(client);
        let ch = rect_h(client);
        assert!(cw > 0 && ch > 0, "window client area must be non-empty");
        let screen_dc = GetDC(ptr::null_mut());
        assert!(!screen_dc.is_null());
        let mut dib = ScrubbedDib::new(screen_dc, cw, ch).expect("create print ScrubbedDib");
        let _ = ReleaseDC(ptr::null_mut(), screen_dc);
        let _ = SendMessageW(hwnd, msg, dib.hdc() as WPARAM, PRF_CLIENT_FLAG);
        (cw, ch, dib.pixels().to_vec())
    }
}

fn assert_rect_uniform_color(
    label: &str,
    bgra: &[u8],
    stride_w: i32,
    rc: RECT,
    expected_colorref: u32,
) {
    let exp_r = u8::try_from(expected_colorref & 0xFF).unwrap_or(0);
    let exp_g = u8::try_from((expected_colorref >> 8) & 0xFF).unwrap_or(0);
    let exp_b = u8::try_from((expected_colorref >> 16) & 0xFF).unwrap_or(0);
    let w_usize = usize::try_from(stride_w).expect("stride_w >= 0");
    for y in rc.top.max(0)..rc.bottom.max(0) {
        let row = usize::try_from(y).expect("y") * w_usize;
        for x in rc.left.max(0)..rc.right.max(0) {
            let off = (row + usize::try_from(x).expect("x")) * 4;
            let px = (bgra[off + 2], bgra[off + 1], bgra[off]);
            assert_eq!(
                px,
                (exp_r, exp_g, exp_b),
                "{label}: pixel leak at ({x},{y}): got RGB{px:?}, expected RGB({exp_r},{exp_g},{exp_b})"
            );
        }
    }
}

#[test]
fn blk10_kb10_01_curtain_and_lock_hide_chrome_overlays_and_block_input() {
    let work = tempdir().expect("tempdir");
    let vault_dir = work.path().join("SecretVault");
    fs::create_dir_all(vault_dir.join("SubFolder")).expect("mkdir");
    let pw = b"CurtainLockAuditPass!2026";
    let zip_bytes = build_zip_in_memory(
        &[(
            "CANARY_SECRET_DOC_999.txt",
            b"Secret decrypted document text",
        )],
        true,
    )
    .expect("build zip");
    let enc_zip = vault_dir.join("Archive_Secret.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &enc_zip, pw, true, None).expect("encrypt zip");
    let enc_txt = vault_dir.join("CANARY_NOTE_777.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(
        b"Line one\nCANARY_VIEWER_BODY_888\nLine three",
        &enc_txt,
        pw,
        true,
        None,
    )
    .expect("encrypt txt");

    // --- Part A: SecureExplorerWindow Curtain & Session Lock ---
    let mut cfg = SecureExplorerConfig::new(enc_zip, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let exp = SecureExplorerWindow::create(cfg).expect("create Explorer");
    let eh = exp.hwnd();
    let mut ecr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and DPI on live test Explorer HWND.
    let edpi = unsafe {
        let _ = GetClientRect(eh, ptr::from_mut(&mut ecr));
        GetDpiForWindow(eh)
    }
    .max(96);
    let erects = compute_fluent_explorer_rects(
        rect_w(ecr),
        rect_h(ecr),
        edpi,
        ExplorerLayoutInput::new(ExplorerLayoutInput::TREE_VISIBLE),
    );
    let dark_bg = pccryptor_gui::theme::Palette::for_mode(ThemeMode::Dark).window_bg;

    // Populate secret search query, open Security popover, and open PasswordGenOverlay.
    exp.set_search_query("CANARY_SECRET");
    let (sx, sy) = rect_center(erects.btn_security);
    click_point(eh, sx, sy);
    assert!(
        exp.has_open_popup(),
        "Security popover must be open before WA_INACTIVE"
    );

    // 1. WA_INACTIVE engages Privacy Curtain AND closes popups.
    exp.trigger_focus_loss();
    assert!(exp.snapshot().session.curtain_active);
    assert!(
        !exp.has_open_popup(),
        "KB-10-01: WA_INACTIVE must close open popovers/context menus"
    );

    // Also test with PasswordGenOverlay open underneath Privacy Curtain.
    exp.dismiss_curtain();
    exp.open_password_generator();
    assert!(exp.snapshot().overlay.password_gen.is_some());
    exp.trigger_focus_loss();
    assert!(exp.snapshot().session.curtain_active);

    // Live DIB pixel check: top nav_bar (breadcrumbs + search box) & bottom status_bar MUST be
    // uniform `window_bg` — proving ZERO decrypted breadcrumbs/search/status-bar/PasswordGen leaked.
    let (ecw, _ech, ebgra) = capture_window_bgra(&exp);
    assert_rect_uniform_color(
        "explorer.curtain.nav_bar",
        &ebgra,
        ecw,
        erects.nav_bar,
        dark_bg,
    );
    assert_rect_uniform_color(
        "explorer.curtain.status_bar",
        &ebgra,
        ecw,
        erects.status_bar,
        dark_bg,
    );

    // Non-resume key while CURTAIN_ACTIVE must NOT reach PasswordGenOverlay or dismiss curtain.
    exp.send_keydown(0x52); // 'R' (would regenerate password if leaked to PasswordGenOverlay)
    assert!(exp.snapshot().session.curtain_active);

    // Background click outside CTA keeps curtain ARMED (`EXT-FINAL-12`); clicking centered CTA
    // resumes curtain WITHOUT triggering hidden PasswordGenOverlay (`KB-10-01`).
    click_point(eh, erects.client.right / 2, erects.client.bottom / 2);
    assert!(
        exp.snapshot().session.curtain_active,
        "EXT-FINAL-12: clicking Explorer background outside CTA must keep Curtain active"
    );
    let e_cta = compute_overlay_cta_rect(erects.client, edpi, true);
    let (ecx, ecy) = rect_center(e_cta);
    click_point(eh, ecx, ecy);
    assert!(!exp.snapshot().session.curtain_active);
    assert!(
        exp.snapshot().overlay.password_gen.is_some(),
        "KB-10-01: click on curtain CTA must resume curtain without clicking hidden PasswordGenOverlay"
    );
    exp.send_keydown(VK_ESCAPE); // close PasswordGenOverlay

    // 2. WTS_SESSION_LOCK locks keyring & clears archive; after dismissing curtain, pure LOCKED
    //    must STILL hide nav_bar & status_bar and block BTN_BACK/BTN_UP/BTN_FIND/navigation keys.
    exp.trigger_session_lock();
    assert!(exp.snapshot().session.keyring.locked);
    assert!(exp.snapshot().session.curtain_active);
    exp.send_keydown(VK_SPACE);
    assert!(!exp.snapshot().session.curtain_active);
    assert!(exp.snapshot().session.keyring.locked);

    let (lcw, _lch, lbgra) = capture_window_bgra(&exp);
    assert_rect_uniform_color(
        "explorer.locked.nav_bar",
        &lbgra,
        lcw,
        erects.nav_bar,
        dark_bg,
    );
    assert_rect_uniform_color(
        "explorer.locked.status_bar",
        &lbgra,
        lcw,
        erects.status_bar,
        dark_bg,
    );

    let before_lock = exp.snapshot();
    exp.send_keydown(VK_BACK);
    exp.send_keydown(VK_DOWN);
    exp.click_command(explorer_cmd::BTN_BACK);
    exp.click_command(explorer_cmd::BTN_UP);
    exp.click_command(explorer_cmd::BTN_FIND);
    exp.click_command(explorer_cmd::BTN_FILTER);
    exp.click_command(explorer_cmd::BTN_RECURSIVE);
    exp.click_command(explorer_cmd::BTN_SORT);
    let after_lock = exp.snapshot();
    assert!(
        !after_lock.view.filter.search_open,
        "KB-10-01: BTN_FIND must be blocked while LOCKED"
    );
    assert_eq!(
        after_lock.view.filter.type_filter,
        before_lock.view.filter.type_filter
    );
    assert_eq!(
        after_lock.view.filter.search_recursive,
        before_lock.view.filter.search_recursive
    );
    assert_eq!(
        after_lock.view.filter.sort_column,
        before_lock.view.filter.sort_column
    );
    assert!(!after_lock.session.password_prompt_open);

    // Pressing Enter while LOCKED opens the unlock PasswordPromptOverlay cleanly.
    exp.send_keydown(VK_RETURN);
    assert!(exp.snapshot().session.password_prompt_open);
    exp.panic_close();

    // --- Part B: SecureViewerWindow Curtain, Session Lock & Privacy Popover Gating ---
    let mut vcfg = SecureViewerConfig::new(enc_txt, LockedBytes::from_slice(pw), ThemeMode::Dark);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");
    let vh = viewer.hwnd();
    let mut vcr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and DPI on live test Viewer HWND.
    let vdpi = unsafe {
        let _ = GetClientRect(vh, ptr::from_mut(&mut vcr));
        GetDpiForWindow(vh)
    }
    .max(96);
    viewer.set_search_query("CANARY_VIEWER");
    let vrects = compute_fluent_viewer_rects(
        rect_w(vcr),
        rect_h(vcr),
        vdpi,
        ViewerLayoutInput::new(
            ViewerLayoutInput::CAN_EDIT
                | ViewerLayoutInput::CAN_COPY
                | ViewerLayoutInput::CAN_FIND
                | ViewerLayoutInput::SEARCH_OPEN,
        ),
        &[ViewerCtxBtn::hidden(); 4],
    );
    let (vpx, vpy) = rect_center(vrects.btn_privacy);
    click_point(vh, vpx, vpy);
    assert!(
        viewer.has_open_popup(),
        "Viewer Privacy Popover must be open before session lock"
    );

    // Focus loss must engage curtain AND close Privacy Popover (`KB-10-01`).
    viewer.trigger_focus_loss();
    assert!(viewer.snapshot().privacy.curtain_active);
    assert!(
        !viewer.has_open_popup(),
        "KB-10-01: Viewer focus loss must close open Privacy Popover"
    );

    // Live DIB pixel check: title_area, search_bar, and status_bar MUST be solid `window_bg`.
    let (vcw, _vch, vbgra) = capture_window_bgra(&viewer);
    assert_rect_uniform_color(
        "viewer.curtain.title_area",
        &vbgra,
        vcw,
        vrects.title_area,
        dark_bg,
    );
    assert_rect_uniform_color(
        "viewer.curtain.search_bar",
        &vbgra,
        vcw,
        vrects.search_bar,
        dark_bg,
    );
    assert_rect_uniform_color(
        "viewer.curtain.status_bar",
        &vbgra,
        vcw,
        vrects.status_bar,
        dark_bg,
    );

    // Clicking `btn_privacy` (outside CTA) while CURTAIN_ACTIVE must keep curtain ARMED
    // and NOT open Privacy Popover (`EXT-FINAL-12`); clicking the centered CTA resumes curtain.
    click_point(vh, vpx, vpy);
    assert!(
        viewer.snapshot().privacy.curtain_active,
        "EXT-FINAL-12: clicking btn_privacy outside CTA must keep Curtain active"
    );
    assert!(
        !viewer.has_open_popup(),
        "KB-10-01: clicking btn_privacy on Curtain must not open Privacy Popover"
    );
    let (v_client, v_dpi) = viewer.client_rect_and_dpi();
    let v_cta = compute_viewer_curtain_cta(v_client, v_dpi);
    click_point(
        vh,
        i32::midpoint(v_cta.left, v_cta.right),
        i32::midpoint(v_cta.top, v_cta.bottom),
    );
    assert!(!viewer.snapshot().privacy.curtain_active);
    assert!(
        !viewer.has_open_popup(),
        "KB-10-01: clicking CTA on Curtain must resume without opening Privacy Popover"
    );

    // Mouse wheel while CURTAIN_ACTIVE must be ignored.
    viewer.trigger_focus_loss();
    assert!(viewer.snapshot().privacy.curtain_active);
    // SAFETY: Standard Win32 mousewheel message on live test Viewer HWND.
    unsafe {
        let _ = SendMessageW(
            vh,
            WM_MOUSEWHEEL,
            (120i16.cast_unsigned() as usize) << 16,
            0,
        );
    }
    assert!(viewer.snapshot().privacy.curtain_active);
    viewer.dismiss_curtain();

    // CRT-08: WTS_SESSION_LOCK must close Privacy Popover, wipe plaintext RAM, and close Viewer.
    click_point(vh, vpx, vpy);
    assert!(viewer.has_open_popup());
    viewer.trigger_session_lock();
    assert!(!viewer.has_open_popup());
    assert!(
        viewer.snapshot().closed,
        "CRT-08: Viewer WTS_SESSION_LOCK must wipe and close Viewer immediately"
    );
    assert!(viewer.document_text_zeroizing().is_empty());
}

#[test]
fn blk10_kb10_05_shortcuts_close_popups_and_disabled_context_menu_is_noop() {
    let work = tempdir().expect("tempdir");
    let vault_dir = work.path().join("ShortcutVault");
    fs::create_dir_all(vault_dir.join("AlphaFolder")).expect("mkdir");
    let pw = b"ShortcutPopupPass!2026";
    let f1 = vault_dir.join("01_note.txt.tfs2");
    let f2 = vault_dir.join("02_note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"First note body", &f1, pw, true, None).expect("enc f1");
    encrypt_bytes_to_tfs2_atomic(b"Second note body", &f2, pw, true, None).expect("enc f2");

    // --- Explorer: shortcuts close stale popovers & disabled context-menu Extract is no-op ---
    let mut cfg =
        SecureExplorerConfig::new(vault_dir, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let exp = SecureExplorerWindow::create(cfg).expect("create Explorer");
    let eh = exp.hwnd();
    let mut ecr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and DPI on live test Explorer HWND.
    let edpi = unsafe {
        let _ = GetClientRect(eh, ptr::from_mut(&mut ecr));
        GetDpiForWindow(eh)
    }
    .max(96);
    let erects = compute_fluent_explorer_rects(
        rect_w(ecr),
        rect_h(ecr),
        edpi,
        ExplorerLayoutInput::new(ExplorerLayoutInput::TREE_VISIBLE),
    );
    let (mx, my) = rect_center(erects.btn_more);

    for (cmd, needs_esc) in [
        (explorer_cmd::BTN_FIND, true),
        (explorer_cmd::BTN_NEW_TXT, true),
        (explorer_cmd::BTN_PASSGEN, true),
        (explorer_cmd::BTN_BACK, false),
    ] {
        click_point(eh, mx, my);
        assert!(
            exp.has_open_popup(),
            "More popover must open before cmd {cmd}"
        );
        exp.click_command(cmd);
        assert!(
            !exp.has_open_popup(),
            "KB-10-05: Explorer command {cmd} must close stale popover"
        );
        if needs_esc {
            exp.send_keydown(VK_ESCAPE);
        }
    }

    // Keyboard shortcuts F2 & Down arrow also close stale popovers.
    click_point(eh, mx, my);
    assert!(exp.has_open_popup());
    exp.send_keydown(VK_DOWN);
    assert!(
        !exp.has_open_popup(),
        "KB-10-05: VK_DOWN must close stale popover"
    );

    click_point(eh, mx, my);
    assert!(exp.has_open_popup());
    exp.send_keydown(VK_F2);
    assert!(
        !exp.has_open_popup(),
        "KB-10-05: VK_F2 must close stale popover"
    );
    exp.send_keydown(VK_ESCAPE);

    // Right-click Folder row (row 0 = AlphaFolder): clicking disabled `Извлечь...` must be a no-op.
    let rx = erects.list_body.left + scale_px(120, edpi);
    let ry = erects.list_body.top + scale_px(18, edpi);
    right_click_point(eh, rx, ry);
    assert!(
        exp.has_open_popup(),
        "Right-click on Folder row must open context menu"
    );
    let cmr = compute_context_menu(erects.client, rx, ry, edpi);
    let (ex, ey) = rect_center(cmr.rows[1]);
    click_point(eh, ex, ey);
    assert!(
        exp.has_open_popup(),
        "KB-10-05: clicking disabled Extract on Folder must be a no-op (menu stays open)"
    );
    exp.send_keydown(VK_ESCAPE);
    assert!(!exp.has_open_popup());
    exp.panic_close();

    // --- Viewer: keyboard shortcuts & commands close stale Privacy Popover ---
    let mut vcfg = SecureViewerConfig::new(f1, LockedBytes::from_slice(pw), ThemeMode::Dark);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");
    let vh = viewer.hwnd();
    let mut vcr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and DPI on live test Viewer HWND.
    let vdpi = unsafe {
        let _ = GetClientRect(vh, ptr::from_mut(&mut vcr));
        GetDpiForWindow(vh)
    }
    .max(96);
    let vrects = compute_fluent_viewer_rects(
        rect_w(vcr),
        rect_h(vcr),
        vdpi,
        ViewerLayoutInput::new(
            ViewerLayoutInput::CAN_EDIT | ViewerLayoutInput::CAN_COPY | ViewerLayoutInput::CAN_FIND,
        ),
        &[ViewerCtxBtn::hidden(); 4],
    );
    let (px, py) = rect_center(vrects.btn_privacy);

    for cmd in [viewer_cmd::BTN_FIND, viewer_cmd::BTN_PASSGEN] {
        click_point(vh, px, py);
        assert!(viewer.has_open_popup());
        viewer.click_command(cmd);
        assert!(
            !viewer.has_open_popup(),
            "KB-10-05: Viewer command {cmd} must close stale Privacy Popover"
        );
        viewer.send_keydown(VK_ESCAPE);
    }

    for vk in [VK_LEFT, VK_RIGHT] {
        click_point(vh, px, py);
        assert!(viewer.has_open_popup());
        viewer.send_keydown(vk);
        assert!(
            !viewer.has_open_popup(),
            "KB-10-05: Viewer key {vk} must close stale Privacy Popover"
        );
    }
    viewer.panic_close();
}

#[test]
fn blk10_ext02_privacy_curtain_blocks_clickactive_wm_command_space_char_and_mousemove() {
    let work = tempdir().expect("tempdir");
    let vault_dir = work.path().join("CurtainHardeningVault");
    fs::create_dir_all(&vault_dir).expect("mkdir");
    let pw = b"CurtainBypassGuard!2026";
    let note_path = vault_dir.join("secret_note.txt.tfs2");
    let orig_body = "ORIGINAL_SECRET_LINE_NO_SPACE_LEAK";
    encrypt_bytes_to_tfs2_atomic(orig_body.as_bytes(), &note_path, pw, true, None).expect("enc");

    // --- 1. Explorer: WA_CLICKACTIVE, WM_COMMAND, and VK_SPACE -> WM_CHAR(' ') ---
    let mut ecfg =
        SecureExplorerConfig::new(vault_dir, LockedBytes::from_slice(pw), ThemeMode::Dark);
    ecfg.show_window = false;
    let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer");
    let eh = exp.hwnd();
    // Open search bar first so any leaked WM_CHAR(' ') would immediately pollute search_query.
    exp.click_command(explorer_cmd::BTN_FIND);
    assert!(exp.snapshot().view.filter.search_open);

    // Engage Privacy Curtain via WA_INACTIVE.
    // SAFETY: Standard Win32 WM_ACTIVATE(WA_INACTIVE) on live test Explorer HWND.
    unsafe {
        let _ = SendMessageW(eh, WM_ACTIVATE, WA_INACTIVE as WPARAM, 0);
    }
    assert!(exp.snapshot().session.curtain_active);

    // (a) WA_CLICKACTIVE must NOT drop the Privacy Curtain!
    // SAFETY: Standard Win32 WM_ACTIVATE(WA_CLICKACTIVE) on live test Explorer HWND.
    unsafe {
        let _ = SendMessageW(eh, WM_ACTIVATE, WA_CLICKACTIVE as WPARAM, 0);
    }
    assert!(
        exp.snapshot().session.curtain_active,
        "BLK10-EXT-02: WA_CLICKACTIVE must NOT drop Explorer Privacy Curtain"
    );

    // (b) WM_COMMAND under curtain (BTN_NEW_TXT, BTN_PASSGEN) must be blocked!
    for cmd in [explorer_cmd::BTN_NEW_TXT, explorer_cmd::BTN_PASSGEN] {
        exp.click_command(cmd);
        let es = exp.snapshot();
        assert!(
            es.session.curtain_active,
            "BLK10-EXT-02: Explorer cmd {cmd} must not drop curtain"
        );
        assert!(
            !es.overlay.text_input_open && es.overlay.password_gen.is_none(),
            "BLK10-EXT-02: Explorer cmd {cmd} must be blocked under curtain"
        );
    }

    // (c) Post-WA_CLICKACTIVE click directly over hidden toolbar (`btn_create` area) must ONLY
    // Clicking `btn_create` (outside CTA) keeps curtain ARMED without opening popovers (`EXT-FINAL-12`);
    // clicking the centered CTA dismisses curtain cleanly without triggering hidden overlays (`BLK10-EXT-02`).
    let mut ecr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client bounds and DPI of live Explorer HWND.
    let edpi = unsafe {
        let _ = GetClientRect(eh, ptr::from_mut(&mut ecr));
        GetDpiForWindow(eh)
    }
    .max(96);
    let er = compute_fluent_explorer_rects(
        ecr.right - ecr.left,
        ecr.bottom - ecr.top,
        edpi,
        ExplorerLayoutInput::new(ExplorerLayoutInput::TREE_VISIBLE),
    );
    click_point(
        eh,
        (er.btn_create.left + er.btn_create.right) / 2,
        (er.btn_create.top + er.btn_create.bottom) / 2,
    );
    let es_off_cta = exp.snapshot();
    assert!(
        es_off_cta.session.curtain_active,
        "EXT-FINAL-12: clicking btn_create outside CTA must keep Explorer curtain active"
    );
    assert!(
        !exp.has_open_popup()
            && !es_off_cta.overlay.text_input_open
            && es_off_cta.overlay.password_gen.is_none(),
        "BLK10-EXT-02: off-CTA click must not click-through to hidden overlays"
    );
    let e_cta = compute_overlay_cta_rect(ecr, edpi, true);
    let (ecx, ecy) = rect_center(e_cta);
    click_point(eh, ecx, ecy);
    let es_click = exp.snapshot();
    assert!(
        !es_click.session.curtain_active,
        "explicit click on curtained Explorer CTA button dismisses curtain"
    );
    assert!(
        !es_click.overlay.text_input_open && es_click.overlay.password_gen.is_none(),
        "BLK10-EXT-02: CTA click must not click-through to hidden overlays"
    );

    // (d) Re-engage curtain; dismissing with VK_SPACE + paired WM_CHAR(0x20) must swallow `' '`!
    // SAFETY: Dispatches WA_INACTIVE followed by paired WM_KEYDOWN(VK_SPACE) + WM_CHAR(' ').
    unsafe {
        let _ = SendMessageW(eh, WM_ACTIVATE, WA_INACTIVE as WPARAM, 0);
        assert!(exp.snapshot().session.curtain_active);
        let _ = SendMessageW(eh, WM_KEYDOWN, usize::from(VK_SPACE), 0);
        let _ = SendMessageW(eh, WM_CHAR, 0x20, 0);
    }
    let es_after = exp.snapshot();
    assert!(!es_after.session.curtain_active);
    assert!(
        es_after.view.row_count >= 1,
        "BLK10-EXT-02: swallowed VK_SPACE WM_CHAR(' ') must NOT filter out all rows in search"
    );

    // (e) BTN_LOCK_SESSION IS still permitted under curtain.
    // SAFETY: Engages curtain via WA_INACTIVE.
    unsafe {
        let _ = SendMessageW(eh, WM_ACTIVATE, WA_INACTIVE as WPARAM, 0);
    }
    assert!(exp.snapshot().session.curtain_active);
    exp.click_command(explorer_cmd::BTN_LOCK_SESSION);
    assert!(
        exp.snapshot().session.keyring.locked,
        "BLK10-EXT-02: BTN_LOCK_SESSION must remain allowed under Explorer curtain"
    );
    exp.panic_close();

    // --- 2. Viewer: WM_COMMAND, mid-drag WM_MOUSEMOVE, and VK_SPACE -> WM_CHAR(' ') in edit mode ---
    let mut vcfg = SecureViewerConfig::new(note_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    vcfg.show_window = false;
    vcfg.start_in_edit_mode = true;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");
    let vh = viewer.hwnd();
    assert!(viewer.snapshot().doc.edit_mode);
    assert_eq!(viewer.document_text_zeroizing().as_str(), orig_body);

    // Begin a mouse drag on the text canvas, then engage curtain via WA_INACTIVE.
    let mut vcr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and dispatches LBUTTONDOWN + WA_INACTIVE + MOUSEMOVE.
    unsafe {
        let _ = GetClientRect(vh, ptr::from_mut(&mut vcr));
        let lp_start = (((vcr.bottom / 2) & 0xFFFF) << 16) | (120 & 0xFFFF);
        let lp_move = (((vcr.bottom / 2) & 0xFFFF) << 16) | (260 & 0xFFFF);
        let _ = SendMessageW(vh, WM_LBUTTONDOWN, 1, lp_start as LPARAM);
        let _ = SendMessageW(vh, WM_ACTIVATE, WA_INACTIVE as WPARAM, 0);
        let _ = SendMessageW(vh, WM_MOUSEMOVE, 1, lp_move as LPARAM);
    }
    assert!(viewer.snapshot().privacy.curtain_active);

    // WM_COMMAND (BTN_COPY, BTN_FIND, BTN_PASSGEN) must be blocked under curtain.
    for cmd in [
        viewer_cmd::BTN_COPY,
        viewer_cmd::BTN_FIND,
        viewer_cmd::BTN_PASSGEN,
    ] {
        viewer.click_command(cmd);
        let vs = viewer.snapshot();
        assert!(
            vs.privacy.curtain_active,
            "BLK10-EXT-02: Viewer cmd {cmd} must not drop curtain"
        );
        assert!(!vs.clipboard.active && !vs.search_open && vs.password_gen.is_none());
    }

    // Dismissing curtain with VK_SPACE + paired WM_CHAR(' ') in edit mode must NOT insert a space!
    // SAFETY: Dispatches paired WM_KEYDOWN(VK_SPACE) + WM_CHAR(' ') on live Viewer HWND.
    unsafe {
        let _ = SendMessageW(vh, WM_KEYDOWN, usize::from(VK_SPACE), 0);
        let _ = SendMessageW(vh, WM_CHAR, 0x20, 0);
    }
    assert!(!viewer.snapshot().privacy.curtain_active);
    assert_eq!(
        viewer.document_text_zeroizing().as_str(),
        orig_body,
        "BLK10-EXT-02: VK_SPACE dismiss must NOT inject space character into editable Viewer text"
    );
    assert!(!viewer.snapshot().doc.dirty);

    // BTN_PANIC_CLOSE IS still allowed under curtain.
    // SAFETY: Engages curtain via WA_INACTIVE.
    unsafe {
        let _ = SendMessageW(vh, WM_ACTIVATE, WA_INACTIVE as WPARAM, 0);
    }
    assert!(viewer.snapshot().privacy.curtain_active);
    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(
        viewer.snapshot().closed,
        "BLK10-EXT-02: BTN_PANIC_CLOSE must remain allowed under Viewer curtain"
    );
}

#[test]
fn blk10_ext03_secure_field_paste_accepts_clipboard_and_preserves_kernel_copy() {
    const CF_UNICODETEXT_FMT: u32 = 13;
    const CANARY: &str = "BLK10_EXT03_PASTE_CANARY_9911";

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");

    // Put UTF-16 canary on the Windows clipboard using `OpenClipboard(NULL)` (matching
    // `copy_protected_utf8` and external password managers so `user32` does not cache a
    // single owner-bound `HGLOBAL` across calls).
    let utf16: Vec<u16> = CANARY.encode_utf16().chain(core::iter::once(0)).collect();
    let byte_len = utf16.len() * core::mem::size_of::<u16>();
    // SAFETY: Standard Win32 clipboard write of UTF-16 canary for live WM_PASTE test.
    unsafe {
        assert_ne!(OpenClipboard(ptr::null_mut()), 0, "OpenClipboard failed");
        let _ = EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        assert!(!hmem.is_null());
        let dst = GlobalLock(hmem).cast::<u16>();
        assert!(!dst.is_null());
        ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
        let _ = GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT_FMT, hmem).is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            panic!("SetClipboardData failed");
        }
        let _ = CloseClipboard();

        let pw_hwnd = GetDlgItem(app.hwnd(), i32::from(control_id::FIELD_PASSWORD));
        let cf_hwnd = GetDlgItem(app.hwnd(), i32::from(control_id::FIELD_CONFIRM));
        assert!(!pw_hwnd.is_null() && !cf_hwnd.is_null());
        let _ = SendMessageW(pw_hwnd, WM_PASTE, 0, 0);
        let _ = SendMessageW(cf_hwnd, WM_PASTE, 0, 0);
    }

    let snap = app.snapshot().expect("snapshot");
    assert_eq!(
        snap.password_byte_len,
        CANARY.len(),
        "SecurePasswordField must paste exact canary length"
    );
    assert_eq!(
        snap.confirm_byte_len,
        CANARY.len(),
        "Second WM_PASTE into confirm field must also succeed after client HGLOBAL scrub"
    );

    // Kernel clipboard must still contain the canary intact (only our client copy was scrubbed).
    // SAFETY: Reads back kernel clipboard to confirm non-destructive client-side scrub, then clears.
    unsafe {
        assert_ne!(OpenClipboard(ptr::null_mut()), 0);
        let hdata = GetClipboardData(CF_UNICODETEXT_FMT);
        assert!(!hdata.is_null(), "kernel clipboard must remain intact");
        let ptr_u16 = GlobalLock(hdata).cast::<u16>();
        assert!(!ptr_u16.is_null());
        let slice = core::slice::from_raw_parts(ptr_u16, CANARY.len());
        let read_back = String::from_utf16_lossy(slice);
        let _ = GlobalUnlock(hdata);
        let _ = EmptyClipboard();
        let _ = CloseClipboard();
        assert_eq!(read_back, CANARY);
    }
    app.close();
}

#[test]
fn blk10_ext05_viewer_clear_clipboard_keeps_receipt_armed_when_clipboard_locked() {
    use std::sync::mpsc;
    use std::thread;

    let work = tempdir().expect("tempdir");
    let pw = b"ClipLockRetry!2026";
    let note = work.path().join("clip_retry.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"CLIPBOARD_RETRY_SECRET_BODY", &note, pw, true, None)
        .expect("enc");

    let mut vcfg = SecureViewerConfig::new(note, LockedBytes::from_slice(pw), ThemeMode::Light);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");

    viewer.click_command(viewer_cmd::BTN_COPY);
    assert!(
        viewer.snapshot().clipboard.active,
        "BTN_COPY must arm clipboard_receipt"
    );

    // Hold the Win32 clipboard lock on a second thread so the UI thread's `OpenClipboard` fails.
    let (locked_tx, locked_rx) = mpsc::channel::<bool>();
    let (unlock_tx, unlock_rx) = mpsc::channel::<()>();
    let holder = thread::spawn(move || {
        // Retry briefly in case a transient OS clipboard listener holds the lock right after BTN_COPY.
        let mut ok = false;
        for _ in 0..50 {
            // SAFETY: Opens clipboard on background thread with NULL HWND to simulate contention.
            if unsafe { OpenClipboard(ptr::null_mut()) != 0 } {
                ok = true;
                break;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = locked_tx.send(ok);
        let _ = unlock_rx.recv();
        if ok {
            // SAFETY: Releases clipboard lock acquired above.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    });

    assert!(
        locked_rx.recv().expect("lock signal"),
        "helper thread must acquire clipboard lock"
    );

    viewer.click_command(viewer_cmd::BTN_CLEAR_CLIP);
    let snap_locked = viewer.snapshot();
    assert!(
        snap_locked.clipboard.active,
        "BLK10-EXT-05: clipboard_receipt MUST stay armed when OpenClipboard fails"
    );
    assert_eq!(
        snap_locked.banner_tone,
        BannerTone::Warning,
        "BLK10-EXT-05: failed BTN_CLEAR_CLIP must surface Warning banner, never false Success"
    );

    // Release clipboard lock and verify retry now succeeds cleanly.
    let _ = unlock_tx.send(());
    holder.join().expect("join clipboard holder");

    viewer.click_command(viewer_cmd::BTN_CLEAR_CLIP);
    let snap_cleared = viewer.snapshot();
    assert!(
        !snap_cleared.clipboard.active,
        "BLK10-EXT-05: retry BTN_CLEAR_CLIP after unlock must clear receipt cleanly"
    );
    viewer.panic_close();
}

#[test]
fn blk11b_ext12_all_four_windows_handle_queryendsession_endsession_and_logoff() {
    let work = tempdir().expect("tempdir");
    let pw = b"Ext12-Logoff-Secret!2026";
    let note = work.path().join("ext12.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"EXT12_SECRET_PAYLOAD", &note, pw, true, None).expect("enc");

    // 1. Main Window: WM_QUERYENDSESSION==1, WTS_SESSION_LOGOFF & WM_ENDSESSION wipe passwords.
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create Main");
    app.type_password("MainSecret123!");
    assert!(app.snapshot().expect("snap").password_byte_len > 0);
    // SAFETY: Dispatches session query/logoff/endsession on live Main HWND.
    unsafe {
        assert_eq!(SendMessageW(app.hwnd(), WM_QUERYENDSESSION, 0, 0), 1);
        let _ = SendMessageW(
            app.hwnd(),
            WM_WTSSESSION_CHANGE,
            WTS_SESSION_LOGOFF_EVENT,
            0,
        );
    }
    assert_eq!(
        app.snapshot().expect("snap").password_byte_len,
        0,
        "EXT-12: Main Window must wipe passwords on WTS_SESSION_LOGOFF"
    );
    app.type_password("MainSecret456!");
    // SAFETY: Dispatches WM_ENDSESSION(TRUE) on live Main HWND.
    unsafe {
        let _ = SendMessageW(app.hwnd(), WM_ENDSESSION, 1, 0);
    }
    assert_eq!(
        app.snapshot().expect("snap").password_byte_len,
        0,
        "EXT-12: Main Window must wipe passwords on WM_ENDSESSION"
    );
    app.close();

    // 2. Companion Window: WM_QUERYENDSESSION==1, WTS_SESSION_LOGOFF & WM_ENDSESSION wipe password.
    let vault_slot = Rc::new(RefCell::new(None));
    let comp = CompanionWindow::create(vault_slot, note.clone(), ThemeMode::Light, false)
        .expect("create Companion");
    comp.type_password("CompSecret123!");
    assert!(comp.password_byte_len() > 0);
    // SAFETY: Dispatches WM_QUERYENDSESSION & WTS_SESSION_LOGOFF on live Companion HWND.
    unsafe {
        assert_eq!(SendMessageW(comp.hwnd(), WM_QUERYENDSESSION, 0, 0), 1);
        let _ = SendMessageW(
            comp.hwnd(),
            WM_WTSSESSION_CHANGE,
            WTS_SESSION_LOGOFF_EVENT,
            0,
        );
    }
    assert_eq!(
        comp.password_byte_len(),
        0,
        "EXT-12: Companion must wipe password on WTS_SESSION_LOGOFF"
    );
    comp.type_password("CompSecret456!");
    // SAFETY: Dispatches WM_ENDSESSION(TRUE) on live Companion HWND.
    unsafe {
        let _ = SendMessageW(comp.hwnd(), WM_ENDSESSION, 1, 0);
    }
    assert_eq!(
        comp.password_byte_len(),
        0,
        "EXT-12: Companion must wipe password on WM_ENDSESSION"
    );
    comp.close();

    // 3. Explorer Window: WM_QUERYENDSESSION==1, WTS_SESSION_LOGOFF & WM_ENDSESSION lock session.
    let mut ecfg = SecureExplorerConfig::new(
        work.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    ecfg.show_window = false;
    let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer");
    assert!(!exp.snapshot().session.keyring.locked);
    // SAFETY: Dispatches WM_QUERYENDSESSION & WTS_SESSION_LOGOFF on live Explorer HWND.
    unsafe {
        assert_eq!(SendMessageW(exp.hwnd(), WM_QUERYENDSESSION, 0, 0), 1);
        let _ = SendMessageW(
            exp.hwnd(),
            WM_WTSSESSION_CHANGE,
            WTS_SESSION_LOGOFF_EVENT,
            0,
        );
    }
    assert!(
        exp.snapshot().session.keyring.locked,
        "EXT-12: Explorer must lock session and wipe keyring on WTS_SESSION_LOGOFF"
    );
    exp.panic_close();

    // 4. Viewer Window: WM_QUERYENDSESSION==1 & WM_ENDSESSION(TRUE) closes & wipes viewer.
    let mut vcfg = SecureViewerConfig::new(note, LockedBytes::from_slice(pw), ThemeMode::Light);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");
    // SAFETY: Dispatches WM_QUERYENDSESSION & WM_ENDSESSION(TRUE) on live Viewer HWND.
    unsafe {
        assert_eq!(SendMessageW(viewer.hwnd(), WM_QUERYENDSESSION, 0, 0), 1);
        let _ = SendMessageW(viewer.hwnd(), WM_ENDSESSION, 1, 0);
    }
    assert!(
        viewer.snapshot().closed,
        "EXT-12: Viewer must wipe and close on WM_ENDSESSION(TRUE)"
    );
    viewer.panic_close();
}

#[test]
fn blk11b_ext13_archive_gallery_loader_and_saver_reject_while_explorer_busy() {
    let work = tempdir().expect("tempdir");
    let pw = b"Ext13-BusyGuard!2026";
    let zip_bytes = build_zip_in_memory(
        &[
            ("01_first.txt", b"FIRST_DOC"),
            ("02_second.txt", b"SECOND_DOC"),
        ],
        true,
    )
    .expect("zip");
    let vault_zip = work.path().join("ext13_vault.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &vault_zip, pw, true, None).expect("enc zip");
    let extract_dest = work.path().join("should_not_extract.txt");

    let child_hwnd_slot: Rc<RefCell<HWND>> = Rc::new(RefCell::new(ptr::null_mut()));
    let hook_ran = Rc::new(RefCell::new(false));
    let child_hwnd_cb = Rc::clone(&child_hwnd_slot);
    let hook_ran_cb = Rc::clone(&hook_ran);

    let mut ecfg =
        SecureExplorerConfig::new(vault_zip, LockedBytes::from_slice(pw), ThemeMode::Light);
    ecfg.show_window = false;
    ecfg.confirm_prompt = Some(Box::new(move |_title, _body| {
        // Inside Explorer confirm modal (`modal_depth > 0` => `is_busy_for_mutations() == true`):
        // Both gallery sibling switch (`VK_RIGHT`) AND atomic ZIP save (`BTN_SAVE`) must hit
        // the `EXT-13` busy guard cleanly without panicking or rewriting the archive.
        let vhwnd = *child_hwnd_cb.borrow();
        assert!(!vhwnd.is_null(), "child Viewer HWND must be open");
        // SAFETY: Dispatches live `VK_RIGHT` and `BTN_SAVE` to child Viewer while Explorer is modal-busy.
        unsafe {
            let _ = SendMessageW(vhwnd, WM_KEYDOWN, usize::from(VK_RIGHT), 0);
            let _ = SendMessageW(vhwnd, WM_COMMAND, usize::from(viewer_cmd::BTN_SAVE), 0);
        }
        *hook_ran_cb.borrow_mut() = true;
        false
    }));
    let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer");
    assert!(exp.snapshot().view.in_archive);

    // Open `01_first.txt` in child Viewer, switch to Edit mode, and dirty the document.
    exp.activate_row(0);
    let vhwnd = exp.viewer_hwnd().expect("child viewer HWND");
    *child_hwnd_slot.borrow_mut() = vhwnd;
    exp.viewer_click_command(viewer_cmd::BTN_EDIT);
    exp.viewer_send_char('!');
    assert!(
        exp.viewer_snapshot().expect("vs").doc.dirty,
        "child Viewer must be dirty before modal busy check"
    );

    // Trigger Explorer extract confirm modal (`modal_depth == 1`) -> fires callback above.
    assert!(
        !exp.start_extract_selected_to_path(&extract_dest),
        "declined extract confirmation must not spawn worker"
    );
    assert!(*hook_ran.borrow(), "EXT-13 modal hook must have executed");
    assert!(
        !extract_dest.exists(),
        "declined extract must write 0 bytes to disk"
    );
    let vs_busy = exp.viewer_snapshot().expect("viewer still alive");
    assert_eq!(
        vs_busy.sibling_index, 0,
        "EXT-13: gallery loader must refuse sibling switch while Explorer is busy"
    );
    assert!(
        vs_busy.doc.dirty,
        "EXT-13: gallery saver must refuse TFS2 ZIP mutation while Explorer is busy"
    );
    let cur_lang = pccryptor_gui::i18n_gui::active_lang();
    assert!(
        vs_busy.banner_text == pccryptor_gui::i18n_gui::explorer_ui::exp_cb_busy_save(cur_lang)
            || vs_busy.banner_text
                == pccryptor_gui::i18n_gui::explorer_ui::exp_cb_busy_switch(cur_lang),
        "EXT-13: child Viewer must surface localized busy-guard error (got: {})",
        vs_busy.banner_text
    );

    // Once Explorer modal unwinds (`modal_depth == 0`), saving the dirty RAM doc succeeds cleanly!
    exp.viewer_click_command(viewer_cmd::BTN_SAVE);
    let vs_saved = exp.viewer_snapshot().expect("viewer after save");
    assert!(
        !vs_saved.doc.dirty,
        "After Explorer modal closes, atomic TFS2 ZIP save must succeed cleanly (banner={})",
        vs_saved.banner_text
    );
    exp.panic_close();
}

#[test]
fn blk11b_ext14_viewer_panic_close_works_during_active_modal_depth() {
    let work = tempdir().expect("tempdir");
    let pw = b"Ext14-ModalPanic!2026";
    let note = work.path().join("ext14_dirty.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"Initial content", &note, pw, true, None).expect("enc");

    let mut vcfg = SecureViewerConfig::new(note, LockedBytes::from_slice(pw), ThemeMode::Light);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('X');
    assert!(
        viewer.snapshot().doc.dirty,
        "Viewer must be dirty to trigger confirm modal"
    );

    let vhwnd = viewer.hwnd();
    let panic_sent = Rc::new(RefCell::new(false));
    let panic_sent_cb = Rc::clone(&panic_sent);
    viewer.set_confirm_prompt(Some(Box::new(move |_title, _body| {
        // Inside confirm callback `modal_depth > 0`: trigger `BTN_PANIC_CLOSE` via `WM_COMMAND`.
        // SAFETY: Dispatches `BTN_PANIC_CLOSE` on live viewer HWND while `modal_depth > 0`.
        unsafe {
            let _ = SendMessageW(
                vhwnd,
                WM_COMMAND,
                usize::from(viewer_cmd::BTN_PANIC_CLOSE),
                0,
            );
        }
        *panic_sent_cb.borrow_mut() = true;
        false
    })));

    // Trigger dirty-discard confirm modal via `WM_CLOSE`; callback fires `BTN_PANIC_CLOSE` mid-modal.
    viewer.send_wm_close();
    viewer.pump_pending_messages();
    assert!(*panic_sent.borrow(), "confirm callback must have fired");
    assert!(
        viewer.snapshot().closed,
        "EXT-14: BTN_PANIC_CLOSE during modal_depth > 0 must mark deferred close and close cleanly"
    );
    viewer.panic_close();
}

#[test]
fn blk11b_blk10_ext09_and_ext19_explorer_dpichanged_applies_rect_and_alt_f4_forwards() {
    let work = tempdir().expect("tempdir");
    let pw = b"Ext09-Ext19-Dpi!2026";
    let note = work.path().join("dpi_item.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"DPI_TEST", &note, pw, true, None).expect("enc");

    let mut ecfg = SecureExplorerConfig::new(
        work.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    ecfg.show_window = false;
    let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer");
    let hwnd = exp.hwnd();

    // BLK10-EXT-09: Send WM_DPICHANGED with explicit OS-suggested RECT and verify SetWindowPos applied it.
    // On 1024x768 headless CI runners (SM_CYMAXTRACK ~ 788), 144 DPI scales EXPLORER_MIN_H (540px at 96 DPI)
    // to ~866px outer height (> SM_CYMAXTRACK), so Win32 clamps height to min_h regardless of suggested.bottom.
    // Use 120 DPI (125%, min_h ~ 723px < 760px < 788px) on compact virtual monitors and 144 DPI (1320x920)
    // on standard desktop displays so SetWindowPos always applies the exact OS-suggested RECT.
    let mut initial = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries initial Explorer outer window rect and OS tracking limits.
    let (max_track_w, max_track_h) = unsafe {
        assert_ne!(GetWindowRect(hwnd, ptr::from_mut(&mut initial)), 0);
        (
            GetSystemMetrics(SM_CXMAXTRACK),
            GetSystemMetrics(SM_CYMAXTRACK),
        )
    };
    let compact_display = max_track_h > 0 && max_track_h < 960;
    let target_dpi: usize = if compact_display { 120 } else { 144 };
    let mut target_w = if max_track_w > 0 {
        1320.min(max_track_w - 40).max(FLUENT_EXPLORER_MIN_W)
    } else {
        1320
    };
    let mut target_h = if compact_display {
        (max_track_h - 24).max(FLUENT_EXPLORER_MIN_H)
    } else if max_track_h > 0 {
        920.min(max_track_h - 40).max(FLUENT_EXPLORER_MIN_H)
    } else {
        920
    };
    if target_w == rect_w(initial) {
        target_w = if target_w - 20 >= FLUENT_EXPLORER_MIN_W {
            target_w - 20
        } else {
            target_w + 20
        };
    }
    if target_h == rect_h(initial) {
        target_h = if max_track_h <= 0 || target_h + 12 <= max_track_h - 8 {
            target_h + 12
        } else {
            target_h - 12
        };
    }
    let wparam = (target_dpi << 16) | target_dpi;
    let suggested = RECT {
        left: 80,
        top: 60,
        right: 80 + target_w,
        bottom: 60 + target_h,
    };
    // SAFETY: Dispatches `WM_DPICHANGED` with valid stack `RECT` pointer.
    unsafe {
        let _ = SendMessageW(
            hwnd,
            WM_DPICHANGED,
            wparam,
            ptr::from_ref(&suggested) as LPARAM,
        );
    }
    let mut actual = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries live Explorer outer window rect.
    unsafe {
        assert_ne!(GetWindowRect(hwnd, ptr::from_mut(&mut actual)), 0);
    }
    assert_ne!(
        (rect_w(actual), rect_h(actual)),
        (rect_w(initial), rect_h(initial)),
        "BLK10-EXT-09: Explorer WM_DPICHANGED test must exercise an actual resize"
    );
    assert_eq!(
        (rect_w(actual), rect_h(actual)),
        (rect_w(suggested), rect_h(suggested)),
        "BLK10-EXT-09: Explorer WM_DPICHANGED must apply OS-suggested RECT via SetWindowPos"
    );

    // BLK10-EXT-19: Unhandled WM_SYSKEYDOWN Alt+F4 must forward to DefWindowProcW -> SC_CLOSE -> WM_CLOSE.
    // Win32 DefWindowProcW translates WM_SYSKEYDOWN(VK_F4) to WM_SYSCOMMAND(SC_CLOSE) only when
    // WS_VISIBLE is set, so show the window strictly off-screen with SW_SHOWNOACTIVATE (0 desktop flash).
    // Bit 29 = KF_ALTDOWN (`0x2000_0000`), scan code F4 = `0x3E`.
    let alt_f4_lparam: LPARAM = 0x203E_0001;
    // SAFETY: Moves Explorer HWND off-screen, marks visible & thread-active, and dispatches Alt+F4.
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            ptr::null_mut(),
            -30_000,
            -30_000,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        let _ = SetActiveWindow(hwnd);
        let _ = SendMessageW(hwnd, WM_SYSKEYDOWN, usize::from(VK_F4), alt_f4_lparam);
    }
    exp.pump_pending_messages();
    // SAFETY: After Alt+F4 forwards through DefWindowProcW -> SC_CLOSE -> WM_CLOSE -> DestroyWindow.
    let still_alive = unsafe { IsWindow(hwnd) != 0 };
    assert!(
        !still_alive,
        "BLK10-EXT-19: Explorer must forward Alt+F4 WM_SYSKEYDOWN to DefWindowProcW -> SC_CLOSE -> DestroyWindow"
    );
    exp.panic_close();
}

#[test]
fn blk11b_blk10_ext10_viewer_lbuttondblclk_routes_to_passgen_and_privacy_popover() {
    let work = tempdir().expect("tempdir");
    let pw = b"Ext10-DblClk!2026";
    let zip_bytes = build_zip_in_memory(&[("entry1.txt", b"ZIP_ENTRY_ONE")], true).expect("zip");
    let zip_tfs2 = work.path().join("dblclk_vault.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &zip_tfs2, pw, true, None).expect("enc");

    let mut vcfg = SecureViewerConfig::new(zip_tfs2, LockedBytes::from_slice(pw), ThemeMode::Light);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");
    let hwnd = viewer.hwnd();
    let mut client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries live Viewer client rect.
    let dpi = unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
        GetDpiForWindow(hwnd).max(96)
    };

    // 1. Open PasswordGenOverlay over ZipBrowser and send WM_LBUTTONDBLCLK on `len_plus`.
    viewer.open_password_generator();
    let pg_layout = compute_password_gen_layout(client, dpi, false);
    let plus_x = (pg_layout.len_plus.left + pg_layout.len_plus.right) / 2;
    let plus_y = (pg_layout.len_plus.top + pg_layout.len_plus.bottom) / 2;
    let lp_plus = pack_xy(plus_x, plus_y);
    // SAFETY: Dispatches `WM_LBUTTONDBLCLK` over `PasswordGenOverlay` `len_plus`.
    unsafe {
        let _ = SendMessageW(hwnd, WM_LBUTTONDBLCLK, 0, lp_plus);
    }
    let snap_after_pg = viewer.snapshot();
    assert!(
        snap_after_pg.password_gen.is_some(),
        "BLK10-EXT-10: WM_LBUTTONDBLCLK over PasswordGenOverlay must NOT fall through to ZipBrowser and destroy modal"
    );
    // Dismiss PasswordGenOverlay via Esc.
    viewer.send_keydown(VK_ESCAPE);
    assert!(viewer.snapshot().password_gen.is_none());

    // 2. Open PrivacyPopover via clicking `btn_privacy` and double-click `row_topmost`.
    let r = compute_fluent_viewer_rects(
        rect_w(client),
        rect_h(client),
        dpi,
        ViewerLayoutInput::new(
            ViewerLayoutInput::CAN_COPY
                | ViewerLayoutInput::CAN_FIND
                | ViewerLayoutInput::CONTEXT_BAR_VISIBLE,
        ),
        &[
            ViewerCtxBtn::shown("Открыть файл", true, true),
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
            ViewerCtxBtn::hidden(),
        ],
    );
    let priv_lp = pack_xy(
        (r.btn_privacy.left + r.btn_privacy.right) / 2,
        (r.btn_privacy.top + r.btn_privacy.bottom) / 2,
    );
    // SAFETY: Opens PrivacyPopover via click on `btn_privacy`.
    unsafe {
        let _ = SendMessageW(hwnd, WM_LBUTTONDOWN, 0, priv_lp);
    }
    assert!(viewer.has_open_popup(), "PrivacyPopover must be open");
    let pop = compute_viewer_privacy_popover(&r, dpi);
    let tm_lp = pack_xy(
        (pop.row_topmost.left + pop.row_topmost.right) / 2,
        (pop.row_topmost.top + pop.row_topmost.bottom) / 2,
    );
    let topmost_before = viewer.snapshot().privacy.topmost;
    // SAFETY: Dispatches `WM_LBUTTONDBLCLK` on `row_topmost` inside PrivacyPopover.
    unsafe {
        let _ = SendMessageW(hwnd, WM_LBUTTONDBLCLK, 0, tm_lp);
    }
    assert_ne!(
        viewer.snapshot().privacy.topmost,
        topmost_before,
        "BLK10-EXT-10: WM_LBUTTONDBLCLK inside PrivacyPopover must toggle row_topmost instead of falling through"
    );
    assert!(
        viewer.has_open_popup(),
        "PrivacyPopover toggle click must keep popover open"
    );
    viewer.panic_close();
}

#[test]
fn blk11b_blk10_ext11_explorer_open_tfs2_zip_mutation_stops_background_audit_cleanly() {
    let work = tempdir().expect("tempdir");
    let pw = b"Ext11-AuditRace!2026";
    // Create a vault directory with several files + a target `.zip.tfs2` so audit runs concurrently.
    for idx in 0..8 {
        let f = work.path().join(format!("pad_{idx}.txt.tfs2"));
        encrypt_bytes_to_tfs2_atomic(&vec![b'A'; 16 * 1024], &f, pw, true, None).expect("pad enc");
    }
    let zip_bytes = build_zip_in_memory(
        &[("keep.txt", b"KEEP_ME"), ("remove.txt", b"REMOVE_ME")],
        true,
    )
    .expect("zip");
    let vault_zip = work.path().join("race_target.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &vault_zip, pw, true, None).expect("zip enc");

    let mut ecfg = SecureExplorerConfig::new(
        work.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    ecfg.show_window = false;
    let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer");

    // Start background integrity audit so `BackgroundAuditHandle` opens read handles on disk files.
    exp.start_background_audit();

    // Immediately open `race_target.zip.tfs2`, select `remove.txt`, and mutate (delete entry).
    let rows = exp.row_display_names_zeroizing();
    let zip_idx = rows
        .iter()
        .position(|r| r.as_str().contains("race_target.zip.tfs2"))
        .expect("vault zip row");
    exp.select_row(zip_idx);
    exp.activate_selected();
    assert!(
        exp.snapshot().view.in_archive,
        "Explorer must open .zip.tfs2"
    );

    let inner_rows = exp.row_display_names_zeroizing();
    let rm_idx = inner_rows
        .iter()
        .position(|r| r.as_str().contains("remove.txt"))
        .expect("remove.txt row");
    exp.select_row(rm_idx);
    exp.click_command(explorer_cmd::BTN_DELETE);
    assert!(
        exp.snapshot().overlay.delete_confirm_open,
        "BTN_DELETE must open delete confirmation overlay"
    );
    exp.confirm_active_delete();

    let final_snap = exp.snapshot();
    let final_rows = exp.row_display_names_zeroizing();
    assert!(
        !final_rows.iter().any(|r| r.as_str().contains("remove.txt")),
        "BLK10-EXT-11: atomic .zip.tfs2 mutation must succeed without ERROR_ACCESS_DENIED while audit is running (banner={})",
        final_snap.banner_text
    );
    assert!(
        final_rows.iter().any(|r| r.as_str().contains("keep.txt")),
        "keep.txt must remain intact after atomic TFS2 ZIP rebuild"
    );
    exp.panic_close();
}

#[test]
fn blk11b_dec009_split_screen_all_four_windows_snap_compact_scroll_gdi_zero_leak_and_input_preserved(
) {
    let work = tempdir().expect("tempdir");
    let pw = b"Dec009-SplitScreen!2026";
    let note = work.path().join("split_note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"Initial split-screen document body", &note, pw, true, None)
        .expect("enc");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create Main");
    app.set_source_path(&note);
    app.type_password("MainLiveInput!42");

    let vault_slot = Rc::new(RefCell::new(None));
    let comp = CompanionWindow::create(vault_slot, note.clone(), ThemeMode::Light, false)
        .expect("create Companion");
    comp.type_password("CompLiveInput!42");

    let mut ecfg = SecureExplorerConfig::new(
        work.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    ecfg.show_window = false;
    let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer");
    exp.set_search_query("split_note");

    let mut vcfg =
        SecureViewerConfig::new(note.clone(), LockedBytes::from_slice(pw), ThemeMode::Light);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('!');
    assert!(viewer.snapshot().doc.dirty);

    let wins: [&dyn CapturableWindow; 4] = [&app, &comp, &exp, &viewer];
    let sizes: [(i32, i32); 6] = [
        (680, 580),  // 25% compact / narrow split-screen
        (960, 760),  // 50/50 left-right Snap
        (820, 580),  // 50/50 top-bottom Snap
        (1140, 820), // Wide desktop
        (680, 580),  // Compact again (divider drag)
        (960, 880),  // Final 50/50 Snap
    ];

    // Warm-up paint before capturing GDI/USER baseline.
    for win in wins {
        let _ = capture_window_bgra(win);
    }
    // SAFETY: Standard Win32 process handle + GDI/USER handle count query.
    let (gdi_before, user_before) = unsafe {
        let proc = GetCurrentProcess();
        (
            GetGuiResources(proc, GR_GDIOBJECTS),
            GetGuiResources(proc, GR_USEROBJECTS),
        )
    };

    // Execute 6 live Snap/divider-drag resize + vertical scroll + focus-loss + paint cycles.
    for &(w, h) in &sizes {
        for win in wins {
            let hwnd = win.win_hwnd();
            // SAFETY: Live `SetWindowPos` resize, vertical scroll, focus-loss, and paint on live HWNDs.
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    ptr::null_mut(),
                    0,
                    0,
                    w,
                    h,
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
                let _ = SendMessageW(
                    hwnd,
                    WM_VSCROLL,
                    usize::try_from(SB_LINEDOWN).unwrap_or(1),
                    0,
                );
                let _ = SendMessageW(hwnd, WM_VSCROLL, usize::try_from(SB_TOP).unwrap_or(6), 0);
                let _ = SendMessageW(
                    hwnd,
                    WM_ACTIVATE,
                    usize::try_from(WA_INACTIVE).unwrap_or(0),
                    0,
                );
            }
            let (pw_px, ph_px, _) = capture_window_bgra(win);
            assert!(
                pw_px > 0 && ph_px > 0,
                "Window painted empty frame at {w}x{h}"
            );
        }
    }

    // SAFETY: Re-measure GDI/USER handle counts after 6 full divider-drag cycles across all 4 windows.
    let (gdi_after, user_after) = unsafe {
        let proc = GetCurrentProcess();
        (
            GetGuiResources(proc, GR_GDIOBJECTS),
            GetGuiResources(proc, GR_USEROBJECTS),
        )
    };
    assert!(
        gdi_after <= gdi_before,
        "DEC-009 GDI handle leak across 6 split-screen resize cycles: before={gdi_before}, after={gdi_after}"
    );
    assert!(
        user_after <= user_before,
        "DEC-009 USER handle leak across 6 split-screen resize cycles: before={user_before}, after={user_after}"
    );

    // Verify ZERO lost active input/state across resize + focus loss on all 4 windows!
    assert_eq!(
        app.snapshot().expect("main snap").password_byte_len,
        "MainLiveInput!42".len(),
        "DEC-009: Main Window must preserve active password input across Snap resize & focus loss"
    );
    assert_eq!(
        app.source_path_text(),
        note,
        "DEC-009: Main Window must preserve source path across Snap resize & focus loss"
    );
    assert_eq!(
        comp.password_byte_len(),
        "CompLiveInput!42".len(),
        "DEC-009: Companion must preserve password input across Snap resize & focus loss"
    );
    assert_eq!(
        exp.snapshot().view.row_count,
        1,
        "DEC-009: Explorer must preserve search query & active location across Snap resize"
    );
    assert!(
        viewer.snapshot().doc.dirty,
        "DEC-009: Viewer must preserve unsaved RAM document edits across Snap resize & focus loss"
    );

    viewer.panic_close();
    exp.panic_close();
    comp.close();
    app.close();
}

#[test]
fn blk10_ext16_dqa07_all_four_windows_have_non_null_icons_and_zero_handle_leaks_across_dpi() {
    let dir = tempdir().expect("tempdir");
    let pw = b"Ext16Dqa07IconPass!2026";
    let sample = dir.path().join("icon_check.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"icon check payload", &sample, pw, true, None)
        .expect("encrypt sample");

    let assert_icons = |hwnd: HWND, label: &str, expect_wm_icon: bool| {
        // SAFETY: Queries live window and class icon handles without mutating ownership.
        unsafe {
            let wm_big = SendMessageW(hwnd, WM_GETICON, ICON_BIG as WPARAM, 0);
            let wm_sm = SendMessageW(hwnd, WM_GETICON, ICON_SMALL as WPARAM, 0);
            let cls_big = GetClassLongPtrW(hwnd, GCLP_HICON);
            let cls_sm = GetClassLongPtrW(hwnd, GCLP_HICONSM);
            assert!(
                wm_big != 0 || cls_big != 0,
                "BLK10-EXT-16 ({label}): missing big HICON (wm={wm_big}, cls={cls_big})"
            );
            assert!(
                wm_sm != 0 || cls_sm != 0,
                "BLK10-EXT-16 ({label}): missing small HICON (wm={wm_sm}, cls={cls_sm})"
            );
            if expect_wm_icon {
                assert_ne!(
                    wm_big, 0,
                    "BLK10-EXT-16 ({label}): WM_DPICHANGED must set non-null ICON_BIG"
                );
                assert_ne!(
                    wm_sm, 0,
                    "BLK10-EXT-16 ({label}): WM_DPICHANGED must set non-null ICON_SMALL"
                );
            }
        }
    };

    let run_cycle = |check_icons: bool| {
        let app = AppWindow::create(WindowConfig {
            initial_theme: ThemeMode::Light,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: None,
            shred_confirm_prompt: None,
        })
        .expect("create Main");
        let comp = CompanionWindow::create(
            Rc::new(RefCell::new(None)),
            sample.clone(),
            ThemeMode::Light,
            false,
        )
        .expect("create Companion");
        let mut ecfg = SecureExplorerConfig::new(
            dir.path().to_path_buf(),
            LockedBytes::from_slice(pw),
            ThemeMode::Dark,
        );
        ecfg.show_window = false;
        let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer");
        let mut vcfg =
            SecureViewerConfig::new(sample.clone(), LockedBytes::from_slice(pw), ThemeMode::Dark);
        vcfg.show_window = false;
        let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");

        let hwnds = [
            (app.hwnd(), "Main"),
            (comp.hwnd(), "Companion"),
            (exp.hwnd(), "Explorer"),
            (viewer.hwnd(), "Viewer"),
        ];
        for (h, lbl) in hwnds {
            if check_icons {
                assert_icons(h, lbl, false);
            }
            for dpi in [144u32, 96u32] {
                let mut r = RECT {
                    left: 0,
                    top: 0,
                    right: scale_px(960, dpi),
                    bottom: scale_px(700, dpi),
                };
                let wp = ((dpi as usize) << 16) | (dpi as usize);
                // SAFETY: Valid stack RECT pointer for synchronous WM_DPICHANGED.
                unsafe {
                    let _ = SendMessageW(h, WM_DPICHANGED, wp, ptr::from_mut(&mut r) as LPARAM);
                }
                if check_icons && dpi == 144 {
                    assert_icons(h, lbl, true);
                }
            }
        }

        viewer.panic_close();
        exp.panic_close();
        comp.close();
        app.close();
    };

    // Warm-up cycle initializes Win32 class/DWM caches.
    run_cycle(true);
    // SAFETY: Queries current process GDI/USER handle counts.
    let (gdi_before, user_before) = unsafe {
        let proc = GetCurrentProcess();
        (
            GetGuiResources(proc, GR_GDIOBJECTS),
            GetGuiResources(proc, GR_USEROBJECTS),
        )
    };
    for _ in 0..3 {
        run_cycle(true);
    }
    // SAFETY: Queries current process GDI/USER handle counts after 3 full 4-window DPI cycles.
    let (gdi_after, user_after) = unsafe {
        let proc = GetCurrentProcess();
        (
            GetGuiResources(proc, GR_GDIOBJECTS),
            GetGuiResources(proc, GR_USEROBJECTS),
        )
    };
    assert!(
        gdi_after <= gdi_before,
        "BLK10-EXT-16 D-QA-07: GDI handle leak across 4-window DPI cycles ({gdi_before} -> {gdi_after})"
    );
    assert!(
        user_after <= user_before,
        "BLK10-EXT-16 D-QA-07: USER handle leak across 4-window DPI cycles ({user_before} -> {user_after})"
    );
}

#[test]
fn blk10_ext16_kb10_02_live_explorer_blocks_pointer_wheel_and_context_menu_during_op_worker() {
    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("busy_vault");
    let out_dir = dir.path().join("busy_out");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&out_dir).expect("mkdir out");

    let pw = b"Ext16Kb1002BusyPass!2026";
    let big_enc = vault_dir.join("01_big.bin.tfs2");
    let other_enc = vault_dir.join("02_other.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(&vec![0x3Cu8; 32 * 1024 * 1024], &big_enc, pw, false, None)
        .expect("encrypt big");
    encrypt_bytes_to_tfs2_atomic(b"other row", &other_enc, pw, false, None).expect("encrypt other");

    let mut cfg =
        SecureExplorerConfig::new(vault_dir, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(|_, _| true));
    let exp = SecureExplorerWindow::create(cfg).expect("create Explorer");
    let eh = exp.hwnd();
    let mut cr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and DPI on live Explorer HWND.
    let dpi = unsafe {
        let _ = GetClientRect(eh, ptr::from_mut(&mut cr));
        GetDpiForWindow(eh)
    }
    .max(96);
    let rects = compute_fluent_explorer_rects(
        rect_w(cr),
        rect_h(cr),
        dpi,
        ExplorerLayoutInput::new(ExplorerLayoutInput::TREE_VISIBLE),
    );

    exp.select_row(0);
    let out_file = out_dir.join("busy_cancel.bin");
    assert!(exp.start_extract_selected_to_path(&out_file));
    assert!(
        exp.is_op_worker_running(),
        "BLK10-EXT-16 KB-10-02: 32 MiB extract worker must be active"
    );

    // Pointer clicks on Create/More/Security popovers, right-click context menu, and wheel MUST
    // all be blocked while `op_worker` is running (`KB-10-02`).
    for target_rc in [rects.btn_create, rects.btn_more, rects.btn_security] {
        let (tx, ty) = rect_center(target_rc);
        click_point(eh, tx, ty);
        assert!(
            !exp.has_open_popup(),
            "BLK10-EXT-16 KB-10-02: toolbar popover must remain blocked during active op_worker"
        );
    }
    let rx = rects.list_body.left + scale_px(100, dpi);
    let ry = rects.list_body.top + scale_px(50, dpi);
    right_click_point(eh, rx, ry);
    assert!(
        !exp.has_open_popup(),
        "BLK10-EXT-16 KB-10-02: right-click context menu must remain blocked during active op_worker"
    );
    // SAFETY: Dispatches WM_MOUSEWHEEL on live Explorer HWND during active op_worker.
    unsafe {
        let _ = SendMessageW(eh, WM_MOUSEWHEEL, ((-120i16) as u16 as usize) << 16, 0);
    }
    assert_eq!(
        exp.snapshot().view.selected_row,
        0,
        "BLK10-EXT-16 KB-10-02: selection must not change during active op_worker"
    );

    exp.cancel_op_worker();
    assert!(exp.wait_for_op_worker(std::time::Duration::from_secs(30)));
    assert!(!out_file.exists());
    exp.panic_close();
}

#[test]
fn blk10_ext16_kb10_01_viewer_curtain_hides_password_gen_overlay_uniformly() {
    let dir = tempdir().expect("tempdir");
    let pw = b"Ext16CurtainPassGen!2026";
    let note = dir.path().join("curtain_pg.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"Secret Viewer text", &note, pw, true, None)
        .expect("encrypt note");

    let mut cfg = SecureViewerConfig::new(note, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create Viewer");
    let vh = viewer.hwnd();

    // Baseline Privacy Curtain frame WITHOUT PasswordGenOverlay open.
    viewer.trigger_focus_loss();
    assert!(
        viewer.snapshot().privacy.curtain_active,
        "Privacy Curtain must engage on focus loss"
    );
    let (bw, bh, baseline_bgra) = capture_window_bgra(&viewer);
    assert!(bw >= 400 && bh >= 300);

    // Background click outside CTA keeps curtain ARMED (`EXT-FINAL-12`); clicking CTA dismisses it,
    // then open PasswordGenOverlay and re-engage Privacy Curtain and verify pixel-for-pixel identical
    // curtain framebuffer (`0` leaked PasswordGenOverlay pixels).
    click_point(vh, 100, 100);
    assert!(
        viewer.snapshot().privacy.curtain_active,
        "EXT-FINAL-12: clicking (100, 100) outside CTA must keep Curtain active"
    );
    let (v_client, v_dpi) = viewer.client_rect_and_dpi();
    let v_cta = compute_viewer_curtain_cta(v_client, v_dpi);
    click_point(
        vh,
        i32::midpoint(v_cta.left, v_cta.right),
        i32::midpoint(v_cta.top, v_cta.bottom),
    );
    assert!(!viewer.snapshot().privacy.curtain_active);
    viewer.click_command(viewer_cmd::BTN_PASSGEN);
    assert!(
        viewer.snapshot().password_gen.is_some(),
        "PasswordGenOverlay must open before curtain test"
    );
    viewer.trigger_focus_loss();
    assert!(
        viewer.snapshot().privacy.curtain_active,
        "Privacy Curtain must engage over open PasswordGenOverlay"
    );

    let (w, h, bgra) = capture_window_bgra(&viewer);
    assert_eq!((w, h), (bw, bh));
    assert_eq!(
        bgra, baseline_bgra,
        "BLK10-EXT-16 KB-10-01: Privacy Curtain with PasswordGenOverlay open must match pure curtain frame pixel-for-pixel"
    );
    viewer.panic_close();
}

#[test]
fn blk10_ext16_kb10_05_readonly_archive_context_menu_rename_and_delete_are_noops() {
    let dir = tempdir().expect("tempdir");
    let plain_zip_path = dir.path().join("readonly_sample.zip");
    let zip_bytes =
        build_zip_in_memory(&[("readonly_entry.txt", b"cannot rename or delete")], true)
            .expect("build plain zip");
    fs::write(&plain_zip_path, &zip_bytes).expect("write plain zip");

    let mut cfg =
        SecureExplorerConfig::new(plain_zip_path, LockedBytes::new_zeroed(0), ThemeMode::Dark);
    cfg.show_window = false;
    let exp = SecureExplorerWindow::create(cfg).expect("create Explorer on plain zip");
    let eh = exp.hwnd();
    assert!(exp.snapshot().view.in_archive);
    assert_eq!(exp.snapshot().view.row_count, 1);

    let mut ecr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and DPI on live Explorer HWND.
    let edpi = unsafe {
        let _ = GetClientRect(eh, ptr::from_mut(&mut ecr));
        GetDpiForWindow(eh)
    }
    .max(96);
    let erects = compute_fluent_explorer_rects(
        rect_w(ecr),
        rect_h(ecr),
        edpi,
        ExplorerLayoutInput::new(
            ExplorerLayoutInput::TREE_VISIBLE | ExplorerLayoutInput::BANNER_VISIBLE,
        ),
    );
    let rx = erects.list_body.left + scale_px(100, edpi);
    let ry = erects.list_body.top + scale_px(18, edpi);
    right_click_point(eh, rx, ry);
    assert!(
        exp.has_open_popup(),
        "Right-click on read-only archive entry must open context menu"
    );
    let cmr = compute_context_menu(erects.client, rx, ry, edpi);
    // Row 2 = `Переименовать`, Row 4 = `Удалить...` (both disabled inside read-only plain ZIP).
    for (row_idx, label) in [(2usize, "Переименовать"), (4usize, "Удалить...")]
    {
        let (ix, iy) = rect_center(cmr.rows[row_idx]);
        click_point(eh, ix, iy);
        let snap = exp.snapshot();
        assert!(
            exp.has_open_popup(),
            "BLK10-EXT-16 KB-10-05: clicking disabled `{label}` in read-only archive must be a no-op"
        );
        assert!(!snap.overlay.text_input_open);
        assert!(!snap.overlay.delete_confirm_open);
        assert_eq!(snap.view.row_count, 1);
    }
    exp.send_keydown(VK_ESCAPE);
    assert!(!exp.has_open_popup());
    exp.panic_close();
}

#[test]
#[ignore = "on-demand BLK-10 visual evidence PNG capture into evidence/blk-10/"]
fn capture_blk10_visual_evidence_pngs() {
    // Pin worldwide default English (`en`) for canonical v2.3.0 BLK-10 baseline captures
    // (all 8 locales incl. ru/de/fr/es/pt-BR/zh-CN/ja are captured in `evidence/blk-15a/`).
    pccryptor_gui::i18n_gui::set_active_lang(pccryptor_core::Lang::En);

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let out_dir = repo_root.join("evidence").join("blk-10");
    fs::create_dir_all(&out_dir).expect("create evidence/blk-10");

    let work = tempdir().expect("tempdir");
    let vault_dir = work.path().join("PersonalVault_2026");
    fs::create_dir_all(vault_dir.join("Family Archive")).expect("mkdir");
    fs::create_dir_all(vault_dir.join("Work Documents")).expect("mkdir");

    let pw = b"PcCryptor-VisualDemo-2026!";
    let note_text = concat!(
        "PcCryptor v2.3.0 — Zero-Trace Secure Viewer in Protected RAM (VirtualLock)\n",
        "===========================================================================\n\n",
        "• Cryptography: Threefish-1024 + HMAC-SHA256 (Encrypt-then-MAC, TFS2)\n",
        "• Zero-Trace: 0 bytes in %TEMP%, 0 network DLLs, 0 external viewers\n",
        "• Screen Shield: WDA_EXCLUDEFROMCAPTURE + DWM Anti-Peek (B3-1 icon)\n",
        "• Built-in Offline Top-8 Locales: EN • RU • DE • FR • ES • pt-BR • 简体中文 • 日本語\n",
        "• UI: Windows 11 / Fluent (Light & Dark WCAG 2.1 AA, 96–192 DPI, Snap 50/50)\n\n",
        "Multilingual RAM canvas sample for Role D visual sign-off:\n",
        "Latin / Кириллица / Umlaute äöüß / Accents éàçñ / 简体中文 / 日本語 0123456789.\n"
    );
    let sample_txt = vault_dir.join("Personal_Notes_2026.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(note_text.as_bytes(), &sample_txt, pw, true, None)
        .expect("encrypt sample txt");

    let zip_bytes = build_zip_in_memory(
        &[
            ("budget_2026.txt", b"Annual backup archive entry"),
            ("readme.md", b"# Encrypted Vault Archive"),
        ],
        true,
    )
    .expect("build zip");
    encrypt_bytes_to_tfs2_atomic(
        &zip_bytes,
        &vault_dir.join("Documents_Backup.zip.tfs2"),
        pw,
        true,
        None,
    )
    .expect("encrypt zip");

    encrypt_bytes_to_tfs1_atomic(
        b"Legacy Java TFS1 document payload",
        &vault_dir.join("Архив_2021_совместимость.txt.tfs1"),
        pw,
        true,
        None,
    )
    .expect("encrypt legacy tfs1");

    let age_plain = work.path().join("keys_export.txt");
    fs::write(&age_plain, b"age standard encrypted payload").expect("write age plain");
    encrypt_age_file_atomic(
        &age_plain,
        &vault_dir.join("Конфиг_резервный.txt.age"),
        &AgeEncryptTarget::Passphrase {
            passphrase: pw,
            work_factor: pccryptor_core::MIN_AGE_SCRYPT_WORK_FACTOR,
        },
        false,
        true,
        None,
    )
    .expect("encrypt age");

    encrypt_bytes_to_tfs2_atomic(
        &zip_bytes,
        &vault_dir.join("separate_key_archive.zip.tfs2"),
        b"Different-Secret-Key-99!",
        true,
        None,
    )
    .expect("encrypt separate key archive");

    capture_main_window_shots(&out_dir, &vault_dir);
    capture_explorer_and_modal_shots(&out_dir, &vault_dir, pw);
    capture_viewer_shots(&out_dir, &sample_txt, pw);
    capture_companion_shots(&out_dir, &sample_txt);
    capture_dwm_iconic_thumbnails(&out_dir);
    capture_split_screen_shots(&out_dir, &vault_dir, &sample_txt, pw);
}

fn capture_split_screen_shots(out_dir: &Path, vault_dir: &Path, sample_txt: &Path, pw: &[u8]) {
    // 1. Main Window at compact 640x540 Split-Screen / Snap Assist (Light)
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create Main split");
    app.set_source_path(&vault_dir.join("Documents_Backup.zip.tfs2"));
    // Display a sanitized host-independent demo path inside the captured screenshot (0 host username leaks).
    let src_demo: Vec<u16> = "D:\\CloudBackup\\PersonalVault_2026\\Documents_2026.zip\0"
        .encode_utf16()
        .collect();
    let dst_demo: Vec<u16> = "D:\\CloudBackup\\PersonalVault_2026\\Documents_2026.zip.tfs2\0"
        .encode_utf16()
        .collect();
    // SAFETY: Sanitizes demo paths on child `EDIT` controls and resizes live Main window to compact 640x540 Snap width for visual capture.
    unsafe {
        let src_edit = GetDlgItem(app.hwnd(), i32::from(control_id::EDIT_SOURCE));
        let dst_edit = GetDlgItem(app.hwnd(), i32::from(control_id::EDIT_DEST));
        let _ = SetWindowTextW(src_edit, src_demo.as_ptr());
        let _ = SetWindowTextW(dst_edit, dst_demo.as_ptr());
        let _ = SetWindowPos(
            app.hwnd(),
            ptr::null_mut(),
            0,
            0,
            660,
            585,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    app.pump_pending_messages();
    capture_window_to_png(&app, &out_dir.join("main_split_light.png"));
    app.close();

    // 2. Companion Window at compact 640x540 Split-Screen / Snap Assist (Light)
    let comp = CompanionWindow::create(
        Rc::new(RefCell::new(None)),
        sample_txt.to_path_buf(),
        ThemeMode::Light,
        false,
    )
    .expect("create Companion split");
    // SAFETY: Resizes live Companion window to compact 640x540 Snap width for visual capture.
    unsafe {
        let _ = SetWindowPos(
            comp.hwnd(),
            ptr::null_mut(),
            0,
            0,
            660,
            585,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    capture_window_to_png(&comp, &out_dir.join("companion_split_light.png"));
    comp.close();

    // 3. Explorer Window at compact 640x540 Split-Screen / Snap Assist (Dark, shred bar visible)
    let mut ecfg = SecureExplorerConfig::new(
        vault_dir.to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    ecfg.show_window = false;
    let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer split");
    exp.set_shred_source_after_verify(true);
    // SAFETY: Resizes live Explorer window to compact 640x540 Snap width for visual capture.
    unsafe {
        let _ = SetWindowPos(
            exp.hwnd(),
            ptr::null_mut(),
            0,
            0,
            660,
            585,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    capture_window_to_png(&exp, &out_dir.join("explorer_split_dark.png"));
    exp.panic_close();

    // 4. Viewer Window at compact 640x540 Split-Screen / Snap Assist (Dark)
    let mut vcfg = SecureViewerConfig::new(
        sample_txt.to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer split");
    // SAFETY: Resizes live Viewer window to compact 640x540 Snap width for visual capture.
    unsafe {
        let _ = SetWindowPos(
            viewer.hwnd(),
            ptr::null_mut(),
            0,
            0,
            660,
            585,
            SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    capture_window_to_png(&viewer, &out_dir.join("viewer_split_dark.png"));
    viewer.panic_close();
}

#[test]
fn crt6_m2_wm_print_and_wm_printclient_return_zero_trace_iconic_across_all_4_windows() {
    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    let pw = b"Crt6M2PrintGuard#2026";
    let note = vault_dir.join("secret_note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(
        b"TOP_SECRET_DECRYPTED_TEXT_MUST_NEVER_APPEAR_IN_WM_PRINT",
        &note,
        pw,
        false,
        None,
    )
    .expect("encrypt note");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        ..WindowConfig::default()
    })
    .expect("create Main");
    let comp = CompanionWindow::create(
        Rc::new(RefCell::new(None)),
        note.clone(),
        ThemeMode::Light,
        false,
    )
    .expect("create Companion");
    let mut ecfg =
        SecureExplorerConfig::new(vault_dir, LockedBytes::from_slice(pw), ThemeMode::Dark);
    ecfg.show_window = false;
    let exp = SecureExplorerWindow::create(ecfg).expect("create Explorer");
    let mut vcfg = SecureViewerConfig::new(note, LockedBytes::from_slice(pw), ThemeMode::Dark);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create Viewer");

    let targets: [(&str, &dyn CapturableWindow, ThemeMode); 4] = [
        ("MainWindow", &app, ThemeMode::Light),
        ("CompanionWindow", &comp, ThemeMode::Light),
        ("SecureExplorerWindow", &exp, ThemeMode::Dark),
        ("SecureViewerWindow", &viewer, ThemeMode::Dark),
    ];

    for (label, win, mode) in targets {
        let (lw, lh, live_bgra) = capture_window_bgra(win);
        let (pw1, ph1, print_bgra) = capture_wm_print_msg_bgra(win.win_hwnd(), WM_PRINT_MSG);
        let (pw2, ph2, printclient_bgra) =
            capture_wm_print_msg_bgra(win.win_hwnd(), WM_PRINTCLIENT_MSG);

        assert_eq!((pw1, ph1), (lw, lh), "{label}: WM_PRINT dims mismatch");
        assert_eq!(
            (pw2, ph2),
            (lw, lh),
            "{label}: WM_PRINTCLIENT dims mismatch"
        );

        let mut expected_iconic =
            vec![0u8; usize::try_from(lw).expect("lw") * usize::try_from(lh).expect("lh") * 4];
        paint_zero_trace_iconic_surface(
            &mut expected_iconic,
            usize::try_from(lw).expect("lw"),
            usize::try_from(lh).expect("lh"),
            mode,
        );

        assert_eq!(
            print_bgra, expected_iconic,
            "CRT6-M2: {label} WM_PRINT (0x0317) must paint strictly the zero-trace iconic surface"
        );
        assert_eq!(
            printclient_bgra, expected_iconic,
            "CRT6-M2: {label} WM_PRINTCLIENT (0x0318) must paint strictly the zero-trace iconic surface"
        );
        assert_ne!(
            live_bgra, expected_iconic,
            "CRT6-M2 sanity: {label} live client surface must differ from zero-trace iconic curtain"
        );
    }

    viewer.panic_close();
    exp.panic_close();
    comp.close();
    app.close();
}
