//! `BLK-15A` (`DEC-025`, `REV-023`, `v2.3.0`) Built-In Offline Top-8 Locales Live Win32,
//! Multi-DPI GDI Zero-Clipping, Hardening & 8-Locale Visual Evidence Verification Suite.
//!
//! Covers:
//! 1. All 8 locales (`en`, `ru`, `de`, `fr`, `es`, `pt-BR`, `zh-CN`, `ja`): `0` empty strings,
//!    `0` stray Cyrillic characters in the 7 non-RU locales, `0` banned `PCC-GAP-10` terms.
//! 2. Real Win32 GDI text-width & containment verification (`0` clipping/overlap) across ALL 8
//!    locales × `96/120/144/192` DPI × Default & `640×540` Split-Screen for Main Window,
//!    `LangPopover` (with CJK `endonym_font`), Companion, Secure Explorer, Secure Viewer, and
//!    all 4 custom modals (`PasswordGenOverlay`, `PasswordPromptOverlay`, `TextInputOverlay`,
//!    `DeleteConfirmOverlay`).
//! 3. Live `BTN_LANG` & `LangPopover` (`PcCryptorLangPopoverWnd`) hardening:
//!    `12/12 WM_IME_* == 0`, `WM_GETOBJECT == 0`, `ImmGetContext == 0` (incl. post-`WM_INPUTLANGCHANGE`),
//!    `GetWindowDisplayAffinity == WDA_EXCLUDEFROMCAPTURE (0x11)`, zero Win32 `EDIT`/`COMBOBOX`/
//!    `LISTBOX` children, `WM_PRINT` & `WM_PRINTCLIENT` zero-trace iconic placeholder, and keyboard
//!    selection switching.
//! 4. Live multi-window 8-locale switch across Main + Companion + Explorer + Viewer:
//!    strictly static redacted OS titles (`0` canary filenames), `0` GDI/USER handle leaks,
//!    `0` portable-dir disk writes, `0` `HKCU\Software\PcCryptor` registry writes.
//! 5. `#[ignore]` 8-locale PNG visual capture into `evidence/blk-15a/` for Role D sign-off.

use std::cell::RefCell;
use std::fs;
use std::path::Path;
use std::ptr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use image::{Rgba, RgbaImage};
use pccryptor_core::{
    build_zip_in_memory, encrypt_bytes_to_tfs1_atomic, encrypt_bytes_to_tfs2_atomic,
    encrypt_sos_tfs1_compat_atomic, file_type_filter_label, legacy_tfs1_archive_banner,
    legacy_tfs1_no_mac_shred_notice, plain_archive_banner, rar_unsupported_notice,
    ssd_wear_leveling_notice, weak_zipcrypto_banner, ArchiveOpenMode, ContainerKind, CryptoError,
    FileFormat, FileTypeFilter, Lang, LockedBytes, OperationMode, VaultAuditSummary, ALL_LANGS,
};
use pccryptor_gui::companion::{
    companion_cmd, compute_companion_layout, CompanionWindow, COMP_DEF_H, COMP_DEF_W, COMP_MIN_H,
    COMP_MIN_W,
};
use pccryptor_gui::explorer_ops::{
    compute_delete_confirm_layout_for_lang, compute_text_input_layout, DeleteTarget,
};
use pccryptor_gui::explorer_window::{
    compute_password_prompt_layout, explorer_cmd, SecureExplorerConfig, SecureExplorerWindow,
};
use pccryptor_gui::fluent_dib::ScrubbedDib;
use pccryptor_gui::fluent_explorer::{
    compute_context_menu, compute_create_popover, compute_fluent_explorer_rects,
    compute_more_popover, compute_security_popover, ExplorerLayoutInput, FLUENT_EXPLORER_DEF_H,
    FLUENT_EXPLORER_DEF_W, FLUENT_EXPLORER_MIN_H, FLUENT_EXPLORER_MIN_W,
};
use pccryptor_gui::fluent_viewer::{
    compute_fluent_viewer_rects, compute_viewer_curtain_cta, compute_viewer_privacy_popover,
    ViewerCtxBtn, ViewerLayoutInput, FLUENT_VIEWER_DEF_H, FLUENT_VIEWER_DEF_W, FLUENT_VIEWER_MIN_H,
    FLUENT_VIEWER_MIN_W,
};
use pccryptor_gui::i18n_gui::{
    active_lang, companion_ui, companion_window_title, encode_lang, errors_ui, explorer_ui,
    explorer_window_title, kbd_del, kbd_enter, kbd_enter_shift_enter, kbd_esc, lang_popover_header,
    main_ui, main_window_title, pwgen_btn_copy, pwgen_btn_insert, pwgen_btn_new, pwgen_hint1,
    pwgen_hint2, pwgen_length_entropy_line, pwgen_title, pwgen_toggle_labels, set_active_lang,
    theme_toggle_label, toggle_pill_label_for_lang, viewer_ui, viewer_window_title,
    ALL_COMPANION_WINDOW_TITLES, ALL_EXPLORER_WINDOW_TITLES, ALL_MAIN_WINDOW_TITLES,
    ALL_VIEWER_WINDOW_TITLES,
};
use pccryptor_gui::layout::{
    rect_h, rect_w, rect_xywh, LayoutRects, DEFAULT_WINDOW_H, DEFAULT_WINDOW_W, MIN_WINDOW_H,
    MIN_WINDOW_W,
};
use pccryptor_gui::password_gen_overlay::compute_password_gen_layout;
use pccryptor_gui::state::{BannerTone, ThemeMode};
use pccryptor_gui::theme::{scale_px, ThemeResources};
use pccryptor_gui::viewer_security::paint_zero_trace_iconic_surface;
use pccryptor_gui::viewer_window::{
    viewer_cmd, SecureViewerConfig, SecureViewerWindow, ViewerMode,
};
use pccryptor_gui::window::{control_id, AppWindow, WindowConfig};
use tempfile::tempdir;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DrawTextW, GetDC, GetTextExtentPoint32W, GetTextMetricsW,
    MapWindowPoints, ReleaseDC, SelectObject, SetBkMode, SetViewportOrgEx, DT_CALCRECT, DT_LEFT,
    DT_NOPREFIX, DT_PATH_ELLIPSIS, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, HFONT, TEXTMETRICW,
    TRANSPARENT,
};
use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODA_DRAWENTIRE, ODS_DISABLED, ODT_BUTTON};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    IsWindowEnabled, VK_DOWN, VK_ESCAPE, VK_RETURN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, EnumChildWindows, GetClassNameW, GetClientRect, GetDlgCtrlID,
    GetDlgItem, GetParent, GetWindowDisplayAffinity, GetWindowLongPtrW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, IsWindow, SendMessageW, SetWindowPos, SetWindowTextW,
    GWL_STYLE, HWND_MESSAGE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, WA_INACTIVE,
    WDA_EXCLUDEFROMCAPTURE, WM_ACTIVATE, WM_APP, WM_CHAR, WM_CLOSE, WM_CTLCOLOREDIT, WM_DPICHANGED,
    WM_DRAWITEM, WM_GETFONT, WM_KEYDOWN, WS_VISIBLE,
};

#[link(name = "user32")]
extern "system" {
    fn GetGuiResources(hprocess: *mut core::ffi::c_void, uiflags: u32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut core::ffi::c_void;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hkey: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;
    fn RegCloseKey(hkey: isize) -> i32;
}

const HKEY_CURRENT_USER: isize = -2_147_483_647isize; // 0x8000_0001
const KEY_READ: u32 = 0x0002_0019;
const GR_GDIOBJECTS: u32 = 0;
const GR_USEROBJECTS: u32 = 1;
const WM_GETOBJECT_MSG: u32 = 0x003D;
const WM_INPUTLANGCHANGE: u32 = 0x0051;
const WM_PRINT_MSG: u32 = 0x0317;
const WM_PRINTCLIENT_MSG: u32 = 0x0318;
const PRF_CLIENT_FLAG: LPARAM = 0x0000_0004;

const ALL_WM_IME_MSGS: [u32; 12] = [
    0x010D, // WM_IME_STARTCOMPOSITION
    0x010E, // WM_IME_ENDCOMPOSITION
    0x010F, // WM_IME_COMPOSITION
    0x0281, // WM_IME_SETCONTEXT
    0x0282, // WM_IME_NOTIFY
    0x0283, // WM_IME_CONTROL
    0x0284, // WM_IME_COMPOSITIONFULL
    0x0285, // WM_IME_SELECT
    0x0286, // WM_IME_CHAR
    0x0288, // WM_IME_REQUEST
    0x0290, // WM_IME_KEYDOWN
    0x0291, // WM_IME_KEYUP
];

const DPIS: [u32; 4] = [96, 120, 144, 192];

fn has_cyrillic(s: &str) -> bool {
    s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
}

fn contains_banned_pcc_gap_10_term(s: &str) -> bool {
    let lower = s.to_lowercase();
    // Construct prohibited tokens dynamically so this verifier never contains raw literal hits.
    let bad: [String; 17] = [
        ["matr", "yoshk"].concat(),
        ["matr", "ioshk"].concat(),
        ["matr", "joschk"].concat(),
        ["matr", "juschk"].concat(),
        ["matr", "iouchk"].concat(),
        ["matr", "iochk"].concat(),
        ["matr", "iusk"].concat(),
        ["matr", "iosk"].concat(),
        ["\u{043c}\u{0430}\u{0442}\u{0440}", "\u{0451}\u{0448}"].concat(),
        ["\u{043c}\u{0430}\u{0442}\u{0440}", "\u{0435}\u{0448}"].concat(),
        ["russian", " doll"].concat(),
        ["nesting", " doll"].concat(),
        ["poup\u{00e9}e", " russe"].concat(),
        ["mu\u{00f1}eca", " rusa"].concat(),
        ["boneca", " russa"].concat(),
        ["\u{5957}", "\u{5a03}"].concat(),
        [
            "\u{30de}\u{30c8}\u{30ea}",
            "\u{30e7}\u{30fc}\u{30b7}\u{30ab}",
        ]
        .concat(),
    ];
    bad.iter().any(|tok| lower.contains(tok.as_str()))
}

fn read_window_title(hwnd: HWND) -> String {
    // SAFETY: Queries live window title into owned UTF-16 buffer.
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        let mut buf = vec![0u16; usize::try_from(len.max(0)).unwrap_or(0) + 1];
        let copied = GetWindowTextW(
            hwnd,
            buf.as_mut_ptr(),
            i32::try_from(buf.len()).unwrap_or(0),
        );
        String::from_utf16_lossy(&buf[..usize::try_from(copied.max(0)).unwrap_or(0)])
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
    // SAFETY: Standard Win32 DrawTextW(DT_CALCRECT | DT_WORDBREAK) on memory DC.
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

fn assert_text_fits_rect(
    ctx: &str,
    font: HFONT,
    text: &str,
    rc: RECT,
    horiz_inset: i32,
    dpi: u32,
    lang: Lang,
) {
    let (tw, th) = measure_gdi_text(font, text);
    let avail_w = rect_w(rc) - horiz_inset * 2;
    let avail_h = rect_h(rc);
    assert!(
        tw <= avail_w,
        "[lang={}, dpi={dpi}] `{ctx}` text {text:?} clips horizontally: text_w={tw}px > avail_w={avail_w}px (rect_w={}, inset={horiz_inset})",
        lang.bcp47(),
        rect_w(rc)
    );
    assert!(
        th <= avail_h,
        "[lang={}, dpi={dpi}] `{ctx}` text {text:?} clips vertically: text_h={th}px > avail_h={avail_h}px",
        lang.bcp47()
    );
}

fn assert_imm_detached(hwnd: HWND, label: &str) {
    type ImmGetContextFn = unsafe extern "system" fn(HWND) -> isize;
    type ImmReleaseContextFn = unsafe extern "system" fn(HWND, isize) -> BOOL;
    const IMM32_DLL: &[u16] = &[
        b'i' as u16,
        b'm' as u16,
        b'm' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    // SAFETY: Dynamically loads `imm32.dll` strictly from System32 and queries `ImmGetContext`.
    let himc = unsafe {
        let hmod = LoadLibraryExW(
            IMM32_DLL.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        assert!(!hmod.is_null(), "{label}: LoadLibraryExW(imm32.dll) failed");
        let get_raw =
            GetProcAddress(hmod, c"ImmGetContext".as_ptr().cast()).expect("ImmGetContext export");
        let rel_raw = GetProcAddress(hmod, c"ImmReleaseContext".as_ptr().cast())
            .expect("ImmReleaseContext export");
        let get_ctx: ImmGetContextFn = core::mem::transmute(get_raw as *const core::ffi::c_void);
        let rel_ctx: ImmReleaseContextFn =
            core::mem::transmute(rel_raw as *const core::ffi::c_void);
        let ctx = get_ctx(hwnd);
        if ctx != 0 {
            let _ = rel_ctx(hwnd, ctx);
        }
        ctx
    };
    assert_eq!(himc, 0, "{label}: ImmGetContext must return 0 (detached)");
}

/// # Safety
/// Win32 `EnumChildWindows` callback; `lparam` points to a live `Vec<String>` on the caller stack.
unsafe extern "system" fn collect_child_classes(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let classes = &mut *(lparam as *mut Vec<String>);
    let mut buf = [0u16; 128];
    let len = GetClassNameW(hwnd, buf.as_mut_ptr(), 128);
    if len > 0 {
        classes.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    1
}

fn enumerate_child_classes(parent: HWND) -> Vec<String> {
    let mut classes = Vec::new();
    // SAFETY: `classes` lives on the stack across synchronous `EnumChildWindows`.
    unsafe {
        let _ = EnumChildWindows(
            parent,
            Some(collect_child_classes),
            ptr::from_mut(&mut classes) as LPARAM,
        );
    }
    classes
}

fn capture_wm_print_msg_bgra(hwnd: HWND, msg: u32) -> (i32, i32, Vec<u8>) {
    let mut cr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and dispatches `WM_PRINT`/`WM_PRINTCLIENT` into a transient DIB.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut cr));
        let w = rect_w(cr).max(1);
        let h = rect_h(cr).max(1);
        let screen_dc = GetDC(ptr::null_mut());
        let mut dib = ScrubbedDib::new(screen_dc, w, h).expect("create print ScrubbedDib");
        let _ = ReleaseDC(ptr::null_mut(), screen_dc);
        let lparam = if msg == WM_PRINT_MSG {
            PRF_CLIENT_FLAG
        } else {
            0
        };
        let _ = SendMessageW(hwnd, msg, dib.hdc() as usize, lparam);
        (w, h, dib.pixels().to_vec())
    }
}

fn bgra_to_png_file(w: i32, h: i32, bgra: &[u8], out_path: &Path) {
    let uw = u32::try_from(w).expect("w > 0");
    let uh = u32::try_from(h).expect("h > 0");
    let mut img = RgbaImage::new(uw, uh);
    for y in 0..uh {
        for x in 0..uw {
            let off = ((y * uw + x) * 4) as usize;
            let b = bgra[off];
            let g = bgra[off + 1];
            let r = bgra[off + 2];
            img.put_pixel(x, y, Rgba([r, g, b, 255]));
        }
    }
    img.save(out_path).expect("save PNG");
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

fn capture_render_to_bgra<F>(hwnd: HWND, render: F) -> (i32, i32, Vec<u8>)
where
    F: FnOnce(windows_sys::Win32::Graphics::Gdi::HDC),
{
    let mut cr = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and renders parent + direct Win32 child controls into a transient scrubbed DIB.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut cr));
        let w = rect_w(cr).max(1);
        let h = rect_h(cr).max(1);
        let screen_dc = GetDC(ptr::null_mut());
        let mut dib = ScrubbedDib::new(screen_dc, w, h).expect("create ScrubbedDib");
        let _ = ReleaseDC(ptr::null_mut(), screen_dc);
        render(dib.hdc());
        let ctx = ChildCaptureCtx {
            parent: hwnd,
            mem_hdc: dib.hdc(),
        };
        let _ = EnumChildWindows(
            hwnd,
            Some(capture_direct_child),
            ptr::from_ref(&ctx) as LPARAM,
        );
        (w, h, dib.pixels().to_vec())
    }
}

fn hkcu_pccryptor_key_exists() -> bool {
    let subkey: Vec<u16> = "Software\\PcCryptor\0".encode_utf16().collect();
    let mut hkey: isize = 0;
    // SAFETY: Read-only registry existence check under `HKCU\Software\PcCryptor`.
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_READ,
            ptr::from_mut(&mut hkey),
        )
    };
    if rc == 0 {
        // SAFETY: Closes opened key handle.
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        true
    } else {
        false
    }
}

#[test]
fn blk15a_all_8_locales_zero_cyrillic_leak_and_zero_banned_nested_terms() {
    assert_eq!(ALL_LANGS.len(), 8);
    assert_eq!(ALL_MAIN_WINDOW_TITLES.len(), 8);
    assert_eq!(ALL_COMPANION_WINDOW_TITLES.len(), 8);
    assert_eq!(ALL_EXPLORER_WINDOW_TITLES.len(), 8);
    assert_eq!(ALL_VIEWER_WINDOW_TITLES.len(), 8);

    for &lang in &ALL_LANGS {
        let mut samples: Vec<(&str, String)> = vec![
            ("main_title", main_window_title(lang).to_owned()),
            ("comp_title", companion_window_title(lang).to_owned()),
            ("exp_title", explorer_window_title(lang).to_owned()),
            ("view_title", viewer_window_title(lang).to_owned()),
            ("lang_popover_header", lang_popover_header(lang).to_owned()),
            (
                "theme_light",
                theme_toggle_label(ThemeMode::Light, lang).to_owned(),
            ),
            (
                "theme_dark",
                theme_toggle_label(ThemeMode::Dark, lang).to_owned(),
            ),
            ("pill_on", toggle_pill_label_for_lang(true, lang).to_owned()),
            (
                "pill_off",
                toggle_pill_label_for_lang(false, lang).to_owned(),
            ),
            ("main_subtitle", main_ui::subtitle(lang).to_owned()),
            ("main_decrypt_info", main_ui::decrypt_info(lang).to_owned()),
            (
                "main_initial_banner",
                main_ui::initial_banner(lang).to_owned(),
            ),
            (
                "main_clear_done",
                main_ui::clear_done_banner(lang).to_owned(),
            ),
            (
                "main_lock_banner",
                main_ui::lock_session_banner(lang).to_owned(),
            ),
            (
                "main_shred_lbl",
                main_ui::shred_toggle_label(lang).to_owned(),
            ),
            (
                "main_fmt_tfs2",
                main_ui::btn_format(FileFormat::Tfs2, lang).to_owned(),
            ),
            (
                "main_fmt_tfs1",
                main_ui::btn_format(FileFormat::Tfs1, lang).to_owned(),
            ),
            (
                "err_auth",
                errors_ui::format_error(&CryptoError::AuthenticationFailed, lang),
            ),
            (
                "err_cancelled",
                errors_ui::format_error(&CryptoError::Cancelled, lang),
            ),
            (
                "err_same",
                errors_ui::format_error(&CryptoError::SameInputAndOutput, lang),
            ),
            (
                "err_inside",
                errors_ui::format_error(&CryptoError::OutputInsideInput, lang),
            ),
            ("comp_header", companion_ui::header_title(lang).to_owned()),
            (
                "comp_initial",
                companion_ui::initial_status(lang).to_owned(),
            ),
            ("comp_clear_done", companion_ui::clear_done(lang).to_owned()),
            ("comp_idle", companion_ui::idle_locked(lang).to_owned()),
            ("comp_ow", companion_ui::title_overwrite(lang).to_owned()),
            (
                "exp_nested_closed",
                explorer_ui::nested_arch_closed(lang).to_owned(),
            ),
            (
                "exp_nested_prompt",
                explorer_ui::prompt_nested_arch_pw(lang).to_owned(),
            ),
            (
                "exp_nested_auth",
                explorer_ui::err_nested_container_auth(lang).to_owned(),
            ),
            (
                "exp_shred_done",
                explorer_ui::exp_shred_done(lang).to_owned(),
            ),
            ("exp_cmd_create", explorer_ui::cmd_create(lang).to_owned()),
            ("exp_cmd_add", explorer_ui::cmd_add_files(lang).to_owned()),
            ("exp_cmd_extract", explorer_ui::cmd_extract(lang).to_owned()),
            ("exp_cmd_rename", explorer_ui::cmd_rename(lang).to_owned()),
            ("exp_cmd_delete", explorer_ui::cmd_delete(lang).to_owned()),
            (
                "exp_cmd_security",
                explorer_ui::cmd_security(lang).to_owned(),
            ),
            ("exp_cmd_more", explorer_ui::cmd_more(lang).to_owned()),
            ("exp_cmd_close", explorer_ui::cmd_close(lang).to_owned()),
            (
                "view_curtain_title",
                viewer_ui::curtain_title(lang).to_owned(),
            ),
            (
                "view_curtain_sub",
                viewer_ui::curtain_subtitle(lang).to_owned(),
            ),
            ("view_curtain_cta", viewer_ui::curtain_cta(lang).to_owned()),
            (
                "view_nested_zip",
                viewer_ui::err_nested_zip_blocked(lang).to_owned(),
            ),
            (
                "view_wda_revert",
                viewer_ui::wda_failed_fullscreen_revert(lang).to_owned(),
            ),
            ("pwgen_title", pwgen_title(lang).to_owned()),
            ("pwgen_hint1", pwgen_hint1(lang).to_owned()),
            ("pwgen_hint2", pwgen_hint2(lang).to_owned()),
            ("pwgen_len", pwgen_length_entropy_line(24, 150, lang)),
            ("core_plain_banner", plain_archive_banner(lang).to_owned()),
            ("core_rar_notice", rar_unsupported_notice(lang).to_owned()),
            ("core_ssd_notice", ssd_wear_leveling_notice(lang).to_owned()),
            (
                "core_tfs1_notice",
                legacy_tfs1_no_mac_shred_notice(lang).to_owned(),
            ),
        ];
        for (idx, t) in pwgen_toggle_labels(lang).iter().enumerate() {
            samples.push((
                match idx {
                    0 => "pwgen_t0",
                    1 => "pwgen_t1",
                    2 => "pwgen_t2",
                    3 => "pwgen_t3",
                    4 => "pwgen_t4",
                    _ => "pwgen_t5",
                },
                (*t).to_owned(),
            ));
        }

        for (key, val) in &samples {
            assert!(
                !val.trim().is_empty(),
                "lang={} key={key} produced empty string",
                lang.bcp47()
            );
            assert!(
                !contains_banned_pcc_gap_10_term(val),
                "PCC-GAP-10 violation in lang={} key={key}: {val:?}",
                lang.bcp47()
            );
            if lang != Lang::Ru {
                assert!(
                    !has_cyrillic(val),
                    "Stray Cyrillic leak in non-RU locale lang={} key={key}: {val:?}",
                    lang.bcp47()
                );
            }
        }
        // Static titles must always identify PcCryptor and never contain path separators.
        for title in [
            main_window_title(lang),
            companion_window_title(lang),
            explorer_window_title(lang),
            viewer_window_title(lang),
        ] {
            assert!(
                title.contains("PcCryptor"),
                "title missing brand: {title:?}"
            );
            assert!(
                !title.contains('\\') && !title.contains(':'),
                "title contains path chars: {title:?}"
            );
        }
    }
}

#[test]
fn blk15a_all_8_locales_gdi_text_fit_96_to_192_dpi_default_and_640px_split() {
    let mut gdi_overflows: Vec<String> = Vec::new();
    for &lang in &ALL_LANGS {
        for &dpi in &DPIS {
            let theme = ThemeResources::new_for_lang(ThemeMode::Light, dpi, lang);
            let pad_btn = scale_px(6, dpi);
            let pad_tight = scale_px(4, dpi);

            // 1. Main Window: Default (936x896), VScroll-narrowed (919x896), AND 640x540 Split-Screen, Encrypt & Decrypt
            for (size_tag, logical_w, logical_h) in [
                ("main_default", DEFAULT_WINDOW_W, DEFAULT_WINDOW_H),
                (
                    "main_default_vscroll",
                    DEFAULT_WINDOW_W - 17,
                    DEFAULT_WINDOW_H,
                ),
                ("main_split640", MIN_WINDOW_W, MIN_WINDOW_H),
            ] {
                let cw = scale_px(logical_w, dpi);
                let ch = scale_px(logical_h, dpi);
                for mode in [OperationMode::Encrypt, OperationMode::Decrypt] {
                    let lay = LayoutRects::compute(cw, ch, dpi, mode);
                    assert_text_fits_rect(
                        &format!("{size_tag}/subtitle"),
                        theme.font_small,
                        main_ui::subtitle(lang),
                        lay.subtitle,
                        0,
                        dpi,
                        lang,
                    );
                    for active in [true, false] {
                        assert_text_fits_rect(
                            &format!("{size_tag}/badge_wda({active})"),
                            theme.font_badge,
                            main_ui::badge_wda(active, lang),
                            lay.badge_capture,
                            scale_px(8, dpi),
                            dpi,
                            lang,
                        );
                    }
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_companion"),
                        theme.font_small,
                        main_ui::btn_companion(lang),
                        lay.btn_companion,
                        pad_tight,
                        dpi,
                        lang,
                    );
                    let btn_lang_text_rc = rect_xywh(
                        lay.btn_lang.left + scale_px(32, dpi),
                        lay.btn_lang.top,
                        (rect_w(lay.btn_lang) - scale_px(42, dpi)).max(12),
                        rect_h(lay.btn_lang),
                    );
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_lang"),
                        theme.font_section,
                        lang.short_code(),
                        btn_lang_text_rc,
                        0,
                        dpi,
                        lang,
                    );
                    let btn_theme_text_rc = rect_xywh(
                        lay.btn_theme.left + scale_px(32, dpi),
                        lay.btn_theme.top,
                        (rect_w(lay.btn_theme) - scale_px(42, dpi)).max(12),
                        rect_h(lay.btn_theme),
                    );
                    for tm in [ThemeMode::Light, ThemeMode::Dark] {
                        assert_text_fits_rect(
                            &format!("{size_tag}/btn_theme({tm:?})"),
                            theme.font_body,
                            theme_toggle_label(tm, lang),
                            btn_theme_text_rc,
                            0,
                            dpi,
                            lang,
                        );
                    }
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_mode_enc"),
                        theme.font_body,
                        main_ui::btn_mode(OperationMode::Encrypt, lang),
                        lay.btn_mode_encrypt,
                        pad_btn,
                        dpi,
                        lang,
                    );
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_mode_dec"),
                        theme.font_body,
                        main_ui::btn_mode(OperationMode::Decrypt, lang),
                        lay.btn_mode_decrypt,
                        pad_btn,
                        dpi,
                        lang,
                    );
                    if mode == OperationMode::Encrypt {
                        assert_text_fits_rect(
                            &format!("{size_tag}/lbl_format"),
                            theme.font_small,
                            main_ui::lbl_format(lang),
                            lay.lbl_format,
                            0,
                            dpi,
                            lang,
                        );
                        assert_text_fits_rect(
                            &format!("{size_tag}/btn_fmt_tfs2"),
                            theme.font_small,
                            main_ui::btn_format(FileFormat::Tfs2, lang),
                            lay.btn_fmt_tfs2,
                            pad_tight,
                            dpi,
                            lang,
                        );
                        assert_text_fits_rect(
                            &format!("{size_tag}/btn_fmt_tfs1"),
                            theme.font_small,
                            main_ui::btn_format(FileFormat::Tfs1, lang),
                            lay.btn_fmt_tfs1,
                            pad_tight,
                            dpi,
                            lang,
                        );
                    } else {
                        let info_h = measure_wrapped_gdi_height(
                            theme.font_small,
                            main_ui::decrypt_info(lang),
                            rect_w(lay.lbl_decrypt_info),
                        );
                        assert!(
                            info_h <= rect_h(lay.lbl_decrypt_info),
                            "[lang={}, dpi={dpi}] {size_tag}/lbl_decrypt_info overflows vertically: {info_h} > {}",
                            lang.bcp47(),
                            rect_h(lay.lbl_decrypt_info)
                        );
                    }
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_src_file"),
                        theme.font_small,
                        main_ui::btn_file(lang),
                        lay.btn_src_file,
                        pad_tight,
                        dpi,
                        lang,
                    );
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_src_dir"),
                        theme.font_small,
                        main_ui::btn_folder(lang),
                        lay.btn_src_dir,
                        pad_tight,
                        dpi,
                        lang,
                    );
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_dest_pick"),
                        theme.font_small,
                        main_ui::btn_choose(lang),
                        lay.btn_dest_pick,
                        pad_tight,
                        dpi,
                        lang,
                    );
                    for rev in [false, true] {
                        assert_text_fits_rect(
                            &format!("{size_tag}/btn_toggle_pw({rev})"),
                            theme.font_small,
                            main_ui::btn_toggle_pw(rev, lang),
                            lay.btn_toggle_pw,
                            pad_tight,
                            dpi,
                            lang,
                        );
                    }
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_start({mode:?})"),
                        theme.font_section,
                        main_ui::btn_mode(mode, lang),
                        lay.btn_start,
                        pad_btn,
                        dpi,
                        lang,
                    );
                    for is_exp in [false, true] {
                        assert_text_fits_rect(
                            &format!("{size_tag}/btn_viewer({is_exp})"),
                            theme.font_small,
                            main_ui::btn_ram_open(is_exp, lang),
                            lay.btn_viewer,
                            pad_tight,
                            dpi,
                            lang,
                        );
                    }
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_clear"),
                        theme.font_small,
                        main_ui::btn_clear(lang),
                        lay.btn_clear,
                        pad_tight,
                        dpi,
                        lang,
                    );
                    assert_text_fits_rect(
                        &format!("{size_tag}/btn_cancel"),
                        theme.font_small,
                        main_ui::btn_cancel(lang),
                        lay.btn_cancel,
                        pad_tight,
                        dpi,
                        lang,
                    );
                }
            }

            // 2. LangPopover (252px logical width): header + all 8 endonyms with CJK endonym_font + bcp47 tags
            let pop_w = scale_px(252, dpi);
            let pop_pad = scale_px(8, dpi);
            let pop_hdr_rc = rect_xywh(
                pop_pad + scale_px(8, dpi),
                pop_pad,
                pop_w - pop_pad * 2 - scale_px(16, dpi),
                scale_px(24, dpi),
            );
            assert_text_fits_rect(
                "lang_popover/header",
                theme.font_badge,
                lang_popover_header(lang),
                pop_hdr_rc,
                0,
                dpi,
                lang,
            );
            let row_w = pop_w - pop_pad * 2;
            let row_h = scale_px(32, dpi);
            let tag_w = scale_px(48, dpi);
            let text_left_off = scale_px(30, dpi);
            let right_pad = scale_px(10, dpi);
            let name_w = row_w - text_left_off - tag_w - right_pad;
            for &row_lang in &ALL_LANGS {
                assert_text_fits_rect(
                    &format!("lang_popover/row({})", row_lang.bcp47()),
                    theme.endonym_font(row_lang),
                    row_lang.endonym(),
                    rect_xywh(0, 0, name_w, row_h),
                    0,
                    dpi,
                    lang,
                );
                assert_text_fits_rect(
                    &format!("lang_popover/tag({})", row_lang.bcp47()),
                    theme.font_badge,
                    row_lang.bcp47(),
                    rect_xywh(0, 0, tag_w, row_h),
                    0,
                    dpi,
                    lang,
                );
            }

            // 3. Companion Window: Default & 640px Split-Screen
            for (size_tag, lw, lh) in [
                ("comp_default", COMP_DEF_W, COMP_DEF_H),
                ("comp_split640", COMP_MIN_W, COMP_MIN_H),
            ] {
                let cl = compute_companion_layout(scale_px(lw, dpi), scale_px(lh, dpi), dpi);
                for (name, txt, rc) in [
                    (
                        "btn_gen_pqa",
                        companion_ui::btn_gen_pqa(lang),
                        cl.btn_row1[0],
                    ),
                    (
                        "btn_gen_pqb",
                        companion_ui::btn_gen_pqb(lang),
                        cl.btn_row1[1],
                    ),
                    (
                        "btn_import_ssbk",
                        companion_ui::btn_import_ssbk(lang),
                        cl.btn_row1[2],
                    ),
                    (
                        "btn_export_ssbk",
                        companion_ui::btn_export_ssbk(lang),
                        cl.btn_row1[3],
                    ),
                    (
                        "btn_lock_vault",
                        companion_ui::btn_lock_vault(lang),
                        cl.btn_row2[0],
                    ),
                    (
                        "btn_copy_pubkey",
                        companion_ui::btn_copy_pubkey(lang),
                        cl.btn_row2[1],
                    ),
                    (
                        "btn_copy_fp",
                        companion_ui::btn_copy_fp(lang),
                        cl.btn_row2[2],
                    ),
                    (
                        "btn_import_peer",
                        companion_ui::btn_import_peer(lang),
                        cl.btn_row2[3],
                    ),
                    (
                        "btn_enc_ssp",
                        companion_ui::btn_enc_ssp(lang),
                        cl.btn_row3[0],
                    ),
                    (
                        "btn_enc_age",
                        companion_ui::btn_enc_age(lang),
                        cl.btn_row3[1],
                    ),
                    (
                        "btn_enc_sos_tfs1",
                        companion_ui::btn_enc_sos_tfs1(lang),
                        cl.btn_row3[2],
                    ),
                    (
                        "btn_clear_all",
                        companion_ui::btn_clear(lang),
                        cl.btn_row3[3],
                    ),
                    ("btn_close", companion_ui::btn_close(lang), cl.btn_row3[4]),
                ] {
                    assert_text_fits_rect(
                        &format!("{size_tag}/{name}"),
                        theme.font_small,
                        txt,
                        rc,
                        pad_tight,
                        dpi,
                        lang,
                    );
                }
            }

            // 4. Secure Explorer: Default & 640px Split-Screen + Filter Chips + Command Bar + Popovers
            let mut check_fit = |ctx: String,
                                 font: HFONT,
                                 text: &str,
                                 rc: RECT,
                                 horiz_inset: i32| {
                let (tw, th) = measure_gdi_text(font, text);
                let avail_w = rect_w(rc) - horiz_inset * 2;
                let avail_h = rect_h(rc);
                if tw > avail_w {
                    gdi_overflows.push(format!(
                        "[lang={}, dpi={dpi}] `{ctx}` text {text:?} clips H: {tw}px > {avail_w}px (rect_w={})",
                        lang.bcp47(),
                        rect_w(rc)
                    ));
                }
                if th > avail_h {
                    gdi_overflows.push(format!(
                        "[lang={}, dpi={dpi}] `{ctx}` text {text:?} clips V: {th}px > {avail_h}px",
                        lang.bcp47()
                    ));
                }
            };
            for (size_tag, lw, lh) in [
                ("exp_default", FLUENT_EXPLORER_DEF_W, FLUENT_EXPLORER_DEF_H),
                ("exp_split640", FLUENT_EXPLORER_MIN_W, FLUENT_EXPLORER_MIN_H),
            ] {
                let ew = scale_px(lw, dpi);
                let eh = scale_px(lh, dpi);
                let er = compute_fluent_explorer_rects(
                    ew,
                    eh,
                    dpi,
                    ExplorerLayoutInput::new(
                        ExplorerLayoutInput::TREE_VISIBLE | ExplorerLayoutInput::FILTER_STRIP_OPEN,
                    ),
                );
                let filters = [
                    FileTypeFilter::All,
                    FileTypeFilter::Text,
                    FileTypeFilter::Photos,
                    FileTypeFilter::Documents,
                    FileTypeFilter::Media,
                    FileTypeFilter::Archives,
                ];
                for (idx, flt) in filters.iter().enumerate() {
                    check_fit(
                        format!("{size_tag}/filter_chip[{idx}]"),
                        theme.font_small,
                        file_type_filter_label(*flt, lang),
                        er.filter_chips[idx],
                        scale_px(4, dpi),
                    );
                }
                let cmd_specs: [(&str, RECT, &str, bool, bool, bool); 8] = [
                    (
                        "btn_create",
                        er.btn_create,
                        explorer_ui::cmd_create(lang),
                        false,
                        true,
                        true,
                    ),
                    (
                        "btn_add_files",
                        er.btn_add_files,
                        explorer_ui::cmd_add_files(lang),
                        false,
                        false,
                        false,
                    ),
                    (
                        "btn_extract",
                        er.btn_extract,
                        explorer_ui::cmd_extract(lang),
                        false,
                        false,
                        false,
                    ),
                    (
                        "btn_rename",
                        er.btn_rename,
                        explorer_ui::cmd_rename(lang),
                        false,
                        false,
                        false,
                    ),
                    (
                        "btn_delete",
                        er.btn_delete,
                        explorer_ui::cmd_delete(lang),
                        false,
                        false,
                        false,
                    ),
                    (
                        "btn_security",
                        er.btn_security,
                        explorer_ui::cmd_security(lang),
                        true,
                        true,
                        false,
                    ),
                    (
                        "btn_more",
                        er.btn_more,
                        explorer_ui::cmd_more(lang),
                        false,
                        false,
                        false,
                    ),
                    (
                        "btn_close",
                        er.btn_close,
                        explorer_ui::cmd_close(lang),
                        false,
                        false,
                        false,
                    ),
                ];
                for (name, rc, txt, has_dot, has_chev, is_bold) in cmd_specs {
                    let left_pad = scale_px(8, dpi)
                        + if has_dot { scale_px(11, dpi) } else { 0 }
                        + scale_px(14, dpi)
                        + scale_px(4, dpi);
                    let right_pad = if has_chev {
                        scale_px(5, dpi) + scale_px(12, dpi) + scale_px(2, dpi)
                    } else {
                        scale_px(7, dpi)
                    };
                    let txt_rc = rect_xywh(
                        rc.left + left_pad,
                        rc.top,
                        (rect_w(rc) - left_pad - right_pad).max(1),
                        rect_h(rc),
                    );
                    let fnt = if is_bold {
                        theme.font_section
                    } else {
                        theme.font_small
                    };
                    check_fit(format!("{size_tag}/{name}"), fnt, txt, txt_rc, 0);
                }
                let pop_create = compute_create_popover(&er, dpi);
                let pop_more = compute_more_popover(&er, dpi);
                let pop_sec = compute_security_popover(&er, dpi);
                let pop_ctx = compute_context_menu(er.client, ew / 2, eh / 2, dpi);
                assert!(rect_w(pop_create.card) > 0 && rect_w(pop_more.card) > 0);
                assert!(rect_w(pop_sec.card) > 0 && rect_w(pop_ctx.card) > 0);
                for (lbl, txt) in [
                    ("pop_new_txt", explorer_ui::pop_new_txt(lang)),
                    ("pop_new_folder", explorer_ui::pop_new_folder(lang)),
                    ("pop_new_zip", explorer_ui::pop_new_zip_vault(lang)),
                ] {
                    check_fit(
                        format!("{size_tag}/{lbl}"),
                        theme.font_small,
                        txt,
                        pop_create.rows[0],
                        scale_px(26, dpi),
                    );
                }
                // CRT16-S1-01: Verify Explorer context menu labels + localized `kbd_enter`/`kbd_del` badges fit cleanly.
                let ctx_ic_sz = scale_px(15, dpi);
                let ctx_kw = scale_px(48, dpi);
                let ctx_items = [
                    ("ctx_open", explorer_ui::ctx_open_ram(lang), kbd_enter(lang)),
                    ("ctx_extract", explorer_ui::ctx_extract(lang), ""),
                    ("ctx_rename", explorer_ui::cmd_rename(lang), "F2"),
                    ("ctx_audit", explorer_ui::ctx_audit(lang), ""),
                    ("ctx_delete", explorer_ui::ctx_delete(lang), kbd_del(lang)),
                ];
                for (idx, (tag, lbl, kbd)) in ctx_items.iter().enumerate() {
                    let row_rc = pop_ctx.rows[idx];
                    let ic_right = row_rc.left + scale_px(10, dpi) + ctx_ic_sz;
                    let right_lim = if kbd.is_empty() {
                        row_rc.right - scale_px(10, dpi)
                    } else {
                        let krc = rect_xywh(
                            row_rc.right - scale_px(8, dpi) - ctx_kw,
                            row_rc.top + scale_px(7, dpi),
                            ctx_kw,
                            rect_h(row_rc) - scale_px(14, dpi),
                        );
                        check_fit(
                            format!("{size_tag}/{tag}_kbd"),
                            theme.font_badge,
                            kbd,
                            krc,
                            scale_px(2, dpi),
                        );
                        krc.left - scale_px(6, dpi)
                    };
                    let trc = rect_xywh(
                        ic_right + scale_px(10, dpi),
                        row_rc.top,
                        (right_lim - ic_right - scale_px(10, dpi)).max(1),
                        rect_h(row_rc),
                    );
                    check_fit(
                        format!("{size_tag}/{tag}_lbl"),
                        theme.font_small,
                        lbl,
                        trc,
                        0,
                    );
                }
            }

            // 5. Secure Viewer: Default & 640px Split-Screen + Header Buttons/Pills + Privacy Popover + Curtain CTA
            for (size_tag, lw, lh) in [
                ("view_default", FLUENT_VIEWER_DEF_W, FLUENT_VIEWER_DEF_H),
                ("view_split640", FLUENT_VIEWER_MIN_W, FLUENT_VIEWER_MIN_H),
            ] {
                let vw = scale_px(lw, dpi);
                let vh = scale_px(lh, dpi);
                let vr = compute_fluent_viewer_rects(
                    vw,
                    vh,
                    dpi,
                    ViewerLayoutInput::new(
                        ViewerLayoutInput::CAN_EDIT
                            | ViewerLayoutInput::CAN_COPY
                            | ViewerLayoutInput::CAN_FIND
                            | ViewerLayoutInput::HAS_CLIPBOARD
                            | ViewerLayoutInput::HAS_BACK_ARCHIVE,
                    ),
                    &[ViewerCtxBtn::hidden(); 4],
                );
                let back_ic_right = vr.btn_back_archive.left + scale_px(7, dpi) + scale_px(14, dpi);
                let back_txt_rc = rect_xywh(
                    back_ic_right + scale_px(3, dpi),
                    vr.btn_back_archive.top,
                    (vr.btn_back_archive.right - back_ic_right - scale_px(6, dpi)).max(16),
                    rect_h(vr.btn_back_archive),
                );
                check_fit(
                    format!("{size_tag}/btn_back_archive"),
                    theme.font_small,
                    viewer_ui::btn_back_archive(lang),
                    back_txt_rc,
                    0,
                );
                let close_x_right = vr.btn_close.left + scale_px(9, dpi) + scale_px(13, dpi);
                let close_esc_left = close_x_right + scale_px(4, dpi);
                let close_esc_rc = rect_xywh(
                    close_esc_left,
                    vr.btn_close.top,
                    (vr.btn_close.right - close_esc_left - scale_px(6, dpi)).max(16),
                    rect_h(vr.btn_close),
                );
                check_fit(
                    format!("{size_tag}/btn_close_esc"),
                    theme.font_small,
                    kbd_esc(lang),
                    close_esc_rc,
                    0,
                );
                assert!(
                    kbd_enter_shift_enter(lang).len() <= 24,
                    "CRT16-S1-01 kbd_enter_shift_enter({}) exceeds zero-realloc +96B budget",
                    lang.bcp47()
                );
                let sh_right = vr.btn_privacy.left + scale_px(18, dpi) + scale_px(13, dpi);
                let ch_left = vr.btn_privacy.right - scale_px(6, dpi) - scale_px(11, dpi);
                let priv_txt_rc = rect_xywh(
                    sh_right + scale_px(4, dpi),
                    vr.btn_privacy.top,
                    (ch_left - sh_right - scale_px(5, dpi)).max(16),
                    rect_h(vr.btn_privacy),
                );
                check_fit(
                    format!("{size_tag}/btn_privacy"),
                    theme.font_small,
                    viewer_ui::btn_privacy(lang),
                    priv_txt_rc,
                    0,
                );
                check_fit(
                    format!("{size_tag}/btn_clear_clip"),
                    theme.font_badge,
                    &viewer_ui::format_clip_countdown(30, lang),
                    vr.btn_clear_clip,
                    scale_px(4, dpi),
                );
                if rect_w(vr.container_pill) > 0 {
                    check_fit(
                        format!("{size_tag}/pill_tfs1_no_mac"),
                        theme.font_badge,
                        viewer_ui::pill_tfs1_no_mac(lang),
                        vr.container_pill,
                        scale_px(4, dpi),
                    );
                }
                let vpop = compute_viewer_privacy_popover(&vr, dpi);
                let cta = compute_viewer_curtain_cta(vr.client, dpi);
                check_fit(
                    format!("{size_tag}/curtain_cta"),
                    theme.font_body,
                    viewer_ui::curtain_cta(lang),
                    cta,
                    scale_px(10, dpi),
                );
                check_fit(
                    format!("{size_tag}/vpop_header"),
                    theme.font_section,
                    viewer_ui::popover_header(lang),
                    rect_xywh(
                        vpop.header.left,
                        vpop.header.top,
                        rect_w(vpop.header) - rect_w(vpop.wda_pill) - scale_px(6, dpi),
                        rect_h(vpop.header),
                    ),
                    0,
                );
            }

            // 6. All 4 Modals at 640x540 minimum surface
            let min_client = rect_xywh(0, 0, scale_px(640, dpi), scale_px(540, dpi));
            let pg = compute_password_gen_layout(min_client, dpi, true);
            assert_text_fits_rect(
                "modal_pwgen/btn_new",
                theme.font_small,
                pwgen_btn_new(lang),
                pg.btn_regen,
                pad_tight,
                dpi,
                lang,
            );
            assert_text_fits_rect(
                "modal_pwgen/btn_insert",
                theme.font_section,
                pwgen_btn_insert(lang),
                pg.btn_insert,
                pad_tight,
                dpi,
                lang,
            );
            assert_text_fits_rect(
                "modal_pwgen/btn_copy(can_insert=true)",
                theme.font_small,
                pwgen_btn_copy(true, lang),
                pg.btn_copy,
                pad_tight,
                dpi,
                lang,
            );
            let pg_no_insert = compute_password_gen_layout(min_client, dpi, false);
            assert_text_fits_rect(
                "modal_pwgen/btn_copy(can_insert=false)",
                theme.font_section,
                pwgen_btn_copy(false, lang),
                pg_no_insert.btn_copy,
                pad_tight,
                dpi,
                lang,
            );
            assert_text_fits_rect(
                "modal_pwgen/btn_close",
                theme.font_small,
                kbd_esc(lang),
                pg.btn_close,
                pad_tight,
                dpi,
                lang,
            );
            let pp = compute_password_prompt_layout(
                min_client,
                dpi,
                explorer_ui::prompt_enc_arch_pw(lang),
            );
            assert!(rect_w(pp.card) <= rect_w(min_client) && rect_h(pp.card) <= rect_h(min_client));
            let ti =
                compute_text_input_layout(min_client, dpi, explorer_ui::exp_new_txt_hint(lang));
            assert!(rect_w(ti.card) <= rect_w(min_client) && rect_h(ti.card) <= rect_h(min_client));
            let dc = compute_delete_confirm_layout_for_lang(
                min_client,
                dpi,
                &DeleteTarget::DiskFile {
                    path: std::path::PathBuf::from("secret_sample.tfs2"),
                    display_label: "secret_sample.tfs2".to_owned().into(),
                },
                false,
                lang,
            );
            assert!(rect_w(dc.card) <= rect_w(min_client) && rect_h(dc.card) <= rect_h(min_client));
        }
    }
    assert!(
        gdi_overflows.is_empty(),
        "Explorer/Viewer GDI clipping failures:\n{}",
        gdi_overflows.join("\n")
    );
}

#[test]
fn blk15a_btn_lang_and_lang_popover_ime_uia_wda_printwindow_hardening() {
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

    // 1. BTN_LANG IME detachment & 12/12 WM_IME_* blocking
    let btn_lang = app.btn_lang_hwnd().expect("btn_lang HWND");
    assert_imm_detached(btn_lang, "BTN_LANG");
    for &msg in &ALL_WM_IME_MSGS {
        // SAFETY: Sends blocked WM_IME_* message to live subclassed BTN_LANG HWND.
        let r = unsafe { SendMessageW(btn_lang, msg, 0, 0) };
        assert_eq!(r, 0, "BTN_LANG must return 0 for WM_IME msg 0x{msg:04X}");
    }
    // SAFETY: Simulates keyboard layout change on BTN_LANG.
    unsafe {
        let _ = SendMessageW(btn_lang, WM_INPUTLANGCHANGE, 0, 0x0409_0409);
    }
    assert_imm_detached(btn_lang, "BTN_LANG post WM_INPUTLANGCHANGE");

    // 2. Open LangPopover via BTN_LANG click
    app.click_control(control_id::BTN_LANG);
    let pop_hwnd = app
        .lang_popover_hwnd()
        .expect("LangPopover must open on BTN_LANG click");
    // SAFETY: Verifies popup HWND is alive.
    assert_ne!(unsafe { IsWindow(pop_hwnd) }, 0);

    // 3. Zero Win32 EDIT/RichEdit/COMBOBOX/LISTBOX child controls
    let child_classes = enumerate_child_classes(pop_hwnd);
    assert!(
        child_classes.is_empty(),
        "LangPopover must have 0 native child controls, got: {child_classes:?}"
    );

    // 4. WDA_EXCLUDEFROMCAPTURE == 0x11
    let mut affinity: u32 = 0;
    // SAFETY: Queries WDA on live LangPopover HWND.
    let wda_ok = unsafe { GetWindowDisplayAffinity(pop_hwnd, ptr::from_mut(&mut affinity)) };
    assert_ne!(wda_ok, 0, "GetWindowDisplayAffinity on LangPopover failed");
    assert_eq!(
        affinity, WDA_EXCLUDEFROMCAPTURE,
        "LangPopover must enforce WDA_EXCLUDEFROMCAPTURE (0x11)"
    );

    // 5. IMM32 detached + 12/12 WM_IME_* == 0 + WM_GETOBJECT == 0 + post-WM_INPUTLANGCHANGE detached
    assert_imm_detached(pop_hwnd, "LangPopover");
    for &msg in &ALL_WM_IME_MSGS {
        // SAFETY: Sends blocked WM_IME_* message to live LangPopover HWND.
        let r = unsafe { SendMessageW(pop_hwnd, msg, 0, 0) };
        assert_eq!(r, 0, "LangPopover must return 0 for WM_IME msg 0x{msg:04X}");
    }
    // SAFETY: Sends blocked UIA WM_GETOBJECT message to live LangPopover HWND.
    let uia = unsafe { SendMessageW(pop_hwnd, WM_GETOBJECT_MSG, 0, 0) };
    assert_eq!(uia, 0, "LangPopover must block WM_GETOBJECT (return 0)");
    // SAFETY: Simulates keyboard layout switch on live LangPopover HWND.
    unsafe {
        let _ = SendMessageW(pop_hwnd, WM_INPUTLANGCHANGE, 0, 0x0411_0411);
    }
    assert_imm_detached(pop_hwnd, "LangPopover post WM_INPUTLANGCHANGE");

    // 6. WM_PRINT & WM_PRINTCLIENT return strictly zero-trace iconic placeholder (different from live render)
    let (lw, lh, live_bgra) = capture_render_to_bgra(pop_hwnd, |hdc| {
        // SAFETY: Renders live LangPopover client area into transient scrubbed DIB.
        assert!(unsafe { app.render_lang_popover_to_hdc(hdc) });
    });
    let (pw1, ph1, print_bgra) = capture_wm_print_msg_bgra(pop_hwnd, WM_PRINT_MSG);
    let (pw2, ph2, printclient_bgra) = capture_wm_print_msg_bgra(pop_hwnd, WM_PRINTCLIENT_MSG);
    assert_eq!((pw1, ph1), (lw, lh));
    assert_eq!((pw2, ph2), (lw, lh));
    let mut expected_iconic =
        vec![0u8; usize::try_from(lw).expect("lw") * usize::try_from(lh).expect("lh") * 4];
    paint_zero_trace_iconic_surface(
        &mut expected_iconic,
        usize::try_from(lw).expect("lw"),
        usize::try_from(lh).expect("lh"),
        ThemeMode::Light,
    );
    assert_eq!(
        print_bgra, expected_iconic,
        "LangPopover WM_PRINT must paint strictly zero-trace iconic surface"
    );
    assert_eq!(
        printclient_bgra, expected_iconic,
        "LangPopover WM_PRINTCLIENT must paint strictly zero-trace iconic surface"
    );
    assert_ne!(
        live_bgra, expected_iconic,
        "LangPopover live surface must contain rendered language rows"
    );

    // 7. Keyboard navigation (VK_DOWN from En -> Ru, VK_RETURN commits & closes popover)
    // SAFETY: Dispatches keyboard navigation directly to live LangPopover HWND.
    unsafe {
        let _ = SendMessageW(pop_hwnd, WM_KEYDOWN, usize::from(VK_DOWN), 0);
        let _ = SendMessageW(pop_hwnd, WM_KEYDOWN, usize::from(VK_RETURN), 0);
    }
    app.pump_pending_messages();
    assert!(
        app.lang_popover_hwnd().is_none(),
        "LangPopover must close after VK_RETURN selection"
    );
    assert_eq!(
        read_window_title(app.hwnd()),
        main_window_title(Lang::Ru),
        "VK_DOWN + VK_RETURN from En must switch MainWindow live to Ru"
    );
    assert_eq!(read_window_title(btn_lang), "RU");

    app.close();
}

#[test]
fn kb_15a_04_lang_popover_click_to_close_dpi_and_wm_close_lifecycle() {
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

    // 1. Direct BTN_LANG open -> close -> reopen toggle.
    app.click_control(control_id::BTN_LANG);
    let pop1 = app.lang_popover_hwnd().expect("popover opens on 1st click");
    app.click_control(control_id::BTN_LANG);
    assert!(
        app.lang_popover_hwnd().is_none(),
        "KB-15A-04: 2nd BTN_LANG click while open must close popover"
    );
    // SAFETY: Verifies closed popover HWND was destroyed.
    assert_eq!(unsafe { IsWindow(pop1) }, 0);
    app.click_control(control_id::BTN_LANG);
    let pop2 = app
        .lang_popover_hwnd()
        .expect("popover reopens on 3rd click");

    // 2. Fast synthetic WA_INACTIVE -> immediate BTN_LANG BN_CLICKED must stay closed (never reopen),
    //    then next BTN_LANG click reopens cleanly.
    // SAFETY: Sends `WM_ACTIVATE(WA_INACTIVE)` directly to live popover HWND.
    unsafe {
        let _ = SendMessageW(pop2, WM_ACTIVATE, WA_INACTIVE as usize, 0);
    }
    // SAFETY: Verifies popover destroyed itself on deactivation.
    assert_eq!(unsafe { IsWindow(pop2) }, 0);
    app.click_control(control_id::BTN_LANG);
    assert!(
        app.lang_popover_hwnd().is_none(),
        "KB-15A-04: BTN_LANG click immediately following WA_INACTIVE must stay closed"
    );
    app.pump_pending_messages();
    app.click_control(control_id::BTN_LANG);
    let pop3 = app
        .lang_popover_hwnd()
        .expect("KB-15A-04: subsequent BTN_LANG click must reopen popover");

    // 3. WM_DPICHANGED on MainWindow must close any open LangPopover cleanly.
    let suggested = rect_xywh(40, 40, 1170, 880);
    let dpi_wparam: WPARAM = (120usize << 16) | 120usize;
    // SAFETY: Sends real `WM_DPICHANGED` (120 DPI) to live MainWindow.
    unsafe {
        let _ = SendMessageW(
            app.hwnd(),
            WM_DPICHANGED,
            dpi_wparam,
            ptr::from_ref(&suggested) as LPARAM,
        );
    }
    assert!(
        app.lang_popover_hwnd().is_none(),
        "KB-15A-04: WM_DPICHANGED must close open LangPopover"
    );
    // SAFETY: Verifies popover HWND was destroyed on DPI change.
    assert_eq!(unsafe { IsWindow(pop3) }, 0);

    // 4. WM_CLOSE on MainWindow must close & destroy any open LangPopover cleanly.
    app.click_control(control_id::BTN_LANG);
    let pop4 = app
        .lang_popover_hwnd()
        .expect("popover open before WM_CLOSE");
    // SAFETY: Dispatches `WM_CLOSE` to live MainWindow.
    unsafe {
        let _ = SendMessageW(app.hwnd(), WM_CLOSE, 0, 0);
    }
    // SAFETY: Verifies popover HWND was destroyed during MainWindow teardown.
    assert_eq!(
        unsafe { IsWindow(pop4) },
        0,
        "KB-15A-04: WM_CLOSE must destroy open LangPopover"
    );
    app.close();
}

#[test]
fn kb_15a_04_all_16_main_buttons_refresh_window_text_on_live_language_switch() {
    let dir = tempdir().expect("tempdir");
    let plain_file = dir.path().join("doc_sample.txt");
    fs::write(&plain_file, b"plain sample").expect("write plain");
    let zip_file = dir.path().join("vault_sample.zip.tfs2");
    fs::write(&zip_file, b"TFS2").expect("write dummy zip.tfs2");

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

    let ctl_text = |cid: u16| -> String {
        // SAFETY: Queries child button HWND on live MainWindow and reads its Win32 caption.
        let child = unsafe { GetDlgItem(app.hwnd(), i32::from(cid)) };
        assert!(!child.is_null(), "missing Main button cid={cid}");
        read_window_title(child)
    };

    // Part A: Regular file source, password hidden -> switch across all 8 locales and verify all 16 buttons.
    app.set_source_path(&plain_file);
    for &lang in &[
        Lang::Ja,
        Lang::Ru,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::PtBr,
        Lang::ZhCn,
        Lang::En,
    ] {
        app.set_language(lang);
        let expected: [(u16, &str); 16] = [
            (control_id::BTN_LANG, lang.short_code()),
            (
                control_id::BTN_THEME,
                theme_toggle_label(ThemeMode::Light, lang),
            ),
            (control_id::BTN_COMPANION, main_ui::btn_companion(lang)),
            (
                control_id::BTN_MODE_ENCRYPT,
                main_ui::btn_mode(OperationMode::Encrypt, lang),
            ),
            (
                control_id::BTN_MODE_DECRYPT,
                main_ui::btn_mode(OperationMode::Decrypt, lang),
            ),
            (
                control_id::BTN_FMT_TFS2,
                main_ui::btn_format(FileFormat::Tfs2, lang),
            ),
            (
                control_id::BTN_FMT_TFS1,
                main_ui::btn_format(FileFormat::Tfs1, lang),
            ),
            (
                control_id::CHK_SHRED_SOURCE,
                main_ui::shred_checkbox_text(false, lang),
            ),
            (control_id::BTN_SRC_FILE, main_ui::btn_file(lang)),
            (control_id::BTN_SRC_DIR, main_ui::btn_folder(lang)),
            (control_id::BTN_DEST_PICK, main_ui::btn_choose(lang)),
            (
                control_id::BTN_TOGGLE_PW,
                main_ui::btn_toggle_pw(false, lang),
            ),
            (
                control_id::BTN_START,
                main_ui::btn_mode(OperationMode::Encrypt, lang),
            ),
            (control_id::BTN_VIEWER, main_ui::btn_ram_open(false, lang)),
            (control_id::BTN_CLEAR_ALL, main_ui::btn_clear(lang)),
            (control_id::BTN_CANCEL, main_ui::btn_cancel(lang)),
        ];
        for (cid, want) in expected {
            let got = ctl_text(cid);
            assert_eq!(
                got,
                want,
                "KB-15A-04: Main button cid={cid} caption stale after switch to {}",
                lang.bcp47()
            );
            if lang != Lang::Ru {
                assert!(
                    !has_cyrillic(&got),
                    "KB-15A-04: Cyrillic leak in cid={cid} for {}: {got:?}",
                    lang.bcp47()
                );
            }
        }
    }

    // Part B: Archive source (`is_explorer=true`) + revealed password (`pw_revealed=true`) -> EN -> JA -> RU.
    app.set_source_path(&zip_file);
    app.click_control(control_id::BTN_TOGGLE_PW);
    for &lang in &[Lang::Ja, Lang::Ru, Lang::En] {
        app.set_language(lang);
        assert_eq!(
            ctl_text(control_id::BTN_TOGGLE_PW),
            main_ui::btn_toggle_pw(true, lang),
            "KB-15A-04: BTN_TOGGLE_PW (revealed) must update on switch to {}",
            lang.bcp47()
        );
        assert_eq!(
            ctl_text(control_id::BTN_VIEWER),
            main_ui::btn_ram_open(true, lang),
            "KB-15A-04: BTN_VIEWER (explorer mode) must update on switch to {}",
            lang.bcp47()
        );
    }

    app.close();
}

#[test]
fn kb_15a_04_explorer_overlays_refresh_live_on_language_switch() {
    let dir = tempdir().expect("tempdir");
    let pw = b"Kb15a04ExplorerOverlays#2026";
    let vault_file = dir.path().join("note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"hello", &vault_file, pw, false, None).expect("encrypt note");

    let mut cfg = SecureExplorerConfig::new(
        dir.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    let exp = SecureExplorerWindow::create_with_lang(cfg, Lang::En).expect("create Explorer");

    // 1. Open TextInputOverlay (`New RAM .txt`) and switch live across all 8 locales.
    exp.click_command(explorer_cmd::BTN_NEW_TXT);
    assert_eq!(
        exp.active_text_input_labels(),
        Some((
            explorer_ui::exp_new_txt_title(Lang::En),
            explorer_ui::exp_new_txt_hint(Lang::En),
        ))
    );
    for &lang in &[
        Lang::Ja,
        Lang::Ru,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::PtBr,
        Lang::ZhCn,
        Lang::En,
    ] {
        exp.set_language(lang);
        let (title, hint) = exp
            .active_text_input_labels()
            .expect("TextInputOverlay must remain open across live language switch");
        assert_eq!(title, explorer_ui::exp_new_txt_title(lang));
        assert_eq!(hint, explorer_ui::exp_new_txt_hint(lang));
        if lang != Lang::Ru {
            assert!(
                !has_cyrillic(title),
                "Cyrillic leak in TextInputOverlay title ({lang:?}): {title:?}"
            );
            assert!(
                !has_cyrillic(hint),
                "Cyrillic leak in TextInputOverlay hint ({lang:?}): {hint:?}"
            );
        }
    }
    exp.send_keydown(VK_ESCAPE);
    assert!(exp.active_text_input_labels().is_none());

    // 2. Lock session and activate selected item to open PasswordPromptOverlay, then switch live across all 8 locales.
    exp.click_command(explorer_cmd::BTN_LOCK_SESSION);
    exp.activate_selected();
    assert_eq!(
        exp.active_password_prompt_reason(),
        Some(explorer_ui::exp_prompt_unlock_master(Lang::En))
    );
    for &lang in &[
        Lang::Ja,
        Lang::Ru,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::PtBr,
        Lang::ZhCn,
        Lang::En,
    ] {
        exp.set_language(lang);
        let reason = exp
            .active_password_prompt_reason()
            .expect("PasswordPromptOverlay must remain open across live language switch");
        assert_eq!(reason, explorer_ui::exp_prompt_unlock_master(lang));
        if lang != Lang::Ru {
            assert!(
                !has_cyrillic(reason),
                "Cyrillic leak in PasswordPromptOverlay reason ({lang:?}): {reason:?}"
            );
        }
    }

    exp.panic_close();
}

#[test]
fn blk15a_live_multi_window_language_switch_static_redacted_titles_zero_leaks_and_zero_disk_writes()
{
    let reg_before = hkcu_pccryptor_key_exists();
    let dir = tempdir().expect("tempdir");
    let portable_guard_dir = dir.path().join("portable_sim");
    fs::create_dir_all(&portable_guard_dir).expect("mkdir portable_sim");

    let pw = b"Blk15aMultiWinSwitch#2026";
    let canary_file = dir.path().join("canary_secret_991122.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"TOP_SECRET_CANARY_TEXT", &canary_file, pw, false, None)
        .expect("encrypt canary txt");

    let zip_bytes = build_zip_in_memory(
        &[(
            "secret_folder/inner_secret_diary_556644.txt",
            b"INNER_CANARY",
        )],
        true,
    )
    .expect("build canary zip");
    let canary_zip = dir.path().join("outer_vault_778899.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &canary_zip, pw, false, None)
        .expect("encrypt canary zip");

    let app = AppWindow::create_with_lang(
        WindowConfig {
            initial_theme: ThemeMode::Dark,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: None,
            shred_confirm_prompt: None,
        },
        Lang::En,
    )
    .expect("create MainWindow");

    // Stage 1: Main + Companion + Secure Explorer (on canary_zip) simultaneously.
    app.click_control(control_id::BTN_COMPANION);
    let comp_hwnd = app.companion_hwnd().expect("Companion open");

    app.set_source_path(&canary_zip);
    app.type_password("Blk15aMultiWinSwitch#2026");
    app.click_control(control_id::BTN_VIEWER);
    let exp_hwnd = app.explorer_hwnd().expect("Explorer open on zip.tfs2");

    // Warm up one switch to stabilize lazy OS/GDI caches before leak measurement.
    app.set_language(Lang::Ja);
    app.set_language(Lang::En);

    // SAFETY: Queries current process GDI/USER handle counts.
    let (gdi_before, user_before) = unsafe {
        let proc = GetCurrentProcess();
        (
            GetGuiResources(proc, GR_GDIOBJECTS),
            GetGuiResources(proc, GR_USEROBJECTS),
        )
    };

    let btn_lang = app.btn_lang_hwnd().expect("btn_lang");
    let forbidden_canaries = [
        "canary_secret_991122",
        "outer_vault_778899",
        "inner_secret_diary_556644",
    ];

    // Switch through all 8 locales twice on Main + Companion + Explorer.
    for _cycle in 0..2 {
        for &lang in &ALL_LANGS {
            app.set_language(lang);
            app.pump_pending_messages();

            let t_main = read_window_title(app.hwnd());
            let t_comp = read_window_title(comp_hwnd);
            let t_exp = read_window_title(exp_hwnd);

            assert_eq!(t_main, main_window_title(lang));
            assert_eq!(t_comp, companion_window_title(lang));
            assert_eq!(t_exp, explorer_window_title(lang));
            assert_eq!(read_window_title(btn_lang), lang.short_code());

            for title in [&t_main, &t_comp, &t_exp] {
                for canary in forbidden_canaries {
                    assert!(
                        !title.contains(canary),
                        "CRT5-02 leak: canary {canary:?} leaked into title {title:?} for lang={}",
                        lang.bcp47()
                    );
                }
            }
        }
    }

    // SAFETY: Queries GDI/USER handle counts after 16 live multi-window language switches (Stage 1).
    let (gdi_after_s1, user_after_s1) = unsafe {
        let proc = GetCurrentProcess();
        (
            GetGuiResources(proc, GR_GDIOBJECTS),
            GetGuiResources(proc, GR_USEROBJECTS),
        )
    };
    assert!(
        gdi_after_s1 <= gdi_before,
        "BLK-15A GDI handle leak across 8-locale Main+Companion+Explorer switches: {gdi_before} -> {gdi_after_s1}"
    );
    assert!(
        user_after_s1 <= user_before,
        "BLK-15A USER handle leak across 8-locale Main+Companion+Explorer switches: {user_before} -> {user_after_s1}"
    );

    // Stage 2: Main + Companion + Standalone Secure Viewer (on canary_file) simultaneously.
    app.set_source_path(&canary_file);
    app.type_password("Blk15aMultiWinSwitch#2026");
    app.click_control(control_id::BTN_VIEWER);
    let view_hwnd = app.viewer_hwnd().expect("Viewer open on txt.tfs2");

    app.set_language(Lang::Ja);
    app.set_language(Lang::En);

    // SAFETY: Queries current process GDI/USER handle counts before Stage 2 switches.
    let (gdi_before_s2, user_before_s2) = unsafe {
        let proc = GetCurrentProcess();
        (
            GetGuiResources(proc, GR_GDIOBJECTS),
            GetGuiResources(proc, GR_USEROBJECTS),
        )
    };

    for _cycle in 0..2 {
        for &lang in &ALL_LANGS {
            app.set_language(lang);
            app.pump_pending_messages();

            let t_main = read_window_title(app.hwnd());
            let t_comp = read_window_title(comp_hwnd);
            let t_view = read_window_title(view_hwnd);

            assert_eq!(t_main, main_window_title(lang));
            assert_eq!(t_comp, companion_window_title(lang));
            assert_eq!(t_view, viewer_window_title(lang));
            assert_eq!(read_window_title(btn_lang), lang.short_code());

            for title in [&t_main, &t_comp, &t_view] {
                for canary in forbidden_canaries {
                    assert!(
                        !title.contains(canary),
                        "CRT5-02 leak: canary {canary:?} leaked into title {title:?} for lang={}",
                        lang.bcp47()
                    );
                }
            }
        }
    }

    // SAFETY: Queries GDI/USER handle counts after 16 live multi-window language switches (Stage 2).
    let (gdi_after_s2, user_after_s2) = unsafe {
        let proc = GetCurrentProcess();
        (
            GetGuiResources(proc, GR_GDIOBJECTS),
            GetGuiResources(proc, GR_USEROBJECTS),
        )
    };
    assert!(
        gdi_after_s2 <= gdi_before_s2,
        "BLK-15A GDI handle leak across 8-locale Main+Companion+Viewer switches: {gdi_before_s2} -> {gdi_after_s2}"
    );
    assert!(
        user_after_s2 <= user_before_s2,
        "BLK-15A USER handle leak across 8-locale Main+Companion+Viewer switches: {user_before_s2} -> {user_after_s2}"
    );

    app.close();

    // Verify 0 portable-dir disk writes and 0 HKCU\Software\PcCryptor registry writes.
    assert_eq!(
        fs::read_dir(&portable_guard_dir).expect("read dir").count(),
        0,
        "BLK-15A must write 0 config/locale files to disk"
    );
    assert_eq!(
        hkcu_pccryptor_key_exists(),
        reg_before,
        "BLK-15A must write 0 registry keys under HKCU\\Software\\PcCryptor"
    );
}

fn zipcrypto_crc32_byte(crc: u32, b: u8) -> u32 {
    let mut c = crc ^ u32::from(b);
    for _ in 0..8 {
        c = if (c & 1) != 0 {
            (c >> 1) ^ 0xEDB8_8320
        } else {
            c >> 1
        };
    }
    c
}

fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = zipcrypto_crc32_byte(crc, b);
    }
    !crc
}

fn build_weak_zipcrypto_zip_bytes(entry_name: &[u8], inner_pw: &[u8], plain: &[u8]) -> Vec<u8> {
    let crc = ieee_crc32(plain);
    let check_byte = (crc >> 24) as u8;
    let mut keys = [0x1234_5678u32, 0x2345_6789u32, 0x3456_7890u32];
    let update = |ks: &mut [u32; 3], p: u8| {
        ks[0] = zipcrypto_crc32_byte(ks[0], p);
        ks[1] = ks[1]
            .wrapping_add(ks[0] & 0xFF)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        let [_, _, _, top] = ks[1].to_le_bytes();
        ks[2] = zipcrypto_crc32_byte(ks[2], top);
    };
    for &b in inner_pw {
        update(&mut keys, b);
    }
    let hdr = [
        0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, check_byte,
    ];
    let mut enc = Vec::with_capacity(12 + plain.len());
    for &p in hdr.iter().chain(plain.iter()) {
        let temp = (keys[2] & 0xFFFF) | 2;
        let [_, ks_byte, _, _] = temp.wrapping_mul(temp ^ 1).to_le_bytes();
        enc.push(p ^ ks_byte);
        update(&mut keys, p);
    }

    let flags: u16 = 0x0801; // bit 0 encrypted (ZipCrypto) | bit 11 UTF-8
    let mut zip = Vec::new();
    // Local file header
    zip.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&flags.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // Store
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&u32::try_from(enc.len()).expect("enc len").to_le_bytes());
    zip.extend_from_slice(&u32::try_from(plain.len()).expect("plain len").to_le_bytes());
    zip.extend_from_slice(
        &u16::try_from(entry_name.len())
            .expect("name len")
            .to_le_bytes(),
    );
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(entry_name);
    zip.extend_from_slice(&enc);

    let cd_offset = u32::try_from(zip.len()).expect("cd offset");
    // Central directory header
    zip.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&flags.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&u32::try_from(enc.len()).expect("enc len").to_le_bytes());
    zip.extend_from_slice(&u32::try_from(plain.len()).expect("plain len").to_le_bytes());
    zip.extend_from_slice(
        &u16::try_from(entry_name.len())
            .expect("name len")
            .to_le_bytes(),
    );
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(entry_name);
    let cd_size = u32::try_from(zip.len()).expect("cd end") - cd_offset;

    // End of central directory
    zip.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

fn open_clipboard_with_retry(owner: HWND) -> bool {
    for _ in 0..40 {
        // SAFETY: Standard Win32 `OpenClipboard` call with bounded retries.
        if unsafe { OpenClipboard(owner) != 0 } {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    false
}

fn clear_clipboard_clean() {
    if open_clipboard_with_retry(ptr::null_mut()) {
        // SAFETY: Clipboard is owned by caller; empties and immediately closes it.
        unsafe {
            let _ = EmptyClipboard();
            let _ = CloseClipboard();
        }
    }
}

struct ForeignClipboardHoldGuard {
    release_tx: Option<mpsc::Sender<()>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ForeignClipboardHoldGuard {
    fn acquire() -> Self {
        let (locked_tx, locked_rx) = mpsc::channel::<bool>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            let cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
            // SAFETY: Dedicated message-only HWND holds clipboard lock until signaled, then releases cleanly.
            unsafe {
                let hwnd = CreateWindowExW(
                    0,
                    cls.as_ptr(),
                    ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
                let ok = !hwnd.is_null() && open_clipboard_with_retry(hwnd);
                let _ = locked_tx.send(ok);
                if ok {
                    let _ = release_rx.recv();
                    let _ = CloseClipboard();
                }
                if !hwnd.is_null() {
                    let _ = DestroyWindow(hwnd);
                }
            }
        });
        assert!(
            locked_rx.recv().unwrap_or(false),
            "CRT15-S4-02 worker failed to lock clipboard"
        );
        Self {
            release_tx: Some(release_tx),
            handle: Some(handle),
        }
    }

    fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if let Some(tx) = self.release_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ForeignClipboardHoldGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[test]
fn crt15_s4_02_live_main_explorer_viewer_locale_switch_preserves_security_warnings_curtain_and_closed_bail(
) {
    let dir = tempdir().expect("tempdir");
    let outer_pw = b"Crt15S402OuterPw#2026!";
    let inner_pw = b"Crt15S402InnerZipCrypto!";

    // Part A: Main -> Explorer -> Viewer on CRT-14 weak ZipCrypto entry inside TFS2 `.zip`.
    let weak_zip = build_weak_zipcrypto_zip_bytes(
        b"legacy_secret.txt",
        inner_pw,
        b"CRT15-S4-01 weak ZipCrypto warning must survive 8-locale switch",
    );
    let weak_vault = dir.path().join("weak_zipcrypto_vault.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&weak_zip, &weak_vault, outer_pw, true, None)
        .expect("encrypt weak zipcrypto vault");

    let app = AppWindow::create_with_lang(
        WindowConfig {
            initial_theme: ThemeMode::Dark,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: None,
            shred_confirm_prompt: None,
        },
        Lang::En,
    )
    .expect("create MainWindow");

    app.set_source_path(&weak_vault);
    app.type_password("Crt15S402OuterPw#2026!");
    app.click_control(control_id::BTN_VIEWER);
    let exp_hwnd = app.explorer_hwnd().expect("Explorer open on weak vault");

    // Opt in to CRT-14 weak ZipCrypto prompt, activate entry, submit inner ZipCrypto password -> opens child Viewer.
    app.set_explorer_confirm_prompt(Some(Box::new(|_, _| true)));
    app.explorer_activate_selected();
    if app
        .explorer_snapshot()
        .is_some_and(|s| s.session.password_prompt_open)
    {
        app.explorer_submit_password_prompt("Crt15S402InnerZipCrypto!", false);
    }
    let child_vhwnd = app
        .explorer_viewer_hwnd()
        .expect("child Viewer must open for opted-in weak ZipCrypto entry");
    let vs_init = app
        .explorer_viewer_snapshot()
        .expect("child Viewer snapshot");
    assert_eq!(
        vs_init.banner_tone,
        BannerTone::Warning,
        "CRT-14 weak ZipCrypto must start with BannerTone::Warning"
    );
    assert_eq!(
        vs_init.banner_text,
        weak_zipcrypto_banner(Lang::En),
        "CRT-14 weak ZipCrypto initial EN banner mismatch"
    );

    let switch_order = [
        Lang::Ja,
        Lang::Ru,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::PtBr,
        Lang::ZhCn,
        Lang::En,
    ];
    for &lang in &switch_order {
        app.set_language(lang);
        app.pump_pending_messages();
        assert_eq!(read_window_title(exp_hwnd), explorer_window_title(lang));
        assert_eq!(read_window_title(child_vhwnd), viewer_window_title(lang));
        let vs = app
            .explorer_viewer_snapshot()
            .expect("child Viewer snapshot after locale switch");
        assert_eq!(
            vs.banner_tone,
            BannerTone::Warning,
            "CRT15-S4-01 weak ZipCrypto warning must NEVER downgrade to Success on switch to {}",
            lang.bcp47()
        );
        assert_eq!(
            vs.banner_text,
            weak_zipcrypto_banner(lang),
            "CRT15-S4-01 weak ZipCrypto banner must re-localize cleanly to {}",
            lang.bcp47()
        );
        if lang != Lang::Ru {
            assert!(
                !has_cyrillic(&vs.banner_text),
                "CRT15-S4-01 Cyrillic leaked in weak ZipCrypto banner ({}): {:?}",
                lang.bcp47(),
                vs.banner_text
            );
        }
        let es = app.explorer_snapshot().expect("Explorer snapshot");
        assert_eq!(
            es.banner_tone,
            BannerTone::Warning,
            "Explorer weak ZipCrypto banner must stay Warning on {}",
            lang.bcp47()
        );
    }
    app.close_active_explorer();

    // Part B + C: Main -> Explorer -> Viewer on clean authenticated TFS2 `.zip`:
    // verify BLK10-EXT-05 `clip_busy_manual` + `clip_retry_busy` AND active `Privacy Curtain`
    // persist and re-localize across ALL 8 locales without downgrading Warning -> Success!
    let clean_zip = build_zip_in_memory(
        &[(
            "clean_note.txt",
            b"Authenticated TFS2 zip note for clip_busy and curtain locale switch verification",
        )],
        true,
    )
    .expect("build clean zip");
    let clean_vault = dir.path().join("clean_vault_s402.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&clean_zip, &clean_vault, outer_pw, true, None)
        .expect("encrypt clean vault");

    app.set_source_path(&clean_vault);
    app.type_password("Crt15S402OuterPw#2026!");
    app.click_control(control_id::BTN_VIEWER);
    let exp2_hwnd = app.explorer_hwnd().expect("Explorer open on clean vault");
    app.explorer_activate_selected();
    let child2_vhwnd = app
        .explorer_viewer_hwnd()
        .expect("child Viewer open on clean_note.txt");

    clear_clipboard_clean();
    app.explorer_viewer_click_command(viewer_cmd::BTN_COPY);
    assert!(
        app.explorer_viewer_snapshot()
            .expect("snap after copy")
            .clipboard
            .active,
        "Protected Clipboard receipt must be armed after BTN_COPY"
    );

    // Hold clipboard on foreign thread to force deterministic `clip_busy_manual` then `clip_retry_busy`.
    let clip_hold = ForeignClipboardHoldGuard::acquire();
    app.explorer_viewer_click_command(viewer_cmd::BTN_CLEAR_CLIP);
    let vs_busy_init = app
        .explorer_viewer_snapshot()
        .expect("snap after busy manual clear");
    assert_eq!(vs_busy_init.banner_tone, BannerTone::Warning);
    assert_eq!(
        vs_busy_init.banner_text,
        viewer_ui::clip_busy_manual(Lang::En)
    );

    for &lang in &switch_order {
        app.set_language(lang);
        app.pump_pending_messages();
        let vs = app
            .explorer_viewer_snapshot()
            .expect("snap during clip_busy_manual locale switch");
        assert_eq!(
            vs.banner_tone,
            BannerTone::Warning,
            "CRT15-S4-01 clip_busy_manual must stay BannerTone::Warning on {}",
            lang.bcp47()
        );
        assert_eq!(
            vs.banner_text,
            viewer_ui::clip_busy_manual(lang),
            "CRT15-S4-01 clip_busy_manual must re-localize cleanly to {}",
            lang.bcp47()
        );
        if lang != Lang::Ru {
            assert!(!has_cyrillic(&vs.banner_text));
        }
    }

    // Trigger timer expiry while clipboard is STILL locked -> `ClipRetryBusy`.
    app.explorer_viewer_force_clipboard_timeout_now();
    let vs_retry_init = app
        .explorer_viewer_snapshot()
        .expect("snap after busy timer retry");
    assert_eq!(vs_retry_init.banner_tone, BannerTone::Warning);
    assert_eq!(
        vs_retry_init.banner_text,
        companion_ui::clip_retry_busy(Lang::En)
    );
    for &lang in &switch_order {
        app.set_language(lang);
        app.pump_pending_messages();
        let vs = app
            .explorer_viewer_snapshot()
            .expect("snap during clip_retry_busy locale switch");
        assert_eq!(
            vs.banner_tone,
            BannerTone::Warning,
            "CRT15-S4-01 clip_retry_busy must stay BannerTone::Warning on {}",
            lang.bcp47()
        );
        assert_eq!(
            vs.banner_text,
            companion_ui::clip_retry_busy(lang),
            "CRT15-S4-01 clip_retry_busy must re-localize cleanly to {}",
            lang.bcp47()
        );
        if lang != Lang::Ru {
            assert!(!has_cyrillic(&vs.banner_text));
        }
    }

    // Release foreign clipboard lock and verify automatic clear completes cleanly.
    clip_hold.release();
    app.explorer_viewer_force_clipboard_timeout_now();
    assert!(
        !app.explorer_viewer_snapshot()
            .expect("snap after clipboard released")
            .clipboard
            .active,
        "Clipboard receipt must clear once foreign holder releases clipboard"
    );
    clear_clipboard_clean();

    // Part C: Active Privacy Curtain across BOTH Explorer and child Viewer must stay armed on live 8-locale switch.
    app.explorer_trigger_focus_loss();
    app.explorer_viewer_trigger_focus_loss();
    assert!(
        app.explorer_snapshot()
            .expect("exp snap")
            .session
            .curtain_active,
        "Explorer Privacy Curtain must arm on focus loss"
    );
    assert!(
        app.explorer_viewer_snapshot()
            .expect("view snap")
            .privacy
            .curtain_active,
        "Child Viewer Privacy Curtain must arm on focus loss"
    );
    for &lang in &switch_order {
        app.set_language(lang);
        app.pump_pending_messages();
        assert_eq!(read_window_title(exp2_hwnd), explorer_window_title(lang));
        assert_eq!(read_window_title(child2_vhwnd), viewer_window_title(lang));
        assert!(
            app.explorer_snapshot()
                .expect("exp snap curtain")
                .session
                .curtain_active,
            "Explorer Privacy Curtain must remain armed across switch to {}",
            lang.bcp47()
        );
        assert!(
            app.explorer_viewer_snapshot()
                .expect("view snap curtain")
                .privacy
                .curtain_active,
            "Child Viewer Privacy Curtain must remain armed across switch to {}",
            lang.bcp47()
        );
    }

    app.close();

    // Part D: `st.privacy.closed == true` early bail (`CRT15-S4-01`).
    let single_txt = dir.path().join("closed_bail.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"closed bail check", &single_txt, outer_pw, true, None)
        .expect("encrypt closed_bail.txt.tfs2");
    let mut vcfg = SecureViewerConfig::new(
        single_txt,
        LockedBytes::from_slice(outer_pw),
        ThemeMode::Light,
    );
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create_with_lang(vcfg, Lang::En).expect("create Viewer");
    assert_eq!(viewer.current_lang(), Lang::En);
    viewer.send_wm_close();
    assert!(
        viewer.snapshot().closed,
        "Viewer must report closed == true after WM_CLOSE"
    );
    viewer.set_language(Lang::Ja);
    assert!(viewer.snapshot().closed);
    assert_eq!(
        viewer.current_lang(),
        Lang::En,
        "CRT15-S4-01 closed Viewer must bail out early without mutating locale/theme"
    );
}

#[test]
fn kb_15a2r1_01_live_plain_and_legacy_tfs1_archives_preserve_accurate_banners_across_8_locales() {
    let dir = tempdir().expect("tempdir");
    let switch_order = [
        Lang::Ja,
        Lang::Ru,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::PtBr,
        Lang::ZhCn,
        Lang::En,
    ];

    let app = AppWindow::create_with_lang(
        WindowConfig {
            initial_theme: ThemeMode::Dark,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: None,
            shred_confirm_prompt: None,
        },
        Lang::En,
    )
    .expect("create MainWindow");

    // Part A: Plain unencrypted opt-in `.zip` via Main -> Explorer -> Viewer.
    // Must show PlainOptIn banner across all 8 locales and NEVER falsely overwrite with ZipCrypto!
    let plain_dir = dir.path().join("plain_optin_case");
    fs::create_dir_all(&plain_dir).expect("mkdir plain_dir");
    let plain_zip_bytes = build_zip_in_memory(
        &[(
            "plain_note.txt",
            b"Plain opt-in archive note for KB-15A2R1-01 8-locale switch verification",
        )],
        true,
    )
    .expect("build plain zip");
    let plain_zip_path = plain_dir.join("plain_optin.zip");
    fs::write(&plain_zip_path, &plain_zip_bytes).expect("write plain_optin.zip");

    app.set_source_path(&plain_dir);
    app.click_control(control_id::BTN_VIEWER);
    let plain_exp_hwnd = app.explorer_hwnd().expect("Explorer open on plain_dir");
    app.set_explorer_confirm_prompt(Some(Box::new(|_, _| true)));
    // Activate plain_optin.zip in folder -> enters plain archive, then activate plain_note.txt -> child Viewer.
    app.explorer_activate_selected();
    assert!(
        app.explorer_snapshot()
            .expect("plain exp snap")
            .view
            .is_plain_archive,
        "Explorer must open plain_optin.zip in PlainOptIn mode"
    );
    app.explorer_activate_selected();
    let plain_vhwnd = app
        .explorer_viewer_hwnd()
        .expect("child Viewer must open for plain_optin.zip entry");
    let plain_init = app
        .explorer_viewer_snapshot()
        .expect("plain child Viewer snapshot");
    assert_eq!(plain_init.banner_tone, BannerTone::Warning);
    assert_eq!(
        plain_init.banner_text,
        ArchiveOpenMode::PlainOptIn
            .persistent_banner(Lang::En)
            .expect("PlainOptIn banner"),
        "KB-15A2R1-01 initial PlainOptIn EN banner mismatch"
    );
    assert_ne!(plain_init.banner_text, weak_zipcrypto_banner(Lang::En));

    for &lang in &switch_order {
        app.set_language(lang);
        app.pump_pending_messages();
        assert_eq!(
            read_window_title(plain_exp_hwnd),
            explorer_window_title(lang)
        );
        assert_eq!(read_window_title(plain_vhwnd), viewer_window_title(lang));
        let vs = app
            .explorer_viewer_snapshot()
            .expect("plain child Viewer snapshot after switch");
        let expected_plain = ArchiveOpenMode::PlainOptIn
            .persistent_banner(lang)
            .expect("PlainOptIn banner");
        assert_eq!(
            vs.banner_tone,
            BannerTone::Warning,
            "KB-15A2R1-01 PlainOptIn banner must stay BannerTone::Warning on {}",
            lang.bcp47()
        );
        assert_eq!(
            vs.banner_text,
            expected_plain,
            "KB-15A2R1-01 PlainOptIn banner must re-localize accurately on {}",
            lang.bcp47()
        );
        assert_ne!(
            vs.banner_text,
            weak_zipcrypto_banner(lang),
            "KB-15A2R1-01 PlainOptIn must NEVER falsely display ZipCrypto banner on {}",
            lang.bcp47()
        );
        if lang != Lang::Ru {
            assert!(
                !has_cyrillic(&vs.banner_text),
                "KB-15A2R1-01 Cyrillic leaked in PlainOptIn banner ({}): {:?}",
                lang.bcp47(),
                vs.banner_text
            );
        }
    }
    app.close_active_explorer();

    // Part B: Legacy unauthenticated `TFS1` `.zip.tfs1` via Main -> Explorer -> Viewer.
    // Must show legacy TFS1 no-MAC banner across all 8 locales and NEVER falsely overwrite with ZipCrypto!
    let tfs1_dir = dir.path().join("legacy_tfs1_case");
    fs::create_dir_all(&tfs1_dir).expect("mkdir tfs1_dir");
    let tfs1_pw = b"Kb15a2r1LegacyTfs1Pw#2026!";
    let tfs1_zip_bytes = build_zip_in_memory(
        &[(
            "legacy_note.txt",
            b"Legacy TFS1 archive note for KB-15A2R1-01 8-locale switch verification",
        )],
        true,
    )
    .expect("build tfs1 zip");
    let tfs1_vault = tfs1_dir.join("legacy_vault.zip.tfs1");
    encrypt_bytes_to_tfs1_atomic(&tfs1_zip_bytes, &tfs1_vault, tfs1_pw, true, None)
        .expect("encrypt legacy_vault.zip.tfs1");

    app.set_source_path(&tfs1_dir);
    app.type_password("Kb15a2r1LegacyTfs1Pw#2026!");
    app.click_control(control_id::BTN_VIEWER);
    let tfs1_exp_hwnd = app.explorer_hwnd().expect("Explorer open on tfs1_dir");
    app.set_explorer_confirm_prompt(Some(Box::new(|_, _| true)));
    // Activate legacy_vault.zip.tfs1 -> opt-in TFS1 -> enters archive, then activate legacy_note.txt -> child Viewer.
    app.explorer_activate_selected();
    assert_eq!(
        app.explorer_snapshot()
            .expect("tfs1 exp snap")
            .view
            .outer_container,
        Some(ContainerKind::Tfs1),
        "Explorer must open legacy_vault.zip.tfs1 with ContainerKind::Tfs1"
    );
    app.explorer_activate_selected();
    let tfs1_vhwnd = app
        .explorer_viewer_hwnd()
        .expect("child Viewer must open for legacy_vault.zip.tfs1 entry");
    let tfs1_init = app
        .explorer_viewer_snapshot()
        .expect("tfs1 child Viewer snapshot");
    assert_eq!(tfs1_init.container_kind, Some(ContainerKind::Tfs1));
    assert!(!tfs1_init.authenticated);
    assert_eq!(tfs1_init.banner_tone, BannerTone::Warning);
    assert_eq!(
        tfs1_init.banner_text,
        legacy_tfs1_archive_banner(Lang::En),
        "KB-15A2R1-01 initial legacy TFS1 EN banner mismatch"
    );
    assert_ne!(tfs1_init.banner_text, weak_zipcrypto_banner(Lang::En));

    for &lang in &switch_order {
        app.set_language(lang);
        app.pump_pending_messages();
        assert_eq!(
            read_window_title(tfs1_exp_hwnd),
            explorer_window_title(lang)
        );
        assert_eq!(read_window_title(tfs1_vhwnd), viewer_window_title(lang));
        let vs = app
            .explorer_viewer_snapshot()
            .expect("tfs1 child Viewer snapshot after switch");
        assert_eq!(
            vs.banner_tone,
            BannerTone::Warning,
            "KB-15A2R1-01 legacy TFS1 banner must stay BannerTone::Warning on {}",
            lang.bcp47()
        );
        assert_eq!(
            vs.banner_text,
            viewer_ui::banner_legacy_tfs1(lang),
            "KB-15A2R1-01 legacy TFS1 banner must re-localize to banner_legacy_tfs1 on {}",
            lang.bcp47()
        );
        assert_ne!(
            vs.banner_text,
            weak_zipcrypto_banner(lang),
            "KB-15A2R1-01 legacy TFS1 must NEVER falsely display ZipCrypto banner on {}",
            lang.bcp47()
        );
        if lang != Lang::Ru {
            assert!(
                !has_cyrillic(&vs.banner_text),
                "KB-15A2R1-01 Cyrillic leaked in legacy TFS1 banner ({}): {:?}",
                lang.bcp47(),
                vs.banner_text
            );
        }
    }

    app.close();
}

#[test]
fn kb_15a2r1_02_live_zip_browser_sos_tfs1_and_tfs2_preserve_security_banners_across_8_locales() {
    let dir = tempdir().expect("tempdir");
    let pw = b"Kb15a2r102ZipBrowser#2026!";
    let switch_order = [
        Lang::Ja,
        Lang::Ru,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::PtBr,
        Lang::ZhCn,
        Lang::En,
    ];

    // Part A: SendOtherSocials TFS1 ZIP directly in SecureViewerWindow (`ViewerMode::ZipBrowser`).
    // Live 8-locale switch MUST preserve `BannerTone::Warning` + `viewer_ui::banner_sos_tfs1(lang)`.
    let sos_path = dir.path().join("sos_backup_legacy.bin");
    encrypt_sos_tfs1_compat_atomic(
        &[("diary.txt", b"SendOtherSocials TFS1 ZIP payload")],
        &sos_path,
        pw,
        true,
        None,
    )
    .expect("encrypt sos_tfs1 zip");

    let mut sos_cfg =
        SecureViewerConfig::new(sos_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    sos_cfg.show_window = false;
    sos_cfg.allow_legacy_tfs1 = true;
    let sos_viewer =
        SecureViewerWindow::create_with_lang(sos_cfg, Lang::En).expect("create SOS Viewer");
    let sos_init = sos_viewer.snapshot();
    assert_eq!(sos_init.media.mode, ViewerMode::ZipBrowser);
    assert_eq!(sos_init.container_kind, Some(ContainerKind::SosTfs1));
    assert!(!sos_init.authenticated);
    assert_eq!(sos_init.banner_tone, BannerTone::Warning);
    assert_eq!(sos_init.banner_text, viewer_ui::banner_sos_tfs1(Lang::En));

    for &lang in &switch_order {
        sos_viewer.set_language(lang);
        let vs = sos_viewer.snapshot();
        assert_eq!(vs.media.mode, ViewerMode::ZipBrowser);
        assert_eq!(
            vs.banner_tone,
            BannerTone::Warning,
            "KB-15A2R1-02 SosTfs1 ZipBrowser must keep BannerTone::Warning on {}",
            lang.bcp47()
        );
        assert_eq!(
            vs.banner_text,
            viewer_ui::banner_sos_tfs1(lang),
            "KB-15A2R1-02 SosTfs1 ZipBrowser must keep no-MAC banner_sos_tfs1 on {}",
            lang.bcp47()
        );
        assert_ne!(
            vs.banner_text,
            viewer_ui::zip_view_short(lang),
            "KB-15A2R1-02 SosTfs1 ZipBrowser must NOT erase no-MAC warning with zip_view_short on {}",
            lang.bcp47()
        );
        if lang != Lang::Ru {
            assert!(
                !has_cyrillic(&vs.banner_text),
                "KB-15A2R1-02 Cyrillic leaked in SosTfs1 banner ({}): {:?}",
                lang.bcp47(),
                vs.banner_text
            );
        }
    }
    sos_viewer.panic_close();

    // Part B: Authenticated TFS2 ZIP directly in SecureViewerWindow (`ViewerMode::ZipBrowser`).
    // Live 8-locale switch MUST NOT degrade healthy TFS2 ZIP into a spurious Warning (`zip_view_short`).
    let tfs2_zip_bytes =
        build_zip_in_memory(&[("report.txt", b"Authenticated TFS2 ZIP payload")], true)
            .expect("build tfs2 zip");
    let tfs2_path = dir.path().join("authenticated_zip_vault.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&tfs2_zip_bytes, &tfs2_path, pw, true, None)
        .expect("encrypt tfs2 zip");

    let mut tfs2_cfg =
        SecureViewerConfig::new(tfs2_path, LockedBytes::from_slice(pw), ThemeMode::Light);
    tfs2_cfg.show_window = false;
    let tfs2_viewer =
        SecureViewerWindow::create_with_lang(tfs2_cfg, Lang::En).expect("create TFS2 ZIP Viewer");
    let tfs2_init = tfs2_viewer.snapshot();
    assert_eq!(tfs2_init.media.mode, ViewerMode::ZipBrowser);
    assert_eq!(tfs2_init.container_kind, Some(ContainerKind::Tfs2));
    assert!(tfs2_init.authenticated);
    assert_eq!(tfs2_init.banner_tone, BannerTone::Success);
    assert_eq!(tfs2_init.banner_text, viewer_ui::banner_tfs2_ok(Lang::En));

    for &lang in &switch_order {
        tfs2_viewer.set_language(lang);
        let vs = tfs2_viewer.snapshot();
        assert_eq!(vs.media.mode, ViewerMode::ZipBrowser);
        assert_eq!(
            vs.banner_tone,
            BannerTone::Success,
            "KB-15A2R1-02 healthy TFS2 ZipBrowser must stay BannerTone::Success on {}",
            lang.bcp47()
        );
        assert_eq!(
            vs.banner_text,
            viewer_ui::banner_tfs2_ok(lang),
            "KB-15A2R1-02 healthy TFS2 ZipBrowser must re-localize cleanly to banner_tfs2_ok on {}",
            lang.bcp47()
        );
        assert_ne!(
            vs.banner_text,
            viewer_ui::zip_view_short(lang),
            "KB-15A2R1-02 healthy TFS2 ZipBrowser must NOT degrade to zip_view_short on {}",
            lang.bcp47()
        );
        if lang != Lang::Ru {
            assert!(
                !has_cyrillic(&vs.banner_text),
                "KB-15A2R1-02 Cyrillic leaked in TFS2 ZipBrowser banner ({}): {:?}",
                lang.bcp47(),
                vs.banner_text
            );
        }
    }
    tfs2_viewer.panic_close();
}

#[test]
fn crt16_s1_s2_gui_i18n_native_linguistics_and_kbd_parity() {
    // CRT16-S2-01 (`ES`/`PT-BR` archive terminology & verb `explorar`)
    assert_eq!(viewer_ui::btn_back_archive(Lang::Es), "Volver");
    assert_eq!(viewer_ui::btn_back_archive(Lang::PtBr), "Voltar");
    assert!(viewer_ui::err_open_in_explorer(Lang::Es).contains("archivo comprimido"));
    assert!(viewer_ui::err_open_in_explorer(Lang::Es).contains("para explorar todos los archivos"));
    assert!(viewer_ui::err_open_in_explorer(Lang::PtBr).contains("arquivo compactado"));
    assert!(viewer_ui::err_open_in_explorer(Lang::PtBr).contains("para explorar todos os arquivos"));
    assert!(explorer_ui::format_zip_collisions_prompt(2, Lang::PtBr).contains("no cofre?"));

    // CRT16-S2-02 (`PT-BR` feminine `limpas`, full `área de transferência protegida`, `precisa de chave`)
    assert!(main_ui::idle_lock_banner(true, true, Lang::PtBr)
        .contains("área de transferência protegida limpas na RAM."));
    assert!(main_ui::idle_lock_banner(false, true, Lang::PtBr)
        .contains("chaves PQ e área de transferência protegida limpas na RAM."));
    let need_key_one = VaultAuditSummary {
        total_checked: 1,
        ok_count: 0,
        needs_key_count: 1,
        ..Default::default()
    };
    let need_key_two = VaultAuditSummary {
        total_checked: 2,
        ok_count: 1,
        needs_key_count: 1,
        ..Default::default()
    };
    // CRT16-S2-02 + CRT16-S2-03 (`ES`/`PT-BR` singular vs plural + `precisa de chave`)
    assert!(explorer_ui::format_audit_summary(&need_key_one, Lang::Es).starts_with("Verificado 1 "));
    assert!(
        explorer_ui::format_audit_summary(&need_key_two, Lang::Es).starts_with("Verificados 2 ")
    );
    let pt_one = explorer_ui::format_audit_summary(&need_key_one, Lang::PtBr);
    assert!(pt_one.starts_with("Verificado 1 "));
    assert!(pt_one.contains("precisa de chave"));
    assert!(
        explorer_ui::format_audit_summary(&need_key_two, Lang::PtBr).starts_with("Verificados 2 ")
    );

    // CRT16-S1-01 (`DE`/`FR`/`ES` keyboard shortcut parity)
    assert_eq!(kbd_enter(Lang::Fr), "Entrée");
    assert_eq!(kbd_enter(Lang::En), "Enter");
    assert_eq!(kbd_esc(Lang::Fr), "Échap");
    assert_eq!(kbd_esc(Lang::En), "Esc");
    assert_eq!(kbd_enter_shift_enter(Lang::De), "Enter / Umschalt+Enter");
    assert_eq!(kbd_enter_shift_enter(Lang::Fr), "Entrée / Maj+Entrée");
    assert_eq!(kbd_enter_shift_enter(Lang::Es), "Enter / Mayús+Enter");
    assert_eq!(kbd_enter_shift_enter(Lang::En), "Enter / Shift+Enter");
}

#[test]
fn crt16_s3_01_viewer_sticky_banner_recopy_clears_and_save_preserves_clip_busy_while_clearing_tfs1_cancel(
) {
    let dir = tempdir().expect("tempdir");
    let pw = b"Crt16S301StickyBanner#2026!";
    let switch_order = [
        Lang::Ja,
        Lang::Ru,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::PtBr,
        Lang::ZhCn,
        Lang::En,
    ];

    // Part A: Successful re-copy via `BTN_COPY` clears `ClipBusyManual` so locale switches never resurrect it.
    let txt_tfs2 = dir.path().join("sticky_recopy.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"Line one for re-copy test", &txt_tfs2, pw, true, None)
        .expect("encrypt sticky_recopy.txt.tfs2");
    let mut cfg = SecureViewerConfig::new(
        txt_tfs2.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create_with_lang(cfg, Lang::En).expect("create Viewer A");

    clear_clipboard_clean();
    viewer.click_command(viewer_cmd::BTN_COPY);
    let hold1 = ForeignClipboardHoldGuard::acquire();
    viewer.click_command(viewer_cmd::BTN_CLEAR_CLIP);
    assert_eq!(viewer.snapshot().banner_tone, BannerTone::Warning);
    assert_eq!(
        viewer.snapshot().banner_text,
        viewer_ui::clip_busy_manual(Lang::En)
    );
    viewer.set_language(Lang::Fr);
    assert_eq!(
        viewer.snapshot().banner_text,
        viewer_ui::clip_busy_manual(Lang::Fr)
    );
    hold1.release();

    // Successful re-copy must clear `ClipBusyManual` so subsequent switches stay `BannerTone::Success`.
    viewer.click_command(viewer_cmd::BTN_COPY);
    assert!(viewer.snapshot().clipboard.active);
    for &lang in &switch_order {
        viewer.set_language(lang);
        let vs = viewer.snapshot();
        assert_eq!(
            vs.banner_tone,
            BannerTone::Success,
            "CRT16-S3-01 BTN_COPY Ok must clear ClipBusyManual on {}",
            lang.bcp47()
        );
        assert_ne!(vs.banner_text, viewer_ui::clip_busy_manual(lang));
        assert_eq!(vs.banner_text, viewer_ui::banner_tfs2_ok(lang));
    }

    // Part B: Successful re-copy via `PasswordGenOverlay` clears `ClipRetryBusy`.
    let hold2 = ForeignClipboardHoldGuard::acquire();
    viewer.force_clipboard_timeout_now();
    assert_eq!(viewer.snapshot().banner_tone, BannerTone::Warning);
    assert_eq!(
        viewer.snapshot().banner_text,
        companion_ui::clip_retry_busy(Lang::En)
    );
    viewer.set_language(Lang::De);
    assert_eq!(
        viewer.snapshot().banner_text,
        companion_ui::clip_retry_busy(Lang::De)
    );
    hold2.release();

    viewer.open_password_generator();
    viewer.password_gen_copy_protected();
    assert!(viewer.snapshot().clipboard.active);
    for &lang in &switch_order {
        viewer.set_language(lang);
        let vs = viewer.snapshot();
        assert_eq!(
            vs.banner_tone,
            BannerTone::Success,
            "CRT16-S3-01 pwgen copy Ok must clear ClipRetryBusy on {}",
            lang.bcp47()
        );
        assert_ne!(vs.banner_text, companion_ui::clip_retry_busy(lang));
        assert_eq!(vs.banner_text, viewer_ui::banner_tfs2_ok(lang));
    }

    // Part C1: Atomic TFS2 save MUST preserve active `ClipBusyManual` (never silently clear it).
    let hold3 = ForeignClipboardHoldGuard::acquire();
    viewer.click_command(viewer_cmd::BTN_CLEAR_CLIP);
    assert_eq!(viewer.snapshot().banner_tone, BannerTone::Warning);
    assert_eq!(
        viewer.snapshot().banner_text,
        viewer_ui::clip_busy_manual(Lang::En)
    );
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('!');
    viewer.click_command(viewer_cmd::BTN_SAVE);
    assert!(
        !viewer.snapshot().doc.dirty,
        "TFS2 document save must succeed while clipboard is held"
    );
    for &lang in &[Lang::Es, Lang::PtBr, Lang::En] {
        viewer.set_language(lang);
        let vs = viewer.snapshot();
        assert_eq!(
            vs.banner_tone,
            BannerTone::Warning,
            "CRT16-S3-01 save must preserve active ClipBusyManual warning on {}",
            lang.bcp47()
        );
        assert_eq!(
            vs.banner_text,
            viewer_ui::clip_busy_manual(lang),
            "CRT16-S3-01 save must keep ClipBusyManual re-localizable on {}",
            lang.bcp47()
        );
    }
    hold3.release();
    viewer.force_clipboard_timeout_now();
    clear_clipboard_clean();
    viewer.panic_close();

    // Part C2: Confirmed TFS1 -> TFS2 upgrade save MUST clear `Tfs1SaveCancelled`.
    let txt_tfs1 = dir.path().join("legacy_upgrade.txt.tfs1");
    encrypt_bytes_to_tfs1_atomic(b"Legacy TFS1 note body", &txt_tfs1, pw, true, None)
        .expect("encrypt legacy_upgrade.txt.tfs1");
    let mut cfg1 = SecureViewerConfig::new(txt_tfs1, LockedBytes::from_slice(pw), ThemeMode::Light);
    cfg1.show_window = false;
    cfg1.allow_legacy_tfs1 = true;
    let viewer1 = SecureViewerWindow::create_with_lang(cfg1, Lang::En).expect("create TFS1 Viewer");
    viewer1.click_command(viewer_cmd::BTN_EDIT);
    viewer1.send_char('+');
    viewer1.set_confirm_prompt(Some(Box::new(|_, _| false)));
    viewer1.click_command(viewer_cmd::BTN_SAVE);
    assert_eq!(viewer1.snapshot().banner_tone, BannerTone::Warning);
    assert_eq!(
        viewer1.snapshot().banner_text,
        viewer_ui::tfs1_save_cancelled(Lang::En)
    );
    viewer1.set_language(Lang::PtBr);
    assert_eq!(
        viewer1.snapshot().banner_text,
        viewer_ui::tfs1_save_cancelled(Lang::PtBr)
    );

    // Now confirm upgrade save -> `Tfs1SaveCancelled` must clear and never resurrect across 8 locales.
    viewer1.set_confirm_prompt(Some(Box::new(|_, _| true)));
    viewer1.click_command(viewer_cmd::BTN_SAVE);
    assert!(!viewer1.snapshot().doc.dirty);
    assert_eq!(viewer1.snapshot().format, Some(FileFormat::Tfs2));
    for &lang in &switch_order {
        viewer1.set_language(lang);
        let vs = viewer1.snapshot();
        assert_eq!(
            vs.banner_tone,
            BannerTone::Success,
            "CRT16-S3-01 confirmed TFS1->TFS2 save must clear Tfs1SaveCancelled on {}",
            lang.bcp47()
        );
        assert_ne!(vs.banner_text, viewer_ui::tfs1_save_cancelled(lang));
        assert_eq!(vs.banner_text, viewer_ui::banner_tfs2_ok(lang));
    }
    viewer1.panic_close();
}

#[test]
fn crt16_s3_02_explorer_and_companion_bail_on_closing_or_closed_while_preserving_locked_curtain_switch(
) {
    let dir = tempdir().expect("tempdir");
    let pw = b"Crt16S302ClosingBail#2026!";

    // Part A: Explorer `LOCKED` + `Privacy Curtain` MUST still switch locales cleanly.
    let exp_dir = dir.path().join("exp_locked_curtain");
    fs::create_dir_all(&exp_dir).expect("mkdir exp_dir");
    let plain_zip_bytes =
        build_zip_in_memory(&[("entry.txt", b"Plain zip for modal close test")], true)
            .expect("build plain zip");
    fs::write(exp_dir.join("sample_plain.zip"), &plain_zip_bytes).expect("write sample_plain.zip");

    let mut ecfg_a = SecureExplorerConfig::new(
        exp_dir.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    ecfg_a.show_window = false;
    let exp_a =
        SecureExplorerWindow::create_with_lang(ecfg_a, Lang::En).expect("create Explorer A");
    exp_a.click_command(explorer_cmd::BTN_LOCK_SESSION);
    // SAFETY: Triggers focus-loss Privacy Curtain on live Explorer window.
    unsafe {
        let _ = SendMessageW(exp_a.hwnd(), WM_ACTIVATE, WA_INACTIVE as usize, 0);
    }
    assert!(exp_a.snapshot().session.keyring.locked);
    assert!(exp_a.snapshot().session.curtain_active);
    for &lang in &[Lang::De, Lang::Fr, Lang::Ja, Lang::En] {
        exp_a.set_language(lang);
        assert_eq!(
            exp_a.current_lang(),
            lang,
            "CRT16-S3-02 locked+curtain Explorer must still switch locale to {}",
            lang.bcp47()
        );
        assert_eq!(read_window_title(exp_a.hwnd()), explorer_window_title(lang));
        assert!(exp_a.snapshot().session.keyring.locked);
        assert!(exp_a.snapshot().session.curtain_active);
    }
    // Part B: Explorer `CLOSED` bails early without mutating locale.
    // SAFETY: Sends `WM_CLOSE` to live Explorer window while keeping handle wrapper to test post-close bail.
    unsafe {
        let _ = SendMessageW(exp_a.hwnd(), WM_CLOSE, 0, 0);
    }
    assert!(
        exp_a.snapshot().closed,
        "Explorer must report closed == true after WM_CLOSE"
    );
    exp_a.set_language(Lang::Ja);
    assert_eq!(
        exp_a.current_lang(),
        Lang::En,
        "CRT16-S3-02 CLOSED Explorer must bail early without mutating locale"
    );
    drop(exp_a);

    // Part C: Explorer `PENDING_CLOSE_AFTER_MODAL` bails early during active modal confirmation
    // (triggered by opting in to a legacy unauthenticated `TFS1` container).
    let exp_dir_b = dir.path().join("exp_pending_close_modal");
    fs::create_dir_all(&exp_dir_b).expect("mkdir exp_dir_b");
    encrypt_bytes_to_tfs1_atomic(
        &plain_zip_bytes,
        &exp_dir_b.join("legacy_modal_trigger.zip.tfs1"),
        pw,
        true,
        None,
    )
    .expect("encrypt legacy_modal_trigger.zip.tfs1");
    let mut ecfg_b =
        SecureExplorerConfig::new(exp_dir_b, LockedBytes::from_slice(pw), ThemeMode::Light);
    ecfg_b.show_window = false;
    let exp_b = Rc::new(
        SecureExplorerWindow::create_with_lang(ecfg_b, Lang::En).expect("create Explorer B"),
    );
    let exp_modal_fired = Rc::new(AtomicBool::new(false));
    let exp_weak = Rc::downgrade(&exp_b);
    let exp_flag = Rc::clone(&exp_modal_fired);
    exp_b.set_confirm_prompt(Some(Box::new(move |_, _| {
        exp_flag.store(true, Ordering::SeqCst);
        if let Some(exp) = exp_weak.upgrade() {
            // SAFETY: Sends `WM_CLOSE` while `modal_depth > 0`, setting `PENDING_CLOSE_AFTER_MODAL`.
            unsafe {
                let _ = SendMessageW(exp.hwnd(), WM_CLOSE, 0, 0);
            }
            exp.set_language(Lang::Ja);
            assert_eq!(
                exp.current_lang(),
                Lang::En,
                "CRT16-S3-02 Explorer PENDING_CLOSE_AFTER_MODAL must bail without mutating locale"
            );
            assert_eq!(
                read_window_title(exp.hwnd()),
                explorer_window_title(Lang::En)
            );
        }
        false
    })));
    exp_b.activate_selected();
    assert!(
        exp_modal_fired.load(Ordering::SeqCst),
        "Explorer modal confirm callback must have fired"
    );
    exp_b.set_confirm_prompt(None);
    drop(exp_b);

    // Part D1: Companion `PendingCloseAfterModal` bails early during active modal confirmation.
    let src_sample = dir.path().join("comp_sample.txt");
    fs::write(&src_sample, b"Companion modal close test").expect("write comp_sample.txt");
    let dst_sos = dir.path().join("comp_out.zip");
    let comp_a = Rc::new(
        CompanionWindow::create_with_lang(
            Rc::new(RefCell::new(None)),
            src_sample.clone(),
            ThemeMode::Light,
            Lang::En,
            false,
        )
        .expect("create Companion A"),
    );
    comp_a.type_password("CompCloseBailPw#2026!");
    let comp_modal_fired = Rc::new(AtomicBool::new(false));
    let comp_weak = Rc::downgrade(&comp_a);
    let comp_flag = Rc::clone(&comp_modal_fired);
    comp_a.set_confirm_prompt(Some(Box::new(move |_, _| {
        comp_flag.store(true, Ordering::SeqCst);
        if let Some(comp) = comp_weak.upgrade() {
            // SAFETY: Sends `WM_CLOSE` while `modal_depth > 0`, entering `PendingCloseAfterModal`.
            unsafe {
                let _ = SendMessageW(comp.hwnd(), WM_CLOSE, 0, 0);
            }
            comp.set_language(Lang::Ja);
            assert_eq!(
                comp.current_lang(),
                Lang::En,
                "CRT16-S3-02 Companion PendingCloseAfterModal must bail without mutating locale"
            );
            assert_eq!(
                read_window_title(comp.hwnd()),
                companion_window_title(Lang::En)
            );
        }
        false
    })));
    let started = comp_a.execute_encrypt_sos_tfs1_to(&src_sample, &dst_sos);
    assert!(!started);
    assert!(
        comp_modal_fired.load(Ordering::SeqCst),
        "Companion modal confirm callback must have fired"
    );
    comp_a.set_confirm_prompt(None);
    drop(comp_a);

    // Part D2: Companion `Closed` bails early without mutating locale or child HWNDs.
    let comp_b = CompanionWindow::create_with_lang(
        Rc::new(RefCell::new(None)),
        src_sample,
        ThemeMode::Dark,
        Lang::En,
        false,
    )
    .expect("create Companion B");
    // SAFETY: Sends `WM_CLOSE` to live Companion window while keeping wrapper to verify post-close bail.
    unsafe {
        let _ = SendMessageW(comp_b.hwnd(), WM_CLOSE, 0, 0);
    }
    comp_b.set_language(Lang::Ja);
    assert_eq!(
        comp_b.current_lang(),
        Lang::En,
        "CRT16-S3-02 CLOSED Companion must bail early without mutating locale"
    );
    drop(comp_b);
}

#[test]
fn crt17_s3_01_main_window_and_viewer_deferred_close_and_destroyed_bail_language_switch() {
    const WM_APP_LANG_SELECTED_MSG: u32 = WM_APP + 77;

    let dir = tempdir().expect("tempdir");
    let src_file = dir.path().join("crt17_src.txt");
    let dst_file = dir.path().join("crt17_dst.txt.tfs2");
    fs::write(&src_file, b"CRT17-S3-01 MainWindow deferred close payload").expect("write src");
    fs::write(
        &dst_file,
        b"existing destination to trigger overwrite modal",
    )
    .expect("write dst");

    // Part A: MainWindow `ModalCloseState::DeferredAfterModal` + post-close `destroyed` bail.
    let main_hwnd_slot: Rc<RefCell<Option<HWND>>> = Rc::new(RefCell::new(None));
    let modal_fired = Rc::new(AtomicBool::new(false));
    let hook_hwnd_slot = Rc::clone(&main_hwnd_slot);
    let hook_fired = Rc::clone(&modal_fired);

    let app = AppWindow::create_with_lang(
        WindowConfig {
            initial_theme: ThemeMode::Light,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: Some(Box::new(move |_| {
                hook_fired.store(true, Ordering::SeqCst);
                let hwnd = hook_hwnd_slot
                    .borrow()
                    .expect("MainWindow HWND populated before BTN_START");
                // SAFETY: Sends `WM_CLOSE` while `modal_depth > 0` (entering `DeferredAfterModal`),
                // then dispatches a queued `WM_APP_LANG_SELECTED(Ja)` message to verify bail.
                unsafe {
                    let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
                    let _ = SendMessageW(
                        hwnd,
                        WM_APP_LANG_SELECTED_MSG,
                        usize::from(encode_lang(Lang::Ja)),
                        0,
                    );
                }
                assert_eq!(
                    active_lang(),
                    Lang::En,
                    "CRT17-S3-01 DeferredAfterModal MainWindow must NOT mutate global active_lang()"
                );
                assert_eq!(
                    read_window_title(hwnd),
                    main_window_title(Lang::En),
                    "CRT17-S3-01 DeferredAfterModal MainWindow must NOT mutate OS titlebar"
                );
                let btn_lang =
                    // SAFETY: Queries live `BTN_LANG` child HWND on owning UI thread.
                    unsafe { GetDlgItem(hwnd, i32::from(control_id::BTN_LANG)) };
                assert_eq!(
                    read_window_title(btn_lang),
                    "EN",
                    "CRT17-S3-01 DeferredAfterModal MainWindow must NOT mutate child captions"
                );
                false
            })),
            shred_confirm_prompt: None,
        },
        Lang::En,
    )
    .expect("create MainWindow for CRT17-S3-01");
    *main_hwnd_slot.borrow_mut() = Some(app.hwnd());

    // Open LangPopover first so we also confirm DeferredAfterModal tears it down cleanly.
    app.click_control(control_id::BTN_LANG);
    assert!(
        app.lang_popover_hwnd().is_some(),
        "LangPopover should open before modal trigger"
    );

    app.set_source_path(&src_file);
    app.set_destination_path(&dst_file);
    app.type_password("Crt17MainModalPw#2026!");
    app.type_confirm_password("Crt17MainModalPw#2026!");
    app.click_control(control_id::BTN_START);

    assert!(
        modal_fired.load(Ordering::SeqCst),
        "MainWindow overwrite_prompt modal must have fired"
    );
    assert!(
        app.lang_popover_hwnd().is_none(),
        "LangPopover must be closed after DeferredAfterModal"
    );
    // Drain the deferred `WM_CLOSE` posted by `ModalGuard::drop` so MainWindow transitions to destroyed.
    app.pump_pending_messages();
    // SAFETY: Verifies MainWindow has completed deferred destruction.
    assert_eq!(
        unsafe { IsWindow(app.hwnd()) },
        0,
        "MainWindow must be destroyed after deferred WM_CLOSE unwinds"
    );

    // Post-destroy language switch MUST bail without mutating global `active_lang()`.
    app.set_language(Lang::Fr);
    assert_eq!(
        active_lang(),
        Lang::En,
        "CRT17-S3-01 destroyed MainWindow must NOT mutate global active_lang()"
    );
    drop(app);

    // Part B: SecureViewer `pending_close_after_modal` + `closed` class-exhaustion bail.
    let pw = b"Crt17ViewerModalPw#2026!";
    let txt_tfs1 = dir.path().join("crt17_viewer_modal.txt.tfs1");
    encrypt_bytes_to_tfs1_atomic(b"Viewer modal close test", &txt_tfs1, pw, true, None)
        .expect("encrypt crt17_viewer_modal.txt.tfs1");
    let mut vcfg = SecureViewerConfig::new(txt_tfs1, LockedBytes::from_slice(pw), ThemeMode::Light);
    vcfg.show_window = false;
    vcfg.allow_legacy_tfs1 = true;
    let viewer = Rc::new(
        SecureViewerWindow::create_with_lang(vcfg, Lang::En)
            .expect("create Viewer for CRT17-S3-01"),
    );
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('!');
    let v_modal_fired = Rc::new(AtomicBool::new(false));
    let v_weak = Rc::downgrade(&viewer);
    let v_flag = Rc::clone(&v_modal_fired);
    viewer.set_confirm_prompt(Some(Box::new(move |_, _| {
        v_flag.store(true, Ordering::SeqCst);
        if let Some(v) = v_weak.upgrade() {
            let vh = v.prepare_force_close_modal_safe();
            // SAFETY: Sends force `WM_CLOSE` while Viewer `modal_depth > 0`, setting
            // `pending_close_after_modal = true` and wiping/clearing the OS titlebar (`EXT-R5-02`).
            unsafe {
                let _ = SendMessageW(vh, WM_CLOSE, 0, 0);
            }
            v.set_language(Lang::Ja);
            assert_eq!(
                v.current_lang(),
                Lang::En,
                "CRT17-S3-01 Viewer pending_close_after_modal must bail without mutating locale"
            );
            assert_eq!(
                read_window_title(vh),
                "",
                "CRT17-S3-01 Viewer pending_close_after_modal must NOT re-populate wiped titlebar"
            );
        }
        false
    })));
    viewer.click_command(viewer_cmd::BTN_SAVE);
    assert!(
        v_modal_fired.load(Ordering::SeqCst),
        "Viewer modal confirm callback must have fired"
    );
    viewer.set_confirm_prompt(None);
    // Drain deferred `WM_CLOSE` and verify post-close bail.
    // SAFETY: Non-blocking `WM_CLOSE` ensures Viewer reaches `closed == true` even without an outer loop.
    unsafe {
        if IsWindow(viewer.hwnd()) != 0 {
            let _ = SendMessageW(viewer.hwnd(), WM_CLOSE, 0, 0);
        }
    }
    viewer.set_language(Lang::De);
    assert_eq!(
        viewer.current_lang(),
        Lang::En,
        "CRT17-S3-01 CLOSED Viewer must bail without mutating locale"
    );
    drop(viewer);
}

#[test]
fn crt17_s2_pass17_gui_terminology_gender_clipboard_and_plurals() {
    // CRT17-S2-03: PT-BR feminine gender (`Mídia • Não carregada`) and uniform full clipboard phrasing.
    assert_eq!(
        viewer_ui::status_media_unloaded(Lang::PtBr),
        "Mídia • Não carregada"
    );
    assert_eq!(
        pwgen_btn_copy(false, Lang::PtBr),
        "Copiar (área de transferência protegida)"
    );
    let pt_v_copy = viewer_ui::format_copied_protected(30, Lang::PtBr);
    assert!(pt_v_copy.contains("área de transferência protegida"));
    assert!(pt_v_copy.contains("Limpeza automática em 30 s"));
    assert!(!pt_v_copy.contains("área protegida"));
    assert!(!pt_v_copy.contains("Limpeza auto "));
    let pt_v_pwgen = viewer_ui::format_pwgen_copied(30, Lang::PtBr);
    assert!(pt_v_pwgen.contains("área de transferência protegida"));
    assert!(pt_v_pwgen.contains("Limpeza automática em 30 s"));
    let pt_comp_clip = companion_ui::copied_protected(Lang::PtBr);
    assert!(pt_comp_clip.contains("área de transferência protegida"));
    assert!(pt_comp_clip.contains("limpeza automática em 30 s"));
    assert!(!pt_comp_clip.contains("limpeza auto "));
    let pt_exp_clip = explorer_ui::format_pwgen_copied(30, Lang::PtBr);
    assert!(pt_exp_clip.contains("área de transferência protegida"));
    assert!(pt_exp_clip.contains("limpeza automática em 30 s"));

    // CRT17-S2-06: ES `.zip.tfs2` vault menu label uses `Nueva bóveda .zip.tfs2`.
    assert_eq!(
        explorer_ui::pop_new_zip_vault(Lang::Es),
        "Nueva bóveda .zip.tfs2"
    );

    // CRT17-S2-01: GUI singular/plural branching in `companion_ui::format_ssbk_unlocked`.
    assert_eq!(
        companion_ui::format_ssbk_unlocked(1, 1, Lang::En),
        ".ssbk vault unlocked in RAM: 1 own key, 1 peer."
    );
    assert_eq!(
        companion_ui::format_ssbk_unlocked(2, 0, Lang::En),
        ".ssbk vault unlocked in RAM: 2 own keys, 0 peers."
    );
    assert!(companion_ui::format_ssbk_unlocked(1, 1, Lang::Fr)
        .contains("1 clé personnelle, 1 contact."));
    assert!(companion_ui::format_ssbk_unlocked(2, 2, Lang::Fr)
        .contains("2 clés personnelles, 2 contacts."));
    assert!(
        companion_ui::format_ssbk_unlocked(1, 1, Lang::Es).contains("1 clave propia, 1 contacto.")
    );
    assert!(companion_ui::format_ssbk_unlocked(2, 2, Lang::Es)
        .contains("2 claves propias, 2 contactos."));
    assert!(companion_ui::format_ssbk_unlocked(1, 1, Lang::PtBr)
        .contains("1 chave própria, 1 contato."));
    assert!(companion_ui::format_ssbk_unlocked(2, 2, Lang::PtBr)
        .contains("2 chaves próprias, 2 contatos."));

    // CRT17-S2-02: ES/PT-BR archive prompts/errors distinguish archives from regular files.
    assert!(explorer_ui::prompt_plain_arch_pw(Lang::Es).contains("archivo comprimido"));
    assert!(explorer_ui::prompt_plain_arch_pw(Lang::PtBr).contains("arquivo compactado"));
    assert!(viewer_ui::err_nested_zip_blocked(Lang::Es).contains("archivo comprimido"));
    assert!(viewer_ui::err_nested_zip_blocked(Lang::PtBr).contains("arquivo compactado"));
}

#[test]
fn crt18_pass18_gui_sticky_post_modal_unwind_and_top8_polish() {
    use pccryptor_core::VaultAuditSummary;
    use pccryptor_gui::state::OverwriteCheck;
    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};

    const WM_APP_LANG_SELECTED_MSG: u32 = WM_APP + 77;
    let dir = tempdir().expect("tempdir");

    // 1. CRT18-S3-01 Part A: MainWindow post-modal-unwind / pre-pump queued `PostMessageW(WM_APP_LANG_SELECTED)`
    //    MUST bail because `ModalCloseState::DeferredAfterModal` stays sticky across `ModalGuard::drop`!
    let src_file = dir.path().join("crt18_main_src.txt");
    let dst_file = dir.path().join("crt18_main_src.txt.tfs2");
    fs::write(&src_file, b"CRT18-S3-01 sticky DeferredAfterModal test").expect("write src");
    fs::write(&dst_file, b"existing target").expect("write dst");
    set_active_lang(Lang::En);
    let main_hwnd_slot: Rc<RefCell<Option<HWND>>> = Rc::new(RefCell::new(None));
    let main_hwnd_cb = Rc::clone(&main_hwnd_slot);
    let modal_fired = Rc::new(AtomicBool::new(false));
    let modal_flag = Rc::clone(&modal_fired);
    let app = AppWindow::create_with_lang(
        WindowConfig {
            initial_theme: ThemeMode::Light,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: Some(Box::new(move |_| {
                modal_flag.store(true, Ordering::SeqCst);
                if let Some(mh) = *main_hwnd_cb.borrow() {
                    // SAFETY: Sends `WM_CLOSE` while `ModalGuard` is active, arming `DeferredAfterModal`.
                    unsafe {
                        let _ = SendMessageW(mh, WM_CLOSE, 0, 0);
                    }
                }
                false
            })),
            shred_confirm_prompt: None,
        },
        Lang::En,
    )
    .expect("create MainWindow for CRT18-S3-01");
    *main_hwnd_slot.borrow_mut() = Some(app.hwnd());
    app.set_source_path(&src_file);
    app.set_destination_path(&dst_file);
    app.type_password("Crt18MainStickyPw#2026!");
    app.type_confirm_password("Crt18MainStickyPw#2026!");
    app.click_control(control_id::BTN_START);
    assert!(
        modal_fired.load(Ordering::SeqCst),
        "MainWindow overwrite_prompt modal must have fired"
    );
    // At this exact instant `ModalGuard::drop` has ALREADY unwound `modal_depth` to 0 and posted
    // deferred `WM_CLOSE`, which is still pending in the Win32 message queue (NOT pumped yet!).
    // SAFETY: Window HWND is still alive until deferred `WM_CLOSE` is pumped.
    assert_ne!(
        unsafe { IsWindow(app.hwnd()) },
        0,
        "MainWindow HWND should still be awaiting queued deferred WM_CLOSE before pump"
    );
    // Queue `WM_APP_LANG_SELECTED` AND call `set_language` in the pre-pump post-modal window!
    // SAFETY: Posts `WM_APP_LANG_SELECTED` to live HWND.
    unsafe {
        let _ = PostMessageW(
            app.hwnd(),
            WM_APP_LANG_SELECTED_MSG,
            usize::from(encode_lang(Lang::Ja)),
            0,
        );
    }
    app.set_language(Lang::De);
    assert_eq!(
        active_lang(),
        Lang::En,
        "CRT18-S3-01 sticky DeferredAfterModal must block pre-pump set_language()"
    );
    app.pump_pending_messages();
    assert_eq!(
        active_lang(),
        Lang::En,
        "CRT18-S3-01 sticky DeferredAfterModal must block queued WM_APP_LANG_SELECTED"
    );
    // SAFETY: Verifies deferred `WM_CLOSE` still executed cleanly with sticky latch.
    assert_eq!(
        unsafe { IsWindow(app.hwnd()) },
        0,
        "MainWindow deferred WM_CLOSE must still destroy HWND when DeferredAfterModal is sticky"
    );
    drop(app);

    // 2. CRT18-S3-01 Part B: SecureViewer post-modal-unwind / pre-pump `set_language()` MUST bail
    //    because `pending_close_after_modal` stays sticky across `ViewerModalGuard::drop`!
    let pw = b"Crt18ViewerStickyPw#2026!";
    let txt_tfs1 = dir.path().join("crt18_viewer_sticky.txt.tfs1");
    encrypt_bytes_to_tfs1_atomic(b"Viewer sticky latch test", &txt_tfs1, pw, true, None)
        .expect("encrypt crt18_viewer_sticky.txt.tfs1");
    let mut vcfg = SecureViewerConfig::new(txt_tfs1, LockedBytes::from_slice(pw), ThemeMode::Light);
    vcfg.show_window = false;
    vcfg.allow_legacy_tfs1 = true;
    let viewer = Rc::new(
        SecureViewerWindow::create_with_lang(vcfg, Lang::En)
            .expect("create Viewer for CRT18-S3-01"),
    );
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('!');
    let v_modal_fired = Rc::new(AtomicBool::new(false));
    let v_weak = Rc::downgrade(&viewer);
    let v_flag = Rc::clone(&v_modal_fired);
    viewer.set_confirm_prompt(Some(Box::new(move |_, _| {
        v_flag.store(true, Ordering::SeqCst);
        if let Some(v) = v_weak.upgrade() {
            let vh = v.prepare_force_close_modal_safe();
            // SAFETY: Sends force `WM_CLOSE` while Viewer `modal_depth > 0`.
            unsafe {
                let _ = SendMessageW(vh, WM_CLOSE, 0, 0);
            }
        }
        false
    })));
    viewer.click_command(viewer_cmd::BTN_SAVE);
    assert!(
        v_modal_fired.load(Ordering::SeqCst),
        "Viewer modal confirm callback must have fired"
    );
    viewer.set_confirm_prompt(None);
    // `ViewerModalGuard::drop` has unwound `modal_depth == 0` and posted deferred `WM_CLOSE`,
    // NOT yet pumped. Pre-pump `set_language()` MUST bail and NOT repopulate the wiped titlebar!
    viewer.set_language(Lang::Ja);
    assert_eq!(
        viewer.current_lang(),
        Lang::En,
        "CRT18-S3-01 sticky pending_close_after_modal must block post-modal pre-pump set_language()"
    );
    assert_eq!(
        read_window_title(viewer.hwnd()),
        "",
        "CRT18-S3-01 wiped Viewer titlebar must stay empty across post-modal unwind"
    );
    // Pump queued deferred `WM_CLOSE` via standard Win32 message drain and verify Viewer destroys.
    // SAFETY: Non-blocking PeekMessage/DispatchMessage drains posted `WM_CLOSE` cleanly.
    unsafe {
        let mut msg: windows_sys::Win32::UI::WindowsAndMessaging::MSG = core::mem::zeroed();
        while windows_sys::Win32::UI::WindowsAndMessaging::PeekMessageW(
            ptr::from_mut(&mut msg),
            viewer.hwnd(),
            0,
            0,
            windows_sys::Win32::UI::WindowsAndMessaging::PM_REMOVE,
        ) != 0
        {
            let _ = windows_sys::Win32::UI::WindowsAndMessaging::DispatchMessageW(&msg);
        }
        assert_eq!(
            IsWindow(viewer.hwnd()),
            0,
            "Viewer deferred WM_CLOSE must still destroy HWND when pending_close_after_modal is sticky"
        );
    }
    drop(viewer);

    // 3. CRT18-S1-03: RU audit summary singular participle (`Проверен 1 файл` vs `Проверено 2 файла`).
    let s1 = VaultAuditSummary {
        total_checked: 1,
        ok_count: 1,
        ..VaultAuditSummary::default()
    };
    let s2 = VaultAuditSummary {
        total_checked: 2,
        ok_count: 2,
        ..VaultAuditSummary::default()
    };
    assert!(explorer_ui::format_audit_summary(&s1, Lang::Ru).starts_with("Проверен 1 файл:"));
    assert!(explorer_ui::format_audit_summary(&s2, Lang::Ru).starts_with("Проверено 2 файла:"));

    // 4. CRT18-S2-01: PT-BR standalone `compactados` replaced with `contêineres`.
    assert!(explorer_ui::locked_sub(Lang::PtBr).contains("buffers de contêineres"));
    assert!(explorer_ui::exp_locked_banner(Lang::PtBr).contains("buffers de contêineres"));
    assert!(explorer_ui::exp_idle_banner(Lang::PtBr).contains("Explorador e contêineres"));
    assert!(!explorer_ui::locked_sub(Lang::PtBr).contains("compactados"));
    assert!(!explorer_ui::exp_locked_banner(Lang::PtBr).contains("compactados"));
    assert!(!explorer_ui::exp_idle_banner(Lang::PtBr).contains("compactados"));

    // 5. CRT18-S2-02: CJK interpolated spacing + JA `の` particle.
    let zh_col = explorer_ui::format_zip_collisions_prompt(2, Lang::ZhCn);
    assert!(zh_col.contains("2 项同名条目"), "zh_col={zh_col:?}");
    let ja_col = explorer_ui::format_zip_collisions_prompt(2, Lang::Ja);
    assert!(ja_col.contains("2 件が既に存在"), "ja_col={ja_col:?}");
    let ja_audit = explorer_ui::format_audit_summary(&s2, Lang::Ja);
    assert!(
        ja_audit.starts_with("2 件のファイルを検査:") && !ja_audit.contains("ファイル を"),
        "ja_audit={ja_audit:?}"
    );
    let ja_ov = errors_ui::format_overwrite_prompt(
        &OverwriteCheck {
            conflicting_files: 2,
            first_conflict: None,
        },
        Lang::Ja,
    );
    assert!(
        ja_ov.contains("2 件のファイルが存在し") && !ja_ov.contains("ファイル が"),
        "ja_ov={ja_ov:?}"
    );
    let ja_sos = companion_ui::format_sos_tfs1_encrypted(128, true, Lang::Ja);
    assert!(
        ja_sos.contains("暗号文 SHA-256 の検証後に"),
        "ja_sos={ja_sos:?}"
    );

    // 6. CRT18-S2-03: ES full `borrado automático` / `Borrado automático`.
    assert!(companion_ui::copied_protected(Lang::Es).contains("borrado automático en 30 s"));
    assert!(!companion_ui::copied_protected(Lang::Es).contains("borrado auto "));
    assert!(viewer_ui::format_copied_protected(30, Lang::Es).contains("Borrado automático en 30 s"));
    assert!(viewer_ui::format_pwgen_copied(30, Lang::Es).contains("Borrado automático en 30 s"));
}

fn sanitize_main_demo_paths(app: &AppWindow) {
    let src_demo: Vec<u16> = "D:\\CloudBackup\\PersonalVault_2026\\Documents_2026.zip\0"
        .encode_utf16()
        .collect();
    let dst_demo: Vec<u16> = "D:\\CloudBackup\\PersonalVault_2026\\Documents_2026.zip.tfs2\0"
        .encode_utf16()
        .collect();
    // SAFETY: Sets sanitized demo paths and masked demo password dots for visual capture.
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
}

fn composite_popover_onto_main(
    main_dims: (i32, i32),
    main_bgra: &mut [u8],
    pop_dims: (i32, i32),
    pop_bgra: &[u8],
    origin: (i32, i32),
) {
    let (main_w, main_h) = main_dims;
    let (pop_w, pop_h) = pop_dims;
    let (ox, oy) = origin;
    for py in 0..pop_h {
        let dy = oy + py;
        if dy < 0 || dy >= main_h {
            continue;
        }
        for px in 0..pop_w {
            let dx = ox + px;
            if dx < 0 || dx >= main_w {
                continue;
            }
            let src_off = ((py * pop_w + px) * 4) as usize;
            let dst_off = ((dy * main_w + dx) * 4) as usize;
            main_bgra[dst_off..dst_off + 4].copy_from_slice(&pop_bgra[src_off..src_off + 4]);
        }
    }
}

#[test]
#[ignore = "on-demand BLK-15A Top-8 locale visual evidence PNG capture into evidence/blk-15a/"]
fn capture_blk15a_top8_locale_visual_evidence_pngs() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let out_dir = repo_root.join("evidence").join("blk-15a");
    fs::create_dir_all(&out_dir).expect("create evidence/blk-15a");

    let work = tempdir().expect("tempdir");
    let vault_dir = work.path().join("PersonalVault_2026");
    fs::create_dir_all(vault_dir.join("Archive_2026")).expect("mkdir");
    let pw = b"PcCryptor-BLK15A-Top8-2026!";

    let note_body = concat!(
        "PcCryptor v2.3.0 — Built-In Offline Top-8 Locales (VirtualLock RAM)\n",
        "===================================================================\n\n",
        "• English (en) • Русский (ru) • Deutsch (de) • Français (fr)\n",
        "• Español (es) • Português (pt-BR) • 简体中文 (zh-CN) • 日本語 (ja)\n",
        "• 0 external crates • 0 runtime files • 0 disk/registry writes\n"
    );
    let sample_txt = vault_dir.join("Multilingual_Notes.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(note_body.as_bytes(), &sample_txt, pw, true, None)
        .expect("encrypt sample txt");
    let zip_bytes = build_zip_in_memory(&[("budget_2026.txt", b"Encrypted archive entry")], true)
        .expect("build zip");
    encrypt_bytes_to_tfs2_atomic(
        &zip_bytes,
        &vault_dir.join("Documents_Backup.zip.tfs2"),
        pw,
        true,
        None,
    )
    .expect("encrypt zip");

    // 1. All 8 locales — Main Window Light (default 936x700)
    let lang_slugs: [(Lang, &str); 8] = [
        (Lang::En, "en"),
        (Lang::Ru, "ru"),
        (Lang::De, "de"),
        (Lang::Fr, "fr"),
        (Lang::Es, "es"),
        (Lang::PtBr, "pt_br"),
        (Lang::ZhCn, "zh_cn"),
        (Lang::Ja, "ja"),
    ];
    for (lang, slug) in lang_slugs {
        set_active_lang(lang);
        let app = AppWindow::create_with_lang(
            WindowConfig {
                initial_theme: ThemeMode::Light,
                show_window: false,
                quit_on_destroy: false,
                overwrite_prompt: None,
                shred_confirm_prompt: None,
            },
            lang,
        )
        .expect("create Main");
        sanitize_main_demo_paths(&app);
        app.pump_pending_messages();
        let (w, h, bgra) = capture_render_to_bgra(app.hwnd(), |hdc| {
            // SAFETY: Renders live MainWindow client into transient scrubbed DIB.
            unsafe { app.render_client_to_hdc(hdc) };
        });
        bgra_to_png_file(w, h, &bgra, &out_dir.join(format!("main_{slug}_light.png")));
        app.close();
    }

    // 2. Open LangPopover composited over Main Window (EN Light + JA Dark)
    for (lang, mode, fname) in [
        (Lang::En, ThemeMode::Light, "main_lang_popover_en_light.png"),
        (Lang::Ja, ThemeMode::Dark, "main_lang_popover_ja_dark.png"),
    ] {
        set_active_lang(lang);
        let app = AppWindow::create_with_lang(
            WindowConfig {
                initial_theme: mode,
                show_window: false,
                quit_on_destroy: false,
                overwrite_prompt: None,
                shred_confirm_prompt: None,
            },
            lang,
        )
        .expect("create Main popover shot");
        sanitize_main_demo_paths(&app);
        app.click_control(control_id::BTN_LANG);
        let pop_hwnd = app.lang_popover_hwnd().expect("popover open");
        let (mw, mh, mut main_bgra) = capture_render_to_bgra(app.hwnd(), |hdc| {
            // SAFETY: Renders live MainWindow client into transient scrubbed DIB.
            unsafe { app.render_client_to_hdc(hdc) };
        });
        let (pw_px, ph_px, pop_bgra) = capture_render_to_bgra(pop_hwnd, |hdc| {
            // SAFETY: Renders live LangPopover client into transient scrubbed DIB.
            assert!(unsafe { app.render_lang_popover_to_hdc(hdc) });
        });
        let mut btn_rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        // SAFETY: Converts BTN_LANG screen rect to MainWindow client coordinates to anchor popover cleanly.
        let dpi = unsafe {
            let btn = app.btn_lang_hwnd().expect("btn_lang");
            let _ = GetWindowRect(btn, ptr::from_mut(&mut btn_rc));
            let _ = MapWindowPoints(
                ptr::null_mut(),
                app.hwnd(),
                ptr::from_mut(&mut btn_rc).cast(),
                2,
            );
            GetDpiForWindow(app.hwnd())
        }
        .max(96);
        let ox = (btn_rc.right - pw_px).clamp(8, (mw - pw_px - 8).max(8));
        let oy = (btn_rc.bottom + scale_px(4, dpi)).clamp(8, (mh - ph_px - 8).max(8));
        composite_popover_onto_main(
            (mw, mh),
            &mut main_bgra,
            (pw_px, ph_px),
            &pop_bgra,
            (ox, oy),
        );
        bgra_to_png_file(mw, mh, &main_bgra, &out_dir.join(fname));
        app.close();
    }

    // 3. 640x540 Split-Screen compact shots (DE Light, RU Light, JA Dark)
    for (lang, mode, fname) in [
        (Lang::De, ThemeMode::Light, "main_de_split_640_light.png"),
        (Lang::Ru, ThemeMode::Light, "main_ru_split_640_light.png"),
        (Lang::Ja, ThemeMode::Dark, "main_ja_split_640_dark.png"),
    ] {
        set_active_lang(lang);
        let app = AppWindow::create_with_lang(
            WindowConfig {
                initial_theme: mode,
                show_window: false,
                quit_on_destroy: false,
                overwrite_prompt: None,
                shred_confirm_prompt: None,
            },
            lang,
        )
        .expect("create Main split");
        sanitize_main_demo_paths(&app);
        // SAFETY: Resizes MainWindow to compact 640x540 split-screen width.
        unsafe {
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
        let (w, h, bgra) = capture_render_to_bgra(app.hwnd(), |hdc| {
            // SAFETY: Renders compact MainWindow into scrubbed DIB.
            unsafe { app.render_client_to_hdc(hdc) };
        });
        bgra_to_png_file(w, h, &bgra, &out_dir.join(fname));
        app.close();
    }

    // 4. Companion shots (EN Light, DE Dark, ZH-CN Light)
    for (lang, mode, fname) in [
        (Lang::En, ThemeMode::Light, "companion_en_light.png"),
        (Lang::De, ThemeMode::Dark, "companion_de_dark.png"),
        (Lang::ZhCn, ThemeMode::Light, "companion_zh_cn_light.png"),
    ] {
        set_active_lang(lang);
        let comp = CompanionWindow::create_with_lang(
            Rc::new(RefCell::new(None)),
            sample_txt.clone(),
            mode,
            lang,
            false,
        )
        .expect("create Companion");
        comp.click_command(companion_cmd::BTN_GEN_PQB);
        comp.type_password("VaultBackup#2026!");
        let (w, h, bgra) = capture_render_to_bgra(comp.hwnd(), |hdc| {
            // SAFETY: Renders live CompanionWindow client into scrubbed DIB.
            unsafe { comp.render_client_to_hdc(hdc) };
        });
        bgra_to_png_file(w, h, &bgra, &out_dir.join(fname));
        comp.close();
    }

    // 5. Explorer shots (EN Light, DE Dark, JA Dark)
    for (lang, mode, fname) in [
        (Lang::En, ThemeMode::Light, "explorer_en_light.png"),
        (Lang::De, ThemeMode::Dark, "explorer_de_dark.png"),
        (Lang::Ja, ThemeMode::Dark, "explorer_ja_dark.png"),
    ] {
        set_active_lang(lang);
        let mut ecfg =
            SecureExplorerConfig::new(vault_dir.clone(), LockedBytes::from_slice(pw), mode);
        ecfg.show_window = false;
        let exp = SecureExplorerWindow::create_with_lang(ecfg, lang).expect("create Explorer");
        let (w, h, bgra) = capture_render_to_bgra(exp.hwnd(), |hdc| {
            // SAFETY: Renders live Explorer client into scrubbed DIB.
            unsafe { exp.render_client_to_hdc(hdc) };
        });
        bgra_to_png_file(w, h, &bgra, &out_dir.join(fname));
        exp.panic_close();
    }

    // 6. Viewer shots (EN Light, ZH-CN Dark)
    for (lang, mode, fname) in [
        (Lang::En, ThemeMode::Light, "viewer_en_light.png"),
        (Lang::ZhCn, ThemeMode::Dark, "viewer_zh_cn_dark.png"),
    ] {
        set_active_lang(lang);
        let mut vcfg =
            SecureViewerConfig::new(sample_txt.clone(), LockedBytes::from_slice(pw), mode);
        vcfg.show_window = false;
        let viewer = SecureViewerWindow::create_with_lang(vcfg, lang).expect("create Viewer");
        let (w, h, bgra) = capture_render_to_bgra(viewer.hwnd(), |hdc| {
            // SAFETY: Renders live Viewer client into scrubbed DIB.
            unsafe { viewer.render_client_to_hdc(hdc) };
        });
        bgra_to_png_file(w, h, &bgra, &out_dir.join(fname));
        viewer.panic_close();
    }

    // Restore default English locale at end of capture.
    set_active_lang(Lang::En);
}
