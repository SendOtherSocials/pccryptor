use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::ptr;
use std::rc::Rc;
use std::sync::OnceLock;

use pccryptor_core::{LockedBytes, LockedSecret};
use subtle::ConstantTimeEq;
use windows_sys::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, ExtTextOutW, FillRect, GetDC,
    GetTextExtentPoint32W, GetTextMetricsW, IntersectClipRect, InvalidateRect, ReleaseDC,
    RestoreDC, SaveDC, SelectObject, SetBkMode, SetTextColor, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE,
    DT_VCENTER, HDC, HFONT, PAINTSTRUCT, TEXTMETRICW, TRANSPARENT,
};
use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, GetKeyState, SetFocus, VK_BACK, VK_CONTROL, VK_DELETE, VK_END, VK_HOME,
    VK_LEFT, VK_MENU, VK_RETURN, VK_RIGHT, VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateCaret, CreateWindowExW, DefWindowProcW, DestroyCaret, GetClientRect, GetParent,
    GetWindowLongPtrW, HideCaret, LoadCursorW, PostMessageW, RegisterClassExW, SendMessageW,
    SetCaretPos, SetWindowLongPtrW, ShowCaret, CREATESTRUCTW, CS_DBLCLKS, CS_HREDRAW, CS_VREDRAW,
    GWLP_USERDATA, IDC_IBEAM, WM_CHAR, WM_COPY, WM_CUT, WM_DESTROY, WM_ENABLE, WM_ERASEBKGND,
    WM_GETTEXT, WM_GETTEXTLENGTH, WM_KEYDOWN, WM_KILLFOCUS, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN,
    WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_PASTE, WM_SETFOCUS, WM_SETFONT, WM_SETTEXT, WM_SIZE,
    WNDCLASSEXW, WS_CHILD, WS_TABSTOP, WS_VISIBLE,
};
use zeroize::{Zeroize, Zeroizing};

use crate::fluent_dib::ScrubbedDib;
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::theme::{scale_px, Palette};
use crate::viewer_security::{
    ext_text_out_clipped_flags, open_clipboard_with_retry, scrub_gdi_text_scratch,
    scrub_global_memory, scrub_ui_thread_stack, touch_shared_ui_activity,
};

/// Win32 IME, UIA/MSAA, and print-capture messages intercepted on [`SecurePasswordField`],
/// `SecureExplorerWindow`, `SecureViewerWindow`, `MainWindow`, `CompanionWindow`, and subclassed
/// owner-drawn `BUTTON` controls so Windows IME/TSF, UI Automation, and external `WM_PRINTCLIENT`
/// scrapers never capture password keystrokes, synthesize control activations, or scrape decrypted
/// text (`EXT-FINAL-09`, `EXT-P2-06`, `CRT-19`, `CRT11-L01`, `CRT12-S2-01`, `CRT13-S2-01`).
pub(crate) const WM_GETOBJECT: u32 = 0x003D;
pub(crate) const WM_INPUTLANGCHANGE: u32 = 0x0051;
pub(crate) const WM_IME_STARTCOMPOSITION: u32 = 0x010D;
pub(crate) const WM_IME_ENDCOMPOSITION: u32 = 0x010E;
pub(crate) const WM_IME_COMPOSITION: u32 = 0x010F;
pub(crate) const WM_IME_SETCONTEXT: u32 = 0x0281;
pub(crate) const WM_IME_NOTIFY: u32 = 0x0282;
pub(crate) const WM_IME_CONTROL: u32 = 0x0283;
pub(crate) const WM_IME_COMPOSITIONFULL: u32 = 0x0284;
pub(crate) const WM_IME_SELECT: u32 = 0x0285;
pub(crate) const WM_IME_CHAR: u32 = 0x0286;
pub(crate) const WM_IME_REQUEST: u32 = 0x0288;
pub(crate) const WM_IME_KEYDOWN: u32 = 0x0290;
pub(crate) const WM_IME_KEYUP: u32 = 0x0291;
const WM_PRINT: u32 = 0x0317;
const WM_PRINTCLIENT: u32 = 0x0318;

/// All 12 Win32 `WM_IME_*` message identifiers blocked on secure password, top-level, button, and
/// zero-trace surfaces (`CRT-19`, `CRT11-L01`, `CRT12-S2-01`, `CRT13-S2-01`).
#[cfg(test)]
pub(crate) const ALL_BLOCKED_WM_IME_MSGS: [u32; 12] = [
    WM_IME_STARTCOMPOSITION,
    WM_IME_ENDCOMPOSITION,
    WM_IME_COMPOSITION,
    WM_IME_SETCONTEXT,
    WM_IME_NOTIFY,
    WM_IME_CONTROL,
    WM_IME_COMPOSITIONFULL,
    WM_IME_SELECT,
    WM_IME_CHAR,
    WM_IME_REQUEST,
    WM_IME_KEYDOWN,
    WM_IME_KEYUP,
];

/// Returns `true` for all 12 Win32 `WM_IME_*` messages that must return `0` directly without
/// falling through to `DefWindowProcW` / `DefSubclassProc` (`CRT-19`, `CRT11-L01`, `CRT12-S2-01`,
/// `CRT13-S2-01`).
pub(crate) const fn is_blocked_ime_msg(msg: u32) -> bool {
    matches!(
        msg,
        WM_IME_STARTCOMPOSITION
            | WM_IME_ENDCOMPOSITION
            | WM_IME_COMPOSITION
            | WM_IME_SETCONTEXT
            | WM_IME_NOTIFY
            | WM_IME_CONTROL
            | WM_IME_COMPOSITIONFULL
            | WM_IME_SELECT
            | WM_IME_CHAR
            | WM_IME_REQUEST
            | WM_IME_KEYDOWN
            | WM_IME_KEYUP
    )
}

/// Returns `true` for UIA/MSAA (`WM_GETOBJECT`) and all 12 `WM_IME_*` messages that must return `0`
/// on secure password and zero-trace decrypted surfaces (`CRT-19`, `CRT11-L01`, `CRT12-S2-01`,
/// `CRT13-S2-01`).
pub(crate) const fn is_blocked_ime_or_uia_msg(msg: u32) -> bool {
    msg == WM_GETOBJECT || is_blocked_ime_msg(msg)
}

/// Test-only helper pumping queued Win32 messages for `hwnd` (`PeekMessageW` ->
/// `TranslateMessage` -> `DispatchMessageW`) to prove blocked `WM_IME_KEYDOWN` never synthesizes
/// `WM_KEYDOWN`/`WM_CHAR` via `DefWindowProcW` (`CRT12-S2-01`).
#[cfg(test)]
pub(crate) fn pump_queued_window_messages(hwnd: HWND) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
    };
    // SAFETY: `MSG` is a plain Win32 C struct where all-zero initialization is valid.
    let mut msg: MSG = unsafe { core::mem::zeroed() };
    for _ in 0..64 {
        // SAFETY: `hwnd` is a live window on the current thread and `msg` is stack-allocated.
        let has_msg = unsafe { PeekMessageW(&raw mut msg, hwnd, 0, 0, PM_REMOVE) };
        if has_msg == 0 {
            break;
        }
        // SAFETY: Translates and dispatches the dequeued Win32 message for `hwnd`.
        unsafe {
            let _ = TranslateMessage(&raw const msg);
            let _ = DispatchMessageW(&raw const msg);
        }
    }
}

type ImmAssociateContextFn = unsafe extern "system" fn(HWND, isize) -> isize;
type ImmDisableTextFrameServiceFn = unsafe extern "system" fn(u32) -> i32;
#[cfg(test)]
type ImmGetContextFn = unsafe extern "system" fn(HWND) -> isize;
#[cfg(test)]
type ImmReleaseContextFn = unsafe extern "system" fn(HWND, isize) -> i32;

struct ImmApi {
    associate_context: Option<ImmAssociateContextFn>,
    disable_text_frame_service: Option<ImmDisableTextFrameServiceFn>,
    #[cfg(test)]
    get_context: Option<ImmGetContextFn>,
    #[cfg(test)]
    release_context: Option<ImmReleaseContextFn>,
}

static IMM_API: OnceLock<ImmApi> = OnceLock::new();

thread_local! {
    static TSF_DISABLED_FOR_THREAD: Cell<bool> = const { Cell::new(false) };
}

fn imm_api() -> &'static ImmApi {
    IMM_API.get_or_init(|| {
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
        // SAFETY: Loads system `imm32.dll` exclusively from System32 and resolves
        // `ImmAssociateContext` and `ImmDisableTextFrameService` (`CRT-19`).
        unsafe {
            let hmod = LoadLibraryExW(
                IMM32_DLL.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            let _ = pccryptor_core::sweep_process_threads_dacl();
            if hmod.is_null() {
                return ImmApi {
                    associate_context: None,
                    disable_text_frame_service: None,
                    #[cfg(test)]
                    get_context: None,
                    #[cfg(test)]
                    release_context: None,
                };
            }
            let associate_context = GetProcAddress(hmod, c"ImmAssociateContext".as_ptr().cast())
                .map(|p| {
                    let raw: *const c_void = p as *const c_void;
                    core::mem::transmute::<*const c_void, ImmAssociateContextFn>(raw)
                });
            let disable_text_frame_service =
                GetProcAddress(hmod, c"ImmDisableTextFrameService".as_ptr().cast()).map(|p| {
                    let raw: *const c_void = p as *const c_void;
                    core::mem::transmute::<*const c_void, ImmDisableTextFrameServiceFn>(raw)
                });
            #[cfg(test)]
            let get_context = GetProcAddress(hmod, c"ImmGetContext".as_ptr().cast()).map(|p| {
                let raw: *const c_void = p as *const c_void;
                core::mem::transmute::<*const c_void, ImmGetContextFn>(raw)
            });
            #[cfg(test)]
            let release_context =
                GetProcAddress(hmod, c"ImmReleaseContext".as_ptr().cast()).map(|p| {
                    let raw: *const c_void = p as *const c_void;
                    core::mem::transmute::<*const c_void, ImmReleaseContextFn>(raw)
                });
            ImmApi {
                associate_context,
                disable_text_frame_service,
                #[cfg(test)]
                get_context,
                #[cfg(test)]
                release_context,
            }
        }
    })
}

/// Dynamically loads `imm32.dll` strictly from System32 (`LOAD_LIBRARY_SEARCH_SYSTEM32`),
/// disables Windows 10/11 Text Services Framework via `ImmDisableTextFrameService(0)` (`CRT-19`),
/// and detaches the IME context (`ImmAssociateContext(hwnd, 0)`) so Windows IME/TSF never composes
/// or caches typed passwords or decrypted edits (`EXT-FINAL-09`, `CRT11-L01`).
pub(crate) fn detach_ime_context(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    let api = imm_api();
    TSF_DISABLED_FOR_THREAD.with(|done| {
        if !done.get() {
            done.set(true);
            if let Some(disable_tsf) = api.disable_text_frame_service {
                // SAFETY: `ImmDisableTextFrameService(0)` disables TSF on the calling UI thread.
                unsafe {
                    let _ = disable_tsf(0);
                }
            }
        }
    });
    if let Some(imm_associate_context) = api.associate_context {
        // SAFETY: Disassociating IME context (`0`) from a live HWND is standard Win32 practice.
        unsafe {
            let _ = imm_associate_context(hwnd, 0);
        }
    }
}

/// Test-only helper querying `ImmGetContext(hwnd)` (and releasing any non-null `HIMC`) to assert
/// `ImmAssociateContext(hwnd, 0)` succeeded live on Windows (`CRT11-L01`).
#[cfg(test)]
pub(crate) fn query_ime_context_raw(hwnd: HWND) -> isize {
    let api = imm_api();
    let Some(get_ctx) = api.get_context else {
        return -1;
    };
    // SAFETY: `hwnd` is a live window handle on the current thread; any non-zero HIMC is released.
    unsafe {
        let himc = get_ctx(hwnd);
        if himc != 0 {
            if let Some(rel_ctx) = api.release_context {
                let _ = rel_ctx(hwnd, himc);
            }
        }
        himc
    }
}

/// Maximum password length in UTF-8 bytes held inside a page-isolated `VirtualLock` buffer.
pub const MAX_PASSWORD_BYTES: usize = 4096;

/// Upper bound on clipboard UTF-16 code units scanned in a single paste (prevents UI stalls on
/// huge clipboard payloads while reliably detecting `> MAX_PASSWORD_BYTES` truncation).
const MAX_CLIPBOARD_SCAN_UNITS: usize = 65_536;

/// Custom notification posted to the parent window when the user presses Enter in a password field.
pub const WM_APP_PASSWORD_SUBMIT: u32 = 0x8000 + 41;
/// Custom notification posted to the parent window when the user presses Tab / Shift+Tab.
pub const WM_APP_PASSWORD_TAB: u32 = 0x8000 + 42;
/// Custom notification posted to the parent window whenever password length changes.
pub const WM_APP_PASSWORD_CHANGED: u32 = 0x8000 + 43;
/// Custom notification posted to the parent window when a pasted password exceeded 4096 bytes.
pub const WM_APP_PASSWORD_TRUNCATED: u32 = 0x8000 + 44;

const CF_UNICODETEXT_FMT: u32 = 13;
const SECURE_FIELD_CLASS: &[u16] = &[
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
    b'u' as u16,
    b'r' as u16,
    b'e' as u16,
    b'F' as u16,
    b'i' as u16,
    b'e' as u16,
    b'l' as u16,
    b'd' as u16,
    0,
];

/// Outcome of pasting a UTF-16 slice into [`SecurePasswordBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasteOutcome {
    pub changed: bool,
    pub truncated: bool,
}

/// Page-isolated (`VirtualLock`) UTF-8 password buffer with zero heap reallocations.
pub struct SecurePasswordBuffer {
    storage: LockedSecret<MAX_PASSWORD_BYTES>,
    len: usize,
    cursor: usize,
    select_all: bool,
    /// Single-unit anti-DSE zeroizing slot (`0` means empty; valid high surrogates are `0xD800..=0xDBFF`).
    pending_high_surrogate: Zeroizing<[u16; 1]>,
}

impl Default for SecurePasswordBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurePasswordBuffer {
    /// Creates an empty password buffer backed by a dedicated `VirtualLock`-ed OS page.
    #[must_use]
    pub fn new() -> Self {
        Self {
            storage: LockedSecret::new_zeroed(),
            len: 0,
            cursor: 0,
            select_all: false,
            pending_high_surrogate: Zeroizing::new([0u16; 1]),
        }
    }

    /// Returns the currently entered password bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.storage.as_slice().get(..self.len).unwrap_or(&[])
    }

    /// Returns the number of UTF-8 bytes currently stored.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.len
    }

    /// Returns whether the buffer is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Reports whether Win32 `VirtualLock` is active on the underlying page.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.storage.is_locked()
    }

    /// Returns the number of Unicode scalar values currently stored.
    #[must_use]
    pub fn char_count(&self) -> usize {
        core::str::from_utf8(self.as_bytes()).map_or(0, |s| s.chars().count())
    }

    /// Constant-time equality comparison against another [`SecurePasswordBuffer`].
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let len_eq = self.len == other.len;
        let bytes_eq = bool::from(self.as_bytes().ct_eq(other.as_bytes()));
        len_eq && bytes_eq
    }

    /// Exports the password directly into a page-isolated [`LockedBytes`] for `pccryptor-core`.
    #[must_use]
    pub fn to_locked_bytes(&self) -> LockedBytes {
        LockedBytes::from_slice(self.as_bytes())
    }

    /// Immediately zeroizes all bytes in the locked page and resets cursor/selection state.
    pub fn clear(&mut self) {
        self.storage.as_mut_slice().zeroize();
        self.pending_high_surrogate.zeroize();
        self.len = 0;
        self.cursor = 0;
        self.select_all = false;
    }

    fn clear_pending_surrogate(&mut self) {
        self.pending_high_surrogate.zeroize();
    }

    fn take_pending_surrogate(&mut self) -> Option<u16> {
        let high = self.pending_high_surrogate.first().copied().unwrap_or(0);
        self.pending_high_surrogate.zeroize();
        if high == 0 {
            None
        } else {
            Some(high)
        }
    }

    /// Inserts a Unicode scalar value at the current cursor position.
    ///
    /// Returns `true` if the buffer changed.
    pub fn insert_char(&mut self, ch: char) -> bool {
        if self.select_all {
            self.clear();
        }
        let mut encoded = Zeroizing::new([0u8; 4]);
        let utf8 = ch.encode_utf8(encoded.as_mut_slice()).as_bytes();
        let add_len = utf8.len();
        if self.len.saturating_add(add_len) > MAX_PASSWORD_BYTES {
            return false;
        }
        let insert_at = self.cursor.min(self.len);
        let tail_len = self.len.saturating_sub(insert_at);
        let slice = self.storage.as_mut_slice();
        if tail_len > 0 {
            slice.copy_within(insert_at..self.len, insert_at + add_len);
        }
        if let Some(dest) = slice.get_mut(insert_at..insert_at + add_len) {
            dest.copy_from_slice(utf8);
        }
        self.len += add_len;
        self.cursor = insert_at + add_len;
        self.select_all = false;
        true
    }

    /// Feeds a Win32 `WM_CHAR` UTF-16 code unit, assembling surrogate pairs for emoji.
    pub fn push_utf16_unit(&mut self, unit: u16) -> bool {
        if (0xD800..=0xDBFF).contains(&unit) {
            if let Some(slot) = self.pending_high_surrogate.first_mut() {
                *slot = unit;
            }
            return false;
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            let Some(high) = self.take_pending_surrogate() else {
                return false;
            };
            let pair = Zeroizing::new([high, unit]);
            if let Some(Ok(ch)) = char::decode_utf16(pair.iter().copied()).next() {
                return self.insert_char(ch);
            }
            return false;
        }
        self.clear_pending_surrogate();
        if unit < 0x20 || unit == 0x7F {
            return false;
        }
        char::from_u32(u32::from(unit)).is_some_and(|ch| self.insert_char(ch))
    }

    /// Pastes a UTF-16 slice (stopping at NUL, `\r`, or `\n`), reporting whether bytes changed
    /// and whether the input had to be truncated at [`MAX_PASSWORD_BYTES`].
    pub fn insert_utf16_slice(&mut self, units: &[u16]) -> PasteOutcome {
        self.clear_pending_surrogate();
        if self.select_all {
            self.clear();
        }
        let mut changed = false;
        let mut truncated = false;
        let mut clean_len = 0usize;
        for &u in units {
            if u == 0 || u == u16::from(b'\r') || u == u16::from(b'\n') {
                break;
            }
            clean_len += 1;
        }
        let usable = units.get(..clean_len).unwrap_or(&[]);
        for decoded in char::decode_utf16(usable.iter().copied()) {
            let Ok(ch) = decoded else {
                continue;
            };
            if ch.is_control() {
                continue;
            }
            if !self.insert_char(ch) {
                truncated = true;
                break;
            }
            changed = true;
        }
        PasteOutcome { changed, truncated }
    }

    /// Deletes the character immediately before the cursor (or clears if all selected).
    pub fn backspace(&mut self) -> bool {
        self.clear_pending_surrogate();
        if self.select_all {
            let had = self.len > 0;
            self.clear();
            return had;
        }
        if self.cursor == 0 || self.len == 0 {
            return false;
        }
        let prev = self.prev_char_boundary(self.cursor);
        self.remove_range(prev, self.cursor);
        self.cursor = prev;
        true
    }

    /// Deletes the character immediately after the cursor (or clears if all selected).
    pub fn delete_forward(&mut self) -> bool {
        self.clear_pending_surrogate();
        if self.select_all {
            let had = self.len > 0;
            self.clear();
            return had;
        }
        if self.cursor >= self.len {
            return false;
        }
        let next = self.next_char_boundary(self.cursor);
        self.remove_range(self.cursor, next);
        true
    }

    /// Moves cursor one character left.
    pub fn move_left(&mut self) {
        self.clear_pending_surrogate();
        if self.select_all {
            self.cursor = 0;
            self.select_all = false;
            return;
        }
        self.cursor = self.prev_char_boundary(self.cursor);
    }

    /// Moves cursor one character right.
    pub fn move_right(&mut self) {
        self.clear_pending_surrogate();
        if self.select_all {
            self.cursor = self.len;
            self.select_all = false;
            return;
        }
        self.cursor = self.next_char_boundary(self.cursor);
    }

    /// Moves cursor to the beginning of the buffer.
    pub fn move_home(&mut self) {
        self.clear_pending_surrogate();
        self.cursor = 0;
        self.select_all = false;
    }

    /// Moves cursor to the end of the buffer.
    pub fn move_end(&mut self) {
        self.clear_pending_surrogate();
        self.cursor = self.len;
        self.select_all = false;
    }

    /// Marks the full password as selected for replacement or deletion.
    pub fn select_all(&mut self) {
        self.clear_pending_surrogate();
        if self.len > 0 {
            self.select_all = true;
            self.cursor = self.len;
        }
    }

    /// Encodes either masked bullets or the revealed UTF-8 text into a caller-owned `Zeroizing` UTF-16 buffer.
    ///
    /// Returns `(total_utf16_units, cursor_utf16_index)`.
    fn encode_display_utf16(&self, revealed: bool, out: &mut [u16]) -> (usize, usize) {
        let Ok(text) = core::str::from_utf8(self.as_bytes()) else {
            return (0, 0);
        };
        let mut written = 0usize;
        let mut cursor_units = 0usize;
        let mut byte_pos = 0usize;
        let mut tmp = Zeroizing::new([0u16; 2]);

        for ch in text.chars() {
            if byte_pos == self.cursor {
                cursor_units = written;
            }
            let display_ch = if revealed { ch } else { '\u{2022}' };
            let encoded = display_ch.encode_utf16(tmp.as_mut_slice());
            if written.saturating_add(encoded.len()) > out.len() {
                break;
            }
            if let Some(dest) = out.get_mut(written..written + encoded.len()) {
                dest.copy_from_slice(encoded);
            }
            written += encoded.len();
            byte_pos += ch.len_utf8();
        }
        if byte_pos == self.cursor {
            cursor_units = written;
        }
        (written, cursor_units)
    }

    fn prev_char_boundary(&self, idx: usize) -> usize {
        let bounded = idx.min(self.len);
        let Ok(text) = core::str::from_utf8(self.as_bytes()) else {
            return 0;
        };
        text.get(..bounded)
            .and_then(|prefix| prefix.char_indices().next_back().map(|(i, _)| i))
            .unwrap_or(0)
    }

    fn next_char_boundary(&self, idx: usize) -> usize {
        let bounded = idx.min(self.len);
        let Ok(text) = core::str::from_utf8(self.as_bytes()) else {
            return self.len;
        };
        text.get(bounded..)
            .and_then(|suffix| suffix.chars().next().map(|ch| bounded + ch.len_utf8()))
            .unwrap_or(self.len)
    }

    fn remove_range(&mut self, start: usize, end: usize) {
        if start >= end || end > self.len {
            return;
        }
        let removed = end - start;
        let slice = self.storage.as_mut_slice();
        if end < self.len {
            slice.copy_within(end..self.len, start);
        }
        let new_len = self.len - removed;
        if let Some(tail) = slice.get_mut(new_len..self.len) {
            tail.zeroize();
        }
        self.len = new_len;
    }
}

impl Drop for SecurePasswordBuffer {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Computes the horizontal scroll offset (`scroll_x >= 0`) keeping `caret_px` inside `[0, viewport_w]`.
#[must_use]
pub fn compute_scroll_x(current_scroll: i32, caret_px: i32, total_px: i32, viewport_w: i32) -> i32 {
    let vp = viewport_w.max(1);
    if total_px <= vp {
        return 0;
    }
    let max_scroll = (total_px - vp + 4).max(0);
    let mut scroll = current_scroll.clamp(0, max_scroll);
    if caret_px < scroll {
        scroll = caret_px.max(0);
    } else if caret_px > scroll + vp - 2 {
        scroll = (caret_px - (vp - 2)).max(0);
    }
    scroll.clamp(0, max_scroll)
}

struct FieldDisplayState {
    revealed: bool,
    focused: bool,
    enabled: bool,
    dpi: u32,
    scroll_x: i32,
}

struct SecureFieldControl {
    hwnd: HWND,
    buffer: SecurePasswordBuffer,
    placeholder: Vec<u16>,
    palette: Palette,
    font: HFONT,
    display: FieldDisplayState,
}

struct CreateFieldInit {
    control: Option<Rc<RefCell<SecureFieldControl>>>,
}

struct PaintFlags {
    enabled: bool,
    focused: bool,
    select_all: bool,
}

struct PaintData {
    palette: Palette,
    font: HFONT,
    dpi: u32,
    flags: PaintFlags,
    scroll_x: i32,
    is_empty: bool,
    revealed: bool,
    placeholder: Vec<u16>,
    units_len: usize,
}

/// Anti-DSE UI-thread stack scrub wiping transient Win32 GDI/USER32 sub-frame temporaries
/// (`DrawTextW` / `GetTextExtentPoint32W`) whenever plaintext characters were rendered or cleared.
#[inline(never)]
fn scrub_ui_stack_scratch() {
    let mut pad = Zeroizing::new([0u64; 1024]);
    let _ = core::hint::black_box(pad.as_mut_ptr());
}

fn clone_control(hwnd: HWND) -> Option<Rc<RefCell<SecureFieldControl>>> {
    if hwnd.is_null() {
        return None;
    }
    // SAFETY: `GWLP_USERDATA` holds a raw `Rc<RefCell<SecureFieldControl>>` installed in
    // `WM_NCCREATE` and reclaimed once in `WM_NCDESTROY`.
    let raw = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) };
    if raw == 0 {
        return None;
    }
    let ptr = raw as *const RefCell<SecureFieldControl>;
    // SAFETY: Incrementing the strong count on the owning UI thread before reconstructing `Rc`
    // guarantees this handle stays alive for the entire duration of the current call frame.
    unsafe {
        Rc::increment_strong_count(ptr);
        Some(Rc::from_raw(ptr))
    }
}

fn invalidate_hwnd(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: `hwnd` is a live child window on the owning UI thread.
        unsafe {
            let _ = InvalidateRect(hwnd, ptr::null(), 1);
        }
    }
}

fn post_parent_msg(hwnd: HWND, msg: u32, wparam: WPARAM) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: `GetParent` and non-blocking `PostMessageW` are safe on a live child HWND.
    unsafe {
        let parent = GetParent(hwnd);
        if !parent.is_null() {
            let _ = PostMessageW(parent, msg, wparam, 0);
        }
    }
}

fn read_clipboard_into_control(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND) -> PasteOutcome {
    let mut should_scrub_gdi = false;
    // SAFETY: Standard Win32 clipboard sequence; `CloseClipboard` always runs after successful
    // `OpenClipboard`, `GlobalUnlock` always runs after non-null `GlobalLock`, and read length is
    // strictly bounded by `GlobalSize(hdata) / size_of::<u16>()`.
    let outcome = unsafe {
        if !open_clipboard_with_retry(hwnd) {
            return PasteOutcome {
                changed: false,
                truncated: false,
            };
        }
        let mut outcome = PasteOutcome {
            changed: false,
            truncated: false,
        };
        let hdata = GetClipboardData(CF_UNICODETEXT_FMT);
        if !hdata.is_null() {
            let byte_size = GlobalSize(hdata);
            let alloc_units = byte_size / core::mem::size_of::<u16>();
            if alloc_units > 0 {
                let raw_ptr = GlobalLock(hdata).cast::<u16>();
                if !raw_ptr.is_null() {
                    let scan_limit = alloc_units.min(MAX_CLIPBOARD_SCAN_UNITS);
                    let mut len = 0usize;
                    let mut hit_terminator = false;
                    while len < scan_limit {
                        let unit = *raw_ptr.add(len);
                        if unit == 0 || unit == u16::from(b'\r') || unit == u16::from(b'\n') {
                            hit_terminator = true;
                            break;
                        }
                        len += 1;
                    }
                    let slice = core::slice::from_raw_parts(raw_ptr, len);
                    {
                        let mut guard = ctrl.borrow_mut();
                        let was_revealed = guard.display.revealed;
                        let had_select_all = guard.buffer.select_all;
                        let prev_len = guard.buffer.byte_len();
                        outcome = guard.buffer.insert_utf16_slice(slice);
                        let new_len = guard.buffer.byte_len();
                        if had_select_all && prev_len > 0 && new_len == 0 {
                            outcome.changed = true;
                        }
                        if was_revealed
                            && outcome.changed
                            && (had_select_all || new_len < prev_len || new_len == 0)
                        {
                            should_scrub_gdi = true;
                        }
                    }
                    if !hit_terminator && alloc_units > scan_limit {
                        outcome.truncated = true;
                    }
                    let _ = GlobalUnlock(hdata);
                    // Zero the client-side `HGLOBAL` copy on this process's heap strictly BEFORE
                    // `CloseClipboard()` frees it unzeroed (`BLK10-EXT-03`); the kernel clipboard
                    // retains its own copy intact.
                    scrub_global_memory(hdata, byte_size);
                }
            }
        }
        let _ = CloseClipboard();
        scrub_ui_thread_stack();
        outcome
    };
    if should_scrub_gdi {
        scrub_gdi_text_scratch(hwnd);
        scrub_ui_stack_scratch();
    }
    outcome
}

#[inline(never)]
fn sync_scroll_and_caret(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `hwnd` is valid; `GetClientRect` initializes `rect`.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut rect));
    }

    let mut wide = Zeroizing::new([0u16; MAX_PASSWORD_BYTES]);
    let (focused, revealed, dpi, font, current_scroll, units_len, cursor_units) = {
        let guard = ctrl.borrow();
        let (units_len, cursor_units) = if guard.buffer.is_empty() {
            (0, 0)
        } else {
            guard
                .buffer
                .encode_display_utf16(guard.display.revealed, wide.as_mut_slice())
        };
        (
            guard.display.focused,
            guard.display.revealed,
            guard.display.dpi,
            guard.font,
            guard.display.scroll_x,
            units_len,
            cursor_units,
        )
    };

    let pad_x = scale_px(10, dpi);
    let viewport_w = (rect.right - rect.left - pad_x * 2).max(1);
    let total_px = measure_wide_width(hwnd, font, wide.get(..units_len).unwrap_or(&[]));
    let cursor_offset_px = measure_wide_width(hwnd, font, wide.get(..cursor_units).unwrap_or(&[]));
    if revealed && units_len > 0 {
        scrub_ui_stack_scratch();
    }
    let new_scroll = compute_scroll_x(current_scroll, cursor_offset_px, total_px, viewport_w);

    {
        let mut guard = ctrl.borrow_mut();
        guard.display.scroll_x = new_scroll;
    }

    if !focused {
        return;
    }

    let caret_h = scale_px(18, dpi).max(12);
    let caret_y = ((rect.bottom - rect.top) - caret_h) / 2;
    let max_x = (rect.right - pad_x).max(pad_x);
    let caret_pos_x = (pad_x + cursor_offset_px - new_scroll).clamp(pad_x, max_x);
    // SAFETY: Caret belongs to this focused window.
    unsafe {
        let _ = SetCaretPos(caret_pos_x, caret_y.max(2));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldPaintMode {
    Normal,
    ForceMasked,
    RedactedEmpty,
}

fn snapshot_paint_data(
    ctrl: &Rc<RefCell<SecureFieldControl>>,
    wide: &mut [u16],
    mode: FieldPaintMode,
) -> PaintData {
    let guard = ctrl.borrow();
    let redacted = mode == FieldPaintMode::RedactedEmpty;
    let effective_revealed = mode == FieldPaintMode::Normal && guard.display.revealed;
    let is_empty = redacted || guard.buffer.is_empty();
    let units_len = if is_empty {
        0
    } else {
        guard
            .buffer
            .encode_display_utf16(effective_revealed, wide)
            .0
    };
    PaintData {
        palette: guard.palette,
        font: guard.font,
        dpi: guard.display.dpi,
        flags: PaintFlags {
            enabled: guard.display.enabled,
            focused: !redacted && guard.display.focused,
            select_all: !redacted && guard.buffer.select_all,
        },
        scroll_x: if redacted { 0 } else { guard.display.scroll_x },
        is_empty,
        revealed: effective_revealed,
        placeholder: guard.placeholder.clone(),
        units_len,
    }
}

#[inline(never)]
fn paint_control_to_hdc(
    ctrl: &Rc<RefCell<SecureFieldControl>>,
    hwnd: HWND,
    hdc: HDC,
    mode: FieldPaintMode,
) {
    if hdc.is_null() {
        return;
    }
    let mut wide = Zeroizing::new([0u16; MAX_PASSWORD_BYTES]);
    let data = snapshot_paint_data(ctrl, wide.as_mut_slice(), mode);
    let mut client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: `hwnd` and `hdc` are live during `WM_PAINT` / `WM_PRINTCLIENT`.
    unsafe {
        let _ = GetClientRect(hwnd, ptr::from_mut(&mut client));
        let cw = rect_w(client);
        let ch = rect_h(client);
        if cw > 0 && ch > 0 {
            if let Some(mut dib) = ScrubbedDib::new(hdc, cw, ch) {
                let local = rect_xywh(0, 0, cw, ch);
                let bg_color: COLORREF = if data.flags.enabled {
                    data.palette.input_bg
                } else {
                    data.palette.disabled_bg
                };
                let (border_color, stroke_px) = if data.flags.focused && data.flags.enabled {
                    (data.palette.border_focus, 2.0f32)
                } else {
                    (data.palette.border_strong, 1.0f32)
                };
                let radius = f32::from(i16::try_from(scale_px(7, data.dpi)).unwrap_or(7));
                {
                    let mut canvas = dib.canvas();
                    canvas.clear(data.palette.card_bg);
                    canvas.fill_bordered_rounded_rect(
                        local,
                        radius,
                        bg_color,
                        border_color,
                        stroke_px,
                    );
                }
                paint_text(
                    hwnd,
                    dib.hdc(),
                    local,
                    &data,
                    wide.get(..data.units_len).unwrap_or(&[]),
                );
                dib.present_to(hdc, 0, 0);
            }
        }
    }
    if data.revealed && data.units_len > 0 {
        // CRT-19: Immediately overwrite GDI/LPK text scratch buffers after painting revealed plaintext.
        scrub_gdi_text_scratch(hwnd);
        scrub_ui_stack_scratch();
    }
}

#[inline(never)]
fn paint_control(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND) {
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
    // SAFETY: Paired `BeginPaint` / `EndPaint` on `hwnd` during `WM_PAINT`.
    unsafe {
        let hdc = BeginPaint(hwnd, ptr::from_mut(&mut ps));
        if hdc.is_null() {
            return;
        }
        paint_control_to_hdc(ctrl, hwnd, hdc, FieldPaintMode::Normal);
        let _ = EndPaint(hwnd, ptr::from_ref(&ps));
    }
}

/// # Safety
/// `hwnd` and `hdc` must be valid Win32 handles for the active `WM_PAINT` cycle and `data.font` live or null.
unsafe fn paint_text(hwnd: HWND, hdc: HDC, client: RECT, data: &PaintData, slice: &[u16]) {
    let old_font = if data.font.is_null() {
        ptr::null_mut()
    } else {
        // SAFETY: Caller guarantees `hdc` and non-null `data.font` are live during `WM_PAINT`.
        unsafe { SelectObject(hdc, data.font.cast()) }
    };
    // SAFETY: Sets transparent background mode on valid `hdc`.
    let _ = unsafe { SetBkMode(hdc, i32::try_from(TRANSPARENT).unwrap_or(1)) };

    let pad_x = scale_px(10, data.dpi);
    let mut text_rect = RECT {
        left: client.left + pad_x,
        top: client.top + 2,
        right: (client.right - pad_x).max(client.left + pad_x),
        bottom: (client.bottom - 2).max(client.top + 2),
    };

    if data.is_empty {
        let ph_len = i32::try_from(data.placeholder.len().saturating_sub(1)).unwrap_or(0);
        // SAFETY: `data.placeholder` is UTF-16LE with at least `ph_len` elements; `hdc` is live.
        unsafe {
            let _ = SetTextColor(hdc, data.palette.text_muted);
            let _ = DrawTextW(
                hdc,
                data.placeholder.as_ptr(),
                ph_len,
                ptr::from_mut(&mut text_rect),
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );
        }
    } else {
        // SAFETY: Saves DC state and applies clip rect strictly within `text_rect`.
        let saved_dc = unsafe {
            let s = SaveDC(hdc);
            let _ = IntersectClipRect(
                hdc,
                text_rect.left,
                text_rect.top,
                text_rect.right,
                text_rect.bottom,
            );
            s
        };

        let total_w = measure_wide_width(hwnd, data.font, slice);
        let scrolled_left = text_rect.left - data.scroll_x;

        if data.flags.select_all && data.flags.focused {
            let sel_left = scrolled_left.max(text_rect.left);
            let sel_right = (scrolled_left + total_w).min(text_rect.right);
            if sel_right > sel_left {
                let sel_rect = RECT {
                    left: sel_left,
                    top: text_rect.top + scale_px(4, data.dpi),
                    right: sel_right,
                    bottom: text_rect.bottom - scale_px(4, data.dpi),
                };
                // SAFETY: Draws selection highlight and immediately frees the solid brush.
                unsafe {
                    let sel_brush = CreateSolidBrush(data.palette.selection_bg);
                    if !sel_brush.is_null() {
                        let _ = FillRect(hdc, ptr::from_ref(&sel_rect), sel_brush);
                        let _ = DeleteObject(sel_brush.cast());
                    }
                }
            }
        }

        let fg = if data.flags.enabled {
            data.palette.text_primary
        } else {
            data.palette.disabled_text
        };
        let draw_len = u32::try_from(slice.len()).unwrap_or(0);
        let flags = ext_text_out_clipped_flags(slice);
        // SAFETY: Renders `slice` directly via `ExtTextOutW` with `ETO_IGNORELANGUAGE` (bypassing
        // `USER32!DrawTextW` / `LPK.DLL` heap allocations for passwords, `EXT-FINAL-09`), then
        // restores the clipped DC state.
        unsafe {
            let mut tm: TEXTMETRICW = core::mem::zeroed();
            let text_h = if GetTextMetricsW(hdc, ptr::from_mut(&mut tm)) != 0 && tm.tmHeight > 0 {
                tm.tmHeight
            } else {
                scale_px(16, data.dpi)
            };
            let draw_y = text_rect.top + ((text_rect.bottom - text_rect.top) - text_h) / 2;
            let _ = SetTextColor(hdc, fg);
            let _ = ExtTextOutW(
                hdc,
                scrolled_left,
                draw_y,
                flags,
                ptr::from_ref(&text_rect),
                slice.as_ptr(),
                draw_len,
                ptr::null(),
            );
            if saved_dc != 0 {
                let _ = RestoreDC(hdc, saved_dc);
            }
        }
    }

    if !old_font.is_null() {
        // SAFETY: Restores previous font handle into `hdc`.
        let _ = unsafe { SelectObject(hdc, old_font) };
    }
}

/// Owned handle to a custom `VirtualLock`-backed Win32 password control.
pub struct SecurePasswordField {
    hwnd: HWND,
}

impl SecurePasswordField {
    /// Registers the custom Win32 window class once per process.
    pub(crate) fn register_class(hinstance: HINSTANCE) {
        let wc = WNDCLASSEXW {
            cbSize: u32::try_from(core::mem::size_of::<WNDCLASSEXW>()).unwrap_or(80),
            style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
            lpfnWndProc: Some(secure_field_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: ptr::null_mut(),
            // SAFETY: Standard system I-beam cursor resource.
            hCursor: unsafe { LoadCursorW(ptr::null_mut(), IDC_IBEAM) },
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: SECURE_FIELD_CLASS.as_ptr(),
            hIconSm: ptr::null_mut(),
        };
        // SAFETY: `wc` is valid and `SECURE_FIELD_CLASS` is statically NUL-terminated.
        unsafe {
            let _ = RegisterClassExW(ptr::from_ref(&wc));
        }
    }

    /// Creates a child `SecurePasswordField` attached to `parent`.
    #[must_use]
    pub(crate) fn create(
        parent: HWND,
        hinstance: HINSTANCE,
        control_id: usize,
        placeholder: &str,
        palette: Palette,
        font: HFONT,
        dpi: u32,
    ) -> Option<Self> {
        let mut ph_wide: Vec<u16> = placeholder.encode_utf16().collect();
        ph_wide.push(0);

        let control = Rc::new(RefCell::new(SecureFieldControl {
            hwnd: ptr::null_mut(),
            buffer: SecurePasswordBuffer::new(),
            placeholder: ph_wide,
            palette,
            font,
            display: FieldDisplayState {
                revealed: false,
                focused: false,
                enabled: true,
                dpi: dpi.max(96),
                scroll_x: 0,
            },
        }));
        // Ownership moves into `GWLP_USERDATA` inside `WM_NCCREATE` and is reclaimed once in
        // `WM_NCDESTROY`. If `CreateWindowExW` fails before `WM_NCCREATE`, `init` drops it cleanly
        // with zero double-free risk.
        let mut init = CreateFieldInit {
            control: Some(control),
        };

        // SAFETY: `init` lives on the stack for the entire synchronous `CreateWindowExW` call.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                SECURE_FIELD_CLASS.as_ptr(),
                ptr::null(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                0,
                0,
                200,
                32,
                parent,
                control_id as _,
                hinstance,
                ptr::from_mut(&mut init).cast(),
            )
        };

        if hwnd.is_null() {
            return None;
        }
        detach_ime_context(hwnd);
        Some(Self { hwnd })
    }

    /// Returns the underlying Win32 child window handle.
    #[must_use]
    pub const fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// Renders this password field strictly masked (never exposing plaintext) into an in-process
    /// `HDC` for internal visual evidence capture (`CRT7-L08`). External `WM_PRINT`/`WM_PRINTCLIENT`
    /// messages always render a zero-bullet neutral empty field placeholder to hide `char_count`.
    pub fn render_client_to_hdc(&self, hdc: HDC) {
        if let Some(ctrl) = clone_control(self.hwnd) {
            paint_control_to_hdc(&ctrl, self.hwnd, hdc, FieldPaintMode::ForceMasked);
        }
    }

    /// Renders an in-process `SecurePasswordField` child `HWND` strictly masked into `hdc`
    /// (`CRT7-L08`). Returns `true` if `hwnd` belongs to an in-process `SecurePasswordField`.
    #[must_use]
    pub fn render_child_hwnd_to_hdc(hwnd: HWND, hdc: HDC) -> bool {
        clone_control(hwnd).is_some_and(|ctrl| {
            paint_control_to_hdc(&ctrl, hwnd, hdc, FieldPaintMode::ForceMasked);
            true
        })
    }

    /// Updates theme palette, font, and DPI for this field.
    pub fn apply_theme(&self, palette: Palette, font: HFONT, dpi: u32) {
        if let Some(ctrl) = clone_control(self.hwnd) {
            {
                let mut guard = ctrl.borrow_mut();
                guard.palette = palette;
                guard.font = font;
                guard.display.dpi = dpi.max(96);
            }
            sync_scroll_and_caret(&ctrl, self.hwnd);
            invalidate_hwnd(self.hwnd);
        }
    }

    /// Updates the localized placeholder text displayed while the password buffer is empty.
    pub fn set_placeholder(&self, placeholder: &str) {
        if let Some(ctrl) = clone_control(self.hwnd) {
            let mut ph_wide: Vec<u16> = placeholder.encode_utf16().collect();
            ph_wide.push(0);
            ctrl.borrow_mut().placeholder = ph_wide;
            invalidate_hwnd(self.hwnd);
        }
    }

    /// Returns whether characters are currently revealed in plaintext.
    #[must_use]
    pub fn is_revealed(&self) -> bool {
        clone_control(self.hwnd).is_some_and(|c| c.borrow().display.revealed)
    }

    /// Sets whether characters are shown in plaintext (`true`) or masked as bullets (`false`).
    pub fn set_revealed(&self, revealed: bool) {
        if let Some(ctrl) = clone_control(self.hwnd) {
            let was_revealed = {
                let mut guard = ctrl.borrow_mut();
                let prev = guard.display.revealed;
                guard.display.revealed = revealed;
                prev
            };
            if was_revealed && !revealed {
                scrub_gdi_text_scratch(self.hwnd);
                scrub_ui_stack_scratch();
            }
            sync_scroll_and_caret(&ctrl, self.hwnd);
            invalidate_hwnd(self.hwnd);
        }
    }

    /// Enables or disables Win32 & keyboard interaction on this field, releasing focus and
    /// destroying any active caret when disabling.
    pub fn set_enabled(&self, enabled: bool) {
        let Some(ctrl) = clone_control(self.hwnd) else {
            return;
        };
        let was_focused = {
            let mut guard = ctrl.borrow_mut();
            guard.display.enabled = enabled;
            if enabled {
                false
            } else {
                let prev = guard.display.focused;
                guard.display.focused = false;
                guard.buffer.select_all = false;
                prev
            }
        };

        // SAFETY: All `RefCell` borrows are dropped before invoking re-entrant Win32 APIs.
        unsafe {
            let _ = EnableWindow(self.hwnd, i32::from(enabled));
            if !enabled && was_focused {
                let _ = HideCaret(self.hwnd);
                let _ = DestroyCaret();
                if GetFocus() == self.hwnd {
                    let parent = GetParent(self.hwnd);
                    let _ = SetFocus(parent);
                }
            }
        }
        invalidate_hwnd(self.hwnd);
    }

    /// Immediately zeroizes the locked password page, resets scroll, scrubs GDI/LPK and transient
    /// UI stack scratch frames, and repaints the control.
    pub fn clear(&self) {
        if let Some(ctrl) = clone_control(self.hwnd) {
            {
                let mut guard = ctrl.borrow_mut();
                guard.buffer.clear();
                guard.display.scroll_x = 0;
            }
            sync_scroll_and_caret(&ctrl, self.hwnd);
            invalidate_hwnd(self.hwnd);
        }
        scrub_gdi_text_scratch(self.hwnd);
        scrub_ui_stack_scratch();
    }

    /// Returns current password byte length.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        clone_control(self.hwnd).map_or(0, |c| c.borrow().buffer.byte_len())
    }

    /// Reports whether Win32 `VirtualLock` is active on the field's backing page.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        clone_control(self.hwnd).is_some_and(|c| c.borrow().buffer.is_locked())
    }

    /// Constant-time equality check against another `SecurePasswordField`.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let Some(a) = clone_control(self.hwnd) else {
            return false;
        };
        let Some(b) = clone_control(other.hwnd) else {
            return false;
        };
        let a_ref = a.borrow();
        let b_ref = b.borrow();
        a_ref.buffer.ct_eq(&b_ref.buffer)
    }

    /// Copies the current password directly into a page-isolated [`LockedBytes`].
    #[must_use]
    pub fn export_locked_bytes(&self) -> LockedBytes {
        clone_control(self.hwnd).map_or_else(
            || LockedBytes::from_slice(&[]),
            |c| c.borrow().buffer.to_locked_bytes(),
        )
    }

    /// Sends a character to a live `SecurePasswordField` HWND (internal helper for Win32 tests).
    pub(crate) fn send_char_to_hwnd(hwnd: HWND, ch: char) {
        let mut units = Zeroizing::new([0u16; 2]);
        for &mut unit in ch.encode_utf16(units.as_mut_slice()) {
            // SAFETY: Synchronous `WM_CHAR` dispatch to a live child HWND with no borrow held.
            unsafe {
                let _ = SendMessageW(hwnd, WM_CHAR, usize::from(unit), 0);
            }
        }
    }

    /// Sends a character to this field (primarily used by Win32 integration tests).
    pub fn send_char(&self, ch: char) {
        Self::send_char_to_hwnd(self.hwnd, ch);
    }
}

fn measure_wide_width(hwnd: HWND, font: HFONT, slice: &[u16]) -> i32 {
    if slice.is_empty() || hwnd.is_null() {
        return 0;
    }
    // SAFETY: Paired `GetDC` / `ReleaseDC` on live `hwnd`.
    unsafe {
        let hdc = GetDC(hwnd);
        if hdc.is_null() {
            return 0;
        }
        let old = if font.is_null() {
            ptr::null_mut()
        } else {
            SelectObject(hdc, font.cast())
        };
        let mut sz = windows_sys::Win32::Foundation::SIZE { cx: 0, cy: 0 };
        let len = i32::try_from(slice.len()).unwrap_or(0);
        let _ = GetTextExtentPoint32W(hdc, slice.as_ptr(), len, ptr::from_mut(&mut sz));
        if !old.is_null() {
            let _ = SelectObject(hdc, old);
        }
        let _ = ReleaseDC(hwnd, hdc);
        sz.cx.max(0)
    }
}

fn is_key_down(vk: u16) -> bool {
    // SAFETY: `GetKeyState` is safe to query for any standard virtual-key code on the UI thread.
    let state = unsafe { GetKeyState(i32::from(vk)) };
    (state.cast_unsigned() & 0x8000) != 0
}

fn handle_keydown(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND, vk: u16) -> bool {
    // Guard against AltGr (`VK_CONTROL` + `VK_MENU`) colliding with Ctrl+A / Ctrl+V / Ctrl+Backspace.
    let ctrl_shortcut = is_key_down(VK_CONTROL) && !is_key_down(VK_MENU);
    let shift_down = is_key_down(VK_SHIFT);

    if vk == VK_TAB {
        post_parent_msg(hwnd, WM_APP_PASSWORD_TAB, usize::from(shift_down));
        return true;
    }
    if vk == VK_RETURN {
        post_parent_msg(hwnd, WM_APP_PASSWORD_SUBMIT, 0);
        return true;
    }

    if !ctrl.borrow().display.enabled {
        return true;
    }

    let mut mutated = false;
    let mut truncated = false;
    match vk {
        VK_BACK => {
            let mut should_scrub = false;
            {
                let mut guard = ctrl.borrow_mut();
                let was_revealed = guard.display.revealed;
                if ctrl_shortcut {
                    mutated = !guard.buffer.is_empty();
                    guard.buffer.clear();
                    should_scrub = true;
                } else {
                    mutated = guard.buffer.backspace();
                    if mutated && was_revealed {
                        should_scrub = true;
                    }
                }
            }
            if should_scrub {
                scrub_gdi_text_scratch(hwnd);
                scrub_ui_stack_scratch();
            }
        }
        VK_DELETE => {
            if ctrl_shortcut && shift_down {
                // Guard (`KB-08-05`): never swallow `Ctrl+Shift+Delete` as `delete_forward()`;
                // forward synchronously to parent window so Main/Companion «Очистить» fires even
                // when `SecurePasswordField` holds focus outside `dispatch_app_message`.
                // SAFETY: No `RefCell` borrow is held on `ctrl`; parent HWND is live on UI thread.
                unsafe {
                    let parent = GetParent(hwnd);
                    if !parent.is_null() {
                        let _ = SendMessageW(parent, WM_KEYDOWN, usize::from(VK_DELETE), 0);
                    }
                }
                return true;
            }
            let (did_mutate, was_revealed) = {
                let mut guard = ctrl.borrow_mut();
                let rev = guard.display.revealed;
                let m = guard.buffer.delete_forward();
                (m, rev)
            };
            mutated = did_mutate;
            if did_mutate && was_revealed {
                scrub_gdi_text_scratch(hwnd);
                scrub_ui_stack_scratch();
            }
        }
        VK_LEFT => ctrl.borrow_mut().buffer.move_left(),
        VK_RIGHT => ctrl.borrow_mut().buffer.move_right(),
        VK_HOME => ctrl.borrow_mut().buffer.move_home(),
        VK_END => ctrl.borrow_mut().buffer.move_end(),
        0x41 if ctrl_shortcut => ctrl.borrow_mut().buffer.select_all(),
        0x56 if ctrl_shortcut => {
            let outcome = read_clipboard_into_control(ctrl, hwnd);
            mutated = outcome.changed;
            truncated = outcome.truncated;
        }
        _ => return false,
    }

    sync_scroll_and_caret(ctrl, hwnd);
    invalidate_hwnd(hwnd);
    if mutated {
        post_parent_msg(hwnd, WM_APP_PASSWORD_CHANGED, 0);
    }
    if truncated {
        post_parent_msg(hwnd, WM_APP_PASSWORD_TRUNCATED, 0);
    }
    true
}

/// # Safety
/// Standard Win32 `WNDPROC` invoked by the OS with a valid `hwnd` and message parameters.
unsafe extern "system" fn secure_field_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = lparam as *const CREATESTRUCTW;
        // SAFETY: `WM_NCCREATE` supplies a valid `CREATESTRUCTW` whose `lpCreateParams` points to `CreateFieldInit`.
        unsafe {
            if let Some(cs_ref) = cs.as_ref() {
                let init = cs_ref.lpCreateParams.cast::<CreateFieldInit>();
                if let Some(init_ref) = init.as_mut() {
                    if let Some(rc) = init_ref.control.take() {
                        rc.borrow_mut().hwnd = hwnd;
                        let raw = Rc::into_raw(rc);
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
                    }
                }
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
    }

    // Security invariant: block external text scraping, UIA/MSAA (`WM_GETOBJECT`), clipboard
    // extraction, and IME composition capture on password fields (`EXT-FINAL-09`, `EXT-P2-06`,
    // `CRT-19`, `CRT11-L01`).
    if is_blocked_ime_or_uia_msg(msg)
        || matches!(
            msg,
            WM_GETTEXT | WM_GETTEXTLENGTH | WM_SETTEXT | WM_COPY | WM_CUT
        )
    {
        return 0;
    }

    if msg == WM_ERASEBKGND {
        return 1;
    }

    if msg == WM_NCDESTROY {
        // SAFETY: Reclaims the `Rc::into_raw` pointer stored at `WM_NCCREATE` and clears `GWLP_USERDATA`.
        unsafe {
            let raw = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
            if raw != 0 {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let rc = Rc::from_raw(raw as *const RefCell<SecureFieldControl>);
                rc.borrow_mut().buffer.clear();
                drop(rc);
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
    }

    let Some(ctrl) = clone_control(hwnd) else {
        // SAFETY: Standard fallback `DefWindowProcW` when no `GWLP_USERDATA` state is attached.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };
    dispatch_field_message(&ctrl, hwnd, msg, wparam, lparam)
}

fn handle_field_destroy(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND) {
    let was_focused = {
        let mut guard = ctrl.borrow_mut();
        guard.buffer.clear();
        let f = guard.display.focused;
        guard.display.focused = false;
        f
    };
    scrub_gdi_text_scratch(hwnd);
    scrub_ui_stack_scratch();
    if was_focused {
        // SAFETY: Destroy caret cleanly while no borrow is held.
        unsafe {
            let _ = HideCaret(hwnd);
            let _ = DestroyCaret();
        }
    }
}

fn handle_field_enable(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND, enabled: bool) {
    let was_focused = {
        let mut guard = ctrl.borrow_mut();
        guard.display.enabled = enabled;
        if enabled {
            false
        } else {
            let f = guard.display.focused;
            guard.display.focused = false;
            guard.buffer.select_all = false;
            f
        }
    };
    if !enabled && was_focused {
        // SAFETY: Caret destroyed cleanly with no borrow held.
        unsafe {
            let _ = HideCaret(hwnd);
            let _ = DestroyCaret();
        }
    }
    invalidate_hwnd(hwnd);
}

fn handle_field_mouse(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND, select_all: bool) {
    if !ctrl.borrow().display.enabled {
        return;
    }
    // SAFETY: Borrow dropped strictly before `SetFocus` (triggers `WM_SETFOCUS`).
    unsafe {
        let _ = SetFocus(hwnd);
    }
    if select_all {
        ctrl.borrow_mut().buffer.select_all();
    } else {
        ctrl.borrow_mut().buffer.move_end();
    }
    sync_scroll_and_caret(ctrl, hwnd);
    invalidate_hwnd(hwnd);
}

fn handle_field_set_focus(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND) {
    detach_ime_context(hwnd);
    let dpi_if_enabled = {
        let mut guard = ctrl.borrow_mut();
        if !guard.display.enabled {
            return;
        }
        guard.display.focused = true;
        guard.display.dpi
    };
    let caret_h = scale_px(18, dpi_if_enabled).max(12);
    // SAFETY: No borrow held during Win32 caret creation.
    unsafe {
        let _ = CreateCaret(hwnd, ptr::null_mut(), 2, caret_h);
        let _ = ShowCaret(hwnd);
    }
    sync_scroll_and_caret(ctrl, hwnd);
    invalidate_hwnd(hwnd);
}

fn handle_field_kill_focus(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND) {
    {
        let mut guard = ctrl.borrow_mut();
        guard.display.focused = false;
        guard.buffer.select_all = false;
    }
    // SAFETY: No borrow held during Win32 caret destruction.
    unsafe {
        let _ = HideCaret(hwnd);
        let _ = DestroyCaret();
    }
    invalidate_hwnd(hwnd);
}

fn handle_field_char(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND, wparam: WPARAM) {
    if !ctrl.borrow().display.enabled {
        return;
    }
    let unit = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
    let (changed, should_scrub) = {
        let mut guard = ctrl.borrow_mut();
        let was_revealed = guard.display.revealed;
        let had_select_all = guard.buffer.select_all;
        let prev_len = guard.buffer.byte_len();
        let changed = guard.buffer.push_utf16_unit(unit);
        let new_len = guard.buffer.byte_len();
        let scrub =
            was_revealed && changed && (had_select_all || new_len < prev_len || new_len == 0);
        (changed, scrub)
    };
    if should_scrub {
        scrub_gdi_text_scratch(hwnd);
        scrub_ui_stack_scratch();
    }
    if changed {
        sync_scroll_and_caret(ctrl, hwnd);
        invalidate_hwnd(hwnd);
        post_parent_msg(hwnd, WM_APP_PASSWORD_CHANGED, 0);
    }
}

fn handle_field_paste(ctrl: &Rc<RefCell<SecureFieldControl>>, hwnd: HWND) {
    if !ctrl.borrow().display.enabled {
        return;
    }
    let outcome = read_clipboard_into_control(ctrl, hwnd);
    if outcome.changed {
        sync_scroll_and_caret(ctrl, hwnd);
        invalidate_hwnd(hwnd);
        post_parent_msg(hwnd, WM_APP_PASSWORD_CHANGED, 0);
    }
    if outcome.truncated {
        post_parent_msg(hwnd, WM_APP_PASSWORD_TRUNCATED, 0);
    }
}

fn dispatch_field_message(
    ctrl: &Rc<RefCell<SecureFieldControl>>,
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_DESTROY => {
            handle_field_destroy(ctrl, hwnd);
            0
        }
        WM_ENABLE => {
            handle_field_enable(ctrl, hwnd, wparam != 0);
            0
        }
        WM_SETFONT => {
            ctrl.borrow_mut().font = wparam as HFONT;
            sync_scroll_and_caret(ctrl, hwnd);
            invalidate_hwnd(hwnd);
            0
        }
        WM_SIZE => {
            sync_scroll_and_caret(ctrl, hwnd);
            invalidate_hwnd(hwnd);
            0
        }
        WM_LBUTTONDOWN => {
            touch_shared_ui_activity();
            handle_field_mouse(ctrl, hwnd, false);
            0
        }
        WM_LBUTTONDBLCLK => {
            touch_shared_ui_activity();
            handle_field_mouse(ctrl, hwnd, true);
            0
        }
        WM_SETFOCUS => {
            handle_field_set_focus(ctrl, hwnd);
            0
        }
        WM_KILLFOCUS => {
            handle_field_kill_focus(ctrl, hwnd);
            0
        }
        WM_KEYDOWN => {
            touch_shared_ui_activity();
            let vk = u16::try_from(wparam & 0xFFFF).unwrap_or(0);
            if handle_keydown(ctrl, hwnd, vk) {
                0
            } else {
                // SAFETY: No borrow held before `DefWindowProcW`.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
        WM_CHAR => {
            touch_shared_ui_activity();
            handle_field_char(ctrl, hwnd, wparam);
            0
        }
        WM_PASTE => {
            touch_shared_ui_activity();
            handle_field_paste(ctrl, hwnd);
            0
        }
        WM_INPUTLANGCHANGE => {
            // SAFETY: No borrow held before `DefWindowProcW`; re-detach IME strictly afterward so
            // default Windows input-language handling cannot re-attach an IME context (`EXT-P2-06`).
            let res = unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            detach_ime_context(hwnd);
            res
        }
        WM_PAINT => {
            paint_control(ctrl, hwnd);
            0
        }
        WM_PRINT | WM_PRINTCLIENT => {
            // CRT-19 / CRT6-M2 / CRT7-L08: Paint a zero-bullet neutral empty field placeholder on
            // external `WM_PRINT` / `WM_PRINTCLIENT` so same-user `EnumChildWindows` +
            // `SendMessageW(WM_PRINTCLIENT)` scrapers learn ZERO plaintext AND ZERO `char_count`
            // password length oracle!
            paint_control_to_hdc(ctrl, hwnd, wparam as HDC, FieldPaintMode::RedactedEmpty);
            0
        }
        // SAFETY: No borrow held before `DefWindowProcW`.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_password_buffer_handles_utf8_cyrillic_emoji_editing_and_zeroization() {
        let mut buf = SecurePasswordBuffer::new();
        assert!(buf.is_empty());
        assert!(buf.is_locked());

        for u in "Пароль🔐123".encode_utf16() {
            let _ = buf.push_utf16_unit(u);
        }
        assert_eq!(buf.as_bytes(), "Пароль🔐123".as_bytes());
        assert_eq!(buf.char_count(), 10);

        assert!(buf.backspace());
        assert_eq!(buf.as_bytes(), "Пароль🔐12".as_bytes());

        buf.move_left();
        buf.move_left();
        assert!(buf.backspace());
        assert_eq!(buf.as_bytes(), "Пароль12".as_bytes());

        let locked = buf.to_locked_bytes();
        assert_eq!(locked.as_bytes(), "Пароль12".as_bytes());
        assert!(locked.is_locked());

        let mut other = SecurePasswordBuffer::new();
        let outcome =
            other.insert_utf16_slice(&"Пароль12\r\nignored".encode_utf16().collect::<Vec<u16>>());
        assert!(outcome.changed);
        assert!(!outcome.truncated);
        assert!(buf.ct_eq(&other));

        // Feed an orphan high surrogate and verify clear() volatile-zeroes it.
        assert!(!buf.push_utf16_unit(0xD83D));
        assert_eq!(buf.pending_high_surrogate[0], 0xD83D);

        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.pending_high_surrogate[0], 0);
        assert_eq!(buf.storage.as_slice(), &[0u8; MAX_PASSWORD_BYTES]);
    }

    #[test]
    fn paste_reports_truncation_past_4096_bytes_and_scroll_tracks_caret() {
        let mut buf = SecurePasswordBuffer::new();
        let oversized: Vec<u16> = vec![u16::from(b'A'); MAX_PASSWORD_BYTES + 25];
        let outcome = buf.insert_utf16_slice(&oversized);
        assert!(outcome.changed);
        assert!(outcome.truncated);
        assert_eq!(buf.byte_len(), MAX_PASSWORD_BYTES);

        // Horizontal scroll tracks caret forward/backward cleanly.
        assert_eq!(compute_scroll_x(0, 50, 120, 200), 0);
        let scrolled_end = compute_scroll_x(0, 500, 500, 200);
        assert!(scrolled_end >= 300);
        let scrolled_home = compute_scroll_x(scrolled_end, 0, 500, 200);
        assert_eq!(scrolled_home, 0);
    }

    #[test]
    fn blk10_ext03_scrub_global_memory_zeroes_moveable_hglobal_payload() {
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::Memory::{GlobalAlloc, GMEM_MOVEABLE};
        const CANARY: &[u8] = b"BLK10_EXT03_HGLOBAL_SCRUB_CANARY_8842";
        // SAFETY: Allocates a moveable global block, writes canary, scrubs it, verifies zeroes, and frees it.
        unsafe {
            let hmem = GlobalAlloc(GMEM_MOVEABLE, CANARY.len());
            assert!(!hmem.is_null());
            let ptr = GlobalLock(hmem).cast::<u8>();
            assert!(!ptr.is_null());
            core::ptr::copy_nonoverlapping(CANARY.as_ptr(), ptr, CANARY.len());
            let _ = GlobalUnlock(hmem);

            scrub_global_memory(hmem, CANARY.len());

            let verify_ptr = GlobalLock(hmem).cast::<u8>();
            assert!(!verify_ptr.is_null());
            let after = core::slice::from_raw_parts(verify_ptr, CANARY.len());
            assert!(
                after.iter().all(|&b| b == 0),
                "scrub_global_memory must volatile-zero every byte of HGLOBAL"
            );
            let _ = GlobalUnlock(hmem);
            let _ = GlobalFree(hmem);
        }
    }

    #[test]
    fn ext_final_09_secure_field_detaches_ime_blocks_ime_messages_and_scrubs_on_hide() {
        use crate::state::ThemeMode;
        use crate::theme::ThemeResources;
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyWindow, WS_OVERLAPPEDWINDOW};

        // SAFETY: Standard module handle for current test process.
        let hinst = unsafe { GetModuleHandleW(ptr::null()) };
        SecurePasswordField::register_class(hinst);
        let cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let title: Vec<u16> = "ext_final_09_host\0".encode_utf16().collect();
        // SAFETY: Hidden parent window created/destroyed cleanly within test scope.
        let parent = unsafe {
            CreateWindowExW(
                0,
                cls.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                320,
                120,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                ptr::null(),
            )
        };
        assert!(!parent.is_null());

        let theme = ThemeResources::new(ThemeMode::Dark, 96);
        let field = SecurePasswordField::create(
            parent,
            hinst,
            9001,
            "Пароль",
            theme.palette,
            theme.font_body,
            96,
        )
        .expect("create SecurePasswordField");

        // 1. IME context must be disassociated (`ImmGetContext(hwnd) == 0`).
        type ImmGetContextFn = unsafe extern "system" fn(HWND) -> isize;
        type ImmReleaseContextFn = unsafe extern "system" fn(HWND, isize) -> i32;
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
        // SAFETY: Resolves `ImmGetContext` / `ImmReleaseContext` from System32 `imm32.dll`.
        unsafe {
            let hmod = LoadLibraryExW(
                IMM32_DLL.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            assert!(!hmod.is_null());
            let get_ctx_raw =
                GetProcAddress(hmod, c"ImmGetContext".as_ptr().cast()).expect("ImmGetContext");
            let get_ctx: ImmGetContextFn = core::mem::transmute(get_ctx_raw as *const c_void);
            let himc = get_ctx(field.hwnd());
            if himc != 0 {
                if let Some(rel_raw) = GetProcAddress(hmod, c"ImmReleaseContext".as_ptr().cast()) {
                    let rel_ctx: ImmReleaseContextFn =
                        core::mem::transmute(rel_raw as *const c_void);
                    let _ = rel_ctx(field.hwnd(), himc);
                }
            }
            assert_eq!(
                himc, 0,
                "EXT-FINAL-09: SecurePasswordField must detach IME context (ImmGetContext == 0)"
            );
        }

        // 2. All 12 Win32 WM_IME_* messages must be blocked and return 0 without mutating buffer,
        //    and queued/sent WM_IME_KEYDOWN + pumped messages must insert 0 chars (`CRT12-S2-01`).
        for msg in ALL_BLOCKED_WM_IME_MSGS {
            // SAFETY: Synchronous IME message test on live child HWND.
            let res = unsafe { SendMessageW(field.hwnd(), msg, usize::from(b'Z'), 0) };
            assert_eq!(
                res, 0,
                "CRT12-S2-01: SecurePasswordField must return 0 for IME message 0x{msg:04X}"
            );
        }
        // SAFETY: Sends & posts `WM_IME_KEYDOWN(VK_A)` (scan code 0x1E) and pumps queued messages.
        unsafe {
            assert_eq!(
                SendMessageW(field.hwnd(), WM_IME_KEYDOWN, 0x41, 0x001E_0001),
                0
            );
            let _ = PostMessageW(field.hwnd(), WM_IME_KEYDOWN, 0x41, 0x001E_0001);
        }
        pump_queued_window_messages(field.hwnd());
        assert_eq!(
            field.byte_len(),
            0,
            "CRT12-S2-01: WM_IME_KEYDOWN + queued pump must insert 0 characters into SecurePasswordField"
        );

        // Verify standard Latin & Cyrillic WM_CHAR still works cleanly on SecurePasswordField.
        field.send_char('A');
        field.send_char('Я');
        assert_eq!(
            field.export_locked_bytes().as_bytes(),
            "AЯ".as_bytes(),
            "CRT12-S2-01: normal Latin & Cyrillic WM_CHAR must still work on SecurePasswordField"
        );
        field.clear();
        assert_eq!(field.byte_len(), 0);

        // 2b. `WM_INPUTLANGCHANGE` (`0x0051`) must re-detach IME so `ImmGetContext(hwnd) == 0` (`EXT-P2-06`).
        // SAFETY: Dispatches `WM_INPUTLANGCHANGE` to live child HWND and checks `ImmGetContext`.
        unsafe {
            let _ = SendMessageW(field.hwnd(), WM_INPUTLANGCHANGE, 0, 0x0419_0419);
            let hmod = LoadLibraryExW(
                IMM32_DLL.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            assert!(!hmod.is_null());
            let get_ctx_raw =
                GetProcAddress(hmod, c"ImmGetContext".as_ptr().cast()).expect("ImmGetContext");
            let get_ctx: ImmGetContextFn = core::mem::transmute(get_ctx_raw as *const c_void);
            let himc = get_ctx(field.hwnd());
            assert_eq!(
                himc, 0,
                "EXT-P2-06: WM_INPUTLANGCHANGE must keep IME context detached (ImmGetContext == 0)"
            );
        }

        // 3. Paint revealed password via ExtTextOutW + ETO_IGNORELANGUAGE, then verify `EXT-P2-05`
        //    GDI scratch scrub on revealed VK_BACK, VK_DELETE, select_all+WM_CHAR, and select_all+WM_PASTE.
        use crate::viewer_security::{copy_protected_utf8, test_gdi_scrub_call_count};
        use std::time::Duration;
        for ch in "ExtFinal09Secret!".chars() {
            field.send_char(ch);
        }
        field.set_revealed(true);
        assert!(field.is_revealed());
        // SAFETY: Paints revealed field into a scrubbed memory DC via `WM_PRINTCLIENT` (`0x0318`).
        unsafe {
            let screen = GetDC(ptr::null_mut());
            assert!(!screen.is_null());
            let mut dib = ScrubbedDib::new(screen, 240, 36).expect("dib");
            let _ = ReleaseDC(ptr::null_mut(), screen);
            let _ = SendMessageW(field.hwnd(), 0x0318, dib.hdc() as usize, 0);
        }

        // 3a. Single-char VK_BACK while revealed -> scrubs GDI scratch.
        let before_back = test_gdi_scrub_call_count();
        // SAFETY: Sends `WM_KEYDOWN(VK_BACK)` to live child field.
        unsafe {
            let _ = SendMessageW(field.hwnd(), WM_KEYDOWN, usize::from(VK_BACK), 0);
        }
        assert!(
            test_gdi_scrub_call_count() > before_back,
            "EXT-P2-05: revealed VK_BACK must scrub GDI text scratch"
        );

        // 3b. Single-char VK_DELETE while revealed -> scrubs GDI scratch.
        let ctrl_rc = clone_control(field.hwnd()).expect("clone_control");
        ctrl_rc.borrow_mut().buffer.move_home();
        let before_del = test_gdi_scrub_call_count();
        // SAFETY: Sends `WM_KEYDOWN(VK_DELETE)` to live child field.
        unsafe {
            let _ = SendMessageW(field.hwnd(), WM_KEYDOWN, usize::from(VK_DELETE), 0);
        }
        assert!(
            test_gdi_scrub_call_count() > before_del,
            "EXT-P2-05: revealed VK_DELETE must scrub GDI text scratch"
        );

        // 3c. Select-all + WM_CHAR replacement while revealed -> scrubs GDI scratch.
        ctrl_rc.borrow_mut().buffer.select_all();
        let before_char = test_gdi_scrub_call_count();
        field.send_char('X');
        assert!(
            test_gdi_scrub_call_count() > before_char,
            "EXT-P2-05: revealed select-all + WM_CHAR must scrub GDI text scratch"
        );
        assert_eq!(field.byte_len(), 1);

        // 3d. Select-all + WM_PASTE replacement while revealed -> scrubs GDI scratch.
        for ch in "LongRevealedSecret".chars() {
            field.send_char(ch);
        }
        ctrl_rc.borrow_mut().buffer.select_all();
        let mut clip_receipt = Some(
            copy_protected_utf8(parent, "ab", Duration::from_secs(5))
                .expect("copy protected clipboard"),
        );
        let before_paste = test_gdi_scrub_call_count();
        // SAFETY: Sends `WM_PASTE` to live child field.
        unsafe {
            let _ = SendMessageW(field.hwnd(), WM_PASTE, 0, 0);
        }
        assert!(
            test_gdi_scrub_call_count() > before_paste,
            "EXT-P2-05: revealed select-all + WM_PASTE must scrub GDI text scratch"
        );
        assert_eq!(field.byte_len(), 2);
        let _ =
            crate::viewer_security::clear_protected_clipboard_if_owned(parent, &mut clip_receipt);

        field.set_revealed(false);
        assert!(!field.is_revealed());
        field.clear();
        assert_eq!(field.byte_len(), 0);

        // SAFETY: Destroys test host and child field cleanly.
        unsafe {
            let _ = DestroyWindow(parent);
        }
    }

    #[test]
    fn crt19_blocks_wm_getobject_masks_wm_printclient_and_scrubs_gdi_after_revealed_paint() {
        use crate::state::ThemeMode;
        use crate::theme::ThemeResources;
        use crate::viewer_security::test_gdi_scrub_call_count;
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyWindow, WS_OVERLAPPEDWINDOW};

        // SAFETY: Standard module handle for current test process.
        let hinst = unsafe { GetModuleHandleW(ptr::null()) };
        SecurePasswordField::register_class(hinst);
        let cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let title: Vec<u16> = "crt19_host\0".encode_utf16().collect();
        // SAFETY: Hidden parent window created/destroyed cleanly within test scope.
        let parent = unsafe {
            CreateWindowExW(
                0,
                cls.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                320,
                120,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                ptr::null(),
            )
        };
        assert!(!parent.is_null());

        let theme = ThemeResources::new(ThemeMode::Light, 96);
        let field = SecurePasswordField::create(
            parent,
            hinst,
            9019,
            "Пароль",
            theme.palette,
            theme.font_body,
            96,
        )
        .expect("create SecurePasswordField");

        // 1. WM_GETOBJECT (UIA/MSAA) must be blocked (returns 0).
        // SAFETY: Synchronous message to live child HWND.
        let uia_res = unsafe { SendMessageW(field.hwnd(), WM_GETOBJECT, 0, -25) };
        assert_eq!(uia_res, 0, "CRT-19: WM_GETOBJECT must return 0");

        // 1. Capture baseline empty field via WM_PRINTCLIENT BEFORE typing anything.
        let ctrl_rc = clone_control(field.hwnd()).expect("clone_control");
        // SAFETY: Allocates memory DIBs over screen DC to compare WM_PRINTCLIENT & in-process render.
        let (
            empty_printclient,
            masked_printclient,
            revealed_printclient,
            inproc_masked_pixels,
            revealed_direct_pixels,
            scrub_delta,
        ) = unsafe {
            let screen = GetDC(ptr::null_mut());
            assert!(!screen.is_null());
            let mut dib_empty_pc = ScrubbedDib::new(screen, 200, 32).expect("dib_empty_pc");
            let mut dib_masked_pc = ScrubbedDib::new(screen, 200, 32).expect("dib_masked_pc");
            let mut dib_rev_pc = ScrubbedDib::new(screen, 200, 32).expect("dib_rev_pc");
            let mut dib_inproc = ScrubbedDib::new(screen, 200, 32).expect("dib_inproc");
            let mut dib_rev = ScrubbedDib::new(screen, 200, 32).expect("dib_rev");
            let _ = ReleaseDC(ptr::null_mut(), screen);

            let _ = SendMessageW(field.hwnd(), WM_PRINTCLIENT, dib_empty_pc.hdc() as usize, 0);

            for ch in "W".repeat(8).chars() {
                field.send_char(ch);
            }

            field.set_revealed(false);
            let _ = SendMessageW(
                field.hwnd(),
                WM_PRINTCLIENT,
                dib_masked_pc.hdc() as usize,
                0,
            );

            field.set_revealed(true);
            let _ = SendMessageW(field.hwnd(), WM_PRINTCLIENT, dib_rev_pc.hdc() as usize, 0);

            // In-process visual capture renders masked bullets (never plaintext, distinct from empty).
            field.render_client_to_hdc(dib_inproc.hdc());

            let before_scrub = test_gdi_scrub_call_count();
            paint_control_to_hdc(
                &ctrl_rc,
                field.hwnd(),
                dib_rev.hdc(),
                FieldPaintMode::Normal,
            );
            let after_scrub = test_gdi_scrub_call_count();

            (
                dib_empty_pc.pixels().to_vec(),
                dib_masked_pc.pixels().to_vec(),
                dib_rev_pc.pixels().to_vec(),
                dib_inproc.pixels().to_vec(),
                dib_rev.pixels().to_vec(),
                after_scrub.saturating_sub(before_scrub),
            )
        };
        assert_eq!(
            empty_printclient, masked_printclient,
            "CRT7-L08: WM_PRINTCLIENT must render zero-bullet neutral empty field (0 char_count oracle)"
        );
        assert_eq!(
            empty_printclient, revealed_printclient,
            "CRT7-L08: WM_PRINTCLIENT must stay zero-bullet neutral empty field even when revealed"
        );
        assert_ne!(
            empty_printclient, inproc_masked_pixels,
            "CRT7-L08: explicit in-process render_client_to_hdc must still draw masked bullets"
        );
        assert_ne!(
            inproc_masked_pixels, revealed_direct_pixels,
            "CRT7-L08: render_client_to_hdc must stay masked even when field is revealed"
        );
        assert!(
            scrub_delta >= 1,
            "CRT-19: direct revealed paint must scrub GDI scratch immediately afterward"
        );

        field.clear();
        // SAFETY: Destroys test host cleanly.
        unsafe {
            let _ = DestroyWindow(parent);
        }
    }
}
