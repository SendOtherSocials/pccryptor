use std::ffi::c_void;
use std::ptr;

use pccryptor_core::LockedBytes;
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, CreateFontW, CreateSolidBrush, DeleteDC,
    DeleteObject, ExtTextOutW, FillRect, GdiFlush, GetTextExtentPoint32W, GetTextMetricsW,
    SelectObject, SetBkMode, SetTextColor, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CLEARTYPE_QUALITY,
    CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DIB_RGB_COLORS, FF_MODERN, FIXED_PITCH, FW_NORMAL, HDC,
    HFONT, OUT_DEFAULT_PRECIS, RGBQUAD, SRCCOPY, TEXTMETRICW, TRANSPARENT,
};
use zeroize::{Zeroize, Zeroizing};

use crate::theme::{scale_px, Palette};

/// Minimum monospace zoom percentage.
pub const MIN_ZOOM_PCT: u32 = 70;
/// Default monospace zoom percentage.
pub const DEFAULT_ZOOM_PCT: u32 = 100;
/// Maximum monospace zoom percentage.
pub const MAX_ZOOM_PCT: u32 = 220;
const ZOOM_STEP_PCT: u32 = 10;
const MAX_UNDO_ENTRIES: usize = 64;
/// Maximum cumulative RAM held across the `VirtualLock`-backed undo/redo delta stacks (`CRT-09`).
const MAX_UNDO_RAM_BYTES: usize = 8 * 1024 * 1024;
const MIN_LOCKED_TEXT_CAP: usize = 4096;

/// Detected text file encoding for round-trip Safe TXT editing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextEncoding {
    #[default]
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Windows1251,
}

impl TextEncoding {
    /// Concise status bar label for the detected encoding.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Utf8 => "UTF-8",
            Self::Utf8Bom => "UTF-8 BOM",
            Self::Utf16Le => "UTF-16 LE",
            Self::Utf16Be => "UTF-16 BE",
            Self::Windows1251 => "Windows-1251",
        }
    }
}

/// Detected dominant line-ending convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LineEnding {
    #[default]
    Lf,
    CrLf,
}

impl LineEnding {
    /// Concise status bar label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Lf => "LF",
            Self::CrLf => "CRLF",
        }
    }
}

/// Complete Windows-1251 (`CP1251`) high-byte (`0x80..=0xFF`) mapping table.
const CP1251_HIGH: [char; 128] = [
    '\u{0402}', '\u{0403}', '\u{201A}', '\u{0453}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{20AC}', '\u{2030}', '\u{0409}', '\u{2039}', '\u{040A}', '\u{040C}', '\u{040B}', '\u{040F}',
    '\u{0452}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{FFFD}', '\u{2122}', '\u{0459}', '\u{203A}', '\u{045A}', '\u{045C}', '\u{045B}', '\u{045F}',
    '\u{00A0}', '\u{040E}', '\u{045E}', '\u{0408}', '\u{00A4}', '\u{0490}', '\u{00A6}', '\u{00A7}',
    '\u{0401}', '\u{00A9}', '\u{0404}', '\u{00AB}', '\u{00AC}', '\u{00AD}', '\u{00AE}', '\u{0407}',
    '\u{00B0}', '\u{00B1}', '\u{0406}', '\u{0456}', '\u{0491}', '\u{00B5}', '\u{00B6}', '\u{00B7}',
    '\u{0451}', '\u{2116}', '\u{0454}', '\u{00BB}', '\u{0458}', '\u{0405}', '\u{0455}', '\u{0457}',
    '\u{0410}', '\u{0411}', '\u{0412}', '\u{0413}', '\u{0414}', '\u{0415}', '\u{0416}', '\u{0417}',
    '\u{0418}', '\u{0419}', '\u{041A}', '\u{041B}', '\u{041C}', '\u{041D}', '\u{041E}', '\u{041F}',
    '\u{0420}', '\u{0421}', '\u{0422}', '\u{0423}', '\u{0424}', '\u{0425}', '\u{0426}', '\u{0427}',
    '\u{0428}', '\u{0429}', '\u{042A}', '\u{042B}', '\u{042C}', '\u{042D}', '\u{042E}', '\u{042F}',
    '\u{0430}', '\u{0431}', '\u{0432}', '\u{0433}', '\u{0434}', '\u{0435}', '\u{0436}', '\u{0437}',
    '\u{0438}', '\u{0439}', '\u{043A}', '\u{043B}', '\u{043C}', '\u{043D}', '\u{043E}', '\u{043F}',
    '\u{0440}', '\u{0441}', '\u{0442}', '\u{0443}', '\u{0444}', '\u{0445}', '\u{0446}', '\u{0447}',
    '\u{0448}', '\u{0449}', '\u{044A}', '\u{044B}', '\u{044C}', '\u{044D}', '\u{044E}', '\u{044F}',
];

/// Decodes raw decrypted bytes into normalized (`\n`) UTF-8 inside `Zeroizing<String>`,
/// auto-detecting `UTF-8`, `UTF-8 BOM`, `UTF-16 LE`, `UTF-16 BE`, and `Windows-1251`.
#[must_use]
pub fn decode_text_bytes(raw: &[u8]) -> (Zeroizing<String>, TextEncoding, LineEnding) {
    let (decoded, encoding) = decode_raw_encoding(raw);

    let line_ending = if decoded.contains("\r\n") {
        LineEnding::CrLf
    } else {
        LineEnding::Lf
    };

    if decoded.contains('\r') {
        let mut norm = Zeroizing::new(String::with_capacity(decoded.len()));
        let mut chars = decoded.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                norm.push('\n');
            } else {
                norm.push(ch);
            }
        }
        (norm, encoding, line_ending)
    } else {
        (decoded, encoding, line_ending)
    }
}

fn decode_raw_encoding(raw: &[u8]) -> (Zeroizing<String>, TextEncoding) {
    if let Some(rest) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return core::str::from_utf8(rest).map_or_else(
            |_| (decode_cp1251(raw), TextEncoding::Windows1251),
            |s| (Zeroizing::new(s.to_owned()), TextEncoding::Utf8Bom),
        );
    }
    if let Some(rest) = raw.strip_prefix(&[0xFF, 0xFE]) {
        return (decode_utf16(rest, true), TextEncoding::Utf16Le);
    }
    if let Some(rest) = raw.strip_prefix(&[0xFE, 0xFF]) {
        return (decode_utf16(rest, false), TextEncoding::Utf16Be);
    }
    core::str::from_utf8(raw).map_or_else(
        |_| (decode_cp1251(raw), TextEncoding::Windows1251),
        |s| (Zeroizing::new(s.to_owned()), TextEncoding::Utf8),
    )
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Zeroizing<String> {
    let mut units = Zeroizing::new(Vec::<u16>::with_capacity(bytes.len() / 2));
    for &[b0, b1] in bytes.as_chunks::<2>().0 {
        let u = if little_endian {
            u16::from_le_bytes([b0, b1])
        } else {
            u16::from_be_bytes([b0, b1])
        };
        units.push(u);
    }
    let exact_utf8_len: usize = char::decode_utf16(units.iter().copied())
        .map(|decoded| decoded.unwrap_or('\u{FFFD}').len_utf8())
        .sum();
    let mut out = Zeroizing::new(String::with_capacity(exact_utf8_len));
    for decoded in char::decode_utf16(units.iter().copied()) {
        out.push(decoded.unwrap_or('\u{FFFD}'));
    }
    out
}

fn decode_cp1251(bytes: &[u8]) -> Zeroizing<String> {
    let exact_utf8_len: usize = bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                1
            } else {
                CP1251_HIGH
                    .get(usize::from(b - 0x80))
                    .copied()
                    .unwrap_or('\u{FFFD}')
                    .len_utf8()
            }
        })
        .sum();
    let mut out = Zeroizing::new(String::with_capacity(exact_utf8_len));
    for &b in bytes {
        if b < 0x80 {
            out.push(char::from(b));
        } else {
            let idx = usize::from(b - 0x80);
            out.push(CP1251_HIGH.get(idx).copied().unwrap_or('\u{FFFD}'));
        }
    }
    out
}

fn encode_cp1251_char(ch: char) -> Option<u8> {
    let code = u32::from(ch);
    if code < 0x80 {
        return u8::try_from(code).ok();
    }
    for (idx, &mapped) in CP1251_HIGH.iter().enumerate() {
        if mapped == ch && ch != '\u{FFFD}' {
            let offset = u8::try_from(idx).ok()?;
            return 0x80u8.checked_add(offset);
        }
    }
    None
}

/// Encodes normalized (`\n`) UTF-8 text back into `LockedBytes` for direct RAM-to-`TFS2` saving.
///
/// If the original encoding was `Windows-1251` and the user inserted characters outside CP1251
/// (e.g. emoji or non-Cyrillic Unicode), automatically upgrades to lossless `UTF-8` rather than
/// corrupting user data.
#[must_use]
pub fn encode_text_to_locked_bytes(
    text: &str,
    encoding: TextEncoding,
    line_ending: LineEnding,
) -> (LockedBytes, TextEncoding) {
    let exact_norm_len = match line_ending {
        LineEnding::Lf => text.len(),
        LineEnding::CrLf => text.len().saturating_add(
            text.bytes()
                .fold(0usize, |acc, b| acc + usize::from(b == b'\n')),
        ),
    };
    let mut normalized = Zeroizing::new(String::with_capacity(exact_norm_len));
    match line_ending {
        LineEnding::Lf => normalized.push_str(text),
        LineEnding::CrLf => {
            for ch in text.chars() {
                if ch == '\n' {
                    normalized.push_str("\r\n");
                } else {
                    normalized.push(ch);
                }
            }
        }
    }

    let (actual_encoding, exact_out_len) = match encoding {
        TextEncoding::Utf8 => (TextEncoding::Utf8, normalized.len()),
        TextEncoding::Utf8Bom => (TextEncoding::Utf8Bom, normalized.len().saturating_add(3)),
        TextEncoding::Utf16Le => (
            TextEncoding::Utf16Le,
            normalized
                .encode_utf16()
                .count()
                .saturating_mul(2)
                .saturating_add(2),
        ),
        TextEncoding::Utf16Be => (
            TextEncoding::Utf16Be,
            normalized
                .encode_utf16()
                .count()
                .saturating_mul(2)
                .saturating_add(2),
        ),
        TextEncoding::Windows1251 => {
            if normalized
                .chars()
                .all(|ch| encode_cp1251_char(ch).is_some())
            {
                (TextEncoding::Windows1251, normalized.chars().count())
            } else {
                (TextEncoding::Utf8, normalized.len())
            }
        }
    };

    let mut out = Zeroizing::new(Vec::<u8>::with_capacity(exact_out_len));
    match actual_encoding {
        TextEncoding::Utf8 => {
            out.extend_from_slice(normalized.as_bytes());
        }
        TextEncoding::Utf8Bom => {
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(normalized.as_bytes());
        }
        TextEncoding::Utf16Le => {
            out.extend_from_slice(&[0xFF, 0xFE]);
            for unit in normalized.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
        }
        TextEncoding::Utf16Be => {
            out.extend_from_slice(&[0xFE, 0xFF]);
            for unit in normalized.encode_utf16() {
                out.extend_from_slice(&unit.to_be_bytes());
            }
        }
        TextEncoding::Windows1251 => {
            for ch in normalized.chars() {
                if let Some(b) = encode_cp1251_char(ch) {
                    out.push(b);
                }
            }
        }
    }

    let locked = LockedBytes::from_slice(&out);
    (locked, actual_encoding)
}

/// Mutable UTF-8 text storage backed strictly by page-isolated, `VirtualLock`-ed [`LockedBytes`].
///
/// Old pages are deterministically zeroized before `VirtualUnlock` + `VirtualFree` whenever the
/// buffer grows or is dropped.
struct LockedTextStorage {
    storage: LockedBytes,
    len: usize,
}

impl LockedTextStorage {
    fn new() -> Self {
        Self {
            storage: LockedBytes::new_zeroed(MIN_LOCKED_TEXT_CAP),
            len: 0,
        }
    }

    fn from_str(s: &str) -> Self {
        let cap = s.len().next_power_of_two().max(MIN_LOCKED_TEXT_CAP);
        let mut storage = LockedBytes::new_zeroed(cap);
        if let Some(dst) = storage.as_mut_bytes().get_mut(..s.len()) {
            dst.copy_from_slice(s.as_bytes());
        }
        Self {
            storage,
            len: s.len(),
        }
    }

    fn as_str(&self) -> &str {
        let bytes = self.storage.as_bytes().get(..self.len).unwrap_or(&[]);
        core::str::from_utf8(bytes).unwrap_or("")
    }

    const fn len(&self) -> usize {
        self.len
    }

    const fn is_locked(&self) -> bool {
        self.storage.is_locked()
    }

    fn ensure_capacity(&mut self, required: usize) {
        if required <= self.storage.len() {
            return;
        }
        let new_cap = required
            .saturating_mul(2)
            .max(MIN_LOCKED_TEXT_CAP)
            .max(required);
        let mut next = LockedBytes::new_zeroed(new_cap);
        if let (Some(src), Some(dst)) = (
            self.storage.as_bytes().get(..self.len),
            next.as_mut_bytes().get_mut(..self.len),
        ) {
            dst.copy_from_slice(src);
        }
        self.storage.zeroize_in_place();
        self.storage = next;
    }

    fn replace_range(&mut self, start: usize, end: usize, replacement: &str) {
        let clamped_start = start.min(self.len);
        let clamped_end = end.min(self.len).max(clamped_start);
        let removed_len = clamped_end - clamped_start;
        let rep_bytes = replacement.as_bytes();
        let new_len = self
            .len
            .saturating_sub(removed_len)
            .saturating_add(rep_bytes.len());
        self.ensure_capacity(new_len);

        let tail_len = self.len.saturating_sub(clamped_end);
        let new_tail_start = clamped_start + rep_bytes.len();
        let old_len = self.len;
        let buf = self.storage.as_mut_bytes();
        if tail_len > 0 && clamped_end != new_tail_start {
            buf.copy_within(clamped_end..clamped_end + tail_len, new_tail_start);
        }
        if !rep_bytes.is_empty() {
            if let Some(dst) = buf.get_mut(clamped_start..clamped_start + rep_bytes.len()) {
                dst.copy_from_slice(rep_bytes);
            }
        }
        if new_len < old_len {
            if let Some(stale) = buf.get_mut(new_len..old_len) {
                stale.zeroize();
            }
        }
        self.len = new_len;
    }

    fn wipe(&mut self) {
        self.storage.zeroize_in_place();
        self.len = 0;
    }
}

/// Compact edit delta stored strictly in `VirtualLock`-backed [`LockedBytes`] (`CRT-09`),
/// eliminating unlocked-heap full-document clones on every keystroke.
struct UndoDelta {
    start: usize,
    removed: LockedBytes,
    inserted: LockedBytes,
    before_caret: usize,
    before_anchor: Option<usize>,
    before_rev: u64,
    after_caret: usize,
    after_anchor: Option<usize>,
    after_rev: u64,
}

impl UndoDelta {
    const fn approx_bytes(&self) -> usize {
        self.removed.len().saturating_add(self.inserted.len())
    }

    fn wipe(&mut self) {
        self.removed.zeroize_in_place();
        self.inserted.zeroize_in_place();
    }
}

impl Drop for UndoDelta {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Visual line slice (mapping a wrapped or unwrapped display row back to byte offsets in text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisualLine {
    pub logical_line: usize,
    pub is_continuation: bool,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Clone, Copy)]
struct DocViewOptions {
    show_line_numbers: bool,
    word_wrap: bool,
}

/// Complete zero-copy in-memory document state for the custom GDI Text Viewer & Safe TXT Editor.
///
/// Holds all plaintext in page-isolated `VirtualLock` memory (`LockedTextStorage`), search query
/// and undo/redo history in `Zeroizing<String>`, and never uses Win32 `EDIT`/`RichEdit`.
pub struct SecureTextDocument {
    text: LockedTextStorage,
    encoding: TextEncoding,
    line_ending: LineEnding,
    line_starts: Vec<usize>,
    caret: usize,
    anchor: Option<usize>,
    edit_mode: bool,
    dirty: bool,
    current_rev: u64,
    next_rev: u64,
    saved_rev: Option<u64>,
    view: DocViewOptions,
    zoom_pct: u32,
    scroll_y: usize,
    scroll_x: usize,
    search_query: Zeroizing<String>,
    search_matches: Vec<(usize, usize)>,
    active_match: Option<usize>,
    undo_stack: Vec<UndoDelta>,
    redo_stack: Vec<UndoDelta>,
}

impl Default for SecureTextDocument {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureTextDocument {
    /// Creates an empty locked document ready for loading decrypted bytes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            text: LockedTextStorage::new(),
            encoding: TextEncoding::Utf8,
            line_ending: LineEnding::Lf,
            line_starts: vec![0],
            caret: 0,
            anchor: None,
            edit_mode: false,
            dirty: false,
            current_rev: 0,
            next_rev: 1,
            saved_rev: Some(0),
            view: DocViewOptions {
                show_line_numbers: true,
                word_wrap: false,
            },
            zoom_pct: DEFAULT_ZOOM_PCT,
            scroll_y: 0,
            scroll_x: 0,
            search_query: Zeroizing::new(String::with_capacity(264)),
            search_matches: Vec::new(),
            active_match: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        }
    }

    /// Loads decrypted plaintext bytes into `VirtualLock`-backed storage, auto-detecting encoding
    /// and line endings, and wipes any previous document/undo/search state first.
    pub fn load_decrypted_bytes(&mut self, raw: &[u8]) {
        self.wipe_all();
        let (decoded, encoding, line_ending) = decode_text_bytes(raw);
        self.text = LockedTextStorage::from_str(&decoded);
        drop(decoded);
        self.encoding = encoding;
        self.line_ending = line_ending;
        self.rebuild_line_index();
    }

    /// Immediately scrubs all plaintext, search queries, and undo/redo history in RAM.
    pub fn wipe_all(&mut self) {
        self.text.wipe();
        self.line_starts.clear();
        self.line_starts.push(0);
        self.caret = 0;
        self.anchor = None;
        self.edit_mode = false;
        self.dirty = false;
        self.current_rev = 0;
        self.next_rev = 1;
        self.saved_rev = Some(0);
        self.scroll_y = 0;
        self.scroll_x = 0;
        self.search_query.zeroize();
        self.search_query.clear();
        self.search_matches.clear();
        self.active_match = None;
        for snap in &mut self.undo_stack {
            snap.wipe();
        }
        self.undo_stack.clear();
        for snap in &mut self.redo_stack {
            snap.wipe();
        }
        self.redo_stack.clear();
    }

    /// Returns the current UTF-8 text stored in locked memory.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }

    /// Returns the byte length of the normalized UTF-8 text.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.text.len()
    }

    /// Reports whether the document text backing is locked via Win32 `VirtualLock`.
    #[must_use]
    pub const fn is_virtual_locked(&self) -> bool {
        self.text.is_locked()
    }

    #[must_use]
    pub const fn encoding(&self) -> TextEncoding {
        self.encoding
    }

    #[must_use]
    pub const fn line_ending(&self) -> LineEnding {
        self.line_ending
    }

    #[must_use]
    pub const fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    #[must_use]
    pub const fn is_edit_mode(&self) -> bool {
        self.edit_mode
    }

    pub const fn set_edit_mode(&mut self, enabled: bool) {
        self.edit_mode = enabled;
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub const fn mark_saved(&mut self, actual_encoding: TextEncoding) {
        self.saved_rev = Some(self.current_rev);
        self.dirty = false;
        self.encoding = actual_encoding;
    }

    #[must_use]
    pub const fn show_line_numbers(&self) -> bool {
        self.view.show_line_numbers
    }

    pub const fn toggle_line_numbers(&mut self) {
        self.view.show_line_numbers = !self.view.show_line_numbers;
    }

    #[must_use]
    pub const fn word_wrap(&self) -> bool {
        self.view.word_wrap
    }

    pub const fn toggle_word_wrap(&mut self) {
        self.view.word_wrap = !self.view.word_wrap;
        if self.view.word_wrap {
            self.scroll_x = 0;
        }
    }

    #[must_use]
    pub const fn zoom_pct(&self) -> u32 {
        self.zoom_pct
    }

    pub const fn zoom_in(&mut self) {
        let next = self.zoom_pct.saturating_add(ZOOM_STEP_PCT);
        self.zoom_pct = if next > MAX_ZOOM_PCT {
            MAX_ZOOM_PCT
        } else {
            next
        };
    }

    pub const fn zoom_out(&mut self) {
        let next = self.zoom_pct.saturating_sub(ZOOM_STEP_PCT);
        self.zoom_pct = if next < MIN_ZOOM_PCT {
            MIN_ZOOM_PCT
        } else {
            next
        };
    }

    pub const fn zoom_reset(&mut self) {
        self.zoom_pct = DEFAULT_ZOOM_PCT;
    }

    #[must_use]
    pub const fn scroll_y(&self) -> usize {
        self.scroll_y
    }

    #[must_use]
    pub const fn scroll_x(&self) -> usize {
        self.scroll_x
    }

    pub const fn set_scroll_y(&mut self, row: usize) {
        self.scroll_y = row;
    }

    pub const fn set_scroll_x(&mut self, col: usize) {
        if !self.view.word_wrap {
            self.scroll_x = col;
        }
    }

    pub fn scroll_by_lines(&mut self, delta: isize, max_scroll_y: usize) {
        if delta < 0 {
            self.scroll_y = self.scroll_y.saturating_sub(delta.unsigned_abs());
        } else {
            self.scroll_y = self
                .scroll_y
                .saturating_add(delta.unsigned_abs())
                .min(max_scroll_y);
        }
    }

    pub fn scroll_by_cols(&mut self, delta: isize) {
        if self.view.word_wrap {
            self.scroll_x = 0;
            return;
        }
        if delta < 0 {
            self.scroll_x = self.scroll_x.saturating_sub(delta.unsigned_abs());
        } else {
            self.scroll_x = self.scroll_x.saturating_add(delta.unsigned_abs()).min(4096);
        }
    }

    /// Returns the ordered `(start, end)` byte range of the active selection, if non-empty.
    #[must_use]
    pub fn selection_range(&self) -> Option<(usize, usize)> {
        let a = self.anchor?;
        match a.cmp(&self.caret) {
            core::cmp::Ordering::Equal => None,
            core::cmp::Ordering::Less => Some((a, self.caret)),
            core::cmp::Ordering::Greater => Some((self.caret, a)),
        }
    }

    /// Returns a `Zeroizing<String>` copy of the selected text, if any.
    #[must_use]
    pub fn selected_text(&self) -> Option<Zeroizing<String>> {
        let (start, end) = self.selection_range()?;
        self.as_str()
            .get(start..end)
            .map(|s| Zeroizing::new(s.to_owned()))
    }

    /// Returns a `Zeroizing<String>` copy of the entire logical line containing the caret.
    #[must_use]
    pub fn current_line_text(&self) -> Zeroizing<String> {
        let line_idx = self.line_index_for_offset(self.caret);
        let (start, end) = self.line_byte_bounds(line_idx);
        let slice = self.as_str().get(start..end).unwrap_or("");
        Zeroizing::new(slice.to_owned())
    }

    /// Returns `(1-based line, 1-based column)` for the caret position.
    #[must_use]
    pub fn caret_line_col(&self) -> (usize, usize) {
        let line_idx = self.line_index_for_offset(self.caret);
        let start = self.line_starts.get(line_idx).copied().unwrap_or(0);
        let col = self
            .as_str()
            .get(start..self.caret)
            .map_or(0, |s| s.chars().count());
        (line_idx + 1, col + 1)
    }

    #[must_use]
    pub const fn caret_byte_offset(&self) -> usize {
        self.caret
    }

    pub fn set_caret(&mut self, byte_offset: usize, extend_selection: bool) {
        let clamped = self.clamp_to_char_boundary(byte_offset);
        if extend_selection {
            if self.anchor.is_none() {
                self.anchor = Some(self.caret);
            }
        } else {
            self.anchor = None;
        }
        self.caret = clamped;
    }

    pub const fn select_all(&mut self) {
        self.anchor = Some(0);
        self.caret = self.text.len();
    }

    pub fn move_left(&mut self, extend: bool) {
        if !extend {
            if let Some((start, _)) = self.selection_range() {
                self.caret = start;
                self.anchor = None;
                return;
            }
        }
        let target = prev_char_boundary(self.as_str(), self.caret);
        self.set_caret(target, extend);
    }

    pub fn move_right(&mut self, extend: bool) {
        if !extend {
            if let Some((_, end)) = self.selection_range() {
                self.caret = end;
                self.anchor = None;
                return;
            }
        }
        let target = next_char_boundary(self.as_str(), self.caret);
        self.set_caret(target, extend);
    }

    pub fn move_home(&mut self, extend: bool) {
        let line_idx = self.line_index_for_offset(self.caret);
        let start = self.line_starts.get(line_idx).copied().unwrap_or(0);
        self.set_caret(start, extend);
    }

    pub fn move_end(&mut self, extend: bool) {
        let line_idx = self.line_index_for_offset(self.caret);
        let (_, end) = self.line_byte_bounds(line_idx);
        self.set_caret(end, extend);
    }

    pub fn move_vertical(&mut self, line_delta: isize, extend: bool) {
        let cur_line = self.line_index_for_offset(self.caret);
        let cur_start = self.line_starts.get(cur_line).copied().unwrap_or(0);
        let target_col = self
            .as_str()
            .get(cur_start..self.caret)
            .map_or(0, |s| s.chars().count());

        let max_line = self.line_starts.len().saturating_sub(1);
        let next_line = if line_delta < 0 {
            cur_line.saturating_sub(line_delta.unsigned_abs())
        } else {
            cur_line
                .saturating_add(line_delta.unsigned_abs())
                .min(max_line)
        };
        let (ns, ne) = self.line_byte_bounds(next_line);
        let line_slice = self.as_str().get(ns..ne).unwrap_or("");
        let byte_in_line = line_slice
            .char_indices()
            .nth(target_col)
            .map_or(line_slice.len(), |(idx, _)| idx);
        self.set_caret(ns + byte_in_line, extend);
    }

    /// Sets the in-memory `Ctrl+F` search query (`Zeroizing<String>`) and finds all case-insensitive
    /// occurrences, jumping to the first match if found.
    pub fn set_search_query(&mut self, query: &str) {
        self.search_query.zeroize();
        self.search_query.clear();
        if query.len() > self.search_query.capacity() {
            self.search_query = Zeroizing::new(String::with_capacity(query.len().max(264)));
        }
        self.search_query.push_str(query);
        self.recompute_search_matches();
        if let Some(&(start, end)) = self.search_matches.first() {
            self.active_match = Some(0);
            self.anchor = Some(start);
            self.caret = end;
        } else {
            self.active_match = None;
        }
    }

    #[must_use]
    pub fn search_query(&self) -> &str {
        &self.search_query
    }

    #[must_use]
    pub const fn search_match_count(&self) -> usize {
        self.search_matches.len()
    }

    #[must_use]
    pub const fn active_match_index(&self) -> Option<usize> {
        self.active_match
    }

    /// Navigates to the next `Ctrl+F` search match.
    pub fn next_search_match(&mut self) -> bool {
        if self.search_matches.is_empty() {
            return false;
        }
        let next = self
            .active_match
            .map_or(0, |idx| (idx + 1) % self.search_matches.len());
        self.jump_to_match(next)
    }

    /// Navigates to the previous `Ctrl+F` search match.
    pub fn prev_search_match(&mut self) -> bool {
        if self.search_matches.is_empty() {
            return false;
        }
        let len = self.search_matches.len();
        let prev = self
            .active_match
            .map_or(len - 1, |idx| if idx == 0 { len - 1 } else { idx - 1 });
        self.jump_to_match(prev)
    }

    /// Clears and zeroizes the active `Ctrl+F` search query.
    pub fn clear_search(&mut self) {
        self.search_query.zeroize();
        self.search_query.clear();
        self.search_matches.clear();
        self.active_match = None;
    }

    fn jump_to_match(&mut self, idx: usize) -> bool {
        if let Some(&(start, end)) = self.search_matches.get(idx) {
            self.active_match = Some(idx);
            self.anchor = Some(start);
            self.caret = end;
            true
        } else {
            false
        }
    }

    fn recompute_search_matches(&mut self) {
        self.search_matches.clear();
        if self.search_query.is_empty() {
            self.active_match = None;
            return;
        }
        let needle_len: usize = self
            .search_query
            .chars()
            .flat_map(char::to_lowercase)
            .map(char::len_utf8)
            .sum();
        let mut needle_lower = Zeroizing::new(String::with_capacity(needle_len));
        for ch in self.search_query.chars() {
            for lc in ch.to_lowercase() {
                needle_lower.push(lc);
            }
        }
        if needle_lower.is_empty() {
            return;
        }
        // Build byte-accurate mapping with exact pre-allocated capacity (0 heap reallocations).
        let haystack = self.as_str();
        let exact_lower_len: usize = haystack
            .chars()
            .flat_map(char::to_lowercase)
            .map(char::len_utf8)
            .sum();
        let mut lower_buf = Zeroizing::new(String::with_capacity(exact_lower_len));
        let mut orig_offsets: Vec<usize> = Vec::with_capacity(exact_lower_len.saturating_add(1));
        for (orig_idx, ch) in haystack.char_indices() {
            for lc in ch.to_lowercase() {
                let len_utf8 = lc.len_utf8();
                for _ in 0..len_utf8 {
                    orig_offsets.push(orig_idx);
                }
                lower_buf.push(lc);
            }
        }
        orig_offsets.push(haystack.len());

        let mut search_from = 0usize;
        while search_from <= lower_buf.len() {
            let Some(tail) = lower_buf.get(search_from..) else {
                break;
            };
            let Some(rel) = tail.find(needle_lower.as_str()) else {
                break;
            };
            let match_start_lower = search_from + rel;
            let match_end_lower = match_start_lower + needle_lower.len();
            if let (Some(&orig_s), Some(&orig_e)) = (
                orig_offsets.get(match_start_lower),
                orig_offsets.get(match_end_lower),
            ) {
                if orig_e > orig_s {
                    self.search_matches.push((orig_s, orig_e));
                }
            }
            search_from = match_end_lower.max(match_start_lower + 1);
        }
    }

    fn total_undo_bytes(&self) -> usize {
        self.undo_stack
            .iter()
            .chain(self.redo_stack.iter())
            .map(UndoDelta::approx_bytes)
            .sum()
    }

    fn trim_undo_history(&mut self) {
        while self.undo_stack.len() > MAX_UNDO_ENTRIES {
            let mut oldest = self.undo_stack.remove(0);
            oldest.wipe();
        }
        while self.undo_stack.len() > 1 && self.total_undo_bytes() > MAX_UNDO_RAM_BYTES {
            let mut oldest = self.undo_stack.remove(0);
            oldest.wipe();
        }
        // If even the single newest delta exceeds the cap, drop it cleanly rather than exceeding cap.
        if self.undo_stack.len() == 1 && self.total_undo_bytes() > MAX_UNDO_RAM_BYTES {
            if let Some(mut delta) = self.undo_stack.pop() {
                delta.wipe();
            }
        }
    }

    fn apply_tracked_replace(
        &mut self,
        start: usize,
        end: usize,
        replacement: &str,
        new_caret: usize,
    ) {
        let before_caret = self.caret;
        let before_anchor = self.anchor;
        let before_rev = self.current_rev;

        let removed =
            LockedBytes::from_slice(self.as_str().as_bytes().get(start..end).unwrap_or_default());
        let inserted = LockedBytes::from_slice(replacement.as_bytes());

        self.text.replace_range(start, end, replacement);
        self.caret = new_caret.min(self.text.len());
        self.anchor = None;
        self.current_rev = self.next_rev;
        self.next_rev = self.next_rev.wrapping_add(1);
        self.dirty = self.saved_rev != Some(self.current_rev);

        for snap in &mut self.redo_stack {
            snap.wipe();
        }
        self.redo_stack.clear();

        self.undo_stack.push(UndoDelta {
            start,
            removed,
            inserted,
            before_caret,
            before_anchor,
            before_rev,
            after_caret: self.caret,
            after_anchor: self.anchor,
            after_rev: self.current_rev,
        });
        self.trim_undo_history();
        self.rebuild_line_index();
        self.recompute_search_matches();
    }

    /// Inserts UTF-8 text at the caret (replacing any active selection) in Safe Edit Mode.
    pub fn insert_str(&mut self, s: &str) -> bool {
        if !self.edit_mode || s.is_empty() {
            return false;
        }
        let mut sanitized = Zeroizing::new(String::with_capacity(s.len()));
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                sanitized.push('\n');
            } else if ch == '\t' || ch == '\n' || !ch.is_control() {
                sanitized.push(ch);
            }
        }
        if sanitized.is_empty() {
            return false;
        }
        let (start, end) = self.selection_range().unwrap_or((self.caret, self.caret));
        let new_caret = start.saturating_add(sanitized.len());
        self.apply_tracked_replace(start, end, &sanitized, new_caret);
        true
    }

    /// Inserts a single character in Safe Edit Mode.
    pub fn insert_char(&mut self, ch: char) -> bool {
        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        let ok = self.insert_str(s);
        buf.zeroize();
        ok
    }

    /// Deletes the active selection or the character before the caret in Safe Edit Mode.
    pub fn backspace(&mut self) -> bool {
        if !self.edit_mode {
            return false;
        }
        let (start, end) = if let Some(sel) = self.selection_range() {
            sel
        } else {
            if self.caret == 0 {
                return false;
            }
            (prev_char_boundary(self.as_str(), self.caret), self.caret)
        };
        self.apply_tracked_replace(start, end, "", start);
        true
    }

    /// Deletes the active selection or the character after the caret in Safe Edit Mode.
    pub fn delete_forward(&mut self) -> bool {
        if !self.edit_mode {
            return false;
        }
        let (start, end) = if let Some(sel) = self.selection_range() {
            sel
        } else {
            if self.caret >= self.text.len() {
                return false;
            }
            (self.caret, next_char_boundary(self.as_str(), self.caret))
        };
        self.apply_tracked_replace(start, end, "", start);
        true
    }

    /// Undoes the last edit using `VirtualLock`-backed [`LockedBytes`] edit deltas (`CRT-09`).
    pub fn undo(&mut self) -> bool {
        if !self.edit_mode {
            return false;
        }
        let Some(delta) = self.undo_stack.pop() else {
            return false;
        };
        let end = delta.start.saturating_add(delta.inserted.len());
        if let Ok(restored) = core::str::from_utf8(delta.removed.as_bytes()) {
            self.text.replace_range(delta.start, end, restored);
        }
        self.caret = delta.before_caret.min(self.text.len());
        self.anchor = delta.before_anchor.map(|a| a.min(self.text.len()));
        self.current_rev = delta.before_rev;
        self.dirty = self.saved_rev != Some(self.current_rev);
        self.redo_stack.push(delta);
        self.rebuild_line_index();
        self.recompute_search_matches();
        true
    }

    /// Redoes an undone edit using `VirtualLock`-backed [`LockedBytes`] edit deltas (`CRT-09`).
    pub fn redo(&mut self) -> bool {
        if !self.edit_mode {
            return false;
        }
        let Some(delta) = self.redo_stack.pop() else {
            return false;
        };
        let end = delta.start.saturating_add(delta.removed.len());
        if let Ok(reapplied) = core::str::from_utf8(delta.inserted.as_bytes()) {
            self.text.replace_range(delta.start, end, reapplied);
        }
        self.caret = delta.after_caret.min(self.text.len());
        self.anchor = delta.after_anchor.map(|a| a.min(self.text.len()));
        self.current_rev = delta.after_rev;
        self.dirty = self.saved_rev != Some(self.current_rev);
        self.undo_stack.push(delta);
        self.rebuild_line_index();
        self.recompute_search_matches();
        true
    }

    /// Encodes the current in-memory document into `LockedBytes` ready for direct atomic `TFS2`
    /// encryption (`0` plaintext bytes ever written to disk).
    #[must_use]
    pub fn export_for_save(&self) -> (LockedBytes, TextEncoding) {
        encode_text_to_locked_bytes(self.as_str(), self.encoding, self.line_ending)
    }

    /// Builds visual lines for rendering (respecting `word_wrap` and `wrap_cols`).
    #[must_use]
    pub fn build_visual_lines(&self, wrap_cols: usize) -> Vec<VisualLine> {
        let max_cols = wrap_cols.max(8);
        let text = self.as_str();
        let mut rows = Vec::with_capacity(self.line_starts.len());
        for line_idx in 0..self.line_starts.len() {
            let (ls, le) = self.line_byte_bounds(line_idx);
            if !self.view.word_wrap || ls == le {
                rows.push(VisualLine {
                    logical_line: line_idx,
                    is_continuation: false,
                    byte_start: ls,
                    byte_end: le,
                });
                continue;
            }
            let slice = text.get(ls..le).unwrap_or("");
            let mut seg_start = ls;
            let mut cols = 0usize;
            let mut first = true;
            for (rel_idx, ch) in slice.char_indices() {
                let ch_cols = if ch == '\t' { 4 } else { 1 };
                if cols > 0 && cols + ch_cols > max_cols {
                    let abs = ls + rel_idx;
                    rows.push(VisualLine {
                        logical_line: line_idx,
                        is_continuation: !first,
                        byte_start: seg_start,
                        byte_end: abs,
                    });
                    seg_start = abs;
                    cols = ch_cols;
                    first = false;
                } else {
                    cols += ch_cols;
                }
            }
            rows.push(VisualLine {
                logical_line: line_idx,
                is_continuation: !first,
                byte_start: seg_start,
                byte_end: le,
            });
        }
        rows
    }

    /// Ensures the active caret row is scrolled into the visible viewport (`visible_rows`).
    pub fn ensure_caret_visible(&mut self, visual_lines: &[VisualLine], visible_rows: usize) {
        let vis = visible_rows.max(1);
        if let Some(row) = self.visual_row_for_offset(visual_lines, self.caret) {
            if row < self.scroll_y {
                self.scroll_y = row;
            } else if row >= self.scroll_y + vis {
                self.scroll_y = row + 1 - vis;
            }
        }
    }

    fn visual_row_for_offset(&self, visual_lines: &[VisualLine], offset: usize) -> Option<usize> {
        for (row_idx, vl) in visual_lines.iter().enumerate() {
            if offset >= vl.byte_start && offset <= vl.byte_end {
                // If at exact end of a wrapped segment that continues on the next row, keep current
                // unless this is the last segment of that logical line.
                let next_is_cont = visual_lines
                    .get(row_idx + 1)
                    .is_some_and(|n| n.logical_line == vl.logical_line && n.byte_start == offset);
                if !next_is_cont || offset < vl.byte_end {
                    return Some(row_idx);
                }
            }
        }
        let _ = self;
        visual_lines.len().checked_sub(1)
    }

    fn rebuild_line_index(&mut self) {
        self.line_starts.clear();
        self.line_starts.push(0);
        for (idx, b) in self.text.as_str().bytes().enumerate() {
            if b == b'\n' {
                self.line_starts.push(idx + 1);
            }
        }
    }

    fn line_index_for_offset(&self, byte_offset: usize) -> usize {
        match self.line_starts.binary_search(&byte_offset) {
            Ok(idx) => idx,
            Err(ins) => ins.saturating_sub(1),
        }
    }

    fn line_byte_bounds(&self, line_idx: usize) -> (usize, usize) {
        let start = self.line_starts.get(line_idx).copied().unwrap_or(0);
        let end = if let Some(&next_start) = self.line_starts.get(line_idx + 1) {
            next_start.saturating_sub(1)
        } else {
            self.text.len()
        };
        (start, end.max(start))
    }

    fn clamp_to_char_boundary(&self, offset: usize) -> usize {
        let s = self.as_str();
        let mut pos = offset.min(s.len());
        while pos > 0 && !s.is_char_boundary(pos) {
            pos -= 1;
        }
        pos
    }

    /// Maps a pixel point `(x, y)` inside `viewport` back to a UTF-8 byte offset for mouse clicks.
    #[must_use]
    pub fn hit_test(
        &self,
        viewport: RECT,
        metrics: &CanvasMetrics,
        visual_lines: &[VisualLine],
        x: i32,
        y: i32,
    ) -> usize {
        let rel_y = (y - viewport.top).max(0);
        let row_in_view = usize::try_from(rel_y / metrics.line_height.max(1)).unwrap_or(0);
        let row_idx = self
            .scroll_y
            .saturating_add(row_in_view)
            .min(visual_lines.len().saturating_sub(1));
        let Some(vl) = visual_lines.get(row_idx) else {
            return 0;
        };
        let text_left = viewport.left + metrics.gutter_width + metrics.text_pad_x;
        let rel_x = (x - text_left).max(0);
        let clicked_col = usize::try_from(rel_x / metrics.char_width.max(1))
            .unwrap_or(0)
            .saturating_add(if self.view.word_wrap {
                0
            } else {
                self.scroll_x
            });

        let slice = self.as_str().get(vl.byte_start..vl.byte_end).unwrap_or("");
        let mut cols = 0usize;
        for (rel_idx, ch) in slice.char_indices() {
            let w = if ch == '\t' { 4 } else { 1 };
            if cols + w / 2 >= clicked_col && clicked_col <= cols + w {
                return vl.byte_start + rel_idx;
            }
            cols += w;
        }
        vl.byte_end
    }
}

impl Drop for SecureTextDocument {
    fn drop(&mut self) {
        self.wipe_all();
    }
}

/// Cached monospace metrics computed from the active zoomed `Consolas` GDI font.
#[derive(Debug, Clone, Copy)]
pub struct CanvasMetrics {
    pub char_width: i32,
    pub line_height: i32,
    pub gutter_width: i32,
    pub text_pad_x: i32,
    pub visible_rows: usize,
    pub visible_cols: usize,
}

/// Creates a DPI- and zoom-scaled `Consolas` monospace `HFONT` (caller owns & must `DeleteObject`).
#[must_use]
pub fn create_mono_font(dpi: u32, zoom_pct: u32) -> HFONT {
    let base_px = scale_px(15, dpi);
    let zoomed =
        (i64::from(base_px) * i64::from(zoom_pct.clamp(MIN_ZOOM_PCT, MAX_ZOOM_PCT)) + 50) / 100;
    let height = -i32::try_from(zoomed.max(10)).unwrap_or(15);
    let mut face = [0u16; 32];
    for (dst, src) in face.iter_mut().zip("Consolas".encode_utf16()) {
        *dst = src;
    }
    // SAFETY: Creates a GDI monospace font owned by the caller.
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            i32::try_from(FW_NORMAL).unwrap_or(400),
            0,
            0,
            0,
            u32::from(DEFAULT_CHARSET),
            u32::from(OUT_DEFAULT_PRECIS),
            u32::from(CLIP_DEFAULT_PRECIS),
            u32::from(CLEARTYPE_QUALITY),
            u32::from(FIXED_PITCH) | u32::from(FF_MODERN),
            face.as_ptr(),
        )
    }
}

/// Measures character cell width, line height, and gutter width for `viewport`.
#[must_use]
pub(crate) fn measure_canvas_metrics(
    hdc: HDC,
    font: HFONT,
    viewport: RECT,
    line_count: usize,
    show_line_numbers: bool,
    dpi: u32,
) -> CanvasMetrics {
    let mut tm = TEXTMETRICW {
        tmHeight: 16,
        tmAscent: 13,
        tmDescent: 3,
        tmInternalLeading: 0,
        tmExternalLeading: 2,
        tmAveCharWidth: 8,
        tmMaxCharWidth: 8,
        tmWeight: 400,
        tmOverhang: 0,
        tmDigitizedAspectX: 96,
        tmDigitizedAspectY: 96,
        tmFirstChar: 0,
        tmLastChar: 0,
        tmDefaultChar: 0,
        tmBreakChar: 0,
        tmItalic: 0,
        tmUnderlined: 0,
        tmStruckOut: 0,
        tmPitchAndFamily: 0,
        tmCharSet: 0,
    };
    let mut sz = windows_sys::Win32::Foundation::SIZE { cx: 8, cy: 16 };
    let sample = [u16::from(b'M')];
    // SAFETY: Measures active monospace font metrics on `hdc`.
    unsafe {
        let old = SelectObject(hdc, font.cast());
        let _ = GetTextMetricsW(hdc, ptr::from_mut(&mut tm));
        let _ = GetTextExtentPoint32W(hdc, sample.as_ptr(), 1, ptr::from_mut(&mut sz));
        let _ = SelectObject(hdc, old);
    }
    let char_width = sz.cx.max(tm.tmAveCharWidth).max(6);
    let line_height = (tm.tmHeight + tm.tmExternalLeading + scale_px(3, dpi)).max(14);
    let text_pad_x = scale_px(10, dpi);
    let gutter_width = if show_line_numbers {
        let digits = line_count.max(1).to_string().len().max(3);
        let digits_i32 = i32::try_from(digits).unwrap_or(4);
        digits_i32 * char_width + scale_px(18, dpi)
    } else {
        0
    };
    let vp_w = (viewport.right - viewport.left).max(1);
    let vp_h = (viewport.bottom - viewport.top).max(1);
    let visible_rows = usize::try_from((vp_h / line_height).max(1)).unwrap_or(1);
    let text_w = (vp_w - gutter_width - text_pad_x * 2).max(char_width);
    let visible_cols = usize::try_from((text_w / char_width).max(8)).unwrap_or(8);

    CanvasMetrics {
        char_width,
        line_height,
        gutter_width,
        text_pad_x,
        visible_rows,
        visible_cols,
    }
}

/// Bundled parameters for double-buffered zero-copy text canvas painting.
pub struct CanvasPaintParams<'a> {
    pub viewport: RECT,
    pub doc: &'a SecureTextDocument,
    pub visual_lines: &'a [VisualLine],
    pub metrics: &'a CanvasMetrics,
    pub font: HFONT,
    pub palette: &'a Palette,
    pub show_caret: bool,
}

/// Renders the custom zero-copy text canvas into a temporary 32-bpp DIB, blits it to `hdc`,
/// and IMMEDIATELY zeroes the DIB pixel memory before releasing it (`0` lingering glyph bitmaps).
pub(crate) fn paint_text_canvas(hdc: HDC, params: &CanvasPaintParams<'_>) {
    let viewport = params.viewport;
    let w = viewport.right - viewport.left;
    let h = viewport.bottom - viewport.top;
    if w <= 0 || h <= 0 {
        return;
    }
    let Ok(w_usize) = usize::try_from(w) else {
        return;
    };
    let Ok(h_usize) = usize::try_from(h) else {
        return;
    };
    let Some(byte_len) = w_usize.checked_mul(h_usize).and_then(|p| p.checked_mul(4)) else {
        return;
    };

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: u32::try_from(core::mem::size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
            biWidth: w,
            biHeight: -h,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [RGBQUAD {
            rgbBlue: 0,
            rgbGreen: 0,
            rgbRed: 0,
            rgbReserved: 0,
        }],
    };

    let mut raw_bits: *mut c_void = ptr::null_mut();
    // SAFETY: Creates a transient double-buffer DIB section, renders, blits, zeroes pixels, and frees.
    unsafe {
        let mem_dc = CreateCompatibleDC(hdc);
        if mem_dc.is_null() {
            return;
        }
        let hbmp = CreateDIBSection(
            mem_dc,
            ptr::from_ref(&bmi),
            DIB_RGB_COLORS,
            ptr::from_mut(&mut raw_bits),
            ptr::null_mut(),
            0,
        );
        if hbmp.is_null() || raw_bits.is_null() {
            if !hbmp.is_null() {
                let _ = DeleteObject(hbmp.cast());
            }
            let _ = DeleteDC(mem_dc);
            return;
        }

        let old_bmp = SelectObject(mem_dc, hbmp.cast());
        let old_font = SelectObject(mem_dc, params.font.cast());
        let _ = SetBkMode(mem_dc, i32::try_from(TRANSPARENT).unwrap_or(1));

        paint_canvas_contents(mem_dc, w, h, params);

        let _ = BitBlt(
            hdc,
            viewport.left,
            viewport.top,
            w,
            h,
            mem_dc,
            0,
            0,
            SRCCOPY,
        );

        let _ = SelectObject(mem_dc, old_font);
        let _ = SelectObject(mem_dc, old_bmp);

        // Flush batched Win32 GDI operations before zeroizing DIB pixels (`BLK10-EXT-04`).
        let _ = GdiFlush();
        // Scrub transient DIB pixels immediately after BitBlt so rendered text never lingers in RAM.
        core::slice::from_raw_parts_mut(raw_bits.cast::<u8>(), byte_len).zeroize();
        let _ = DeleteObject(hbmp.cast());
        let _ = DeleteDC(mem_dc);
    }
}

struct CanvasBrushes {
    bg: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    gutter: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    border: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    sel: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    search: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    caret: windows_sys::Win32::Graphics::Gdi::HBRUSH,
}

impl CanvasBrushes {
    /// # Safety
    /// Calls Win32 `CreateSolidBrush`; caller must release handles via [`CanvasBrushes::destroy`].
    unsafe fn create(palette: &Palette) -> Self {
        Self {
            bg: CreateSolidBrush(palette.input_bg),
            gutter: CreateSolidBrush(palette.secondary_bg),
            border: CreateSolidBrush(palette.border),
            sel: CreateSolidBrush(palette.selection_bg),
            search: CreateSolidBrush(palette.warning_bg),
            caret: CreateSolidBrush(palette.border_focus),
        }
    }

    /// # Safety
    /// Caller guarantees every non-null brush handle is owned by `self` and not selected into any DC.
    unsafe fn destroy(self) {
        for brush in [
            self.bg,
            self.gutter,
            self.border,
            self.sel,
            self.search,
            self.caret,
        ] {
            if !brush.is_null() {
                let _ = DeleteObject(brush.cast());
            }
        }
    }
}

/// # Safety
/// `dc` must be a valid GDI device context and `brushes` must contain live `HBRUSH` handles.
unsafe fn paint_canvas_background(
    dc: HDC,
    w: i32,
    h: i32,
    metrics: &CanvasMetrics,
    brushes: &CanvasBrushes,
) {
    let full = RECT {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    if !brushes.bg.is_null() {
        let _ = FillRect(dc, ptr::from_ref(&full), brushes.bg);
    }
    if metrics.gutter_width > 0 && !brushes.gutter.is_null() {
        let gutter = RECT {
            left: 0,
            top: 0,
            right: metrics.gutter_width,
            bottom: h,
        };
        let _ = FillRect(dc, ptr::from_ref(&gutter), brushes.gutter);
        if !brushes.border.is_null() {
            let sep = RECT {
                left: metrics.gutter_width - 1,
                top: 0,
                right: metrics.gutter_width,
                bottom: h,
            };
            let _ = FillRect(dc, ptr::from_ref(&sep), brushes.border);
        }
    }
}

/// # Safety
/// `dc` must be a valid GDI device context owned by the active paint cycle.
unsafe fn paint_row_gutter(
    dc: HDC,
    vl: &VisualLine,
    y: i32,
    metrics: &CanvasMetrics,
    palette: &Palette,
    num_wide: &mut Vec<u16>,
) {
    if metrics.gutter_width <= 0 || vl.is_continuation {
        return;
    }
    num_wide.clear();
    let num_str = (vl.logical_line + 1).to_string();
    num_wide.extend(num_str.encode_utf16());
    let num_w = i32::try_from(num_wide.len()).unwrap_or(0) * metrics.char_width;
    let num_x = (metrics.gutter_width - num_w - 8).max(4);
    let gutter_clip = RECT {
        left: 0,
        top: y,
        right: metrics.gutter_width - 2,
        bottom: y + metrics.line_height,
    };
    let _ = SetTextColor(dc, palette.text_muted);
    let _ = ExtTextOutW(
        dc,
        num_x,
        y + 1,
        crate::viewer_security::ext_text_out_clipped_flags(num_wide),
        ptr::from_ref(&gutter_clip),
        num_wide.as_ptr(),
        u32::try_from(num_wide.len()).unwrap_or(0),
        ptr::null(),
    );
}

/// # Safety
/// `dc` must be a valid GDI device context and `brushes` must contain live `HBRUSH` handles.
unsafe fn paint_row_highlights(
    dc: HDC,
    w: i32,
    y: i32,
    vl: &VisualLine,
    line_slice: &str,
    params: &CanvasPaintParams<'_>,
    brushes: &CanvasBrushes,
) {
    let doc = params.doc;
    let metrics = params.metrics;
    let text_x0 = metrics.gutter_width + metrics.text_pad_x;

    if !brushes.search.is_null() {
        for &(ms, me) in &doc.search_matches {
            if me > vl.byte_start && ms < vl.byte_end {
                let s_col = byte_to_visual_col(line_slice, ms.saturating_sub(vl.byte_start));
                let e_col = byte_to_visual_col(
                    line_slice,
                    me.min(vl.byte_end).saturating_sub(vl.byte_start),
                );
                fill_col_span(
                    dc,
                    ColSpanDraw {
                        text_x0,
                        y,
                        metrics,
                        scroll_x: doc.scroll_x(),
                        word_wrap: doc.word_wrap(),
                        start_col: s_col,
                        end_col: e_col,
                        viewport_right: w,
                    },
                    brushes.search,
                );
            }
        }
    }

    if let (Some((ss, se)), false) = (doc.selection_range(), brushes.sel.is_null()) {
        if se > vl.byte_start && ss < vl.byte_end {
            let s_col = byte_to_visual_col(line_slice, ss.saturating_sub(vl.byte_start));
            let e_col = byte_to_visual_col(
                line_slice,
                se.min(vl.byte_end).saturating_sub(vl.byte_start),
            );
            fill_col_span(
                dc,
                ColSpanDraw {
                    text_x0,
                    y,
                    metrics,
                    scroll_x: doc.scroll_x(),
                    word_wrap: doc.word_wrap(),
                    start_col: s_col,
                    end_col: e_col,
                    viewport_right: w,
                },
                brushes.sel,
            );
        }
    }
}

struct RowDrawCtx<'a> {
    dc: HDC,
    w: i32,
    y: i32,
    row_idx: usize,
    vl: &'a VisualLine,
    line_slice: &'a str,
    text_clip: RECT,
}

/// # Safety
/// `ctx.dc` must be a valid GDI device context and `caret_brush` a live or null `HBRUSH`.
unsafe fn paint_row_text_and_caret(
    ctx: &RowDrawCtx<'_>,
    params: &CanvasPaintParams<'_>,
    caret_brush: windows_sys::Win32::Graphics::Gdi::HBRUSH,
    line_wide: &mut Zeroizing<Vec<u16>>,
) {
    let dc = ctx.dc;
    let w = ctx.w;
    let y = ctx.y;
    let row_idx = ctx.row_idx;
    let vl = ctx.vl;
    let line_slice = ctx.line_slice;
    let text_clip = ctx.text_clip;
    let doc = params.doc;
    let metrics = params.metrics;
    let text_x0 = metrics.gutter_width + metrics.text_pad_x;

    line_wide.clear();
    let skip_cols = if doc.word_wrap() { 0 } else { doc.scroll_x() };
    let mut cur_col = 0usize;
    let max_draw_cols = metrics.visible_cols.saturating_add(4);
    let mut drawn_cols = 0usize;
    for ch in line_slice.chars() {
        if ch == '\t' {
            for _ in 0..4 {
                if cur_col >= skip_cols && drawn_cols < max_draw_cols {
                    line_wide.push(u16::from(b' '));
                    drawn_cols += 1;
                }
                cur_col += 1;
            }
        } else {
            if cur_col >= skip_cols && drawn_cols < max_draw_cols {
                let mut enc = [0u16; 2];
                let units = ch.encode_utf16(&mut enc);
                line_wide.extend_from_slice(units);
                enc.zeroize();
                drawn_cols += 1;
            }
            cur_col += 1;
        }
        if drawn_cols >= max_draw_cols {
            break;
        }
    }
    if !line_wide.is_empty() {
        let _ = SetTextColor(dc, params.palette.text_primary);
        let eto_flags = crate::viewer_security::ext_text_out_clipped_flags(line_wide);
        let _ = ExtTextOutW(
            dc,
            text_x0,
            y + 1,
            eto_flags,
            ptr::from_ref(&text_clip),
            line_wide.as_ptr(),
            u32::try_from(line_wide.len()).unwrap_or(0),
            ptr::null(),
        );
        line_wide.zeroize();
    }

    if params.show_caret
        && !caret_brush.is_null()
        && doc.caret_byte_offset() >= vl.byte_start
        && doc.caret_byte_offset() <= vl.byte_end
    {
        let next_is_cont = params.visual_lines.get(row_idx + 1).is_some_and(|n| {
            n.logical_line == vl.logical_line && n.byte_start == doc.caret_byte_offset()
        });
        if !next_is_cont || doc.caret_byte_offset() < vl.byte_end {
            let c_col = byte_to_visual_col(
                line_slice,
                doc.caret_byte_offset().saturating_sub(vl.byte_start),
            );
            let scroll_x = if doc.word_wrap() { 0 } else { doc.scroll_x() };
            if c_col >= scroll_x {
                let cx =
                    text_x0 + i32::try_from(c_col - scroll_x).unwrap_or(0) * metrics.char_width;
                if cx >= metrics.gutter_width && cx < w {
                    let caret_rc = RECT {
                        left: cx,
                        top: y + 1,
                        right: (cx + 2).min(w),
                        bottom: y + metrics.line_height - 1,
                    };
                    let _ = FillRect(dc, ptr::from_ref(&caret_rc), caret_brush);
                }
            }
        }
    }
}

/// # Safety
/// `dc` must be a valid GDI device context with the monospace font already selected.
unsafe fn paint_canvas_contents(dc: HDC, w: i32, h: i32, params: &CanvasPaintParams<'_>) {
    let brushes = CanvasBrushes::create(params.palette);
    paint_canvas_background(dc, w, h, params.metrics, &brushes);

    let text_clip = RECT {
        left: params.metrics.gutter_width,
        top: 0,
        right: w,
        bottom: h,
    };
    let full_text = params.doc.as_str();
    let visible_end = params
        .doc
        .scroll_y()
        .saturating_add(params.metrics.visible_rows + 1)
        .min(params.visual_lines.len());

    let max_wide_units = params
        .metrics
        .visible_cols
        .saturating_add(4)
        .saturating_mul(2)
        .max(256);
    let mut line_wide = Zeroizing::new(Vec::<u16>::with_capacity(max_wide_units));
    let mut num_wide = Vec::<u16>::with_capacity(16);

    for (view_row, row_idx) in (params.doc.scroll_y()..visible_end).enumerate() {
        let Some(vl) = params.visual_lines.get(row_idx) else {
            break;
        };
        let y = i32::try_from(view_row).unwrap_or(0) * params.metrics.line_height;
        if y >= h {
            break;
        }
        let line_slice = full_text.get(vl.byte_start..vl.byte_end).unwrap_or("");
        paint_row_gutter(dc, vl, y, params.metrics, params.palette, &mut num_wide);
        paint_row_highlights(dc, w, y, vl, line_slice, params, &brushes);
        let row_ctx = RowDrawCtx {
            dc,
            w,
            y,
            row_idx,
            vl,
            line_slice,
            text_clip,
        };
        paint_row_text_and_caret(&row_ctx, params, brushes.caret, &mut line_wide);
    }

    brushes.destroy();
}

#[derive(Clone, Copy)]
struct ColSpanDraw<'a> {
    text_x0: i32,
    y: i32,
    metrics: &'a CanvasMetrics,
    scroll_x: usize,
    word_wrap: bool,
    start_col: usize,
    end_col: usize,
    viewport_right: i32,
}

/// # Safety
/// `dc` must be a valid GDI device context and `brush` a live `HBRUSH`.
unsafe fn fill_col_span(
    dc: HDC,
    span: ColSpanDraw<'_>,
    brush: windows_sys::Win32::Graphics::Gdi::HBRUSH,
) {
    if span.end_col <= span.start_col {
        return;
    }
    let sx = if span.word_wrap { 0 } else { span.scroll_x };
    let vis_s = span.start_col.saturating_sub(sx);
    let vis_e = span.end_col.saturating_sub(sx);
    if vis_e <= vis_s {
        return;
    }
    let left = (span.text_x0 + i32::try_from(vis_s).unwrap_or(0) * span.metrics.char_width)
        .max(span.metrics.gutter_width);
    let right = (span.text_x0 + i32::try_from(vis_e).unwrap_or(0) * span.metrics.char_width)
        .min(span.viewport_right);
    if right > left {
        let rc = RECT {
            left,
            top: span.y,
            right,
            bottom: span.y + span.metrics.line_height,
        };
        let _ = FillRect(dc, ptr::from_ref(&rc), brush);
    }
}

fn byte_to_visual_col(line: &str, rel_byte: usize) -> usize {
    let clamped = rel_byte.min(line.len());
    let mut pos = clamped;
    while pos > 0 && !line.is_char_boundary(pos) {
        pos -= 1;
    }
    let prefix = line.get(..pos).unwrap_or("");
    let mut cols = 0usize;
    for ch in prefix.chars() {
        cols += if ch == '\t' { 4 } else { 1 };
    }
    cols
}

fn prev_char_boundary(s: &str, pos: usize) -> usize {
    if pos == 0 {
        return 0;
    }
    let mut p = pos.min(s.len()) - 1;
    while p > 0 && !s.is_char_boundary(p) {
        p -= 1;
    }
    p
}

const fn next_char_boundary(s: &str, pos: usize) -> usize {
    if pos >= s.len() {
        return s.len();
    }
    let mut p = pos + 1;
    while p < s.len() && !s.is_char_boundary(p) {
        p += 1;
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_autodetect_and_roundtrip_utf8_utf16_cp1251() {
        // UTF-8 BOM + CRLF
        let utf8_bom = b"\xEF\xBB\xBFLine1\r\n\xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82";
        let (txt, enc, le) = decode_text_bytes(utf8_bom);
        assert_eq!(enc, TextEncoding::Utf8Bom);
        assert_eq!(le, LineEnding::CrLf);
        assert_eq!(txt.as_str(), "Line1\nПривет");
        let (re, re_enc) = encode_text_to_locked_bytes(&txt, enc, le);
        assert_eq!(re_enc, TextEncoding::Utf8Bom);
        assert_eq!(re.as_bytes(), utf8_bom);

        // UTF-16 LE
        let mut utf16le = vec![0xFFu8, 0xFE];
        for u in "Тест\nOK".encode_utf16() {
            utf16le.extend_from_slice(&u.to_le_bytes());
        }
        let (t16, e16, l16) = decode_text_bytes(&utf16le);
        assert_eq!(e16, TextEncoding::Utf16Le);
        assert_eq!(l16, LineEnding::Lf);
        assert_eq!(t16.as_str(), "Тест\nOK");
        let (re16, _) = encode_text_to_locked_bytes(&t16, e16, l16);
        assert_eq!(re16.as_bytes(), utf16le.as_slice());

        // Windows-1251 ("Привет")
        let cp1251 = [0xCFu8, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
        let (tcp, ecp, _) = decode_text_bytes(&cp1251);
        assert_eq!(ecp, TextEncoding::Windows1251);
        assert_eq!(tcp.as_str(), "Привет");
        let (recp, re_ecp) = encode_text_to_locked_bytes(&tcp, ecp, LineEnding::Lf);
        assert_eq!(re_ecp, TextEncoding::Windows1251);
        assert_eq!(recp.as_bytes(), cp1251.as_slice());
    }

    #[test]
    fn document_search_edit_undo_redo_and_wipe_work_in_locked_memory() {
        let mut doc = SecureTextDocument::new();
        doc.load_decrypted_bytes("Alpha\nBeta Пароль\nGamma пароль".as_bytes());
        assert_eq!(doc.line_count(), 3);
        assert!(!doc.is_edit_mode());

        // Edits rejected in read-only mode.
        assert!(!doc.insert_char('X'));
        assert!(!doc.is_dirty());

        // Case-insensitive search (including Cyrillic).
        doc.set_search_query("пароль");
        assert_eq!(doc.search_match_count(), 2);
        assert_eq!(doc.active_match_index(), Some(0));
        assert_eq!(
            doc.selected_text().as_deref().map(String::as_str),
            Some("Пароль")
        );
        assert!(doc.next_search_match());
        assert_eq!(doc.active_match_index(), Some(1));
        assert_eq!(
            doc.selected_text().as_deref().map(String::as_str),
            Some("пароль")
        );

        // Safe Edit Mode + Undo/Redo.
        doc.set_edit_mode(true);
        assert!(doc.insert_str("СЕКРЕТ"));
        assert!(doc.is_dirty());
        assert!(doc.as_str().ends_with("СЕКРЕТ"));
        assert!(doc.undo());
        assert!(doc.as_str().ends_with("пароль"));
        assert!(doc.redo());
        assert!(doc.as_str().ends_with("СЕКРЕТ"));

        // Export for atomic TFS2 save.
        let (locked_save, enc) = doc.export_for_save();
        assert_eq!(enc, TextEncoding::Utf8);
        assert_eq!(locked_save.as_bytes(), doc.as_str().as_bytes());

        // Full wipe must zero text, search, and dirty state.
        doc.wipe_all();
        assert_eq!(doc.byte_len(), 0);
        assert!(doc.search_query().is_empty());
        assert_eq!(doc.search_match_count(), 0);
        assert!(!doc.is_dirty());
    }

    #[test]
    fn ext_final_30_dirty_revision_tracks_save_point_and_undo_cap_accurately() {
        let mut doc = SecureTextDocument::new();
        doc.load_decrypted_bytes(b"base");
        doc.set_edit_mode(true);
        assert!(!doc.is_dirty());

        // Scenario A: >64 edits followed by 64 undos cannot return to saved rev 0 -> stays dirty!
        for _ in 0..70 {
            assert!(doc.insert_char('a'));
        }
        for _ in 0..MAX_UNDO_ENTRIES {
            assert!(doc.undo());
        }
        assert!(!doc.undo(), "undo stack is capped at MAX_UNDO_ENTRIES");
        assert_ne!(doc.as_str(), "base");
        assert!(
            doc.is_dirty(),
            "EXT-FINAL-30: document must remain dirty when undo cap prevents returning to saved revision"
        );

        // Scenario B: Save -> Edit -> Undo returns to saved revision -> dirty == false!
        doc.mark_saved(TextEncoding::Utf8);
        assert!(!doc.is_dirty());
        assert!(doc.insert_char('!'));
        assert!(doc.is_dirty());
        assert!(doc.undo());
        assert!(
            !doc.is_dirty(),
            "EXT-FINAL-30: undoing back to exact saved revision must clear dirty"
        );
        // Redo moves past saved revision -> dirty == true again.
        assert!(doc.redo());
        assert!(doc.is_dirty());
        // Undo past saved revision (using an earlier revision) -> dirty == true, redo back -> false!
        assert!(doc.undo());
        assert!(!doc.is_dirty());
        assert!(doc.insert_char('X'));
        doc.mark_saved(TextEncoding::Utf8);
        assert!(!doc.is_dirty());
        assert!(doc.undo());
        assert!(
            doc.is_dirty(),
            "EXT-FINAL-30: undoing before saved revision must mark document dirty"
        );
        assert!(doc.redo());
        assert!(
            !doc.is_dirty(),
            "EXT-FINAL-30: redoing back to saved revision must clear dirty"
        );
    }
}
