use std::ptr;

use pccryptor_core::{
    DocxDocument, Lang, LockedBytes, PptxPresentation, SecureZipArchive, XlsxWorkbook,
    ZipEntryMeta, ZipLimits,
};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    CreatePen, CreateSolidBrush, DeleteObject, FillRect, LineTo, MoveToEx, SelectObject, SetBkMode,
    HDC, HFONT, PS_SOLID, TRANSPARENT,
};
use zeroize::{Zeroize, Zeroizing};

use crate::fluent_dib::ScrubbedDib;
use crate::i18n_gui::errors_ui::{format_bytes, format_files_count};
use crate::i18n_gui::{active_lang, viewer_ui};
use crate::image_viewer::ImageViewerState;
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::theme::{scale_px, ThemeResources};
use crate::viewer_security::{draw_zeroizing_single_line, TextHAlign};

const XLSX_TAB_BAR_H: i32 = 30;
const XLSX_HEADER_H: i32 = 24;
const XLSX_ROW_H: i32 = 24;
const XLSX_ROW_NUM_W: i32 = 48;
const XLSX_COL_W: i32 = 136;

const ZIP_HEADER_H: i32 = 32;
const ZIP_ROW_H: i32 = 26;

/// Converts a 0-based Excel column index (`0 -> "A"`, `25 -> "Z"`, `26 -> "AA"`).
#[must_use]
pub fn excel_col_name(mut col: usize) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = col % 26;
        let ch = char::from(b'A' + u8::try_from(rem).unwrap_or(0));
        chars.push(ch);
        if col < 26 {
            break;
        }
        col = col / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

/// Interactive in-memory `.xlsx` multi-sheet grid viewer state (`0` bytes on disk).
pub struct XlsxViewerState {
    workbook: Option<XlsxWorkbook>,
    active_sheet: usize,
    scroll_row: usize,
    scroll_col: usize,
    selected_row: usize,
    selected_col: usize,
    search_query: Zeroizing<String>,
    search_matches: Vec<(usize, usize)>,
    active_match: usize,
}

impl Default for XlsxViewerState {
    fn default() -> Self {
        Self::new()
    }
}

impl XlsxViewerState {
    /// Creates an empty `.xlsx` viewer state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            workbook: None,
            active_sheet: 0,
            scroll_row: 0,
            scroll_col: 0,
            selected_row: 0,
            selected_col: 0,
            search_query: Zeroizing::new(String::with_capacity(264)),
            search_matches: Vec::new(),
            active_match: 0,
        }
    }

    /// Loads a parsed [`XlsxWorkbook`] after wiping any previous workbook from RAM.
    pub fn load(&mut self, wb: XlsxWorkbook) {
        self.wipe();
        self.workbook = Some(wb);
    }

    /// Immediately zeroizes all workbook cells and search state in RAM.
    pub fn wipe(&mut self) {
        if let Some(ref mut wb) = self.workbook {
            wb.wipe();
        }
        self.workbook = None;
        self.active_sheet = 0;
        self.scroll_row = 0;
        self.scroll_col = 0;
        self.selected_row = 0;
        self.selected_col = 0;
        self.search_query.zeroize();
        self.search_query.clear();
        self.search_matches.clear();
        self.active_match = 0;
    }

    /// Returns number of sheets in the active workbook.
    #[must_use]
    pub fn sheet_count(&self) -> usize {
        self.workbook.as_ref().map_or(0, |w| w.sheets.len())
    }

    /// Returns 0-based active sheet index.
    #[must_use]
    pub const fn active_sheet_index(&self) -> usize {
        self.active_sheet
    }

    /// Returns active sheet display name using the active GUI locale fallback for unnamed sheets.
    #[must_use]
    pub fn active_sheet_name(&self) -> &str {
        self.active_sheet_name_for_lang(crate::i18n_gui::active_lang())
    }

    /// Returns active sheet display name, resolving unnamed sheets in `lang` (`KB-15A-03`).
    #[must_use]
    pub fn active_sheet_name_for_lang(&self, lang: Lang) -> &str {
        self.workbook
            .as_ref()
            .and_then(|w| w.sheets.get(self.active_sheet))
            .map_or("—", |s| {
                if s.name.trim().is_empty() {
                    pccryptor_core::office_default_sheet_name(lang)
                } else {
                    s.name.as_str()
                }
            })
    }

    /// Returns `(row_count, col_count)` of the active sheet.
    #[must_use]
    pub fn active_sheet_dims(&self) -> (usize, usize) {
        self.workbook
            .as_ref()
            .and_then(|w| w.sheets.get(self.active_sheet))
            .map_or((0, 0), |s| (s.rows.len(), s.max_cols.max(1)))
    }

    /// Selects a worksheet by 0-based index and re-runs active search if open.
    pub fn select_sheet(&mut self, idx: usize) {
        let count = self.sheet_count();
        if count == 0 {
            return;
        }
        self.active_sheet = idx.min(count - 1);
        self.scroll_row = 0;
        self.scroll_col = 0;
        self.selected_row = 0;
        self.selected_col = 0;
        let q = Zeroizing::new(self.search_query.as_str().to_owned());
        self.set_search_query(&q);
    }

    /// Cycles to the next worksheet.
    pub fn next_sheet(&mut self) {
        let count = self.sheet_count();
        if count > 1 {
            self.select_sheet((self.active_sheet + 1) % count);
        }
    }

    /// Cycles to the previous worksheet.
    pub fn prev_sheet(&mut self) {
        let count = self.sheet_count();
        if count > 1 {
            let prev = if self.active_sheet == 0 {
                count - 1
            } else {
                self.active_sheet - 1
            };
            self.select_sheet(prev);
        }
    }

    /// Returns current vertical and horizontal scroll origins `(scroll_row, scroll_col)`.
    #[must_use]
    pub const fn scroll_pos(&self) -> (usize, usize) {
        (self.scroll_row, self.scroll_col)
    }

    /// Returns currently selected cell `(row, col)`.
    #[must_use]
    pub const fn selected_pos(&self) -> (usize, usize) {
        (self.selected_row, self.selected_col)
    }

    /// Computes how many whole rows and columns fit inside the XLSX grid viewport (`EXT-FINAL-13`).
    #[must_use]
    pub fn visible_grid_dims(viewport: RECT, dpi: u32) -> (usize, usize) {
        let vp_w = rect_w(viewport);
        let vp_h = rect_h(viewport);
        let tab_h = scale_px(XLSX_TAB_BAR_H, dpi);
        let hdr_h = scale_px(XLSX_HEADER_H, dpi);
        let row_h = scale_px(XLSX_ROW_H, dpi).max(1);
        let num_w = scale_px(XLSX_ROW_NUM_W, dpi);
        let col_w = scale_px(XLSX_COL_W, dpi).max(1);
        let vis_rows = usize::try_from((vp_h - tab_h - hdr_h).max(0) / row_h)
            .unwrap_or(1)
            .max(1);
        let vis_cols = usize::try_from((vp_w - num_w).max(0) / col_w)
            .unwrap_or(1)
            .max(1);
        (vis_rows, vis_cols)
    }

    /// Adjusts `scroll_row`/`scroll_col` so the selected cell stays visible within
    /// `(visible_rows, visible_cols)` and clamps viewport origins after resize (`EXT-FINAL-13`, `EXT-P2-08`).
    pub fn ensure_selected_visible(&mut self, visible_rows: usize, visible_cols: usize) {
        let (rows, cols) = self.active_sheet_dims();
        let vis_r = visible_rows.max(1);
        let vis_c = visible_cols.max(1);
        if self.selected_row < self.scroll_row {
            self.scroll_row = self.selected_row;
        } else if self.selected_row >= self.scroll_row.saturating_add(vis_r) {
            self.scroll_row = self.selected_row + 1 - vis_r;
        }
        if self.selected_col < self.scroll_col {
            self.scroll_col = self.selected_col;
        } else if self.selected_col >= self.scroll_col.saturating_add(vis_c) {
            self.scroll_col = self.selected_col + 1 - vis_c;
        }
        self.scroll_row = self.scroll_row.min(rows.saturating_sub(vis_r));
        self.scroll_col = self.scroll_col.min(cols.saturating_sub(vis_c));
    }

    /// Moves selected cell cursor by `(drow, dcol)` within active sheet bounds.
    pub fn move_selection(&mut self, drow: isize, dcol: isize) {
        let (rows, cols) = self.active_sheet_dims();
        if rows == 0 || cols == 0 {
            return;
        }
        self.selected_row = apply_signed_delta(self.selected_row, drow, rows - 1);
        self.selected_col = apply_signed_delta(self.selected_col, dcol, cols - 1);
        if self.selected_row < self.scroll_row {
            self.scroll_row = self.selected_row;
        }
        if self.selected_col < self.scroll_col {
            self.scroll_col = self.selected_col;
        }
    }

    /// Moves selected cell cursor by `(drow, dcol)` and keeps it inside the visible viewport (`EXT-FINAL-13`).
    pub fn move_selection_in_viewport(
        &mut self,
        drow: isize,
        dcol: isize,
        visible_rows: usize,
        visible_cols: usize,
    ) {
        self.move_selection(drow, dcol);
        self.ensure_selected_visible(visible_rows, visible_cols);
    }

    /// Scrolls the grid viewport by `(drow, dcol)`.
    pub fn scroll_by(&mut self, drow: isize, dcol: isize) {
        let (rows, cols) = self.active_sheet_dims();
        self.scroll_row = apply_signed_delta(self.scroll_row, drow, rows.saturating_sub(1));
        self.scroll_col = apply_signed_delta(self.scroll_col, dcol, cols.saturating_sub(1));
    }

    /// Returns Excel-style coordinate of the selected cell (e.g., `"B3"`).
    #[must_use]
    pub fn selected_cell_ref(&self) -> String {
        format!(
            "{}{}",
            excel_col_name(self.selected_col),
            self.selected_row + 1
        )
    }

    /// Extracts the selected cell text into `Zeroizing<String>` for Protected Clipboard copy.
    #[must_use]
    pub fn selected_cell_text(&self) -> Zeroizing<String> {
        let txt = self
            .workbook
            .as_ref()
            .and_then(|w| w.sheets.get(self.active_sheet))
            .and_then(|s| s.rows.get(self.selected_row))
            .and_then(|r| r.get(self.selected_col))
            .map_or("", |c| c.as_str());
        Zeroizing::new(txt.to_owned())
    }

    /// Searches all cells of the active sheet case-insensitively and highlights matches.
    pub fn set_search_query(&mut self, query: &str) {
        self.search_query.zeroize();
        self.search_query.clear();
        if query.len() > self.search_query.capacity() {
            self.search_query = Zeroizing::new(String::with_capacity(query.len().max(264)));
        }
        self.search_query.push_str(query);
        self.search_matches.clear();
        self.active_match = 0;

        if query.is_empty() {
            return;
        }
        let needle_len: usize = query
            .chars()
            .flat_map(char::to_lowercase)
            .map(char::len_utf8)
            .sum();
        let mut needle = Zeroizing::new(String::with_capacity(needle_len));
        for ch in query.chars() {
            for lc in ch.to_lowercase() {
                needle.push(lc);
            }
        }
        if let Some(sheet) = self
            .workbook
            .as_ref()
            .and_then(|w| w.sheets.get(self.active_sheet))
        {
            let max_cell_lower_len: usize = sheet
                .rows
                .iter()
                .flat_map(|row| row.iter())
                .map(|cell| {
                    cell.chars()
                        .flat_map(char::to_lowercase)
                        .map(char::len_utf8)
                        .sum()
                })
                .max()
                .unwrap_or(0);
            let mut cell_lower = Zeroizing::new(String::with_capacity(max_cell_lower_len));
            for (r_idx, row) in sheet.rows.iter().enumerate() {
                for (c_idx, cell) in row.iter().enumerate() {
                    cell_lower.clear();
                    for ch in cell.chars() {
                        for lc in ch.to_lowercase() {
                            cell_lower.push(lc);
                        }
                    }
                    if cell_lower.contains(needle.as_str()) {
                        self.search_matches.push((r_idx, c_idx));
                    }
                    cell_lower.zeroize();
                }
            }
        }
        if let Some(&(r, c)) = self.search_matches.first() {
            self.selected_row = r;
            self.selected_col = c;
            self.scroll_row = r;
            self.scroll_col = c;
        }
    }

    /// Advances to next search match on the active worksheet.
    pub fn next_search_match(&mut self) {
        if self.search_matches.is_empty() {
            return;
        }
        self.active_match = (self.active_match + 1) % self.search_matches.len();
        if let Some(&(r, c)) = self.search_matches.get(self.active_match) {
            self.selected_row = r;
            self.selected_col = c;
            self.scroll_row = r;
            self.scroll_col = c;
        }
    }

    /// Moves to previous search match on the active worksheet.
    pub fn prev_search_match(&mut self) {
        if self.search_matches.is_empty() {
            return;
        }
        self.active_match = if self.active_match == 0 {
            self.search_matches.len() - 1
        } else {
            self.active_match - 1
        };
        if let Some(&(r, c)) = self.search_matches.get(self.active_match) {
            self.selected_row = r;
            self.selected_col = c;
            self.scroll_row = r;
            self.scroll_col = c;
        }
    }

    /// Returns total matches on the active sheet.
    #[must_use]
    pub const fn search_match_count(&self) -> usize {
        self.search_matches.len()
    }

    /// Returns 0-based active search match index if any.
    #[must_use]
    pub const fn active_match_index(&self) -> Option<usize> {
        if self.search_matches.is_empty() {
            None
        } else {
            Some(self.active_match)
        }
    }

    /// Handles left-click inside the XLSX viewport (tab switch or cell selection).
    pub fn hit_test_click(&mut self, viewport: RECT, dpi: u32, x: i32, y: i32) -> bool {
        let local_x = x - viewport.left;
        let local_y = y - viewport.top;
        if local_x < 0 || local_y < 0 {
            return false;
        }
        let tab_h = scale_px(XLSX_TAB_BAR_H, dpi);
        if local_y < tab_h {
            let tab_w = scale_px(130, dpi);
            let idx = usize::try_from(local_x / tab_w.max(1)).unwrap_or(0);
            if idx < self.sheet_count() {
                self.select_sheet(idx);
                return true;
            }
            return false;
        }
        let hdr_h = scale_px(XLSX_HEADER_H, dpi);
        let row_h = scale_px(XLSX_ROW_H, dpi).max(1);
        let num_w = scale_px(XLSX_ROW_NUM_W, dpi);
        let col_w = scale_px(XLSX_COL_W, dpi).max(1);
        if local_y >= tab_h + hdr_h && local_x >= num_w {
            let r_off = usize::try_from((local_y - tab_h - hdr_h) / row_h).unwrap_or(0);
            let c_off = usize::try_from((local_x - num_w) / col_w).unwrap_or(0);
            let (rows, cols) = self.active_sheet_dims();
            if rows > 0 && cols > 0 {
                self.selected_row = (self.scroll_row + r_off).min(rows - 1);
                self.selected_col = (self.scroll_col + c_off).min(cols - 1);
                return true;
            }
        }
        false
    }
}

impl Drop for XlsxViewerState {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Interactive in-memory `.zip` archive browser state (`0` bytes extracted to disk).
pub struct ZipBrowserState {
    raw_zip: LockedBytes,
    entries: Vec<ZipEntryMeta>,
    /// Exact index of each visible entry inside `SecureZipArchive::entries()` (`CRT-31`).
    archive_indices: Vec<usize>,
    selected_idx: usize,
    scroll_row: usize,
    archive_name: Zeroizing<String>,
    active_entry_name: Option<Zeroizing<String>>,
}

impl Default for ZipBrowserState {
    fn default() -> Self {
        Self::new()
    }
}

impl ZipBrowserState {
    /// Creates an empty ZIP browser state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            raw_zip: LockedBytes::new_zeroed(0),
            entries: Vec::new(),
            archive_indices: Vec::new(),
            selected_idx: 0,
            scroll_row: 0,
            archive_name: Zeroizing::new(String::new()),
            active_entry_name: None,
        }
    }

    /// Loads decrypted ZIP bytes into `VirtualLock`-backed RAM and validates all `CR-003` rules.
    ///
    /// # Errors
    /// Returns a sanitized localized error message if the ZIP is corrupted or trips `CR-003` limits.
    pub fn load_from_bytes_for_lang(
        &mut self,
        raw: &[u8],
        archive_name: &str,
        lang: Lang,
    ) -> Result<(), String> {
        self.wipe();
        let archive = SecureZipArchive::parse(raw, ZipLimits::default())
            .map_err(|e| String::from(viewer_ui::format_zip_error(&e, lang)))?;
        let mut entries = Vec::new();
        let mut archive_indices = Vec::new();
        for (orig_idx, entry) in archive.entries().iter().enumerate() {
            if !entry.is_dir {
                entries.push(entry.clone());
                archive_indices.push(orig_idx);
            }
        }
        self.raw_zip = LockedBytes::from_slice(raw);
        self.entries = entries;
        self.archive_indices = archive_indices;
        self.selected_idx = 0;
        self.scroll_row = 0;
        self.archive_name = Zeroizing::new(archive_name.to_owned());
        self.active_entry_name = None;
        Ok(())
    }

    /// Loads decrypted ZIP bytes using the active GUI locale.
    ///
    /// # Errors
    /// Returns a sanitized localized error message if the ZIP is corrupted or trips `CR-003` limits.
    pub fn load_from_bytes(&mut self, raw: &[u8], archive_name: &str) -> Result<(), String> {
        self.load_from_bytes_for_lang(raw, archive_name, active_lang())
    }

    /// Immediately zeroizes the in-memory ZIP container and resets browser state.
    pub fn wipe(&mut self) {
        self.raw_zip.zeroize_in_place();
        self.raw_zip = LockedBytes::new_zeroed(0);
        for entry in &mut self.entries {
            entry.name.zeroize();
        }
        self.entries.clear();
        self.archive_indices.clear();
        self.selected_idx = 0;
        self.scroll_row = 0;
        self.archive_name.zeroize();
        self.archive_name.clear();
        if let Some(ref mut active) = self.active_entry_name {
            active.zeroize();
        }
        self.active_entry_name = None;
    }

    /// Returns `true` when an archive is currently loaded in RAM.
    #[must_use]
    pub const fn is_loaded(&self) -> bool {
        !self.raw_zip.is_empty()
    }

    /// Returns `true` when the viewer is currently inspecting an extracted entry inside this ZIP.
    #[must_use]
    pub const fn is_viewing_entry(&self) -> bool {
        self.active_entry_name.is_some()
    }

    /// Returns active inner entry name when viewing an entry from the archive.
    #[must_use]
    pub fn active_entry_name(&self) -> Option<&str> {
        self.active_entry_name.as_deref().map(String::as_str)
    }

    /// Marks returning from inner entry view back to archive listing.
    pub fn clear_active_entry(&mut self) {
        if let Some(ref mut active) = self.active_entry_name {
            active.zeroize();
        }
        self.active_entry_name = None;
    }

    /// Returns non-directory entries inside the archive.
    #[must_use]
    pub fn entries(&self) -> &[ZipEntryMeta] {
        &self.entries
    }

    /// Returns the currently highlighted entry index.
    #[must_use]
    pub const fn selected_index(&self) -> usize {
        self.selected_idx
    }

    /// Returns the first visible entry index (`scroll_row`).
    #[must_use]
    pub const fn scroll_row(&self) -> usize {
        self.scroll_row
    }

    /// Computes how many whole ZIP rows fit inside `viewport` at `dpi` (`EXT-FINAL-13`).
    #[must_use]
    pub fn visible_rows_for_viewport(viewport: RECT, dpi: u32) -> usize {
        let vp_h = rect_h(viewport);
        let hdr_h = scale_px(ZIP_HEADER_H, dpi);
        let row_h = scale_px(ZIP_ROW_H, dpi).max(1);
        usize::try_from((vp_h - hdr_h).max(0) / row_h)
            .unwrap_or(1)
            .max(1)
    }

    /// Ensures `selected_idx` is visible within `visible_rows` (`EXT-FINAL-13`).
    pub fn ensure_selected_visible(&mut self, visible_rows: usize) {
        if self.entries.is_empty() {
            self.scroll_row = 0;
            return;
        }
        let vis = visible_rows.max(1);
        let max_scroll = self.entries.len().saturating_sub(vis);
        if self.selected_idx < self.scroll_row {
            self.scroll_row = self.selected_idx;
        } else if self.selected_idx >= self.scroll_row.saturating_add(vis) {
            self.scroll_row = self.selected_idx + 1 - vis;
        }
        self.scroll_row = self.scroll_row.min(max_scroll);
    }

    /// Scrolls the ZIP viewport by `delta` rows without leaving the list bounds (`EXT-FINAL-13`).
    pub fn scroll_by(&mut self, delta: isize, visible_rows: usize) {
        if self.entries.is_empty() {
            self.scroll_row = 0;
            return;
        }
        let vis = visible_rows.max(1);
        let max_scroll = self.entries.len().saturating_sub(vis);
        self.scroll_row = apply_signed_delta(self.scroll_row, delta, max_scroll);
    }

    /// Returns the currently highlighted entry metadata.
    #[must_use]
    pub fn selected_entry(&self) -> Option<&ZipEntryMeta> {
        self.entries.get(self.selected_idx)
    }

    /// Moves selection up/down by `delta`.
    pub fn move_selection(&mut self, delta: isize) {
        if self.entries.is_empty() {
            return;
        }
        self.selected_idx = apply_signed_delta(self.selected_idx, delta, self.entries.len() - 1);
        if self.selected_idx < self.scroll_row {
            self.scroll_row = self.selected_idx;
        }
    }

    /// Moves selection up/down by `delta` and scrolls viewport so selection stays visible (`EXT-FINAL-13`).
    pub fn move_selection_in_viewport(&mut self, delta: isize, visible_rows: usize) {
        self.move_selection(delta);
        self.ensure_selected_visible(visible_rows);
    }

    /// Extracts entry at `index` strictly into `VirtualLock`-backed [`LockedBytes`] (`0` disk).
    ///
    /// # Errors
    /// Returns a localized error string on corruption or `CR-003` rejection.
    pub fn extract_entry_at_for_lang(
        &mut self,
        index: usize,
        lang: Lang,
    ) -> Result<(Zeroizing<String>, LockedBytes), String> {
        let (Some(entry_name), Some(&orig_idx)) = (
            self.entries
                .get(index)
                .map(|m| Zeroizing::new(m.name.clone())),
            self.archive_indices.get(index),
        ) else {
            return Err(String::from(viewer_ui::zip_err_entry_not_found_short(lang)));
        };
        let archive = SecureZipArchive::parse(self.raw_zip.as_bytes(), ZipLimits::default())
            .map_err(|e| String::from(viewer_ui::format_zip_error(&e, lang)))?;
        let locked = archive
            .read_entry_bytes(orig_idx)
            .map_err(|e| String::from(viewer_ui::format_zip_error(&e, lang)))?;
        self.selected_idx = index;
        self.active_entry_name = Some(Zeroizing::new(entry_name.as_str().to_owned()));
        Ok((entry_name, locked))
    }

    /// # Errors
    /// Returns a localized error string on corruption or `CR-003` rejection.
    pub fn extract_entry_at(
        &mut self,
        index: usize,
    ) -> Result<(Zeroizing<String>, LockedBytes), String> {
        self.extract_entry_at_for_lang(index, active_lang())
    }

    /// Extracts the currently selected archive entry into locked RAM using `lang`.
    ///
    /// # Errors
    /// Returns a localized error string if extraction fails.
    pub fn extract_selected_for_lang(
        &mut self,
        lang: Lang,
    ) -> Result<(Zeroizing<String>, LockedBytes), String> {
        self.extract_entry_at_for_lang(self.selected_idx, lang)
    }

    /// Extracts the currently selected archive entry into locked RAM.
    ///
    /// # Errors
    /// Returns a localized error string if extraction fails.
    pub fn extract_selected(&mut self) -> Result<(Zeroizing<String>, LockedBytes), String> {
        self.extract_selected_for_lang(active_lang())
    }

    /// Returns the entry index clicked in the ZIP list viewport, updating selection.
    pub fn hit_test_click(&mut self, viewport: RECT, dpi: u32, y: i32) -> Option<usize> {
        let local_y = y - viewport.top;
        let hdr_h = scale_px(ZIP_HEADER_H, dpi);
        let row_h = scale_px(ZIP_ROW_H, dpi).max(1);
        if local_y < hdr_h {
            return None;
        }
        let idx = self.scroll_row + usize::try_from((local_y - hdr_h) / row_h).unwrap_or(0);
        if idx < self.entries.len() {
            self.selected_idx = idx;
            Some(idx)
        } else {
            None
        }
    }
}

impl Drop for ZipBrowserState {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Interactive in-memory `.pptx` presentation state (slide navigation + speaker notes + embedded images).
pub struct PptxViewerState {
    presentation: Option<PptxPresentation>,
    current_slide: usize,
    active_image_idx: usize,
    pub embedded_image: ImageViewerState,
}

impl Default for PptxViewerState {
    fn default() -> Self {
        Self::new()
    }
}

impl PptxViewerState {
    /// Creates an empty `.pptx` viewer state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            presentation: None,
            current_slide: 0,
            active_image_idx: 0,
            embedded_image: ImageViewerState::new(),
        }
    }

    /// Loads a parsed [`PptxPresentation`] and decodes the first embedded image of slide 1 if present.
    pub fn load(&mut self, pres: PptxPresentation) {
        self.wipe();
        self.presentation = Some(pres);
        self.load_slide_image(0);
    }

    /// Immediately zeroizes all slide text, notes, and embedded pixel buffers from RAM.
    pub fn wipe(&mut self) {
        self.embedded_image.wipe();
        if let Some(ref mut p) = self.presentation {
            p.wipe();
        }
        self.presentation = None;
        self.current_slide = 0;
        self.active_image_idx = 0;
    }

    /// Returns total number of slides.
    #[must_use]
    pub fn slide_count(&self) -> usize {
        self.presentation.as_ref().map_or(0, |p| p.slides.len())
    }

    /// Returns 0-based active slide index.
    #[must_use]
    pub const fn current_slide_index(&self) -> usize {
        self.current_slide
    }

    /// Formats the active slide (title, bullets, speaker notes) into zeroizing UTF-8 text in `lang`.
    #[must_use]
    pub fn current_slide_text_for_lang(&self, lang: Lang) -> Zeroizing<String> {
        let total = self.slide_count();
        self.presentation
            .as_ref()
            .and_then(|p| p.slides.get(self.current_slide))
            .map_or_else(
                || Zeroizing::new(String::from(viewer_ui::pptx_no_slides(lang))),
                |s| s.to_formatted_text_for_lang(total, lang),
            )
    }

    /// Formats the active slide (title, bullets, speaker notes) using the active GUI locale.
    #[must_use]
    pub fn current_slide_text(&self) -> Zeroizing<String> {
        self.current_slide_text_for_lang(active_lang())
    }

    /// Advances to the next slide, wiping previous embedded image pixels first.
    pub fn next_slide(&mut self) -> bool {
        let count = self.slide_count();
        if self.current_slide + 1 >= count {
            return false;
        }
        self.current_slide += 1;
        self.load_slide_image(0);
        true
    }

    /// Moves to the previous slide, wiping previous embedded image pixels first.
    pub fn prev_slide(&mut self) -> bool {
        if self.current_slide == 0 {
            return false;
        }
        self.current_slide -= 1;
        self.load_slide_image(0);
        true
    }

    fn load_slide_image(&mut self, img_idx: usize) {
        self.embedded_image.wipe();
        self.active_image_idx = img_idx;
        if let Some(img) = self
            .presentation
            .as_ref()
            .and_then(|p| p.slides.get(self.current_slide))
            .and_then(|s| s.images.get(img_idx))
        {
            let _ = self.embedded_image.load_from_memory(&img.bytes);
        }
    }
}

impl Drop for PptxViewerState {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Interactive in-memory `.docx` companion state holding embedded raster image previews.
pub struct DocxViewerState {
    doc: Option<DocxDocument>,
    active_image_idx: usize,
    pub embedded_image: ImageViewerState,
}

impl Default for DocxViewerState {
    fn default() -> Self {
        Self::new()
    }
}

impl DocxViewerState {
    /// Creates an empty `.docx` companion state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            doc: None,
            active_image_idx: 0,
            embedded_image: ImageViewerState::new(),
        }
    }

    /// Loads a parsed [`DocxDocument`] and decodes its first embedded image if present.
    pub fn load_for_lang(&mut self, doc: DocxDocument, lang: Lang) -> Zeroizing<String> {
        self.wipe();
        let formatted = doc.to_formatted_text_for_lang(lang);
        if let Some(first) = doc.images.first() {
            let _ = self
                .embedded_image
                .load_from_memory_for_lang(&first.bytes, lang);
        }
        self.doc = Some(doc);
        formatted
    }

    /// Formats the currently loaded `.docx` document in `lang` (for live language switches).
    #[must_use]
    pub fn formatted_text_for_lang(&self, lang: Lang) -> Option<Zeroizing<String>> {
        self.doc
            .as_ref()
            .map(|d| d.to_formatted_text_for_lang(lang))
    }

    /// Loads a parsed [`DocxDocument`] using the active GUI locale.
    pub fn load(&mut self, doc: DocxDocument) -> Zeroizing<String> {
        self.load_for_lang(doc, active_lang())
    }

    /// Immediately zeroizes all `.docx` blocks and embedded image pixel buffers.
    pub fn wipe(&mut self) {
        self.embedded_image.wipe();
        if let Some(ref mut d) = self.doc {
            d.wipe();
        }
        self.doc = None;
        self.active_image_idx = 0;
    }

    /// Returns number of embedded images in the `.docx` document.
    #[must_use]
    pub fn image_count(&self) -> usize {
        self.doc.as_ref().map_or(0, |d| d.images.len())
    }

    /// Cycles to the next embedded image if the document contains multiple images.
    pub fn next_image(&mut self) {
        let count = self.image_count();
        if count <= 1 {
            return;
        }
        self.active_image_idx = (self.active_image_idx + 1) % count;
        self.embedded_image.wipe();
        if let Some(img) = self
            .doc
            .as_ref()
            .and_then(|d| d.images.get(self.active_image_idx))
        {
            let _ = self.embedded_image.load_from_memory(&img.bytes);
        }
    }
}

impl Drop for DocxViewerState {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// # Safety
/// `mem_dc` must be a valid GDI memory device context and `theme` fonts must be live.
unsafe fn paint_xlsx_sheet_tabs(
    mem_dc: HDC,
    vp_w: i32,
    tab_h: i32,
    state: &XlsxViewerState,
    theme: &ThemeResources,
) {
    let p = &theme.palette;
    fill_rect_color(mem_dc, rect_xywh(0, 0, vp_w, tab_h), p.secondary_bg);
    if let Some(ref wb) = state.workbook {
        let tab_w = scale_px(130, theme.dpi);
        for (idx, sheet) in wb.sheets.iter().enumerate() {
            let x = i32::try_from(idx).unwrap_or(0).saturating_mul(tab_w);
            if x >= vp_w {
                break;
            }
            let trc = rect_xywh(x, 0, tab_w - 2, tab_h);
            let is_active = idx == state.active_sheet;
            fill_rect_color(mem_dc, trc, if is_active { p.accent } else { p.card_bg });
            let fg = if is_active {
                p.text_on_accent
            } else {
                p.text_primary
            };
            let display_name = if sheet.name.trim().is_empty() {
                pccryptor_core::office_default_sheet_name(theme.lang)
            } else {
                sheet.name.as_str()
            };
            draw_cell_text(mem_dc, trc, display_name, theme.font_small, fg, 6);
        }
    }
}

/// Paints the `.xlsx` multi-sheet grid using a double-buffered 32-bpp DIB scrubbed to zero after `BitBlt`.
///
/// # Safety
/// Caller must pass a valid Win32 `HDC` from `BeginPaint`.
pub unsafe fn paint_xlsx_grid(
    hdc: HDC,
    viewport: RECT,
    state: &XlsxViewerState,
    theme: &ThemeResources,
    mono_font: HFONT,
) {
    paint_scrubbed_dib(
        hdc,
        viewport,
        theme.palette.input_bg,
        |mem_dc, vp_w, vp_h| {
            let p = &theme.palette;
            let _ = SetBkMode(mem_dc, i32::try_from(TRANSPARENT).unwrap_or(1));
            let tab_h = scale_px(XLSX_TAB_BAR_H, theme.dpi);
            let hdr_h = scale_px(XLSX_HEADER_H, theme.dpi);
            let row_h = scale_px(XLSX_ROW_H, theme.dpi).max(1);
            let num_w = scale_px(XLSX_ROW_NUM_W, theme.dpi);
            let col_w = scale_px(XLSX_COL_W, theme.dpi).max(1);

            // 1. Sheet tab strip.
            paint_xlsx_sheet_tabs(mem_dc, vp_w, tab_h, state, theme);

            // 2. Column headers & grid cells.
            let Some(sheet) = state
                .workbook
                .as_ref()
                .and_then(|w| w.sheets.get(state.active_sheet))
            else {
                return;
            };

            let header_y = tab_h;
            fill_rect_color(mem_dc, rect_xywh(0, header_y, vp_w, hdr_h), p.card_bg);
            let vis_cols = usize::try_from((vp_w - num_w).max(0) / col_w + 1).unwrap_or(1);
            let vis_rows = usize::try_from((vp_h - tab_h - hdr_h).max(0) / row_h + 1).unwrap_or(1);

            for c_off in 0..vis_cols {
                let col_idx = state.scroll_col + c_off;
                let cx = num_w + i32::try_from(c_off).unwrap_or(0).saturating_mul(col_w);
                if cx >= vp_w {
                    break;
                }
                let hrc = rect_xywh(cx, header_y, col_w, hdr_h);
                draw_cell_text(
                    mem_dc,
                    hrc,
                    &excel_col_name(col_idx),
                    theme.font_small,
                    p.text_muted,
                    6,
                );
            }

            let grid_pen = CreatePen(PS_SOLID, 1, p.border);
            let old_pen = SelectObject(mem_dc, grid_pen.cast());

            for r_off in 0..vis_rows {
                let row_idx = state.scroll_row + r_off;
                let ry = header_y + hdr_h + i32::try_from(r_off).unwrap_or(0).saturating_mul(row_h);
                if ry >= vp_h {
                    break;
                }
                let nrc = rect_xywh(0, ry, num_w, row_h);
                fill_rect_color(mem_dc, nrc, p.card_bg);
                draw_cell_text(
                    mem_dc,
                    nrc,
                    &(row_idx + 1).to_string(),
                    theme.font_small,
                    p.text_muted,
                    6,
                );

                for c_off in 0..vis_cols {
                    let col_idx = state.scroll_col + c_off;
                    let cx = num_w + i32::try_from(c_off).unwrap_or(0).saturating_mul(col_w);
                    if cx >= vp_w {
                        break;
                    }
                    let crc = rect_xywh(cx, ry, col_w, row_h);
                    let is_sel = row_idx == state.selected_row && col_idx == state.selected_col;
                    let is_match = state.search_matches.contains(&(row_idx, col_idx));
                    if is_sel {
                        fill_rect_color(mem_dc, crc, p.selection_bg);
                    } else if is_match {
                        fill_rect_color(mem_dc, crc, p.warning_bg);
                    }

                    let val = sheet
                        .rows
                        .get(row_idx)
                        .and_then(|r| r.get(col_idx))
                        .map_or("", |c| c.as_str());
                    if !val.is_empty() {
                        draw_cell_text(mem_dc, crc, val, mono_font, p.text_primary, 6);
                    }
                    let _ = MoveToEx(mem_dc, cx, ry, ptr::null_mut());
                    let _ = LineTo(mem_dc, cx, ry + row_h);
                }
                let _ = MoveToEx(mem_dc, 0, ry, ptr::null_mut());
                let _ = LineTo(mem_dc, vp_w, ry);
            }

            let _ = SelectObject(mem_dc, old_pen);
            if !grid_pen.is_null() {
                let _ = DeleteObject(grid_pen.cast());
            }
        },
    );
}

/// Paints the `.zip` in-memory archive browser using a scrubbed 32-bpp DIB section.
///
/// # Safety
/// Caller must pass a valid Win32 `HDC` from `BeginPaint`.
pub unsafe fn paint_zip_browser(
    hdc: HDC,
    viewport: RECT,
    state: &ZipBrowserState,
    theme: &ThemeResources,
    mono_font: HFONT,
) {
    paint_scrubbed_dib(
        hdc,
        viewport,
        theme.palette.input_bg,
        |mem_dc, vp_w, vp_h| {
            let p = &theme.palette;
            let _ = SetBkMode(mem_dc, i32::try_from(TRANSPARENT).unwrap_or(1));
            let hdr_h = scale_px(ZIP_HEADER_H, theme.dpi);
            let row_h = scale_px(ZIP_ROW_H, theme.dpi).max(1);

            fill_rect_color(mem_dc, rect_xywh(0, 0, vp_w, hdr_h), p.card_bg);
            let lang = theme.lang;
            let files_label = format_files_count(state.entries.len() as u64, lang);
            let hdr_p1 = viewer_ui::zip_hdr_prefix(lang);
            let hdr_p2 = if matches!(lang, Lang::ZhCn | Lang::Ja) {
                "（"
            } else {
                "  ("
            };
            let hdr_p4 = viewer_ui::zip_hdr_suffix(lang);
            let hdr_cap = hdr_p1.len()
                + state.archive_name.len()
                + hdr_p2.len()
                + files_label.len()
                + hdr_p4.len();
            let mut hdr_text = Zeroizing::new(String::with_capacity(hdr_cap));
            hdr_text.push_str(hdr_p1);
            hdr_text.push_str(&state.archive_name);
            hdr_text.push_str(hdr_p2);
            hdr_text.push_str(&files_label);
            hdr_text.push_str(hdr_p4);
            draw_cell_text(
                mem_dc,
                rect_xywh(0, 0, vp_w, hdr_h),
                &hdr_text,
                theme.font_small,
                p.text_primary,
                10,
            );

            let vis_rows = usize::try_from((vp_h - hdr_h).max(0) / row_h + 1).unwrap_or(1);
            for off in 0..vis_rows {
                let idx = state.scroll_row + off;
                let Some(entry) = state.entries.get(idx) else {
                    break;
                };
                let ry = hdr_h + i32::try_from(off).unwrap_or(0).saturating_mul(row_h);
                if ry >= vp_h {
                    break;
                }
                let rrc = rect_xywh(0, ry, vp_w, row_h);
                let is_sel = idx == state.selected_idx;
                if is_sel {
                    fill_rect_color(mem_dc, rrc, p.selection_bg);
                } else if off % 2 == 1 {
                    fill_rect_color(mem_dc, rrc, p.card_bg);
                }
                let uncomp_s = format_bytes(entry.uncompressed_size, lang);
                let comp_s = format_bytes(entry.compressed_size, lang);
                let pad_spaces = 56usize.saturating_sub(entry.name.chars().count());
                let mid1 = "   ";
                let mid2 = viewer_ui::zip_compressed_prefix(lang);
                let mid3 = if matches!(lang, Lang::ZhCn | Lang::Ja) {
                    "）"
                } else {
                    ")"
                };
                let label_cap = entry.name.len()
                    + pad_spaces
                    + mid1.len()
                    + uncomp_s.len()
                    + mid2.len()
                    + comp_s.len()
                    + mid3.len();
                let mut label = Zeroizing::new(String::with_capacity(label_cap));
                label.push_str(&entry.name);
                for _ in 0..pad_spaces {
                    label.push(' ');
                }
                label.push_str(mid1);
                label.push_str(&uncomp_s);
                label.push_str(mid2);
                label.push_str(&comp_s);
                label.push_str(mid3);
                draw_cell_text(mem_dc, rrc, &label, mono_font, p.text_primary, 12);
            }
        },
    );
}

/// # Safety
/// `hdc` must be a valid GDI device context from `BeginPaint`; DIB pixels are zeroized on drop.
unsafe fn paint_scrubbed_dib<F>(hdc: HDC, viewport: RECT, bg_color: u32, draw_fn: F)
where
    F: FnOnce(HDC, i32, i32),
{
    let vp_w = rect_w(viewport);
    let vp_h = rect_h(viewport);
    if vp_w <= 0 || vp_h <= 0 {
        return;
    }

    // SAFETY: `ScrubbedDib` creates a 32-bpp DIB section and zeroizes pixels + frees GDI handles on drop (`CRT-32`).
    let Some(mut dib) = (unsafe { ScrubbedDib::new(hdc, vp_w, vp_h) }) else {
        return;
    };
    let mem_dc = dib.hdc();
    // SAFETY: `mem_dc` is live for the entire lifetime of `dib`.
    unsafe {
        fill_rect_color(mem_dc, rect_xywh(0, 0, vp_w, vp_h), bg_color);
    }
    draw_fn(mem_dc, vp_w, vp_h);
    // SAFETY: `hdc` is caller-guaranteed valid; `dib` flushes GDI and zeroizes pixels on drop.
    unsafe {
        dib.present_to(hdc, viewport.left, viewport.top);
    }
}

/// # Safety
/// `hdc` must be a valid GDI device context owned by the active paint cycle.
unsafe fn fill_rect_color(hdc: HDC, rc: RECT, color: u32) {
    let brush = CreateSolidBrush(color);
    if !brush.is_null() {
        let _ = FillRect(hdc, ptr::from_ref(&rc), brush);
        let _ = DeleteObject(brush.cast());
    }
}

/// # Safety
/// `hdc` must be a valid GDI device context and `font` a live `HFONT`.
unsafe fn draw_cell_text(hdc: HDC, mut rc: RECT, text: &str, font: HFONT, color: u32, pad_x: i32) {
    rc.left += pad_x;
    rc.right -= pad_x;
    draw_zeroizing_single_line(hdc, rc, text, font, color, TextHAlign::Left);
}

fn apply_signed_delta(cur: usize, delta: isize, max_val: usize) -> usize {
    if delta < 0 {
        cur.saturating_sub(delta.unsigned_abs()).min(max_val)
    } else {
        cur.saturating_add(delta.unsigned_abs()).min(max_val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext_p2_08_apply_signed_delta_and_zip_xlsx_resize_clamping() {
        // Negative delta MUST also clamp to `max_val` when `cur > max_val` after viewport growth.
        assert_eq!(apply_signed_delta(20, -1, 5), 5);
        assert_eq!(apply_signed_delta(20, 0, 5), 5);
        assert_eq!(apply_signed_delta(3, -10, 5), 0);
        assert_eq!(apply_signed_delta(3, 10, 5), 5);

        // ZipBrowserState: scrolled down in a small viewport (vis=4), then resized to vis=18.
        let mut zip_files: Vec<(String, Vec<u8>)> = Vec::new();
        for idx in 0..20usize {
            zip_files.push((format!("file_{idx:02}.txt"), b"hi".to_vec()));
        }
        let zip_refs: Vec<(&str, &[u8])> = zip_files
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let raw_zip =
            pccryptor_core::build_zip_in_memory(&zip_refs, false).expect("build zip in memory");
        let mut zb = ZipBrowserState::new();
        zb.load_from_bytes(&raw_zip, "test.zip").expect("load zip");
        zb.scroll_by(16, 4);
        assert_eq!(zb.scroll_row(), 16);

        // Viewport expands to 18 visible rows (max_scroll = 20 - 18 = 2).
        zb.scroll_by(0, 18);
        assert_eq!(
            zb.scroll_row(),
            2,
            "EXT-P2-08: scroll_by(0, vis_rows) must re-clamp stale scroll_row after maximize"
        );
        // Even without prior re-clamp, scrolling up from stale 16 with vis=18 must clamp to <= 2.
        zb.scroll_by(16, 4);
        zb.scroll_by(-1, 18);
        assert_eq!(
            zb.scroll_row(),
            2,
            "EXT-P2-08: negative scroll delta must clamp to new max_scroll"
        );

        // XlsxViewerState: ensure_selected_visible re-clamps scroll origin on viewport growth.
        let mut xlsx = XlsxViewerState::new();
        xlsx.workbook = Some(pccryptor_core::XlsxWorkbook {
            sheets: vec![pccryptor_core::XlsxSheet {
                name: Zeroizing::new(String::from("Sheet1")),
                rows: (0..20)
                    .map(|r| {
                        vec![
                            Zeroizing::new(format!("R{r}C0")),
                            Zeroizing::new(format!("R{r}C1")),
                            Zeroizing::new(format!("R{r}C2")),
                        ]
                    })
                    .collect(),
                max_cols: 3,
            }],
        });
        xlsx.scroll_by(12, 1);
        xlsx.move_selection_in_viewport(14, 1, 5, 2);
        assert!(xlsx.scroll_pos().0 >= 10);
        // Maximize viewport so all 20 rows and 3 cols fit -> scroll origin clamps back to (0, 0).
        xlsx.ensure_selected_visible(25, 10);
        assert_eq!(
            xlsx.scroll_pos(),
            (0, 0),
            "EXT-P2-08: XLSX ensure_selected_visible must clamp scroll origin on viewport growth"
        );
    }

    #[test]
    fn kb_15a_03_unnamed_xlsx_sheet_localizes_all_8_locales_zero_cyrillic() {
        let mut xlsx = XlsxViewerState::new();
        xlsx.load(pccryptor_core::XlsxWorkbook {
            sheets: vec![
                pccryptor_core::XlsxSheet {
                    name: Zeroizing::new(String::new()),
                    rows: vec![vec![Zeroizing::new(String::from("A1"))]],
                    max_cols: 1,
                },
                pccryptor_core::XlsxSheet {
                    name: Zeroizing::new(String::from("   ")),
                    rows: vec![vec![Zeroizing::new(String::from("B1"))]],
                    max_cols: 1,
                },
                pccryptor_core::XlsxSheet {
                    name: Zeroizing::new(String::from("Budget2026")),
                    rows: vec![vec![Zeroizing::new(String::from("C1"))]],
                    max_cols: 1,
                },
            ],
        });

        for &lang in &pccryptor_core::ALL_LANGS {
            let expected = pccryptor_core::office_default_sheet_name(lang);
            assert!(!expected.trim().is_empty());
            if lang != Lang::Ru {
                assert!(
                    !expected
                        .chars()
                        .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c)),
                    "KB-15A-03 Cyrillic leak in default sheet name for {lang:?}: {expected:?}"
                );
            }
            xlsx.select_sheet(0);
            assert_eq!(xlsx.active_sheet_name_for_lang(lang), expected);
            xlsx.select_sheet(1);
            assert_eq!(xlsx.active_sheet_name_for_lang(lang), expected);
            xlsx.select_sheet(2);
            assert_eq!(xlsx.active_sheet_name_for_lang(lang), "Budget2026");
        }
    }
}
