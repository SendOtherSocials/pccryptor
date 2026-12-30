use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use pccryptor_core::{
    audit_vault_path, ssd_wear_leveling_notice, verify_file, AgeX25519Identity, Lang, LockedBytes,
    PqVault, VaultAuditCredentials, VaultAuditSummary, DEFAULT_VIEWER_MAX_RAM_BYTES,
};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VK_BACK, VK_ESCAPE, VK_RETURN, VK_SPACE};
use zeroize::{Zeroize, Zeroizing};

use crate::explorer_state::SessionKeyring;
use crate::fluent_dib::ScrubbedDib;
use crate::fluent_icons::{draw_icon, FluentIcon};
use crate::fluent_widgets::{
    draw_zeroizing_text_single, inset_rect, paint_elevated_card_shell, paint_fluent_button_bg,
    pt_in_rect, FluentAlign, FluentBtnState, FluentBtnVariant,
};
use crate::i18n_gui::{active_lang, errors_ui, explorer_ui};
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::theme::{scale_px, ThemeResources};

const MAX_INPUT_NAME_BYTES: usize = 200;

/// Purpose of the custom zero-trace DIB [`TextInputOverlay`] (`0` Win32 `EDIT`/`RichEdit`).
#[derive(Clone)]
pub enum TextInputPurpose {
    NewRamTxt,
    CreateFolder,
    RenameDiskItem { source_path: PathBuf },
    CreateZipVault { sources: Vec<PathBuf> },
}

/// Action returned by [`TextInputOverlay`] keyboard/mouse handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextInputCommand {
    None,
    Redraw,
    Submit,
    Cancel,
}

/// Deterministic zero-allocation static line wrapper for custom DIB modal overlays (`BLK-08A`).
///
/// Splits `text` cleanly at explicit `" — "` clause breaks or word boundaries so no line exceeds
/// `max_chars` Unicode scalar values (up to 3 lines), ensuring `handle_click` and `paint` always
/// share identical geometry without heap allocation or `HDC` dependence.
#[must_use]
pub fn wrap_overlay_lines(text: &str, max_chars: usize) -> ([&str; 3], usize) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (["", "", ""], 0);
    }
    let limit = max_chars.max(16);
    if trimmed.chars().count() <= limit {
        return ([trimmed, "", ""], 1);
    }

    // Prefer clean split on `" — "` when both halves fit within `limit`.
    if let Some((left, right)) = trimmed.split_once(" — ") {
        let l = left.trim();
        let r = right.trim();
        if !l.is_empty()
            && !r.is_empty()
            && l.chars().count() <= limit
            && r.chars().count() <= limit
        {
            return ([l, r, ""], 2);
        }
    }

    let mut out = ["", "", ""];
    let mut count = 0usize;
    let mut rest = trimmed;
    while !rest.is_empty() && count < 3 {
        if count == 2 || rest.chars().count() <= limit {
            if let Some(slot) = out.get_mut(count) {
                *slot = rest;
                count += 1;
            }
            break;
        }
        let split_at = find_wrap_byte_index(rest, limit);
        let head = rest.get(..split_at).unwrap_or(rest).trim_end();
        let tail = rest.get(split_at..).unwrap_or("").trim_start();
        if head.is_empty() {
            if let Some(slot) = out.get_mut(count) {
                *slot = rest;
                count += 1;
            }
            break;
        }
        if let Some(slot) = out.get_mut(count) {
            *slot = head;
            count += 1;
        }
        rest = tail;
    }
    (out, count)
}

fn find_wrap_byte_index(s: &str, max_chars: usize) -> usize {
    let mut last_space: Option<usize> = None;
    let mut cutoff_byte = s.len();
    for (seen, (byte_idx, ch)) in s.char_indices().enumerate() {
        if seen > max_chars {
            cutoff_byte = byte_idx;
            break;
        }
        if ch.is_whitespace() && seen > 0 {
            last_space = Some(byte_idx);
        }
    }
    last_space.unwrap_or(cutoff_byte)
}

/// Dynamically computed DPI-scaled layout of [`TextInputOverlay`] (`BLK-08A`).
#[derive(Clone, Copy)]
pub struct TextInputLayout {
    pub card: RECT,
    pub pad: i32,
    pub title: RECT,
    pub hint_lines: [RECT; 3],
    pub hint_line_count: usize,
    pub field: RECT,
    pub btn_ok: RECT,
    pub btn_cancel: RECT,
}

/// Custom scrubbed-DIB single-line text input overlay backed by `Zeroizing<String>` (`BLK-07C`).
pub struct TextInputOverlay {
    title_ru: &'static str,
    hint_ru: &'static str,
    buffer: Zeroizing<String>,
    purpose: TextInputPurpose,
}

impl TextInputOverlay {
    /// Creates a new custom text input overlay with optional prefilled value.
    #[must_use]
    pub fn new(
        title_ru: &'static str,
        hint_ru: &'static str,
        initial: &str,
        purpose: TextInputPurpose,
    ) -> Self {
        let mut buf = Zeroizing::new(String::with_capacity(
            initial.len().max(MAX_INPUT_NAME_BYTES.saturating_add(4)),
        ));
        buf.push_str(initial);
        Self {
            title_ru,
            hint_ru,
            buffer: buf,
            purpose,
        }
    }

    /// Refreshes the overlay title and hint strings when the UI language switches live (`KB-15A-04`).
    pub const fn set_lang(&mut self, lang: Lang) {
        let (title, hint) = match self.purpose {
            TextInputPurpose::NewRamTxt => (
                explorer_ui::exp_new_txt_title(lang),
                explorer_ui::exp_new_txt_hint(lang),
            ),
            TextInputPurpose::CreateFolder => (
                explorer_ui::exp_mkdir_title(lang),
                explorer_ui::exp_mkdir_hint(lang),
            ),
            TextInputPurpose::RenameDiskItem { .. } => (
                explorer_ui::exp_rename_title(lang),
                explorer_ui::exp_rename_hint(lang),
            ),
            TextInputPurpose::CreateZipVault { .. } => (
                explorer_ui::exp_pack_title(lang),
                explorer_ui::exp_pack_hint(lang),
            ),
        };
        self.title_ru = title;
        self.hint_ru = hint;
    }

    /// Returns the currently displayed localized title.
    #[must_use]
    pub const fn title(&self) -> &'static str {
        self.title_ru
    }

    /// Returns the currently displayed localized hint text.
    #[must_use]
    pub const fn hint(&self) -> &'static str {
        self.hint_ru
    }

    /// Replaces the text buffer contents (used by programmatic tests).
    pub fn set_text(&mut self, text: &str) {
        self.buffer.zeroize();
        self.buffer.clear();
        let req_cap = text.len().max(MAX_INPUT_NAME_BYTES.saturating_add(4));
        if req_cap > self.buffer.capacity() {
            self.buffer = Zeroizing::new(String::with_capacity(req_cap));
        }
        self.buffer.push_str(text);
    }

    /// Consumes and wipes the input buffer, returning the typed text and purpose.
    #[must_use]
    pub fn take_submission(&mut self) -> (Zeroizing<String>, TextInputPurpose) {
        let out = Zeroizing::new(self.buffer.as_str().to_owned());
        self.buffer.zeroize();
        self.buffer.clear();
        (out, self.purpose.clone())
    }

    /// Appends one printable character to the `Zeroizing` input buffer.
    pub fn push_char(&mut self, ch: char) -> bool {
        if ch.is_control() {
            return false;
        }
        if self.buffer.len().saturating_add(ch.len_utf8()) > MAX_INPUT_NAME_BYTES {
            return false;
        }
        self.buffer.push(ch);
        true
    }

    /// Handles `Esc`, `Enter`, and `Backspace` while the text input overlay is open.
    pub fn handle_keydown(&mut self, vk: u16) -> TextInputCommand {
        match vk {
            v if v == VK_ESCAPE => TextInputCommand::Cancel,
            v if v == VK_RETURN => TextInputCommand::Submit,
            v if v == VK_BACK => {
                if self.buffer.pop().is_some() {
                    TextInputCommand::Redraw
                } else {
                    TextInputCommand::None
                }
            }
            _ => TextInputCommand::None,
        }
    }

    /// Handles mouse clicks inside or outside the text input card.
    #[must_use]
    pub fn handle_click(&self, client: RECT, dpi: u32, x: i32, y: i32) -> TextInputCommand {
        let r = compute_text_input_layout(client, dpi, self.hint_ru);
        if !pt_in_rect(r.card, x, y) || pt_in_rect(r.btn_cancel, x, y) {
            return TextInputCommand::Cancel;
        }
        if pt_in_rect(r.btn_ok, x, y) {
            return TextInputCommand::Submit;
        }
        TextInputCommand::None
    }

    /// Paints the Fluent custom text input card onto an active `ScrubbedDib`.
    ///
    /// # Safety
    /// Caller must supply a live `ScrubbedDib` and live `theme` font handles during `WM_PAINT`.
    pub unsafe fn paint_on_dib(&self, dib: &mut ScrubbedDib, client: RECT, theme: &ThemeResources) {
        ScrubbedDib::flush_gdi();
        let p = &theme.palette;
        let dpi = theme.dpi;
        let (hint_lines, hint_count) = wrap_overlay_lines(self.hint_ru, 58);
        let r = compute_text_input_layout(client, dpi, self.hint_ru);
        let r12 = f32::from(i16::try_from(scale_px(12, dpi)).unwrap_or(12));
        let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
        let spread = f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6));

        let (ok_fg, cancel_fg) = {
            let mut canvas = dib.canvas();
            canvas.fill_alpha_rect(client, p.scrim_rgba);
            paint_elevated_card_shell(&mut canvas, r.card, r12, spread, p);
            canvas.fill_bordered_rounded_rect(r.field, r7, p.input_bg, p.border_focus, 1.5);
            let o_fg = paint_fluent_button_bg(
                &mut canvas,
                r.btn_ok,
                r7,
                FluentBtnVariant::Primary,
                FluentBtnState::Rest,
                false,
                p,
            );
            let c_fg = paint_fluent_button_bg(
                &mut canvas,
                r.btn_cancel,
                r7,
                FluentBtnVariant::Subtle,
                FluentBtnState::Rest,
                false,
                p,
            );
            (o_fg, c_fg)
        };

        let hdc = dib.hdc();
        let mut shown = Zeroizing::new(String::with_capacity(self.buffer.len() + 2));
        shown.push_str(self.buffer.as_str());
        shown.push('|');

        // SAFETY: `hdc` belongs to the live `ScrubbedDib` and `theme` fonts are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                r.title,
                self.title_ru,
                theme.font_section,
                p.text_primary,
                FluentAlign::Left,
            );
            for (line, rc) in hint_lines.iter().zip(r.hint_lines.iter()).take(hint_count) {
                draw_zeroizing_text_single(
                    hdc,
                    *rc,
                    line,
                    theme.font_small,
                    p.text_muted,
                    FluentAlign::Left,
                );
            }
            draw_zeroizing_text_single(
                hdc,
                inset_rect(r.field, scale_px(10, dpi), 0),
                shown.as_str(),
                theme.font_body,
                p.text_primary,
                FluentAlign::Left,
            );
            draw_zeroizing_text_single(
                hdc,
                inset_rect(r.btn_ok, scale_px(6, dpi), 0),
                explorer_ui::btn_confirm_enter(theme.lang),
                theme.font_section,
                ok_fg,
                FluentAlign::Center,
            );
            draw_zeroizing_text_single(
                hdc,
                inset_rect(r.btn_cancel, scale_px(6, dpi), 0),
                explorer_ui::btn_cancel_esc(theme.lang),
                theme.font_small,
                cancel_fg,
                FluentAlign::Center,
            );
        }
    }

    /// Deterministically zeroizes the text input buffer.
    pub fn wipe(&mut self) {
        self.buffer.zeroize();
        self.buffer.clear();
    }
}

impl Drop for TextInputOverlay {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Target selected for deletion in [`DeleteConfirmOverlay`].
#[derive(Clone)]
pub enum DeleteTarget {
    DiskFile {
        path: PathBuf,
        display_label: Zeroizing<String>,
    },
    DiskEmptyDir {
        path: PathBuf,
        display_label: Zeroizing<String>,
    },
    ArchiveEntry {
        entry_path: Zeroizing<String>,
        is_dir: bool,
    },
}

impl DeleteTarget {
    /// Returns `true` if optional zero-pass overwrite applies (regular disk file).
    #[must_use]
    pub const fn supports_zero_overwrite(&self) -> bool {
        matches!(self, Self::DiskFile { .. })
    }

    fn label_str(&self) -> &str {
        match self {
            Self::DiskFile { display_label, .. } | Self::DiskEmptyDir { display_label, .. } => {
                display_label.as_str()
            }
            Self::ArchiveEntry { entry_path, .. } => entry_path.as_str(),
        }
    }

    fn wipe(&mut self) {
        match self {
            Self::DiskFile { display_label, .. } | Self::DiskEmptyDir { display_label, .. } => {
                display_label.zeroize();
            }
            Self::ArchiveEntry { entry_path, .. } => entry_path.zeroize(),
        }
    }
}

/// Action returned by [`DeleteConfirmOverlay`] keyboard/mouse handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteConfirmCommand {
    None,
    Redraw,
    Confirm,
    Cancel,
}

/// Dynamically computed DPI-scaled layout of [`DeleteConfirmOverlay`] (`BLK-08A`).
#[derive(Clone, Copy)]
pub struct DeleteConfirmLayout {
    pub card: RECT,
    pub pad: i32,
    pub title: RECT,
    pub target: RECT,
    pub toggle_zero: RECT,
    pub primary_lines: [RECT; 3],
    pub primary_line_count: usize,
    pub notice_lines: [RECT; 3],
    pub notice_line_count: usize,
    pub btn_delete: RECT,
    pub btn_cancel: RECT,
}

#[derive(Clone, Copy)]
struct DeletePaintedColors {
    title_txt_rc: RECT,
    toggle_fg: u32,
    del_fg: u32,
    cancel_fg: u32,
}

/// Custom zero-trace DIB delete confirmation overlay with zero-pass toggle & honest SSD notice.
pub struct DeleteConfirmOverlay {
    target: DeleteTarget,
    zero_overwrite: bool,
    lang: Lang,
}

impl DeleteConfirmOverlay {
    /// Creates a new delete confirmation overlay for `target` (zero-pass defaults to `false`).
    #[must_use]
    pub fn new(target: DeleteTarget) -> Self {
        Self::new_for_lang(target, active_lang())
    }

    /// Creates a new delete confirmation overlay pinned to explicit `lang`.
    #[must_use]
    pub const fn new_for_lang(target: DeleteTarget, lang: Lang) -> Self {
        Self {
            target,
            zero_overwrite: false,
            lang,
        }
    }

    /// Updates the locale used for geometry hit-testing & copy.
    pub const fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
    }

    /// Sets whether optional 1-pass zero overwrite is enabled for regular disk files.
    pub const fn set_zero_overwrite(&mut self, enabled: bool) {
        if self.target.supports_zero_overwrite() {
            self.zero_overwrite = enabled;
        }
    }

    /// Returns whether optional 1-pass zero overwrite is currently checked.
    #[must_use]
    pub const fn zero_overwrite(&self) -> bool {
        self.zero_overwrite && self.target.supports_zero_overwrite()
    }

    /// Clones target and effective zero-overwrite choice for execution.
    #[must_use]
    pub fn submission(&self) -> (DeleteTarget, bool) {
        (self.target.clone(), self.zero_overwrite())
    }

    /// Handles `Esc`, `Enter`, and `Space` (toggle zero overwrite).
    pub const fn handle_keydown(&mut self, vk: u16) -> DeleteConfirmCommand {
        match vk {
            v if v == VK_ESCAPE => DeleteConfirmCommand::Cancel,
            v if v == VK_RETURN => DeleteConfirmCommand::Confirm,
            v if v == VK_SPACE => {
                if self.target.supports_zero_overwrite() {
                    self.zero_overwrite = !self.zero_overwrite;
                    DeleteConfirmCommand::Redraw
                } else {
                    DeleteConfirmCommand::None
                }
            }
            _ => DeleteConfirmCommand::None,
        }
    }

    /// Handles mouse clicks on the confirmation card.
    pub fn handle_click(&mut self, client: RECT, dpi: u32, x: i32, y: i32) -> DeleteConfirmCommand {
        let r = compute_delete_confirm_layout_for_lang(
            client,
            dpi,
            &self.target,
            self.zero_overwrite,
            self.lang,
        );
        if !pt_in_rect(r.card, x, y) || pt_in_rect(r.btn_cancel, x, y) {
            return DeleteConfirmCommand::Cancel;
        }
        if self.target.supports_zero_overwrite() && pt_in_rect(r.toggle_zero, x, y) {
            self.zero_overwrite = !self.zero_overwrite;
            return DeleteConfirmCommand::Redraw;
        }
        if pt_in_rect(r.btn_delete, x, y) {
            return DeleteConfirmCommand::Confirm;
        }
        DeleteConfirmCommand::None
    }

    /// Paints the Fluent delete confirmation card and honest SSD warning onto `ScrubbedDib`.
    ///
    /// # Safety
    /// Caller must supply a live `ScrubbedDib` and live `theme` font handles during `WM_PAINT`.
    pub unsafe fn paint_on_dib(&self, dib: &mut ScrubbedDib, client: RECT, theme: &ThemeResources) {
        ScrubbedDib::flush_gdi();
        let copy = delete_confirm_copy_for_lang(&self.target, self.zero_overwrite, theme.lang);
        let r = compute_delete_confirm_layout_for_lang(
            client,
            theme.dpi,
            &self.target,
            self.zero_overwrite,
            theme.lang,
        );
        let painted = self.paint_delete_shapes(dib, client, &r, theme, copy.is_warning_notice);
        // SAFETY: `dib` and `theme` fonts are live during `WM_PAINT`.
        unsafe {
            self.paint_delete_texts(dib, &r, theme, copy, painted);
        }
    }

    fn paint_delete_shapes(
        &self,
        dib: &mut ScrubbedDib,
        client: RECT,
        r: &DeleteConfirmLayout,
        theme: &ThemeResources,
        is_warning_notice: bool,
    ) -> DeletePaintedColors {
        let p = &theme.palette;
        let dpi = theme.dpi;
        let r12 = f32::from(i16::try_from(scale_px(12, dpi)).unwrap_or(12));
        let r8 = f32::from(i16::try_from(scale_px(8, dpi)).unwrap_or(8));
        let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
        let spread = f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6));

        let mut canvas = dib.canvas();
        canvas.fill_alpha_rect(client, p.scrim_rgba);
        paint_elevated_card_shell(&mut canvas, r.card, r12, spread, p);

        let ic_sz = scale_px(18, dpi);
        let ic_rc = rect_xywh(
            r.title.left,
            r.title.top + (rect_h(r.title) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(&mut canvas, FluentIcon::TrashDelete, ic_rc, p.danger_text);
        let title_txt_rc = rect_xywh(
            ic_rc.right + scale_px(8, dpi),
            r.title.top,
            (r.title.right - ic_rc.right - scale_px(8, dpi)).max(40),
            rect_h(r.title),
        );

        let target_box = RECT {
            left: r.target.left,
            top: (r.target.top - scale_px(2, dpi)).max(r.title.bottom + 1),
            right: r.target.right,
            bottom: r.target.bottom + scale_px(2, dpi),
        };
        canvas.fill_rounded_rect(target_box, r8, p.subtle_bg);

        let toggle_fg = if self.target.supports_zero_overwrite() {
            if self.zero_overwrite {
                canvas.fill_bordered_rounded_rect(
                    r.toggle_zero,
                    r7,
                    p.warning_bg,
                    p.warning_border,
                    1.0,
                );
                p.warning_text
            } else {
                canvas.fill_bordered_rounded_rect(r.toggle_zero, r7, p.secondary_bg, p.border, 1.0);
                p.text_primary
            }
        } else {
            p.text_primary
        };

        if is_warning_notice && r.notice_line_count > 0 {
            let first_top = r.notice_lines[0].top;
            let last_bot = r
                .notice_lines
                .get(r.notice_line_count.saturating_sub(1))
                .map_or(first_top, |rc| rc.bottom);
            let notice_box = RECT {
                left: r.card.left + r.pad,
                top: (first_top - scale_px(3, dpi)).max(r.card.top + r.pad),
                right: r.card.right - r.pad,
                bottom: (last_bot + scale_px(3, dpi)).min(r.btn_delete.top - scale_px(4, dpi)),
            };
            canvas.fill_bordered_rounded_rect(notice_box, r8, p.warning_bg, p.warning_border, 1.0);
        }

        let del_fg = paint_fluent_button_bg(
            &mut canvas,
            r.btn_delete,
            r7,
            FluentBtnVariant::DangerSolid,
            FluentBtnState::Rest,
            false,
            p,
        );
        let cancel_fg = paint_fluent_button_bg(
            &mut canvas,
            r.btn_cancel,
            r7,
            FluentBtnVariant::Subtle,
            FluentBtnState::Rest,
            false,
            p,
        );
        DeletePaintedColors {
            title_txt_rc,
            toggle_fg,
            del_fg,
            cancel_fg,
        }
    }

    /// # Safety
    /// `dib` must hold a live memory DC and `theme` fonts must be live during `WM_PAINT`.
    unsafe fn paint_delete_texts(
        &self,
        dib: &mut ScrubbedDib,
        r: &DeleteConfirmLayout,
        theme: &ThemeResources,
        copy: DeleteConfirmCopy,
        c: DeletePaintedColors,
    ) {
        let p = &theme.palette;
        let dpi = theme.dpi;
        let hdc = dib.hdc();
        let prefix = explorer_ui::del_object_prefix(theme.lang);
        let mut target_line = Zeroizing::new(String::with_capacity(
            self.target.label_str().len() + prefix.len(),
        ));
        target_line.push_str(prefix);
        target_line.push_str(self.target.label_str());

        // SAFETY: Caller guarantees live `dib` DC and `theme` fonts.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                c.title_txt_rc,
                copy.title_ru,
                theme.font_section,
                p.danger_text,
                FluentAlign::Left,
            );
            draw_zeroizing_text_single(
                hdc,
                inset_rect(r.target, scale_px(8, dpi), 0),
                target_line.as_str(),
                theme.font_body,
                p.text_primary,
                FluentAlign::Left,
            );

            if self.target.supports_zero_overwrite() {
                draw_zeroizing_text_single(
                    hdc,
                    inset_rect(r.toggle_zero, scale_px(6, dpi), 0),
                    copy.primary_ru,
                    theme.font_small,
                    c.toggle_fg,
                    FluentAlign::Center,
                );
            } else {
                let (primary_lines, primary_count) = wrap_overlay_lines(copy.primary_ru, 60);
                for (line, rc) in primary_lines
                    .iter()
                    .zip(r.primary_lines.iter())
                    .take(primary_count)
                {
                    draw_zeroizing_text_single(
                        hdc,
                        *rc,
                        line,
                        theme.font_small,
                        p.text_muted,
                        FluentAlign::Left,
                    );
                }
            }

            let (notice_lines, notice_count) = wrap_overlay_lines(copy.notice_ru, 60);
            let notice_color = if copy.is_warning_notice {
                p.warning_text
            } else {
                p.text_muted
            };
            let notice_inset = if copy.is_warning_notice {
                scale_px(6, dpi)
            } else {
                0
            };
            for (line, rc) in notice_lines
                .iter()
                .zip(r.notice_lines.iter())
                .take(notice_count)
            {
                draw_zeroizing_text_single(
                    hdc,
                    inset_rect(*rc, notice_inset, 0),
                    line,
                    theme.font_small,
                    notice_color,
                    FluentAlign::Left,
                );
            }

            draw_zeroizing_text_single(
                hdc,
                inset_rect(r.btn_delete, scale_px(6, dpi), 0),
                explorer_ui::btn_delete_enter(theme.lang),
                theme.font_section,
                c.del_fg,
                FluentAlign::Center,
            );
            draw_zeroizing_text_single(
                hdc,
                inset_rect(r.btn_cancel, scale_px(6, dpi), 0),
                explorer_ui::btn_cancel_esc(theme.lang),
                theme.font_small,
                c.cancel_fg,
                FluentAlign::Center,
            );
        }
    }

    /// Deterministically zeroes sensitive target names.
    pub fn wipe(&mut self) {
        self.target.wipe();
        self.zero_overwrite = false;
    }
}

/// Resolved static Russian copy displayed by [`DeleteConfirmOverlay`] (exposed for GDI tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeleteConfirmCopy {
    pub title_ru: &'static str,
    pub primary_ru: &'static str,
    pub notice_ru: &'static str,
    pub is_warning_notice: bool,
}

/// Returns the Russian copy shown by [`DeleteConfirmOverlay`] for `target` (compat wrapper).
#[must_use]
pub const fn delete_confirm_copy(target: &DeleteTarget, zero_overwrite: bool) -> DeleteConfirmCopy {
    delete_confirm_copy_for_lang(target, zero_overwrite, Lang::Ru)
}

/// Returns the localized copy shown by [`DeleteConfirmOverlay`] for `target` in `lang`.
#[must_use]
pub const fn delete_confirm_copy_for_lang(
    target: &DeleteTarget,
    zero_overwrite: bool,
    lang: Lang,
) -> DeleteConfirmCopy {
    match target {
        DeleteTarget::DiskFile { .. } => DeleteConfirmCopy {
            title_ru: explorer_ui::del_disk_file_title(lang),
            primary_ru: explorer_ui::del_shred_toggle(zero_overwrite, lang),
            notice_ru: ssd_wear_leveling_notice(lang),
            is_warning_notice: true,
        },
        DeleteTarget::DiskEmptyDir { .. } => DeleteConfirmCopy {
            title_ru: explorer_ui::del_empty_dir_title(lang),
            primary_ru: explorer_ui::del_empty_dir_primary(lang),
            notice_ru: explorer_ui::del_empty_dir_notice(lang),
            is_warning_notice: false,
        },
        DeleteTarget::ArchiveEntry { .. } => DeleteConfirmCopy {
            title_ru: explorer_ui::del_arch_title(lang),
            primary_ru: explorer_ui::del_arch_primary(lang),
            notice_ru: explorer_ui::del_arch_notice(lang),
            is_warning_notice: false,
        },
    }
}

impl Drop for DeleteConfirmOverlay {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Non-blocking background constant-time integrity audit handle (`0` disk writes, `BLK-07C`).
pub struct BackgroundAuditHandle {
    cancel: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    result: Arc<Mutex<Option<Result<VaultAuditSummary, String>>>>,
    join: Option<JoinHandle<()>>,
}

impl BackgroundAuditHandle {
    /// Spawns a read-only background thread running [`audit_vault_path`] with `Zeroizing` credentials.
    #[must_use]
    pub fn start(
        target: PathBuf,
        passwords: Vec<LockedBytes>,
        pq_vault: Option<Arc<PqVault>>,
    ) -> Self {
        Self::start_for_lang(target, passwords, pq_vault, active_lang())
    }

    /// Spawns a read-only background thread running [`audit_vault_path`] with errors formatted in `lang`.
    #[must_use]
    pub fn start_for_lang(
        target: PathBuf,
        passwords: Vec<LockedBytes>,
        pq_vault: Option<Arc<PqVault>>,
        lang: Lang,
    ) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let result: Arc<Mutex<Option<Result<VaultAuditSummary, String>>>> =
            Arc::new(Mutex::new(None));

        let c_flag = Arc::clone(&cancel);
        let f_flag = Arc::clone(&finished);
        let res_slot = Arc::clone(&result);

        let handle = thread::spawn(move || {
            let _ = pccryptor_core::harden_current_thread_dacl();
            let mut passwords = passwords;
            let mut age_identities: Vec<AgeX25519Identity> = Vec::new();
            for pw in &passwords {
                if let Ok(s) = core::str::from_utf8(pw.as_bytes()) {
                    if let Ok(id) = AgeX25519Identity::parse(s.trim()) {
                        age_identities.push(id);
                    }
                }
            }

            let creds = VaultAuditCredentials {
                passwords: &passwords,
                pq_vault: pq_vault.as_deref(),
                age_identities: &age_identities,
                verify_inner_archives: true,
                skip_symlinks: true,
                allow_weak_zipcrypto: false,
                max_ram_bytes: DEFAULT_VIEWER_MAX_RAM_BYTES,
            };
            let outcome = audit_vault_path(&target, &creds, Some(&c_flag))
                .map_err(|e| errors_ui::format_error(&e, lang));

            for pw in &mut passwords {
                pw.zeroize_in_place();
            }
            drop(age_identities);
            drop(pq_vault);

            if let Ok(mut guard) = res_slot.lock() {
                *guard = Some(outcome);
            }
            f_flag.store(true, Ordering::Release);
        });

        Self {
            cancel,
            finished,
            result,
            join: Some(handle),
        }
    }

    /// Returns `true` while the background audit worker is still running.
    #[must_use]
    pub fn is_running(&self) -> bool {
        !self.finished.load(Ordering::Acquire)
    }

    /// Non-blocking poll invoked from the UI timer; returns `Some` once the worker completes.
    pub fn poll(&mut self) -> Option<Result<VaultAuditSummary, String>> {
        if !self.finished.load(Ordering::Acquire) {
            return None;
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        self.result.lock().ok().and_then(|mut g| g.take())
    }

    /// Requests cancellation and joins the worker thread deterministically (on lock/close/drop).
    pub fn cancel_and_join(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for BackgroundAuditHandle {
    fn drop(&mut self) {
        self.cancel_and_join();
    }
}

fn validate_safe_single_name_ref(raw: &str, lang: Lang) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(explorer_ui::name_err_empty(lang));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(explorer_ui::name_err_dots(lang));
    }
    if trimmed.ends_with('.') || trimmed.ends_with(' ') {
        return Err(explorer_ui::name_err_trail(lang));
    }
    if trimmed.len() > MAX_INPUT_NAME_BYTES {
        return Err(explorer_ui::name_err_too_long(lang));
    }
    for ch in trimmed.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            return Err(explorer_ui::name_err_bad_chars(lang));
        }
    }
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches(' ');
    if pccryptor_core::is_windows_reserved_stem(stem) {
        return Err(explorer_ui::name_err_reserved(lang));
    }
    Ok(trimmed)
}

/// Validates a single safe Windows filename or directory name (`<= 200` UTF-8 bytes, Russian compat wrapper).
///
/// # Errors
/// Returns a concise Russian error message if the name is empty, too long, reserved, or unsafe.
pub fn validate_safe_single_name(raw: &str) -> Result<Zeroizing<String>, &'static str> {
    validate_safe_single_name_for_lang(raw, Lang::Ru)
}

/// Validates a single safe Windows filename or directory name (`<= 200` UTF-8 bytes) in `lang`.
///
/// # Errors
/// Returns a localized error message if the name is empty, too long, reserved, or unsafe.
pub fn validate_safe_single_name_for_lang(
    raw: &str,
    lang: Lang,
) -> Result<Zeroizing<String>, &'static str> {
    let trimmed = validate_safe_single_name_ref(raw, lang)?;
    let mut out = Zeroizing::new(String::with_capacity(trimmed.len().saturating_add(16)));
    out.push_str(trimmed);
    Ok(out)
}

/// Validates and normalizes a new in-RAM `.txt` filename (`Ctrl+N`, Russian compat wrapper).
///
/// # Errors
/// Returns a concise Russian error message if the name fails Windows filename safety checks.
pub fn normalize_new_txt_name(raw: &str) -> Result<Zeroizing<String>, &'static str> {
    normalize_new_txt_name_for_lang(raw, Lang::Ru)
}

/// Validates and normalizes a new in-RAM `.txt` filename (`Ctrl+N`) with errors in `lang`.
///
/// # Errors
/// Returns a localized error message if the name fails Windows filename safety checks.
pub fn normalize_new_txt_name_for_lang(
    raw: &str,
    lang: Lang,
) -> Result<Zeroizing<String>, &'static str> {
    let mut name = validate_safe_single_name_for_lang(raw, lang)?;
    if Path::new(name.as_str())
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tfs2"))
    {
        let stripped_len = name.len().saturating_sub(5);
        name.truncate(stripped_len);
    }
    if !Path::new(name.as_str())
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
    {
        name.push_str(".txt");
    }
    let _ = validate_safe_single_name_ref(name.as_str(), lang)?;
    Ok(name)
}

/// Validates and normalizes a new `.zip.tfs2` vault filename (Russian compat wrapper).
///
/// # Errors
/// Returns a concise Russian error message if the name fails Windows filename safety checks.
pub fn normalize_new_zip_vault_name(raw: &str) -> Result<Zeroizing<String>, &'static str> {
    normalize_new_zip_vault_name_for_lang(raw, Lang::Ru)
}

/// Validates and normalizes a new `.zip.tfs2` vault filename with errors in `lang`.
///
/// # Errors
/// Returns a localized error message if the name fails Windows filename safety checks.
pub fn normalize_new_zip_vault_name_for_lang(
    raw: &str,
    lang: Lang,
) -> Result<Zeroizing<String>, &'static str> {
    let mut name = validate_safe_single_name_for_lang(raw, lang)?;
    if name
        .len()
        .checked_sub(9)
        .and_then(|start| name.get(start..))
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".zip.tfs2"))
    {
        return Ok(name);
    }
    if Path::new(name.as_str())
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
    {
        name.push_str(".tfs2");
    } else if Path::new(name.as_str())
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tfs2"))
    {
        let base_len = name.len().saturating_sub(5);
        name.truncate(base_len);
        name.push_str(".zip.tfs2");
    } else {
        name.push_str(".zip.tfs2");
    }
    let _ = validate_safe_single_name_ref(name.as_str(), lang)?;
    Ok(name)
}

/// Resolves the locked password from [`SessionKeyring`] for writing or mutating a `TFS2` target.
#[must_use]
pub fn resolve_tfs2_write_password(
    keyring: &SessionKeyring,
    existing_tfs2_path: Option<&Path>,
) -> Option<LockedBytes> {
    if keyring.is_locked() {
        return None;
    }
    let candidates = keyring.candidate_passwords(None);
    if let Some(path) = existing_tfs2_path {
        for cand in &candidates {
            if !cand.is_empty() && verify_file(path, cand.as_bytes(), None).is_ok() {
                return Some(LockedBytes::from_slice(cand.as_bytes()));
            }
        }
        return None;
    }
    if keyring.has_master_password() {
        let pw = keyring.clone_master_password();
        if !pw.is_empty() {
            return Some(pw);
        }
    }
    candidates.into_iter().find(|c| !c.is_empty())
}

/// Returns `true` when `keyring` is unlocked and contains at least one non-empty write password,
/// without exporting or copying any [`LockedBytes`] secret into caller stack frames (`KB-09-01`).
#[must_use]
pub(crate) const fn has_tfs2_write_password(keyring: &SessionKeyring) -> bool {
    !keyring.is_locked() && (keyring.has_master_password() || keyring.secondary_count() > 0)
}

/// Computes dynamic DPI-scaled geometry for [`TextInputOverlay`] with zero magic card height.
#[must_use]
pub fn compute_text_input_layout(client: RECT, dpi: u32, hint_ru: &str) -> TextInputLayout {
    let (_, hint_line_count) = wrap_overlay_lines(hint_ru, 58);
    let pad = scale_px(16, dpi);
    let gap = scale_px(8, dpi);
    let cw = rect_w(client).max(1);
    let max_card_w = (cw - scale_px(32, dpi)).max(scale_px(360, dpi)).min(cw);
    let card_w = scale_px(580, dpi).min(max_card_w);
    let inner_w = (card_w - pad * 2).max(160);

    let title_h = scale_px(24, dpi);
    let line_h = scale_px(20, dpi);
    let line_gap = scale_px(2, dpi);
    let field_h = scale_px(34, dpi);
    let btn_h = scale_px(32, dpi);

    let mut rel_y = pad;
    let title_rel = rel_y;
    rel_y += title_h + scale_px(6, dpi);

    let mut hint_rel = [0i32; 3];
    for i in 0..hint_line_count {
        if let Some(slot) = hint_rel.get_mut(i) {
            *slot = rel_y;
        }
        rel_y += line_h;
        if i + 1 < hint_line_count {
            rel_y += line_gap;
        }
    }
    if hint_line_count > 0 {
        rel_y += scale_px(10, dpi);
    }

    let field_rel = rel_y;
    rel_y += field_h + scale_px(14, dpi);

    let btn_rel = rel_y;
    rel_y += btn_h;

    let card_h = rel_y + pad;
    let cx = (client.left + (rect_w(client) - card_w) / 2).max(client.left);
    let cy = (client.top + (rect_h(client) - card_h) / 2).max(client.top);
    let card = rect_xywh(cx, cy, card_w, card_h);

    let mut hint_lines = [rect_xywh(0, 0, 0, 0); 3];
    for i in 0..hint_line_count {
        if let (Some(&ry), Some(dst)) = (hint_rel.get(i), hint_lines.get_mut(i)) {
            *dst = rect_xywh(cx + pad, cy + ry, inner_w, line_h);
        }
    }

    // Spec §8.5 CTA alignment (`BLK10-EXT-25`): secondary `Отмена (Esc)` left, Primary right.
    let ok_w = scale_px(184, dpi);
    let cancel_w = scale_px(132, dpi);
    let btn_y = cy + btn_rel;
    let btn_ok = rect_xywh(card.right - pad - ok_w, btn_y, ok_w, btn_h);
    let btn_cancel = rect_xywh(btn_ok.left - gap - cancel_w, btn_y, cancel_w, btn_h);

    TextInputLayout {
        card,
        pad,
        title: rect_xywh(cx + pad, cy + title_rel, inner_w, title_h),
        hint_lines,
        hint_line_count,
        field: rect_xywh(cx + pad, cy + field_rel, inner_w, field_h),
        btn_ok,
        btn_cancel,
    }
}

fn measure_wrapped_rel_ys(
    rel_y: &mut i32,
    count: usize,
    line_h: i32,
    line_gap: i32,
    after_gap: i32,
) -> [i32; 3] {
    let mut ys = [0i32; 3];
    for i in 0..count {
        if let Some(slot) = ys.get_mut(i) {
            *slot = *rel_y;
        }
        *rel_y += line_h;
        if i + 1 < count {
            *rel_y += line_gap;
        }
    }
    if count > 0 {
        *rel_y += after_gap;
    }
    ys
}

fn build_wrapped_rects(
    rel_ys: [i32; 3],
    count: usize,
    x: i32,
    cy: i32,
    w: i32,
    h: i32,
) -> [RECT; 3] {
    let mut out = [rect_xywh(0, 0, 0, 0); 3];
    for i in 0..count {
        if let (Some(&ry), Some(dst)) = (rel_ys.get(i), out.get_mut(i)) {
            *dst = rect_xywh(x, cy + ry, w, h);
        }
    }
    out
}

/// Computes dynamic DPI-scaled geometry for [`DeleteConfirmOverlay`] (Russian compat wrapper).
#[must_use]
pub fn compute_delete_confirm_layout(
    client: RECT,
    dpi: u32,
    target: &DeleteTarget,
    zero_overwrite: bool,
) -> DeleteConfirmLayout {
    compute_delete_confirm_layout_for_lang(client, dpi, target, zero_overwrite, Lang::Ru)
}

/// Computes dynamic DPI-scaled geometry for [`DeleteConfirmOverlay`] in `lang` with zero magic card height.
#[must_use]
pub fn compute_delete_confirm_layout_for_lang(
    client: RECT,
    dpi: u32,
    target: &DeleteTarget,
    zero_overwrite: bool,
    lang: Lang,
) -> DeleteConfirmLayout {
    let copy = delete_confirm_copy_for_lang(target, zero_overwrite, lang);
    let is_button_toggle = target.supports_zero_overwrite();
    let (_, primary_line_count) = if is_button_toggle {
        (["", "", ""], 0)
    } else {
        wrap_overlay_lines(copy.primary_ru, 60)
    };
    let (_, notice_line_count) = wrap_overlay_lines(copy.notice_ru, 60);

    let pad = scale_px(16, dpi);
    let gap = scale_px(8, dpi);
    let cw = rect_w(client).max(1);
    let max_card_w = (cw - scale_px(32, dpi)).max(scale_px(360, dpi)).min(cw);
    let card_w = scale_px(640, dpi).min(max_card_w);
    let inner_w = (card_w - pad * 2).max(160);

    let title_h = scale_px(24, dpi);
    let target_h = scale_px(22, dpi);
    let toggle_h = scale_px(30, dpi);
    let line_h = scale_px(20, dpi);
    let line_gap = scale_px(2, dpi);
    let btn_h = scale_px(32, dpi);

    let mut rel_y = pad;
    let title_rel = rel_y;
    rel_y += title_h + scale_px(6, dpi);
    let target_rel = rel_y;
    rel_y += target_h + scale_px(10, dpi);

    let toggle_rel = rel_y;
    let primary_rel = if is_button_toggle {
        rel_y += toggle_h + scale_px(10, dpi);
        [0i32; 3]
    } else {
        measure_wrapped_rel_ys(
            &mut rel_y,
            primary_line_count,
            line_h,
            line_gap,
            scale_px(8, dpi),
        )
    };
    let notice_rel = measure_wrapped_rel_ys(
        &mut rel_y,
        notice_line_count,
        line_h,
        line_gap,
        scale_px(14, dpi),
    );
    let btn_rel = rel_y;
    rel_y += btn_h;

    let card_h = rel_y + pad;
    let cx = (client.left + (rect_w(client) - card_w) / 2).max(client.left);
    let cy = (client.top + (rect_h(client) - card_h) / 2).max(client.top);
    let card = rect_xywh(cx, cy, card_w, card_h);

    let toggle_zero = if is_button_toggle {
        rect_xywh(cx + pad, cy + toggle_rel, inner_w, toggle_h)
    } else {
        rect_xywh(0, 0, 0, 0)
    };
    let primary_lines = build_wrapped_rects(
        primary_rel,
        primary_line_count,
        cx + pad,
        cy,
        inner_w,
        line_h,
    );
    let notice_lines =
        build_wrapped_rects(notice_rel, notice_line_count, cx + pad, cy, inner_w, line_h);

    // Spec §8.5 CTA alignment (`BLK10-EXT-25`): secondary `Отмена (Esc)` left, Danger right.
    let del_w = scale_px(156, dpi);
    let cancel_w = scale_px(132, dpi);
    let btn_y = cy + btn_rel;
    let btn_delete = rect_xywh(card.right - pad - del_w, btn_y, del_w, btn_h);
    let btn_cancel = rect_xywh(btn_delete.left - gap - cancel_w, btn_y, cancel_w, btn_h);

    DeleteConfirmLayout {
        card,
        pad,
        title: rect_xywh(cx + pad, cy + title_rel, inner_w, title_h),
        target: rect_xywh(cx + pad, cy + target_rel, inner_w, target_h),
        toggle_zero,
        primary_lines,
        primary_line_count,
        notice_lines,
        notice_line_count,
        btn_delete,
        btn_cancel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    use pccryptor_core::encrypt_bytes_to_tfs2_atomic;
    use tempfile::tempdir;

    #[test]
    fn filename_validation_blocks_traversal_and_reserved_names() {
        assert_eq!(
            normalize_new_txt_name("пароли").expect("ok").as_str(),
            "пароли.txt"
        );
        assert_eq!(
            normalize_new_txt_name("notes.txt.tfs2")
                .expect("ok")
                .as_str(),
            "notes.txt"
        );
        assert_eq!(
            normalize_new_zip_vault_name("backup").expect("ok").as_str(),
            "backup.zip.tfs2"
        );
        assert_eq!(
            normalize_new_zip_vault_name("backup.zip")
                .expect("ok")
                .as_str(),
            "backup.zip.tfs2"
        );
        assert!(validate_safe_single_name("../evil.txt").is_err());
        assert!(validate_safe_single_name("sub\\file.txt").is_err());
        assert!(validate_safe_single_name("CON.txt").is_err());
        assert!(validate_safe_single_name("   ").is_err());
    }

    #[test]
    fn blk10_ext13_text_input_and_filename_normalization_avoid_realloc_and_wipe() {
        // 1. `TextInputOverlay` pre-allocates `MAX_INPUT_NAME_BYTES + 4` so typing up to the limit
        //    never triggers an unzeroized heap reallocation.
        let mut ov =
            TextInputOverlay::new("Заголовок", "Подсказка", "", TextInputPurpose::CreateFolder);
        let init_ptr = ov.buffer.as_ptr();
        let init_cap = ov.buffer.capacity();
        assert!(init_cap >= MAX_INPUT_NAME_BYTES + 4);
        for _ in 0..MAX_INPUT_NAME_BYTES {
            assert!(ov.push_char('s'));
        }
        assert_eq!(
            ov.buffer.as_ptr(),
            init_ptr,
            "no heap reallocation while typing"
        );
        assert!(
            !ov.push_char('x'),
            "push past MAX_INPUT_NAME_BYTES must be rejected"
        );
        let (submitted, _) = ov.take_submission();
        assert_eq!(submitted.len(), MAX_INPUT_NAME_BYTES);
        assert!(ov.buffer.is_empty());

        // 2. `validate_safe_single_name` pre-allocates +16 bytes so `.txt` and `.zip.tfs2`
        //    normalization appends strictly in-place without reallocating.
        let base = validate_safe_single_name("secret_note_2026").expect("valid");
        assert!(base.capacity() >= base.len() + 16);
        let txt = normalize_new_txt_name("secret_note_2026").expect("txt");
        assert_eq!(txt.as_str(), "secret_note_2026.txt");
        assert!(txt.capacity() >= txt.len());
        let zip = normalize_new_zip_vault_name("secret_vault_2026").expect("zip");
        assert_eq!(zip.as_str(), "secret_vault_2026.zip.tfs2");
        assert!(zip.capacity() >= zip.len());

        // 3. Reserved device names still rejected case-insensitively with extensions.
        for bad in [
            "con",
            "PRN.txt",
            "aux.zip.tfs2",
            "NUL",
            "COM1.log",
            "lpt9.bin",
        ] {
            assert!(
                validate_safe_single_name(bad).is_err(),
                "reserved device name {bad} must be rejected"
            );
        }
    }

    #[test]
    fn background_audit_handle_completes_without_blocking_ui_thread() {
        let dir = tempdir().expect("tempdir");
        let pw = b"bg-audit-pass-2026";
        let f = dir.path().join("note.txt.tfs2");
        encrypt_bytes_to_tfs2_atomic(b"BG_AUDIT_OK", &f, pw, false, None).expect("enc");

        let mut handle = BackgroundAuditHandle::start(
            dir.path().to_path_buf(),
            vec![LockedBytes::from_slice(pw)],
            None,
        );
        let start = Instant::now();
        let mut res = None;
        while start.elapsed() < Duration::from_secs(10) {
            if let Some(done) = handle.poll() {
                res = Some(done);
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let summary = res.expect("audit finished").expect("audit ok");
        assert_eq!(summary.total_checked, 1);
        assert_eq!(summary.ok_count, 1);
        assert_eq!(summary.corrupted_count, 0);
    }

    #[test]
    fn delete_confirm_copy_branches_explicitly_for_file_empty_dir_and_archive() {
        let file_copy = delete_confirm_copy(
            &DeleteTarget::DiskFile {
                path: PathBuf::from("secret.tfs2"),
                display_label: Zeroizing::new(String::from("secret.tfs2")),
            },
            true,
        );
        assert!(file_copy.primary_ru.contains("Шреддер"));
        assert!(file_copy.primary_ru.contains("CSPRNG"));
        assert!(file_copy.is_warning_notice);
        assert!(file_copy.notice_ru.contains("SSD/NVMe"));

        let dir_copy = delete_confirm_copy(
            &DeleteTarget::DiskEmptyDir {
                path: PathBuf::from("empty_folder"),
                display_label: Zeroizing::new(String::from("empty_folder")),
            },
            false,
        );
        assert!(!dir_copy.primary_ru.contains("TFS2 ZIP"));
        assert!(!dir_copy.is_warning_notice);
        assert!(dir_copy.primary_ru.contains("Пустая папка"));
        assert!(!dir_copy.notice_ru.contains("SSD/NVMe"));

        let arc_copy = delete_confirm_copy(
            &DeleteTarget::ArchiveEntry {
                entry_path: Zeroizing::new(String::from("notes/secret.txt")),
                is_dir: false,
            },
            false,
        );
        assert!(arc_copy.primary_ru.contains("TFS2 ZIP"));
        assert!(!arc_copy.is_warning_notice);
        assert!(!arc_copy.notice_ru.contains("SSD/NVMe"));
    }

    #[test]
    fn crt7_l10_gui_explorer_name_validation_rejects_com0_lpt0_and_unicode_superscript_devices() {
        for bad in [
            "COM0",
            "com0.txt",
            "LPT0",
            "lpt0.md",
            "COM\u{00B9}",
            "COM\u{00B2}",
            "COM\u{00B3}",
            "LPT\u{00B9}",
            "LPT\u{00B2}",
            "LPT\u{00B3}",
            "com\u{00B9}.txt",
            "lpt\u{00B3}.zip",
        ] {
            assert!(
                validate_safe_single_name(bad).is_err(),
                "CRT7-L10: validate_safe_single_name must reject reserved device `{bad}`"
            );
            assert!(
                normalize_new_txt_name(bad).is_err(),
                "CRT7-L10: normalize_new_txt_name must reject reserved device `{bad}`"
            );
        }
    }
}
