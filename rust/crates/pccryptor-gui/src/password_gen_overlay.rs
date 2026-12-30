use pccryptor_core::{
    generate_password, GeneratedPassword, LockedBytes, PasswordCharset, PasswordGenOptions,
    PasswordStyle, PASSWORD_GEN_MAX_LEN, PASSWORD_GEN_MIN_LEN,
};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::HDC;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    VK_ESCAPE, VK_LEFT, VK_NEXT, VK_OEM_MINUS, VK_OEM_PLUS, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SPACE,
};

use crate::fluent_dib::ScrubbedDib;
use crate::fluent_icons::{draw_icon, FluentIcon};
use crate::fluent_widgets::{
    draw_zeroizing_text_single, inset_rect, paint_elevated_card_shell, paint_fluent_button_bg,
    paint_fluent_pill, pt_in_rect, FluentAlign, FluentBtnState, FluentBtnVariant,
};
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::theme::{scale_px, ThemeResources};

/// Visibility state of the generated password preview (`CRT-29` / `CRT6-M2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordPreviewState {
    Visible,
    MaskedNoWda,
}

/// Observable non-secret snapshot of [`PasswordGenOverlay`] for tests & diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordGenSnapshot {
    pub length: usize,
    pub entropy_bits: u32,
    pub style: PasswordStyle,
    pub virtual_locked: bool,
    pub can_insert: bool,
    pub exclude_ambiguous: bool,
    pub preview_state: PasswordPreviewState,
}

/// High-level action returned by [`PasswordGenOverlay`] input handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordGenCommand {
    None,
    Redraw,
    Insert,
    CopyProtected,
    Close,
}

/// Static Russian title painted at the top of [`PasswordGenOverlay`] (`CRT6-L13`).
pub const PASSWORD_GEN_TITLE_RU: &str = "Офлайн-генератор паролей OS CSPRNG (VirtualLock RAM)";
/// Static Russian warning shown inside the password box when `WDA_EXCLUDEFROMCAPTURE` is inactive (`CRT6-M2`).
pub const PASSWORD_GEN_WDA_MASKED_NOTICE_RU: &str =
    "WDA не активна: показ скрыт (Вставить / Копировать активны)";
/// Static Russian keyboard hint line 1 painted at the bottom of [`PasswordGenOverlay`].
pub const PASSWORD_GEN_HINT_LINE1_RU: &str = "←/→ длина • 1–6 опции • R/Пробел — новый пароль";
/// Static Russian clipboard protection hint line 2 painted at the bottom of [`PasswordGenOverlay`].
pub const PASSWORD_GEN_HINT_LINE2_RU: &str =
    "Защищённый буфер обмена (без истории и облака Windows)";
/// Static Russian labels of the 6 charset/style toggle chips.
pub const PASSWORD_GEN_TOGGLE_LABELS_RU: [&str; 6] = [
    "1: A–Z",
    "2: a–z",
    "3: 0–9",
    "4: !@#",
    "5: Без 0O1lI",
    "6: Произносимый",
];

/// Full dynamically computed DPI-scaled geometry of [`PasswordGenOverlay`] (single source of
/// truth for painting, mouse hit-testing, and automated multi-DPI GDI geometry verification).
#[derive(Clone, Copy)]
pub struct PasswordGenLayout {
    pub card: RECT,
    pub pad: i32,
    pub title: RECT,
    pub pw_box: RECT,
    pub len_minus: RECT,
    pub len_plus: RECT,
    pub len_label: RECT,
    pub toggles: [RECT; 6],
    pub btn_regen: RECT,
    pub btn_insert: RECT,
    pub btn_copy: RECT,
    pub btn_close: RECT,
    pub hint_line1: RECT,
    pub hint_line2: RECT,
}

#[derive(Clone, Copy)]
struct PasswordGenPaintedColors {
    title_txt_rc: RECT,
    minus_fg: u32,
    plus_fg: u32,
    toggle_fgs: [u32; 6],
    regen_fg: u32,
    ins_fg: u32,
    copy_fg: u32,
    close_fg: u32,
}

/// Shared zero-trace offline OS CSPRNG (`getrandom` `windows_legacy` -> `advapi32!SystemFunction036`)
/// password generator overlay (`Ctrl+G`, `BLK-07C`, `CRT7-L11`).
///
/// Renders strictly into custom scrubbed DIB surfaces with ZERO Win32 `EDIT`/`RichEdit` controls
/// and stores the active password strictly in `VirtualLock` [`GeneratedPassword`] memory.
/// When `WDA_EXCLUDEFROMCAPTURE` is inactive (`!wda_active`), masks the plaintext preview while
/// keeping `Insert` and Protected Clipboard copy available (`CRT-29` / `CRT6-M2`).
pub struct PasswordGenOverlay {
    opts: PasswordGenOptions,
    current: Option<GeneratedPassword>,
    can_insert: bool,
    wda_active: bool,
    has_error: bool,
}

impl PasswordGenOverlay {
    /// Creates a new password generator overlay assuming active capture protection (`wda_active = true`).
    #[must_use]
    pub fn new(can_insert: bool) -> Self {
        Self::new_with_capture_status(can_insert, true)
    }

    /// Creates a new password generator overlay with explicit `WDA_EXCLUDEFROMCAPTURE` status
    /// (`CRT-29` / `CRT6-M2`) and immediately generates a password from the OS CSPRNG.
    #[must_use]
    pub fn new_with_capture_status(can_insert: bool, wda_active: bool) -> Self {
        let mut overlay = Self {
            opts: PasswordGenOptions::default(),
            current: None,
            can_insert,
            wda_active,
            has_error: false,
        };
        overlay.regenerate();
        overlay
    }

    /// Updates capture-protection state (`WDA_EXCLUDEFROMCAPTURE`) dynamically (`CRT6-M2`).
    pub const fn set_wda_active(&mut self, wda_active: bool) {
        self.wda_active = wda_active;
    }

    /// Returns whether inserting into a text editor is currently enabled.
    #[must_use]
    pub const fn can_insert(&self) -> bool {
        self.can_insert
    }

    /// Returns a non-secret state snapshot (NEVER exposes generated password text).
    #[must_use]
    pub fn snapshot(&self) -> PasswordGenSnapshot {
        PasswordGenSnapshot {
            length: self.opts.length,
            entropy_bits: self
                .current
                .as_ref()
                .map_or(0, GeneratedPassword::entropy_bits),
            style: self.opts.style,
            virtual_locked: self
                .current
                .as_ref()
                .is_some_and(GeneratedPassword::is_virtual_locked),
            can_insert: self.can_insert,
            exclude_ambiguous: self.opts.charset.has(PasswordCharset::EXCLUDE_AMBIGUOUS),
            preview_state: if self.wda_active {
                PasswordPreviewState::Visible
            } else {
                PasswordPreviewState::MaskedNoWda
            },
        }
    }

    /// Extracts a `VirtualLock`-backed [`LockedBytes`] copy of the current password for insertion
    /// or Protected Clipboard (`CRT-30`, zero unlocked-heap `String` copy).
    #[must_use]
    pub fn current_password_locked(&self) -> Option<LockedBytes> {
        self.current
            .as_ref()
            .filter(|p| !p.as_bytes().is_empty())
            .map(|p| LockedBytes::from_slice(p.as_bytes()))
    }

    /// Wipes the previous password and generates a fresh password from the OS CSPRNG.
    pub fn regenerate(&mut self) {
        if let Some(ref mut prev) = self.current {
            prev.wipe();
        }
        self.current = None;
        match generate_password(&self.opts) {
            Ok(pw) => {
                self.current = Some(pw);
                self.has_error = false;
            }
            Err(_) => {
                self.has_error = true;
            }
        }
    }

    /// Sets password length clamped to `12..=64` and regenerates immediately.
    pub fn set_length(&mut self, len: usize) {
        self.opts.length = len.clamp(PASSWORD_GEN_MIN_LEN, PASSWORD_GEN_MAX_LEN);
        self.regenerate();
    }

    /// Adjusts password length by `delta` within `12..=64` and regenerates immediately.
    pub fn adjust_length(&mut self, delta: isize) {
        let next = if delta < 0 {
            self.opts.length.saturating_sub(delta.unsigned_abs())
        } else {
            self.opts.length.saturating_add(delta.unsigned_abs())
        };
        self.set_length(next);
    }

    /// Toggles a [`PasswordCharset`] flag while keeping at least one class active.
    ///
    /// If both `UPPERCASE` and `LOWERCASE` are disabled while in [`PasswordStyle::Pronounceable`],
    /// switches automatically to [`PasswordStyle::Random`] so disabled letter classes are never
    /// emitted (`BLK10-EXT-14`).
    pub fn toggle_charset(&mut self, flag: u8) {
        let mut next = self.opts.charset;
        next.toggle(flag);
        if !next.has_any_class() {
            return;
        }
        self.opts.charset = next;
        if self.opts.style == PasswordStyle::Pronounceable
            && !self.opts.charset.has(PasswordCharset::UPPERCASE)
            && !self.opts.charset.has(PasswordCharset::LOWERCASE)
        {
            self.opts.style = PasswordStyle::Random;
        }
        self.regenerate();
    }

    /// Toggles between random CSPRNG and pronounceable syllable mode.
    ///
    /// Enabling pronounceable mode automatically activates `LOWERCASE` if neither letter class is
    /// currently enabled (`BLK10-EXT-14`).
    pub fn toggle_pronounceable(&mut self) {
        self.opts.style = match self.opts.style {
            PasswordStyle::Random => {
                if !self.opts.charset.has(PasswordCharset::UPPERCASE)
                    && !self.opts.charset.has(PasswordCharset::LOWERCASE)
                {
                    self.opts.charset = self.opts.charset.with(PasswordCharset::LOWERCASE, true);
                }
                PasswordStyle::Pronounceable
            }
            PasswordStyle::Pronounceable => {
                if !self.opts.charset.has_any_class() {
                    self.opts.charset = PasswordCharset::all();
                }
                PasswordStyle::Random
            }
        };
        self.regenerate();
    }

    /// Handles keyboard shortcuts while the `Ctrl+G` overlay is open.
    pub fn handle_keydown(&mut self, vk: u16) -> PasswordGenCommand {
        match vk {
            v if v == VK_ESCAPE => PasswordGenCommand::Close,
            v if v == VK_RETURN => {
                if self.can_insert {
                    PasswordGenCommand::Insert
                } else {
                    PasswordGenCommand::CopyProtected
                }
            }
            v if v == VK_SPACE || v == 0x52 => {
                self.regenerate();
                PasswordGenCommand::Redraw
            }
            0x49 if self.can_insert => PasswordGenCommand::Insert,
            0x43 => PasswordGenCommand::CopyProtected,
            v if v == VK_LEFT || v == VK_OEM_MINUS || v == 0x6D => {
                self.adjust_length(-1);
                PasswordGenCommand::Redraw
            }
            v if v == VK_RIGHT || v == VK_OEM_PLUS || v == 0x6B => {
                self.adjust_length(1);
                PasswordGenCommand::Redraw
            }
            v if v == VK_PRIOR => {
                self.adjust_length(4);
                PasswordGenCommand::Redraw
            }
            v if v == VK_NEXT => {
                self.adjust_length(-4);
                PasswordGenCommand::Redraw
            }
            0x31 => {
                self.toggle_charset(PasswordCharset::UPPERCASE);
                PasswordGenCommand::Redraw
            }
            0x32 => {
                self.toggle_charset(PasswordCharset::LOWERCASE);
                PasswordGenCommand::Redraw
            }
            0x33 => {
                self.toggle_charset(PasswordCharset::DIGITS);
                PasswordGenCommand::Redraw
            }
            0x34 => {
                self.toggle_charset(PasswordCharset::SYMBOLS);
                PasswordGenCommand::Redraw
            }
            0x35 => {
                self.toggle_charset(PasswordCharset::EXCLUDE_AMBIGUOUS);
                PasswordGenCommand::Redraw
            }
            0x36 => {
                self.toggle_pronounceable();
                PasswordGenCommand::Redraw
            }
            _ => PasswordGenCommand::None,
        }
    }

    /// Handles mouse clicks inside (or outside) the centered `Ctrl+G` card.
    pub fn handle_click(&mut self, client: RECT, dpi: u32, x: i32, y: i32) -> PasswordGenCommand {
        let r = compute_password_gen_layout(client, dpi, self.can_insert);
        if !pt_in_rect(r.card, x, y) {
            return PasswordGenCommand::Close;
        }
        if pt_in_rect(r.len_minus, x, y) {
            self.adjust_length(-1);
            return PasswordGenCommand::Redraw;
        }
        if pt_in_rect(r.len_plus, x, y) {
            self.adjust_length(1);
            return PasswordGenCommand::Redraw;
        }
        let flags = [
            PasswordCharset::UPPERCASE,
            PasswordCharset::LOWERCASE,
            PasswordCharset::DIGITS,
            PasswordCharset::SYMBOLS,
            PasswordCharset::EXCLUDE_AMBIGUOUS,
        ];
        for (idx, chip) in r.toggles.iter().enumerate() {
            if pt_in_rect(*chip, x, y) {
                if idx == 5 {
                    self.toggle_pronounceable();
                } else if let Some(&flag) = flags.get(idx) {
                    self.toggle_charset(flag);
                }
                return PasswordGenCommand::Redraw;
            }
        }
        if pt_in_rect(r.btn_regen, x, y) {
            self.regenerate();
            return PasswordGenCommand::Redraw;
        }
        if self.can_insert && pt_in_rect(r.btn_insert, x, y) {
            return PasswordGenCommand::Insert;
        }
        if pt_in_rect(r.btn_copy, x, y) {
            return PasswordGenCommand::CopyProtected;
        }
        if pt_in_rect(r.btn_close, x, y) {
            return PasswordGenCommand::Close;
        }
        PasswordGenCommand::None
    }

    /// Paints the Fluent `Ctrl+G` password generator card onto an active `ScrubbedDib`.
    ///
    /// # Safety
    /// Caller must supply a live `ScrubbedDib` and live `theme` font handles during `WM_PAINT`.
    pub unsafe fn paint_on_dib(&self, dib: &mut ScrubbedDib, client: RECT, theme: &ThemeResources) {
        ScrubbedDib::flush_gdi();
        let r = compute_password_gen_layout(client, theme.dpi, self.can_insert);
        let painted = self.paint_shapes_on_dib(dib, client, &r, theme);
        // SAFETY: `dib` and `theme` fonts are live during this paint pass.
        unsafe {
            self.paint_texts_on_dib(dib, &r, theme, &painted);
        }
    }

    fn paint_shapes_on_dib(
        &self,
        dib: &mut ScrubbedDib,
        client: RECT,
        r: &PasswordGenLayout,
        theme: &ThemeResources,
    ) -> PasswordGenPaintedColors {
        let p = &theme.palette;
        let dpi = theme.dpi;
        let r12 = f32::from(i16::try_from(scale_px(12, dpi)).unwrap_or(12));
        let r9 = f32::from(i16::try_from(scale_px(9, dpi)).unwrap_or(9));
        let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
        let spread = f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6));
        let active_flags = [
            self.opts.charset.has(PasswordCharset::UPPERCASE),
            self.opts.charset.has(PasswordCharset::LOWERCASE),
            self.opts.charset.has(PasswordCharset::DIGITS),
            self.opts.charset.has(PasswordCharset::SYMBOLS),
            self.opts.charset.has(PasswordCharset::EXCLUDE_AMBIGUOUS),
            self.opts.style == PasswordStyle::Pronounceable,
        ];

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
        draw_icon(&mut canvas, FluentIcon::KeyGen, ic_rc, p.accent_text);
        let title_txt_rc = rect_xywh(
            ic_rc.right + scale_px(8, dpi),
            r.title.top,
            (r.title.right - ic_rc.right - scale_px(8, dpi)).max(40),
            rect_h(r.title),
        );

        canvas.fill_bordered_rounded_rect(r.pw_box, r9, p.input_bg, p.border_focus, 1.5);
        let minus_fg = paint_fluent_button_bg(
            &mut canvas,
            r.len_minus,
            r7,
            FluentBtnVariant::Secondary,
            FluentBtnState::Rest,
            false,
            p,
        );
        let plus_fg = paint_fluent_button_bg(
            &mut canvas,
            r.len_plus,
            r7,
            FluentBtnVariant::Secondary,
            FluentBtnState::Rest,
            false,
            p,
        );

        let mut toggle_fgs = [p.text_primary; 6];
        for (idx, (chip_rc, &active)) in r.toggles.iter().zip(active_flags.iter()).enumerate() {
            let (fill, border, fg) = if active {
                (p.accent, None, p.text_on_accent)
            } else {
                (p.secondary_bg, Some(p.border), p.text_primary)
            };
            paint_fluent_pill(&mut canvas, *chip_rc, fill, border);
            if let Some(slot) = toggle_fgs.get_mut(idx) {
                *slot = fg;
            }
        }

        let (regen_fg, ins_fg, copy_fg, close_fg) = self.paint_footer_shapes(&mut canvas, r, r7, p);

        PasswordGenPaintedColors {
            title_txt_rc,
            minus_fg,
            plus_fg,
            toggle_fgs,
            regen_fg,
            ins_fg,
            copy_fg,
            close_fg,
        }
    }

    fn paint_footer_shapes(
        &self,
        canvas: &mut crate::fluent_dib::DibCanvas<'_>,
        r: &PasswordGenLayout,
        r7: f32,
        p: &crate::theme::Palette,
    ) -> (u32, u32, u32, u32) {
        let regen_fg = paint_fluent_button_bg(
            canvas,
            r.btn_regen,
            r7,
            FluentBtnVariant::Secondary,
            FluentBtnState::Rest,
            false,
            p,
        );
        let ins_fg = if self.can_insert {
            paint_fluent_button_bg(
                canvas,
                r.btn_insert,
                r7,
                FluentBtnVariant::Primary,
                FluentBtnState::Rest,
                false,
                p,
            )
        } else {
            p.text_on_accent
        };
        let copy_var = if self.can_insert {
            FluentBtnVariant::Secondary
        } else {
            FluentBtnVariant::Primary
        };
        let copy_fg = paint_fluent_button_bg(
            canvas,
            r.btn_copy,
            r7,
            copy_var,
            FluentBtnState::Rest,
            false,
            p,
        );
        let close_fg = paint_fluent_button_bg(
            canvas,
            r.btn_close,
            r7,
            FluentBtnVariant::Subtle,
            FluentBtnState::Rest,
            false,
            p,
        );
        (regen_fg, ins_fg, copy_fg, close_fg)
    }

    /// # Safety
    /// `dib` must hold a valid memory DC and `theme` fonts must be live during `WM_PAINT`.
    unsafe fn paint_texts_on_dib(
        &self,
        dib: &mut ScrubbedDib,
        r: &PasswordGenLayout,
        theme: &ThemeResources,
        c: &PasswordGenPaintedColors,
    ) {
        let p = &theme.palette;
        let dpi = theme.dpi;
        let lang = theme.lang;
        let hdc = dib.hdc();
        let display = if self.has_error {
            crate::i18n_gui::pwgen_err(lang)
        } else {
            self.current.as_ref().map_or("", GeneratedPassword::as_str)
        };
        let ent = self
            .current
            .as_ref()
            .map_or(0, GeneratedPassword::entropy_bits);
        let len_lbl = crate::i18n_gui::pwgen_length_entropy_line(self.opts.length, ent, lang);

        // SAFETY: Caller guarantees live `dib` DC and `theme` fonts.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                c.title_txt_rc,
                crate::i18n_gui::pwgen_title(lang),
                theme.font_section,
                p.text_primary,
                FluentAlign::Left,
            );
            let pw_inner = inset_rect(r.pw_box, scale_px(10, dpi), scale_px(4, dpi));
            self.paint_password_box_text_on_dib(hdc, pw_inner, display, theme);
            draw_zeroizing_text_single(
                hdc,
                r.len_minus,
                "−",
                theme.font_section,
                c.minus_fg,
                FluentAlign::Center,
            );
            draw_zeroizing_text_single(
                hdc,
                r.len_plus,
                "+",
                theme.font_section,
                c.plus_fg,
                FluentAlign::Center,
            );
            draw_zeroizing_text_single(
                hdc,
                r.len_label,
                &len_lbl,
                theme.font_small,
                p.text_primary,
                FluentAlign::Left,
            );
            self.paint_footer_texts_on_dib(hdc, r, theme, c);
        }
    }

    /// # Safety
    /// `hdc` must be a valid DIB memory DC and `theme` fonts must be live.
    unsafe fn paint_password_box_text_on_dib(
        &self,
        hdc: HDC,
        pw_inner: RECT,
        display: &str,
        theme: &ThemeResources,
    ) {
        let p = &theme.palette;
        // SAFETY: Caller guarantees live `hdc` and `theme` fonts.
        unsafe {
            if self.has_error {
                draw_zeroizing_text_single(
                    hdc,
                    pw_inner,
                    display,
                    theme.font_small,
                    p.danger_text,
                    FluentAlign::Center,
                );
            } else if !self.wda_active {
                // CRT-29 / CRT6-M2: Mask generated plaintext preview when `WDA_EXCLUDEFROMCAPTURE`
                // is inactive while still allowing Insert / Protected Clipboard copy.
                let half_h = (rect_h(pw_inner) / 2).max(1);
                let top_rc = rect_xywh(pw_inner.left, pw_inner.top, rect_w(pw_inner), half_h);
                let bot_rc = rect_xywh(
                    pw_inner.left,
                    pw_inner.top + half_h,
                    rect_w(pw_inner),
                    rect_h(pw_inner) - half_h,
                );
                let bullet_count = self.opts.length.clamp(12, 24);
                let bullets = "\u{2022}".repeat(bullet_count);
                draw_zeroizing_text_single(
                    hdc,
                    top_rc,
                    &bullets,
                    theme.font_mono,
                    p.text_primary,
                    FluentAlign::Center,
                );
                draw_zeroizing_text_single(
                    hdc,
                    bot_rc,
                    crate::i18n_gui::pwgen_wda_masked(theme.lang),
                    theme.font_small,
                    p.warning_text,
                    FluentAlign::Center,
                );
            } else if display.len() > PASSWORD_GEN_WRAP_THRESHOLD && display.is_ascii() {
                // Split long generated passwords (up to 64 chars) across 2 centered monospace
                // lines so `64×'W'` never truncates with `"..."` across 96..=192 DPI or 640px
                // compact windows (`BLK10-EXT-21`, `DEC-009`).
                let mid = display.len() / 2;
                let (top_half, bot_half) = display.split_at(mid);
                let half_h = (rect_h(pw_inner) / 2).max(1);
                let top_rc = rect_xywh(pw_inner.left, pw_inner.top, rect_w(pw_inner), half_h);
                let bot_rc = rect_xywh(
                    pw_inner.left,
                    pw_inner.top + half_h,
                    rect_w(pw_inner),
                    rect_h(pw_inner) - half_h,
                );
                draw_zeroizing_text_single(
                    hdc,
                    top_rc,
                    top_half,
                    theme.font_mono,
                    p.text_primary,
                    FluentAlign::Center,
                );
                draw_zeroizing_text_single(
                    hdc,
                    bot_rc,
                    bot_half,
                    theme.font_mono,
                    p.text_primary,
                    FluentAlign::Center,
                );
            } else {
                draw_zeroizing_text_single(
                    hdc,
                    pw_inner,
                    display,
                    theme.font_mono,
                    p.text_primary,
                    FluentAlign::Center,
                );
            }
        }
    }

    /// # Safety
    /// `hdc` must be a valid DIB memory DC and `theme` fonts must be live.
    unsafe fn paint_footer_texts_on_dib(
        &self,
        hdc: HDC,
        r: &PasswordGenLayout,
        theme: &ThemeResources,
        c: &PasswordGenPaintedColors,
    ) {
        let p = &theme.palette;
        let dpi = theme.dpi;
        let lang = theme.lang;
        let pad4 = scale_px(4, dpi);
        let toggle_labels = crate::i18n_gui::pwgen_toggle_labels(lang);
        // SAFETY: Caller guarantees live `hdc` and `theme` fonts.
        unsafe {
            for ((chip_rc, &txt), &fg) in r
                .toggles
                .iter()
                .zip(toggle_labels.iter())
                .zip(c.toggle_fgs.iter())
            {
                draw_zeroizing_text_single(
                    hdc,
                    inset_rect(*chip_rc, pad4, 0),
                    txt,
                    theme.font_small,
                    fg,
                    FluentAlign::Center,
                );
            }
            draw_zeroizing_text_single(
                hdc,
                inset_rect(r.btn_regen, pad4, 0),
                crate::i18n_gui::pwgen_btn_new(lang),
                theme.font_small,
                c.regen_fg,
                FluentAlign::Center,
            );
            if self.can_insert {
                draw_zeroizing_text_single(
                    hdc,
                    inset_rect(r.btn_insert, pad4, 0),
                    crate::i18n_gui::pwgen_btn_insert(lang),
                    theme.font_section,
                    c.ins_fg,
                    FluentAlign::Center,
                );
                draw_zeroizing_text_single(
                    hdc,
                    inset_rect(r.btn_copy, pad4, 0),
                    crate::i18n_gui::pwgen_btn_copy(true, lang),
                    theme.font_small,
                    c.copy_fg,
                    FluentAlign::Center,
                );
            } else {
                draw_zeroizing_text_single(
                    hdc,
                    inset_rect(r.btn_copy, pad4, 0),
                    crate::i18n_gui::pwgen_btn_copy(false, lang),
                    theme.font_section,
                    c.copy_fg,
                    FluentAlign::Center,
                );
            }
            draw_zeroizing_text_single(
                hdc,
                inset_rect(r.btn_close, pad4, 0),
                crate::i18n_gui::kbd_esc(lang),
                theme.font_small,
                c.close_fg,
                FluentAlign::Center,
            );
            draw_zeroizing_text_single(
                hdc,
                r.hint_line1,
                crate::i18n_gui::pwgen_hint1(lang),
                theme.font_small,
                p.text_muted,
                FluentAlign::Left,
            );
            draw_zeroizing_text_single(
                hdc,
                r.hint_line2,
                crate::i18n_gui::pwgen_hint2(lang),
                theme.font_small,
                p.text_muted,
                FluentAlign::Left,
            );
        }
    }

    /// Deterministically zeroes the locked password buffer.
    pub fn wipe(&mut self) {
        if let Some(ref mut pw) = self.current {
            pw.wipe();
        }
        self.current = None;
    }
}

impl Drop for PasswordGenOverlay {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Character-length threshold above which [`PasswordGenOverlay`] splits the monospace password
/// display across 2 centered lines to prevent truncation up to `64×'W'` across `96..=192` DPI
/// (`BLK10-EXT-21`).
pub const PASSWORD_GEN_WRAP_THRESHOLD: usize = 36;

/// Computes dynamic DPI-scaled geometry for [`PasswordGenOverlay`] with zero magic card height.
#[must_use]
pub fn compute_password_gen_layout(client: RECT, dpi: u32, can_insert: bool) -> PasswordGenLayout {
    let pad = scale_px(16, dpi);
    let gap = scale_px(6, dpi);
    let cw = rect_w(client).max(1);
    let max_card_w = (cw - scale_px(32, dpi)).max(scale_px(360, dpi)).min(cw);
    let card_w = scale_px(640, dpi).min(max_card_w);
    let inner_w = (card_w - pad * 2).max(200);

    let title_h = scale_px(24, dpi);
    let pw_h = scale_px(52, dpi);
    let btn_h = scale_px(30, dpi);
    let hint_h = scale_px(20, dpi);

    let title_rel = pad;
    let pw_rel = title_rel + title_h + scale_px(8, dpi);
    let len_rel = pw_rel + pw_h + scale_px(10, dpi);
    let chip_row1_rel = len_rel + btn_h + scale_px(10, dpi);
    let chip_row2_rel = chip_row1_rel + btn_h + gap;
    let act_rel = chip_row2_rel + btn_h + scale_px(12, dpi);
    let hint1_rel = act_rel + btn_h + scale_px(10, dpi);
    let hint2_rel = hint1_rel + hint_h + scale_px(2, dpi);
    let card_h = hint2_rel + hint_h + pad;

    let cx = (client.left + (rect_w(client) - card_w) / 2).max(client.left);
    let cy = (client.top + (rect_h(client) - card_h) / 2).max(client.top);
    let card = rect_xywh(cx, cy, card_w, card_h);

    let title = rect_xywh(cx + pad, cy + title_rel, inner_w, title_h);
    let pw_box = rect_xywh(cx + pad, cy + pw_rel, inner_w, pw_h);

    let len_y = cy + len_rel;
    let len_minus = rect_xywh(cx + pad, len_y, scale_px(32, dpi), btn_h);
    let len_plus = rect_xywh(len_minus.right + gap, len_y, scale_px(32, dpi), btn_h);
    let len_lbl_x = len_plus.right + scale_px(10, dpi);
    let len_label = rect_xywh(
        len_lbl_x,
        len_y,
        (card.right - pad - len_lbl_x).max(100),
        btn_h,
    );

    let chip_row1_y = cy + chip_row1_rel;
    let chip_row2_y = cy + chip_row2_rel;
    let chip_w = (inner_w - gap * 2) / 3;
    let chip_w_last = (inner_w - gap * 2 - chip_w * 2).max(chip_w);
    let toggles = [
        rect_xywh(cx + pad, chip_row1_y, chip_w, btn_h),
        rect_xywh(cx + pad + chip_w + gap, chip_row1_y, chip_w, btn_h),
        rect_xywh(
            cx + pad + (chip_w + gap) * 2,
            chip_row1_y,
            chip_w_last,
            btn_h,
        ),
        rect_xywh(cx + pad, chip_row2_y, chip_w, btn_h),
        rect_xywh(cx + pad + chip_w + gap, chip_row2_y, chip_w, btn_h),
        rect_xywh(
            cx + pad + (chip_w + gap) * 2,
            chip_row2_y,
            chip_w_last,
            btn_h,
        ),
    ];

    let act_y = cy + act_rel;
    let regen_w = scale_px(108, dpi);
    let close_w = scale_px(68, dpi);
    let rem_w = (inner_w - regen_w - close_w - gap * 2).max(120);
    let btn_regen = rect_xywh(cx + pad, act_y, regen_w, btn_h);
    let (btn_insert, btn_copy) = if can_insert {
        let half = (rem_w - gap) / 2;
        (
            rect_xywh(btn_regen.right + gap, act_y, half, btn_h),
            rect_xywh(
                btn_regen.right + gap + half + gap,
                act_y,
                rem_w - gap - half,
                btn_h,
            ),
        )
    } else {
        (
            rect_xywh(0, 0, 0, 0),
            rect_xywh(btn_regen.right + gap, act_y, rem_w, btn_h),
        )
    };
    let btn_close = rect_xywh(card.right - pad - close_w, act_y, close_w, btn_h);

    let hint_line1 = rect_xywh(cx + pad, cy + hint1_rel, inner_w, hint_h);
    let hint_line2 = rect_xywh(cx + pad, cy + hint2_rel, inner_w, hint_h);

    PasswordGenLayout {
        card,
        pad,
        title,
        pw_box,
        len_minus,
        len_plus,
        len_label,
        toggles,
        btn_regen,
        btn_insert,
        btn_copy,
        btn_close,
        hint_line1,
        hint_line2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ThemeMode;
    use windows_sys::Win32::Graphics::Gdi::{GetDC, ReleaseDC};

    #[test]
    fn crt6_m2_wda_inactive_masks_preview_while_preserving_locked_password_for_copy_insert() {
        let mut pg = PasswordGenOverlay::new_with_capture_status(true, false);
        assert_eq!(
            pg.snapshot().preview_state,
            PasswordPreviewState::MaskedNoWda
        );
        let locked = pg
            .current_password_locked()
            .expect("locked password must remain available for copy/insert");
        assert_eq!(locked.len(), pg.snapshot().length);

        let client = rect_xywh(0, 0, 760, 480);
        let theme = ThemeResources::new(ThemeMode::Light, 96);
        // SAFETY: Queries desktop DC solely as pixel-format reference for `ScrubbedDib`.
        let screen = unsafe { GetDC(core::ptr::null_mut()) };
        assert!(!screen.is_null());

        // SAFETY: Paints into temporary `ScrubbedDib`s and releases `screen` DC cleanly.
        let (masked_pixels, unmasked_pixels) = unsafe {
            let mut dib_masked = ScrubbedDib::new(screen, 760, 480).expect("dib_masked");
            pg.paint_on_dib(&mut dib_masked, client, &theme);
            let m = dib_masked.pixels().to_vec();

            pg.set_wda_active(true);
            assert_eq!(pg.snapshot().preview_state, PasswordPreviewState::Visible);
            let mut dib_plain = ScrubbedDib::new(screen, 760, 480).expect("dib_plain");
            pg.paint_on_dib(&mut dib_plain, client, &theme);
            let u = dib_plain.pixels().to_vec();
            let _ = ReleaseDC(core::ptr::null_mut(), screen);
            (m, u)
        };

        assert_ne!(
            masked_pixels, unmasked_pixels,
            "CRT6-M2: !wda_active paint must render masked bullets + WDA notice instead of plaintext"
        );
    }
}
