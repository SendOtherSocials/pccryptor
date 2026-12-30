use pccryptor_core::{shred_storage_notice_short, OperationMode};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::HDC;

use crate::app_icon::brand_icon_rgba;
use crate::fluent_dib::{DibCanvas, ScrubbedDib};
use crate::fluent_icons::{draw_icon, FluentIcon};
use crate::fluent_widgets::{
    draw_zeroizing_text_single, draw_zeroizing_text_wrapped, inset_rect, paint_fluent_pill,
    FluentAlign,
};
use crate::i18n_gui::main_ui;
use crate::layout::{rect_h, rect_w, rect_xywh, LayoutRects};
use crate::state::BannerTone;
use crate::theme::{scale_px, ThemeResources};

/// Snapshot of painted surface data drawn in `WM_PAINT` (cards, labels, hints, progress, banner).
pub struct PaintSnapshot<'a> {
    pub mode: OperationMode,
    pub busy: bool,
    pub capture_protected: bool,
    pub shred_source_after_verify: bool,
    pub source_hint_tone: BannerTone,
    pub source_hint_text: &'a str,
    pub progress_permille: u32,
    pub progress_tone: BannerTone,
    pub progress_text: &'a str,
    pub banner_tone: BannerTone,
    pub banner_text: &'a str,
}

/// Paints the full Fluent Variant A Main Window surface into a single anti-aliased `ScrubbedDib`.
pub(crate) fn paint_window_surface(
    target_hdc: HDC,
    client: RECT,
    layout: &LayoutRects,
    theme: &ThemeResources,
    snap: &PaintSnapshot<'_>,
) {
    let cw = rect_w(client);
    let ch = rect_h(client);
    if cw <= 0 || ch <= 0 || target_hdc.is_null() {
        return;
    }
    // SAFETY: `target_hdc` is valid during `WM_PAINT`; `ScrubbedDib` zeroizes pixels on `Drop`.
    let Some(mut dib) = (unsafe { ScrubbedDib::new(target_hdc, cw, ch) }) else {
        return;
    };

    {
        let mut canvas = dib.canvas();
        paint_fluent_shapes(&mut canvas, layout, theme, snap);
    }
    // SAFETY: `dib.hdc()` is valid for this paint pass and all `theme` fonts are live.
    unsafe {
        paint_fluent_texts(dib.hdc(), layout, theme, snap);
        dib.present_to(target_hdc, 0, 0);
    }
}

fn paint_fluent_shapes(
    canvas: &mut DibCanvas<'_>,
    layout: &LayoutRects,
    theme: &ThemeResources,
    snap: &PaintSnapshot<'_>,
) {
    let p = &theme.palette;
    let dpi = theme.dpi;
    let r12 = f32::from(i16::try_from(scale_px(12, dpi)).unwrap_or(12));
    let r9 = f32::from(i16::try_from(scale_px(9, dpi)).unwrap_or(9));
    let r8 = f32::from(i16::try_from(scale_px(8, dpi)).unwrap_or(8));
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));

    canvas.clear(p.window_bg);

    // Approved `B3-1` brand mark in Main Window Header (§10.4).
    if let Some(icon) = brand_icon_rgba() {
        canvas.blit_rgba_scaled(layout.brand_icon, icon.width, icon.height, &icon.rgba);
    } else {
        draw_icon(canvas, FluentIcon::ShieldCheck, layout.brand_icon, p.accent);
    }

    // WDA capture protection pill with live status dot.
    let (badge_fill, dot_col) = if snap.capture_protected {
        (p.success_bg, p.dot_ok)
    } else {
        (p.warning_bg, p.dot_warn)
    };
    paint_fluent_pill(canvas, layout.badge_capture, badge_fill, None);
    let dot_rad = f32::from(i16::try_from(scale_px(4, dpi)).unwrap_or(4));
    let badge_dot_x =
        f32::from(i16::try_from(layout.badge_capture.left + scale_px(14, dpi)).unwrap_or(14));
    let badge_dot_y = f32::from(
        i16::try_from(layout.badge_capture.top + rect_h(layout.badge_capture) / 2).unwrap_or(14),
    );
    canvas.fill_circle(badge_dot_x, badge_dot_y, dot_rad, dot_col);

    // 4 rounded `12 px` Fluent cards.
    for card in [
        layout.card_mode,
        layout.card_paths,
        layout.card_password,
        layout.card_action,
    ] {
        canvas.fill_bordered_rounded_rect(card, r12, p.card_bg, p.border, 1.0);
    }

    // Card 1: Segmented control track + conditional soft Shredder box.
    canvas.fill_rounded_rect(layout.segmented_track, r9, p.subtle_bg);
    if snap.mode == OperationMode::Encrypt {
        let (shred_bg, shred_border) = if snap.shred_source_after_verify {
            (p.warning_bg, p.warning_border)
        } else {
            (p.subtle_bg, p.divider)
        };
        canvas.fill_bordered_rounded_rect(layout.shred_box, r9, shred_bg, shred_border, 1.0);
    }

    // Card 2: Rounded input frames around borderless Win32 path EDITs + detection banner.
    let edit_bg = if snap.busy { p.disabled_bg } else { p.input_bg };
    canvas.fill_bordered_rounded_rect(layout.edit_source_frame, r7, edit_bg, p.border_strong, 1.0);
    canvas.fill_bordered_rounded_rect(layout.edit_dest_frame, r7, edit_bg, p.border_strong, 1.0);
    let (hint_fill, _) = p.banner_colors(snap.source_hint_tone);
    canvas.fill_bordered_rounded_rect(layout.source_hint, r8, hint_fill, p.border, 1.0);

    // Card 3: Subtle `VaultLock` micro-icon beside VirtualLock hint.
    let lock_sz = scale_px(14, dpi);
    let lock_rc = rect_xywh(
        layout.lbl_pw_hint.left,
        layout.lbl_pw_hint.top + (rect_h(layout.lbl_pw_hint) - lock_sz) / 2,
        lock_sz,
        lock_sz,
    );
    draw_icon(canvas, FluentIcon::VaultLock, lock_rc, p.text_muted);

    // Card 4: Sleek `8 px` rounded pill progress track + semantic fill + rounded status banner.
    paint_fluent_pill(canvas, layout.progress_bar, p.progress_track, None);
    let clamped = snap.progress_permille.min(1000);
    if clamped > 0 {
        let track_w = rect_w(layout.progress_bar);
        let fill_w_i64 = (i64::from(track_w) * i64::from(clamped) + 500) / 1000;
        let fill_w = i32::try_from(fill_w_i64)
            .unwrap_or(track_w)
            .max(rect_h(layout.progress_bar).min(track_w))
            .min(track_w);
        let fill_rect = rect_xywh(
            layout.progress_bar.left,
            layout.progress_bar.top,
            fill_w,
            rect_h(layout.progress_bar),
        );
        let fill_color = match snap.progress_tone {
            BannerTone::Success => p.success_text,
            BannerTone::Warning => p.warning_text,
            BannerTone::Error => p.danger,
            BannerTone::Neutral | BannerTone::Accent => p.accent,
        };
        paint_fluent_pill(canvas, fill_rect, fill_color, None);
    }

    let (banner_fill, _) = p.banner_colors(snap.banner_tone);
    canvas.fill_bordered_rounded_rect(layout.status_banner, r8, banner_fill, p.border, 1.0);
}

/// # Safety
/// `hdc` must be a valid GDI memory DC backed by the active `ScrubbedDib` and `theme` fonts live.
unsafe fn paint_fluent_texts(
    hdc: HDC,
    layout: &LayoutRects,
    theme: &ThemeResources,
    snap: &PaintSnapshot<'_>,
) {
    // SAFETY: Caller guarantees live `hdc` and `theme` fonts.
    unsafe {
        paint_fluent_header_and_mode_texts(hdc, layout, theme, snap);
        paint_fluent_body_and_footer_texts(hdc, layout, theme, snap);
    }
}

/// # Safety
/// `hdc` must be a valid GDI memory DC backed by the active `ScrubbedDib` and `theme` fonts live.
unsafe fn paint_fluent_header_and_mode_texts(
    hdc: HDC,
    layout: &LayoutRects,
    theme: &ThemeResources,
    snap: &PaintSnapshot<'_>,
) {
    let p = &theme.palette;
    let dpi = theme.dpi;
    let lang = theme.lang;

    draw_zeroizing_text_single(
        hdc,
        layout.title,
        "PcCryptor",
        theme.font_title,
        p.text_primary,
        FluentAlign::Left,
    );
    draw_zeroizing_text_single(
        hdc,
        layout.subtitle,
        main_ui::subtitle(lang),
        theme.font_small,
        p.text_muted,
        FluentAlign::Left,
    );
    let badge_ink = if snap.capture_protected {
        p.success_text
    } else {
        p.warning_text
    };
    let badge_txt = main_ui::badge_wda(snap.capture_protected, lang);
    let badge_txt_rc = RECT {
        left: layout.badge_capture.left + scale_px(22, dpi),
        top: layout.badge_capture.top,
        right: layout.badge_capture.right - scale_px(8, dpi),
        bottom: layout.badge_capture.bottom,
    };
    draw_zeroizing_text_single(
        hdc,
        badge_txt_rc,
        badge_txt,
        theme.font_badge,
        badge_ink,
        FluentAlign::Left,
    );

    if snap.mode == OperationMode::Encrypt {
        draw_zeroizing_text_single(
            hdc,
            layout.lbl_format,
            main_ui::lbl_format(lang),
            theme.font_section,
            p.text_primary,
            FluentAlign::Left,
        );
        let notice_color = if snap.shred_source_after_verify {
            p.warning_text
        } else {
            p.text_muted
        };
        let notice_rc = RECT {
            left: layout.lbl_shred_notice.left + scale_px(4, dpi),
            top: layout.lbl_shred_notice.top,
            right: layout.lbl_shred_notice.right - scale_px(4, dpi),
            bottom: layout.lbl_shred_notice.bottom,
        };
        draw_zeroizing_text_wrapped(
            hdc,
            notice_rc,
            shred_storage_notice_short(lang),
            theme.font_small,
            notice_color,
            FluentAlign::Left,
        );
    } else {
        draw_zeroizing_text_wrapped(
            hdc,
            layout.lbl_decrypt_info,
            main_ui::decrypt_info(lang),
            theme.font_small,
            p.text_muted,
            FluentAlign::Left,
        );
    }
}

/// # Safety
/// `hdc` must be a valid GDI memory DC backed by the active `ScrubbedDib` and `theme` fonts live.
unsafe fn paint_fluent_body_and_footer_texts(
    hdc: HDC,
    layout: &LayoutRects,
    theme: &ThemeResources,
    snap: &PaintSnapshot<'_>,
) {
    let p = &theme.palette;
    let dpi = theme.dpi;
    let lang = theme.lang;

    draw_zeroizing_text_single(
        hdc,
        layout.lbl_source,
        main_ui::lbl_source(lang),
        theme.font_section,
        p.text_primary,
        FluentAlign::Left,
    );
    let (_, hint_ink) = p.banner_colors(snap.source_hint_tone);
    draw_zeroizing_text_wrapped(
        hdc,
        inset_rect(layout.source_hint, scale_px(10, dpi), scale_px(6, dpi)),
        snap.source_hint_text,
        theme.font_small,
        hint_ink,
        FluentAlign::Left,
    );
    draw_zeroizing_text_single(
        hdc,
        layout.lbl_dest,
        main_ui::lbl_dest(lang),
        theme.font_section,
        p.text_primary,
        FluentAlign::Left,
    );

    draw_zeroizing_text_single(
        hdc,
        layout.lbl_password,
        main_ui::lbl_password(lang),
        theme.font_section,
        p.text_primary,
        FluentAlign::Left,
    );
    if snap.mode == OperationMode::Encrypt {
        draw_zeroizing_text_single(
            hdc,
            layout.lbl_confirm,
            main_ui::lbl_confirm(lang),
            theme.font_section,
            p.text_primary,
            FluentAlign::Left,
        );
    }
    let pw_hint_rc = RECT {
        left: layout.lbl_pw_hint.left + scale_px(20, dpi),
        top: layout.lbl_pw_hint.top,
        right: layout.lbl_pw_hint.right,
        bottom: layout.lbl_pw_hint.bottom,
    };
    draw_zeroizing_text_single(
        hdc,
        pw_hint_rc,
        main_ui::pw_hint(lang),
        theme.font_small,
        p.text_muted,
        FluentAlign::Left,
    );

    draw_zeroizing_text_single(
        hdc,
        layout.progress_text,
        snap.progress_text,
        theme.font_small,
        p.text_muted,
        FluentAlign::Left,
    );
    let (_, banner_ink) = p.banner_colors(snap.banner_tone);
    draw_zeroizing_text_wrapped(
        hdc,
        inset_rect(layout.status_banner, scale_px(12, dpi), scale_px(8, dpi)),
        snap.banner_text,
        theme.font_small,
        banner_ink,
        FluentAlign::Left,
    );
}
