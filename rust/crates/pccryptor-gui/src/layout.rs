use pccryptor_core::OperationMode;
use windows_sys::Win32::Foundation::{HWND, RECT, WPARAM};
use windows_sys::Win32::UI::Controls::SetScrollInfo;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SB_BOTTOM, SB_LINEDOWN, SB_LINEUP, SB_PAGEDOWN, SB_PAGEUP, SB_THUMBPOSITION, SB_THUMBTRACK,
    SB_TOP, SB_VERT, SCROLLINFO, SIF_PAGE, SIF_POS, SIF_RANGE,
};

use crate::theme::scale_px;

/// Minimum logical client width (96 DPI, `DEC-009` `SPLIT-SCREEN-ALL-SCREENS`: Windows `50/50`
/// Snap & `25%` compact `640×540` with zero clipping/overlap across `96..=192` DPI).
pub const MIN_WINDOW_W: i32 = 640;
/// Minimum logical client height (96 DPI, `DEC-009`: adaptive vertical scroll activates cleanly
/// whenever height is below full 4-card content height).
pub const MIN_WINDOW_H: i32 = 540;
/// Default logical client width (96 DPI).
pub const DEFAULT_WINDOW_W: i32 = 936;
/// Default logical client height (96 DPI).
pub const DEFAULT_WINDOW_H: i32 = 896;

/// Shifts `r` vertically by `dy` pixels.
#[must_use]
pub const fn shift_rect_y(r: RECT, dy: i32) -> RECT {
    RECT {
        left: r.left,
        top: r.top + dy,
        right: r.right,
        bottom: r.bottom + dy,
    }
}

/// Synchronizes a Win32 native `WS_VSCROLL` scrollbar for `hwnd` (`0` decrypted text in scroll
/// state) and returns the clamped `scroll_y` offset (`DEC-009`).
///
/// Automatically hides the scrollbar when `content_h <= client_h` (`scroll_y == 0`), keeping
/// full-height default layouts pixel-identical while enabling smooth scrolling in Snap/compact sizes.
#[must_use]
pub(crate) fn apply_vertical_scroll_bar(
    hwnd: HWND,
    content_h: i32,
    client_h: i32,
    scroll_y: i32,
) -> i32 {
    let max_scroll = (content_h - client_h).max(0);
    let clamped = scroll_y.clamp(0, max_scroll);
    if !hwnd.is_null() && client_h > 0 {
        let si = SCROLLINFO {
            cbSize: u32::try_from(core::mem::size_of::<SCROLLINFO>()).unwrap_or(28),
            fMask: SIF_RANGE | SIF_PAGE | SIF_POS,
            nMin: 0,
            nMax: (content_h - 1).max(0),
            nPage: u32::try_from(client_h.max(1)).unwrap_or(1),
            nPos: clamped,
            nTrackPos: clamped,
        };
        // SAFETY: `hwnd` is a live top-level Win32 window on the owning UI thread; `si` is a valid stack struct.
        unsafe {
            let _ = SetScrollInfo(hwnd, SB_VERT, core::ptr::from_ref(&si), 1);
        }
    }
    clamped
}

/// Computes the next vertical scroll position for a Win32 `WM_VSCROLL` message (`DEC-009`).
#[must_use]
pub fn compute_next_vscroll_pos(
    wparam: WPARAM,
    cur: i32,
    max_scroll: i32,
    page: i32,
    step: i32,
) -> i32 {
    if max_scroll <= 0 {
        return 0;
    }
    let code = i32::try_from(wparam & 0xFFFF).unwrap_or(-1);
    let track_pos = i32::try_from((wparam >> 16) & 0xFFFF).unwrap_or(cur);
    let next = match code {
        c if c == SB_LINEUP => cur.saturating_sub(step.max(1)),
        c if c == SB_LINEDOWN => cur.saturating_add(step.max(1)),
        c if c == SB_PAGEUP => cur.saturating_sub(page.max(step).max(1)),
        c if c == SB_PAGEDOWN => cur.saturating_add(page.max(step).max(1)),
        c if c == SB_TOP => 0,
        c if c == SB_BOTTOM => max_scroll,
        c if c == SB_THUMBTRACK || c == SB_THUMBPOSITION => track_pos,
        _ => cur,
    };
    next.clamp(0, max_scroll)
}

/// Helper constructing a `RECT` from `(x, y, width, height)`.
#[must_use]
pub const fn rect_xywh(x: i32, y: i32, w: i32, h: i32) -> RECT {
    RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

/// Width of a `RECT` (clamped at 0).
#[must_use]
pub const fn rect_w(r: RECT) -> i32 {
    if r.right > r.left {
        r.right - r.left
    } else {
        0
    }
}

/// Height of a `RECT` (clamped at 0).
#[must_use]
pub const fn rect_h(r: RECT) -> i32 {
    if r.bottom > r.top {
        r.bottom - r.top
    } else {
        0
    }
}

#[derive(Clone, Copy)]
struct Metrics {
    pad: i32,
    card_pad: i32,
    gap: i32,
    content_w: i32,
    inner_x: i32,
    inner_w: i32,
    dpi: u32,
}

impl Metrics {
    fn new(client_w: i32, dpi: u32) -> Self {
        let pad = scale_px(18, dpi);
        let card_pad = scale_px(14, dpi);
        let gap = scale_px(8, dpi);
        let content_w = (client_w - pad * 2).max(scale_px(400, dpi));
        let inner_x = pad + card_pad;
        let inner_w = (content_w - card_pad * 2).max(scale_px(200, dpi));
        Self {
            pad,
            card_pad,
            gap,
            content_w,
            inner_x,
            inner_w,
            dpi,
        }
    }

    fn s(self, logical: i32) -> i32 {
        scale_px(logical, self.dpi)
    }
}

/// Computed DPI-scaled rectangles for all Fluent cards, painted regions, and child controls.
#[derive(Clone, Copy)]
pub struct LayoutRects {
    pub brand_icon: RECT,
    pub title: RECT,
    pub subtitle: RECT,
    pub badge_capture: RECT,
    pub btn_companion: RECT,
    pub btn_lang: RECT,
    pub btn_theme: RECT,

    pub card_mode: RECT,
    pub segmented_track: RECT,
    pub btn_mode_encrypt: RECT,
    pub btn_mode_decrypt: RECT,
    pub lbl_format: RECT,
    pub btn_fmt_tfs2: RECT,
    pub btn_fmt_tfs1: RECT,
    pub shred_box: RECT,
    pub chk_shred_source: RECT,
    pub lbl_shred_notice: RECT,
    pub lbl_decrypt_info: RECT,

    pub card_paths: RECT,
    pub lbl_source: RECT,
    pub edit_source_frame: RECT,
    pub edit_source: RECT,
    pub btn_src_file: RECT,
    pub btn_src_dir: RECT,
    pub source_hint: RECT,
    pub lbl_dest: RECT,
    pub edit_dest_frame: RECT,
    pub edit_dest: RECT,
    pub btn_dest_pick: RECT,

    pub card_password: RECT,
    pub lbl_password: RECT,
    pub field_password: RECT,
    pub btn_toggle_pw: RECT,
    pub lbl_confirm: RECT,
    pub field_confirm: RECT,
    pub lbl_pw_hint: RECT,

    pub card_action: RECT,
    pub progress_bar: RECT,
    pub progress_text: RECT,
    pub btn_start: RECT,
    pub btn_viewer: RECT,
    pub btn_clear: RECT,
    pub btn_cancel: RECT,
    pub status_banner: RECT,
    /// Full unclipped logical-to-device content height (`card_action.bottom + pad`) for `WS_VSCROLL`.
    pub content_height: i32,
}

/// Returns the unshifted pixel width of `status_banner` for `(client_w, dpi)` (`CRT8-L05`).
#[must_use]
pub fn main_banner_width(client_w: i32, dpi: u32) -> i32 {
    Metrics::new(client_w, dpi).inner_w
}

impl LayoutRects {
    /// Computes responsive DPI-scaled Fluent Variant A rects for the given client area and mode.
    #[must_use]
    pub fn compute(client_w: i32, client_h: i32, dpi: u32, mode: OperationMode) -> Self {
        Self::compute_with_banner_height(client_w, client_h, dpi, mode, 0)
    }

    /// Computes responsive DPI-scaled Fluent Variant A rects allowing `status_banner` to grow
    /// dynamically to `min_banner_h_override` when multi-line degradation warnings are active
    /// (`CRT8-L05`).
    #[must_use]
    pub fn compute_with_banner_height(
        client_w: i32,
        client_h: i32,
        dpi: u32,
        mode: OperationMode,
        min_banner_h_override: i32,
    ) -> Self {
        let m = Metrics::new(client_w, dpi);
        let section_gap = m.s(10);

        let hdr = compute_header(m);
        let mc = compute_mode_card(m, hdr.next_y, mode);
        let pc = compute_paths_card(m, mc.card_mode.bottom + section_gap);
        let pwc = compute_password_card(m, pc.card_paths.bottom + section_gap, mode);
        let ac = compute_action_card(
            m,
            pwc.card_password.bottom + section_gap,
            client_h,
            min_banner_h_override,
        );
        let content_height = ac.card_action.bottom + m.pad;

        Self {
            brand_icon: hdr.brand_icon,
            title: hdr.title,
            subtitle: hdr.subtitle,
            badge_capture: hdr.badge_capture,
            btn_companion: hdr.btn_companion,
            btn_lang: hdr.btn_lang,
            btn_theme: hdr.btn_theme,
            card_mode: mc.card_mode,
            segmented_track: mc.segmented_track,
            btn_mode_encrypt: mc.btn_mode_encrypt,
            btn_mode_decrypt: mc.btn_mode_decrypt,
            lbl_format: mc.lbl_format,
            btn_fmt_tfs2: mc.btn_fmt_tfs2,
            btn_fmt_tfs1: mc.btn_fmt_tfs1,
            shred_box: mc.shred_box,
            chk_shred_source: mc.chk_shred_source,
            lbl_shred_notice: mc.lbl_shred_notice,
            lbl_decrypt_info: mc.lbl_decrypt_info,
            card_paths: pc.card_paths,
            lbl_source: pc.lbl_source,
            edit_source_frame: pc.edit_source_frame,
            edit_source: pc.edit_source,
            btn_src_file: pc.btn_src_file,
            btn_src_dir: pc.btn_src_dir,
            source_hint: pc.source_hint,
            lbl_dest: pc.lbl_dest,
            edit_dest_frame: pc.edit_dest_frame,
            edit_dest: pc.edit_dest,
            btn_dest_pick: pc.btn_dest_pick,
            card_password: pwc.card_password,
            lbl_password: pwc.lbl_password,
            field_password: pwc.field_password,
            btn_toggle_pw: pwc.btn_toggle_pw,
            lbl_confirm: pwc.lbl_confirm,
            field_confirm: pwc.field_confirm,
            lbl_pw_hint: pwc.lbl_pw_hint,
            card_action: ac.card_action,
            progress_bar: ac.progress_bar,
            progress_text: ac.progress_text,
            btn_start: ac.btn_start,
            btn_viewer: ac.btn_viewer,
            btn_clear: ac.btn_clear,
            btn_cancel: ac.btn_cancel,
            status_banner: ac.status_banner,
            content_height,
        }
    }

    /// Returns a copy of all layout rectangles shifted vertically by `dy` (e.g. `-scroll_y`).
    #[must_use]
    pub const fn shifted_y(self, dy: i32) -> Self {
        if dy == 0 {
            return self;
        }
        Self {
            brand_icon: shift_rect_y(self.brand_icon, dy),
            title: shift_rect_y(self.title, dy),
            subtitle: shift_rect_y(self.subtitle, dy),
            badge_capture: shift_rect_y(self.badge_capture, dy),
            btn_companion: shift_rect_y(self.btn_companion, dy),
            btn_lang: shift_rect_y(self.btn_lang, dy),
            btn_theme: shift_rect_y(self.btn_theme, dy),
            card_mode: shift_rect_y(self.card_mode, dy),
            segmented_track: shift_rect_y(self.segmented_track, dy),
            btn_mode_encrypt: shift_rect_y(self.btn_mode_encrypt, dy),
            btn_mode_decrypt: shift_rect_y(self.btn_mode_decrypt, dy),
            lbl_format: shift_rect_y(self.lbl_format, dy),
            btn_fmt_tfs2: shift_rect_y(self.btn_fmt_tfs2, dy),
            btn_fmt_tfs1: shift_rect_y(self.btn_fmt_tfs1, dy),
            shred_box: shift_rect_y(self.shred_box, dy),
            chk_shred_source: shift_rect_y(self.chk_shred_source, dy),
            lbl_shred_notice: shift_rect_y(self.lbl_shred_notice, dy),
            lbl_decrypt_info: shift_rect_y(self.lbl_decrypt_info, dy),
            card_paths: shift_rect_y(self.card_paths, dy),
            lbl_source: shift_rect_y(self.lbl_source, dy),
            edit_source_frame: shift_rect_y(self.edit_source_frame, dy),
            edit_source: shift_rect_y(self.edit_source, dy),
            btn_src_file: shift_rect_y(self.btn_src_file, dy),
            btn_src_dir: shift_rect_y(self.btn_src_dir, dy),
            source_hint: shift_rect_y(self.source_hint, dy),
            lbl_dest: shift_rect_y(self.lbl_dest, dy),
            edit_dest_frame: shift_rect_y(self.edit_dest_frame, dy),
            edit_dest: shift_rect_y(self.edit_dest, dy),
            btn_dest_pick: shift_rect_y(self.btn_dest_pick, dy),
            card_password: shift_rect_y(self.card_password, dy),
            lbl_password: shift_rect_y(self.lbl_password, dy),
            field_password: shift_rect_y(self.field_password, dy),
            btn_toggle_pw: shift_rect_y(self.btn_toggle_pw, dy),
            lbl_confirm: shift_rect_y(self.lbl_confirm, dy),
            field_confirm: shift_rect_y(self.field_confirm, dy),
            lbl_pw_hint: shift_rect_y(self.lbl_pw_hint, dy),
            card_action: shift_rect_y(self.card_action, dy),
            progress_bar: shift_rect_y(self.progress_bar, dy),
            progress_text: shift_rect_y(self.progress_text, dy),
            btn_start: shift_rect_y(self.btn_start, dy),
            btn_viewer: shift_rect_y(self.btn_viewer, dy),
            btn_clear: shift_rect_y(self.btn_clear, dy),
            btn_cancel: shift_rect_y(self.btn_cancel, dy),
            status_banner: shift_rect_y(self.status_banner, dy),
            content_height: self.content_height,
        }
    }
}

struct HeaderRects {
    brand_icon: RECT,
    title: RECT,
    subtitle: RECT,
    badge_capture: RECT,
    btn_companion: RECT,
    btn_lang: RECT,
    btn_theme: RECT,
    next_y: i32,
}

fn compute_header(m: Metrics) -> HeaderRects {
    let header_y = m.s(12);
    let icon_sz = m.s(40);
    let brand_icon = rect_xywh(m.pad, header_y + m.s(6), icon_sz, icon_sz);

    let right_edge = m.pad + m.content_w;
    let btn_theme_w = m.s(146);
    let btn_lang_w = m.s(96);
    let btn_comp_w = m.s(128);
    let badge_w = m.s(192);
    let text_x = brand_icon.right + m.s(12);

    // Compact / Windows 50-50 Snap header: stack WDA pill & action buttons cleanly onto Row 2 so
    // title/subtitle and header buttons never clip or overlap down to 640 logical px (`DEC-009`,
    // `DEC-025` Top-8 locales).
    if m.content_w < m.s(890) {
        let title_w = (right_edge - text_x).max(m.s(140));
        let title = rect_xywh(text_x, header_y, title_w, m.s(34));
        let subtitle = rect_xywh(text_x, title.bottom, title_w, m.s(20));
        let row2_y = subtitle.bottom.max(brand_icon.bottom) + m.s(8);
        let btn_theme = rect_xywh(right_edge - btn_theme_w, row2_y, btn_theme_w, m.s(32));
        let btn_lang = rect_xywh(
            btn_theme.left - m.gap - btn_lang_w,
            row2_y,
            btn_lang_w,
            m.s(32),
        );
        let btn_companion = rect_xywh(
            btn_lang.left - m.gap - btn_comp_w,
            row2_y,
            btn_comp_w,
            m.s(32),
        );
        let badge_avail = (btn_companion.left - m.gap - m.pad).max(0);
        let badge_capture = rect_xywh(m.pad, row2_y + m.s(2), badge_w.min(badge_avail), m.s(28));
        let next_y = btn_theme.bottom.max(badge_capture.bottom) + m.s(10);
        return HeaderRects {
            brand_icon,
            title,
            subtitle,
            badge_capture,
            btn_companion,
            btn_lang,
            btn_theme,
            next_y,
        };
    }

    let btn_theme = rect_xywh(
        right_edge - btn_theme_w,
        header_y + m.s(10),
        btn_theme_w,
        m.s(32),
    );
    let btn_lang = rect_xywh(
        btn_theme.left - m.gap - btn_lang_w,
        header_y + m.s(10),
        btn_lang_w,
        m.s(32),
    );
    let btn_companion = rect_xywh(
        btn_lang.left - m.gap - btn_comp_w,
        header_y + m.s(10),
        btn_comp_w,
        m.s(32),
    );
    let badge_left = (btn_companion.left - m.gap - badge_w).max(brand_icon.right + m.s(10));
    let badge_actual_w = (btn_companion.left - m.gap - badge_left).max(0);
    let badge_capture = rect_xywh(badge_left, header_y + m.s(12), badge_actual_w, m.s(28));

    let title_w = (badge_capture.left - text_x - m.gap).max(0);
    let title = rect_xywh(text_x, header_y, title_w, m.s(34));
    let subtitle = rect_xywh(text_x, title.bottom, title_w, m.s(20));
    let next_y = subtitle.bottom.max(brand_icon.bottom).max(btn_theme.bottom) + m.s(10);

    HeaderRects {
        brand_icon,
        title,
        subtitle,
        badge_capture,
        btn_companion,
        btn_lang,
        btn_theme,
        next_y,
    }
}

struct ModeCardRects {
    card_mode: RECT,
    segmented_track: RECT,
    btn_mode_encrypt: RECT,
    btn_mode_decrypt: RECT,
    lbl_format: RECT,
    btn_fmt_tfs2: RECT,
    btn_fmt_tfs1: RECT,
    shred_box: RECT,
    chk_shred_source: RECT,
    lbl_shred_notice: RECT,
    lbl_decrypt_info: RECT,
}

fn compute_mode_card(m: Metrics, c1_y: i32, mode: OperationMode) -> ModeCardRects {
    let seg_pad = m.s(3);
    let seg_h = m.s(38);
    let segmented_track = rect_xywh(m.inner_x, c1_y + m.card_pad, m.inner_w, seg_h);
    let seg_inner_w = (m.inner_w - seg_pad * 2).max(m.s(160));
    let half_w = (seg_inner_w - m.s(4)) / 2;
    let btn_mode_encrypt = rect_xywh(
        segmented_track.left + seg_pad,
        segmented_track.top + seg_pad,
        half_w,
        seg_h - seg_pad * 2,
    );
    let btn_mode_decrypt = rect_xywh(
        btn_mode_encrypt.right + m.s(4),
        segmented_track.top + seg_pad,
        seg_inner_w - half_w - m.s(4),
        seg_h - seg_pad * 2,
    );

    let fmt_y = segmented_track.bottom + m.s(10);
    let compact_mode = m.inner_w < m.s(640);
    let (lbl_format, btn_fmt_tfs2, btn_fmt_tfs1) = if compact_mode {
        let lbl = rect_xywh(m.inner_x, fmt_y, m.inner_w, m.s(22));
        let row_y = lbl.bottom + m.s(4);
        let half = (m.inner_w - m.gap) / 2;
        let t2 = rect_xywh(m.inner_x, row_y, half, m.s(30));
        let t1 = rect_xywh(
            t2.right + m.gap,
            row_y,
            (m.inner_w - half - m.gap).max(m.s(80)),
            m.s(30),
        );
        (lbl, t2, t1)
    } else {
        let lbl_format_w = m.s(74);
        let lbl = rect_xywh(m.inner_x, fmt_y + m.s(4), lbl_format_w, m.s(22));
        let fmt_avail = (m.inner_w - lbl_format_w - m.gap).max(m.s(160));
        let fmt_tfs2_w = (fmt_avail - m.gap) * 50 / 100;
        let t2 = rect_xywh(m.inner_x + lbl_format_w + m.gap, fmt_y, fmt_tfs2_w, m.s(30));
        let t1 = rect_xywh(
            t2.right + m.gap,
            fmt_y,
            (fmt_avail - fmt_tfs2_w - m.gap).max(m.s(80)),
            m.s(30),
        );
        (lbl, t2, t1)
    };

    let shred_top = btn_fmt_tfs2.bottom.max(lbl_format.bottom) + m.s(10);
    let box_pad_x = m.s(8);
    let box_pad_y = m.s(6);
    let box_inner_w = (m.inner_w - box_pad_x * 2).max(m.s(160));
    let chk_shred_source = rect_xywh(
        m.inner_x + box_pad_x,
        shred_top + box_pad_y,
        box_inner_w,
        m.s(30),
    );
    let notice_h = m.s(if m.inner_w < m.s(680) { 54 } else { 40 });
    let lbl_shred_notice = rect_xywh(
        m.inner_x + box_pad_x,
        chk_shred_source.bottom + m.s(4),
        box_inner_w,
        notice_h,
    );
    let shred_box = rect_xywh(
        m.inner_x,
        shred_top,
        m.inner_w,
        (lbl_shred_notice.bottom - shred_top) + box_pad_y,
    );
    let decrypt_info_h = m.s(if m.inner_w < m.s(680) { 40 } else { 22 });
    let lbl_decrypt_info = rect_xywh(m.inner_x, fmt_y + m.s(2), m.inner_w, decrypt_info_h);

    let content_bottom = if mode == OperationMode::Encrypt {
        shred_box.bottom
    } else {
        lbl_decrypt_info.bottom
    };
    let card_mode = rect_xywh(
        m.pad,
        c1_y,
        m.content_w,
        (content_bottom - c1_y) + m.card_pad,
    );

    ModeCardRects {
        card_mode,
        segmented_track,
        btn_mode_encrypt,
        btn_mode_decrypt,
        lbl_format,
        btn_fmt_tfs2,
        btn_fmt_tfs1,
        shred_box,
        chk_shred_source,
        lbl_shred_notice,
        lbl_decrypt_info,
    }
}

struct PathsCardRects {
    card_paths: RECT,
    lbl_source: RECT,
    edit_source_frame: RECT,
    edit_source: RECT,
    btn_src_file: RECT,
    btn_src_dir: RECT,
    source_hint: RECT,
    lbl_dest: RECT,
    edit_dest_frame: RECT,
    edit_dest: RECT,
    btn_dest_pick: RECT,
}

fn inset_edit_inside_frame(frame: RECT, dpi: u32) -> RECT {
    let dx = scale_px(8, dpi);
    let dy = scale_px(6, dpi);
    RECT {
        left: frame.left + dx,
        top: frame.top + dy,
        right: (frame.right - dx).max(frame.left + dx + 8),
        bottom: (frame.bottom - dy).max(frame.top + dy + 8),
    }
}

fn compute_paths_card(m: Metrics, c2_y: i32) -> PathsCardRects {
    let lbl_source = rect_xywh(m.inner_x, c2_y + m.s(12), m.inner_w, m.s(22));
    let row1_y = lbl_source.bottom + m.s(6);
    let input_h = m.s(34);
    let btn_file_w = m.s(86);
    let btn_dir_w = m.s(90);
    let edit_src_w = (m.inner_w - btn_file_w - btn_dir_w - m.gap * 2).max(m.s(140));
    let edit_source_frame = rect_xywh(m.inner_x, row1_y, edit_src_w, input_h);
    let edit_source = inset_edit_inside_frame(edit_source_frame, m.dpi);
    let btn_src_file = rect_xywh(edit_source_frame.right + m.gap, row1_y, btn_file_w, input_h);
    let btn_src_dir = rect_xywh(btn_src_file.right + m.gap, row1_y, btn_dir_w, input_h);

    // 2..3 wrapped lines + padding so full TFS1 no-MAC warning is never clipped or ellipsized.
    let hint_h = if m.inner_w < m.s(680) {
        m.s(60)
    } else {
        m.s(50)
    };
    let source_hint = rect_xywh(
        m.inner_x,
        edit_source_frame.bottom + m.s(8),
        m.inner_w,
        hint_h,
    );

    let lbl_dest = rect_xywh(m.inner_x, source_hint.bottom + m.s(8), m.inner_w, m.s(22));
    let row2_y = lbl_dest.bottom + m.s(6);
    let btn_dest_w = m.s(108);
    let edit_dst_w = (m.inner_w - btn_dest_w - m.gap).max(m.s(140));
    let edit_dest_frame = rect_xywh(m.inner_x, row2_y, edit_dst_w, input_h);
    let edit_dest = inset_edit_inside_frame(edit_dest_frame, m.dpi);
    let btn_dest_pick = rect_xywh(edit_dest_frame.right + m.gap, row2_y, btn_dest_w, input_h);

    let card_paths = rect_xywh(
        m.pad,
        c2_y,
        m.content_w,
        (edit_dest_frame.bottom - c2_y) + m.card_pad,
    );
    PathsCardRects {
        card_paths,
        lbl_source,
        edit_source_frame,
        edit_source,
        btn_src_file,
        btn_src_dir,
        source_hint,
        lbl_dest,
        edit_dest_frame,
        edit_dest,
        btn_dest_pick,
    }
}

struct PasswordCardRects {
    card_password: RECT,
    lbl_password: RECT,
    field_password: RECT,
    btn_toggle_pw: RECT,
    lbl_confirm: RECT,
    field_confirm: RECT,
    lbl_pw_hint: RECT,
}

fn compute_password_card(m: Metrics, c3_y: i32, mode: OperationMode) -> PasswordCardRects {
    let pw_lbl_w = m.s(132);
    let toggle_width = m.s(98);
    let field_w = (m.inner_w - pw_lbl_w - toggle_width - m.gap * 2).max(m.s(140));
    let field_h = m.s(34);

    let pw_y = c3_y + m.card_pad;
    let lbl_password = rect_xywh(m.inner_x, pw_y + m.s(6), pw_lbl_w, m.s(22));
    let field_password = rect_xywh(m.inner_x + pw_lbl_w + m.gap, pw_y, field_w, field_h);
    let btn_toggle_pw = rect_xywh(field_password.right + m.gap, pw_y, toggle_width, field_h);

    let confirm_y = field_password.bottom + m.s(8);
    let lbl_confirm = rect_xywh(m.inner_x, confirm_y + m.s(6), pw_lbl_w, m.s(22));
    let field_confirm = rect_xywh(m.inner_x + pw_lbl_w + m.gap, confirm_y, field_w, field_h);

    let pw_hint_y = if mode == OperationMode::Encrypt {
        field_confirm.bottom + m.s(8)
    } else {
        field_password.bottom + m.s(8)
    };
    let lbl_pw_hint = rect_xywh(m.inner_x, pw_hint_y, m.inner_w, m.s(20));

    let card_password = rect_xywh(
        m.pad,
        c3_y,
        m.content_w,
        (lbl_pw_hint.bottom - c3_y) + m.card_pad,
    );
    PasswordCardRects {
        card_password,
        lbl_password,
        field_password,
        btn_toggle_pw,
        lbl_confirm,
        field_confirm,
        lbl_pw_hint,
    }
}

struct ActionCardRects {
    card_action: RECT,
    progress_bar: RECT,
    progress_text: RECT,
    btn_start: RECT,
    btn_viewer: RECT,
    btn_clear: RECT,
    btn_cancel: RECT,
    status_banner: RECT,
}

fn compute_action_card(
    m: Metrics,
    c4_y: i32,
    client_h: i32,
    min_banner_h_override: i32,
) -> ActionCardRects {
    let progress_bar = rect_xywh(m.inner_x, c4_y + m.card_pad, m.inner_w, m.s(8));
    let progress_text = rect_xywh(m.inner_x, progress_bar.bottom + m.s(6), m.inner_w, m.s(20));

    let act_y = progress_text.bottom + m.s(10);
    let act_h = m.s(38);
    let compact_act = m.inner_w < m.s(640);
    let (btn_start, btn_viewer, btn_clear, btn_cancel, banner_y) = if compact_act {
        // 2×2 responsive grid at compact / 50-50 Snap widths so 0 buttons clip (`DEC-009`).
        let half = (m.inner_w - m.gap) / 2;
        let right_w = (m.inner_w - half - m.gap).max(m.s(100));
        let row2_y = act_y + act_h + m.gap;
        let start = rect_xywh(m.inner_x, act_y, half, act_h);
        let viewer = rect_xywh(start.right + m.gap, act_y, right_w, act_h);
        let clear = rect_xywh(m.inner_x, row2_y, half, act_h);
        let cancel = rect_xywh(clear.right + m.gap, row2_y, right_w, act_h);
        (start, viewer, clear, cancel, clear.bottom + m.s(10))
    } else {
        let btn_viewer_w = m.s(196);
        let btn_clear_w = m.s(106);
        let btn_cancel_w = m.s(98);
        let btn_start_w =
            (m.inner_w - btn_viewer_w - btn_clear_w - btn_cancel_w - m.gap * 3).max(m.s(150));
        let start = rect_xywh(m.inner_x, act_y, btn_start_w, act_h);
        let viewer = rect_xywh(start.right + m.gap, act_y, btn_viewer_w, act_h);
        let clear = rect_xywh(viewer.right + m.gap, act_y, btn_clear_w, act_h);
        let cancel = rect_xywh(clear.right + m.gap, act_y, btn_cancel_w, act_h);
        (start, viewer, clear, cancel, start.bottom + m.s(10))
    };

    let base_min_banner_h = if compact_act { m.s(76) } else { m.s(70) };
    let min_banner_h = base_min_banner_h.max(min_banner_h_override);
    let min_card_h = (banner_y + min_banner_h + m.card_pad) - c4_y;
    let c4_h = (client_h - m.pad - c4_y).max(min_card_h);
    let card_action = rect_xywh(m.pad, c4_y, m.content_w, c4_h);

    let banner_h = (card_action.bottom - m.card_pad - banner_y).max(min_banner_h);
    let status_banner = rect_xywh(m.inner_x, banner_y, m.inner_w, banner_h);
    ActionCardRects {
        card_action,
        progress_bar,
        progress_text,
        btn_start,
        btn_viewer,
        btn_clear,
        btn_cancel,
        status_banner,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_non_overlapping(name_a: &str, a: RECT, name_b: &str, b: RECT) {
        let separated =
            a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top;
        assert!(
            separated,
            "rectangles `{name_a}` and `{name_b}` overlap: ({},{},{},{}) vs ({},{},{},{})",
            a.left, a.top, a.right, a.bottom, b.left, b.top, b.right, b.bottom
        );
    }

    fn assert_contained(parent_name: &str, parent: RECT, child_name: &str, child: RECT) {
        assert!(
            child.left >= parent.left
                && child.top >= parent.top
                && child.right <= parent.right
                && child.bottom <= parent.bottom,
            "`{child_name}` ({},{},{},{}) escapes `{parent_name}` ({},{},{},{})",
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

    #[test]
    fn layout_full_pairwise_non_overlap_and_strict_containment_across_dpis() {
        for dpi in [96u32, 120u32, 144u32, 168u32, 192u32] {
            for (logical_w, logical_h) in [
                (MIN_WINDOW_W, MIN_WINDOW_H),
                (800, 600),
                (836, 868),
                (DEFAULT_WINDOW_W, DEFAULT_WINDOW_H),
                (1024, 920),
            ] {
                let w = scale_px(logical_w, dpi);
                let h = scale_px(logical_h, dpi);

                for mode in [OperationMode::Encrypt, OperationMode::Decrypt] {
                    let l = LayoutRects::compute(w, h, dpi, mode);
                    // Vertical scroll surface covers `l.content_height.max(h)` (`DEC-009`).
                    let surface = rect_xywh(0, 0, w, l.content_height.max(h));
                    if logical_w >= DEFAULT_WINDOW_W && logical_h >= DEFAULT_WINDOW_H {
                        assert!(
                            l.content_height <= h,
                            "Default Main Window {logical_w}x{logical_h}@{dpi} must fit without scrollbar"
                        );
                    }

                    // 1. All top-level containers fit strictly inside the scrollable surface.
                    let top_level: &[(&str, RECT)] = &[
                        ("brand_icon", l.brand_icon),
                        ("title", l.title),
                        ("subtitle", l.subtitle),
                        ("badge_capture", l.badge_capture),
                        ("btn_companion", l.btn_companion),
                        ("btn_lang", l.btn_lang),
                        ("btn_theme", l.btn_theme),
                        ("card_mode", l.card_mode),
                        ("card_paths", l.card_paths),
                        ("card_password", l.card_password),
                        ("card_action", l.card_action),
                    ];
                    for &(name, r) in top_level {
                        assert!(
                            rect_w(r) > 0 && rect_h(r) > 0,
                            "{name} has non-positive size at {logical_w}x{logical_h}@{dpi}"
                        );
                        assert_contained("surface", surface, name, r);
                    }
                    for (i, &(na, ra)) in top_level.iter().enumerate() {
                        for &(nb, rb) in top_level.iter().skip(i + 1) {
                            assert_non_overlapping(na, ra, nb, rb);
                        }
                    }

                    // 2. Card 1 children: strict containment + full pairwise non-overlap.
                    assert_contained(
                        "card_mode",
                        l.card_mode,
                        "segmented_track",
                        l.segmented_track,
                    );
                    assert_contained(
                        "segmented_track",
                        l.segmented_track,
                        "btn_mode_encrypt",
                        l.btn_mode_encrypt,
                    );
                    assert_contained(
                        "segmented_track",
                        l.segmented_track,
                        "btn_mode_decrypt",
                        l.btn_mode_decrypt,
                    );
                    let mut mode_children: Vec<(&str, RECT)> = vec![
                        ("btn_mode_encrypt", l.btn_mode_encrypt),
                        ("btn_mode_decrypt", l.btn_mode_decrypt),
                    ];
                    if mode == OperationMode::Encrypt {
                        assert_contained("card_mode", l.card_mode, "shred_box", l.shred_box);
                        assert_contained(
                            "shred_box",
                            l.shred_box,
                            "chk_shred_source",
                            l.chk_shred_source,
                        );
                        assert_contained(
                            "shred_box",
                            l.shred_box,
                            "lbl_shred_notice",
                            l.lbl_shred_notice,
                        );
                        mode_children.push(("lbl_format", l.lbl_format));
                        mode_children.push(("btn_fmt_tfs2", l.btn_fmt_tfs2));
                        mode_children.push(("btn_fmt_tfs1", l.btn_fmt_tfs1));
                        mode_children.push(("chk_shred_source", l.chk_shred_source));
                        mode_children.push(("lbl_shred_notice", l.lbl_shred_notice));
                    } else {
                        mode_children.push(("lbl_decrypt_info", l.lbl_decrypt_info));
                    }
                    for &(name, r) in &mode_children {
                        assert_contained("card_mode", l.card_mode, name, r);
                    }
                    for (i, &(na, ra)) in mode_children.iter().enumerate() {
                        for &(nb, rb) in mode_children.iter().skip(i + 1) {
                            assert_non_overlapping(na, ra, nb, rb);
                        }
                    }

                    // 3. Card 2 children: strict containment + full pairwise non-overlap.
                    assert_contained(
                        "edit_source_frame",
                        l.edit_source_frame,
                        "edit_source",
                        l.edit_source,
                    );
                    assert_contained(
                        "edit_dest_frame",
                        l.edit_dest_frame,
                        "edit_dest",
                        l.edit_dest,
                    );
                    let paths_children: &[(&str, RECT)] = &[
                        ("lbl_source", l.lbl_source),
                        ("edit_source_frame", l.edit_source_frame),
                        ("btn_src_file", l.btn_src_file),
                        ("btn_src_dir", l.btn_src_dir),
                        ("source_hint", l.source_hint),
                        ("lbl_dest", l.lbl_dest),
                        ("edit_dest_frame", l.edit_dest_frame),
                        ("btn_dest_pick", l.btn_dest_pick),
                    ];
                    for &(name, r) in paths_children {
                        assert_contained("card_paths", l.card_paths, name, r);
                    }
                    for (i, &(na, ra)) in paths_children.iter().enumerate() {
                        for &(nb, rb) in paths_children.iter().skip(i + 1) {
                            assert_non_overlapping(na, ra, nb, rb);
                        }
                    }

                    // 4. Card 3 children: strict containment + full pairwise non-overlap.
                    let mut pw_children: Vec<(&str, RECT)> = vec![
                        ("lbl_password", l.lbl_password),
                        ("field_password", l.field_password),
                        ("btn_toggle_pw", l.btn_toggle_pw),
                        ("lbl_pw_hint", l.lbl_pw_hint),
                    ];
                    if mode == OperationMode::Encrypt {
                        pw_children.push(("lbl_confirm", l.lbl_confirm));
                        pw_children.push(("field_confirm", l.field_confirm));
                    }
                    for &(name, r) in &pw_children {
                        assert_contained("card_password", l.card_password, name, r);
                    }
                    for (i, &(na, ra)) in pw_children.iter().enumerate() {
                        for &(nb, rb) in pw_children.iter().skip(i + 1) {
                            assert_non_overlapping(na, ra, nb, rb);
                        }
                    }

                    // 5. Card 4 children: strict containment + full pairwise non-overlap.
                    let action_children: &[(&str, RECT)] = &[
                        ("progress_bar", l.progress_bar),
                        ("progress_text", l.progress_text),
                        ("btn_start", l.btn_start),
                        ("btn_viewer", l.btn_viewer),
                        ("btn_clear", l.btn_clear),
                        ("btn_cancel", l.btn_cancel),
                        ("status_banner", l.status_banner),
                    ];
                    for &(name, r) in action_children {
                        assert_contained("card_action", l.card_action, name, r);
                    }
                    for (i, &(na, ra)) in action_children.iter().enumerate() {
                        for &(nb, rb) in action_children.iter().skip(i + 1) {
                            assert_non_overlapping(na, ra, nb, rb);
                        }
                    }
                    assert!(rect_h(l.status_banner) >= scale_px(70, dpi));
                    assert!(rect_h(l.source_hint) >= scale_px(50, dpi));
                    assert!(rect_h(l.title) >= scale_px(34, dpi));
                }
            }
        }
    }
}
