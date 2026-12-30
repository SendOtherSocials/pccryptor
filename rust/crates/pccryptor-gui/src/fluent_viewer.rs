use std::fmt::Write as _;

use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::HDC;
use zeroize::Zeroizing;

use crate::fluent_dib::{DibCanvas, ScrubbedDib};
use crate::fluent_icons::{draw_icon, FluentIcon};
use crate::fluent_widgets::{
    draw_zeroizing_text_single, draw_zeroizing_text_wrapped, inset_rect,
    measure_zeroizing_text_width, paint_elevated_card_shell, paint_fluent_button_bg,
    paint_fluent_pill, pt_in_rect, resolve_btn_colors, FluentAlign, FluentBtnState,
    FluentBtnVariant,
};
use crate::i18n_gui::viewer_ui;
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::state::BannerTone;
use crate::theme::{scale_px, ThemeResources};
use crate::viewer_security::AutoClosePreset;
use crate::viewer_window::viewer_cmd;

/// Logical minimum width of `SecureViewerWindow` (96 DPI, `DEC-009` `SPLIT-SCREEN-ALL-SCREENS`
/// supporting Windows `50/50` Snap & `25%` compact `640×540` across `96..=192` DPI).
pub const FLUENT_VIEWER_MIN_W: i32 = 640;
/// Logical minimum height of `SecureViewerWindow` (96 DPI, `DEC-009`).
pub const FLUENT_VIEWER_MIN_H: i32 = 540;
/// Logical default width of `SecureViewerWindow` (96 DPI, §8.2).
pub const FLUENT_VIEWER_DEF_W: i32 = 1060;
/// Logical default height of `SecureViewerWindow` (96 DPI, §8.2).
pub const FLUENT_VIEWER_DEF_H: i32 = 720;

const AUTOCLOSE_PRESETS: [AutoClosePreset; 4] = [
    AutoClosePreset::Sec60,
    AutoClosePreset::Sec120,
    AutoClosePreset::Sec300,
    AutoClosePreset::Off,
];

const fn empty_rect() -> RECT {
    RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    }
}

/// Interactive hover target inside `SecureViewerWindow` Fluent chrome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewerHover {
    #[default]
    None,
    BackArchive,
    Prev,
    Next,
    Edit,
    Save,
    Copy,
    ClearClip,
    Find,
    Privacy,
    Close,
    CtxBtn(usize),
    SearchClose,
    CurtainCta,
    PopoverRow(usize),
    TimeoutChip(usize),
}

/// Transient Fluent UI state owned by `ViewerState`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ViewerFluentUi {
    pub privacy_open: bool,
    pub hover: ViewerHover,
}

impl ViewerFluentUi {
    pub const fn close_popups(&mut self) {
        self.privacy_open = false;
    }
}

/// Packed layout flags for Variant A `SecureViewerWindow`.
#[derive(Clone, Copy, Default)]
pub struct ViewerLayoutInput(u16);

impl ViewerLayoutInput {
    pub const FULLSCREEN: u16 = 1 << 0;
    pub const HAS_BACK_ARCHIVE: u16 = 1 << 1;
    pub const CAN_EDIT: u16 = 1 << 2;
    pub const IS_EDIT_MODE: u16 = 1 << 3;
    pub const CAN_COPY: u16 = 1 << 4;
    pub const CAN_FIND: u16 = 1 << 5;
    pub const HAS_CLIPBOARD: u16 = 1 << 6;
    pub const CONTEXT_BAR_VISIBLE: u16 = 1 << 7;
    pub const BANNER_VISIBLE: u16 = 1 << 8;
    pub const SEARCH_OPEN: u16 = 1 << 9;
    pub const BANNER_TWO_LINE: u16 = 1 << 10;
    pub const BANNER_THREE_LINE: u16 = 1 << 11;

    #[must_use]
    pub const fn new(bits: u16) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn get(self, mask: u16) -> bool {
        (self.0 & mask) != 0
    }
}

/// Context bar button descriptor (`BTN_CTX_1..BTN_CTX_4`).
#[derive(Debug, Clone, Copy)]
pub struct ViewerCtxBtn {
    pub label: &'static str,
    pub visible: bool,
    pub enabled: bool,
    pub primary: bool,
}

impl ViewerCtxBtn {
    #[must_use]
    pub const fn hidden() -> Self {
        Self {
            label: "",
            visible: false,
            enabled: false,
            primary: false,
        }
    }

    #[must_use]
    pub const fn shown(label: &'static str, enabled: bool, primary: bool) -> Self {
        Self {
            label,
            visible: true,
            enabled,
            primary,
        }
    }
}

/// Computed Variant A Fluent rectangles for `SecureViewerWindow` (§8.2).
#[derive(Clone, Copy)]
pub struct FluentViewerRects {
    pub client: RECT,
    pub header_bar: RECT,
    pub btn_back_archive: RECT,
    pub stepper_pill: RECT,
    pub btn_prev: RECT,
    pub btn_next: RECT,
    pub title_area: RECT,
    pub container_pill: RECT,
    pub btn_edit: RECT,
    pub btn_save: RECT,
    pub btn_copy: RECT,
    pub btn_clear_clip: RECT,
    pub btn_find: RECT,
    pub btn_privacy: RECT,
    pub btn_close: RECT,
    pub compact_copy_icon: bool,
    pub context_bar: RECT,
    pub ctx_btns: [RECT; 4],
    pub ctx_meta_rect: RECT,
    pub banner_bar: RECT,
    pub search_bar: RECT,
    pub search_box: RECT,
    pub search_close: RECT,
    pub canvas: RECT,
    pub status_bar: RECT,
}

impl Default for FluentViewerRects {
    fn default() -> Self {
        let z = empty_rect();
        Self {
            client: z,
            header_bar: z,
            btn_back_archive: z,
            stepper_pill: z,
            btn_prev: z,
            btn_next: z,
            title_area: z,
            container_pill: z,
            btn_edit: z,
            btn_save: z,
            btn_copy: z,
            btn_clear_clip: z,
            btn_find: z,
            btn_privacy: z,
            btn_close: z,
            compact_copy_icon: false,
            context_bar: z,
            ctx_btns: [z; 4],
            ctx_meta_rect: z,
            banner_bar: z,
            search_bar: z,
            search_box: z,
            search_close: z,
            canvas: z,
            status_bar: z,
        }
    }
}

/// Computes Variant A single-header + contextual sub-bar layout for `SecureViewerWindow` (§8.2).
#[must_use]
pub fn compute_fluent_viewer_rects(
    cw: i32,
    ch: i32,
    dpi: u32,
    input: ViewerLayoutInput,
    ctx_btns: &[ViewerCtxBtn; 4],
) -> FluentViewerRects {
    let client = rect_xywh(0, 0, cw.max(1), ch.max(1));
    if input.get(ViewerLayoutInput::FULLSCREEN) {
        return FluentViewerRects {
            client,
            canvas: client,
            ..FluentViewerRects::default()
        };
    }

    let mut rects = FluentViewerRects {
        client,
        ..FluentViewerRects::default()
    };
    fill_viewer_header(&mut rects, cw, dpi, input);
    fill_viewer_sub_bars(&mut rects, cw, ch, dpi, input, ctx_btns);
    rects
}

#[derive(Clone, Copy)]
struct ViewerHdrActMetrics {
    start_rx: i32,
    row_y: i32,
    btn_h: i32,
    gap: i32,
    cw: i32,
    dpi: u32,
    compact_hdr: bool,
}

fn fill_viewer_header_actions(
    rects: &mut FluentViewerRects,
    m: ViewerHdrActMetrics,
    input: ViewerLayoutInput,
) -> i32 {
    let mut rx = m.start_rx;
    if input.get(ViewerLayoutInput::CAN_FIND) {
        let find_w = scale_px(30, m.dpi);
        rx -= find_w;
        rects.btn_find = rect_xywh(rx, m.row_y, find_w, m.btn_h);
        rx -= m.gap;
    }

    if input.get(ViewerLayoutInput::HAS_CLIPBOARD) {
        let clip_w = scale_px(100, m.dpi);
        rx -= clip_w;
        rects.btn_clear_clip = rect_xywh(rx, m.row_y, clip_w, m.btn_h);
        rx -= m.gap;
    }

    let crowded = !m.compact_hdr
        && input.get(ViewerLayoutInput::CAN_EDIT)
        && input.get(ViewerLayoutInput::IS_EDIT_MODE)
        && (input.get(ViewerLayoutInput::HAS_CLIPBOARD)
            || input.get(ViewerLayoutInput::HAS_BACK_ARCHIVE))
        && m.cw < scale_px(1040, m.dpi);

    if input.get(ViewerLayoutInput::CAN_COPY) {
        let copy_w = if crowded {
            scale_px(30, m.dpi)
        } else {
            scale_px(84, m.dpi)
        };
        rx -= copy_w;
        rects.btn_copy = rect_xywh(rx, m.row_y, copy_w, m.btn_h);
        rects.compact_copy_icon = crowded;
        rx -= m.gap;
    }

    if input.get(ViewerLayoutInput::CAN_EDIT) && input.get(ViewerLayoutInput::IS_EDIT_MODE) {
        let save_w = scale_px(108, m.dpi);
        rx -= save_w;
        rects.btn_save = rect_xywh(rx, m.row_y, save_w, m.btn_h);
        rx -= m.gap;
    }

    if input.get(ViewerLayoutInput::CAN_EDIT) {
        let edit_w = if input.get(ViewerLayoutInput::IS_EDIT_MODE) {
            scale_px(92, m.dpi)
        } else {
            scale_px(108, m.dpi)
        };
        rx -= edit_w;
        rects.btn_edit = rect_xywh(rx, m.row_y, edit_w, m.btn_h);
        rx -= m.gap;
    }
    rx
}

fn fill_viewer_header(rects: &mut FluentViewerRects, cw: i32, dpi: u32, input: ViewerLayoutInput) {
    let pad = scale_px(14, dpi);
    let gap = scale_px(5, dpi);
    let btn_h = scale_px(30, dpi);
    // Single 48 px header at >= 860 logical px; clean 2-row 84 px header in compact / 50-50 Snap
    // widths (`640..859` logical px) so 0 buttons clip or overlap (`DEC-009`).
    let compact_hdr = cw < scale_px(860, dpi);
    let hdr_h = if compact_hdr {
        scale_px(84, dpi)
    } else {
        scale_px(48, dpi)
    };
    let row1_y = if compact_hdr {
        scale_px(6, dpi)
    } else {
        (hdr_h - btn_h) / 2
    };
    let row2_y = if compact_hdr {
        row1_y + btn_h + scale_px(8, dpi)
    } else {
        row1_y
    };
    rects.header_bar = rect_xywh(0, 0, cw, hdr_h);

    // Row 1 right cluster (Privacy + Close always stay anchored top-right; 76 px fits `Échap` across 96..=192 DPI).
    let mut r1x = cw - pad;
    let close_w = scale_px(76, dpi);
    r1x -= close_w;
    rects.btn_close = rect_xywh(r1x, row1_y, close_w, btn_h);
    r1x -= gap;

    let priv_w = scale_px(108, dpi);
    r1x -= priv_w;
    rects.btn_privacy = rect_xywh(r1x, row1_y, priv_w, btn_h);
    r1x -= gap;

    // Action cluster: inline left of Privacy on wide screens, Row 2 right-aligned on compact screens.
    let rx = fill_viewer_header_actions(
        rects,
        ViewerHdrActMetrics {
            start_rx: if compact_hdr { cw - pad } else { r1x },
            row_y: row2_y,
            btn_h,
            gap,
            cw,
            dpi,
            compact_hdr,
        },
        input,
    );

    // Left cluster (Row 1; 98 px fits all 8 locales incl. ZH-CN `返回压缩包` across 96..=192 DPI).
    let mut lx = pad;
    if input.get(ViewerLayoutInput::HAS_BACK_ARCHIVE) {
        let back_w = scale_px(98, dpi);
        rects.btn_back_archive = rect_xywh(lx, row1_y, back_w, btn_h);
        lx = rects.btn_back_archive.right + gap;
    }

    let step_w = scale_px(82, dpi);
    let step_arrow_w = scale_px(24, dpi);
    rects.stepper_pill = rect_xywh(lx, row1_y, step_w, btn_h);
    rects.btn_prev = rect_xywh(lx, row1_y, step_arrow_w, btn_h);
    rects.btn_next = rect_xywh(lx + step_w - step_arrow_w, row1_y, step_arrow_w, btn_h);
    lx = rects.stepper_pill.right + scale_px(8, dpi);

    // Center title + authenticated container pill (widened to 104 px for `"TFS1 без MAC"`, `BLK10-EXT-07`).
    let row1_right = if compact_hdr { r1x } else { rx };
    let avail = (row1_right - lx - scale_px(4, dpi)).max(0);
    let pill_w = scale_px(110, dpi);
    let pill_h = scale_px(22, dpi);
    let title_top = if compact_hdr { row1_y } else { 0 };
    let title_h = if compact_hdr { btn_h } else { hdr_h };
    let pill_y = title_top + (title_h - pill_h) / 2;
    if avail >= pill_w + scale_px(64, dpi) {
        let pill_x = row1_right - scale_px(4, dpi) - pill_w;
        rects.container_pill = rect_xywh(pill_x, pill_y, pill_w, pill_h);
        rects.title_area = rect_xywh(
            lx,
            title_top,
            (pill_x - lx - scale_px(8, dpi)).max(24),
            title_h,
        );
    } else if avail > scale_px(24, dpi) {
        rects.title_area = rect_xywh(lx, title_top, avail, title_h);
    }
}

fn compute_viewer_ctx_btn_width(spec: ViewerCtxBtn, dpi: u32) -> i32 {
    let chars = i32::try_from(spec.label.chars().count().clamp(6, 22)).unwrap_or(10);
    if spec.primary {
        // Primary ctx buttons draw in SemiBold `font_section` with 6 px horizontal insets: size
        // generously so `"⏸ Пауза"` and `"Открыть файл"` never clip across 96..=192 DPI (`BLK10-EXT-07`).
        scale_px((chars * 9 + 34).clamp(92, 180), dpi)
    } else {
        scale_px((chars * 7 + 30).clamp(76, 164), dpi)
    }
}

fn fill_viewer_sub_bars(
    rects: &mut FluentViewerRects,
    cw: i32,
    ch: i32,
    dpi: u32,
    input: ViewerLayoutInput,
    ctx_btns: &[ViewerCtxBtn; 4],
) {
    let pad = scale_px(14, dpi);
    let gap = scale_px(6, dpi);

    // Row 2: Contextual Sub-Bar (40 px single row, or 74 px wrapped 2-row at compact widths).
    let ctx_vis = input.get(ViewerLayoutInput::CONTEXT_BAR_VISIBLE);
    let btn_h = scale_px(28, dpi);
    let mut ctx_h = if ctx_vis { scale_px(40, dpi) } else { 0 };
    if ctx_vis {
        let max_x = (cw - pad).max(pad + scale_px(120, dpi));
        let mut cx = pad;
        let mut row = 0i32;
        let mut positions = [(0i32, 0i32, 0i32); 4];
        for (idx, spec) in ctx_btns.iter().enumerate() {
            if !spec.visible {
                continue;
            }
            let w =
                compute_viewer_ctx_btn_width(*spec, dpi).min((max_x - pad).max(scale_px(72, dpi)));
            if cx > pad && cx + w > max_x {
                row += 1;
                cx = pad;
            }
            if let Some(pos) = positions.get_mut(idx) {
                *pos = (cx, row, w);
            }
            cx += w + gap;
        }
        if row > 0 {
            ctx_h = scale_px(74, dpi);
        }
        rects.context_bar = rect_xywh(0, rects.header_bar.bottom, cw, ctx_h);
        let row0_y = if row > 0 {
            rects.context_bar.top + scale_px(6, dpi)
        } else {
            rects.context_bar.top + (ctx_h - btn_h) / 2
        };
        let row_step = btn_h + scale_px(6, dpi);
        for (idx, (bx, brow, bw)) in positions.iter().enumerate() {
            if *bw > 0 {
                if let Some(slot) = rects.ctx_btns.get_mut(idx) {
                    *slot = rect_xywh(*bx, row0_y + *brow * row_step, *bw, btn_h);
                }
            }
        }
        let meta_l = cx + scale_px(8, dpi);
        let meta_y = row0_y + row * row_step;
        if cw - pad > meta_l + scale_px(40, dpi) {
            rects.ctx_meta_rect = rect_xywh(meta_l, meta_y, cw - pad - meta_l, btn_h);
        }
    } else {
        rects.context_bar = rect_xywh(0, rects.header_bar.bottom, cw, 0);
    }

    // Row 3: Conditional Security Banner (32 px single-line, 52 px 2-line, 72 px 3-line, `CRT7-L06`)
    let banner_h = if !input.get(ViewerLayoutInput::BANNER_VISIBLE) {
        0
    } else if input.get(ViewerLayoutInput::BANNER_THREE_LINE) {
        scale_px(72, dpi)
    } else if input.get(ViewerLayoutInput::BANNER_TWO_LINE) {
        scale_px(52, dpi)
    } else {
        scale_px(32, dpi)
    };
    rects.banner_bar = rect_xywh(0, rects.context_bar.bottom, cw, banner_h);

    // Row 4: Conditional Search Bar (36 px)
    let search_h = if input.get(ViewerLayoutInput::SEARCH_OPEN) {
        scale_px(36, dpi)
    } else {
        0
    };
    rects.search_bar = rect_xywh(0, rects.banner_bar.bottom, cw, search_h);
    if search_h > 0 {
        let box_h = scale_px(26, dpi);
        let box_y = rects.search_bar.top + (search_h - box_h) / 2;
        let close_sz = scale_px(24, dpi);
        rects.search_close = rect_xywh(
            cw - pad - close_sz,
            rects.search_bar.top + (search_h - close_sz) / 2,
            close_sz,
            close_sz,
        );
        rects.search_box = rect_xywh(
            pad,
            box_y,
            (rects.search_close.left - pad - gap).max(120),
            box_h,
        );
    }

    // Status Bar (30 px) & Canvas
    let status_h = scale_px(30, dpi);
    let status_top = (ch - status_h).max(rects.search_bar.bottom + scale_px(40, dpi));
    rects.canvas = rect_xywh(
        0,
        rects.search_bar.bottom,
        cw,
        (status_top - rects.search_bar.bottom).max(1),
    );
    rects.status_bar = rect_xywh(0, status_top, cw, (ch - status_top).max(status_h));
}

/// Geometry of the `● 🛡 Защита ▾` Viewer Privacy Popover (`w = 304 px`, right-aligned).
#[derive(Clone, Copy)]
pub struct ViewerPrivacyPopoverRects {
    pub card: RECT,
    pub header: RECT,
    pub wda_pill: RECT,
    pub row_curtain: RECT,
    pub row_topmost: RECT,
    pub row_wrap: RECT,
    pub row_timeout: RECT,
    pub timeout_chips: [RECT; 4],
    pub div_y: i32,
    pub row_passgen: RECT,
    pub row_clear_clip: RECT,
}

#[must_use]
pub fn compute_viewer_privacy_popover(
    rects: &FluentViewerRects,
    dpi: u32,
) -> ViewerPrivacyPopoverRects {
    let margin = scale_px(8, dpi);
    let w = scale_px(352, dpi).min((rect_w(rects.client) - margin * 2).max(scale_px(260, dpi)));
    let pad = scale_px(10, dpi);
    let inner_w = w - pad * 2;
    let hdr_h = scale_px(30, dpi);
    let sw_h = scale_px(36, dpi);
    let to_h = scale_px(54, dpi);
    let act_h = scale_px(34, dpi);
    let gap = scale_px(4, dpi);
    let div_gap = scale_px(8, dpi);

    let total_h = pad + hdr_h + gap + sw_h * 3 + gap * 3 + to_h + div_gap + act_h * 2 + gap + pad;
    let x =
        (rects.btn_privacy.right - w).clamp(margin, (rects.client.right - w - margin).max(margin));
    let y = (rects.btn_privacy.bottom + scale_px(4, dpi))
        .clamp(margin, (rects.client.bottom - total_h - margin).max(margin));
    let card = rect_xywh(x, y, w, total_h);

    let mut cy = y + pad;
    let header = rect_xywh(x + pad, cy, inner_w, hdr_h);
    // Widened to 126 logical px so fail-closed `"WDA недоступна"` never clips (`BLK10-EXT-07`).
    let pill_w = scale_px(126, dpi);
    let pill_h = scale_px(22, dpi);
    let wda_pill = rect_xywh(
        header.right - pill_w,
        header.top + (hdr_h - pill_h) / 2,
        pill_w,
        pill_h,
    );
    cy = header.bottom + gap;

    let row_curtain = rect_xywh(x + pad, cy, inner_w, sw_h);
    cy = row_curtain.bottom + gap;
    let row_topmost = rect_xywh(x + pad, cy, inner_w, sw_h);
    cy = row_topmost.bottom + gap;
    let row_wrap = rect_xywh(x + pad, cy, inner_w, sw_h);
    cy = row_wrap.bottom + gap;

    let row_timeout = rect_xywh(x + pad, cy, inner_w, to_h);
    let chip_gap = scale_px(6, dpi);
    let chip_h = scale_px(24, dpi);
    let chip_w = (inner_w - scale_px(16, dpi) - chip_gap * 3) / 4;
    let chip_y = row_timeout.bottom - chip_h - scale_px(4, dpi);
    let mut timeout_chips = [empty_rect(); 4];
    for (idx, slot) in timeout_chips.iter_mut().enumerate() {
        let ix = i32::try_from(idx).unwrap_or(0);
        *slot = rect_xywh(
            row_timeout.left + scale_px(8, dpi) + ix * (chip_w + chip_gap),
            chip_y,
            chip_w,
            chip_h,
        );
    }
    let div_y = row_timeout.bottom + div_gap / 2;
    cy = row_timeout.bottom + div_gap;

    let row_passgen = rect_xywh(x + pad, cy, inner_w, act_h);
    cy = row_passgen.bottom + gap;
    let row_clear_clip = rect_xywh(x + pad, cy, inner_w, act_h);

    ViewerPrivacyPopoverRects {
        card,
        header,
        wda_pill,
        row_curtain,
        row_topmost,
        row_wrap,
        row_timeout,
        timeout_chips,
        div_y,
        row_passgen,
        row_clear_clip,
    }
}

/// Computes the centered CTA button rect on the Viewer Privacy Curtain.
#[must_use]
pub fn compute_viewer_curtain_cta(canvas: RECT, dpi: u32) -> RECT {
    let cy = i32::midpoint(canvas.top, canvas.bottom);
    let w = scale_px(300, dpi).min((rect_w(canvas) - scale_px(32, dpi)).max(120));
    let h = scale_px(38, dpi);
    rect_xywh(
        canvas.left + (rect_w(canvas) - w) / 2,
        cy + scale_px(44, dpi),
        w,
        h,
    )
}

/// Packed boolean flags for [`ViewerPaintData`].
#[derive(Clone, Copy, Default)]
pub struct ViewerPaintFlags(u32);

impl ViewerPaintFlags {
    pub const FULLSCREEN: u32 = 1 << 0;
    pub const CAPTURE_PROTECTED: u32 = 1 << 1;
    pub const CURTAIN_ENABLED: u32 = 1 << 2;
    pub const CURTAIN_ACTIVE: u32 = 1 << 3;
    pub const TOPMOST: u32 = 1 << 4;
    pub const WORD_WRAP: u32 = 1 << 5;
    pub const CAN_WRAP: u32 = 1 << 6;
    pub const CAN_EDIT: u32 = 1 << 7;
    pub const IS_EDIT_MODE: u32 = 1 << 8;
    pub const CAN_SAVE: u32 = 1 << 9;
    pub const CAN_COPY: u32 = 1 << 10;
    pub const CAN_FIND: u32 = 1 << 11;
    pub const SEARCH_OPEN: u32 = 1 << 12;
    pub const HAS_BACK_ARCHIVE: u32 = 1 << 13;
    pub const BANNER_VISIBLE: u32 = 1 << 14;

    #[must_use]
    pub const fn new(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn get(self, mask: u32) -> bool {
        (self.0 & mask) != 0
    }
}

/// Read-only snapshot of Viewer state needed to hit-test and paint Fluent chrome & popovers.
pub struct ViewerPaintData<'a> {
    pub theme: &'a ThemeResources,
    pub rects: &'a FluentViewerRects,
    pub ui: ViewerFluentUi,
    pub flags: ViewerPaintFlags,
    pub sibling_index: usize,
    pub sibling_total: usize,
    pub title: &'a str,
    pub container_badge_label: &'a str,
    pub container_badge_tone: BannerTone,
    pub clip_rem_secs: Option<u64>,
    pub ctx_btns: [ViewerCtxBtn; 4],
    pub ctx_meta_text: &'a str,
    pub banner_tone: BannerTone,
    pub banner_text: &'a str,
    pub search_input: &'a str,
    pub search_match_cur: usize,
    pub search_match_total: usize,
    pub auto_close: AutoClosePreset,
    pub auto_close_rem_secs: Option<u64>,
    pub status_left: &'a str,
}

impl ViewerPaintData<'_> {
    #[must_use]
    pub const fn flag(&self, mask: u32) -> bool {
        self.flags.get(mask)
    }
}

/// Semantic action returned by clicking Fluent Viewer chrome or popover controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewerUiAction {
    Redraw,
    Command(u16),
    SetAutoClose(AutoClosePreset),
    ResumeCurtain,
}

/// Deterministic hover hit-test over Viewer Fluent chrome and Privacy Popover.
#[must_use]
pub fn hit_test_viewer_hover(data: &ViewerPaintData<'_>, x: i32, y: i32) -> ViewerHover {
    let dpi = data.theme.dpi;
    // On Privacy Curtain, ONLY Close (when not fullscreen) and the centered CTA are visible (`KB-10-01`, `EXT-FINAL-12`).
    if data.flag(ViewerPaintFlags::CURTAIN_ACTIVE) {
        if !data.flag(ViewerPaintFlags::FULLSCREEN) && pt_in_rect(data.rects.btn_close, x, y) {
            return ViewerHover::Close;
        }
        let cta = compute_viewer_curtain_cta(data.rects.client, dpi);
        return if pt_in_rect(cta, x, y) {
            ViewerHover::CurtainCta
        } else {
            ViewerHover::None
        };
    }

    if data.flag(ViewerPaintFlags::FULLSCREEN) {
        return ViewerHover::None;
    }

    if data.ui.privacy_open {
        let pop = compute_viewer_privacy_popover(data.rects, dpi);
        for (idx, chip) in pop.timeout_chips.iter().enumerate() {
            if pt_in_rect(*chip, x, y) {
                return ViewerHover::TimeoutChip(idx);
            }
        }
        let rows = [
            pop.row_curtain,
            pop.row_topmost,
            pop.row_wrap,
            pop.row_passgen,
            pop.row_clear_clip,
        ];
        for (idx, r) in rows.iter().enumerate() {
            if pt_in_rect(*r, x, y) {
                return ViewerHover::PopoverRow(idx);
            }
        }
        if pt_in_rect(pop.card, x, y) {
            return ViewerHover::None;
        }
    }

    hit_test_viewer_bars(data, x, y)
}

fn hit_test_viewer_bars(data: &ViewerPaintData<'_>, x: i32, y: i32) -> ViewerHover {
    let r = data.rects;
    if data.flag(ViewerPaintFlags::HAS_BACK_ARCHIVE) && pt_in_rect(r.btn_back_archive, x, y) {
        return ViewerHover::BackArchive;
    }
    if pt_in_rect(r.btn_prev, x, y) {
        return ViewerHover::Prev;
    }
    if pt_in_rect(r.btn_next, x, y) {
        return ViewerHover::Next;
    }
    if rect_w(r.btn_edit) > 0 && pt_in_rect(r.btn_edit, x, y) {
        return ViewerHover::Edit;
    }
    if rect_w(r.btn_save) > 0 && pt_in_rect(r.btn_save, x, y) {
        return ViewerHover::Save;
    }
    if rect_w(r.btn_copy) > 0 && pt_in_rect(r.btn_copy, x, y) {
        return ViewerHover::Copy;
    }
    if rect_w(r.btn_clear_clip) > 0 && pt_in_rect(r.btn_clear_clip, x, y) {
        return ViewerHover::ClearClip;
    }
    if rect_w(r.btn_find) > 0 && pt_in_rect(r.btn_find, x, y) {
        return ViewerHover::Find;
    }
    if pt_in_rect(r.btn_privacy, x, y) {
        return ViewerHover::Privacy;
    }
    if pt_in_rect(r.btn_close, x, y) {
        return ViewerHover::Close;
    }
    for (idx, rc) in r.ctx_btns.iter().enumerate() {
        if rect_w(*rc) > 0 && pt_in_rect(*rc, x, y) {
            return ViewerHover::CtxBtn(idx);
        }
    }
    if rect_h(r.search_bar) > 0 && pt_in_rect(r.search_close, x, y) {
        return ViewerHover::SearchClose;
    }
    if data.flag(ViewerPaintFlags::CURTAIN_ACTIVE) {
        let cta = compute_viewer_curtain_cta(r.client, data.theme.dpi);
        if pt_in_rect(cta, x, y) {
            return ViewerHover::CurtainCta;
        }
    }
    ViewerHover::None
}

/// Dispatches a pointer click against Privacy Popover, Fluent chrome bars, or Curtain.
/// Returns `None` when the click belongs to the underlying document/media/image canvas.
pub fn dispatch_viewer_chrome_click(
    data: &ViewerPaintData<'_>,
    ui: &mut ViewerFluentUi,
    x: i32,
    y: i32,
) -> Option<ViewerUiAction> {
    let r = data.rects;
    let dpi = data.theme.dpi;

    if data.flag(ViewerPaintFlags::FULLSCREEN) {
        return if data.flag(ViewerPaintFlags::CURTAIN_ACTIVE) {
            ui.close_popups();
            let cta = compute_viewer_curtain_cta(r.client, dpi);
            if pt_in_rect(cta, x, y) {
                Some(ViewerUiAction::ResumeCurtain)
            } else {
                // Consume background clicks while curtained without flashing decrypted content (`EXT-FINAL-12`).
                Some(ViewerUiAction::Redraw)
            }
        } else {
            None
        };
    }

    if pt_in_rect(r.btn_close, x, y) {
        ui.close_popups();
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_PANIC_CLOSE));
    }

    // Privacy Curtain strictly supersedes Privacy Popover & all chrome controls (`KB-10-01`).
    // Mouse dismissal is gated strictly on the centered CTA button (`EXT-FINAL-12`).
    if data.flag(ViewerPaintFlags::CURTAIN_ACTIVE) {
        ui.close_popups();
        let cta = compute_viewer_curtain_cta(r.client, dpi);
        return if pt_in_rect(cta, x, y) {
            Some(ViewerUiAction::ResumeCurtain)
        } else {
            Some(ViewerUiAction::Redraw)
        };
    }

    if ui.privacy_open {
        let pop = compute_viewer_privacy_popover(r, data.theme.dpi);
        if pt_in_rect(pop.card, x, y) {
            for (idx, chip) in pop.timeout_chips.iter().enumerate() {
                if pt_in_rect(*chip, x, y) {
                    if let Some(&preset) = AUTOCLOSE_PRESETS.get(idx) {
                        return Some(ViewerUiAction::SetAutoClose(preset));
                    }
                }
            }
            if pt_in_rect(pop.row_curtain, x, y) {
                return Some(ViewerUiAction::Command(viewer_cmd::BTN_CURTAIN));
            }
            if pt_in_rect(pop.row_topmost, x, y) {
                return Some(ViewerUiAction::Command(viewer_cmd::BTN_TOPMOST));
            }
            if pt_in_rect(pop.row_wrap, x, y) && data.flag(ViewerPaintFlags::CAN_WRAP) {
                return Some(ViewerUiAction::Command(viewer_cmd::BTN_WRAP));
            }
            ui.privacy_open = false;
            if pt_in_rect(pop.row_passgen, x, y) {
                return Some(ViewerUiAction::Command(viewer_cmd::BTN_PASSGEN));
            }
            if pt_in_rect(pop.row_clear_clip, x, y) {
                return Some(ViewerUiAction::Command(viewer_cmd::BTN_CLEAR_CLIP));
            }
            return Some(ViewerUiAction::Redraw);
        }
        ui.privacy_open = false;
        return Some(ViewerUiAction::Redraw);
    }

    if pt_in_rect(r.btn_privacy, x, y) {
        ui.privacy_open = true;
        return Some(ViewerUiAction::Redraw);
    }

    dispatch_viewer_bar_buttons(data, x, y)
}

fn dispatch_viewer_bar_buttons(
    data: &ViewerPaintData<'_>,
    x: i32,
    y: i32,
) -> Option<ViewerUiAction> {
    let r = data.rects;
    if data.flag(ViewerPaintFlags::HAS_BACK_ARCHIVE) && pt_in_rect(r.btn_back_archive, x, y) {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_BACK_ARCHIVE));
    }
    if data.sibling_total > 1 && pt_in_rect(r.btn_prev, x, y) {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_PREV));
    }
    if data.sibling_total > 1 && pt_in_rect(r.btn_next, x, y) {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_NEXT));
    }
    if rect_w(r.btn_edit) > 0 && pt_in_rect(r.btn_edit, x, y) {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_EDIT));
    }
    if rect_w(r.btn_save) > 0
        && data.flag(ViewerPaintFlags::CAN_SAVE)
        && pt_in_rect(r.btn_save, x, y)
    {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_SAVE));
    }
    if rect_w(r.btn_copy) > 0 && pt_in_rect(r.btn_copy, x, y) {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_COPY));
    }
    if rect_w(r.btn_clear_clip) > 0 && pt_in_rect(r.btn_clear_clip, x, y) {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_CLEAR_CLIP));
    }
    if rect_w(r.btn_find) > 0 && pt_in_rect(r.btn_find, x, y) {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_FIND));
    }
    let ctx_ids = [
        viewer_cmd::BTN_CTX_1,
        viewer_cmd::BTN_CTX_2,
        viewer_cmd::BTN_CTX_3,
        viewer_cmd::BTN_CTX_4,
    ];
    for (idx, rc) in r.ctx_btns.iter().enumerate() {
        if rect_w(*rc) > 0 && pt_in_rect(*rc, x, y) {
            let enabled = data.ctx_btns.get(idx).is_some_and(|b| b.enabled);
            if enabled {
                if let Some(&id) = ctx_ids.get(idx) {
                    return Some(ViewerUiAction::Command(id));
                }
            }
            return Some(ViewerUiAction::Redraw);
        }
    }
    if rect_h(r.search_bar) > 0 && pt_in_rect(r.search_close, x, y) {
        return Some(ViewerUiAction::Command(viewer_cmd::BTN_FIND));
    }
    if y < r.canvas.top || y >= r.status_bar.top {
        return Some(ViewerUiAction::Redraw);
    }
    None
}

/// Paints all top chrome bars and the bottom status bar of `SecureViewerWindow`.
///
/// Uses strict two-phase z-layer rendering (Phase A: pure-Rust SDF shapes -> drop `DibCanvas` ->
/// Phase B: GDI `ClearType` text; `BLK10-EXT-01`).
///
/// # Safety
/// `dib` must own a live 32-bpp DIB and memory DC, and `data.theme` font handles must be live.
pub unsafe fn paint_fluent_viewer_chrome(dib: &mut ScrubbedDib, data: &ViewerPaintData<'_>) {
    if data.flag(ViewerPaintFlags::FULLSCREEN) {
        return;
    }

    // Measure status bar right text BEFORE Phase A so `DibCanvas` never coexists with `HDC`.
    // SAFETY: Caller guarantees `dib` and `data.theme` fonts are live.
    let status_metrics = unsafe { compute_viewer_status_metrics(dib.hdc(), data) };

    // Phase A: pure-Rust anti-aliased SDF shapes, icons, pills, and dividers.
    {
        let mut canvas = dib.canvas();
        paint_viewer_header_bar_shapes(&mut canvas, data);
        if rect_h(data.rects.context_bar) > 0 {
            paint_viewer_context_bar_shapes(&mut canvas, data);
        }
        if data.flag(ViewerPaintFlags::BANNER_VISIBLE) && rect_h(data.rects.banner_bar) > 0 {
            paint_viewer_banner_shapes(&mut canvas, data);
        }
        if data.flag(ViewerPaintFlags::SEARCH_OPEN) && rect_h(data.rects.search_bar) > 0 {
            paint_viewer_search_bar_shapes(&mut canvas, data);
        }
        paint_viewer_status_bar_shapes(&mut canvas, data, &status_metrics);
    }

    // Phase B: Win32 GDI ClearType text (`DibCanvas` already dropped).
    let hdc = dib.hdc();
    // SAFETY: Caller guarantees `dib` and `data.theme` fonts are live.
    unsafe {
        paint_viewer_header_bar_text(hdc, data);
        if rect_h(data.rects.context_bar) > 0 {
            paint_viewer_context_bar_text(hdc, data);
        }
        if data.flag(ViewerPaintFlags::BANNER_VISIBLE) && rect_h(data.rects.banner_bar) > 0 {
            paint_viewer_banner_text(hdc, data);
        }
        if data.flag(ViewerPaintFlags::SEARCH_OPEN) && rect_h(data.rects.search_bar) > 0 {
            paint_viewer_search_bar_text(hdc, data);
        }
        paint_viewer_status_bar_text(hdc, data, &status_metrics);
    }
}

struct ViewerStatusMetrics {
    right_txt: String,
    right_rc: RECT,
    left_rc: RECT,
    dot_x: f32,
    dot_y: f32,
    dot_r: f32,
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn compute_viewer_status_metrics(
    hdc: HDC,
    data: &ViewerPaintData<'_>,
) -> ViewerStatusMetrics {
    let dpi = data.theme.dpi;
    let bar = data.rects.status_bar;
    let pad = scale_px(14, dpi);
    let auto_str = viewer_ui::format_status_right(data.auto_close_rem_secs, data.theme.lang);
    let right_txt = auto_str;
    let max_right_w = scale_px(360, dpi).min((rect_w(bar) / 2).max(160));
    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    let measured_w =
        unsafe { measure_zeroizing_text_width(hdc, data.theme.font_small, &right_txt) };
    let right_w = measured_w.clamp(scale_px(80, dpi), max_right_w);
    let right_rc = rect_xywh(bar.right - pad - right_w, bar.top, right_w, rect_h(bar));
    let dot_r = f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6)) * 0.5;
    let dot_y = f32::midpoint(
        f32::from(i16::try_from(bar.top).unwrap_or(0)),
        f32::from(i16::try_from(bar.bottom).unwrap_or(0)),
    );
    let dot_x_i = right_rc.left - scale_px(8, dpi);
    let dot_x = f32::from(i16::try_from(dot_x_i).unwrap_or(0));
    let left_rc = rect_xywh(
        bar.left + pad,
        bar.top,
        (dot_x_i - scale_px(12, dpi) - (bar.left + pad)).max(40),
        rect_h(bar),
    );
    ViewerStatusMetrics {
        right_txt,
        right_rc,
        left_rc,
        dot_x,
        dot_y,
        dot_r,
    }
}

fn paint_viewer_header_bar_shapes(canvas: &mut DibCanvas<'_>, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));

    canvas.fill_rect(r.header_bar, p.card_bg);
    canvas.draw_hline(0, r.header_bar.right, r.header_bar.bottom - 1, p.divider);

    paint_viewer_header_left_shapes(canvas, data, r7);
    paint_viewer_header_doc_actions_shapes(canvas, data, r7);
    paint_viewer_header_privacy_and_close_shapes(canvas, data, r7);
}

fn paint_viewer_header_left_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ViewerPaintData<'_>,
    r7: f32,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    if data.flag(ViewerPaintFlags::HAS_BACK_ARCHIVE) && rect_w(r.btn_back_archive) > 0 {
        let st = btn_state_for(false, data.ui.hover == ViewerHover::BackArchive);
        let fg = paint_fluent_button_bg(
            canvas,
            r.btn_back_archive,
            r7,
            FluentBtnVariant::Subtle,
            st,
            false,
            p,
        );
        let ic_sz = scale_px(14, dpi);
        let ic_rc = rect_xywh(
            r.btn_back_archive.left + scale_px(7, dpi),
            r.btn_back_archive.top + (rect_h(r.btn_back_archive) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(canvas, FluentIcon::ArrowLeft, ic_rc, fg);
    }

    canvas.fill_rounded_rect(r.stepper_pill, r7, p.subtle_bg);
    let multi = data.sibling_total > 1;
    let _ = paint_fluent_button_bg(
        canvas,
        r.btn_prev,
        r7,
        FluentBtnVariant::Subtle,
        btn_state_for(!multi, data.ui.hover == ViewerHover::Prev),
        false,
        p,
    );
    let _ = paint_fluent_button_bg(
        canvas,
        r.btn_next,
        r7,
        FluentBtnVariant::Subtle,
        btn_state_for(!multi, data.ui.hover == ViewerHover::Next),
        false,
        p,
    );

    if rect_w(r.container_pill) > 0 && !data.container_badge_label.is_empty() {
        let (pill_fill, _) = p.banner_colors(data.container_badge_tone);
        paint_fluent_pill(canvas, r.container_pill, pill_fill, None);
    }
}

fn paint_viewer_header_doc_actions_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ViewerPaintData<'_>,
    r7: f32,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    if rect_w(r.btn_edit) > 0 {
        let editing = data.flag(ViewerPaintFlags::IS_EDIT_MODE);
        let var = if editing {
            FluentBtnVariant::ActiveToggle
        } else {
            FluentBtnVariant::Secondary
        };
        let _ = paint_fluent_button_bg(
            canvas,
            r.btn_edit,
            r7,
            var,
            btn_state_for(false, data.ui.hover == ViewerHover::Edit),
            false,
            p,
        );
    }

    if rect_w(r.btn_save) > 0 {
        let can_save = data.flag(ViewerPaintFlags::CAN_SAVE);
        let _ = paint_fluent_button_bg(
            canvas,
            r.btn_save,
            r7,
            FluentBtnVariant::Primary,
            btn_state_for(!can_save, data.ui.hover == ViewerHover::Save),
            false,
            p,
        );
    }

    if rect_w(r.btn_copy) > 0 {
        let fg = paint_fluent_button_bg(
            canvas,
            r.btn_copy,
            r7,
            FluentBtnVariant::Subtle,
            btn_state_for(false, data.ui.hover == ViewerHover::Copy),
            false,
            p,
        );
        if r.compact_copy_icon {
            draw_icon(
                canvas,
                FluentIcon::TextFile,
                inset_rect(r.btn_copy, scale_px(7, dpi), scale_px(7, dpi)),
                fg,
            );
        }
    }

    if rect_w(r.btn_clear_clip) > 0 && data.clip_rem_secs.is_some() {
        let hovered = data.ui.hover == ViewerHover::ClearClip;
        paint_fluent_pill(
            canvas,
            r.btn_clear_clip,
            if hovered { p.selection_bg } else { p.accent_bg },
            Some(p.accent),
        );
    }

    if rect_w(r.btn_find) > 0 {
        let var = if data.flag(ViewerPaintFlags::SEARCH_OPEN) {
            FluentBtnVariant::ActiveToggle
        } else {
            FluentBtnVariant::Subtle
        };
        let fg = paint_fluent_button_bg(
            canvas,
            r.btn_find,
            r7,
            var,
            btn_state_for(false, data.ui.hover == ViewerHover::Find),
            false,
            p,
        );
        draw_icon(
            canvas,
            FluentIcon::SearchGlass,
            inset_rect(r.btn_find, scale_px(7, dpi), scale_px(7, dpi)),
            fg,
        );
    }
}

fn paint_viewer_header_privacy_and_close_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ViewerPaintData<'_>,
    r7: f32,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    let priv_var = if data.ui.privacy_open {
        FluentBtnVariant::ActiveToggle
    } else {
        FluentBtnVariant::Secondary
    };
    let priv_fg = paint_fluent_button_bg(
        canvas,
        r.btn_privacy,
        r7,
        priv_var,
        btn_state_for(false, data.ui.hover == ViewerHover::Privacy),
        false,
        p,
    );
    let dot_col = if data.flag(ViewerPaintFlags::CAPTURE_PROTECTED) {
        p.dot_ok
    } else {
        p.dot_warn
    };
    let dot_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7)) * 0.5;
    let dot_y = f32::midpoint(
        f32::from(i16::try_from(r.btn_privacy.top).unwrap_or(0)),
        f32::from(i16::try_from(r.btn_privacy.bottom).unwrap_or(0)),
    );
    let dot_x =
        f32::from(i16::try_from(r.btn_privacy.left + scale_px(8, dpi)).unwrap_or(0)) + dot_r;
    canvas.fill_circle(dot_x, dot_y, dot_r, dot_col);
    let sh_sz = scale_px(13, dpi);
    let sh_rc = rect_xywh(
        r.btn_privacy.left + scale_px(18, dpi),
        r.btn_privacy.top + (rect_h(r.btn_privacy) - sh_sz) / 2,
        sh_sz,
        sh_sz,
    );
    draw_icon(canvas, FluentIcon::ShieldCheck, sh_rc, priv_fg);
    let ch_sz = scale_px(11, dpi);
    let ch_rc = rect_xywh(
        r.btn_privacy.right - scale_px(6, dpi) - ch_sz,
        r.btn_privacy.top + (rect_h(r.btn_privacy) - ch_sz) / 2,
        ch_sz,
        ch_sz,
    );
    draw_icon(canvas, FluentIcon::ChevronDown, ch_rc, priv_fg);

    paint_viewer_close_button_shapes(canvas, data, r7);
}

fn paint_viewer_close_button_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ViewerPaintData<'_>,
    r7: f32,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let close_fg = paint_fluent_button_bg(
        canvas,
        r.btn_close,
        r7,
        FluentBtnVariant::DangerGhost,
        btn_state_for(false, data.ui.hover == ViewerHover::Close),
        false,
        p,
    );
    let x_sz = scale_px(13, dpi);
    let x_rc = rect_xywh(
        r.btn_close.left + scale_px(9, dpi),
        r.btn_close.top + (rect_h(r.btn_close) - x_sz) / 2,
        x_sz,
        x_sz,
    );
    draw_icon(canvas, FluentIcon::CloseX, x_rc, close_fg);
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_viewer_header_bar_text(hdc: HDC, data: &ViewerPaintData<'_>) {
    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        paint_viewer_header_left_text(hdc, data);
        paint_viewer_header_right_text(hdc, data);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_viewer_header_left_text(hdc: HDC, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    if data.flag(ViewerPaintFlags::HAS_BACK_ARCHIVE) && rect_w(r.btn_back_archive) > 0 {
        let st = btn_state_for(false, data.ui.hover == ViewerHover::BackArchive);
        let fg = resolve_btn_colors(p, FluentBtnVariant::Subtle, st).fg;
        let ic_right = r.btn_back_archive.left + scale_px(7, dpi) + scale_px(14, dpi);
        let trc = rect_xywh(
            ic_right + scale_px(3, dpi),
            r.btn_back_archive.top,
            (r.btn_back_archive.right - ic_right - scale_px(6, dpi)).max(16),
            rect_h(r.btn_back_archive),
        );
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                trc,
                viewer_ui::btn_back_archive(data.theme.lang),
                data.theme.font_small,
                fg,
                FluentAlign::Left,
            );
        }
    }

    let multi = data.sibling_total > 1;
    let prev_fg = resolve_btn_colors(
        p,
        FluentBtnVariant::Subtle,
        btn_state_for(!multi, data.ui.hover == ViewerHover::Prev),
    )
    .fg;
    let next_fg = resolve_btn_colors(
        p,
        FluentBtnVariant::Subtle,
        btn_state_for(!multi, data.ui.hover == ViewerHover::Next),
    )
    .fg;
    let cnt_rc = rect_xywh(
        r.btn_prev.right,
        r.stepper_pill.top,
        (r.btn_next.left - r.btn_prev.right).max(16),
        rect_h(r.stepper_pill),
    );
    let cnt_lbl = format!("{}/{}", data.sibling_index + 1, data.sibling_total.max(1));
    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            r.btn_prev,
            "‹",
            data.theme.font_section,
            prev_fg,
            FluentAlign::Center,
        );
        draw_zeroizing_text_single(
            hdc,
            cnt_rc,
            &cnt_lbl,
            data.theme.font_badge,
            p.text_muted,
            FluentAlign::Center,
        );
        draw_zeroizing_text_single(
            hdc,
            r.btn_next,
            "›",
            data.theme.font_section,
            next_fg,
            FluentAlign::Center,
        );
    }

    if rect_w(r.title_area) > 0 {
        // SAFETY: Caller guarantees `hdc` and `font_section` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                r.title_area,
                data.title,
                data.theme.font_section,
                p.text_primary,
                FluentAlign::Left,
            );
        }
    }
    if rect_w(r.container_pill) > 0 && !data.container_badge_label.is_empty() {
        let (_, pill_ink) = p.banner_colors(data.container_badge_tone);
        // SAFETY: Caller guarantees `hdc` and `font_badge` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                r.container_pill,
                data.container_badge_label,
                data.theme.font_badge,
                pill_ink,
                FluentAlign::Center,
            );
        }
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_viewer_header_right_text(hdc: HDC, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let r = data.rects;

    if rect_w(r.btn_edit) > 0 {
        let editing = data.flag(ViewerPaintFlags::IS_EDIT_MODE);
        let var = if editing {
            FluentBtnVariant::ActiveToggle
        } else {
            FluentBtnVariant::Secondary
        };
        let fg = resolve_btn_colors(
            p,
            var,
            btn_state_for(false, data.ui.hover == ViewerHover::Edit),
        )
        .fg;
        let lbl = if editing {
            viewer_ui::btn_edit_active(data.theme.lang)
        } else {
            viewer_ui::btn_edit_idle(data.theme.lang)
        };
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                r.btn_edit,
                lbl,
                data.theme.font_small,
                fg,
                FluentAlign::Center,
            );
        }
    }

    if rect_w(r.btn_save) > 0 {
        let can_save = data.flag(ViewerPaintFlags::CAN_SAVE);
        let fg = resolve_btn_colors(
            p,
            FluentBtnVariant::Primary,
            btn_state_for(!can_save, data.ui.hover == ViewerHover::Save),
        )
        .fg;
        // SAFETY: Caller guarantees `hdc` and `font_section` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                r.btn_save,
                viewer_ui::btn_save(data.theme.lang),
                data.theme.font_section,
                fg,
                FluentAlign::Center,
            );
        }
    }

    if rect_w(r.btn_copy) > 0 && !r.compact_copy_icon {
        let fg = resolve_btn_colors(
            p,
            FluentBtnVariant::Subtle,
            btn_state_for(false, data.ui.hover == ViewerHover::Copy),
        )
        .fg;
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                r.btn_copy,
                viewer_ui::btn_copy(data.theme.lang),
                data.theme.font_small,
                fg,
                FluentAlign::Center,
            );
        }
    }

    if rect_w(r.btn_clear_clip) > 0 {
        if let Some(secs) = data.clip_rem_secs {
            let lbl = viewer_ui::format_clip_countdown(secs, data.theme.lang);
            // SAFETY: Caller guarantees `hdc` and `font_badge` are live.
            unsafe {
                draw_zeroizing_text_single(
                    hdc,
                    r.btn_clear_clip,
                    &lbl,
                    data.theme.font_badge,
                    p.accent_text,
                    FluentAlign::Center,
                );
            }
        }
    }

    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        paint_viewer_privacy_btn_text(hdc, data);
        paint_viewer_close_button_text(hdc, data);
    }
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn paint_viewer_privacy_btn_text(hdc: HDC, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let priv_var = if data.ui.privacy_open {
        FluentBtnVariant::ActiveToggle
    } else {
        FluentBtnVariant::Secondary
    };
    let priv_fg = resolve_btn_colors(
        p,
        priv_var,
        btn_state_for(false, data.ui.hover == ViewerHover::Privacy),
    )
    .fg;
    let sh_right = r.btn_privacy.left + scale_px(18, dpi) + scale_px(13, dpi);
    let ch_left = r.btn_privacy.right - scale_px(6, dpi) - scale_px(11, dpi);
    let plbl_rc = rect_xywh(
        sh_right + scale_px(4, dpi),
        r.btn_privacy.top,
        (ch_left - sh_right - scale_px(5, dpi)).max(16),
        rect_h(r.btn_privacy),
    );
    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            plbl_rc,
            viewer_ui::btn_privacy(data.theme.lang),
            data.theme.font_small,
            priv_fg,
            FluentAlign::Left,
        );
    }
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn paint_viewer_close_button_text(hdc: HDC, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let close_fg = resolve_btn_colors(
        p,
        FluentBtnVariant::DangerGhost,
        btn_state_for(false, data.ui.hover == ViewerHover::Close),
    )
    .fg;
    let x_right = r.btn_close.left + scale_px(9, dpi) + scale_px(13, dpi);
    let esc_left = x_right + scale_px(4, dpi);
    let esc_rc = rect_xywh(
        esc_left,
        r.btn_close.top,
        (r.btn_close.right - esc_left - scale_px(6, dpi)).max(16),
        rect_h(r.btn_close),
    );
    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            esc_rc,
            crate::i18n_gui::kbd_esc(data.theme.lang),
            data.theme.font_small,
            close_fg,
            FluentAlign::Left,
        );
    }
}

fn paint_viewer_context_bar_shapes(canvas: &mut DibCanvas<'_>, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    canvas.fill_rect(r.context_bar, p.window_bg);
    canvas.draw_hline(0, r.context_bar.right, r.context_bar.bottom - 1, p.divider);

    for (idx, (spec, rc)) in data.ctx_btns.iter().zip(r.ctx_btns.iter()).enumerate() {
        if !spec.visible || rect_w(*rc) <= 0 {
            continue;
        }
        let var = if spec.primary {
            FluentBtnVariant::Primary
        } else {
            FluentBtnVariant::Secondary
        };
        let st = btn_state_for(!spec.enabled, data.ui.hover == ViewerHover::CtxBtn(idx));
        let _ = paint_fluent_button_bg(canvas, *rc, r7, var, st, false, p);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_viewer_context_bar_text(hdc: HDC, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    for (idx, (spec, rc)) in data.ctx_btns.iter().zip(r.ctx_btns.iter()).enumerate() {
        if !spec.visible || rect_w(*rc) <= 0 {
            continue;
        }
        let var = if spec.primary {
            FluentBtnVariant::Primary
        } else {
            FluentBtnVariant::Secondary
        };
        let st = btn_state_for(!spec.enabled, data.ui.hover == ViewerHover::CtxBtn(idx));
        let fg = resolve_btn_colors(p, var, st).fg;
        let font = if spec.primary {
            data.theme.font_section
        } else {
            data.theme.font_small
        };
        // SAFETY: Caller guarantees `hdc` and `font` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                inset_rect(*rc, scale_px(6, dpi), 0),
                spec.label,
                font,
                fg,
                FluentAlign::Center,
            );
        }
    }

    if rect_w(r.ctx_meta_rect) > 0 && !data.ctx_meta_text.is_empty() {
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                r.ctx_meta_rect,
                data.ctx_meta_text,
                data.theme.font_small,
                p.text_muted,
                FluentAlign::Right,
            );
        }
    }
}

fn paint_viewer_banner_shapes(canvas: &mut DibCanvas<'_>, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let (bg, fg) = p.banner_colors(data.banner_tone);
    canvas.fill_rect(r.banner_bar, bg);
    canvas.draw_hline(0, r.banner_bar.right, r.banner_bar.bottom - 1, p.divider);
    let ic = match data.banner_tone {
        BannerTone::Success => FluentIcon::ShieldCheck,
        BannerTone::Warning | BannerTone::Error => FluentIcon::WarningTri,
        BannerTone::Accent | BannerTone::Neutral => FluentIcon::VaultLock,
    };
    let ic_sz = scale_px(14, dpi);
    let ic_rc = rect_xywh(
        scale_px(14, dpi),
        r.banner_bar.top + (rect_h(r.banner_bar) - ic_sz) / 2,
        ic_sz,
        ic_sz,
    );
    draw_icon(canvas, ic, ic_rc, fg);
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn paint_viewer_banner_text(hdc: HDC, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let (_, fg) = p.banner_colors(data.banner_tone);
    let ic_right = scale_px(14, dpi) + scale_px(14, dpi);
    let trc = rect_xywh(
        ic_right + scale_px(8, dpi),
        r.banner_bar.top,
        (r.banner_bar.right - ic_right - scale_px(22, dpi)).max(40),
        rect_h(r.banner_bar),
    );
    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    unsafe {
        if rect_h(r.banner_bar) >= scale_px(44, dpi) {
            draw_zeroizing_text_wrapped(
                hdc,
                inset_rect(trc, 0, scale_px(4, dpi)),
                data.banner_text,
                data.theme.font_small,
                fg,
                FluentAlign::Left,
            );
        } else {
            draw_zeroizing_text_single(
                hdc,
                trc,
                data.banner_text,
                data.theme.font_small,
                fg,
                FluentAlign::Left,
            );
        }
    }
}

fn paint_viewer_search_bar_shapes(canvas: &mut DibCanvas<'_>, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let r5 = f32::from(i16::try_from(scale_px(5, dpi)).unwrap_or(5));
    canvas.fill_rect(r.search_bar, p.card_bg);
    canvas.draw_hline(0, r.search_bar.right, r.search_bar.bottom - 1, p.divider);
    canvas.fill_bordered_rounded_rect(r.search_box, r7, p.input_bg, p.border_focus, 1.5);

    let ic_sz = scale_px(14, dpi);
    let ic_rc = rect_xywh(
        r.search_box.left + scale_px(9, dpi),
        r.search_box.top + (rect_h(r.search_box) - ic_sz) / 2,
        ic_sz,
        ic_sz,
    );
    draw_icon(canvas, FluentIcon::SearchGlass, ic_rc, p.accent_text);

    if data.ui.hover == ViewerHover::SearchClose {
        canvas.fill_rounded_rect(r.search_close, r5, p.hover_bg);
    }
    draw_icon(
        canvas,
        FluentIcon::CloseX,
        inset_rect(r.search_close, scale_px(5, dpi), scale_px(5, dpi)),
        p.text_muted,
    );
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn paint_viewer_search_bar_text(hdc: HDC, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let ic_right = r.search_box.left + scale_px(9, dpi) + scale_px(14, dpi);
    let trc = rect_xywh(
        ic_right + scale_px(8, dpi),
        r.search_box.top,
        (r.search_box.right - ic_right - scale_px(16, dpi)).max(40),
        rect_h(r.search_box),
    );
    if data.search_input.is_empty() {
        // Static placeholder: zero heap allocation (`KB-10-03`).
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                trc,
                viewer_ui::search_placeholder(data.theme.lang),
                data.theme.font_small,
                p.text_muted,
                FluentAlign::Left,
            );
        }
    } else {
        // Reserve `+96` bytes (>= 36 fixed UTF-8 B + 2×20 max usize digits = 76 B <= 96 B across
        // all 8 locales incl. `DE` `Umschalt+Enter` / `FR` `Maj+Entrée` / `ES` `Mayús+Enter`) to
        // forbid reallocation of secret `search_input` (`KB-10-03`, `CRT16-S1-01`).
        let mut txt = Zeroizing::new(String::with_capacity(
            data.search_input.len().saturating_add(96),
        ));
        txt.push_str(data.search_input);
        let _ = write!(
            txt,
            "|   ({}/{})  •  {}",
            data.search_match_cur,
            data.search_match_total,
            crate::i18n_gui::kbd_enter_shift_enter(data.theme.lang),
        );
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                trc,
                txt.as_str(),
                data.theme.font_small,
                p.text_primary,
                FluentAlign::Left,
            );
        }
    }
}

fn paint_viewer_status_bar_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ViewerPaintData<'_>,
    m: &ViewerStatusMetrics,
) {
    let p = &data.theme.palette;
    let bar = data.rects.status_bar;
    canvas.fill_rect(bar, p.card_bg);
    canvas.draw_hline(bar.left, bar.right, bar.top, p.divider);
    canvas.fill_circle(
        m.dot_x,
        m.dot_y,
        m.dot_r,
        if data.flag(ViewerPaintFlags::CAPTURE_PROTECTED) {
            p.dot_ok
        } else {
            p.dot_warn
        },
    );
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn paint_viewer_status_bar_text(
    hdc: HDC,
    data: &ViewerPaintData<'_>,
    m: &ViewerStatusMetrics,
) {
    let p = &data.theme.palette;
    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            m.left_rc,
            data.status_left,
            data.theme.font_small,
            p.text_muted,
            FluentAlign::Left,
        );
        draw_zeroizing_text_single(
            hdc,
            m.right_rc,
            &m.right_txt,
            data.theme.font_small,
            p.text_muted,
            FluentAlign::Right,
        );
    }
}

/// Paints the calm Variant A Fluent Privacy Curtain over the entire viewer client surface.
///
/// Exposes zero decrypted title, search query, banner, status bar, or popover (`KB-10-01`)
/// using strict two-phase rendering (`BLK10-EXT-01`).
///
/// # Safety
/// `dib` must own a live 32-bpp DIB and memory DC, and `data.theme` font handles must be live.
pub unsafe fn paint_fluent_viewer_curtain(dib: &mut ScrubbedDib, data: &ViewerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let body = data.rects.client;
    let cy_i = i32::midpoint(body.top, body.bottom);
    let title_rc = rect_xywh(
        body.left + scale_px(24, dpi),
        cy_i - scale_px(14, dpi),
        (rect_w(body) - scale_px(48, dpi)).max(80),
        scale_px(30, dpi),
    );
    let sub_rc = rect_xywh(
        body.left + scale_px(24, dpi),
        title_rc.bottom + scale_px(4, dpi),
        (rect_w(body) - scale_px(48, dpi)).max(80),
        scale_px(22, dpi),
    );
    let cta = compute_viewer_curtain_cta(body, dpi);
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let cta_state = btn_state_for(false, data.ui.hover == ViewerHover::CurtainCta);

    // Phase A: shapes & icons.
    let cta_fg = {
        let mut canvas = dib.canvas();
        canvas.fill_rect(body, p.window_bg);
        let cx = f32::midpoint(
            f32::from(i16::try_from(body.left).unwrap_or(0)),
            f32::from(i16::try_from(body.right).unwrap_or(0)),
        );
        let circle_r = f32::from(i16::try_from(scale_px(30, dpi)).unwrap_or(30));
        let circle_y_i = cy_i - scale_px(56, dpi);
        canvas.fill_circle(
            cx,
            f32::from(i16::try_from(circle_y_i).unwrap_or(0)),
            circle_r,
            p.accent_bg,
        );
        let ic_sz = scale_px(28, dpi);
        let ic_rc = rect_xywh(
            body.left + (rect_w(body) - ic_sz) / 2,
            circle_y_i - ic_sz / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(&mut canvas, FluentIcon::ShieldCheck, ic_rc, p.accent_text);
        let fg = paint_fluent_button_bg(
            &mut canvas,
            cta,
            r7,
            FluentBtnVariant::Primary,
            cta_state,
            false,
            p,
        );
        if !data.flag(ViewerPaintFlags::FULLSCREEN) {
            paint_viewer_close_button_shapes(&mut canvas, data, r7);
        }
        fg
    };

    // Phase B: ClearType text.
    let hdc = dib.hdc();
    let lang = data.theme.lang;
    // SAFETY: Caller guarantees `dib` and theme fonts are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            title_rc,
            viewer_ui::curtain_title(lang),
            data.theme.font_title,
            p.text_primary,
            FluentAlign::Center,
        );
        draw_zeroizing_text_single(
            hdc,
            sub_rc,
            viewer_ui::curtain_subtitle(lang),
            data.theme.font_small,
            p.text_muted,
            FluentAlign::Center,
        );
        draw_zeroizing_text_single(
            hdc,
            cta,
            viewer_ui::curtain_cta(lang),
            data.theme.font_section,
            cta_fg,
            FluentAlign::Center,
        );
        if !data.flag(ViewerPaintFlags::FULLSCREEN) {
            paint_viewer_close_button_text(hdc, data);
        }
    }
}

/// Paints the elevated `● 🛡 Защита ▾` Viewer Privacy Popover over the active canvas using strict
/// two-phase rendering (`dib.canvas()` automatically flushes pending GDI content; `BLK10-EXT-01`).
///
/// # Safety
/// `dib` must own a live 32-bpp DIB and memory DC, and `data.theme` font handles must be live.
pub unsafe fn paint_fluent_viewer_popover(dib: &mut ScrubbedDib, data: &ViewerPaintData<'_>) {
    if !data.ui.privacy_open || data.flag(ViewerPaintFlags::FULLSCREEN) {
        return;
    }
    let dpi = data.theme.dpi;
    let pop = compute_viewer_privacy_popover(data.rects, dpi);

    // Phase A: elevated card shadow, pills, switches, chips, icons (auto-flushes prior GDI).
    {
        let mut canvas = dib.canvas();
        paint_viewer_popover_shapes(&mut canvas, &pop, data);
    }

    // Phase B: ClearType text.
    let hdc = dib.hdc();
    // SAFETY: Caller guarantees `dib` and theme fonts are live.
    unsafe {
        paint_viewer_popover_text(hdc, &pop, data);
    }
}

fn paint_viewer_popover_shapes(
    canvas: &mut DibCanvas<'_>,
    pop: &ViewerPrivacyPopoverRects,
    data: &ViewerPaintData<'_>,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let card_r = f32::from(i16::try_from(scale_px(10, dpi)).unwrap_or(10));
    let row_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    paint_elevated_card_shell(
        canvas,
        pop.card,
        card_r,
        f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6)),
        p,
    );

    let wda_fill = if data.flag(ViewerPaintFlags::CAPTURE_PROTECTED) {
        p.success_bg
    } else {
        p.danger_bg
    };
    paint_fluent_pill(canvas, pop.wda_pill, wda_fill, None);

    let ic_sz = scale_px(15, dpi);
    let sw_w = scale_px(36, dpi);
    let sw_h = scale_px(20, dpi);
    let switch_rows = [
        (
            pop.row_curtain,
            0usize,
            FluentIcon::EyeCurtain,
            data.flag(ViewerPaintFlags::CURTAIN_ENABLED),
            true,
        ),
        (
            pop.row_topmost,
            1usize,
            FluentIcon::ShieldCheck,
            data.flag(ViewerPaintFlags::TOPMOST),
            true,
        ),
        (
            pop.row_wrap,
            2usize,
            FluentIcon::TextFile,
            data.flag(ViewerPaintFlags::WORD_WRAP),
            data.flag(ViewerPaintFlags::CAN_WRAP),
        ),
    ];
    for (rc, hidx, ic, on, enabled) in switch_rows {
        if enabled && data.ui.hover == ViewerHover::PopoverRow(hidx) {
            canvas.fill_rounded_rect(rc, row_r, p.hover_bg);
        }
        let ic_col = if enabled {
            p.accent_text
        } else {
            p.disabled_text
        };
        let ic_rc = rect_xywh(
            rc.left + scale_px(8, dpi),
            rc.top + (rect_h(rc) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(canvas, ic, ic_rc, ic_col);
        let sw_rc = rect_xywh(
            rc.right - scale_px(8, dpi) - sw_w,
            rc.top + (rect_h(rc) - sw_h) / 2,
            sw_w,
            sw_h,
        );
        canvas.draw_toggle_switch(sw_rc, on && enabled, false, p);
    }

    let clk_rc = rect_xywh(
        pop.row_timeout.left + scale_px(8, dpi),
        pop.row_timeout.top + scale_px(4, dpi),
        ic_sz,
        ic_sz,
    );
    draw_icon(canvas, FluentIcon::ClockLock, clk_rc, p.accent_text);

    for (idx, chip_rc) in pop.timeout_chips.iter().enumerate() {
        let Some(&preset) = AUTOCLOSE_PRESETS.get(idx) else {
            break;
        };
        let active = preset == data.auto_close;
        let hovered = data.ui.hover == ViewerHover::TimeoutChip(idx);
        let bg = if active {
            if hovered {
                p.accent_hover
            } else {
                p.accent
            }
        } else if hovered {
            p.hover_bg
        } else {
            p.subtle_bg
        };
        paint_fluent_pill(canvas, *chip_rc, bg, None);
    }

    canvas.draw_hline(
        pop.card.left + scale_px(10, dpi),
        pop.card.right - scale_px(10, dpi),
        pop.div_y,
        p.divider,
    );

    paint_viewer_popover_action_shapes(canvas, pop, data);
}

fn paint_viewer_popover_action_shapes(
    canvas: &mut DibCanvas<'_>,
    pop: &ViewerPrivacyPopoverRects,
    data: &ViewerPaintData<'_>,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let ic_sz = scale_px(15, dpi);
    let row_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let actions = [
        (pop.row_passgen, 3usize, FluentIcon::KeyGen, true),
        (pop.row_clear_clip, 4usize, FluentIcon::TrashDelete, false),
    ];
    for (rc, hidx, ic, has_kbd) in actions {
        if data.ui.hover == ViewerHover::PopoverRow(hidx) {
            canvas.fill_rounded_rect(rc, row_r, p.hover_bg);
        }
        let ic_rc = rect_xywh(
            rc.left + scale_px(8, dpi),
            rc.top + (rect_h(rc) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(canvas, ic, ic_rc, p.accent_text);
        if has_kbd {
            let kw = scale_px(48, dpi);
            let krc = rect_xywh(
                rc.right - scale_px(6, dpi) - kw,
                rc.top + scale_px(7, dpi),
                kw,
                rect_h(rc) - scale_px(14, dpi),
            );
            canvas.fill_rounded_rect(
                krc,
                f32::from(i16::try_from(scale_px(5, dpi)).unwrap_or(5)),
                p.subtle_bg,
            );
        }
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_viewer_popover_text(
    hdc: HDC,
    pop: &ViewerPrivacyPopoverRects,
    data: &ViewerPaintData<'_>,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let lang = data.theme.lang;
    let (wda_ink, wda_lbl) = if data.flag(ViewerPaintFlags::CAPTURE_PROTECTED) {
        (p.success_text, viewer_ui::popover_wda_active(lang))
    } else {
        (p.danger_text, viewer_ui::popover_wda_unavailable(lang))
    };
    let hdr_txt = rect_xywh(
        pop.header.left + scale_px(4, dpi),
        pop.header.top,
        (pop.wda_pill.left - pop.header.left - scale_px(8, dpi)).max(40),
        rect_h(pop.header),
    );
    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            hdr_txt,
            viewer_ui::popover_header(lang),
            data.theme.font_section,
            p.text_primary,
            FluentAlign::Left,
        );
        draw_zeroizing_text_single(
            hdc,
            pop.wda_pill,
            wda_lbl,
            data.theme.font_badge,
            wda_ink,
            FluentAlign::Center,
        );
    }

    let ic_sz = scale_px(15, dpi);
    let sw_w = scale_px(36, dpi);
    let rows = [
        (pop.row_curtain, viewer_ui::popover_row_curtain(lang), true),
        (pop.row_topmost, viewer_ui::popover_row_topmost(lang), true),
        (
            pop.row_wrap,
            viewer_ui::popover_row_wrap(lang),
            data.flag(ViewerPaintFlags::CAN_WRAP),
        ),
    ];
    for (rc, lbl, enabled) in rows {
        let ink = if enabled {
            p.text_primary
        } else {
            p.disabled_text
        };
        let ic_right = rc.left + scale_px(8, dpi) + ic_sz;
        let sw_left = rc.right - scale_px(8, dpi) - sw_w;
        let trc = rect_xywh(
            ic_right + scale_px(8, dpi),
            rc.top,
            (sw_left - ic_right - scale_px(14, dpi)).max(32),
            rect_h(rc),
        );
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                trc,
                lbl,
                data.theme.font_small,
                ink,
                FluentAlign::Left,
            );
        }
    }

    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        paint_viewer_popover_timeout_text(hdc, pop, data);
        paint_viewer_popover_action_text(hdc, pop, data);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_viewer_popover_timeout_text(
    hdc: HDC,
    pop: &ViewerPrivacyPopoverRects,
    data: &ViewerPaintData<'_>,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let ic_sz = scale_px(15, dpi);
    let clk_right = pop.row_timeout.left + scale_px(8, dpi) + ic_sz;
    let lbl_rc = rect_xywh(
        clk_right + scale_px(8, dpi),
        pop.row_timeout.top + scale_px(1, dpi),
        (pop.row_timeout.right - clk_right - scale_px(12, dpi)).max(40),
        scale_px(22, dpi),
    );
    let lang = data.theme.lang;
    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            lbl_rc,
            viewer_ui::popover_row_autoclose(lang),
            data.theme.font_small,
            p.text_primary,
            FluentAlign::Left,
        );
    }

    let chip_labels = viewer_ui::popover_timeout_chips(lang);
    for (idx, chip_rc) in pop.timeout_chips.iter().enumerate() {
        let Some(&preset) = AUTOCLOSE_PRESETS.get(idx) else {
            break;
        };
        let fg = if preset == data.auto_close {
            p.text_on_accent
        } else {
            p.text_primary
        };
        // SAFETY: Caller guarantees `hdc` and `font_badge` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                *chip_rc,
                chip_labels.get(idx).copied().unwrap_or(""),
                data.theme.font_badge,
                fg,
                FluentAlign::Center,
            );
        }
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_viewer_popover_action_text(
    hdc: HDC,
    pop: &ViewerPrivacyPopoverRects,
    data: &ViewerPaintData<'_>,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let ic_sz = scale_px(15, dpi);
    let lang = data.theme.lang;
    let actions = [
        (
            pop.row_passgen,
            viewer_ui::popover_row_passgen(lang),
            crate::i18n_gui::kbd_ctrl_g(lang),
        ),
        (
            pop.row_clear_clip,
            viewer_ui::popover_row_clear_clip(lang),
            "",
        ),
    ];
    for (rc, lbl, kbd) in actions {
        let ic_right = rc.left + scale_px(8, dpi) + ic_sz;
        let right_lim = if kbd.is_empty() {
            rc.right - scale_px(8, dpi)
        } else {
            let kw = scale_px(48, dpi);
            let krc = rect_xywh(
                rc.right - scale_px(6, dpi) - kw,
                rc.top + scale_px(7, dpi),
                kw,
                rect_h(rc) - scale_px(14, dpi),
            );
            // SAFETY: Caller guarantees `hdc` and `font_badge` are live.
            unsafe {
                draw_zeroizing_text_single(
                    hdc,
                    krc,
                    kbd,
                    data.theme.font_badge,
                    p.text_muted,
                    FluentAlign::Center,
                );
            }
            krc.left - scale_px(6, dpi)
        };
        let trc = rect_xywh(
            ic_right + scale_px(8, dpi),
            rc.top,
            (right_lim - ic_right - scale_px(8, dpi)).max(24),
            rect_h(rc),
        );
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                trc,
                lbl,
                data.theme.font_small,
                p.text_primary,
                FluentAlign::Left,
            );
        }
    }
}

const fn btn_state_for(disabled: bool, hovered: bool) -> FluentBtnState {
    if disabled {
        FluentBtnState::Disabled
    } else if hovered {
        FluentBtnState::Hover
    } else {
        FluentBtnState::Rest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewer_fluent_layout_non_overlapping_across_dpis_even_in_worst_case() {
        let ctx = [
            ViewerCtxBtn::shown("▶ Воспр.", true, true),
            ViewerCtxBtn::shown("Без звука", true, false),
            ViewerCtxBtn::shown("Скор.: 1.0x", true, false),
            ViewerCtxBtn::shown("Полный экран", true, false),
        ];
        for dpi in [96u32, 120, 144, 168, 192] {
            for (lw, lh) in [
                (FLUENT_VIEWER_MIN_W, FLUENT_VIEWER_MIN_H),
                (800, 600),
                (880, 560),
                (FLUENT_VIEWER_DEF_W, FLUENT_VIEWER_DEF_H),
            ] {
                let cw = scale_px(lw, dpi);
                let ch = scale_px(lh, dpi);
                let input = ViewerLayoutInput::new(
                    ViewerLayoutInput::HAS_BACK_ARCHIVE
                        | ViewerLayoutInput::CAN_EDIT
                        | ViewerLayoutInput::IS_EDIT_MODE
                        | ViewerLayoutInput::CAN_COPY
                        | ViewerLayoutInput::CAN_FIND
                        | ViewerLayoutInput::HAS_CLIPBOARD
                        | ViewerLayoutInput::CONTEXT_BAR_VISIBLE
                        | ViewerLayoutInput::BANNER_VISIBLE
                        | ViewerLayoutInput::SEARCH_OPEN,
                );
                let r = compute_fluent_viewer_rects(cw, ch, dpi, input, &ctx);
                assert!(r.btn_back_archive.right < r.stepper_pill.left);
                assert!(r.stepper_pill.right < r.title_area.left);
                assert!(r.btn_edit.right < r.btn_save.left);
                assert!(r.btn_save.right < r.btn_copy.left);
                assert!(r.btn_copy.right < r.btn_clear_clip.left);
                assert!(r.btn_clear_clip.right < r.btn_find.left);
                assert!(r.btn_privacy.right < r.btn_close.left);
                assert!(r.btn_close.right <= cw);
                if lw < 860 {
                    assert!(
                        r.title_area.bottom < r.btn_edit.top
                            && r.title_area.right <= r.btn_privacy.left
                            && r.btn_find.right <= cw,
                        "compact 2-row header collided at {lw}x{lh}@{dpi}"
                    );
                } else {
                    assert!(
                        r.title_area.right <= r.btn_edit.left,
                        "title collided with edit btn at {lw}x{lh}@{dpi}"
                    );
                    assert!(r.btn_find.right < r.btn_privacy.left);
                }

                let pop = compute_viewer_privacy_popover(&r, dpi);
                assert!(
                    pop.card.left >= 0
                        && pop.card.top >= 0
                        && pop.card.right <= cw
                        && pop.card.bottom <= ch,
                    "viewer privacy popover escaped client at {lw}x{lh}@{dpi}"
                );
            }
        }
    }
}
