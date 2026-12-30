use pccryptor_core::{
    file_type_filter_label, shred_storage_notice_short, ContentKind, FileTypeFilter, SortColumn,
};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::HDC;
use zeroize::Zeroizing;

use crate::explorer_state::{
    format_unix_timestamp_ru, BreadcrumbTarget, ExplorerAutoLockPreset, ExplorerBadge,
    ExplorerLocationSummary, ExplorerRow, ExplorerRowSource, TreeNode,
};
use crate::explorer_window::{explorer_cmd, BreadcrumbLayoutItem};
use crate::fluent_dib::{DibCanvas, ScrubbedDib};
use crate::fluent_icons::{draw_icon, draw_icon_tile, FluentIcon};
use crate::fluent_widgets::{
    draw_zeroizing_text_single, draw_zeroizing_text_wrapped, inset_rect,
    measure_zeroizing_text_width, paint_elevated_card_shell, paint_fluent_button_bg,
    paint_fluent_pill, pt_in_rect, resolve_btn_colors, FluentAlign, FluentBtnState,
    FluentBtnVariant,
};
use crate::i18n_gui::errors_ui::{format_bytes, format_objects_count};
use crate::i18n_gui::explorer_ui;
use crate::layout::{rect_h, rect_w, rect_xywh};
use crate::state::BannerTone;
use crate::theme::{scale_px, Palette, ThemeResources};

/// Logical minimum width of `SecureExplorerWindow` (96 DPI, `DEC-009` `SPLIT-SCREEN-ALL-SCREENS`
/// supporting Windows `50/50` Snap & `25%` compact `640×540` across `96..=192` DPI).
pub const FLUENT_EXPLORER_MIN_W: i32 = 640;
/// Logical minimum height of `SecureExplorerWindow` (96 DPI, `DEC-009`).
pub const FLUENT_EXPLORER_MIN_H: i32 = 540;
/// Logical default width of `SecureExplorerWindow` (96 DPI, §8.1).
pub const FLUENT_EXPLORER_DEF_W: i32 = 1140;
/// Logical default height of `SecureExplorerWindow` (96 DPI, §8.1).
pub const FLUENT_EXPLORER_DEF_H: i32 = 740;

/// Logical file row height (`38 px`, §4.2 & §8.1).
pub const EXPLORER_LIST_ROW_H: i32 = 38;
/// Logical tree row height (`34 px`, §4.2 & §8.1).
pub const EXPLORER_TREE_ROW_H: i32 = 34;
/// Logical tree section header height (`28 px`, §8.1).
pub const EXPLORER_TREE_HEADER_H: i32 = 28;

const ALL_FILTERS: [FileTypeFilter; 6] = [
    FileTypeFilter::All,
    FileTypeFilter::Text,
    FileTypeFilter::Photos,
    FileTypeFilter::Documents,
    FileTypeFilter::Media,
    FileTypeFilter::Archives,
];

const AUTOLOCK_PRESETS: [ExplorerAutoLockPreset; 4] = [
    ExplorerAutoLockPreset::Off,
    ExplorerAutoLockPreset::Min2,
    ExplorerAutoLockPreset::Min5,
    ExplorerAutoLockPreset::Min15,
];

/// Open in-window DIB popover in `SecureExplorerWindow` (strictly inside `WDA` parent `HWND`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExplorerPopover {
    #[default]
    None,
    Create,
    Security,
    More,
}

/// Active right-click DIB context menu (`WM_RBUTTONUP`, `0` native `TrackPopupMenu`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplorerContextMenu {
    pub anchor_x: i32,
    pub anchor_y: i32,
    pub row_idx: usize,
}

/// Hovered element inside `SecureExplorerWindow` for immediate `<= 16 ms` Fluent hover repaint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExplorerHover {
    #[default]
    None,
    NavBack,
    NavUp,
    NavTree,
    Breadcrumb(usize),
    SearchBox,
    SearchClear,
    CmdCreate,
    CmdAddFiles,
    CmdExtract,
    CmdRename,
    CmdDelete,
    CmdSecurity,
    CmdMore,
    CmdClose,
    FilterChip(usize),
    FilterRecursive,
    BannerDismiss,
    ShredOff,
    ColHeader(usize),
    TreeRow(usize),
    FileRow(usize),
    EmptyReset,
    OverlayCta,
    PopoverItem(usize),
    AutoLockChip(usize),
    ContextItem(usize),
}

/// Transient Fluent UI interaction state owned by `ExplorerState`.
#[derive(Default)]
pub struct ExplorerFluentUi {
    pub popover: ExplorerPopover,
    pub context_menu: Option<ExplorerContextMenu>,
    pub hover: ExplorerHover,
    pub dismissed_info_banner: Zeroizing<String>,
}

impl ExplorerFluentUi {
    pub const fn close_popups(&mut self) {
        self.popover = ExplorerPopover::None;
        self.context_menu = None;
    }

    #[must_use]
    pub const fn has_popup(&self) -> bool {
        !matches!(self.popover, ExplorerPopover::None) || self.context_menu.is_some()
    }
}

/// Computed Variant A 2-tier Fluent layout rectangles for `SecureExplorerWindow` (§8.1).
#[derive(Clone, Copy)]
pub struct FluentExplorerRects {
    pub client: RECT,
    // Row 1: Navigation & Inline Search (48 px)
    pub nav_bar: RECT,
    pub btn_back: RECT,
    pub btn_up: RECT,
    pub btn_tree: RECT,
    pub breadcrumb_track: RECT,
    pub search_box: RECT,
    pub search_clear: RECT,
    // Row 2: Calm Command Bar (42 px)
    pub cmd_bar: RECT,
    pub btn_create: RECT,
    pub btn_add_files: RECT,
    pub btn_extract: RECT,
    pub cmd_div_left_x: i32,
    pub btn_rename: RECT,
    pub btn_delete: RECT,
    pub btn_security: RECT,
    pub btn_more: RECT,
    pub cmd_div_right_x: i32,
    pub btn_close: RECT,
    // Row 3: Collapsible Filter Sub-Strip (38 px when open, 0 px when closed)
    pub filter_bar: RECT,
    pub filter_chips: [RECT; 6],
    pub chk_recursive: RECT,
    // Row 4: Conditional Banner Bar (34 px only when active)
    pub banner_bar: RECT,
    pub btn_banner_dismiss: RECT,
    // Row 5: Conditional Shredder Honest Notice Bar (32 px only when ON)
    pub shred_bar: RECT,
    pub btn_shred_off: RECT,
    // Main Split Body
    pub body: RECT,
    pub tree_pane: RECT,
    pub tree_header: RECT,
    pub tree_body: RECT,
    pub list_header: RECT,
    pub list_body: RECT,
    pub col_rects: [RECT; 4],
    // Status Bar (32 px)
    pub status_bar: RECT,
}

impl Default for FluentExplorerRects {
    fn default() -> Self {
        let z = empty_rect();
        Self {
            client: z,
            nav_bar: z,
            btn_back: z,
            btn_up: z,
            btn_tree: z,
            breadcrumb_track: z,
            search_box: z,
            search_clear: z,
            cmd_bar: z,
            btn_create: z,
            btn_add_files: z,
            btn_extract: z,
            cmd_div_left_x: 0,
            btn_rename: z,
            btn_delete: z,
            btn_security: z,
            btn_more: z,
            cmd_div_right_x: 0,
            btn_close: z,
            filter_bar: z,
            filter_chips: [z; 6],
            chk_recursive: z,
            banner_bar: z,
            btn_banner_dismiss: z,
            shred_bar: z,
            btn_shred_off: z,
            body: z,
            tree_pane: z,
            tree_header: z,
            tree_body: z,
            list_header: z,
            list_body: z,
            col_rects: [z; 4],
            status_bar: z,
        }
    }
}

/// Packed bitflags affecting Variant A Explorer layout geometry (avoids excessive bools).
#[derive(Clone, Copy, Default)]
pub struct ExplorerLayoutInput(u8);

impl ExplorerLayoutInput {
    pub const TREE_VISIBLE: u8 = 1 << 0;
    pub const FILTER_STRIP_OPEN: u8 = 1 << 1;
    pub const BANNER_VISIBLE: u8 = 1 << 2;
    pub const BANNER_DISMISSIBLE: u8 = 1 << 3;
    pub const SHRED_ORIGINALS: u8 = 1 << 4;
    pub const BANNER_TWO_LINE: u8 = 1 << 5;
    pub const BANNER_THREE_LINE: u8 = 1 << 6;

    #[must_use]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn get(self, mask: u8) -> bool {
        (self.0 & mask) != 0
    }
}

const fn empty_rect() -> RECT {
    RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    }
}

/// Computes the exact Variant A 2-tier Fluent layout for `SecureExplorerWindow` (§8.1).
#[must_use]
pub fn compute_fluent_explorer_rects(
    cw: i32,
    ch: i32,
    dpi: u32,
    input: ExplorerLayoutInput,
) -> FluentExplorerRects {
    let mut rects = FluentExplorerRects {
        client: rect_xywh(0, 0, cw.max(1), ch.max(1)),
        ..FluentExplorerRects::default()
    };
    fill_explorer_top_bars(&mut rects, cw, dpi);
    fill_explorer_body_and_status(&mut rects, cw, ch, dpi, input);
    rects
}

fn fill_explorer_top_bars(rects: &mut FluentExplorerRects, cw: i32, dpi: u32) {
    let pad = scale_px(14, dpi);
    let gap = scale_px(6, dpi);

    // Row 1: Navigation & Search Bar (48 px)
    let nav_h = scale_px(48, dpi);
    rects.nav_bar = rect_xywh(0, 0, cw, nav_h);
    let nav_btn_sz = scale_px(32, dpi);
    let nav_y = (nav_h - nav_btn_sz) / 2;
    rects.btn_back = rect_xywh(pad, nav_y, nav_btn_sz, nav_btn_sz);
    rects.btn_up = rect_xywh(rects.btn_back.right + gap, nav_y, nav_btn_sz, nav_btn_sz);
    rects.btn_tree = rect_xywh(rects.btn_up.right + gap, nav_y, nav_btn_sz, nav_btn_sz);

    let search_w = scale_px(236, dpi).min((cw / 3).max(scale_px(156, dpi)));
    rects.search_box = rect_xywh(cw - pad - search_w, nav_y, search_w, nav_btn_sz);
    let clear_sz = scale_px(22, dpi);
    rects.search_clear = rect_xywh(
        rects.search_box.right - scale_px(6, dpi) - clear_sz,
        rects.search_box.top + (nav_btn_sz - clear_sz) / 2,
        clear_sz,
        clear_sz,
    );

    let track_l = rects.btn_tree.right + scale_px(10, dpi);
    let track_r = (rects.search_box.left - scale_px(10, dpi)).max(track_l + scale_px(80, dpi));
    rects.breadcrumb_track = rect_xywh(track_l, nav_y, track_r - track_l, nav_btn_sz);

    // Row 2: Calm Command Bar — single 42 px row at >= 950 px, adaptive 2-row 76 px bar for
    // compact / Windows 50/50 Snap (`640..949` logical px) so 0 buttons clip or overlap (`DEC-009`, `DEC-026`).
    let compact_cmd = cw < scale_px(950, dpi);
    let cmd_h = if compact_cmd {
        scale_px(76, dpi)
    } else {
        scale_px(42, dpi)
    };
    rects.cmd_bar = rect_xywh(0, rects.nav_bar.bottom, cw, cmd_h);
    let cmd_btn_h = scale_px(30, dpi);
    let cmd_gap = scale_px(4, dpi);
    let row1_y = if compact_cmd {
        rects.cmd_bar.top + scale_px(6, dpi)
    } else {
        rects.cmd_bar.top + (cmd_h - cmd_btn_h) / 2
    };
    let row2_y = if compact_cmd {
        row1_y + cmd_btn_h + scale_px(4, dpi)
    } else {
        row1_y
    };

    rects.btn_create = rect_xywh(pad, row1_y, scale_px(112, dpi), cmd_btn_h);
    rects.btn_add_files = rect_xywh(
        rects.btn_create.right + cmd_gap,
        row1_y,
        scale_px(156, dpi),
        cmd_btn_h,
    );
    rects.btn_extract = rect_xywh(
        rects.btn_add_files.right + cmd_gap,
        row1_y,
        scale_px(96, dpi),
        cmd_btn_h,
    );
    rects.cmd_div_left_x = rects.btn_extract.right + scale_px(4, dpi);
    rects.btn_rename = rect_xywh(
        rects.cmd_div_left_x + scale_px(4, dpi),
        row1_y,
        scale_px(136, dpi),
        cmd_btn_h,
    );
    rects.btn_delete = rect_xywh(
        rects.btn_rename.right + cmd_gap,
        row1_y,
        scale_px(96, dpi),
        cmd_btn_h,
    );

    let close_w = scale_px(90, dpi);
    rects.btn_close = rect_xywh(cw - pad - close_w, row2_y, close_w, cmd_btn_h);
    rects.cmd_div_right_x = rects.btn_close.left - scale_px(4, dpi);
    let more_w = scale_px(70, dpi);
    rects.btn_more = rect_xywh(
        rects.cmd_div_right_x - scale_px(4, dpi) - more_w,
        row2_y,
        more_w,
        cmd_btn_h,
    );
    let sec_w = scale_px(118, dpi);
    rects.btn_security = rect_xywh(
        rects.btn_more.left - cmd_gap - sec_w,
        row2_y,
        sec_w,
        cmd_btn_h,
    );
}

fn fill_explorer_sub_strips(
    rects: &mut FluentExplorerRects,
    cw: i32,
    dpi: u32,
    input: ExplorerLayoutInput,
) {
    let pad = scale_px(14, dpi);
    let gap = scale_px(6, dpi);

    // Row 3: Collapsible Filter Sub-Strip (38 px single row, or 68 px 2-row at compact width).
    let filter_open = input.get(ExplorerLayoutInput::FILTER_STRIP_OPEN);
    let compact_filter = cw < scale_px(680, dpi);
    let filter_h = if !filter_open {
        0
    } else if compact_filter {
        scale_px(68, dpi)
    } else {
        scale_px(38, dpi)
    };
    rects.filter_bar = rect_xywh(0, rects.cmd_bar.bottom, cw, filter_h);
    rects.chk_recursive = if filter_open {
        let chip_h = scale_px(26, dpi);
        let chip_y = if compact_filter {
            rects.filter_bar.top + scale_px(6, dpi)
        } else {
            rects.filter_bar.top + (filter_h - chip_h) / 2
        };
        let chip_widths = [50, 64, 60, 88, 84, 98];
        let mut cx = pad;
        for (idx, &w_log) in chip_widths.iter().enumerate() {
            let chip_w = scale_px(w_log, dpi);
            if let Some(slot) = rects.filter_chips.get_mut(idx) {
                *slot = rect_xywh(cx, chip_y, chip_w, chip_h);
            }
            cx += chip_w + gap;
        }
        let rec_w = scale_px(164, dpi);
        if compact_filter {
            rect_xywh(pad, chip_y + chip_h + scale_px(4, dpi), rec_w, chip_h)
        } else {
            rect_xywh(cw - pad - rec_w, chip_y, rec_w, chip_h)
        }
    } else {
        empty_rect()
    };

    // Row 4: Conditional Info / Security / Audit Banner (34 px single-line, 54 px 2-line, 74 px 3-line, `CRT7-L06`)
    let banner_vis = input.get(ExplorerLayoutInput::BANNER_VISIBLE);
    let banner_h = if !banner_vis {
        0
    } else if input.get(ExplorerLayoutInput::BANNER_THREE_LINE) {
        scale_px(74, dpi)
    } else if input.get(ExplorerLayoutInput::BANNER_TWO_LINE) {
        scale_px(54, dpi)
    } else {
        scale_px(34, dpi)
    };
    rects.banner_bar = rect_xywh(0, rects.filter_bar.bottom, cw, banner_h);
    rects.btn_banner_dismiss = if banner_vis && input.get(ExplorerLayoutInput::BANNER_DISMISSIBLE) {
        let dw = scale_px(68, dpi);
        let dh = scale_px(24, dpi);
        rect_xywh(
            cw - pad - dw,
            rects.banner_bar.top + (banner_h - dh) / 2,
            dw,
            dh,
        )
    } else {
        empty_rect()
    };

    // Row 5: Conditional Shredder Honest Notice Bar (32 px wide; 46 px wrapped 2-line when narrow, `DEC-009`).
    let shred_on = input.get(ExplorerLayoutInput::SHRED_ORIGINALS);
    let shred_h = if shred_on {
        if cw < scale_px(920, dpi) {
            scale_px(46, dpi)
        } else {
            scale_px(32, dpi)
        }
    } else {
        0
    };
    rects.shred_bar = rect_xywh(0, rects.banner_bar.bottom, cw, shred_h);
    rects.btn_shred_off = if shred_on {
        let off_w = scale_px(56, dpi);
        let off_h = scale_px(22, dpi);
        rect_xywh(
            cw - pad - off_w,
            rects.shred_bar.top + (shred_h - off_h) / 2,
            off_w,
            off_h,
        )
    } else {
        empty_rect()
    };
}

fn fill_explorer_body_and_status(
    rects: &mut FluentExplorerRects,
    cw: i32,
    ch: i32,
    dpi: u32,
    input: ExplorerLayoutInput,
) {
    fill_explorer_sub_strips(rects, cw, dpi, input);

    // Status bar & Split Body
    let status_h = scale_px(32, dpi);
    let status_top = (ch - status_h).max(rects.shred_bar.bottom + scale_px(100, dpi));
    let body_top = rects.shred_bar.bottom;
    let body_h = (status_top - body_top).max(1);
    rects.body = rect_xywh(0, body_top, cw, body_h);

    // Auto-collapse tree sidebar below 760 logical px so file columns never squish (`DEC-009`).
    let tree_vis = input.get(ExplorerLayoutInput::TREE_VISIBLE) && cw >= scale_px(760, dpi);
    let tree_w = if tree_vis {
        scale_px(232, dpi).min(cw / 3)
    } else {
        0
    };
    rects.tree_pane = rect_xywh(0, body_top, tree_w, body_h);
    let tree_hdr_h = if tree_vis {
        scale_px(EXPLORER_TREE_HEADER_H, dpi)
    } else {
        0
    };
    rects.tree_header = rect_xywh(0, body_top, tree_w, tree_hdr_h);
    rects.tree_body = rect_xywh(
        0,
        rects.tree_header.bottom,
        tree_w,
        (body_h - tree_hdr_h).max(1),
    );

    let list_x = rects.tree_pane.right;
    let list_w = (cw - list_x).max(120);
    let hdr_h = scale_px(34, dpi);
    rects.list_header = rect_xywh(list_x, body_top, list_w, hdr_h);
    rects.list_body = rect_xywh(
        list_x,
        rects.list_header.bottom,
        list_w,
        (body_h - hdr_h).max(1),
    );

    let show_date = list_w >= scale_px(580, dpi);
    let show_sz = list_w >= scale_px(460, dpi);
    let col_fmt_w = scale_px(122, dpi);
    let col_sz_w = if show_sz { scale_px(96, dpi) } else { 0 };
    let col_date_w = if show_date { scale_px(136, dpi) } else { 0 };
    let col_name_w = (list_w - col_fmt_w - col_sz_w - col_date_w).max(scale_px(160, dpi));
    let fmt_x = list_x + col_name_w;
    let sz_x = fmt_x + col_fmt_w;
    let date_x = sz_x + col_sz_w;
    rects.col_rects = [
        rect_xywh(list_x, body_top, col_name_w, hdr_h),
        rect_xywh(fmt_x, body_top, col_fmt_w, hdr_h),
        if show_sz {
            rect_xywh(sz_x, body_top, col_sz_w, hdr_h)
        } else {
            empty_rect()
        },
        if show_date {
            rect_xywh(date_x, body_top, (list_x + list_w - date_x).max(40), hdr_h)
        } else {
            empty_rect()
        },
    ];
    rects.status_bar = rect_xywh(0, status_top, cw, (ch - status_top).max(status_h));
}

/// Geometry of the `+ Create` popover (`w = 244 px`, 3 rows).
#[derive(Clone, Copy)]
pub struct CreatePopoverRects {
    pub card: RECT,
    pub rows: [RECT; 3],
}

#[must_use]
pub fn compute_create_popover(rects: &FluentExplorerRects, dpi: u32) -> CreatePopoverRects {
    let w = scale_px(244, dpi);
    let pad = scale_px(6, dpi);
    let row_h = scale_px(36, dpi);
    let gap = scale_px(2, dpi);
    let h = pad * 2 + row_h * 3 + gap * 2;
    let margin = scale_px(8, dpi);
    let x = rects
        .btn_create
        .left
        .clamp(margin, (rects.client.right - w - margin).max(margin));
    let y = (rects.btn_create.bottom + scale_px(4, dpi))
        .clamp(margin, (rects.client.bottom - h - margin).max(margin));
    let card = rect_xywh(x, y, w, h);
    let inner_w = w - pad * 2;
    let rows = [
        rect_xywh(x + pad, y + pad, inner_w, row_h),
        rect_xywh(x + pad, y + pad + row_h + gap, inner_w, row_h),
        rect_xywh(x + pad, y + pad + (row_h + gap) * 2, inner_w, row_h),
    ];
    CreatePopoverRects { card, rows }
}

/// Geometry of the Security popover (`w = 352 px`, right-aligned under button).
#[derive(Clone, Copy)]
pub struct SecurityPopoverRects {
    pub card: RECT,
    pub header: RECT,
    pub wda_pill: RECT,
    pub row_curtain: RECT,
    pub row_autolock: RECT,
    pub autolock_chips: [RECT; 4],
    pub row_shred: RECT,
    pub div_y: i32,
    pub row_passgen: RECT,
    pub row_curtain_now: RECT,
    pub row_lock: RECT,
}

#[must_use]
pub fn compute_security_popover(rects: &FluentExplorerRects, dpi: u32) -> SecurityPopoverRects {
    let margin = scale_px(8, dpi);
    let w = scale_px(352, dpi).min((rect_w(rects.client) - margin * 2).max(scale_px(260, dpi)));
    let pad = scale_px(10, dpi);
    let inner_w = w - pad * 2;
    let hdr_h = scale_px(30, dpi);
    let toggle_h = scale_px(44, dpi);
    let auto_h = scale_px(56, dpi);
    let act_h = scale_px(34, dpi);
    let gap = scale_px(4, dpi);
    let div_gap = scale_px(8, dpi);

    let total_h = pad
        + hdr_h
        + gap
        + toggle_h
        + gap
        + auto_h
        + gap
        + toggle_h
        + div_gap
        + act_h * 3
        + gap * 2
        + pad;
    let x =
        (rects.btn_security.right - w).clamp(margin, (rects.client.right - w - margin).max(margin));
    let y = (rects.btn_security.bottom + scale_px(4, dpi))
        .clamp(margin, (rects.client.bottom - total_h - margin).max(margin));
    let card = rect_xywh(x, y, w, total_h);

    let mut cy = y + pad;
    let header = rect_xywh(x + pad, cy, inner_w, hdr_h);
    // Widened to 126 logical px so fail-closed WDA-unavailable pill never clips (`BLK10-EXT-07`).
    let pill_w = scale_px(126, dpi);
    let pill_h = scale_px(22, dpi);
    let wda_pill = rect_xywh(
        header.right - pill_w,
        header.top + (hdr_h - pill_h) / 2,
        pill_w,
        pill_h,
    );
    cy = header.bottom + gap;

    let row_curtain = rect_xywh(x + pad, cy, inner_w, toggle_h);
    cy = row_curtain.bottom + gap;

    let row_autolock = rect_xywh(x + pad, cy, inner_w, auto_h);
    let chip_gap = scale_px(6, dpi);
    let chip_h = scale_px(24, dpi);
    let chip_w = (inner_w - scale_px(16, dpi) - chip_gap * 3) / 4;
    let chip_y = row_autolock.bottom - chip_h - scale_px(4, dpi);
    let mut autolock_chips = [empty_rect(); 4];
    for (idx, slot) in autolock_chips.iter_mut().enumerate() {
        let ix = i32::try_from(idx).unwrap_or(0);
        *slot = rect_xywh(
            row_autolock.left + scale_px(8, dpi) + ix * (chip_w + chip_gap),
            chip_y,
            chip_w,
            chip_h,
        );
    }
    cy = row_autolock.bottom + gap;

    let row_shred = rect_xywh(x + pad, cy, inner_w, toggle_h);
    let div_y = row_shred.bottom + div_gap / 2;
    cy = row_shred.bottom + div_gap;

    let row_passgen = rect_xywh(x + pad, cy, inner_w, act_h);
    cy = row_passgen.bottom + gap;
    let row_curtain_now = rect_xywh(x + pad, cy, inner_w, act_h);
    cy = row_curtain_now.bottom + gap;
    let row_lock = rect_xywh(x + pad, cy, inner_w, act_h);

    SecurityPopoverRects {
        card,
        header,
        wda_pill,
        row_curtain,
        row_autolock,
        autolock_chips,
        row_shred,
        div_y,
        row_passgen,
        row_curtain_now,
        row_lock,
    }
}

/// Geometry of the More overflow popover (`w = 276 px`).
#[derive(Clone, Copy)]
pub struct MorePopoverRects {
    pub card: RECT,
    pub rows: [RECT; 4],
    pub div_y: i32,
}

#[must_use]
pub fn compute_more_popover(rects: &FluentExplorerRects, dpi: u32) -> MorePopoverRects {
    let w = scale_px(276, dpi);
    let pad = scale_px(6, dpi);
    let row_h = scale_px(36, dpi);
    let gap = scale_px(2, dpi);
    let div_gap = scale_px(9, dpi);
    let h = pad * 2 + row_h * 4 + gap * 2 + div_gap;
    let margin = scale_px(8, dpi);
    let x = (rects.btn_more.right - w).clamp(margin, (rects.client.right - w - margin).max(margin));
    let y = (rects.btn_more.bottom + scale_px(4, dpi))
        .clamp(margin, (rects.client.bottom - h - margin).max(margin));
    let card = rect_xywh(x, y, w, h);
    let inner_w = w - pad * 2;
    let r0 = rect_xywh(x + pad, y + pad, inner_w, row_h);
    let r1 = rect_xywh(x + pad, r0.bottom + gap, inner_w, row_h);
    let r2 = rect_xywh(x + pad, r1.bottom + gap, inner_w, row_h);
    let div_y = r2.bottom + div_gap / 2;
    let r3 = rect_xywh(x + pad, r2.bottom + div_gap, inner_w, row_h);
    MorePopoverRects {
        card,
        rows: [r0, r1, r2, r3],
        div_y,
    }
}

/// Geometry of the Right-Click Context Menu (`w = 232 px`, 5 rows + divider, strictly in-window DIB).
#[derive(Clone, Copy)]
pub struct ContextMenuRects {
    pub card: RECT,
    pub rows: [RECT; 5],
    pub div_y: i32,
}

#[must_use]
pub fn compute_context_menu(
    client: RECT,
    anchor_x: i32,
    anchor_y: i32,
    dpi: u32,
) -> ContextMenuRects {
    let w = scale_px(236, dpi);
    let pad = scale_px(6, dpi);
    let row_h = scale_px(34, dpi);
    let gap = scale_px(2, dpi);
    let div_gap = scale_px(9, dpi);
    let h = pad * 2 + row_h * 5 + gap * 3 + div_gap;
    let margin = scale_px(8, dpi);
    let x = anchor_x.clamp(margin, (client.right - w - margin).max(margin));
    let y = anchor_y.clamp(margin, (client.bottom - h - margin).max(margin));
    let card = rect_xywh(x, y, w, h);
    let inner_w = w - pad * 2;
    let r0 = rect_xywh(x + pad, y + pad, inner_w, row_h);
    let r1 = rect_xywh(x + pad, r0.bottom + gap, inner_w, row_h);
    let r2 = rect_xywh(x + pad, r1.bottom + gap, inner_w, row_h);
    let r3 = rect_xywh(x + pad, r2.bottom + gap, inner_w, row_h);
    let div_y = r3.bottom + div_gap / 2;
    let r4 = rect_xywh(x + pad, r3.bottom + div_gap, inner_w, row_h);
    ContextMenuRects {
        card,
        rows: [r0, r1, r2, r3, r4],
        div_y,
    }
}

/// Computes the centered CTA button rect on Curtain / Locked / Empty screens.
#[must_use]
pub fn compute_overlay_cta_rect(body: RECT, dpi: u32, wide: bool) -> RECT {
    let cy = i32::midpoint(body.top, body.bottom);
    let w = scale_px(if wide { 310 } else { 176 }, dpi)
        .min((rect_w(body) - scale_px(32, dpi)).max(120));
    let h = scale_px(38, dpi);
    let x = body.left + (rect_w(body) - w) / 2;
    let y = cy + scale_px(44, dpi);
    rect_xywh(x, y, w, h)
}

/// Packed boolean flags for [`ExplorerPaintData`].
#[derive(Clone, Copy, Default)]
pub struct ExplorerPaintFlags(u32);

impl ExplorerPaintFlags {
    pub const SORT_DESC: u32 = 1 << 0;
    pub const SEARCH_ACTIVE: u32 = 1 << 1;
    pub const SEARCH_RECURSIVE: u32 = 1 << 2;
    pub const CAN_BACK: u32 = 1 << 3;
    pub const CAN_UP: u32 = 1 << 4;
    pub const TREE_VISIBLE: u32 = 1 << 5;
    pub const CAPTURE_PROTECTED: u32 = 1 << 6;
    pub const CURTAIN_ENABLED: u32 = 1 << 7;
    pub const CURTAIN_ACTIVE: u32 = 1 << 8;
    pub const LOCKED: u32 = 1 << 9;
    pub const BUSY: u32 = 1 << 10;
    pub const SHRED_ORIGINALS: u32 = 1 << 11;
    pub const AUDIT_RUNNING: u32 = 1 << 12;
    pub const BANNER_VISIBLE: u32 = 1 << 13;
    pub const BANNER_DISMISSIBLE: u32 = 1 << 14;
    pub const CAN_EXTRACT: u32 = 1 << 15;
    pub const CAN_RENAME: u32 = 1 << 16;
    pub const CAN_DELETE: u32 = 1 << 17;
    pub const HAS_ACTIVE_FILTER_OR_SEARCH: u32 = 1 << 18;

    #[must_use]
    pub const fn new(bits: u32) -> Self {
        Self(bits)
    }

    #[must_use]
    pub const fn get(self, mask: u32) -> bool {
        (self.0 & mask) != 0
    }
}

/// Snapshot of read-only Explorer state needed for Variant A hit-testing and DIB rendering.
pub struct ExplorerPaintData<'a> {
    pub theme: &'a ThemeResources,
    pub rects: &'a FluentExplorerRects,
    pub ui: &'a ExplorerFluentUi,
    pub breadcrumbs: &'a [BreadcrumbLayoutItem],
    pub breadcrumb_labels: &'a [(&'a str, bool)],
    pub tree_nodes: &'a [TreeNode],
    pub tree_scroll: usize,
    pub rows: &'a [ExplorerRow],
    pub list_scroll: usize,
    pub selected_row: usize,
    pub sort_col: SortColumn,
    pub search_query: &'a str,
    pub active_filter: FileTypeFilter,
    pub auto_lock: ExplorerAutoLockPreset,
    pub auto_lock_rem_secs: Option<u64>,
    pub clip_rem_secs: Option<u64>,
    pub banner_tone: BannerTone,
    pub banner_text: &'a str,
    pub location: ExplorerLocationSummary,
    pub keyring_count: usize,
    pub flags: ExplorerPaintFlags,
}

impl ExplorerPaintData<'_> {
    #[must_use]
    pub const fn flag(&self, mask: u32) -> bool {
        self.flags.get(mask)
    }
}

/// High-level semantic action produced by clicking an Explorer Fluent element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplorerUiAction {
    None,
    Redraw,
    Command(u16),
    SetAutoLock(ExplorerAutoLockPreset),
    ShowCurtainNow,
    SetFilter(FileTypeFilter),
    FocusSearch,
    ClearSearch,
    ToggleFilterStrip,
    DismissInfoBanner,
    JumpBreadcrumb(usize),
    ClickSortColumn(SortColumn),
    JumpTreeRow(usize),
    SelectFileRow { row_idx: usize, activate: bool },
    OpenRow(usize),
    ResetFilters,
    ResumeCurtain,
    PromptUnlock,
}

const fn context_menu_row_enabled(data: &ExplorerPaintData<'_>, idx: usize) -> bool {
    match idx {
        0 | 3 => true,
        1 => data.flag(ExplorerPaintFlags::CAN_EXTRACT),
        2 => data.flag(ExplorerPaintFlags::CAN_RENAME),
        4 => data.flag(ExplorerPaintFlags::CAN_DELETE),
        _ => false,
    }
}

/// Performs deterministic hover hit-testing over the top-most visible Fluent Explorer layer.
#[must_use]
pub fn hit_test_explorer_hover(data: &ExplorerPaintData<'_>, x: i32, y: i32) -> ExplorerHover {
    let dpi = data.theme.dpi;
    // While a background worker is BUSY, ONLY the Cancel/Close button is interactive (`KB-10-02`).
    if data.flag(ExplorerPaintFlags::BUSY) {
        return if pt_in_rect(data.rects.btn_close, x, y) {
            ExplorerHover::CmdClose
        } else {
            ExplorerHover::None
        };
    }
    // On Privacy Curtain or Locked session, ONLY Close and the centered CTA are visible (`KB-10-01`).
    if data.flag(ExplorerPaintFlags::CURTAIN_ACTIVE) || data.flag(ExplorerPaintFlags::LOCKED) {
        if pt_in_rect(data.rects.btn_close, x, y) {
            return ExplorerHover::CmdClose;
        }
        let cta = compute_overlay_cta_rect(data.rects.client, dpi, true);
        return if pt_in_rect(cta, x, y) {
            ExplorerHover::OverlayCta
        } else {
            ExplorerHover::None
        };
    }
    if let Some(cm) = data.ui.context_menu {
        let cmr = compute_context_menu(data.rects.client, cm.anchor_x, cm.anchor_y, dpi);
        for (idx, r) in cmr.rows.iter().enumerate() {
            if pt_in_rect(*r, x, y) {
                return if context_menu_row_enabled(data, idx) {
                    ExplorerHover::ContextItem(idx)
                } else {
                    ExplorerHover::None
                };
            }
        }
        return ExplorerHover::None;
    }

    match data.ui.popover {
        ExplorerPopover::Create => {
            let pop = compute_create_popover(data.rects, dpi);
            for (idx, r) in pop.rows.iter().enumerate() {
                if pt_in_rect(*r, x, y) {
                    return ExplorerHover::PopoverItem(idx);
                }
            }
            if pt_in_rect(pop.card, x, y) {
                return ExplorerHover::None;
            }
        }
        ExplorerPopover::Security => {
            let pop = compute_security_popover(data.rects, dpi);
            for (idx, chip) in pop.autolock_chips.iter().enumerate() {
                if pt_in_rect(*chip, x, y) {
                    return ExplorerHover::AutoLockChip(idx);
                }
            }
            let rows = [
                pop.row_curtain,
                pop.row_shred,
                pop.row_passgen,
                pop.row_curtain_now,
                pop.row_lock,
            ];
            for (idx, r) in rows.iter().enumerate() {
                if pt_in_rect(*r, x, y) {
                    return ExplorerHover::PopoverItem(idx);
                }
            }
            if pt_in_rect(pop.card, x, y) {
                return ExplorerHover::None;
            }
        }
        ExplorerPopover::More => {
            let pop = compute_more_popover(data.rects, dpi);
            for (idx, r) in pop.rows.iter().enumerate() {
                if pt_in_rect(*r, x, y) {
                    return ExplorerHover::PopoverItem(idx);
                }
            }
            if pt_in_rect(pop.card, x, y) {
                return ExplorerHover::None;
            }
        }
        ExplorerPopover::None => {}
    }

    hit_test_explorer_chrome(data, x, y)
}

fn hit_test_explorer_chrome(data: &ExplorerPaintData<'_>, x: i32, y: i32) -> ExplorerHover {
    let r = data.rects;
    if pt_in_rect(r.btn_back, x, y) {
        return ExplorerHover::NavBack;
    }
    if pt_in_rect(r.btn_up, x, y) {
        return ExplorerHover::NavUp;
    }
    if pt_in_rect(r.btn_tree, x, y) {
        return ExplorerHover::NavTree;
    }
    if !data.search_query.is_empty() && pt_in_rect(r.search_clear, x, y) {
        return ExplorerHover::SearchClear;
    }
    if pt_in_rect(r.search_box, x, y) {
        return ExplorerHover::SearchBox;
    }
    for (idx, item) in data.breadcrumbs.iter().enumerate() {
        if pt_in_rect(item.rect, x, y) {
            return ExplorerHover::Breadcrumb(idx);
        }
    }
    if pt_in_rect(r.btn_create, x, y) {
        return ExplorerHover::CmdCreate;
    }
    if pt_in_rect(r.btn_add_files, x, y) {
        return ExplorerHover::CmdAddFiles;
    }
    if pt_in_rect(r.btn_extract, x, y) {
        return ExplorerHover::CmdExtract;
    }
    if pt_in_rect(r.btn_rename, x, y) {
        return ExplorerHover::CmdRename;
    }
    if pt_in_rect(r.btn_delete, x, y) {
        return ExplorerHover::CmdDelete;
    }
    if pt_in_rect(r.btn_security, x, y) {
        return ExplorerHover::CmdSecurity;
    }
    if pt_in_rect(r.btn_more, x, y) {
        return ExplorerHover::CmdMore;
    }
    if pt_in_rect(r.btn_close, x, y) {
        return ExplorerHover::CmdClose;
    }
    hit_test_explorer_body(data, x, y)
}

fn hit_test_explorer_body(data: &ExplorerPaintData<'_>, x: i32, y: i32) -> ExplorerHover {
    let r = data.rects;
    let dpi = data.theme.dpi;
    if rect_h(r.filter_bar) > 0 {
        for (idx, chip) in r.filter_chips.iter().enumerate() {
            if pt_in_rect(*chip, x, y) {
                return ExplorerHover::FilterChip(idx);
            }
        }
        if pt_in_rect(r.chk_recursive, x, y) {
            return ExplorerHover::FilterRecursive;
        }
    }
    if data.flag(ExplorerPaintFlags::BANNER_VISIBLE)
        && data.flag(ExplorerPaintFlags::BANNER_DISMISSIBLE)
        && pt_in_rect(r.btn_banner_dismiss, x, y)
    {
        return ExplorerHover::BannerDismiss;
    }
    if data.flag(ExplorerPaintFlags::SHRED_ORIGINALS) && pt_in_rect(r.btn_shred_off, x, y) {
        return ExplorerHover::ShredOff;
    }
    if data.flag(ExplorerPaintFlags::CURTAIN_ACTIVE) || data.flag(ExplorerPaintFlags::LOCKED) {
        let cta = compute_overlay_cta_rect(r.client, dpi, true);
        if pt_in_rect(cta, x, y) {
            return ExplorerHover::OverlayCta;
        }
        return ExplorerHover::None;
    }
    for (idx, col) in r.col_rects.iter().enumerate() {
        if pt_in_rect(*col, x, y) {
            return ExplorerHover::ColHeader(idx);
        }
    }
    if data.flag(ExplorerPaintFlags::TREE_VISIBLE) && pt_in_rect(r.tree_body, x, y) {
        let row_h = scale_px(EXPLORER_TREE_ROW_H, dpi).max(1);
        let rel = usize::try_from((y - r.tree_body.top).max(0) / row_h).unwrap_or(0);
        let idx = data.tree_scroll.saturating_add(rel);
        if idx < data.tree_nodes.len() {
            return ExplorerHover::TreeRow(idx);
        }
    }
    if pt_in_rect(r.list_body, x, y) {
        if data.rows.is_empty() && data.flag(ExplorerPaintFlags::HAS_ACTIVE_FILTER_OR_SEARCH) {
            let cta = compute_overlay_cta_rect(r.list_body, dpi, false);
            if pt_in_rect(cta, x, y) {
                return ExplorerHover::EmptyReset;
            }
            return ExplorerHover::None;
        }
        let row_h = scale_px(EXPLORER_LIST_ROW_H, dpi).max(1);
        let rel = usize::try_from((y - r.list_body.top).max(0) / row_h).unwrap_or(0);
        let idx = data.list_scroll.saturating_add(rel);
        if idx < data.rows.len() {
            return ExplorerHover::FileRow(idx);
        }
    }
    ExplorerHover::None
}

/// Resolves a left-click (or double-click) against active popovers, context menu, chrome, or body.
pub fn dispatch_explorer_pointer_click(
    data: &ExplorerPaintData<'_>,
    ui: &mut ExplorerFluentUi,
    x: i32,
    y: i32,
    double_click: bool,
) -> ExplorerUiAction {
    let dpi = data.theme.dpi;

    // Close button always works even while busy, curtained, or locked (cancels worker or closes window).
    if pt_in_rect(data.rects.btn_close, x, y) {
        ui.close_popups();
        return ExplorerUiAction::Command(explorer_cmd::BTN_PANIC_CLOSE);
    }

    // Background worker BUSY: block ALL other pointer clicks to prevent model mutation races (`KB-10-02`).
    if data.flag(ExplorerPaintFlags::BUSY) {
        ui.close_popups();
        return ExplorerUiAction::None;
    }

    // Privacy Curtain strictly supersedes all popovers, context menus, and chrome (`KB-10-01`).
    // Mouse dismissal is gated strictly on the centered CTA button (`EXT-FINAL-12`).
    if data.flag(ExplorerPaintFlags::CURTAIN_ACTIVE) {
        ui.close_popups();
        let cta = compute_overlay_cta_rect(data.rects.client, dpi, true);
        return if pt_in_rect(cta, x, y) {
            ExplorerUiAction::ResumeCurtain
        } else {
            ExplorerUiAction::None
        };
    }

    // Locked session strictly supersedes all popovers, context menus, and chrome (`KB-10-01`).
    if data.flag(ExplorerPaintFlags::LOCKED) {
        ui.close_popups();
        return ExplorerUiAction::PromptUnlock;
    }

    // 1. Active Context Menu intercepts all clicks; disabled rows are pure no-ops (`KB-10-05`).
    if let Some(cm) = ui.context_menu {
        let cmr = compute_context_menu(data.rects.client, cm.anchor_x, cm.anchor_y, dpi);
        if pt_in_rect(cmr.card, x, y) {
            for (idx, row_rc) in cmr.rows.iter().enumerate() {
                if pt_in_rect(*row_rc, x, y) {
                    if !context_menu_row_enabled(data, idx) {
                        return ExplorerUiAction::None;
                    }
                    ui.context_menu = None;
                    return match idx {
                        0 => ExplorerUiAction::OpenRow(cm.row_idx),
                        1 => ExplorerUiAction::Command(explorer_cmd::BTN_EXTRACT),
                        2 => ExplorerUiAction::Command(explorer_cmd::BTN_RENAME),
                        3 => ExplorerUiAction::Command(explorer_cmd::BTN_AUDIT),
                        4 => ExplorerUiAction::Command(explorer_cmd::BTN_DELETE),
                        _ => ExplorerUiAction::Redraw,
                    };
                }
            }
            return ExplorerUiAction::None;
        }
        ui.context_menu = None;
        return ExplorerUiAction::Redraw;
    }

    // 2. Active Popover intercepts clicks inside it; clicking outside closes it cleanly.
    if !matches!(ui.popover, ExplorerPopover::None) {
        if let Some(act) = handle_active_popover_click(data, ui, x, y) {
            return act;
        }
        let clicked_anchor = (matches!(ui.popover, ExplorerPopover::Create)
            && pt_in_rect(data.rects.btn_create, x, y))
            || (matches!(ui.popover, ExplorerPopover::Security)
                && pt_in_rect(data.rects.btn_security, x, y))
            || (matches!(ui.popover, ExplorerPopover::More)
                && pt_in_rect(data.rects.btn_more, x, y));
        ui.popover = ExplorerPopover::None;
        if clicked_anchor {
            return ExplorerUiAction::Redraw;
        }
        // Outside click dismisses popover immediately without accidentally clicking rows below.
        return ExplorerUiAction::Redraw;
    }

    dispatch_chrome_and_body_click(data, ui, x, y, double_click)
}

fn handle_active_popover_click(
    data: &ExplorerPaintData<'_>,
    ui: &mut ExplorerFluentUi,
    x: i32,
    y: i32,
) -> Option<ExplorerUiAction> {
    let dpi = data.theme.dpi;
    match ui.popover {
        ExplorerPopover::Create => {
            let pop = compute_create_popover(data.rects, dpi);
            if !pt_in_rect(pop.card, x, y) {
                return None;
            }
            ui.popover = ExplorerPopover::None;
            if pt_in_rect(pop.rows[0], x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_NEW_TXT));
            }
            if pt_in_rect(pop.rows[1], x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_NEW_FOLDER));
            }
            if pt_in_rect(pop.rows[2], x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_CREATE_ZIP));
            }
            Some(ExplorerUiAction::Redraw)
        }
        ExplorerPopover::Security => {
            let pop = compute_security_popover(data.rects, dpi);
            if !pt_in_rect(pop.card, x, y) {
                return None;
            }
            for (idx, chip) in pop.autolock_chips.iter().enumerate() {
                if pt_in_rect(*chip, x, y) {
                    if let Some(&preset) = AUTOLOCK_PRESETS.get(idx) {
                        return Some(ExplorerUiAction::SetAutoLock(preset));
                    }
                }
            }
            if pt_in_rect(pop.row_curtain, x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_CURTAIN));
            }
            if pt_in_rect(pop.row_shred, x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_SHRED_ORIGINALS));
            }
            ui.popover = ExplorerPopover::None;
            if pt_in_rect(pop.row_passgen, x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_PASSGEN));
            }
            if pt_in_rect(pop.row_curtain_now, x, y) {
                return Some(ExplorerUiAction::ShowCurtainNow);
            }
            if pt_in_rect(pop.row_lock, x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_LOCK_SESSION));
            }
            Some(ExplorerUiAction::Redraw)
        }
        ExplorerPopover::More => {
            let pop = compute_more_popover(data.rects, dpi);
            if !pt_in_rect(pop.card, x, y) {
                return None;
            }
            ui.popover = ExplorerPopover::None;
            if pt_in_rect(pop.rows[0], x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_AUDIT));
            }
            if pt_in_rect(pop.rows[1], x, y) {
                return Some(ExplorerUiAction::ToggleFilterStrip);
            }
            if pt_in_rect(pop.rows[2], x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_TREE_TOGGLE));
            }
            if pt_in_rect(pop.rows[3], x, y) {
                return Some(ExplorerUiAction::Command(explorer_cmd::BTN_THEME));
            }
            Some(ExplorerUiAction::Redraw)
        }
        ExplorerPopover::None => None,
    }
}

fn dispatch_chrome_and_body_click(
    data: &ExplorerPaintData<'_>,
    ui: &mut ExplorerFluentUi,
    x: i32,
    y: i32,
    double_click: bool,
) -> ExplorerUiAction {
    let r = data.rects;
    if pt_in_rect(r.btn_back, x, y) {
        return ExplorerUiAction::Command(explorer_cmd::BTN_BACK);
    }
    if pt_in_rect(r.btn_up, x, y) {
        return ExplorerUiAction::Command(explorer_cmd::BTN_UP);
    }
    if pt_in_rect(r.btn_tree, x, y) {
        return ExplorerUiAction::Command(explorer_cmd::BTN_TREE_TOGGLE);
    }
    if !data.search_query.is_empty() && pt_in_rect(r.search_clear, x, y) {
        return ExplorerUiAction::ClearSearch;
    }
    if pt_in_rect(r.search_box, x, y) {
        return ExplorerUiAction::FocusSearch;
    }
    for item in data.breadcrumbs {
        if pt_in_rect(item.rect, x, y) {
            return ExplorerUiAction::JumpBreadcrumb(item.click_index);
        }
    }
    if pt_in_rect(r.btn_create, x, y) {
        if !data.flag(ExplorerPaintFlags::BUSY) {
            ui.popover = ExplorerPopover::Create;
        }
        return ExplorerUiAction::Redraw;
    }
    if pt_in_rect(r.btn_add_files, x, y) {
        return ExplorerUiAction::Command(explorer_cmd::BTN_ADD_FILES);
    }
    if pt_in_rect(r.btn_extract, x, y) {
        return ExplorerUiAction::Command(explorer_cmd::BTN_EXTRACT);
    }
    if pt_in_rect(r.btn_rename, x, y) {
        return ExplorerUiAction::Command(explorer_cmd::BTN_RENAME);
    }
    if pt_in_rect(r.btn_delete, x, y) {
        return ExplorerUiAction::Command(explorer_cmd::BTN_DELETE);
    }
    if pt_in_rect(r.btn_security, x, y) {
        ui.popover = ExplorerPopover::Security;
        return ExplorerUiAction::Redraw;
    }
    if pt_in_rect(r.btn_more, x, y) {
        ui.popover = ExplorerPopover::More;
        return ExplorerUiAction::Redraw;
    }
    dispatch_body_click(data, x, y, double_click)
}

fn dispatch_body_click(
    data: &ExplorerPaintData<'_>,
    x: i32,
    y: i32,
    double_click: bool,
) -> ExplorerUiAction {
    let r = data.rects;
    let dpi = data.theme.dpi;
    if rect_h(r.filter_bar) > 0 {
        for (idx, chip) in r.filter_chips.iter().enumerate() {
            if pt_in_rect(*chip, x, y) {
                if let Some(&f) = ALL_FILTERS.get(idx) {
                    return ExplorerUiAction::SetFilter(f);
                }
            }
        }
        if pt_in_rect(r.chk_recursive, x, y) {
            return ExplorerUiAction::Command(explorer_cmd::BTN_RECURSIVE);
        }
    }
    if data.flag(ExplorerPaintFlags::BANNER_VISIBLE)
        && data.flag(ExplorerPaintFlags::BANNER_DISMISSIBLE)
        && pt_in_rect(r.btn_banner_dismiss, x, y)
    {
        return ExplorerUiAction::DismissInfoBanner;
    }
    if data.flag(ExplorerPaintFlags::SHRED_ORIGINALS) && pt_in_rect(r.btn_shred_off, x, y) {
        return ExplorerUiAction::Command(explorer_cmd::BTN_SHRED_ORIGINALS);
    }
    let cols = [
        SortColumn::Name,
        SortColumn::Format,
        SortColumn::Size,
        SortColumn::Modified,
    ];
    for (idx, col_rc) in r.col_rects.iter().enumerate() {
        if pt_in_rect(*col_rc, x, y) {
            if let Some(&col) = cols.get(idx) {
                return ExplorerUiAction::ClickSortColumn(col);
            }
        }
    }
    if data.flag(ExplorerPaintFlags::TREE_VISIBLE) && pt_in_rect(r.tree_body, x, y) {
        let row_h = scale_px(EXPLORER_TREE_ROW_H, dpi).max(1);
        let rel = usize::try_from((y - r.tree_body.top).max(0) / row_h).unwrap_or(0);
        let idx = data.tree_scroll.saturating_add(rel);
        if idx < data.tree_nodes.len() {
            return ExplorerUiAction::JumpTreeRow(idx);
        }
    }
    if pt_in_rect(r.list_body, x, y) {
        if data.rows.is_empty() && data.flag(ExplorerPaintFlags::HAS_ACTIVE_FILTER_OR_SEARCH) {
            let cta = compute_overlay_cta_rect(r.list_body, dpi, false);
            if pt_in_rect(cta, x, y) {
                return ExplorerUiAction::ResetFilters;
            }
            return ExplorerUiAction::None;
        }
        let row_h = scale_px(EXPLORER_LIST_ROW_H, dpi).max(1);
        let rel = usize::try_from((y - r.list_body.top).max(0) / row_h).unwrap_or(0);
        let idx = data.list_scroll.saturating_add(rel);
        if idx < data.rows.len() {
            return ExplorerUiAction::SelectFileRow {
                row_idx: idx,
                activate: double_click,
            };
        }
    }
    ExplorerUiAction::None
}

/// Paints the entire Variant A Fluent `SecureExplorerWindow` onto a `ScrubbedDib`.
///
/// Uses strict two-phase z-layer rendering (Phase A: pure-Rust SDF shapes -> drop `DibCanvas` ->
/// Phase B: GDI `ClearType` text; `dib.canvas()` auto-invokes `GdiFlush()` across layers; `BLK10-EXT-01`).
///
/// # Safety
/// `dib` must own a live 32-bpp DIB and memory DC, and `data.theme` font handles must be live.
pub unsafe fn paint_fluent_explorer(dib: &mut ScrubbedDib, data: &ExplorerPaintData<'_>) {
    // Privacy Curtain & Session Lock cover the ENTIRE client surface (zero decrypted breadcrumbs,
    // search query, status-bar filenames, banners, or popovers visible; `KB-10-01`).
    let lang = data.theme.lang;
    if data.flag(ExplorerPaintFlags::CURTAIN_ACTIVE) {
        // SAFETY: Caller guarantees `dib` and theme fonts are live.
        unsafe {
            paint_explorer_hero_layer(
                dib,
                data,
                FluentIcon::ShieldCheck,
                explorer_ui::curtain_title(lang),
                explorer_ui::curtain_sub(lang),
                explorer_ui::curtain_cta(lang),
            );
        }
        return;
    }
    if data.flag(ExplorerPaintFlags::LOCKED) {
        // SAFETY: Caller guarantees `dib` and theme fonts are live.
        unsafe {
            paint_explorer_hero_layer(
                dib,
                data,
                FluentIcon::VaultLock,
                explorer_ui::locked_title(lang),
                explorer_ui::locked_sub(lang),
                explorer_ui::locked_cta(lang),
            );
        }
        return;
    }

    // Measure status bar right text BEFORE Layer 1 Phase A so `DibCanvas` never coexists with `HDC`.
    // SAFETY: Caller guarantees `dib` and `data.theme` fonts are live.
    let status_metrics = unsafe { compute_explorer_status_metrics(dib.hdc(), data) };

    // Layer 1, Phase A: pure-Rust AA SDF shapes, icons, pills, checkboxes, dividers, status dot.
    {
        let mut canvas = dib.canvas();
        canvas.clear(data.theme.palette.window_bg);
        paint_nav_bar_shapes(&mut canvas, data);
        paint_cmd_bar_shapes(&mut canvas, data);
        if rect_h(data.rects.filter_bar) > 0 {
            paint_filter_strip_shapes(&mut canvas, data);
        }
        if data.flag(ExplorerPaintFlags::BANNER_VISIBLE) && rect_h(data.rects.banner_bar) > 0 {
            paint_info_banner_shapes(&mut canvas, data);
        }
        if data.flag(ExplorerPaintFlags::SHRED_ORIGINALS) && rect_h(data.rects.shred_bar) > 0 {
            paint_shred_bar_shapes(&mut canvas, data);
        }
        if data.flag(ExplorerPaintFlags::TREE_VISIBLE) && rect_w(data.rects.tree_pane) > 0 {
            paint_tree_sidebar_shapes(&mut canvas, data);
        }
        paint_file_list_shapes(&mut canvas, data);
        paint_status_bar_shapes(&mut canvas, data, &status_metrics);
    }

    // Layer 1, Phase B: Win32 GDI ClearType text (`DibCanvas` dropped).
    {
        let hdc = dib.hdc();
        // SAFETY: Caller guarantees `dib` and theme fonts are live.
        unsafe {
            paint_nav_bar_text(hdc, data);
            paint_cmd_bar_text(hdc, data);
            if rect_h(data.rects.filter_bar) > 0 {
                paint_filter_strip_text(hdc, data);
            }
            if data.flag(ExplorerPaintFlags::BANNER_VISIBLE) && rect_h(data.rects.banner_bar) > 0 {
                paint_info_banner_text(hdc, data);
            }
            if data.flag(ExplorerPaintFlags::SHRED_ORIGINALS) && rect_h(data.rects.shred_bar) > 0 {
                paint_shred_bar_text(hdc, data);
            }
            if data.flag(ExplorerPaintFlags::TREE_VISIBLE) && rect_w(data.rects.tree_pane) > 0 {
                paint_tree_sidebar_text(hdc, data);
            }
            paint_file_list_text(hdc, data);
            paint_status_bar_text(hdc, data, &status_metrics);
        }
    }

    // Layer 2: Elevated popover (`dib.canvas()` auto-invokes `GdiFlush()` before blending shadow).
    // SAFETY: Caller guarantees `dib` and theme fonts are live.
    unsafe {
        paint_explorer_popover_layer(dib, data);
    }

    // Layer 3: Right-click Context Menu (`dib.canvas()` auto-flushes Layer 1/2 GDI first).
    if let Some(cm) = data.ui.context_menu {
        {
            let mut canvas = dib.canvas();
            paint_context_menu_shapes(&mut canvas, data, cm);
        }
        let hdc = dib.hdc();
        // SAFETY: Caller guarantees `dib` and theme fonts are live.
        unsafe {
            paint_context_menu_text(hdc, data, cm);
        }
    }
}

/// # Safety
/// `dib` and `data.theme` font handles must be live.
unsafe fn paint_explorer_popover_layer(dib: &mut ScrubbedDib, data: &ExplorerPaintData<'_>) {
    match data.ui.popover {
        ExplorerPopover::Create => {
            {
                let mut canvas = dib.canvas();
                paint_create_popover_shapes(&mut canvas, data);
            }
            let hdc = dib.hdc();
            // SAFETY: Caller guarantees `dib` and theme fonts are live.
            unsafe {
                paint_create_popover_text(hdc, data);
            }
        }
        ExplorerPopover::Security => {
            {
                let mut canvas = dib.canvas();
                paint_security_popover_shapes(&mut canvas, data);
            }
            let hdc = dib.hdc();
            // SAFETY: Caller guarantees `dib` and theme fonts are live.
            unsafe {
                paint_security_popover_text(hdc, data);
            }
        }
        ExplorerPopover::More => {
            {
                let mut canvas = dib.canvas();
                paint_more_popover_shapes(&mut canvas, data);
            }
            let hdc = dib.hdc();
            // SAFETY: Caller guarantees `dib` and theme fonts are live.
            unsafe {
                paint_more_popover_text(hdc, data);
            }
        }
        ExplorerPopover::None => {}
    }
}

/// # Safety
/// `dib` and `data.theme` font handles must be live.
unsafe fn paint_explorer_hero_layer(
    dib: &mut ScrubbedDib,
    data: &ExplorerPaintData<'_>,
    icon: FluentIcon,
    title: &str,
    subtitle: &str,
    cta_label: &str,
) {
    let close_spec = explorer_close_only_spec(data);
    let cta_fg = {
        let mut canvas = dib.canvas();
        canvas.clear(data.theme.palette.window_bg);
        let fg = paint_hero_overlay_shapes(&mut canvas, data, icon);
        paint_cmd_button_shapes(&mut canvas, close_spec, data.theme);
        fg
    };
    let hdc = dib.hdc();
    // SAFETY: Caller guarantees `dib` and theme fonts are live.
    unsafe {
        paint_hero_overlay_text(hdc, data, title, subtitle, cta_label, cta_fg);
        paint_cmd_button_text(hdc, close_spec, data.theme);
    }
}

fn explorer_close_only_spec(data: &ExplorerPaintData<'_>) -> CmdButtonDraw<'static> {
    let rad = f32::from(i16::try_from(scale_px(7, data.theme.dpi)).unwrap_or(7));
    let busy = data.flag(ExplorerPaintFlags::BUSY);
    let lang = data.theme.lang;
    let (close_var, close_lbl) = if busy {
        (FluentBtnVariant::DangerSolid, explorer_ui::cmd_cancel(lang))
    } else {
        (FluentBtnVariant::DangerGhost, explorer_ui::cmd_close(lang))
    };
    CmdButtonDraw {
        rect: data.rects.btn_close,
        radius: rad,
        variant: close_var,
        state: btn_state_for(false, data.ui.hover == ExplorerHover::CmdClose),
        icon: Some(FluentIcon::CloseX),
        label: close_lbl,
        trailing_chevron: false,
        status_dot: None,
        bold: busy,
    }
}

fn paint_nav_bar_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));

    canvas.fill_rect(r.nav_bar, p.card_bg);
    canvas.draw_hline(0, r.nav_bar.right, r.nav_bar.bottom - 1, p.divider);

    let ops_ok = !data.flag(ExplorerPaintFlags::LOCKED) && !data.flag(ExplorerPaintFlags::BUSY);
    let back_st = btn_state_for(
        !ops_ok || !data.flag(ExplorerPaintFlags::CAN_BACK),
        data.ui.hover == ExplorerHover::NavBack,
    );
    let up_st = btn_state_for(
        !ops_ok || !data.flag(ExplorerPaintFlags::CAN_UP),
        data.ui.hover == ExplorerHover::NavUp,
    );
    let tree_st = btn_state_for(!ops_ok, data.ui.hover == ExplorerHover::NavTree);

    let back_fg = paint_fluent_button_bg(
        canvas,
        r.btn_back,
        r7,
        FluentBtnVariant::Subtle,
        back_st,
        false,
        p,
    );
    let up_fg = paint_fluent_button_bg(
        canvas,
        r.btn_up,
        r7,
        FluentBtnVariant::Subtle,
        up_st,
        false,
        p,
    );
    let tree_var = if data.flag(ExplorerPaintFlags::TREE_VISIBLE) {
        FluentBtnVariant::ActiveToggle
    } else {
        FluentBtnVariant::Subtle
    };
    let tree_fg = paint_fluent_button_bg(canvas, r.btn_tree, r7, tree_var, tree_st, false, p);

    let ic_pad = scale_px(8, dpi);
    draw_icon(
        canvas,
        FluentIcon::ArrowLeft,
        inset_rect(r.btn_back, ic_pad, ic_pad),
        back_fg,
    );
    draw_icon(
        canvas,
        FluentIcon::ArrowUp,
        inset_rect(r.btn_up, ic_pad, ic_pad),
        up_fg,
    );
    draw_icon(
        canvas,
        FluentIcon::SidebarPanel,
        inset_rect(r.btn_tree, ic_pad, ic_pad),
        tree_fg,
    );

    paint_nav_breadcrumbs_shapes(canvas, data);
    paint_nav_search_box_shapes(canvas, data);
}

fn paint_nav_breadcrumbs_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let r5 = f32::from(i16::try_from(scale_px(5, dpi)).unwrap_or(5));

    canvas.fill_rounded_rect(r.breadcrumb_track, r7, p.subtle_bg);
    let vis_len = data.breadcrumbs.len();
    for (vis_idx, item) in data.breadcrumbs.iter().enumerate() {
        let is_last = vis_idx + 1 == vis_len;
        let hovered = data.ui.hover == ExplorerHover::Breadcrumb(vis_idx);
        let (_, is_archive) = item.segment_index.map_or(("…", false), |seg_idx| {
            data.breadcrumb_labels
                .get(seg_idx)
                .copied()
                .unwrap_or(("", false))
        });
        if is_last {
            canvas.fill_bordered_rounded_rect(item.rect, r5, p.card_bg, p.border, 1.0);
        } else if hovered {
            canvas.fill_rounded_rect(item.rect, r5, p.hover_bg);
        }
        if is_archive {
            let lock_sz = scale_px(13, dpi);
            let lock_rc = rect_xywh(
                item.rect.left + scale_px(5, dpi),
                item.rect.top + (rect_h(item.rect) - lock_sz) / 2,
                lock_sz,
                lock_sz,
            );
            draw_icon(canvas, FluentIcon::VaultLock, lock_rc, p.accent_text);
        }
    }
}

fn paint_nav_search_box_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let r7 = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let r5 = f32::from(i16::try_from(scale_px(5, dpi)).unwrap_or(5));
    let search_active = data.flag(ExplorerPaintFlags::SEARCH_ACTIVE);

    let search_border = if search_active {
        p.border_focus
    } else if data.ui.hover == ExplorerHover::SearchBox {
        p.border_strong
    } else {
        p.border
    };
    let stroke = if search_active { 1.5 } else { 1.0 };
    canvas.fill_bordered_rounded_rect(r.search_box, r7, p.input_bg, search_border, stroke);
    let glass_sz = scale_px(14, dpi);
    let glass_rc = rect_xywh(
        r.search_box.left + scale_px(9, dpi),
        r.search_box.top + (rect_h(r.search_box) - glass_sz) / 2,
        glass_sz,
        glass_sz,
    );
    draw_icon(
        canvas,
        FluentIcon::SearchGlass,
        glass_rc,
        if search_active {
            p.accent_text
        } else {
            p.text_muted
        },
    );

    if data.search_query.is_empty() {
        let kbd_w = scale_px(48, dpi);
        let kbd_h = scale_px(20, dpi);
        let kbd_rc = rect_xywh(
            r.search_box.right - scale_px(6, dpi) - kbd_w,
            r.search_box.top + (rect_h(r.search_box) - kbd_h) / 2,
            kbd_w,
            kbd_h,
        );
        canvas.fill_rounded_rect(kbd_rc, r5, p.subtle_bg);
    } else {
        if data.ui.hover == ExplorerHover::SearchClear {
            canvas.fill_rounded_rect(r.search_clear, r5, p.hover_bg);
        }
        draw_icon(
            canvas,
            FluentIcon::CloseX,
            inset_rect(r.search_clear, scale_px(5, dpi), scale_px(5, dpi)),
            p.text_muted,
        );
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_nav_bar_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;

    let vis_len = data.breadcrumbs.len();
    for (vis_idx, item) in data.breadcrumbs.iter().enumerate() {
        let is_last = vis_idx + 1 == vis_len;
        let (lbl, is_archive) = item.segment_index.map_or(("…", false), |seg_idx| {
            data.breadcrumb_labels
                .get(seg_idx)
                .copied()
                .unwrap_or(("", false))
        });
        let mut text_rc = inset_rect(item.rect, scale_px(6, dpi), 0);
        if is_archive {
            let lock_right = item.rect.left + scale_px(5, dpi) + scale_px(13, dpi);
            text_rc.left = lock_right + scale_px(3, dpi);
        }
        let ink = if is_last {
            p.text_primary
        } else {
            p.text_muted
        };
        let font = if is_last {
            data.theme.font_section
        } else {
            data.theme.font_small
        };
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            draw_zeroizing_text_single(hdc, text_rc, lbl, font, ink, FluentAlign::Center);
        }
        if !is_last {
            let sep_rc = rect_xywh(
                item.rect.right,
                item.rect.top,
                scale_px(16, dpi),
                rect_h(item.rect),
            );
            // SAFETY: Caller guarantees `hdc` and `font_small` are live.
            unsafe {
                draw_zeroizing_text_single(
                    hdc,
                    sep_rc,
                    "›",
                    data.theme.font_small,
                    p.text_muted,
                    FluentAlign::Center,
                );
            }
        }
    }

    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        paint_nav_search_text(hdc, data);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_nav_search_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let glass_right = r.search_box.left + scale_px(9, dpi) + scale_px(14, dpi);
    if data.search_query.is_empty() {
        let kbd_w = scale_px(48, dpi);
        let kbd_h = scale_px(20, dpi);
        let kbd_rc = rect_xywh(
            r.search_box.right - scale_px(6, dpi) - kbd_w,
            r.search_box.top + (rect_h(r.search_box) - kbd_h) / 2,
            kbd_w,
            kbd_h,
        );
        let placeholder_rc = rect_xywh(
            glass_right + scale_px(6, dpi),
            r.search_box.top,
            (kbd_rc.left - glass_right - scale_px(10, dpi)).max(24),
            rect_h(r.search_box),
        );
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                placeholder_rc,
                explorer_ui::search_placeholder(data.theme.lang),
                data.theme.font_small,
                p.text_muted,
                FluentAlign::Left,
            );
            draw_zeroizing_text_single(
                hdc,
                kbd_rc,
                crate::i18n_gui::kbd_ctrl_f(data.theme.lang),
                data.theme.font_badge,
                p.text_muted,
                FluentAlign::Center,
            );
        }
    } else {
        let search_active = data.flag(ExplorerPaintFlags::SEARCH_ACTIVE);
        let mut q_disp = Zeroizing::new(String::with_capacity(data.search_query.len() + 2));
        q_disp.push_str(data.search_query);
        if search_active {
            q_disp.push('|');
        }
        let q_rc = rect_xywh(
            glass_right + scale_px(6, dpi),
            r.search_box.top,
            (r.search_clear.left - glass_right - scale_px(8, dpi)).max(24),
            rect_h(r.search_box),
        );
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                q_rc,
                q_disp.as_str(),
                data.theme.font_small,
                p.text_primary,
                FluentAlign::Left,
            );
        }
    }
}

fn cmd_left_specs(data: &ExplorerPaintData<'_>, rad: f32) -> [CmdButtonDraw<'static>; 5] {
    let r = data.rects;
    let lang = data.theme.lang;
    let ops_ok = !data.flag(ExplorerPaintFlags::LOCKED) && !data.flag(ExplorerPaintFlags::BUSY);
    [
        CmdButtonDraw {
            rect: r.btn_create,
            radius: rad,
            variant: FluentBtnVariant::Primary,
            state: btn_state_for(
                !ops_ok,
                data.ui.hover == ExplorerHover::CmdCreate
                    || data.ui.popover == ExplorerPopover::Create,
            ),
            icon: Some(FluentIcon::Plus),
            label: explorer_ui::cmd_create(lang),
            trailing_chevron: true,
            status_dot: None,
            bold: true,
        },
        CmdButtonDraw {
            rect: r.btn_add_files,
            radius: rad,
            variant: FluentBtnVariant::Secondary,
            state: btn_state_for(!ops_ok, data.ui.hover == ExplorerHover::CmdAddFiles),
            icon: Some(FluentIcon::UploadAdd),
            label: explorer_ui::cmd_add_files(lang),
            trailing_chevron: false,
            status_dot: None,
            bold: false,
        },
        CmdButtonDraw {
            rect: r.btn_extract,
            radius: rad,
            variant: FluentBtnVariant::Secondary,
            state: btn_state_for(
                !ops_ok || !data.flag(ExplorerPaintFlags::CAN_EXTRACT),
                data.ui.hover == ExplorerHover::CmdExtract,
            ),
            icon: Some(FluentIcon::DownloadExtract),
            label: explorer_ui::cmd_extract(lang),
            trailing_chevron: false,
            status_dot: None,
            bold: false,
        },
        CmdButtonDraw {
            rect: r.btn_rename,
            radius: rad,
            variant: FluentBtnVariant::Subtle,
            state: btn_state_for(
                !ops_ok || !data.flag(ExplorerPaintFlags::CAN_RENAME),
                data.ui.hover == ExplorerHover::CmdRename,
            ),
            icon: Some(FluentIcon::PencilRename),
            label: explorer_ui::cmd_rename(lang),
            trailing_chevron: false,
            status_dot: None,
            bold: false,
        },
        CmdButtonDraw {
            rect: r.btn_delete,
            radius: rad,
            variant: FluentBtnVariant::DangerGhost,
            state: btn_state_for(
                !ops_ok || !data.flag(ExplorerPaintFlags::CAN_DELETE),
                data.ui.hover == ExplorerHover::CmdDelete,
            ),
            icon: Some(FluentIcon::TrashDelete),
            label: explorer_ui::cmd_delete(lang),
            trailing_chevron: false,
            status_dot: None,
            bold: false,
        },
    ]
}

fn cmd_right_specs(data: &ExplorerPaintData<'_>, rad: f32) -> [CmdButtonDraw<'static>; 3] {
    let p = &data.theme.palette;
    let r = data.rects;
    let lang = data.theme.lang;
    let busy = data.flag(ExplorerPaintFlags::BUSY);
    let sec_dot = if data.flag(ExplorerPaintFlags::CAPTURE_PROTECTED)
        && !data.flag(ExplorerPaintFlags::SHRED_ORIGINALS)
    {
        p.dot_ok
    } else {
        p.dot_warn
    };
    let (close_var, close_lbl) = if busy {
        (FluentBtnVariant::DangerSolid, explorer_ui::cmd_cancel(lang))
    } else {
        (FluentBtnVariant::DangerGhost, explorer_ui::cmd_close(lang))
    };
    [
        CmdButtonDraw {
            rect: r.btn_security,
            radius: rad,
            variant: if data.ui.popover == ExplorerPopover::Security {
                FluentBtnVariant::ActiveToggle
            } else {
                FluentBtnVariant::Secondary
            },
            state: btn_state_for(busy, data.ui.hover == ExplorerHover::CmdSecurity),
            icon: Some(FluentIcon::ShieldCheck),
            label: explorer_ui::cmd_security(lang),
            trailing_chevron: true,
            status_dot: Some(sec_dot),
            bold: false,
        },
        CmdButtonDraw {
            rect: r.btn_more,
            radius: rad,
            variant: if data.ui.popover == ExplorerPopover::More {
                FluentBtnVariant::ActiveToggle
            } else {
                FluentBtnVariant::Subtle
            },
            state: btn_state_for(busy, data.ui.hover == ExplorerHover::CmdMore),
            icon: Some(FluentIcon::MoreDots),
            label: explorer_ui::cmd_more(lang),
            trailing_chevron: false,
            status_dot: None,
            bold: false,
        },
        CmdButtonDraw {
            rect: r.btn_close,
            radius: rad,
            variant: close_var,
            state: btn_state_for(false, data.ui.hover == ExplorerHover::CmdClose),
            icon: Some(FluentIcon::CloseX),
            label: close_lbl,
            trailing_chevron: false,
            status_dot: None,
            bold: busy,
        },
    ]
}

fn paint_cmd_bar_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let rad = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    canvas.fill_rect(r.cmd_bar, p.window_bg);
    canvas.draw_hline(0, r.cmd_bar.right, r.cmd_bar.bottom - 1, p.divider);

    let left_div_top = r.btn_create.top + scale_px(5, dpi);
    let left_div_bot = r.btn_create.bottom - scale_px(5, dpi);
    let right_div_top = r.btn_close.top + scale_px(5, dpi);
    let right_div_bot = r.btn_close.bottom - scale_px(5, dpi);
    canvas.draw_vline(r.cmd_div_left_x, left_div_top, left_div_bot, p.divider);
    canvas.draw_vline(r.cmd_div_right_x, right_div_top, right_div_bot, p.divider);

    for spec in cmd_left_specs(data, rad) {
        paint_cmd_button_shapes(canvas, spec, data.theme);
    }
    for spec in cmd_right_specs(data, rad) {
        paint_cmd_button_shapes(canvas, spec, data.theme);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_cmd_bar_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let rad = f32::from(i16::try_from(scale_px(7, data.theme.dpi)).unwrap_or(7));
    for spec in cmd_left_specs(data, rad) {
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            paint_cmd_button_text(hdc, spec, data.theme);
        }
    }
    for spec in cmd_right_specs(data, rad) {
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            paint_cmd_button_text(hdc, spec, data.theme);
        }
    }
}

#[derive(Clone, Copy)]
struct CmdButtonDraw<'a> {
    rect: RECT,
    radius: f32,
    variant: FluentBtnVariant,
    state: FluentBtnState,
    icon: Option<FluentIcon>,
    label: &'a str,
    trailing_chevron: bool,
    status_dot: Option<u32>,
    bold: bool,
}

fn paint_cmd_button_shapes(
    canvas: &mut DibCanvas<'_>,
    spec: CmdButtonDraw<'_>,
    theme: &ThemeResources,
) {
    let dpi = theme.dpi;
    let p = &theme.palette;
    let fg = paint_fluent_button_bg(
        canvas,
        spec.rect,
        spec.radius,
        spec.variant,
        spec.state,
        false,
        p,
    );

    let mut cur_x = spec.rect.left + scale_px(8, dpi);
    let cy = f32::midpoint(
        f32::from(i16::try_from(spec.rect.top).unwrap_or(0)),
        f32::from(i16::try_from(spec.rect.bottom).unwrap_or(0)),
    );
    if let Some(dot_col) = spec.status_dot {
        let dot_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7)) * 0.5;
        let dot_cx = f32::from(i16::try_from(cur_x).unwrap_or(0)) + dot_r;
        canvas.fill_circle(dot_cx, cy, dot_r, dot_col);
        cur_x += scale_px(11, dpi);
    }
    if let Some(ic) = spec.icon {
        let ic_sz = scale_px(14, dpi);
        let ic_rc = rect_xywh(
            cur_x,
            spec.rect.top + (rect_h(spec.rect) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(canvas, ic, ic_rc, fg);
    }
    if spec.trailing_chevron {
        let ch_sz = scale_px(12, dpi);
        let ch_rc = rect_xywh(
            spec.rect.right - scale_px(5, dpi) - ch_sz,
            spec.rect.top + (rect_h(spec.rect) - ch_sz) / 2,
            ch_sz,
            ch_sz,
        );
        draw_icon(canvas, FluentIcon::ChevronDown, ch_rc, fg);
    }
}

/// # Safety
/// `hdc` and `theme` font handles must be live.
unsafe fn paint_cmd_button_text(hdc: HDC, spec: CmdButtonDraw<'_>, theme: &ThemeResources) {
    let dpi = theme.dpi;
    let fg = resolve_btn_colors(&theme.palette, spec.variant, spec.state).fg;
    let mut cur_x = spec.rect.left + scale_px(8, dpi);
    if spec.status_dot.is_some() {
        cur_x += scale_px(11, dpi);
    }
    if spec.icon.is_some() {
        cur_x += scale_px(14, dpi) + scale_px(4, dpi);
    }
    let text_right = if spec.trailing_chevron {
        spec.rect.right - scale_px(5, dpi) - scale_px(12, dpi) - scale_px(2, dpi)
    } else {
        spec.rect.right - scale_px(7, dpi)
    };
    let text_rc = rect_xywh(
        cur_x,
        spec.rect.top,
        (text_right - cur_x).max(12),
        rect_h(spec.rect),
    );
    let font = if spec.bold {
        theme.font_section
    } else {
        theme.font_small
    };
    // SAFETY: Caller guarantees `hdc` and `font` are live.
    unsafe {
        draw_zeroizing_text_single(hdc, text_rc, spec.label, font, fg, FluentAlign::Left);
    }
}

fn paint_filter_strip_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    canvas.fill_rect(r.filter_bar, p.card_bg);
    canvas.draw_hline(0, r.filter_bar.right, r.filter_bar.bottom - 1, p.divider);

    for (idx, chip_rc) in r.filter_chips.iter().enumerate() {
        let Some(&f) = ALL_FILTERS.get(idx) else {
            break;
        };
        let active = f == data.active_filter;
        let hovered = data.ui.hover == ExplorerHover::FilterChip(idx);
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

    let rec_hovered = data.ui.hover == ExplorerHover::FilterRecursive;
    let box_sz = scale_px(17, dpi);
    let box_rc = rect_xywh(
        r.chk_recursive.left + scale_px(4, dpi),
        r.chk_recursive.top + (rect_h(r.chk_recursive) - box_sz) / 2,
        box_sz,
        box_sz,
    );
    canvas.draw_checkbox(
        box_rc,
        data.flag(ExplorerPaintFlags::SEARCH_RECURSIVE),
        rec_hovered,
        p,
    );
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_filter_strip_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    for (idx, chip_rc) in r.filter_chips.iter().enumerate() {
        let Some(&f) = ALL_FILTERS.get(idx) else {
            break;
        };
        let active = f == data.active_filter;
        let fg = if active {
            p.text_on_accent
        } else {
            p.text_primary
        };
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                inset_rect(*chip_rc, scale_px(4, dpi), 0),
                file_type_filter_label(f, data.theme.lang),
                if active {
                    data.theme.font_badge
                } else {
                    data.theme.font_small
                },
                fg,
                FluentAlign::Center,
            );
        }
    }

    let box_right = r.chk_recursive.left + scale_px(4, dpi) + scale_px(17, dpi);
    let lbl_rc = rect_xywh(
        box_right + scale_px(8, dpi),
        r.chk_recursive.top,
        (r.chk_recursive.right - box_right - scale_px(8, dpi)).max(24),
        rect_h(r.chk_recursive),
    );
    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            lbl_rc,
            explorer_ui::chk_recursive(data.theme.lang),
            data.theme.font_small,
            p.text_primary,
            FluentAlign::Left,
        );
    }
}

fn paint_info_banner_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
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
    let ic_sz = scale_px(15, dpi);
    let ic_rc = rect_xywh(
        scale_px(14, dpi),
        r.banner_bar.top + (rect_h(r.banner_bar) - ic_sz) / 2,
        ic_sz,
        ic_sz,
    );
    draw_icon(canvas, ic, ic_rc, fg);

    if data.flag(ExplorerPaintFlags::BANNER_DISMISSIBLE)
        && rect_w(r.btn_banner_dismiss) > 0
        && data.ui.hover == ExplorerHover::BannerDismiss
    {
        let rad = f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6));
        canvas.fill_rounded_rect(r.btn_banner_dismiss, rad, p.hover_bg);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_info_banner_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let (_, fg) = p.banner_colors(data.banner_tone);
    let ic_right = scale_px(14, dpi) + scale_px(15, dpi);

    let right_limit =
        if data.flag(ExplorerPaintFlags::BANNER_DISMISSIBLE) && rect_w(r.btn_banner_dismiss) > 0 {
            // SAFETY: Caller guarantees `hdc` and `font_badge` are live.
            unsafe {
                draw_zeroizing_text_single(
                    hdc,
                    r.btn_banner_dismiss,
                    explorer_ui::btn_hide(data.theme.lang),
                    data.theme.font_badge,
                    fg,
                    FluentAlign::Center,
                );
            }
            r.btn_banner_dismiss.left - scale_px(8, dpi)
        } else {
            r.banner_bar.right - scale_px(14, dpi)
        };

    let txt_rc = rect_xywh(
        ic_right + scale_px(8, dpi),
        r.banner_bar.top,
        (right_limit - (ic_right + scale_px(8, dpi))).max(24),
        rect_h(r.banner_bar),
    );
    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    unsafe {
        if rect_h(r.banner_bar) >= scale_px(44, dpi) {
            draw_zeroizing_text_wrapped(
                hdc,
                inset_rect(txt_rc, 0, scale_px(4, dpi)),
                data.banner_text,
                data.theme.font_small,
                fg,
                FluentAlign::Left,
            );
        } else {
            draw_zeroizing_text_single(
                hdc,
                txt_rc,
                data.banner_text,
                data.theme.font_small,
                fg,
                FluentAlign::Left,
            );
        }
    }
}

fn paint_shred_bar_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    canvas.fill_rect(r.shred_bar, p.warning_bg);
    canvas.draw_hline(
        0,
        r.shred_bar.right,
        r.shred_bar.bottom - 1,
        p.warning_border,
    );

    let ic_sz = scale_px(15, dpi);
    let ic_rc = rect_xywh(
        scale_px(14, dpi),
        r.shred_bar.top + (rect_h(r.shred_bar) - ic_sz) / 2,
        ic_sz,
        ic_sz,
    );
    draw_icon(canvas, FluentIcon::WarningTri, ic_rc, p.warning_text);

    let off_hovered = data.ui.hover == ExplorerHover::ShredOff;
    paint_fluent_pill(
        canvas,
        r.btn_shred_off,
        if off_hovered {
            p.warning_border
        } else {
            p.card_bg
        },
        Some(p.warning_border),
    );
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_shred_bar_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    let ic_right = scale_px(14, dpi) + scale_px(15, dpi);
    let txt_rc = rect_xywh(
        ic_right + scale_px(8, dpi),
        r.shred_bar.top,
        (r.btn_shred_off.left - ic_right - scale_px(14, dpi)).max(40),
        rect_h(r.shred_bar),
    );
    let wrapped = rect_w(r.shred_bar) < scale_px(920, dpi);
    let lang = data.theme.lang;
    let notice = shred_storage_notice_short(lang);
    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        if wrapped {
            let wrap_rc = inset_rect(txt_rc, 0, scale_px(4, dpi));
            draw_zeroizing_text_wrapped(
                hdc,
                wrap_rc,
                notice,
                data.theme.font_small,
                p.warning_text,
                FluentAlign::Left,
            );
        } else {
            draw_zeroizing_text_single(
                hdc,
                txt_rc,
                notice,
                data.theme.font_small,
                p.warning_text,
                FluentAlign::Left,
            );
        }
        draw_zeroizing_text_single(
            hdc,
            r.btn_shred_off,
            explorer_ui::btn_off(lang),
            data.theme.font_badge,
            p.warning_text,
            FluentAlign::Center,
        );
    }
}

fn paint_tree_sidebar_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;
    canvas.fill_rect(r.tree_pane, p.sidebar_bg);
    canvas.draw_vline(
        r.tree_pane.right - 1,
        r.tree_pane.top,
        r.tree_pane.bottom,
        p.divider,
    );

    let row_h = scale_px(EXPLORER_TREE_ROW_H, dpi).max(1);
    let vis = usize::try_from((rect_h(r.tree_body) / row_h).max(1)).unwrap_or(1);
    let rad = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let bar_w = scale_px(3, dpi).max(3);
    let bar_h = scale_px(18, dpi);
    let bar_r = f32::from(i16::try_from(bar_w).unwrap_or(3)) * 0.5;
    let inset_x = scale_px(6, dpi);

    for offset in 0..vis {
        let idx = data.tree_scroll + offset;
        let Some(node) = data.tree_nodes.get(idx) else {
            break;
        };
        let y = r.tree_body.top + i32::try_from(offset).unwrap_or(0) * row_h;
        if y + row_h > r.tree_body.bottom {
            break;
        }
        let item_rc = rect_xywh(
            r.tree_body.left + inset_x,
            y + scale_px(2, dpi),
            (rect_w(r.tree_body) - inset_x * 2 - 1).max(20),
            (row_h - scale_px(4, dpi)).max(16),
        );
        let hovered = data.ui.hover == ExplorerHover::TreeRow(idx);
        if node.is_active {
            canvas.fill_rounded_rect(item_rc, rad, p.selection_bg);
            let bar_rc = rect_xywh(
                item_rc.left + scale_px(2, dpi),
                item_rc.top + (rect_h(item_rc) - bar_h) / 2,
                bar_w,
                bar_h,
            );
            canvas.fill_rounded_rect(bar_rc, bar_r, p.selection_bar);
        } else if hovered {
            canvas.fill_rounded_rect(item_rc, rad, p.hover_bg);
        }

        let indent =
            scale_px(10, dpi) + i32::try_from(node.depth.min(6)).unwrap_or(0) * scale_px(14, dpi);
        let ic_sz = scale_px(14, dpi);
        let ic_rc = rect_xywh(
            item_rc.left + indent,
            item_rc.top + (rect_h(item_rc) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        let (ic, ic_col) = match node.target {
            BreadcrumbTarget::DiskDir(_) => (FluentIcon::Folder, p.ic_folder_fg),
            BreadcrumbTarget::ArchiveFrame { .. } => (FluentIcon::VaultLock, p.accent_text),
        };
        draw_icon(canvas, ic, ic_rc, ic_col);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_tree_sidebar_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    let hdr_rc = inset_rect(r.tree_header, scale_px(14, dpi), 0);
    // SAFETY: Caller guarantees `hdc` and `font_badge` are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            hdr_rc,
            explorer_ui::tree_header(data.theme.lang),
            data.theme.font_badge,
            p.text_muted,
            FluentAlign::Left,
        );
    }

    let row_h = scale_px(EXPLORER_TREE_ROW_H, dpi).max(1);
    let vis = usize::try_from((rect_h(r.tree_body) / row_h).max(1)).unwrap_or(1);
    let inset_x = scale_px(6, dpi);
    let ic_sz = scale_px(14, dpi);

    for offset in 0..vis {
        let idx = data.tree_scroll + offset;
        let Some(node) = data.tree_nodes.get(idx) else {
            break;
        };
        let y = r.tree_body.top + i32::try_from(offset).unwrap_or(0) * row_h;
        if y + row_h > r.tree_body.bottom {
            break;
        }
        let item_rc = rect_xywh(
            r.tree_body.left + inset_x,
            y + scale_px(2, dpi),
            (rect_w(r.tree_body) - inset_x * 2 - 1).max(20),
            (row_h - scale_px(4, dpi)).max(16),
        );
        let indent =
            scale_px(10, dpi) + i32::try_from(node.depth.min(6)).unwrap_or(0) * scale_px(14, dpi);
        let ic_right = item_rc.left + indent + ic_sz;
        let txt_rc = rect_xywh(
            ic_right + scale_px(7, dpi),
            item_rc.top,
            (item_rc.right - ic_right - scale_px(12, dpi)).max(16),
            rect_h(item_rc),
        );
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                txt_rc,
                node.label.as_str(),
                if node.is_active {
                    data.theme.font_section
                } else {
                    data.theme.font_small
                },
                p.text_primary,
                FluentAlign::Left,
            );
        }
    }
}

fn paint_file_list_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    canvas.fill_rect(r.list_header, p.card_bg);
    canvas.draw_hline(
        r.list_header.left,
        r.list_header.right,
        r.list_header.bottom - 1,
        p.divider,
    );
    for (idx, col_rc) in r.col_rects.iter().enumerate() {
        if rect_w(*col_rc) > 0 && data.ui.hover == ExplorerHover::ColHeader(idx) {
            canvas.fill_rect(inset_rect(*col_rc, 1, 2), p.hover_bg);
        }
    }

    canvas.fill_rect(r.list_body, p.card_bg);
    if data.rows.is_empty() {
        paint_empty_list_state_shapes(canvas, data);
        return;
    }

    let row_h = scale_px(EXPLORER_LIST_ROW_H, dpi).max(1);
    let vis = usize::try_from((rect_h(r.list_body) / row_h).max(1)).unwrap_or(1);
    let rad = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let bar_w = scale_px(3, dpi).max(3);
    let bar_h = scale_px(22, dpi);
    let bar_r = f32::from(i16::try_from(bar_w).unwrap_or(3)) * 0.5;
    let inset_x = scale_px(6, dpi);

    for offset in 0..vis {
        let idx = data.list_scroll + offset;
        let Some(row) = data.rows.get(idx) else { break };
        let y = r.list_body.top + i32::try_from(offset).unwrap_or(0) * row_h;
        if y + row_h > r.list_body.bottom {
            break;
        }
        let row_rc = rect_xywh(
            r.list_body.left + inset_x,
            y + scale_px(2, dpi),
            (rect_w(r.list_body) - inset_x * 2).max(40),
            (row_h - scale_px(4, dpi)).max(20),
        );
        let is_selected = idx == data.selected_row;
        let is_hovered = data.ui.hover == ExplorerHover::FileRow(idx);
        if is_selected {
            canvas.fill_rounded_rect(row_rc, rad, p.selection_bg);
            let bar_rc = rect_xywh(
                row_rc.left + scale_px(2, dpi),
                row_rc.top + (rect_h(row_rc) - bar_h) / 2,
                bar_w,
                bar_h,
            );
            canvas.fill_rounded_rect(bar_rc, bar_r, p.selection_bar);
        } else if is_hovered {
            canvas.fill_rounded_rect(row_rc, rad, p.hover_bg);
        }
        paint_single_fluent_row_shapes(canvas, data, row, row_rc);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_file_list_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let r = data.rects;

    let lang = data.theme.lang;
    let hdr_defs = [
        (
            SortColumn::Name,
            explorer_ui::col_name(lang),
            FluentAlign::Left,
        ),
        (
            SortColumn::Format,
            explorer_ui::col_format(lang),
            FluentAlign::Center,
        ),
        (
            SortColumn::Size,
            explorer_ui::col_size(lang),
            FluentAlign::Right,
        ),
        (
            SortColumn::Modified,
            explorer_ui::col_modified(lang),
            FluentAlign::Right,
        ),
    ];
    for (idx, &(col, title, align)) in hdr_defs.iter().enumerate() {
        let Some(&col_rc) = r.col_rects.get(idx) else {
            break;
        };
        if rect_w(col_rc) <= 0 {
            continue;
        }
        let suffix = if col == data.sort_col {
            if data.flag(ExplorerPaintFlags::SORT_DESC) {
                " ▼"
            } else {
                " ▲"
            }
        } else {
            ""
        };
        let mut lbl = Zeroizing::new(String::with_capacity(title.len() + suffix.len()));
        lbl.push_str(title);
        lbl.push_str(suffix);
        let pad_l = if idx == 0 {
            scale_px(16, dpi)
        } else {
            scale_px(10, dpi)
        };
        let txt_rc = rect_xywh(
            col_rc.left + pad_l,
            col_rc.top,
            (rect_w(col_rc) - pad_l - scale_px(10, dpi)).max(16),
            rect_h(col_rc),
        );
        // SAFETY: Caller guarantees `hdc` and `font_section` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                txt_rc,
                lbl.as_str(),
                data.theme.font_section,
                if col == data.sort_col {
                    p.text_primary
                } else {
                    p.text_muted
                },
                align,
            );
        }
    }

    if data.rows.is_empty() {
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            paint_empty_list_state_text(hdc, data);
        }
        return;
    }

    let row_h = scale_px(EXPLORER_LIST_ROW_H, dpi).max(1);
    let vis = usize::try_from((rect_h(r.list_body) / row_h).max(1)).unwrap_or(1);
    let inset_x = scale_px(6, dpi);

    for offset in 0..vis {
        let idx = data.list_scroll + offset;
        let Some(row) = data.rows.get(idx) else { break };
        let y = r.list_body.top + i32::try_from(offset).unwrap_or(0) * row_h;
        if y + row_h > r.list_body.bottom {
            break;
        }
        let row_rc = rect_xywh(
            r.list_body.left + inset_x,
            y + scale_px(2, dpi),
            (rect_w(r.list_body) - inset_x * 2).max(40),
            (row_h - scale_px(4, dpi)).max(20),
        );
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            paint_single_fluent_row_text(hdc, data, row, row_rc);
        }
    }
}

/// Resolves the semantic `26x26` icon glyph and container tint `(icon, bg, fg)` per §3.2 & §6.
#[must_use]
pub const fn row_semantic_icon(row: &ExplorerRow, p: &Palette) -> (FluentIcon, u32, u32) {
    if row.is_dir {
        return (FluentIcon::Folder, p.ic_folder_bg, p.ic_folder_fg);
    }
    match row.badge {
        ExplorerBadge::Tfs2
        | ExplorerBadge::Tfs1
        | ExplorerBadge::SosTfs1
        | ExplorerBadge::Ssp1
        | ExplorerBadge::Age => return (FluentIcon::VaultLock, p.accent_bg, p.accent_text),
        ExplorerBadge::Zip | ExplorerBadge::SevenZ | ExplorerBadge::Tar | ExplorerBadge::Rar => {
            return (FluentIcon::ArchiveBox, p.accent_bg, p.accent_text);
        }
        ExplorerBadge::Folder => return (FluentIcon::Folder, p.ic_folder_bg, p.ic_folder_fg),
        ExplorerBadge::PlainFile => {}
    }
    match row.content_kind {
        ContentKind::Pdf => (FluentIcon::PdfDoc, p.ic_pdf_bg, p.ic_pdf_fg),
        ContentKind::OfficeDocx | ContentKind::OfficeXlsx | ContentKind::OfficePptx => {
            (FluentIcon::DocOffice, p.ic_doc_bg, p.ic_doc_fg)
        }
        ContentKind::Image => (FluentIcon::ImagePhoto, p.ic_img_bg, p.ic_img_fg),
        ContentKind::Audio | ContentKind::Video => {
            (FluentIcon::MediaPlay, p.ic_media_bg, p.ic_media_fg)
        }
        ContentKind::ZipArchive
        | ContentKind::SevenZArchive
        | ContentKind::TarArchive
        | ContentKind::RarArchive => (FluentIcon::ArchiveBox, p.accent_bg, p.accent_text),
        ContentKind::Text | ContentKind::BinaryUnknown => {
            (FluentIcon::TextFile, p.subtle_bg, p.text_muted)
        }
    }
}

fn paint_single_fluent_row_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ExplorerPaintData<'_>,
    row: &ExplorerRow,
    row_rc: RECT,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let cols = data.rects.col_rects;
    let y = row_rc.top;
    let h = rect_h(row_rc);

    if !cols.is_empty() {
        let tile_sz = scale_px(26, dpi);
        let tile_r = f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6));
        let tile_x = row_rc.left + scale_px(10, dpi);
        let tile_rc = rect_xywh(tile_x, y + (h - tile_sz) / 2, tile_sz, tile_sz);
        let (ic, tile_fill, tile_ink) = row_semantic_icon(row, p);
        draw_icon_tile(canvas, ic, tile_rc, tile_fill, tile_ink, tile_r);

        let inner_encrypted = matches!(
            row.source,
            ExplorerRowSource::ArchiveEntry { encryption, .. } if encryption.is_encrypted()
        );
        if inner_encrypted {
            let lock_sz = scale_px(13, dpi);
            let lock_rc = rect_xywh(
                tile_rc.right + scale_px(10, dpi),
                y + (h - lock_sz) / 2,
                lock_sz,
                lock_sz,
            );
            draw_icon(canvas, FluentIcon::VaultLock, lock_rc, p.accent_text);
        }
    }

    if let Some(&c1) = cols.get(1) {
        let pill_h = scale_px(22, dpi);
        let pill_w = (rect_w(c1) - scale_px(20, dpi)).clamp(scale_px(54, dpi), scale_px(94, dpi));
        let pill_rc = rect_xywh(
            c1.left + (rect_w(c1) - pill_w) / 2,
            y + (h - pill_h) / 2,
            pill_w,
            pill_h,
        );
        let (bg, _) = p.banner_colors(row.badge.tone());
        paint_fluent_pill(canvas, pill_rc, bg, None);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_single_fluent_row_text(
    hdc: HDC,
    data: &ExplorerPaintData<'_>,
    row: &ExplorerRow,
    row_rc: RECT,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let cols = data.rects.col_rects;
    let y = row_rc.top;
    let h = rect_h(row_rc);

    if let Some(&c0) = cols.first() {
        let tile_right = row_rc.left + scale_px(10, dpi) + scale_px(26, dpi);
        let mut name_x = tile_right + scale_px(10, dpi);
        let inner_encrypted = matches!(
            row.source,
            ExplorerRowSource::ArchiveEntry { encryption, .. } if encryption.is_encrypted()
        );
        if inner_encrypted {
            name_x += scale_px(13, dpi) + scale_px(5, dpi);
        }
        let name_rc = rect_xywh(name_x, y, (c0.right - name_x - scale_px(8, dpi)).max(24), h);
        // SAFETY: Caller guarantees `hdc` and theme fonts are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                name_rc,
                row.display_name.as_str(),
                if row.is_dir {
                    data.theme.font_section
                } else {
                    data.theme.font_body
                },
                p.text_primary,
                FluentAlign::Left,
            );
        }
    }

    if let Some(&c1) = cols.get(1) {
        let pill_h = scale_px(22, dpi);
        let pill_w = (rect_w(c1) - scale_px(20, dpi)).clamp(scale_px(54, dpi), scale_px(94, dpi));
        let pill_rc = rect_xywh(
            c1.left + (rect_w(c1) - pill_w) / 2,
            y + (h - pill_h) / 2,
            pill_w,
            pill_h,
        );
        let (_, fg) = p.banner_colors(row.badge.tone());
        // SAFETY: Caller guarantees `hdc` and `font_badge` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                pill_rc,
                explorer_ui::badge_label(row.badge, data.theme.lang),
                data.theme.font_badge,
                fg,
                FluentAlign::Center,
            );
        }
    }

    if let Some(&c2) = cols.get(2) {
        if rect_w(c2) > 0 {
            let sz_txt = if row.is_dir {
                String::from("—")
            } else {
                format_bytes(row.size_bytes, data.theme.lang)
            };
            let rc = inset_rect(rect_xywh(c2.left, y, rect_w(c2), h), scale_px(10, dpi), 0);
            // SAFETY: Caller guarantees `hdc` and `font_small` are live.
            unsafe {
                draw_zeroizing_text_single(
                    hdc,
                    rc,
                    &sz_txt,
                    data.theme.font_small,
                    p.text_muted,
                    FluentAlign::Right,
                );
            }
        }
    }

    if let Some(&c3) = cols.get(3) {
        if rect_w(c3) > 0 {
            let ts = format_unix_timestamp_ru(row.modified_unix_secs);
            let rc = inset_rect(rect_xywh(c3.left, y, rect_w(c3), h), scale_px(10, dpi), 0);
            // SAFETY: Caller guarantees `hdc` and `font_small` are live.
            unsafe {
                draw_zeroizing_text_single(
                    hdc,
                    rc,
                    &ts,
                    data.theme.font_small,
                    p.text_muted,
                    FluentAlign::Right,
                );
            }
        }
    }
}

fn paint_empty_list_state_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let body = data.rects.list_body;
    let cx = f32::midpoint(
        f32::from(i16::try_from(body.left).unwrap_or(0)),
        f32::from(i16::try_from(body.right).unwrap_or(0)),
    );
    let cy_i = i32::midpoint(body.top, body.bottom);
    let circle_r = f32::from(i16::try_from(scale_px(24, dpi)).unwrap_or(24));
    let circle_cy = f32::from(i16::try_from(cy_i - scale_px(42, dpi)).unwrap_or(0));
    canvas.fill_circle(cx, circle_cy, circle_r, p.subtle_bg);
    let ic_sz = scale_px(22, dpi);
    let ic_rc = rect_xywh(
        body.left + (rect_w(body) - ic_sz) / 2,
        cy_i - scale_px(42, dpi) - ic_sz / 2,
        ic_sz,
        ic_sz,
    );
    let ic = if data.flag(ExplorerPaintFlags::HAS_ACTIVE_FILTER_OR_SEARCH) {
        FluentIcon::SearchGlass
    } else {
        FluentIcon::Folder
    };
    draw_icon(canvas, ic, ic_rc, p.text_muted);

    if data.flag(ExplorerPaintFlags::HAS_ACTIVE_FILTER_OR_SEARCH) {
        let cta = compute_overlay_cta_rect(body, dpi, false);
        let rad = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
        let st = btn_state_for(false, data.ui.hover == ExplorerHover::EmptyReset);
        let _ = paint_fluent_button_bg(canvas, cta, rad, FluentBtnVariant::Secondary, st, false, p);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_empty_list_state_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let body = data.rects.list_body;
    let cy_i = i32::midpoint(body.top, body.bottom);
    let lang = data.theme.lang;
    let (title, sub) = if data.flag(ExplorerPaintFlags::HAS_ACTIVE_FILTER_OR_SEARCH) {
        (
            explorer_ui::empty_search_title(lang),
            explorer_ui::empty_search_sub(lang),
        )
    } else {
        (
            explorer_ui::empty_dir_title(lang),
            explorer_ui::empty_dir_sub(lang),
        )
    };
    let title_rc = rect_xywh(
        body.left + scale_px(24, dpi),
        cy_i - scale_px(8, dpi),
        (rect_w(body) - scale_px(48, dpi)).max(40),
        scale_px(26, dpi),
    );
    let sub_rc = rect_xywh(
        body.left + scale_px(24, dpi),
        title_rc.bottom + scale_px(4, dpi),
        (rect_w(body) - scale_px(48, dpi)).max(40),
        scale_px(22, dpi),
    );
    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            title_rc,
            title,
            data.theme.font_section,
            p.text_primary,
            FluentAlign::Center,
        );
        draw_zeroizing_text_single(
            hdc,
            sub_rc,
            sub,
            data.theme.font_small,
            p.text_muted,
            FluentAlign::Center,
        );
    }

    if data.flag(ExplorerPaintFlags::HAS_ACTIVE_FILTER_OR_SEARCH) {
        let cta = compute_overlay_cta_rect(body, dpi, false);
        let st = btn_state_for(false, data.ui.hover == ExplorerHover::EmptyReset);
        let fg = resolve_btn_colors(p, FluentBtnVariant::Secondary, st).fg;
        // SAFETY: Caller guarantees `hdc` and `font_section` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                cta,
                explorer_ui::btn_reset_filter(lang),
                data.theme.font_section,
                fg,
                FluentAlign::Center,
            );
        }
    }
}

fn paint_hero_overlay_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ExplorerPaintData<'_>,
    icon: FluentIcon,
) -> u32 {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let body = data.rects.client;
    canvas.fill_rect(body, p.window_bg);

    let cx = f32::midpoint(
        f32::from(i16::try_from(body.left).unwrap_or(0)),
        f32::from(i16::try_from(body.right).unwrap_or(0)),
    );
    let cy_i = i32::midpoint(body.top, body.bottom);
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
    draw_icon(canvas, icon, ic_rc, p.accent_text);

    let cta = compute_overlay_cta_rect(body, dpi, true);
    let rad = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let st = btn_state_for(false, data.ui.hover == ExplorerHover::OverlayCta);
    paint_fluent_button_bg(canvas, cta, rad, FluentBtnVariant::Primary, st, false, p)
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_hero_overlay_text(
    hdc: HDC,
    data: &ExplorerPaintData<'_>,
    title: &str,
    subtitle: &str,
    cta_label: &str,
    cta_fg: u32,
) {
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
    let cta = compute_overlay_cta_rect(body, dpi, true);
    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            title_rc,
            title,
            data.theme.font_title,
            p.text_primary,
            FluentAlign::Center,
        );
        draw_zeroizing_text_single(
            hdc,
            sub_rc,
            subtitle,
            data.theme.font_small,
            p.text_muted,
            FluentAlign::Center,
        );
        draw_zeroizing_text_single(
            hdc,
            cta,
            cta_label,
            data.theme.font_section,
            cta_fg,
            FluentAlign::Center,
        );
    }
}

struct ExplorerStatusMetrics {
    right_txt: String,
    right_rc: RECT,
    left_rc: RECT,
    dot_x: f32,
    dot_y: f32,
    dot_r: f32,
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn compute_explorer_status_metrics(
    hdc: HDC,
    data: &ExplorerPaintData<'_>,
) -> ExplorerStatusMetrics {
    let dpi = data.theme.dpi;
    let lang = data.theme.lang;
    let bar = data.rects.status_bar;
    let pad = scale_px(14, dpi);
    let auto_str = explorer_ui::status_autolock_text(data.auto_lock_rem_secs, lang);
    let ram_part = if data.location.in_archive {
        explorer_ui::status_ram_depth_prefix(
            data.location.ram_budget_used_bytes,
            data.location.archive_nesting_depth,
            lang,
        )
    } else {
        explorer_ui::status_keys_prefix(data.keyring_count, lang)
    };
    let right_txt = format!("{ram_part}VirtualLock • {auto_str}");

    let max_right_w = scale_px(370, dpi).min((rect_w(bar) / 2).max(160));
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
    ExplorerStatusMetrics {
        right_txt,
        right_rc,
        left_rc,
        dot_x,
        dot_y,
        dot_r,
    }
}

fn paint_status_bar_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ExplorerPaintData<'_>,
    m: &ExplorerStatusMetrics,
) {
    let p = &data.theme.palette;
    let bar = data.rects.status_bar;
    canvas.fill_rect(bar, p.card_bg);
    canvas.draw_hline(bar.left, bar.right, bar.top, p.divider);
    canvas.fill_circle(
        m.dot_x,
        m.dot_y,
        m.dot_r,
        if data.flag(ExplorerPaintFlags::CAPTURE_PROTECTED) {
            p.dot_ok
        } else {
            p.dot_warn
        },
    );
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn paint_status_bar_text(hdc: HDC, data: &ExplorerPaintData<'_>, m: &ExplorerStatusMetrics) {
    let p = &data.theme.palette;
    let lang = data.theme.lang;
    let sel_cap = data.rows.get(data.selected_row).map_or(0, |sel| {
        sel.display_name.len() + explorer_ui::badge_label(sel.badge, lang).len() + 32
    });
    let mut left_txt = Zeroizing::new(String::with_capacity(sel_cap + 96));
    left_txt.push_str(&format_objects_count(data.location.row_count, lang));
    if let Some(sel) = data.rows.get(data.selected_row) {
        left_txt.push_str(explorer_ui::status_selected_prefix(lang));
        left_txt.push_str(sel.display_name.as_str());
        left_txt.push_str(" (");
        left_txt.push_str(explorer_ui::badge_label(sel.badge, lang));
        left_txt.push(')');
    }
    if data.flag(ExplorerPaintFlags::AUDIT_RUNNING) {
        left_txt.push_str(explorer_ui::status_auditing_suffix(lang));
    }
    if let Some(cs) = data.clip_rem_secs {
        explorer_ui::push_status_clipboard_suffix(&mut left_txt, cs, lang);
    }

    // SAFETY: Caller guarantees `hdc` and `font_small` are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            m.left_rc,
            left_txt.as_str(),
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

fn paint_create_popover_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let pop = compute_create_popover(data.rects, dpi);
    let card_r = f32::from(i16::try_from(scale_px(10, dpi)).unwrap_or(10));
    let row_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    paint_elevated_card_shell(
        canvas,
        pop.card,
        card_r,
        f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6)),
        p,
    );

    let items = [
        (FluentIcon::TextFile, true),
        (FluentIcon::Folder, false),
        (FluentIcon::ArchiveBox, false),
    ];
    let ic_sz = scale_px(15, dpi);
    for (idx, (ic, has_kbd)) in items.iter().enumerate() {
        let Some(&rc) = pop.rows.get(idx) else { break };
        if data.ui.hover == ExplorerHover::PopoverItem(idx) {
            canvas.fill_rounded_rect(rc, row_r, p.hover_bg);
        }
        let ic_rc = rect_xywh(
            rc.left + scale_px(10, dpi),
            rc.top + (rect_h(rc) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(canvas, *ic, ic_rc, p.accent_text);
        if *has_kbd {
            let kbd_w = scale_px(48, dpi);
            let kbd_rc = rect_xywh(
                rc.right - scale_px(8, dpi) - kbd_w,
                rc.top + scale_px(8, dpi),
                kbd_w,
                rect_h(rc) - scale_px(16, dpi),
            );
            canvas.fill_rounded_rect(
                kbd_rc,
                f32::from(i16::try_from(scale_px(5, dpi)).unwrap_or(5)),
                p.subtle_bg,
            );
        }
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_create_popover_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let lang = data.theme.lang;
    let pop = compute_create_popover(data.rects, dpi);
    let items = [
        (
            explorer_ui::pop_new_txt(lang),
            crate::i18n_gui::kbd_ctrl_n(lang),
        ),
        (explorer_ui::pop_new_folder(lang), ""),
        (explorer_ui::pop_new_zip_vault(lang), ""),
    ];
    let ic_sz = scale_px(15, dpi);
    for (idx, (lbl, kbd)) in items.iter().enumerate() {
        let Some(&rc) = pop.rows.get(idx) else { break };
        let ic_right = rc.left + scale_px(10, dpi) + ic_sz;
        let right_lim = if kbd.is_empty() {
            rc.right - scale_px(10, dpi)
        } else {
            let kbd_w = scale_px(48, dpi);
            let kbd_rc = rect_xywh(
                rc.right - scale_px(8, dpi) - kbd_w,
                rc.top + scale_px(8, dpi),
                kbd_w,
                rect_h(rc) - scale_px(16, dpi),
            );
            // SAFETY: Caller guarantees `hdc` and `font_badge` are live.
            unsafe {
                draw_zeroizing_text_single(
                    hdc,
                    kbd_rc,
                    kbd,
                    data.theme.font_badge,
                    p.text_muted,
                    FluentAlign::Center,
                );
            }
            kbd_rc.left - scale_px(6, dpi)
        };
        let txt_rc = rect_xywh(
            ic_right + scale_px(10, dpi),
            rc.top,
            (right_lim - ic_right - scale_px(10, dpi)).max(24),
            rect_h(rc),
        );
        // SAFETY: Caller guarantees `hdc` and `font_body` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                txt_rc,
                lbl,
                data.theme.font_body,
                p.text_primary,
                FluentAlign::Left,
            );
        }
    }
}

fn paint_security_popover_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let pop = compute_security_popover(data.rects, dpi);
    let card_r = f32::from(i16::try_from(scale_px(10, dpi)).unwrap_or(10));
    paint_elevated_card_shell(
        canvas,
        pop.card,
        card_r,
        f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6)),
        p,
    );

    let wda_fill = if data.flag(ExplorerPaintFlags::CAPTURE_PROTECTED) {
        p.success_bg
    } else {
        p.danger_bg
    };
    paint_fluent_pill(canvas, pop.wda_pill, wda_fill, None);

    paint_popover_switch_row_shapes(
        canvas,
        PopoverSwitchShapeSpec {
            rect: pop.row_curtain,
            icon: FluentIcon::EyeCurtain,
            icon_col: p.accent_text,
            is_on: data.flag(ExplorerPaintFlags::CURTAIN_ENABLED),
            is_warn: false,
            hovered: data.ui.hover == ExplorerHover::PopoverItem(0),
        },
        data.theme,
    );

    let ic_sz = scale_px(15, dpi);
    let clk_rc = rect_xywh(
        pop.row_autolock.left + scale_px(8, dpi),
        pop.row_autolock.top + scale_px(5, dpi),
        ic_sz,
        ic_sz,
    );
    draw_icon(canvas, FluentIcon::ClockLock, clk_rc, p.accent_text);
    for (idx, chip_rc) in pop.autolock_chips.iter().enumerate() {
        let Some(&preset) = AUTOLOCK_PRESETS.get(idx) else {
            break;
        };
        let active = preset == data.auto_lock;
        let hovered = data.ui.hover == ExplorerHover::AutoLockChip(idx);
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

    let shred_on = data.flag(ExplorerPaintFlags::SHRED_ORIGINALS);
    paint_popover_switch_row_shapes(
        canvas,
        PopoverSwitchShapeSpec {
            rect: pop.row_shred,
            icon: FluentIcon::TrashDelete,
            icon_col: if shred_on { p.dot_warn } else { p.text_muted },
            is_on: shred_on,
            is_warn: true,
            hovered: data.ui.hover == ExplorerHover::PopoverItem(1),
        },
        data.theme,
    );

    canvas.draw_hline(
        pop.card.left + scale_px(10, dpi),
        pop.card.right - scale_px(10, dpi),
        pop.div_y,
        p.divider,
    );

    paint_security_popover_action_shapes(canvas, &pop, data);
}

fn paint_security_popover_action_shapes(
    canvas: &mut DibCanvas<'_>,
    pop: &SecurityPopoverRects,
    data: &ExplorerPaintData<'_>,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let ic_sz = scale_px(15, dpi);
    let row_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    let actions = [
        (pop.row_passgen, 2usize, FluentIcon::KeyGen, true, false),
        (
            pop.row_curtain_now,
            3usize,
            FluentIcon::EyeCurtain,
            false,
            false,
        ),
        (pop.row_lock, 4usize, FluentIcon::VaultLock, false, true),
    ];
    for (rc, hover_idx, ic, has_kbd, danger) in actions {
        if data.ui.hover == ExplorerHover::PopoverItem(hover_idx) {
            canvas.fill_rounded_rect(rc, row_r, if danger { p.danger_bg } else { p.hover_bg });
        }
        let ic_rc = rect_xywh(
            rc.left + scale_px(8, dpi),
            rc.top + (rect_h(rc) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(
            canvas,
            ic,
            ic_rc,
            if danger { p.danger_text } else { p.accent_text },
        );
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
unsafe fn paint_security_popover_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let lang = data.theme.lang;
    let pop = compute_security_popover(data.rects, dpi);
    let wda_ok = data.flag(ExplorerPaintFlags::CAPTURE_PROTECTED);
    let wda_ink = if wda_ok {
        p.success_text
    } else {
        p.danger_text
    };
    let wda_lbl = explorer_ui::wda_pill(wda_ok, lang);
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
            explorer_ui::sec_pop_header(lang),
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
        paint_popover_switch_row_text(
            hdc,
            pop.row_curtain,
            explorer_ui::sec_curtain_title(lang),
            explorer_ui::sec_curtain_sub(lang),
            data.theme,
        );
        paint_popover_switch_row_text(
            hdc,
            pop.row_shred,
            explorer_ui::sec_shred_title(lang),
            explorer_ui::sec_shred_sub(lang),
            data.theme,
        );
    }

    let ic_sz = scale_px(15, dpi);
    let clk_right = pop.row_autolock.left + scale_px(8, dpi) + ic_sz;
    let auto_lbl_rc = rect_xywh(
        clk_right + scale_px(8, dpi),
        pop.row_autolock.top + scale_px(2, dpi),
        (pop.row_autolock.right - clk_right - scale_px(12, dpi)).max(40),
        scale_px(22, dpi),
    );
    // SAFETY: Caller guarantees `hdc` and `font_body` are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            auto_lbl_rc,
            explorer_ui::sec_autolock_title(lang),
            data.theme.font_body,
            p.text_primary,
            FluentAlign::Left,
        );
    }
    let chip_labels = explorer_ui::autolock_chip_labels(lang);
    for (idx, chip_rc) in pop.autolock_chips.iter().enumerate() {
        let Some(&preset) = AUTOLOCK_PRESETS.get(idx) else {
            break;
        };
        let fg = if preset == data.auto_lock {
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

    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        paint_security_popover_action_text(hdc, &pop, data);
    }
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_security_popover_action_text(
    hdc: HDC,
    pop: &SecurityPopoverRects,
    data: &ExplorerPaintData<'_>,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let lang = data.theme.lang;
    let ic_sz = scale_px(15, dpi);
    let actions = [
        (
            pop.row_passgen,
            explorer_ui::sec_passgen(lang),
            crate::i18n_gui::kbd_ctrl_g(lang),
            false,
        ),
        (
            pop.row_curtain_now,
            explorer_ui::sec_curtain_now(lang),
            "",
            false,
        ),
        (pop.row_lock, explorer_ui::sec_lock_now(lang), "", true),
    ];
    for (rc, lbl, kbd, danger) in actions {
        let ink = if danger {
            p.danger_text
        } else {
            p.text_primary
        };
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
                ink,
                FluentAlign::Left,
            );
        }
    }
}

#[derive(Clone, Copy)]
struct PopoverSwitchShapeSpec {
    rect: RECT,
    icon: FluentIcon,
    icon_col: u32,
    is_on: bool,
    is_warn: bool,
    hovered: bool,
}

fn paint_popover_switch_row_shapes(
    canvas: &mut DibCanvas<'_>,
    spec: PopoverSwitchShapeSpec,
    theme: &ThemeResources,
) {
    let p = &theme.palette;
    let dpi = theme.dpi;
    let row_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    if spec.hovered {
        canvas.fill_rounded_rect(spec.rect, row_r, p.hover_bg);
    }
    let ic_sz = scale_px(15, dpi);
    let ic_rc = rect_xywh(
        spec.rect.left + scale_px(8, dpi),
        spec.rect.top + (rect_h(spec.rect) - ic_sz) / 2,
        ic_sz,
        ic_sz,
    );
    draw_icon(canvas, spec.icon, ic_rc, spec.icon_col);

    let sw_w = scale_px(36, dpi);
    let sw_h = scale_px(20, dpi);
    let sw_rc = rect_xywh(
        spec.rect.right - scale_px(8, dpi) - sw_w,
        spec.rect.top + (rect_h(spec.rect) - sw_h) / 2,
        sw_w,
        sw_h,
    );
    canvas.draw_toggle_switch(sw_rc, spec.is_on, spec.is_warn, p);
}

/// # Safety
/// `hdc` and `theme` font handles must be live.
unsafe fn paint_popover_switch_row_text(
    hdc: HDC,
    rect: RECT,
    title: &str,
    subtitle: &str,
    theme: &ThemeResources,
) {
    let p = &theme.palette;
    let dpi = theme.dpi;
    let ic_right = rect.left + scale_px(8, dpi) + scale_px(15, dpi);
    let sw_left = rect.right - scale_px(8, dpi) - scale_px(36, dpi);
    let txt_x = ic_right + scale_px(8, dpi);
    let txt_w = (sw_left - txt_x - scale_px(8, dpi)).max(40);
    let half_h = rect_h(rect) / 2;
    let title_rc = rect_xywh(txt_x, rect.top + scale_px(3, dpi), txt_w, half_h);
    let sub_rc = rect_xywh(txt_x, rect.top + half_h - scale_px(1, dpi), txt_w, half_h);
    // SAFETY: Caller guarantees `hdc` and theme fonts are live.
    unsafe {
        draw_zeroizing_text_single(
            hdc,
            title_rc,
            title,
            theme.font_body,
            p.text_primary,
            FluentAlign::Left,
        );
        draw_zeroizing_text_single(
            hdc,
            sub_rc,
            subtitle,
            theme.font_badge,
            p.text_muted,
            FluentAlign::Left,
        );
    }
}

fn paint_more_popover_shapes(canvas: &mut DibCanvas<'_>, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let pop = compute_more_popover(data.rects, dpi);
    let card_r = f32::from(i16::try_from(scale_px(10, dpi)).unwrap_or(10));
    let row_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    paint_elevated_card_shell(
        canvas,
        pop.card,
        card_r,
        f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6)),
        p,
    );

    let items = [
        (FluentIcon::ShieldCheck, false),
        (FluentIcon::SearchGlass, rect_h(data.rects.filter_bar) > 0),
        (
            FluentIcon::SidebarPanel,
            data.flag(ExplorerPaintFlags::TREE_VISIBLE),
        ),
        (FluentIcon::ThemeHalf, false),
    ];
    let ic_sz = scale_px(15, dpi);
    for (idx, (ic, checked)) in items.iter().enumerate() {
        let Some(&rc) = pop.rows.get(idx) else { break };
        if data.ui.hover == ExplorerHover::PopoverItem(idx) {
            canvas.fill_rounded_rect(rc, row_r, p.hover_bg);
        }
        let ic_rc = rect_xywh(
            rc.left + scale_px(10, dpi),
            rc.top + (rect_h(rc) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(canvas, *ic, ic_rc, p.accent_text);
        if *checked {
            let ck_rc = rect_xywh(
                rc.right - scale_px(10, dpi) - ic_sz,
                rc.top + (rect_h(rc) - ic_sz) / 2,
                ic_sz,
                ic_sz,
            );
            draw_icon(canvas, FluentIcon::CheckMark, ck_rc, p.accent_text);
        }
    }
    canvas.draw_hline(
        pop.card.left + scale_px(10, dpi),
        pop.card.right - scale_px(10, dpi),
        pop.div_y,
        p.divider,
    );
}

/// # Safety
/// `hdc` and `data.theme.font_small` must be live.
unsafe fn paint_more_popover_text(hdc: HDC, data: &ExplorerPaintData<'_>) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let lang = data.theme.lang;
    let pop = compute_more_popover(data.rects, dpi);
    let audit_running = data.flag(ExplorerPaintFlags::AUDIT_RUNNING);
    let audit_lbl = explorer_ui::more_audit_label(audit_running, lang);
    let theme_lbl = explorer_ui::more_theme_label(data.theme.mode, lang);
    let items = [
        (audit_lbl, false),
        (
            explorer_ui::more_filters(lang),
            rect_h(data.rects.filter_bar) > 0,
        ),
        (
            explorer_ui::more_tree(lang),
            data.flag(ExplorerPaintFlags::TREE_VISIBLE),
        ),
        (theme_lbl, false),
    ];
    let ic_sz = scale_px(15, dpi);
    for (idx, (lbl, checked)) in items.iter().enumerate() {
        let Some(&rc) = pop.rows.get(idx) else { break };
        let ic_right = rc.left + scale_px(10, dpi) + ic_sz;
        let right_lim = if *checked {
            rc.right - scale_px(10, dpi) - ic_sz - scale_px(6, dpi)
        } else {
            rc.right - scale_px(10, dpi)
        };
        let txt_rc = rect_xywh(
            ic_right + scale_px(10, dpi),
            rc.top,
            (right_lim - ic_right - scale_px(10, dpi)).max(24),
            rect_h(rc),
        );
        // SAFETY: Caller guarantees `hdc` and `font_small` are live.
        unsafe {
            draw_zeroizing_text_single(
                hdc,
                txt_rc,
                lbl,
                data.theme.font_small,
                p.text_primary,
                FluentAlign::Left,
            );
        }
    }
}

fn paint_context_menu_shapes(
    canvas: &mut DibCanvas<'_>,
    data: &ExplorerPaintData<'_>,
    cm: ExplorerContextMenu,
) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let cmr = compute_context_menu(data.rects.client, cm.anchor_x, cm.anchor_y, dpi);
    let card_r = f32::from(i16::try_from(scale_px(10, dpi)).unwrap_or(10));
    let row_r = f32::from(i16::try_from(scale_px(7, dpi)).unwrap_or(7));
    paint_elevated_card_shell(
        canvas,
        cmr.card,
        card_r,
        f32::from(i16::try_from(scale_px(6, dpi)).unwrap_or(6)),
        p,
    );

    let items = [
        (FluentIcon::Folder, true, false),
        (FluentIcon::DownloadExtract, false, false),
        (FluentIcon::PencilRename, true, false),
        (FluentIcon::ShieldCheck, false, false),
        (FluentIcon::TrashDelete, true, true),
    ];
    let ic_sz = scale_px(15, dpi);
    for (idx, (ic, has_kbd, danger)) in items.iter().enumerate() {
        let Some(&rc) = cmr.rows.get(idx) else { break };
        let enabled = context_menu_row_enabled(data, idx);
        let hovered = data.ui.hover == ExplorerHover::ContextItem(idx);
        if enabled && hovered {
            canvas.fill_rounded_rect(rc, row_r, if *danger { p.danger_bg } else { p.hover_bg });
        }
        let ic_col = if !enabled {
            p.disabled_text
        } else if *danger {
            p.danger_text
        } else {
            p.accent_text
        };
        let ic_rc = rect_xywh(
            rc.left + scale_px(10, dpi),
            rc.top + (rect_h(rc) - ic_sz) / 2,
            ic_sz,
            ic_sz,
        );
        draw_icon(canvas, *ic, ic_rc, ic_col);
        if *has_kbd {
            let kw = scale_px(48, dpi);
            let krc = rect_xywh(
                rc.right - scale_px(8, dpi) - kw,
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
    canvas.draw_hline(
        cmr.card.left + scale_px(10, dpi),
        cmr.card.right - scale_px(10, dpi),
        cmr.div_y,
        p.divider,
    );
}

/// # Safety
/// `hdc` and `data.theme` font handles must be live.
unsafe fn paint_context_menu_text(hdc: HDC, data: &ExplorerPaintData<'_>, cm: ExplorerContextMenu) {
    let p = &data.theme.palette;
    let dpi = data.theme.dpi;
    let lang = data.theme.lang;
    let cmr = compute_context_menu(data.rects.client, cm.anchor_x, cm.anchor_y, dpi);
    let items = [
        (
            explorer_ui::ctx_open_ram(lang),
            crate::i18n_gui::kbd_enter(lang),
            false,
        ),
        (explorer_ui::ctx_extract(lang), "", false),
        (explorer_ui::cmd_rename(lang), "F2", false),
        (explorer_ui::ctx_audit(lang), "", false),
        (
            explorer_ui::ctx_delete(lang),
            crate::i18n_gui::kbd_del(lang),
            true,
        ),
    ];
    let ic_sz = scale_px(15, dpi);
    for (idx, (lbl, kbd, danger)) in items.iter().enumerate() {
        let Some(&rc) = cmr.rows.get(idx) else { break };
        let enabled = context_menu_row_enabled(data, idx);
        let ink = if !enabled {
            p.disabled_text
        } else if *danger {
            p.danger_text
        } else {
            p.text_primary
        };
        let ic_right = rc.left + scale_px(10, dpi) + ic_sz;
        let right_lim = if kbd.is_empty() {
            rc.right - scale_px(10, dpi)
        } else {
            let kw = scale_px(48, dpi);
            let krc = rect_xywh(
                rc.right - scale_px(8, dpi) - kw,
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
                    if enabled {
                        p.text_muted
                    } else {
                        p.disabled_text
                    },
                    FluentAlign::Center,
                );
            }
            krc.left - scale_px(6, dpi)
        };
        let trc = rect_xywh(
            ic_right + scale_px(10, dpi),
            rc.top,
            (right_lim - ic_right - scale_px(10, dpi)).max(24),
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
    use crate::state::ThemeMode;

    #[test]
    fn explorer_fluent_layout_non_overlapping_and_popovers_contained_across_dpis() {
        for dpi in [96u32, 120, 144, 168, 192] {
            for (lw, lh) in [
                (FLUENT_EXPLORER_MIN_W, FLUENT_EXPLORER_MIN_H),
                (800, 600),
                (920, 600),
                (FLUENT_EXPLORER_DEF_W, FLUENT_EXPLORER_DEF_H),
            ] {
                let cw = scale_px(lw, dpi);
                let ch = scale_px(lh, dpi);
                let rects = compute_fluent_explorer_rects(
                    cw,
                    ch,
                    dpi,
                    ExplorerLayoutInput::new(
                        ExplorerLayoutInput::TREE_VISIBLE
                            | ExplorerLayoutInput::FILTER_STRIP_OPEN
                            | ExplorerLayoutInput::BANNER_VISIBLE
                            | ExplorerLayoutInput::BANNER_DISMISSIBLE
                            | ExplorerLayoutInput::SHRED_ORIGINALS,
                    ),
                );
                // Row 1 non-overlap
                assert!(rects.btn_tree.right < rects.breadcrumb_track.left);
                assert!(rects.breadcrumb_track.right < rects.search_box.left);
                assert!(rects.search_box.right <= cw);
                // Row 2 clusters: 2-row stacked below 950 logical px, single-row >= 950 logical px
                if lw < 950 {
                    assert!(
                        rects.btn_delete.bottom < rects.btn_security.top
                            && rects.btn_delete.right <= cw,
                        "Compact Row 2 clusters overlap at {lw}x{lh}@{dpi}"
                    );
                } else {
                    assert!(
                        rects.btn_delete.right < rects.btn_security.left,
                        "Row 2 clusters overlap at {lw}x{lh}@{dpi}: delete.right={} >= security.left={}",
                        rects.btn_delete.right,
                        rects.btn_security.left
                    );
                }
                assert!(rects.btn_close.right <= cw);

                // All popovers & context menu fit strictly within client bounds
                let p_create = compute_create_popover(&rects, dpi);
                let p_sec = compute_security_popover(&rects, dpi);
                let p_more = compute_more_popover(&rects, dpi);
                let cm = compute_context_menu(rects.client, cw - 10, ch - 10, dpi);
                for (name, card) in [
                    ("create", p_create.card),
                    ("security", p_sec.card),
                    ("more", p_more.card),
                    ("context", cm.card),
                ] {
                    assert!(
                        card.left >= 0 && card.top >= 0 && card.right <= cw && card.bottom <= ch,
                        "popover {name} escaped client at {lw}x{lh}@{dpi}"
                    );
                }
            }
        }
    }

    fn make_synthetic_explorer_data<'a>(
        theme: &'a ThemeResources,
        rects: &'a FluentExplorerRects,
        ui: &'a ExplorerFluentUi,
        crumbs: &'a [BreadcrumbLayoutItem],
        crumb_labels: &'a [(&'a str, bool)],
        flags_bits: u32,
    ) -> ExplorerPaintData<'a> {
        ExplorerPaintData {
            theme,
            rects,
            ui,
            breadcrumbs: crumbs,
            breadcrumb_labels: crumb_labels,
            tree_nodes: &[],
            tree_scroll: 0,
            rows: &[],
            list_scroll: 0,
            selected_row: 0,
            sort_col: SortColumn::Name,
            search_query: "",
            active_filter: FileTypeFilter::All,
            auto_lock: ExplorerAutoLockPreset::Min5,
            auto_lock_rem_secs: Some(300),
            clip_rem_secs: None,
            banner_tone: BannerTone::Neutral,
            banner_text: "",
            location: ExplorerLocationSummary {
                in_archive: false,
                archive_format: None,
                archive_nesting_depth: 0,
                is_plain_archive: false,
                outer_container: None,
                row_count: 0,
                tree_node_count: 0,
                breadcrumb_count: 1,
                ram_budget_used_bytes: 0,
            },
            keyring_count: 1,
            flags: ExplorerPaintFlags::new(flags_bits),
        }
    }

    #[test]
    fn kb10_02_busy_blocks_all_pointer_clicks_and_hover_except_btn_close() {
        let theme = ThemeResources::new(ThemeMode::Dark, 96);
        let rects = compute_fluent_explorer_rects(
            FLUENT_EXPLORER_DEF_W,
            FLUENT_EXPLORER_DEF_H,
            96,
            ExplorerLayoutInput::new(
                ExplorerLayoutInput::TREE_VISIBLE | ExplorerLayoutInput::FILTER_STRIP_OPEN,
            ),
        );
        let crumbs = [BreadcrumbLayoutItem {
            segment_index: Some(0),
            click_index: 0,
            rect: rect_xywh(
                rects.breadcrumb_track.left + 4,
                rects.breadcrumb_track.top + 4,
                80,
                24,
            ),
        }];
        let crumb_labels = [("Vault", false)];
        let ui_ro = ExplorerFluentUi {
            popover: ExplorerPopover::Security,
            context_menu: Some(ExplorerContextMenu {
                anchor_x: rects.list_body.left + 60,
                anchor_y: rects.list_body.top + 40,
                row_idx: 0,
            }),
            hover: ExplorerHover::None,
            dismissed_info_banner: Zeroizing::new(String::new()),
        };
        let data = make_synthetic_explorer_data(
            &theme,
            &rects,
            &ui_ro,
            &crumbs,
            &crumb_labels,
            ExplorerPaintFlags::BUSY | ExplorerPaintFlags::TREE_VISIBLE,
        );

        let center = |r: RECT| ((r.left + r.right) / 2, (r.top + r.bottom) / 2);

        // btn_close remains interactive so user can cancel the background worker.
        let (cx, cy) = center(rects.btn_close);
        assert_eq!(
            hit_test_explorer_hover(&data, cx, cy),
            ExplorerHover::CmdClose
        );
        let mut ui = ExplorerFluentUi {
            popover: ExplorerPopover::Security,
            context_menu: None,
            hover: ExplorerHover::None,
            dismissed_info_banner: Zeroizing::new(String::new()),
        };
        assert_eq!(
            dispatch_explorer_pointer_click(&data, &mut ui, cx, cy, false),
            ExplorerUiAction::Command(explorer_cmd::BTN_PANIC_CLOSE)
        );
        assert!(!ui.has_popup());

        // Every other clickable region must be blocked (no hover, no mutation action).
        let blocked_rects = [
            crumbs[0].rect,
            rects.btn_back,
            rects.btn_up,
            rects.btn_tree,
            rects.search_box,
            rects.btn_create,
            rects.btn_add_files,
            rects.btn_extract,
            rects.btn_rename,
            rects.btn_delete,
            rects.btn_security,
            rects.btn_more,
            rects.filter_chips[0],
            rects.col_rects[0],
            rects.tree_body,
            rects.list_body,
        ];
        for rc in blocked_rects {
            let (px, py) = center(rc);
            assert_eq!(hit_test_explorer_hover(&data, px, py), ExplorerHover::None);
            let mut ui_mut = ExplorerFluentUi {
                popover: ExplorerPopover::More,
                context_menu: ui_ro.context_menu,
                hover: ExplorerHover::None,
                dismissed_info_banner: Zeroizing::new(String::new()),
            };
            assert_eq!(
                dispatch_explorer_pointer_click(&data, &mut ui_mut, px, py, true),
                ExplorerUiAction::None
            );
            assert!(!ui_mut.has_popup());
        }
    }

    #[test]
    fn kb10_05_context_menu_gates_disabled_extract_rename_delete_rows() {
        let theme = ThemeResources::new(ThemeMode::Dark, 96);
        let rects = compute_fluent_explorer_rects(
            FLUENT_EXPLORER_DEF_W,
            FLUENT_EXPLORER_DEF_H,
            96,
            ExplorerLayoutInput::new(ExplorerLayoutInput::TREE_VISIBLE),
        );
        let cm = ExplorerContextMenu {
            anchor_x: rects.list_body.left + 80,
            anchor_y: rects.list_body.top + 60,
            row_idx: 1,
        };
        let cmr = compute_context_menu(rects.client, cm.anchor_x, cm.anchor_y, 96);
        let center = |r: RECT| ((r.left + r.right) / 2, (r.top + r.bottom) / 2);

        // Case 1: Folder row (CAN_EXTRACT = false, CAN_RENAME = true, CAN_DELETE = true).
        let ui_folder = ExplorerFluentUi {
            popover: ExplorerPopover::None,
            context_menu: Some(cm),
            hover: ExplorerHover::None,
            dismissed_info_banner: Zeroizing::new(String::new()),
        };
        let data_folder = make_synthetic_explorer_data(
            &theme,
            &rects,
            &ui_folder,
            &[],
            &[],
            ExplorerPaintFlags::CAN_RENAME | ExplorerPaintFlags::CAN_DELETE,
        );
        let (ex, ey) = center(cmr.rows[1]);
        assert_eq!(
            hit_test_explorer_hover(&data_folder, ex, ey),
            ExplorerHover::None,
            "Disabled Extract row on Folder must not show hover highlight"
        );
        let mut ui_mut = ExplorerFluentUi {
            popover: ExplorerPopover::None,
            context_menu: Some(cm),
            hover: ExplorerHover::None,
            dismissed_info_banner: Zeroizing::new(String::new()),
        };
        assert_eq!(
            dispatch_explorer_pointer_click(&data_folder, &mut ui_mut, ex, ey, false),
            ExplorerUiAction::None,
            "Clicking disabled Extract row on Folder must be a no-op"
        );
        assert!(ui_mut.context_menu.is_some());

        // Case 2: Read-only archive entry (CAN_EXTRACT = true, CAN_RENAME = false, CAN_DELETE = false).
        let data_ro = make_synthetic_explorer_data(
            &theme,
            &rects,
            &ui_folder,
            &[],
            &[],
            ExplorerPaintFlags::CAN_EXTRACT,
        );
        for disabled_idx in [2usize, 4usize] {
            let (dx, dy) = center(cmr.rows[disabled_idx]);
            assert_eq!(
                hit_test_explorer_hover(&data_ro, dx, dy),
                ExplorerHover::None
            );
            let mut ui_ro_mut = ExplorerFluentUi {
                popover: ExplorerPopover::None,
                context_menu: Some(cm),
                hover: ExplorerHover::None,
                dismissed_info_banner: Zeroizing::new(String::new()),
            };
            assert_eq!(
                dispatch_explorer_pointer_click(&data_ro, &mut ui_ro_mut, dx, dy, false),
                ExplorerUiAction::None
            );
        }
        // Enabled Extract row on read-only archive entry still dispatches BTN_EXTRACT.
        let mut ui_ok = ExplorerFluentUi {
            popover: ExplorerPopover::None,
            context_menu: Some(cm),
            hover: ExplorerHover::None,
            dismissed_info_banner: Zeroizing::new(String::new()),
        };
        assert_eq!(
            dispatch_explorer_pointer_click(&data_ro, &mut ui_ok, ex, ey, false),
            ExplorerUiAction::Command(explorer_cmd::BTN_EXTRACT)
        );
        assert!(ui_ok.context_menu.is_none());
    }
}
