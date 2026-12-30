use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, SelectObject,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ, RGBQUAD, SRCCOPY,
};
use zeroize::Zeroize;

use crate::theme::Palette;

/// Extracts `(r, g, b)` from a Win32 `COLORREF` (`0x00BB_GGRR`).
#[must_use]
pub const fn colorref_to_rgb(color: u32) -> (u8, u8, u8) {
    let red = (color & 0xFF) as u8;
    let green = ((color >> 8) & 0xFF) as u8;
    let blue = ((color >> 16) & 0xFF) as u8;
    (red, green, blue)
}

/// Converts a floating-point `[0.0, 1.0]` coverage into an 8-bit alpha byte without truncation lints.
#[must_use]
fn cov_to_u8(cov: f32) -> u8 {
    if !cov.is_finite() || cov <= 0.0 {
        return 0;
    }
    if cov >= 1.0 {
        return 255;
    }
    let scaled = cov.mul_add(255.0, 0.5).clamp(0.0, 255.0);
    rounded_unit_u8(scaled)
}

#[must_use]
fn rounded_unit_u8(val: f32) -> u8 {
    let mut lo: u8 = 0;
    let mut hi: u8 = 255;
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if f32::from(mid) <= val {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Converts a bounded signed pixel coordinate `f32` to `i32` via floor without float cast warnings.
#[must_use]
fn floor_i32(val: f32, min_bound: i32, max_bound: i32) -> i32 {
    if !val.is_finite() || val <= i32_to_f32(min_bound) {
        return min_bound;
    }
    if val >= i32_to_f32(max_bound) {
        return max_bound;
    }
    let mut lo = min_bound;
    let mut hi = max_bound;
    while lo < hi {
        let mid = lo + (hi - lo + 1) / 2;
        if i32_to_f32(mid) <= val {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

/// Converts a bounded signed pixel coordinate `f32` to `i32` via ceil without float cast warnings.
#[must_use]
fn ceil_i32(val: f32, min_bound: i32, max_bound: i32) -> i32 {
    if !val.is_finite() || val <= i32_to_f32(min_bound) {
        return min_bound;
    }
    if val >= i32_to_f32(max_bound) {
        return max_bound;
    }
    let mut lo = min_bound;
    let mut hi = max_bound;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if i32_to_f32(mid) >= val {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

/// Lossless `i32 -> f32` for UI coordinates (`|x| <= 16_777_216`).
#[must_use]
fn i32_to_f32(val: i32) -> f32 {
    let hi = i16::try_from(val >> 16).unwrap_or(0);
    let lo = u16::try_from(val & 0xFFFF).unwrap_or(0);
    f32::from(hi).mul_add(65_536.0, f32::from(lo))
}

/// Lossless `usize -> f32` for small UI dimensions (`<= 16_777_216`).
#[must_use]
fn usize_to_f32(val: usize) -> f32 {
    i32_to_f32(i32::try_from(val).unwrap_or(0))
}

/// Circular arc parameters for [`DibCanvas::draw_aa_arc`].
#[derive(Debug, Clone, Copy)]
pub struct ArcSpec {
    pub cx: f32,
    pub cy: f32,
    pub radius: f32,
    pub start_rad: f32,
    pub end_rad: f32,
    pub thickness: f32,
}

/// Pure-Rust software anti-aliased 2D renderer targeting a top-down 32-bpp BGRA `CreateDIBSection`.
///
/// Designed for the Two-Phase Paint Pipeline (`DESIGN-SPEC-V2.2-FLUENT` §5.1):
/// 1. Phase A: pure-Rust SDF rounded rects, hairlines, pills, shadows, switches, icons into `bits`.
/// 2. Phase B: Win32 GDI `ClearType` text directly onto the same `HDC`.
/// 3. Phase C: `BitBlt` to window `HDC`, immediately `.zeroize()` the DIB pixel buffer on drop.
pub struct DibCanvas<'a> {
    bits: &'a mut [u8],
    width: usize,
    height: usize,
    width_i32: i32,
    height_i32: i32,
}

impl<'a> DibCanvas<'a> {
    /// Wraps an existing top-down 32-bpp BGRA pixel buffer of `width * height * 4` bytes.
    #[must_use]
    pub fn new(bits: &'a mut [u8], width: usize, height: usize) -> Self {
        let width_i32 = i32::try_from(width).unwrap_or(0);
        let height_i32 = i32::try_from(height).unwrap_or(0);
        Self {
            bits,
            width,
            height,
            width_i32,
            height_i32,
        }
    }

    #[must_use]
    pub const fn width(&self) -> usize {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> usize {
        self.height
    }

    /// Fills the entire canvas with an opaque Win32 `COLORREF`.
    pub fn clear(&mut self, color: u32) {
        let (red, green, blue) = colorref_to_rgb(color);
        let px = [blue, green, red, 255];
        for chunk in self.bits.as_chunks_mut::<4>().0 {
            *chunk = px;
        }
    }

    /// Alpha-blends a Win32 `COLORREF` onto pixel `(px, py)` with straight 8-bit `alpha`.
    pub fn blend_pixel(&mut self, px: i32, py: i32, color: u32, alpha: u8) {
        let (red, green, blue) = colorref_to_rgb(color);
        self.blend_pixel_rgba(px, py, [red, green, blue, alpha]);
    }

    /// Alpha-blends an `[r, g, b, a]` pixel onto `(px, py)` using integer sRGB blending.
    pub fn blend_pixel_rgba(&mut self, px: i32, py: i32, rgba: [u8; 4]) {
        let [red, green, blue, alpha] = rgba;
        if alpha == 0 || px < 0 || py < 0 || px >= self.width_i32 || py >= self.height_i32 {
            return;
        }
        let Ok(xu) = usize::try_from(px) else {
            return;
        };
        let Ok(yu) = usize::try_from(py) else {
            return;
        };
        let Some(off) = yu
            .checked_mul(self.width)
            .and_then(|row| row.checked_add(xu))
            .and_then(|idx| idx.checked_mul(4))
        else {
            return;
        };
        let Some(dst) = self.bits.get_mut(off..off + 4) else {
            return;
        };
        if alpha == 255 {
            dst.copy_from_slice(&[blue, green, red, 255]);
            return;
        }
        let a16 = u16::from(alpha);
        let inv = 255u16 - a16;
        let db = u16::from(dst.first().copied().unwrap_or(0));
        let dg = u16::from(dst.get(1).copied().unwrap_or(0));
        let dr = u16::from(dst.get(2).copied().unwrap_or(0));
        let out_b = u8::try_from((u16::from(blue) * a16 + db * inv + 127) / 255).unwrap_or(blue);
        let out_g = u8::try_from((u16::from(green) * a16 + dg * inv + 127) / 255).unwrap_or(green);
        let out_r = u8::try_from((u16::from(red) * a16 + dr * inv + 127) / 255).unwrap_or(red);
        dst.copy_from_slice(&[out_b, out_g, out_r, 255]);
    }

    /// Fills an opaque axis-aligned rectangle clipped to canvas bounds.
    pub fn fill_rect(&mut self, rect: RECT, color: u32) {
        let left = rect.left.clamp(0, self.width_i32);
        let top = rect.top.clamp(0, self.height_i32);
        let right = rect.right.clamp(0, self.width_i32);
        let bottom = rect.bottom.clamp(0, self.height_i32);
        if left >= right || top >= bottom {
            return;
        }
        let (red, green, blue) = colorref_to_rgb(color);
        let px = [blue, green, red, 255];
        let Ok(x0u) = usize::try_from(left) else {
            return;
        };
        let Ok(x1u) = usize::try_from(right) else {
            return;
        };
        let Ok(y0u) = usize::try_from(top) else {
            return;
        };
        let Ok(y1u) = usize::try_from(bottom) else {
            return;
        };
        for row_y in y0u..y1u {
            let row_start = (row_y * self.width + x0u) * 4;
            let row_end = (row_y * self.width + x1u) * 4;
            if let Some(row) = self.bits.get_mut(row_start..row_end) {
                for chunk in row.as_chunks_mut::<4>().0 {
                    *chunk = px;
                }
            }
        }
    }

    /// Fills a translucent rectangle (`rgba = [r, g, b, a]`), ideal for modal backdrops/scrims.
    pub fn fill_alpha_rect(&mut self, rect: RECT, rgba: [u8; 4]) {
        if rgba[3] == 0 {
            return;
        }
        let left = rect.left.clamp(0, self.width_i32);
        let top = rect.top.clamp(0, self.height_i32);
        let right = rect.right.clamp(0, self.width_i32);
        let bottom = rect.bottom.clamp(0, self.height_i32);
        if left >= right || top >= bottom {
            return;
        }
        for py in top..bottom {
            for px in left..right {
                self.blend_pixel_rgba(px, py, rgba);
            }
        }
    }

    /// Draws a 1 px crisp horizontal hairline from `x0` to `x1` (exclusive) at `y`.
    pub fn draw_hline(&mut self, x0: i32, x1: i32, y: i32, color: u32) {
        self.fill_rect(
            RECT {
                left: x0,
                top: y,
                right: x1,
                bottom: y + 1,
            },
            color,
        );
    }

    /// Draws a 1 px crisp vertical hairline from `y0` to `y1` (exclusive) at `x`.
    pub fn draw_vline(&mut self, x: i32, y0: i32, y1: i32, color: u32) {
        self.fill_rect(
            RECT {
                left: x,
                top: y0,
                right: x + 1,
                bottom: y1,
            },
            color,
        );
    }

    /// Renders an anti-aliased rounded rectangle using exact corner SDF coverage + fast interior fill.
    pub fn fill_rounded_rect(&mut self, rect: RECT, radius: f32, fill: u32) {
        let w = rect.right - rect.left;
        let h = rect.bottom - rect.top;
        if w <= 0 || h <= 0 {
            return;
        }
        let max_r = i32_to_f32(w.min(h)) * 0.5;
        let rad = radius.clamp(0.0, max_r);
        if rad <= 0.5 {
            self.fill_rect(rect, fill);
            return;
        }

        let clip_l = rect.left.clamp(0, self.width_i32);
        let clip_t = rect.top.clamp(0, self.height_i32);
        let clip_r = rect.right.clamp(0, self.width_i32);
        let clip_b = rect.bottom.clamp(0, self.height_i32);
        if clip_l >= clip_r || clip_t >= clip_b {
            return;
        }

        let cx = f32::midpoint(i32_to_f32(rect.left), i32_to_f32(rect.right));
        let cy = f32::midpoint(i32_to_f32(rect.top), i32_to_f32(rect.bottom));
        let half_w = i32_to_f32(w).mul_add(0.5, -rad);
        let half_h = i32_to_f32(h).mul_add(0.5, -rad);

        let r_ceil = ceil_i32(rad + 1.0, 0, w.max(h));
        let band_top = (rect.top + r_ceil).clamp(clip_t, clip_b);
        let band_bot = (rect.bottom - r_ceil).clamp(band_top, clip_b);
        let span_l = (rect.left + r_ceil).clamp(clip_l, clip_r);
        let span_r = (rect.right - r_ceil).clamp(span_l, clip_r);

        if band_top < band_bot {
            self.fill_rect(
                RECT {
                    left: clip_l,
                    top: band_top,
                    right: clip_r,
                    bottom: band_bot,
                },
                fill,
            );
        }

        for py_i in (clip_t..band_top).chain(band_bot..clip_b) {
            if span_l < span_r {
                self.fill_rect(
                    RECT {
                        left: span_l,
                        top: py_i,
                        right: span_r,
                        bottom: py_i + 1,
                    },
                    fill,
                );
            }
            let py = i32_to_f32(py_i) + 0.5;
            for px_i in (clip_l..span_l).chain(span_r..clip_r) {
                let px = i32_to_f32(px_i) + 0.5;
                let dist = rounded_box_sdf(px - cx, py - cy, half_w, half_h, rad);
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px_i, py_i, fill, cov_to_u8(cov));
                }
            }
        }
    }

    /// Renders an anti-aliased rounded rectangle with a smooth crisp border in a single SDF pass.
    pub fn fill_bordered_rounded_rect(
        &mut self,
        rect: RECT,
        radius: f32,
        fill: u32,
        border: u32,
        stroke_px: f32,
    ) {
        let w = rect.right - rect.left;
        let h = rect.bottom - rect.top;
        if w <= 0 || h <= 0 {
            return;
        }
        let stroke = stroke_px.max(0.0);
        if stroke <= 0.01 {
            self.fill_rounded_rect(rect, radius, fill);
            return;
        }
        let max_r = i32_to_f32(w.min(h)) * 0.5;
        let rad = radius.clamp(0.0, max_r);

        let clip_l = rect.left.clamp(0, self.width_i32);
        let clip_t = rect.top.clamp(0, self.height_i32);
        let clip_r = rect.right.clamp(0, self.width_i32);
        let clip_b = rect.bottom.clamp(0, self.height_i32);
        if clip_l >= clip_r || clip_t >= clip_b {
            return;
        }

        let cx = f32::midpoint(i32_to_f32(rect.left), i32_to_f32(rect.right));
        let cy = f32::midpoint(i32_to_f32(rect.top), i32_to_f32(rect.bottom));
        let half_w = i32_to_f32(w).mul_add(0.5, -rad);
        let half_h = i32_to_f32(h).mul_add(0.5, -rad);

        let margin = ceil_i32(rad.max(stroke) + 2.0, 1, w.max(h));
        let mid_l = (rect.left + margin).clamp(clip_l, clip_r);
        let mid_r = (rect.right - margin).clamp(mid_l, clip_r);
        let mid_t = (rect.top + margin).clamp(clip_t, clip_b);
        let mid_b = (rect.bottom - margin).clamp(mid_t, clip_b);

        if mid_l < mid_r && mid_t < mid_b {
            self.fill_rect(
                RECT {
                    left: mid_l,
                    top: mid_t,
                    right: mid_r,
                    bottom: mid_b,
                },
                fill,
            );
        }

        let (fr, fg, fb) = colorref_to_rgb(fill);
        let (br, bg, bb) = colorref_to_rgb(border);

        for py_i in clip_t..clip_b {
            let py = i32_to_f32(py_i) + 0.5;
            let in_core_y = py_i >= mid_t && py_i < mid_b;
            let x_ranges: [(i32, i32); 2] = if in_core_y && mid_l < mid_r {
                [(clip_l, mid_l), (mid_r, clip_r)]
            } else {
                [(clip_l, clip_r), (clip_r, clip_r)]
            };
            for (rx0, rx1) in x_ranges {
                for px_i in rx0..rx1 {
                    let px = i32_to_f32(px_i) + 0.5;
                    let dist = rounded_box_sdf(px - cx, py - cy, half_w, half_h, rad);
                    let outer_cov = (0.5 - dist).clamp(0.0, 1.0);
                    if outer_cov <= 0.0 {
                        continue;
                    }
                    let inner_cov = (0.5 - (dist + stroke)).clamp(0.0, 1.0);
                    if inner_cov >= 1.0 {
                        self.blend_pixel_rgba(px_i, py_i, [fr, fg, fb, 255]);
                    } else if inner_cov <= 0.0 {
                        self.blend_pixel_rgba(px_i, py_i, [br, bg, bb, cov_to_u8(outer_cov)]);
                    } else {
                        let t = inner_cov;
                        let inv_t = 1.0 - t;
                        let r_mix =
                            cov_to_u8(f32::from(br).mul_add(inv_t, f32::from(fr) * t) / 255.0);
                        let g_mix =
                            cov_to_u8(f32::from(bg).mul_add(inv_t, f32::from(fg) * t) / 255.0);
                        let b_mix =
                            cov_to_u8(f32::from(bb).mul_add(inv_t, f32::from(fb) * t) / 255.0);
                        self.blend_pixel_rgba(
                            px_i,
                            py_i,
                            [r_mix, g_mix, b_mix, cov_to_u8(outer_cov)],
                        );
                    }
                }
            }
        }
    }

    /// Strokes a rounded rectangle outline (for keyboard focus rings) without touching the interior.
    pub fn stroke_rounded_rect(&mut self, rect: RECT, radius: f32, border: u32, stroke_px: f32) {
        let w = rect.right - rect.left;
        let h = rect.bottom - rect.top;
        if w <= 0 || h <= 0 || stroke_px <= 0.01 {
            return;
        }
        let max_r = i32_to_f32(w.min(h)) * 0.5;
        let rad = radius.clamp(0.0, max_r);
        let clip_l = rect.left.clamp(0, self.width_i32);
        let clip_t = rect.top.clamp(0, self.height_i32);
        let clip_r = rect.right.clamp(0, self.width_i32);
        let clip_b = rect.bottom.clamp(0, self.height_i32);
        let cx = f32::midpoint(i32_to_f32(rect.left), i32_to_f32(rect.right));
        let cy = f32::midpoint(i32_to_f32(rect.top), i32_to_f32(rect.bottom));
        let half_w = i32_to_f32(w).mul_add(0.5, -rad);
        let half_h = i32_to_f32(h).mul_add(0.5, -rad);

        let margin = ceil_i32(rad.max(stroke_px) + 2.0, 1, w.max(h));
        let mid_l = (rect.left + margin).clamp(clip_l, clip_r);
        let mid_r = (rect.right - margin).clamp(mid_l, clip_r);
        let mid_t = (rect.top + margin).clamp(clip_t, clip_b);
        let mid_b = (rect.bottom - margin).clamp(mid_t, clip_b);

        for py_i in clip_t..clip_b {
            let py = i32_to_f32(py_i) + 0.5;
            let in_core_y = py_i >= mid_t && py_i < mid_b;
            let x_ranges: [(i32, i32); 2] = if in_core_y && mid_l < mid_r {
                [(clip_l, mid_l), (mid_r, clip_r)]
            } else {
                [(clip_l, clip_r), (clip_r, clip_r)]
            };
            for (rx0, rx1) in x_ranges {
                for px_i in rx0..rx1 {
                    let px = i32_to_f32(px_i) + 0.5;
                    let dist = rounded_box_sdf(px - cx, py - cy, half_w, half_h, rad);
                    let outer_cov = (0.5 - dist).clamp(0.0, 1.0);
                    let inner_cov = (0.5 - (dist + stroke_px)).clamp(0.0, 1.0);
                    let ring_cov = (outer_cov - inner_cov).clamp(0.0, 1.0);
                    if ring_cov > 0.0 {
                        self.blend_pixel(px_i, py_i, border, cov_to_u8(ring_cov));
                    }
                }
            }
        }
    }

    /// Draws a soft feathered drop shadow around `card_rect` (for popovers, context menus, modals).
    pub fn draw_soft_shadow(
        &mut self,
        card_rect: RECT,
        radius: f32,
        spread_px: f32,
        y_offset: f32,
        shadow_rgba: [u8; 4],
    ) {
        let [sr, sg, sb, base_alpha] = shadow_rgba;
        if base_alpha == 0 || spread_px <= 0.5 {
            return;
        }
        let w = card_rect.right - card_rect.left;
        let h = card_rect.bottom - card_rect.top;
        if w <= 0 || h <= 0 {
            return;
        }
        let pad = ceil_i32(spread_px + 2.0, 1, 64);
        let y_off_i = ceil_i32(y_offset.abs(), 0, 32);
        let clip_l = (card_rect.left - pad).clamp(0, self.width_i32);
        let clip_t = (card_rect.top - pad).clamp(0, self.height_i32);
        let clip_r = (card_rect.right + pad).clamp(0, self.width_i32);
        let clip_b = (card_rect.bottom + pad + y_off_i).clamp(0, self.height_i32);

        let max_r = i32_to_f32(w.min(h)) * 0.5;
        let rad = radius.clamp(0.0, max_r);
        let cx = f32::midpoint(i32_to_f32(card_rect.left), i32_to_f32(card_rect.right));
        let cy = f32::midpoint(i32_to_f32(card_rect.top), i32_to_f32(card_rect.bottom)) + y_offset;
        let half_w = i32_to_f32(w).mul_add(0.5, -rad);
        let half_h = i32_to_f32(h).mul_add(0.5, -rad);
        let base_a = f32::from(base_alpha) / 255.0;

        let skip_l = (card_rect.left + ceil_i32(rad + 1.0, 0, w)).clamp(clip_l, clip_r);
        let skip_r = (card_rect.right - ceil_i32(rad + 1.0, 0, w)).clamp(skip_l, clip_r);
        let skip_t = (card_rect.top + ceil_i32(rad + 1.0, 0, h)).clamp(clip_t, clip_b);
        let skip_b = (card_rect.bottom - ceil_i32(rad + 1.0, 0, h)).clamp(skip_t, clip_b);

        for py_i in clip_t..clip_b {
            let py = i32_to_f32(py_i) + 0.5;
            let in_skip_y = py_i >= skip_t && py_i < skip_b;
            let ranges: [(i32, i32); 2] = if in_skip_y && skip_l < skip_r {
                [(clip_l, skip_l), (skip_r, clip_r)]
            } else {
                [(clip_l, clip_r), (clip_r, clip_r)]
            };
            for (rx0, rx1) in ranges {
                for px_i in rx0..rx1 {
                    let px = i32_to_f32(px_i) + 0.5;
                    let dist = rounded_box_sdf(px - cx, py - cy, half_w, half_h, rad);
                    if dist >= spread_px {
                        continue;
                    }
                    let falloff = if dist <= 0.0 {
                        1.0
                    } else {
                        let t = (1.0 - dist / spread_px).clamp(0.0, 1.0);
                        t * t
                    };
                    let alpha = cov_to_u8(base_a * falloff);
                    if alpha > 0 {
                        self.blend_pixel_rgba(px_i, py_i, [sr, sg, sb, alpha]);
                    }
                }
            }
        }
    }

    /// Draws an anti-aliased filled circle centered at `(cx, cy)` with radius `r`.
    pub fn fill_circle(&mut self, cx: f32, cy: f32, radius: f32, color: u32) {
        if radius <= 0.0 {
            return;
        }
        let min_x = floor_i32(cx - radius - 1.0, 0, self.width_i32);
        let min_y = floor_i32(cy - radius - 1.0, 0, self.height_i32);
        let max_x = ceil_i32(cx + radius + 1.0, 0, self.width_i32);
        let max_y = ceil_i32(cy + radius + 1.0, 0, self.height_i32);
        for py_i in min_y..max_y {
            let dy = (i32_to_f32(py_i) + 0.5) - cy;
            for px_i in min_x..max_x {
                let dx = (i32_to_f32(px_i) + 0.5) - cx;
                let dist = dx.hypot(dy) - radius;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px_i, py_i, color, cov_to_u8(cov));
                }
            }
        }
    }

    /// Draws an anti-aliased stroked circle ring centered at `(cx, cy)` with `radius` and `stroke`.
    pub fn stroke_circle(&mut self, cx: f32, cy: f32, radius: f32, stroke: f32, color: u32) {
        if radius <= 0.0 || stroke <= 0.0 {
            return;
        }
        let half_s = stroke * 0.5;
        let outer = radius + half_s;
        let min_x = floor_i32(cx - outer - 1.0, 0, self.width_i32);
        let min_y = floor_i32(cy - outer - 1.0, 0, self.height_i32);
        let max_x = ceil_i32(cx + outer + 1.0, 0, self.width_i32);
        let max_y = ceil_i32(cy + outer + 1.0, 0, self.height_i32);
        for py_i in min_y..max_y {
            let dy = (i32_to_f32(py_i) + 0.5) - cy;
            for px_i in min_x..max_x {
                let dx = (i32_to_f32(px_i) + 0.5) - cx;
                let dist = (dx.hypot(dy) - radius).abs() - half_s;
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px_i, py_i, color, cov_to_u8(cov));
                }
            }
        }
    }

    /// Draws an anti-aliased round-capped line segment using exact capsule SDF.
    pub fn draw_aa_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, thickness: f32, color: u32) {
        let half_t = (thickness * 0.5).max(0.4);
        let min_x = floor_i32(x0.min(x1) - half_t - 1.0, 0, self.width_i32);
        let max_x = ceil_i32(x0.max(x1) + half_t + 1.0, 0, self.width_i32);
        let min_y = floor_i32(y0.min(y1) - half_t - 1.0, 0, self.height_i32);
        let max_y = ceil_i32(y0.max(y1) + half_t + 1.0, 0, self.height_i32);

        let vx = x1 - x0;
        let vy = y1 - y0;
        let len_sq = vy.mul_add(vy, vx * vx);

        for py_i in min_y..max_y {
            let py = i32_to_f32(py_i) + 0.5;
            for px_i in min_x..max_x {
                let px = i32_to_f32(px_i) + 0.5;
                let dist = if len_sq <= 1e-6 {
                    (px - x0).hypot(py - y0) - half_t
                } else {
                    let dot = (py - y0).mul_add(vy, (px - x0) * vx);
                    let t = (dot / len_sq).clamp(0.0, 1.0);
                    let proj_x = t.mul_add(vx, x0);
                    let proj_y = t.mul_add(vy, y0);
                    (px - proj_x).hypot(py - proj_y) - half_t
                };
                let cov = (0.5 - dist).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px_i, py_i, color, cov_to_u8(cov));
                }
            }
        }
    }

    /// Draws an anti-aliased multi-segment polyline (optionally closed) with smooth round joins.
    pub fn draw_aa_polyline(
        &mut self,
        pts: &[(f32, f32)],
        thickness: f32,
        closed: bool,
        color: u32,
    ) {
        if pts.len() < 2 {
            return;
        }
        let half_t = (thickness * 0.5).max(0.4);
        let mut bx0 = f32::INFINITY;
        let mut by0 = f32::INFINITY;
        let mut bx1 = f32::NEG_INFINITY;
        let mut by1 = f32::NEG_INFINITY;
        for &(px, py) in pts {
            bx0 = bx0.min(px);
            by0 = by0.min(py);
            bx1 = bx1.max(px);
            by1 = by1.max(py);
        }
        let min_x = floor_i32(bx0 - half_t - 1.0, 0, self.width_i32);
        let max_x = ceil_i32(bx1 + half_t + 1.0, 0, self.width_i32);
        let min_y = floor_i32(by0 - half_t - 1.0, 0, self.height_i32);
        let max_y = ceil_i32(by1 + half_t + 1.0, 0, self.height_i32);

        let seg_count = if closed { pts.len() } else { pts.len() - 1 };

        for py_i in min_y..max_y {
            let py = i32_to_f32(py_i) + 0.5;
            for px_i in min_x..max_x {
                let px = i32_to_f32(px_i) + 0.5;
                let mut best = f32::INFINITY;
                for idx in 0..seg_count {
                    let Some(&(ax, ay)) = pts.get(idx) else {
                        continue;
                    };
                    let Some(&(bx, by)) = pts.get((idx + 1) % pts.len()) else {
                        continue;
                    };
                    let seg_d = point_segment_dist(px, py, ax, ay, bx, by);
                    if seg_d < best {
                        best = seg_d;
                    }
                }
                let cov = (0.5 - (best - half_t)).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px_i, py_i, color, cov_to_u8(cov));
                }
            }
        }
    }

    /// Draws an anti-aliased circular arc specified by `spec`.
    pub fn draw_aa_arc(&mut self, spec: ArcSpec, color: u32) {
        let span = (spec.end_rad - spec.start_rad).abs();
        if spec.radius <= 0.1 || span <= 1e-4 {
            return;
        }
        let steps: usize = 14;
        let mut pts = Vec::with_capacity(steps + 1);
        for step in 0..=steps {
            let t = usize_to_f32(step) / usize_to_f32(steps);
            let ang = (spec.end_rad - spec.start_rad).mul_add(t, spec.start_rad);
            pts.push((
                spec.radius.mul_add(ang.cos(), spec.cx),
                spec.radius.mul_add(ang.sin(), spec.cy),
            ));
        }
        self.draw_aa_polyline(&pts, spec.thickness, false, color);
    }

    /// Draws a smooth anti-aliased filled triangle (for play glyphs, sort indicators, chevrons).
    pub fn fill_triangle(&mut self, p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), color: u32) {
        let min_x = floor_i32(p0.0.min(p1.0).min(p2.0) - 1.0, 0, self.width_i32);
        let max_x = ceil_i32(p0.0.max(p1.0).max(p2.0) + 1.0, 0, self.width_i32);
        let min_y = floor_i32(p0.1.min(p1.1).min(p2.1) - 1.0, 0, self.height_i32);
        let max_y = ceil_i32(p0.1.max(p1.1).max(p2.1) + 1.0, 0, self.height_i32);

        let area = (p1.1 - p0.1).mul_add(-(p2.0 - p0.0), (p1.0 - p0.0) * (p2.1 - p0.1));
        if area.abs() <= 1e-5 {
            return;
        }
        let sign = if area > 0.0 { 1.0 } else { -1.0 };

        for py_i in min_y..max_y {
            let py = i32_to_f32(py_i) + 0.5;
            for px_i in min_x..max_x {
                let px = i32_to_f32(px_i) + 0.5;
                let s0 = signed_edge_dist(px, py, p0, p1) * sign;
                let s1 = signed_edge_dist(px, py, p1, p2) * sign;
                let s2 = signed_edge_dist(px, py, p2, p0) * sign;
                let inside_dist = s0.min(s1).min(s2);
                let cov = (inside_dist + 0.5).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px_i, py_i, color, cov_to_u8(cov));
                }
            }
        }
    }

    /// Draws a Windows 11 Fluent pill toggle switch (`36x20` logical px proportion).
    pub fn draw_toggle_switch(
        &mut self,
        rect: RECT,
        is_on: bool,
        is_warn: bool,
        palette: &Palette,
    ) {
        let w = rect.right - rect.left;
        let h = rect.bottom - rect.top;
        if w < 10 || h < 8 {
            return;
        }
        let rad = i32_to_f32(h) * 0.5;
        let track_color = if is_on {
            if is_warn {
                palette.dot_warn
            } else {
                palette.accent
            }
        } else {
            palette.switch_off_track
        };
        self.fill_rounded_rect(rect, rad, track_color);

        let thumb_r = (i32_to_f32(h) * 0.35).max(3.0);
        let inset = i32_to_f32(h) * 0.5;
        let cx = if is_on {
            i32_to_f32(rect.right) - inset
        } else {
            i32_to_f32(rect.left) + inset
        };
        let cy = f32::midpoint(i32_to_f32(rect.top), i32_to_f32(rect.bottom));
        self.fill_circle(cx, cy, thumb_r, palette.toggle_thumb_color(track_color));
    }

    /// Draws a crisp Fluent rounded checkbox (`5 px` radius proportion) with anti-aliased checkmark.
    pub fn draw_checkbox(&mut self, rect: RECT, checked: bool, hovered: bool, palette: &Palette) {
        let box_w = rect.right - rect.left;
        let box_h = rect.bottom - rect.top;
        if box_w < 8 || box_h < 8 {
            return;
        }
        let rad = (i32_to_f32(box_w.min(box_h)) * 0.25).clamp(3.0, 6.0);
        if checked {
            let fill = if hovered {
                palette.accent_hover
            } else {
                palette.accent
            };
            self.fill_rounded_rect(rect, rad, fill);
            let wf = i32_to_f32(box_w);
            let hf = i32_to_f32(box_h);
            let ox = i32_to_f32(rect.left);
            let oy = i32_to_f32(rect.top);
            let stroke = (wf.min(hf) * 0.13).max(1.5);
            self.draw_aa_polyline(
                &[
                    (wf.mul_add(0.24, ox), hf.mul_add(0.52, oy)),
                    (wf.mul_add(0.44, ox), hf.mul_add(0.72, oy)),
                    (wf.mul_add(0.77, ox), hf.mul_add(0.30, oy)),
                ],
                stroke,
                false,
                palette.text_on_accent,
            );
        } else {
            let bg = if hovered {
                palette.hover_bg
            } else {
                palette.input_bg
            };
            let border = if hovered {
                palette.accent
            } else {
                palette.border_strong
            };
            self.fill_bordered_rounded_rect(rect, rad, bg, border, 1.35);
        }
    }

    /// Blits a non-premultiplied RGBA image (`src_w x src_h`) into `dst` using smooth area-box /
    /// bilinear resampling with premultiplied alpha blending (zero edge halo on Light & Dark).
    pub fn blit_rgba_scaled(&mut self, dst: RECT, src_w: u32, src_h: u32, src_rgba: &[u8]) {
        let dst_w = dst.right - dst.left;
        let dst_h = dst.bottom - dst.top;
        if dst_w <= 0 || dst_h <= 0 || src_w == 0 || src_h == 0 {
            return;
        }
        let Ok(src_cols) = usize::try_from(src_w) else {
            return;
        };
        let Ok(src_rows) = usize::try_from(src_h) else {
            return;
        };
        if src_rgba.len() < src_cols.saturating_mul(src_rows).saturating_mul(4) {
            return;
        }

        let clip_l = dst.left.clamp(0, self.width_i32);
        let clip_t = dst.top.clamp(0, self.height_i32);
        let clip_r = dst.right.clamp(0, self.width_i32);
        let clip_b = dst.bottom.clamp(0, self.height_i32);
        if clip_l >= clip_r || clip_t >= clip_b {
            return;
        }

        let src_cols_f = usize_to_f32(src_cols);
        let src_rows_f = usize_to_f32(src_rows);
        let dst_cols_f = i32_to_f32(dst_w);
        let dst_rows_f = i32_to_f32(dst_h);
        let src_cols_i = i32::try_from(src_cols).unwrap_or(0);
        let src_rows_i = i32::try_from(src_rows).unwrap_or(0);

        for py_i in clip_t..clip_b {
            let sy0 = i32_to_f32(py_i - dst.top) * src_rows_f / dst_rows_f;
            let sy1 = i32_to_f32(py_i - dst.top + 1) * src_rows_f / dst_rows_f;
            let iy0 = floor_i32(sy0, 0, src_rows_i - 1);
            let iy1 = ceil_i32(sy1, iy0 + 1, src_rows_i);
            for px_i in clip_l..clip_r {
                let sx0 = i32_to_f32(px_i - dst.left) * src_cols_f / dst_cols_f;
                let sx1 = i32_to_f32(px_i - dst.left + 1) * src_cols_f / dst_cols_f;
                let ix0 = floor_i32(sx0, 0, src_cols_i - 1);
                let ix1 = ceil_i32(sx1, ix0 + 1, src_cols_i);

                let mut sum_r = 0.0f32;
                let mut sum_g = 0.0f32;
                let mut sum_b = 0.0f32;
                let mut sum_a = 0.0f32;
                let mut sum_w = 0.0f32;

                for sy in iy0..iy1 {
                    let wy = (i32_to_f32(sy + 1).min(sy1) - i32_to_f32(sy).max(sy0)).max(0.0);
                    if wy <= 0.0 {
                        continue;
                    }
                    let Ok(syu) = usize::try_from(sy) else {
                        continue;
                    };
                    for sx in ix0..ix1 {
                        let wx = (i32_to_f32(sx + 1).min(sx1) - i32_to_f32(sx).max(sx0)).max(0.0);
                        if wx <= 0.0 {
                            continue;
                        }
                        let Ok(sxu) = usize::try_from(sx) else {
                            continue;
                        };
                        let off = (syu * src_cols + sxu) * 4;
                        let Some(px) = src_rgba.get(off..off + 4) else {
                            continue;
                        };
                        let w_cell = wx * wy;
                        let a_val = f32::from(px.get(3).copied().unwrap_or(0)) / 255.0;
                        let wa = w_cell * a_val;
                        sum_r = (f32::from(px.first().copied().unwrap_or(0)) / 255.0)
                            .mul_add(wa, sum_r);
                        sum_g =
                            (f32::from(px.get(1).copied().unwrap_or(0)) / 255.0).mul_add(wa, sum_g);
                        sum_b =
                            (f32::from(px.get(2).copied().unwrap_or(0)) / 255.0).mul_add(wa, sum_b);
                        sum_a += wa;
                        sum_w += w_cell;
                    }
                }

                if sum_w > 0.0 && sum_a > 1e-4 {
                    let out_a = (sum_a / sum_w).clamp(0.0, 1.0);
                    let out_r = cov_to_u8(sum_r / sum_a);
                    let out_g = cov_to_u8(sum_g / sum_a);
                    let out_b = cov_to_u8(sum_b / sum_a);
                    self.blend_pixel_rgba(px_i, py_i, [out_r, out_g, out_b, cov_to_u8(out_a)]);
                }
            }
        }
    }
}

/// Exact signed distance from `(px, py)` to a centered rounded box with inner half-extents `(bx, by)`
/// and corner radius `r`. Negative inside, positive outside.
#[must_use]
fn rounded_box_sdf(px: f32, py: f32, bx: f32, by: f32, rad: f32) -> f32 {
    let qx = px.abs() - bx;
    let qy = py.abs() - by;
    let outside = qx.max(0.0).hypot(qy.max(0.0));
    let inside = qx.max(qy).min(0.0);
    outside + inside - rad
}

#[must_use]
fn point_segment_dist(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let len_sq = vy.mul_add(vy, vx * vx);
    if len_sq <= 1e-6 {
        return (px - ax).hypot(py - ay);
    }
    let dot = (py - ay).mul_add(vy, (px - ax) * vx);
    let t = (dot / len_sq).clamp(0.0, 1.0);
    (px - t.mul_add(vx, ax)).hypot(py - t.mul_add(vy, ay))
}

#[must_use]
fn signed_edge_dist(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let ex = b.0 - a.0;
    let ey = b.1 - a.1;
    let len = ex.hypot(ey);
    if len <= 1e-6 {
        return -10.0;
    }
    (py - a.1).mul_add(-ex, (px - a.0) * ey) / len
}

/// RAII 32-bpp top-down Win32 DIB surface that deterministically zeroizes its entire pixel buffer
/// on `Drop` before releasing GDI handles (`DESIGN-SPEC-V2.2-FLUENT` §5.1).
pub struct ScrubbedDib {
    mem_dc: HDC,
    hbmp: HBITMAP,
    old_bmp: HGDIOBJ,
    bits: *mut u8,
    byte_len: usize,
    width: i32,
    height: i32,
    gdi_dirty: bool,
}

impl ScrubbedDib {
    /// Allocates a new 32-bpp top-down DIB compatible with `reference_hdc`.
    ///
    /// # Safety
    /// `reference_hdc` must be either null (screen DC) or a valid live Win32 `HDC`.
    #[must_use]
    pub unsafe fn new(reference_hdc: HDC, width: i32, height: i32) -> Option<Self> {
        if width <= 0 || height <= 0 {
            return None;
        }
        let w_u = usize::try_from(width).ok()?;
        let h_u = usize::try_from(height).ok()?;
        let byte_len = w_u.checked_mul(h_u)?.checked_mul(4)?;

        // SAFETY: Creates a memory DC compatible with `reference_hdc` (or screen if null).
        let mem_dc = unsafe { CreateCompatibleDC(reference_hdc) };
        if mem_dc.is_null() {
            return None;
        }

        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: u32::try_from(core::mem::size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
                biWidth: width,
                biHeight: -height,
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
        // SAFETY: Allocates a 32-bpp top-down DIB owned by `Self` and freed in `Drop`.
        let hbmp = unsafe {
            CreateDIBSection(
                mem_dc,
                ptr::from_ref(&bmi),
                DIB_RGB_COLORS,
                ptr::from_mut(&mut raw_bits),
                ptr::null_mut(),
                0,
            )
        };
        if hbmp.is_null() || raw_bits.is_null() {
            if !hbmp.is_null() {
                // SAFETY: Release partially created bitmap handle.
                unsafe {
                    let _ = DeleteObject(hbmp.cast());
                }
            }
            // SAFETY: Release created memory DC.
            unsafe {
                let _ = DeleteDC(mem_dc);
            }
            return None;
        }

        // SAFETY: Selects `hbmp` into `mem_dc`; restored in `Drop` before `DeleteObject`.
        let old_bmp = unsafe { SelectObject(mem_dc, hbmp.cast()) };
        if old_bmp.is_null() || old_bmp == (-1isize) as HGDIOBJ {
            // SAFETY: Releases owned bitmap and memory DC cleanly on `SelectObject` failure (`BLK10-EXT-18`).
            unsafe {
                let _ = DeleteObject(hbmp.cast());
                let _ = DeleteDC(mem_dc);
            }
            return None;
        }
        Some(Self {
            mem_dc,
            hbmp,
            old_bmp,
            bits: raw_bits.cast::<u8>(),
            byte_len,
            width,
            height,
            gdi_dirty: false,
        })
    }

    /// Returns a pure-Rust anti-aliased `DibCanvas` mutably borrowing this DIB's BGRA pixel slice.
    /// Automatically invokes `GdiFlush()` if any prior GDI draw touched `hdc()` (`BLK10-EXT-01`).
    #[must_use]
    pub fn canvas(&mut self) -> DibCanvas<'_> {
        if self.gdi_dirty {
            Self::flush_gdi();
            self.gdi_dirty = false;
        }
        let w = usize::try_from(self.width).unwrap_or(0);
        let h = usize::try_from(self.height).unwrap_or(0);
        // SAFETY: `CreateDIBSection` guarantees `self.bits` is valid for `self.byte_len` bytes
        // for the entire lifetime of `self.hbmp` (until `Drop`), and Rust's `&mut self` borrow
        // forbids simultaneous GDI access via `hdc(&mut self)`.
        let slice = unsafe { core::slice::from_raw_parts_mut(self.bits, self.byte_len) };
        DibCanvas::new(slice, w, h)
    }

    /// Flushes pending Win32 GDI operations before subsequent direct DIB pixel writes.
    pub fn flush_gdi() {
        // SAFETY: `GdiFlush` flushes the calling thread's GDI batch queue cleanly.
        unsafe {
            let _ = GdiFlush();
        }
    }

    /// Returns the GDI memory DC for Phase B `ClearType` text drawing, marking the DIB dirty so
    /// any subsequent CPU pixel access (`canvas()` / `pixels()`) flushes GDI first (`BLK10-EXT-01`).
    #[must_use]
    pub const fn hdc(&mut self) -> HDC {
        self.gdi_dirty = true;
        self.mem_dc
    }

    /// Returns the raw pixel slice (e.g., for test verification or screenshot capture), flushing
    /// any pending GDI draws first (`BLK10-EXT-01`).
    #[must_use]
    pub fn pixels(&mut self) -> &[u8] {
        if self.gdi_dirty {
            Self::flush_gdi();
            self.gdi_dirty = false;
        }
        // SAFETY: `self.bits` is valid for `self.byte_len` bytes until `Drop`.
        unsafe { core::slice::from_raw_parts(self.bits, self.byte_len) }
    }

    /// Returns a mutable raw BGRA pixel slice, flushing any pending GDI draws first (`CRT6-M2`).
    #[must_use]
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        if self.gdi_dirty {
            Self::flush_gdi();
            self.gdi_dirty = false;
        }
        // SAFETY: `self.bits` is valid for `self.byte_len` bytes until `Drop` and `&mut self`
        // prevents aliasing GDI access.
        unsafe { core::slice::from_raw_parts_mut(self.bits, self.byte_len) }
    }

    #[must_use]
    pub const fn width(&self) -> i32 {
        self.width
    }

    #[must_use]
    pub const fn height(&self) -> i32 {
        self.height
    }

    /// Presents the rendered DIB to `target_hdc` at `(dst_x, dst_y)` via `BitBlt(SRCCOPY)`.
    ///
    /// # Safety
    /// `target_hdc` must be either null (no-op) or a valid live Win32 `HDC`.
    pub unsafe fn present_to(&self, target_hdc: HDC, dst_x: i32, dst_y: i32) {
        if target_hdc.is_null() {
            return;
        }
        // SAFETY: Both DCs are valid and dimensions match the allocated DIB.
        unsafe {
            let _ = BitBlt(
                target_hdc,
                dst_x,
                dst_y,
                self.width,
                self.height,
                self.mem_dc,
                0,
                0,
                SRCCOPY,
            );
        }
    }
}

impl Drop for ScrubbedDib {
    fn drop(&mut self) {
        // Flush any pending batched Win32 GDI operations before zeroizing DIB pixels (`KB-10-03`).
        Self::flush_gdi();
        if !self.bits.is_null() && self.byte_len > 0 {
            // SAFETY: Zeroizes the entire DIB pixel buffer before freeing GDI handles.
            unsafe {
                core::slice::from_raw_parts_mut(self.bits, self.byte_len).zeroize();
            }
        }
        // SAFETY: Restores original bitmap, then frees owned `HBITMAP` and `HDC`.
        unsafe {
            if !self.old_bmp.is_null() {
                let _ = SelectObject(self.mem_dc, self.old_bmp);
            }
            let _ = DeleteObject(self.hbmp.cast());
            let _ = DeleteDC(self.mem_dc);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ThemeMode;

    #[test]
    fn rounded_rect_antialiases_corners_and_preserves_opaque_center() {
        let mut buf = vec![0u8; 64 * 64 * 4];
        let p = Palette::for_mode(ThemeMode::Light);
        let mut canvas = DibCanvas::new(&mut buf, 64, 64);
        canvas.clear(p.window_bg);
        canvas.fill_bordered_rounded_rect(
            RECT {
                left: 8,
                top: 8,
                right: 56,
                bottom: 56,
            },
            10.0,
            p.card_bg,
            p.border_strong,
            1.0,
        );

        let (wr, wg, wb) = colorref_to_rgb(p.window_bg);
        let corner_off = (8 * 64 + 8) * 4;
        assert_eq!(
            buf.get(corner_off..corner_off + 4),
            Some(&[wb, wg, wr, 255][..])
        );

        let (cr, cg, cb) = colorref_to_rgb(p.card_bg);
        let center_off = (32 * 64 + 32) * 4;
        assert_eq!(
            buf.get(center_off..center_off + 4),
            Some(&[cb, cg, cr, 255][..])
        );
    }

    #[test]
    fn toggle_switch_and_shadow_render_within_bounds_without_panicking() {
        let mut buf = vec![0u8; 80 * 48 * 4];
        let p = Palette::for_mode(ThemeMode::Dark);
        let mut canvas = DibCanvas::new(&mut buf, 80, 48);
        canvas.clear(p.window_bg);
        let card = RECT {
            left: 10,
            top: 8,
            right: 70,
            bottom: 40,
        };
        canvas.draw_soft_shadow(card, 10.0, 5.0, 2.0, p.shadow_rgba);
        canvas.fill_rounded_rect(card, 10.0, p.card_elev_bg);
        canvas.draw_toggle_switch(
            RECT {
                left: 20,
                top: 14,
                right: 56,
                bottom: 34,
            },
            true,
            false,
            &p,
        );
        assert!(buf.as_chunks::<4>().0.iter().all(|px| px[3] == 255));
    }
}
