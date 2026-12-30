use std::f32::consts::PI;

use windows_sys::Win32::Foundation::RECT;

use crate::fluent_dib::{ArcSpec, DibCanvas};

/// Crisp `24x24` logical viewBox Fluent vector icons (`DESIGN-SPEC-V2.2-FLUENT` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FluentIcon {
    ShieldCheck,
    Folder,
    VaultLock,
    ArchiveBox,
    TextFile,
    DocOffice,
    PdfDoc,
    ImagePhoto,
    MediaPlay,
    ArrowLeft,
    ArrowRight,
    ArrowUp,
    ChevronDown,
    SidebarPanel,
    SearchGlass,
    Plus,
    UploadAdd,
    DownloadExtract,
    PencilRename,
    TrashDelete,
    MoreDots,
    CloseX,
    EyeCurtain,
    ClockLock,
    KeyGen,
    WarningTri,
    ThemeHalf,
    CheckMark,
    Globe,
}

/// Draws a tinted rounded square icon tile (`26x26 px` logical) with centered vector glyph.
pub fn draw_icon_tile(
    canvas: &mut DibCanvas<'_>,
    icon: FluentIcon,
    tile_rect: RECT,
    bg: u32,
    fg: u32,
    radius: f32,
) {
    canvas.fill_rounded_rect(tile_rect, radius, bg);
    let w = tile_rect.right - tile_rect.left;
    let h = tile_rect.bottom - tile_rect.top;
    let inset_x = (w * 20) / 100;
    let inset_y = (h * 20) / 100;
    let glyph_rect = RECT {
        left: tile_rect.left + inset_x,
        top: tile_rect.top + inset_y,
        right: tile_rect.right - inset_x,
        bottom: tile_rect.bottom - inset_y,
    };
    draw_icon(canvas, icon, glyph_rect, fg);
}

struct IconCtx<'a, 'b> {
    canvas: &'a mut DibCanvas<'b>,
    ox: f32,
    oy: f32,
    scale: f32,
    stroke: f32,
    color: u32,
}

impl IconCtx<'_, '_> {
    const fn pt(&self, vx: f32, vy: f32) -> (f32, f32) {
        (
            vx.mul_add(self.scale, self.ox),
            vy.mul_add(self.scale, self.oy),
        )
    }

    fn line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32) {
        let (ax, ay) = self.pt(x0, y0);
        let (bx, by) = self.pt(x1, y1);
        self.canvas
            .draw_aa_line(ax, ay, bx, by, self.stroke, self.color);
    }

    fn poly(&mut self, pts: &[(f32, f32)], closed: bool) {
        let mapped: Vec<(f32, f32)> = pts.iter().map(|&(vx, vy)| self.pt(vx, vy)).collect();
        self.canvas
            .draw_aa_polyline(&mapped, self.stroke, closed, self.color);
    }

    fn circle(&mut self, cx: f32, cy: f32, rad: f32) {
        let (px, py) = self.pt(cx, cy);
        self.canvas
            .stroke_circle(px, py, rad * self.scale, self.stroke, self.color);
    }

    fn dot(&mut self, cx: f32, cy: f32, rad: f32) {
        let (px, py) = self.pt(cx, cy);
        self.canvas
            .fill_circle(px, py, rad * self.scale, self.color);
    }

    fn arc(&mut self, cx: f32, cy: f32, rad: f32, start_rad: f32, end_rad: f32) {
        let (px, py) = self.pt(cx, cy);
        self.canvas.draw_aa_arc(
            ArcSpec {
                cx: px,
                cy: py,
                radius: rad * self.scale,
                start_rad,
                end_rad,
                thickness: self.stroke,
            },
            self.color,
        );
    }

    fn rounded_box(&mut self, bx: f32, by: f32, bw: f32, bh: f32, corner: f32) {
        let rad = corner.min(bw * 0.5).min(bh * 0.5);
        let mut pts = Vec::with_capacity(28);
        let corners = [
            (bx + bw - rad, by + rad, -PI * 0.5, 0.0),
            (bx + bw - rad, by + bh - rad, 0.0, PI * 0.5),
            (bx + rad, by + bh - rad, PI * 0.5, PI),
            (bx + rad, by + rad, PI, PI * 1.5),
        ];
        for (ccx, ccy, a0, a1) in corners {
            for step in 0..=4u8 {
                let frac = f32::from(step) / 4.0;
                let ang = (a1 - a0).mul_add(frac, a0);
                pts.push(self.pt(rad.mul_add(ang.cos(), ccx), rad.mul_add(ang.sin(), ccy)));
            }
        }
        self.canvas
            .draw_aa_polyline(&pts, self.stroke, true, self.color);
    }

    fn tri(&mut self, p0: (f32, f32), p1: (f32, f32), p2: (f32, f32)) {
        let a = self.pt(p0.0, p0.1);
        let b = self.pt(p1.0, p1.1);
        let c = self.pt(p2.0, p2.1);
        self.canvas.fill_triangle(a, b, c, self.color);
    }
}

/// Renders a crisp `24x24` viewBox vector icon centered inside `rect` with `1.65` logical stroke.
pub fn draw_icon(canvas: &mut DibCanvas<'_>, icon: FluentIcon, rect: RECT, color: u32) {
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    let side = w.min(h);
    if side < 6 {
        return;
    }
    let side_f = f32::from(i16::try_from(side).unwrap_or(16));
    let scale = side_f / 24.0;
    let left_f = f32::from(i16::try_from(rect.left).unwrap_or(0));
    let top_f = f32::from(i16::try_from(rect.top).unwrap_or(0));
    let w_f = f32::from(i16::try_from(w).unwrap_or(16));
    let h_f = f32::from(i16::try_from(h).unwrap_or(16));
    let ox = (w_f - side_f).mul_add(0.5, left_f);
    let oy = (h_f - side_f).mul_add(0.5, top_f);
    let stroke = (1.65 * scale).max(1.15);

    let mut ctx = IconCtx {
        canvas,
        ox,
        oy,
        scale,
        stroke,
        color,
    };
    dispatch_icon_draw(&mut ctx, icon);
}

fn dispatch_icon_draw(ctx: &mut IconCtx<'_, '_>, icon: FluentIcon) {
    match icon {
        FluentIcon::ShieldCheck => draw_shield_check(ctx),
        FluentIcon::Folder => draw_folder(ctx),
        FluentIcon::VaultLock => draw_vault_lock(ctx),
        FluentIcon::ArchiveBox => draw_archive_box(ctx),
        FluentIcon::TextFile => draw_text_file(ctx),
        FluentIcon::DocOffice => draw_doc_office(ctx),
        FluentIcon::PdfDoc => draw_pdf_doc(ctx),
        FluentIcon::ImagePhoto => draw_image_photo(ctx),
        FluentIcon::MediaPlay => draw_media_play(ctx),
        FluentIcon::ArrowLeft => ctx.poly(&[(15.0, 18.0), (9.0, 12.0), (15.0, 6.0)], false),
        FluentIcon::ArrowRight => ctx.poly(&[(9.0, 18.0), (15.0, 12.0), (9.0, 6.0)], false),
        FluentIcon::ArrowUp => {
            ctx.line(12.0, 19.0, 12.0, 5.5);
            ctx.poly(&[(6.5, 11.0), (12.0, 5.5), (17.5, 11.0)], false);
        }
        FluentIcon::ChevronDown => ctx.poly(&[(6.5, 9.5), (12.0, 15.0), (17.5, 9.5)], false),
        FluentIcon::SidebarPanel => {
            ctx.rounded_box(3.0, 4.0, 18.0, 16.0, 2.5);
            ctx.line(9.0, 4.5, 9.0, 19.5);
        }
        FluentIcon::SearchGlass => {
            ctx.circle(10.8, 10.8, 6.5);
            ctx.line(15.6, 15.6, 20.0, 20.0);
        }
        FluentIcon::Plus => {
            ctx.line(12.0, 5.0, 12.0, 19.0);
            ctx.line(5.0, 12.0, 19.0, 12.0);
        }
        _ => dispatch_icon_draw_actions(ctx, icon),
    }
}

fn dispatch_icon_draw_actions(ctx: &mut IconCtx<'_, '_>, icon: FluentIcon) {
    match icon {
        FluentIcon::UploadAdd => {
            ctx.line(12.0, 16.0, 12.0, 4.5);
            ctx.poly(&[(7.0, 9.5), (12.0, 4.5), (17.0, 9.5)], false);
            ctx.poly(
                &[(4.5, 16.5), (4.5, 19.5), (19.5, 19.5), (19.5, 16.5)],
                false,
            );
        }
        FluentIcon::DownloadExtract => {
            ctx.line(12.0, 4.5, 12.0, 15.5);
            ctx.poly(&[(7.0, 10.5), (12.0, 15.5), (17.0, 10.5)], false);
            ctx.poly(
                &[(4.5, 16.5), (4.5, 19.5), (19.5, 19.5), (19.5, 16.5)],
                false,
            );
        }
        FluentIcon::PencilRename => {
            ctx.poly(
                &[
                    (16.2, 3.8),
                    (20.2, 7.8),
                    (8.2, 19.8),
                    (4.2, 19.8),
                    (4.2, 15.8),
                ],
                true,
            );
            ctx.line(13.8, 6.2, 17.8, 10.2);
        }
        FluentIcon::TrashDelete => {
            ctx.line(4.5, 7.0, 19.5, 7.0);
            ctx.poly(&[(9.0, 7.0), (9.0, 4.2), (15.0, 4.2), (15.0, 7.0)], false);
            ctx.poly(&[(6.2, 7.0), (7.2, 19.5), (16.8, 19.5), (17.8, 7.0)], false);
            ctx.line(10.2, 10.5, 10.5, 16.2);
            ctx.line(13.8, 10.5, 13.5, 16.2);
        }
        FluentIcon::MoreDots => {
            ctx.dot(5.5, 12.0, 1.65);
            ctx.dot(12.0, 12.0, 1.65);
            ctx.dot(18.5, 12.0, 1.65);
        }
        FluentIcon::CloseX => {
            ctx.line(6.0, 6.0, 18.0, 18.0);
            ctx.line(18.0, 6.0, 6.0, 18.0);
        }
        FluentIcon::EyeCurtain => {
            ctx.arc(12.0, 16.0, 9.5, -PI * 0.78, -PI * 0.22);
            ctx.arc(12.0, 8.0, 9.5, PI * 0.22, PI * 0.78);
            ctx.circle(12.0, 12.0, 2.8);
        }
        FluentIcon::ClockLock => {
            ctx.circle(12.0, 12.0, 8.5);
            ctx.poly(&[(12.0, 7.2), (12.0, 12.0), (15.6, 14.0)], false);
        }
        FluentIcon::KeyGen => {
            ctx.circle(8.2, 12.0, 4.2);
            ctx.line(12.4, 12.0, 20.5, 12.0);
            ctx.line(17.5, 12.0, 17.5, 15.2);
            ctx.line(20.0, 12.0, 20.0, 14.8);
        }
        FluentIcon::WarningTri => {
            ctx.poly(&[(12.0, 3.8), (20.8, 19.5), (3.2, 19.5)], true);
            ctx.line(12.0, 9.2, 12.0, 14.0);
            ctx.dot(12.0, 16.8, 1.0);
        }
        FluentIcon::ThemeHalf => {
            ctx.circle(12.0, 12.0, 8.2);
            ctx.line(12.0, 4.0, 12.0, 20.0);
            ctx.line(14.5, 6.8, 14.5, 17.2);
            ctx.line(17.0, 9.0, 17.0, 15.0);
        }
        FluentIcon::CheckMark => ctx.poly(&[(5.5, 12.5), (10.0, 17.0), (18.5, 7.5)], false),
        FluentIcon::Globe => draw_globe(ctx),
        _ => {}
    }
}

fn draw_globe(ctx: &mut IconCtx<'_, '_>) {
    ctx.circle(12.0, 12.0, 8.4);
    ctx.line(3.8, 12.0, 20.2, 12.0);
    ctx.line(5.4, 7.8, 18.6, 7.8);
    ctx.line(5.4, 16.2, 18.6, 16.2);
    ctx.line(12.0, 3.6, 12.0, 20.4);
    ctx.poly(
        &[
            (11.6, 3.8),
            (8.6, 7.8),
            (8.0, 12.0),
            (8.6, 16.2),
            (11.6, 20.2),
        ],
        false,
    );
    ctx.poly(
        &[
            (12.4, 3.8),
            (15.4, 7.8),
            (16.0, 12.0),
            (15.4, 16.2),
            (12.4, 20.2),
        ],
        false,
    );
}

fn draw_shield_check(ctx: &mut IconCtx<'_, '_>) {
    ctx.poly(
        &[
            (12.0, 3.0),
            (19.0, 5.8),
            (19.0, 11.6),
            (17.0, 16.4),
            (12.0, 20.8),
            (7.0, 16.4),
            (5.0, 11.6),
            (5.0, 5.8),
        ],
        true,
    );
    ctx.poly(&[(9.0, 12.0), (11.2, 14.2), (15.2, 9.8)], false);
}

fn draw_folder(ctx: &mut IconCtx<'_, '_>) {
    ctx.poly(
        &[
            (3.2, 6.8),
            (4.4, 5.4),
            (9.2, 5.4),
            (11.0, 7.4),
            (19.6, 7.4),
            (20.8, 8.8),
            (20.8, 17.4),
            (19.4, 18.6),
            (4.6, 18.6),
            (3.2, 17.4),
        ],
        true,
    );
}

fn draw_vault_lock(ctx: &mut IconCtx<'_, '_>) {
    ctx.rounded_box(5.0, 10.6, 14.0, 9.8, 2.2);
    ctx.line(8.2, 10.6, 8.2, 7.6);
    ctx.line(15.8, 10.6, 15.8, 7.6);
    ctx.arc(12.0, 7.6, 3.8, PI, 2.0 * PI);
    ctx.dot(12.0, 15.4, 1.35);
}

fn draw_archive_box(ctx: &mut IconCtx<'_, '_>) {
    ctx.rounded_box(4.0, 4.0, 16.0, 16.0, 2.5);
    ctx.line(12.0, 4.5, 12.0, 19.5);
    ctx.line(9.6, 8.8, 14.4, 8.8);
    ctx.line(9.6, 12.6, 14.4, 12.6);
    ctx.line(9.6, 16.2, 14.4, 16.2);
}

fn draw_folded_page(ctx: &mut IconCtx<'_, '_>) {
    ctx.poly(
        &[
            (13.8, 3.2),
            (6.2, 3.2),
            (5.0, 4.4),
            (5.0, 19.6),
            (6.2, 20.8),
            (17.8, 20.8),
            (19.0, 19.6),
            (19.0, 8.4),
        ],
        true,
    );
    ctx.poly(&[(13.8, 3.2), (13.8, 8.4), (19.0, 8.4)], false);
}

fn draw_text_file(ctx: &mut IconCtx<'_, '_>) {
    draw_folded_page(ctx);
    ctx.line(8.2, 12.4, 15.8, 12.4);
    ctx.line(8.2, 16.2, 13.8, 16.2);
}

fn draw_doc_office(ctx: &mut IconCtx<'_, '_>) {
    draw_folded_page(ctx);
    ctx.line(8.2, 11.5, 15.8, 11.5);
    ctx.line(8.2, 14.5, 15.8, 14.5);
    ctx.line(8.2, 17.5, 13.2, 17.5);
}

fn draw_pdf_doc(ctx: &mut IconCtx<'_, '_>) {
    draw_folded_page(ctx);
    ctx.line(8.2, 14.2, 15.8, 14.2);
    ctx.line(8.2, 17.2, 12.8, 17.2);
}

fn draw_image_photo(ctx: &mut IconCtx<'_, '_>) {
    ctx.rounded_box(3.2, 5.0, 17.6, 14.0, 2.2);
    ctx.dot(8.4, 9.6, 1.5);
    ctx.poly(
        &[
            (4.2, 17.4),
            (10.0, 12.4),
            (13.2, 15.0),
            (16.4, 11.4),
            (20.2, 16.2),
        ],
        false,
    );
}

fn draw_media_play(ctx: &mut IconCtx<'_, '_>) {
    ctx.rounded_box(3.2, 5.0, 17.6, 14.0, 2.5);
    ctx.tri((10.0, 9.0), (15.8, 12.0), (10.0, 15.0));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ThemeMode;
    use crate::theme::Palette;

    #[test]
    fn all_fluent_icons_render_visible_pixels_without_out_of_bounds() {
        let icons = [
            FluentIcon::ShieldCheck,
            FluentIcon::Folder,
            FluentIcon::VaultLock,
            FluentIcon::ArchiveBox,
            FluentIcon::TextFile,
            FluentIcon::DocOffice,
            FluentIcon::PdfDoc,
            FluentIcon::ImagePhoto,
            FluentIcon::MediaPlay,
            FluentIcon::ArrowLeft,
            FluentIcon::ArrowRight,
            FluentIcon::ArrowUp,
            FluentIcon::ChevronDown,
            FluentIcon::SidebarPanel,
            FluentIcon::SearchGlass,
            FluentIcon::Plus,
            FluentIcon::UploadAdd,
            FluentIcon::DownloadExtract,
            FluentIcon::PencilRename,
            FluentIcon::TrashDelete,
            FluentIcon::MoreDots,
            FluentIcon::CloseX,
            FluentIcon::EyeCurtain,
            FluentIcon::ClockLock,
            FluentIcon::KeyGen,
            FluentIcon::WarningTri,
            FluentIcon::ThemeHalf,
            FluentIcon::CheckMark,
            FluentIcon::Globe,
        ];
        let p = Palette::for_mode(ThemeMode::Light);
        let mut buf = vec![0u8; 32 * 32 * 4];
        for icon in icons {
            let mut canvas = DibCanvas::new(&mut buf, 32, 32);
            canvas.clear(p.card_bg);
            draw_icon(
                &mut canvas,
                icon,
                RECT {
                    left: 4,
                    top: 4,
                    right: 28,
                    bottom: 28,
                },
                p.accent_text,
            );
            let changed = buf
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|px| **px != [255, 255, 255, 255])
                .count();
            assert!(
                changed >= 12,
                "icon {icon:?} rendered too few pixels ({changed})"
            );
        }
    }
}
