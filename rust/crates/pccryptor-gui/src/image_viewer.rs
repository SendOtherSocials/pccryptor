use std::io::Cursor;
use std::ptr;
use std::time::{Duration, Instant};

use image::codecs::gif::GifDecoder;
use image::{AnimationDecoder, DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits};
use pccryptor_core::Lang;
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    CreateSolidBrush, DeleteObject, FillRect, SetBrushOrgEx, SetStretchBltMode, StretchDIBits,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HALFTONE, HDC, RGBQUAD, SRCCOPY,
};
use zeroize::{Zeroize, Zeroizing};

use crate::fluent_dib::ScrubbedDib;
use crate::i18n_gui::{active_lang, viewer_ui};
use crate::layout::{rect_h, rect_w};
use crate::theme::Palette;

/// Maximum decoded width or height in pixels (`CR-003` anti-image-bomb cap).
pub const MAX_IMAGE_DIM: u32 = 16_384;
/// Maximum cumulative decoded BGRA32 memory per image or animated GIF (`128 MiB`).
pub const MAX_IMAGE_RAM_BYTES: usize = 128 * 1024 * 1024;
/// Maximum frames decoded from an animated GIF (`CR-003`).
pub const MAX_GIF_FRAMES: usize = 300;

const MIN_CUSTOM_ZOOM_PCT: u32 = 10;
const MAX_CUSTOM_ZOOM_PCT: u32 = 800;

/// Clockwise 90-degree rotation state for in-memory image viewing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageRotation {
    #[default]
    Deg0,
    Deg90,
    Deg180,
    Deg270,
}

impl ImageRotation {
    /// Rotates 90 degrees clockwise.
    #[must_use]
    pub const fn rotate_cw(self) -> Self {
        match self {
            Self::Deg0 => Self::Deg90,
            Self::Deg90 => Self::Deg180,
            Self::Deg180 => Self::Deg270,
            Self::Deg270 => Self::Deg0,
        }
    }

    /// Returns angle in degrees (`0`, `90`, `180`, `270`).
    #[must_use]
    pub const fn degrees(self) -> u16 {
        match self {
            Self::Deg0 => 0,
            Self::Deg90 => 90,
            Self::Deg180 => 180,
            Self::Deg270 => 270,
        }
    }
}

/// Viewport scaling mode for the in-memory image/PDF canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImageZoomMode {
    #[default]
    Fit,
    Actual100,
    Custom(u32),
}

impl ImageZoomMode {
    /// Localized label for the toolbar/status bar.
    #[must_use]
    pub fn label_for_lang(self, lang: Lang) -> String {
        match self {
            Self::Fit => String::from(viewer_ui::zoom_fit(lang)),
            Self::Actual100 => String::from("100%"),
            Self::Custom(pct) => format!("{pct}%"),
        }
    }

    /// Concise Russian label for the toolbar/status bar (compatibility wrapper).
    #[must_use]
    pub fn label_ru(self) -> String {
        self.label_for_lang(Lang::Ru)
    }

    /// Returns effective percentage when known, or `100` for Fit/Actual.
    #[must_use]
    pub const fn nominal_pct(self) -> u32 {
        match self {
            Self::Fit | Self::Actual100 => 100,
            Self::Custom(pct) => pct,
        }
    }
}

/// Single decoded BGRA32 frame stored strictly in `Zeroizing<Vec<u8>>` RAM (`0` disk bytes).
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub bgra: Zeroizing<Vec<u8>>,
    pub delay_ms: u32,
}

impl DecodedFrame {
    /// Immediately scrubs the pixel buffer in RAM.
    pub fn wipe(&mut self) {
        self.bgra.zeroize();
        self.bgra.clear();
        self.width = 0;
        self.height = 0;
    }
}

impl Drop for DecodedFrame {
    fn drop(&mut self) {
        self.wipe();
    }
}

struct RotatedCache {
    frame_idx: usize,
    rotation: ImageRotation,
    width: u32,
    height: u32,
    bgra: Zeroizing<Vec<u8>>,
}

impl RotatedCache {
    fn wipe(&mut self) {
        self.bgra.zeroize();
        self.bgra.clear();
        self.width = 0;
        self.height = 0;
    }
}

impl Drop for RotatedCache {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// In-memory image viewer state supporting 7 raster formats, animated GIF playback,
/// Fit/100%/Zoom, Pan, and 90° rotation with strict RAM zeroization on switch/close.
pub struct ImageViewerState {
    frames: Vec<DecodedFrame>,
    format_label: &'static str,
    current_frame: usize,
    last_frame_tick: Instant,
    zoom_mode: ImageZoomMode,
    rotation: ImageRotation,
    pan_x: i32,
    pan_y: i32,
    rotated_cache: Option<RotatedCache>,
}

impl Default for ImageViewerState {
    fn default() -> Self {
        Self::new()
    }
}

impl ImageViewerState {
    /// Creates an empty image viewer state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            frames: Vec::new(),
            format_label: "—",
            current_frame: 0,
            last_frame_tick: Instant::now(),
            zoom_mode: ImageZoomMode::Fit,
            rotation: ImageRotation::Deg0,
            pan_x: 0,
            pan_y: 0,
            rotated_cache: None,
        }
    }

    /// Decodes a raster image (`.png`, `.jpg`, `.webp`, `.bmp`, `.gif` incl. animated, `.tif`,
    /// `.ico`) strictly in RAM into `Zeroizing<Vec<u8>>` BGRA32 frames using explicit `lang`.
    ///
    /// # Errors
    /// Returns a clear localized error string if the image is corrupted, unsupported, or exceeds
    /// `CR-003` dimension/memory caps.
    pub fn load_from_memory_for_lang(&mut self, raw: &[u8], lang: Lang) -> Result<(), String> {
        self.wipe();
        let (frames, format_label) = decode_image_frames(raw, lang)?;
        self.frames = frames;
        self.format_label = format_label;
        self.current_frame = 0;
        self.last_frame_tick = Instant::now();
        self.zoom_mode = ImageZoomMode::Fit;
        self.rotation = ImageRotation::Deg0;
        self.pan_x = 0;
        self.pan_y = 0;
        Ok(())
    }

    /// Decodes a raster image strictly in RAM using the active GUI locale.
    ///
    /// # Errors
    /// Returns a clear localized error string if the image is corrupted, unsupported, or exceeds
    /// `CR-003` dimension/memory caps.
    pub fn load_from_memory(&mut self, raw: &[u8]) -> Result<(), String> {
        self.load_from_memory_for_lang(raw, active_lang())
    }

    /// Loads an already-decoded single BGRA32 frame (e.g., from `WinRT` PDF rendering) strictly in RAM.
    ///
    /// Rejects (and zeroizes) any invalid dimensions or truncated `bgra` buffer (`CRT-07`).
    pub fn load_single_bgra(
        &mut self,
        width: u32,
        height: u32,
        mut bgra: Zeroizing<Vec<u8>>,
        format_label: &'static str,
    ) {
        self.wipe();
        let Some(needed_bytes) = checked_bgra_byte_len(width, height) else {
            bgra.zeroize();
            return;
        };
        if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM || bgra.len() < needed_bytes {
            bgra.zeroize();
            return;
        }
        self.frames.push(DecodedFrame {
            width,
            height,
            bgra,
            delay_ms: 0,
        });
        self.format_label = format_label;
        self.current_frame = 0;
        self.last_frame_tick = Instant::now();
        self.pan_x = 0;
        self.pan_y = 0;
    }

    /// Immediately zeroizes all decoded pixel frames and rotated cache from RAM.
    pub fn wipe(&mut self) {
        for frame in &mut self.frames {
            frame.wipe();
        }
        self.frames.clear();
        if let Some(ref mut cache) = self.rotated_cache {
            cache.wipe();
        }
        self.rotated_cache = None;
        self.current_frame = 0;
        self.format_label = "—";
        self.pan_x = 0;
        self.pan_y = 0;
        self.rotation = ImageRotation::Deg0;
        self.zoom_mode = ImageZoomMode::Fit;
    }

    /// Returns `true` when at least one decoded frame is loaded.
    #[must_use]
    pub const fn has_image(&self) -> bool {
        !self.frames.is_empty()
    }

    /// Returns total number of decoded frames (`> 1` for animated GIFs).
    #[must_use]
    pub const fn frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Returns `true` for multi-frame animated GIFs.
    #[must_use]
    pub const fn is_animated(&self) -> bool {
        self.frames.len() > 1
    }

    /// Returns the active frame index.
    #[must_use]
    pub const fn current_frame_index(&self) -> usize {
        self.current_frame
    }

    /// Returns the detected format label localized for `lang`.
    #[must_use]
    pub fn format_label_for_lang(&self, lang: Lang) -> &'static str {
        resolve_format_label(self.format_label, lang)
    }

    /// Returns the detected format label (e.g., `"PNG"`, `"JPEG"`, `"GIF (анимация)"`).
    #[must_use]
    pub fn format_label(&self) -> &'static str {
        resolve_format_label(self.format_label, active_lang())
    }

    /// Returns current zoom mode.
    #[must_use]
    pub const fn zoom_mode(&self) -> ImageZoomMode {
        self.zoom_mode
    }

    /// Returns current clockwise rotation.
    #[must_use]
    pub const fn rotation(&self) -> ImageRotation {
        self.rotation
    }

    /// Returns current pan offset `(pan_x, pan_y)` in viewport pixels.
    #[must_use]
    pub const fn pan_offset(&self) -> (i32, i32) {
        (self.pan_x, self.pan_y)
    }

    /// Returns effective `(width, height)` after applying current rotation.
    #[must_use]
    pub fn effective_dimensions(&self) -> (u32, u32) {
        let Some(frame) = self.frames.get(self.current_frame) else {
            return (0, 0);
        };
        match self.rotation {
            ImageRotation::Deg0 | ImageRotation::Deg180 => (frame.width, frame.height),
            ImageRotation::Deg90 | ImageRotation::Deg270 => (frame.height, frame.width),
        }
    }

    /// Returns total decoded pixel bytes currently retained in RAM.
    #[must_use]
    pub fn total_pixel_bytes(&self) -> usize {
        self.frames.iter().map(|f| f.bgra.len()).sum()
    }

    /// Switches between `Fit` and `100%` actual pixel size.
    pub const fn toggle_fit_or_actual(&mut self) {
        self.zoom_mode = match self.zoom_mode {
            ImageZoomMode::Fit => ImageZoomMode::Actual100,
            ImageZoomMode::Actual100 | ImageZoomMode::Custom(_) => ImageZoomMode::Fit,
        };
        self.pan_x = 0;
        self.pan_y = 0;
    }

    /// Sets Fit-to-window zoom and resets pan.
    pub const fn set_fit(&mut self) {
        self.zoom_mode = ImageZoomMode::Fit;
        self.pan_x = 0;
        self.pan_y = 0;
    }

    /// Sets 100% 1:1 pixel zoom and resets pan.
    pub const fn set_actual_100(&mut self) {
        self.zoom_mode = ImageZoomMode::Actual100;
        self.pan_x = 0;
        self.pan_y = 0;
    }

    /// Increases zoom by 25%.
    pub fn zoom_in(&mut self) {
        let cur = self.zoom_mode.nominal_pct();
        let next = cur.saturating_add(25).min(MAX_CUSTOM_ZOOM_PCT);
        self.zoom_mode = ImageZoomMode::Custom(next);
    }

    /// Decreases zoom by 25%.
    pub fn zoom_out(&mut self) {
        let cur = self.zoom_mode.nominal_pct();
        let next = cur.saturating_sub(25).max(MIN_CUSTOM_ZOOM_PCT);
        self.zoom_mode = ImageZoomMode::Custom(next);
    }

    /// Rotates image 90 degrees clockwise and clears stale rotated pixel cache.
    pub fn rotate_cw(&mut self) {
        self.rotation = self.rotation.rotate_cw();
        if let Some(ref mut cache) = self.rotated_cache {
            cache.wipe();
        }
        self.rotated_cache = None;
        self.pan_x = 0;
        self.pan_y = 0;
    }

    /// Pans the image by `(dx, dy)` pixels, clamped to bounded display coordinates (`CRT6-L09`).
    pub fn pan_by(&mut self, dx: i32, dy: i32) {
        const MAX_PAN_OFFSET: i32 = 65_536;
        self.pan_x = self
            .pan_x
            .saturating_add(dx)
            .clamp(-MAX_PAN_OFFSET, MAX_PAN_OFFSET);
        self.pan_y = self
            .pan_y
            .saturating_add(dy)
            .clamp(-MAX_PAN_OFFSET, MAX_PAN_OFFSET);
    }

    /// Advances animated GIF playback if the current frame's delay has elapsed.
    /// Returns `true` when the displayed frame changed and a repaint is required.
    pub fn advance_animation_if_due(&mut self, now: Instant) -> bool {
        if self.frames.len() <= 1 {
            return false;
        }
        let delay_ms = self
            .frames
            .get(self.current_frame)
            .map_or(100, |f| f.delay_ms.max(20));
        if now.saturating_duration_since(self.last_frame_tick)
            >= Duration::from_millis(u64::from(delay_ms))
        {
            self.current_frame = (self.current_frame + 1) % self.frames.len();
            self.last_frame_tick = now;
            if let Some(ref mut cache) = self.rotated_cache {
                cache.wipe();
            }
            self.rotated_cache = None;
            return true;
        }
        false
    }

    fn current_display_pixels(&mut self) -> Option<(u32, u32, &[u8])> {
        let frame_idx = self.current_frame;
        let rotation = self.rotation;
        if rotation == ImageRotation::Deg0 {
            let f = self.frames.get(frame_idx)?;
            return Some((f.width, f.height, f.bgra.as_slice()));
        }

        let cache_valid = self
            .rotated_cache
            .as_ref()
            .is_some_and(|c| c.frame_idx == frame_idx && c.rotation == rotation);
        if !cache_valid {
            if let Some(ref mut old) = self.rotated_cache {
                old.wipe();
            }
            let f = self.frames.get(frame_idx)?;
            let (rw, rh, rbuf) = rotate_bgra(f.width, f.height, f.bgra.as_slice(), rotation);
            self.rotated_cache = Some(RotatedCache {
                frame_idx,
                rotation,
                width: rw,
                height: rh,
                bgra: rbuf,
            });
        }
        let c = self.rotated_cache.as_ref()?;
        Some((c.width, c.height, c.bgra.as_slice()))
    }
}

impl Drop for ImageViewerState {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn make_topdown_bmi(width: i32, height: i32) -> BITMAPINFO {
    BITMAPINFO {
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
    }
}

fn checked_bgra_byte_len(width: u32, height: u32) -> Option<usize> {
    if width == 0 || height == 0 {
        return None;
    }
    usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)
}

/// # Safety
/// `mem_dc` must be a valid GDI memory device context owned by the current paint cycle.
unsafe fn blit_state_pixels(mem_dc: HDC, vp_w: i32, vp_h: i32, state: &mut ImageViewerState) {
    let zoom = state.zoom_mode();
    let (pan_x, pan_y) = state.pan_offset();
    if let Some((src_w, src_h, pixels)) = state.current_display_pixels() {
        let Some(needed_bytes) = checked_bgra_byte_len(src_w, src_h) else {
            return;
        };
        if pixels.len() < needed_bytes {
            return;
        }
        let (dst_x, dst_y, dst_w, dst_h) =
            compute_dest_rect(vp_w, vp_h, src_w, src_h, zoom, pan_x, pan_y);
        let Ok(bmp_width) = i32::try_from(src_w) else {
            return;
        };
        let Ok(bmp_height) = i32::try_from(src_h) else {
            return;
        };
        let src_bmi = make_topdown_bmi(bmp_width, bmp_height);
        let _ = SetStretchBltMode(mem_dc, HALFTONE);
        let _ = SetBrushOrgEx(mem_dc, 0, 0, ptr::null_mut());
        let _ = StretchDIBits(
            mem_dc,
            dst_x,
            dst_y,
            dst_w,
            dst_h,
            0,
            0,
            bmp_width,
            bmp_height,
            pixels.as_ptr().cast(),
            ptr::from_ref(&src_bmi),
            DIB_RGB_COLORS,
            SRCCOPY,
        );
    }
}

/// Paints the current in-memory image into `viewport` using a RAII [`ScrubbedDib`] whose 32-bpp
/// pixel memory is flushed via `GdiFlush()` and volatile-zeroed on drop (`CRT-32`).
///
/// # Safety
/// Caller must pass a valid Win32 `HDC` from `BeginPaint` and a valid `viewport` rectangle.
pub unsafe fn paint_image_canvas(
    hdc: HDC,
    viewport: RECT,
    state: &mut ImageViewerState,
    palette: &Palette,
) {
    let vp_w = rect_w(viewport);
    let vp_h = rect_h(viewport);
    if vp_w <= 0 || vp_h <= 0 {
        return;
    }
    let Some(mut dib) = ScrubbedDib::new(hdc, vp_w, vp_h) else {
        return;
    };
    let local_rc = RECT {
        left: 0,
        top: 0,
        right: vp_w,
        bottom: vp_h,
    };
    let bg_brush = CreateSolidBrush(palette.input_bg);
    if !bg_brush.is_null() {
        let _ = FillRect(dib.hdc(), ptr::from_ref(&local_rc), bg_brush);
        let _ = DeleteObject(bg_brush.cast());
    }
    blit_state_pixels(dib.hdc(), vp_w, vp_h, state);
    dib.present_to(hdc, viewport.left, viewport.top);
}

fn compute_dest_rect(
    vp_w: i32,
    vp_h: i32,
    src_w: u32,
    src_h: u32,
    zoom: ImageZoomMode,
    pan_x: i32,
    pan_y: i32,
) -> (i32, i32, i32, i32) {
    let fw = f64::from(src_w.max(1));
    let fh = f64::from(src_h.max(1));
    let avail_w = f64::from((vp_w - 16).max(1));
    let avail_h = f64::from((vp_h - 16).max(1));

    let scale = match zoom {
        ImageZoomMode::Fit => (avail_w / fw).min(avail_h / fh).min(1.0),
        ImageZoomMode::Actual100 => 1.0,
        ImageZoomMode::Custom(pct) => f64::from(pct) / 100.0,
    };

    let dst_w = f64_to_pos_i32((fw * scale).round());
    let dst_h = f64_to_pos_i32((fh * scale).round());
    // CRT6-L09: Use saturating arithmetic so extreme pan/viewport combinations never overflow or
    // abort under `[profile.release]` (`overflow-checks = true`, `panic = "abort"`).
    let dst_x = (vp_w.saturating_sub(dst_w) / 2).saturating_add(pan_x);
    let dst_y = (vp_h.saturating_sub(dst_h) / 2).saturating_add(pan_y);
    (dst_x, dst_y, dst_w, dst_h)
}

fn f64_to_pos_i32(val: f64) -> i32 {
    if !val.is_finite() || val < 1.0 {
        return 1;
    }
    let clamped = val.min(f64::from(MAX_IMAGE_DIM));
    let mut out = 1i32;
    let mut step = 16_384i32;
    while step > 0 {
        let cand = out.saturating_add(step);
        if f64::from(cand) <= clamped {
            out = cand;
        }
        step /= 2;
    }
    out
}

/// Decodes a single-frame raster image strictly in RAM into `(width, height, bgra32)` using `lang`.
///
/// # Errors
/// Returns a localized error string if decoding fails or exceeds `CR-003` image caps.
pub fn decode_single_bgra_frame_for_lang(
    raw: &[u8],
    lang: Lang,
) -> Result<(u32, u32, Zeroizing<Vec<u8>>), String> {
    let (frames, _) = decode_image_frames(raw, lang)?;
    let mut iter = frames.into_iter();
    let Some(mut first) = iter.next() else {
        return Err(String::from(viewer_ui::img_err_no_frames(lang)));
    };
    let w = first.width;
    let h = first.height;
    let bgra = core::mem::replace(&mut first.bgra, Zeroizing::new(Vec::new()));
    first.wipe();
    for mut rest in iter {
        rest.wipe();
    }
    Ok((w, h, bgra))
}

/// Decodes a single-frame raster image strictly in RAM into `(width, height, bgra32)`.
///
/// # Errors
/// Returns a localized error string if decoding fails or exceeds `CR-003` image caps.
pub fn decode_single_bgra_frame(raw: &[u8]) -> Result<(u32, u32, Zeroizing<Vec<u8>>), String> {
    decode_single_bgra_frame_for_lang(raw, active_lang())
}

fn decode_image_frames(
    raw: &[u8],
    lang: Lang,
) -> Result<(Vec<DecodedFrame>, &'static str), String> {
    let guessed = image::guess_format(raw).ok();
    if guessed == Some(ImageFormat::Gif) {
        return decode_gif_frames(raw, lang);
    }

    // CRT-07: Pre-check header dimensions BEFORE decoding a single pixel so an 11,500x11,500
    // Luma8 PNG (~150 KiB on disk) cannot bypass the 128 MiB cap and spike to >1 GiB during
    // RGBA/BGRA expansion!
    let dim_reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| String::from(viewer_ui::img_err_guess_format(lang)))?;
    let fmt = dim_reader.format().or(guessed);
    let label = format_label_for(fmt);
    let (pre_w, pre_h) = dim_reader
        .into_dimensions()
        .map_err(|_| String::from(viewer_ui::img_err_read_dims(lang)))?;
    let pre_bgra_bytes = checked_bgra_byte_len(pre_w, pre_h)
        .ok_or_else(|| String::from(viewer_ui::img_err_exceeds_ram(lang)))?;
    if pre_w > MAX_IMAGE_DIM || pre_h > MAX_IMAGE_DIM || pre_bgra_bytes > MAX_IMAGE_RAM_BYTES {
        return Err(String::from(viewer_ui::img_err_exceeds_ram_128mb(lang)));
    }

    let mut reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| String::from(viewer_ui::img_err_guess_format(lang)))?;

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_IMAGE_RAM_BYTES as u64);
    reader.limits(limits);

    let mut dyn_img = reader
        .decode()
        .map_err(|_| String::from(viewer_ui::img_err_decode(lang)))?;
    let w = dyn_img.width();
    let h = dyn_img.height();
    let bgra_bytes = checked_bgra_byte_len(w, h);
    if w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM || bgra_bytes.is_none_or(|b| b > MAX_IMAGE_RAM_BYTES)
    {
        zeroize_dynamic_image(&mut dyn_img);
        return Err(String::from(viewer_ui::img_err_exceeds_ram_128mb(lang)));
    }
    let mut bgra = match dyn_img {
        DynamicImage::ImageRgba8(buf) => Zeroizing::new(buf.into_raw()),
        mut other => {
            let rgba = other.to_rgba8();
            zeroize_dynamic_image(&mut other);
            drop(other);
            Zeroizing::new(rgba.into_raw())
        }
    };
    rgba_to_composited_bgra_in_place(w, h, &mut bgra);

    Ok((
        vec![DecodedFrame {
            width: w,
            height: h,
            bgra,
            delay_ms: 0,
        }],
        label,
    ))
}

fn zeroize_dynamic_image(img: &mut DynamicImage) {
    match img {
        DynamicImage::ImageLuma8(buf) => buf.as_mut().zeroize(),
        DynamicImage::ImageLumaA8(buf) => buf.as_mut().zeroize(),
        DynamicImage::ImageRgb8(buf) => buf.as_mut().zeroize(),
        DynamicImage::ImageRgba8(buf) => buf.as_mut().zeroize(),
        DynamicImage::ImageLuma16(buf) => buf.as_mut().zeroize(),
        DynamicImage::ImageLumaA16(buf) => buf.as_mut().zeroize(),
        DynamicImage::ImageRgb16(buf) => buf.as_mut().zeroize(),
        DynamicImage::ImageRgba16(buf) => buf.as_mut().zeroize(),
        DynamicImage::ImageRgb32F(buf) => buf.as_mut().fill(0.0),
        DynamicImage::ImageRgba32F(buf) => buf.as_mut().fill(0.0),
        _ => {}
    }
}

fn decode_gif_frames(raw: &[u8], lang: Lang) -> Result<(Vec<DecodedFrame>, &'static str), String> {
    let mut decoder = GifDecoder::new(Cursor::new(raw))
        .map_err(|_| String::from(viewer_ui::img_err_gif_decode(lang)))?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_IMAGE_RAM_BYTES as u64);
    decoder
        .set_limits(limits)
        .map_err(|_| String::from(viewer_ui::img_err_gif_limits(lang)))?;
    let (gif_w, gif_h) = decoder.dimensions();
    if gif_w == 0 || gif_h == 0 || gif_w > MAX_IMAGE_DIM || gif_h > MAX_IMAGE_DIM {
        return Err(String::from(viewer_ui::img_err_gif_dims(lang)));
    }
    let mut frames: Vec<DecodedFrame> = Vec::new();
    let mut cumulative_bytes = 0usize;

    for frame_res in decoder.into_frames() {
        if frames.len() >= MAX_GIF_FRAMES {
            break;
        }
        let frame =
            frame_res.map_err(|_| String::from(viewer_ui::img_err_gif_frame_decode(lang)))?;
        let (numer, denom) = frame.delay().numer_denom_ms();
        let delay_ms = numer
            .checked_div(denom)
            .map_or(100, |ms| ms.clamp(20, 10_000));
        let buf = frame.into_buffer();
        let w = buf.width();
        let h = buf.height();
        let mut bgra = Zeroizing::new(buf.into_raw());
        if w == 0 || h == 0 || w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM {
            return Err(String::from(viewer_ui::img_err_gif_frame_dims(lang)));
        }
        let needed = checked_bgra_byte_len(w, h).unwrap_or(usize::MAX);
        cumulative_bytes = cumulative_bytes.saturating_add(needed);
        if cumulative_bytes > MAX_IMAGE_RAM_BYTES {
            for f in &mut frames {
                f.wipe();
            }
            return Err(String::from(viewer_ui::img_err_gif_ram_128mb(lang)));
        }

        rgba_to_composited_bgra_in_place(w, h, &mut bgra);
        frames.push(DecodedFrame {
            width: w,
            height: h,
            bgra,
            delay_ms,
        });
    }

    if frames.is_empty() {
        return Err(String::from(viewer_ui::img_err_gif_empty(lang)));
    }
    let label = if frames.len() > 1 {
        GIF_ANIM_TAG
    } else {
        "GIF"
    };
    Ok((frames, label))
}

/// Converts RGBA8 bytes in-place to GDI top-down BGRA32, compositing semi-transparent pixels over
/// a subtle neutral checkerboard without allocating a second full-image buffer (`CRT-07`).
pub fn rgba_to_composited_bgra_in_place(width: u32, height: u32, buf: &mut [u8]) {
    let img_w = usize::try_from(width).unwrap_or(0);
    let img_h = usize::try_from(height).unwrap_or(0);
    for py in 0..img_h {
        let tile_y = py / 8;
        for px in 0..img_w {
            let idx = (py * img_w + px) * 4;
            let Some(px_slice) = buf.get_mut(idx..idx + 4) else {
                continue;
            };
            let [red, grn, blu, alpha_u8] = *px_slice else {
                continue;
            };
            let (ob, og, or) = if alpha_u8 == 255 {
                (blu, grn, red)
            } else {
                let bg: u16 = if ((px / 8) + tile_y).is_multiple_of(2) {
                    52
                } else {
                    72
                };
                let alpha = u16::from(alpha_u8);
                let inv = 255u16.saturating_sub(alpha);
                let br = u8::try_from((u16::from(red) * alpha + bg * inv) / 255).unwrap_or(0);
                let bg_c = u8::try_from((u16::from(grn) * alpha + bg * inv) / 255).unwrap_or(0);
                let bb = u8::try_from((u16::from(blu) * alpha + bg * inv) / 255).unwrap_or(0);
                (bb, bg_c, br)
            };
            px_slice.copy_from_slice(&[ob, og, or, 255]);
        }
    }
}

/// Converts RGBA8 bytes to GDI top-down BGRA32, compositing semi-transparent pixels over a subtle
/// neutral checkerboard so transparent PNG/WebP/GIF/ICO files remain legible in light & dark themes.
#[must_use]
pub fn rgba_to_composited_bgra(width: u32, height: u32, rgba: &[u8]) -> Zeroizing<Vec<u8>> {
    let img_w = usize::try_from(width).unwrap_or(0);
    let img_h = usize::try_from(height).unwrap_or(0);
    let needed = img_w.saturating_mul(img_h).saturating_mul(4);
    let mut out = Zeroizing::new(vec![0u8; needed]);
    let copy_len = rgba.len().min(needed);
    if let (Some(dst), Some(src)) = (out.get_mut(..copy_len), rgba.get(..copy_len)) {
        dst.copy_from_slice(src);
    }
    rgba_to_composited_bgra_in_place(width, height, &mut out);
    out
}

fn rotate_bgra(
    width: u32,
    height: u32,
    src: &[u8],
    rotation: ImageRotation,
) -> (u32, u32, Zeroizing<Vec<u8>>) {
    let w = usize::try_from(width).unwrap_or(0);
    let h = usize::try_from(height).unwrap_or(0);
    let (dst_w, dst_h) = match rotation {
        ImageRotation::Deg0 | ImageRotation::Deg180 => (w, h),
        ImageRotation::Deg90 | ImageRotation::Deg270 => (h, w),
    };
    let mut out = Zeroizing::new(vec![0u8; dst_w.saturating_mul(dst_h).saturating_mul(4)]);

    for y in 0..h {
        for x in 0..w {
            let (nx, ny) = match rotation {
                ImageRotation::Deg0 => (x, y),
                ImageRotation::Deg90 => (h.saturating_sub(1).saturating_sub(y), x),
                ImageRotation::Deg180 => (
                    w.saturating_sub(1).saturating_sub(x),
                    h.saturating_sub(1).saturating_sub(y),
                ),
                ImageRotation::Deg270 => (y, w.saturating_sub(1).saturating_sub(x)),
            };
            let s_idx = (y * w + x) * 4;
            let d_idx = (ny * dst_w + nx) * 4;
            if let (Some(s_px), Some(d_px)) =
                (src.get(s_idx..s_idx + 4), out.get_mut(d_idx..d_idx + 4))
            {
                d_px.copy_from_slice(s_px);
            }
        }
    }

    (
        u32::try_from(dst_w).unwrap_or(0),
        u32::try_from(dst_h).unwrap_or(0),
        out,
    )
}

const GIF_ANIM_TAG: &str = "GIF_ANIM";
const IMAGE_GENERIC_TAG: &str = "IMAGE_GENERIC";

const fn format_label_for(fmt: Option<ImageFormat>) -> &'static str {
    match fmt {
        Some(ImageFormat::Png) => "PNG",
        Some(ImageFormat::Jpeg) => "JPEG",
        Some(ImageFormat::WebP) => "WebP",
        Some(ImageFormat::Bmp) => "BMP",
        Some(ImageFormat::Gif) => "GIF",
        Some(ImageFormat::Tiff) => "TIFF",
        Some(ImageFormat::Ico) => "ICO",
        _ => IMAGE_GENERIC_TAG,
    }
}

/// Resolves a stored internal image format tag into a localized display label for `lang`.
#[must_use]
pub fn resolve_format_label(raw: &'static str, lang: Lang) -> &'static str {
    match raw {
        GIF_ANIM_TAG => viewer_ui::img_format_gif_anim(lang),
        IMAGE_GENERIC_TAG => viewer_ui::img_format_generic(lang),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::codecs::gif::GifEncoder;
    use image::{Delay, Frame, Rgba, RgbaImage};

    fn make_sample_rgba(w: u32, h: u32, color: [u8; 4]) -> RgbaImage {
        RgbaImage::from_fn(w, h, |x, y| {
            if (x + y) % 2 == 0 {
                Rgba(color)
            } else {
                Rgba([30, 60, 120, 255])
            }
        })
    }

    #[test]
    fn decodes_all_seven_raster_formats_and_animated_gif_in_ram() {
        let img = make_sample_rgba(16, 12, [200, 80, 40, 255]);
        let formats = [
            (ImageFormat::Png, "PNG"),
            (ImageFormat::Jpeg, "JPEG"),
            (ImageFormat::Bmp, "BMP"),
            (ImageFormat::Tiff, "TIFF"),
            (ImageFormat::Ico, "ICO"),
            (ImageFormat::WebP, "WebP"),
        ];

        let mut viewer = ImageViewerState::new();
        for (fmt, expected_label) in formats {
            let mut buf = Vec::new();
            let dyn_img = if fmt == ImageFormat::Jpeg {
                image::DynamicImage::ImageRgb8(
                    image::DynamicImage::ImageRgba8(img.clone()).to_rgb8(),
                )
            } else {
                image::DynamicImage::ImageRgba8(img.clone())
            };
            dyn_img
                .write_to(&mut Cursor::new(&mut buf), fmt)
                .expect("encode format");

            viewer.load_from_memory(&buf).expect("decode format in ram");
            assert!(viewer.has_image());
            assert_eq!(viewer.format_label(), expected_label);
            assert_eq!(viewer.effective_dimensions(), (16, 12));
            assert!(!viewer.is_animated());

            viewer.rotate_cw();
            assert_eq!(viewer.effective_dimensions(), (12, 16));
            viewer.zoom_in();
            assert_eq!(viewer.zoom_mode(), ImageZoomMode::Custom(125));
            viewer.pan_by(15, -10);
            assert_eq!(viewer.pan_offset(), (15, -10));
            viewer.wipe();
            assert!(!viewer.has_image());
            assert_eq!(viewer.total_pixel_bytes(), 0);
        }

        // Animated 2-frame GIF test.
        let mut gif_buf = Vec::new();
        {
            let mut enc = GifEncoder::new(&mut gif_buf);
            let f1 = Frame::from_parts(
                make_sample_rgba(10, 8, [255, 0, 0, 255]),
                0,
                0,
                Delay::from_numer_denom_ms(40, 1),
            );
            let f2 = Frame::from_parts(
                make_sample_rgba(10, 8, [0, 255, 0, 255]),
                0,
                0,
                Delay::from_numer_denom_ms(40, 1),
            );
            enc.encode_frame(f1).expect("gif frame 1");
            enc.encode_frame(f2).expect("gif frame 2");
        }
        viewer
            .load_from_memory(&gif_buf)
            .expect("decode animated gif");
        assert!(viewer.is_animated());
        assert_eq!(viewer.frame_count(), 2);
        assert_eq!(
            viewer.format_label(),
            crate::i18n_gui::viewer_ui::img_format_gif_anim(crate::i18n_gui::active_lang())
        );
        assert_eq!(viewer.current_frame_index(), 0);
        let future = Instant::now() + Duration::from_millis(80);
        assert!(viewer.advance_animation_if_due(future));
        assert_eq!(viewer.current_frame_index(), 1);
        viewer.wipe();
        assert_eq!(viewer.total_pixel_bytes(), 0);
    }

    #[test]
    fn kb06_06_gif_decoder_enforces_dimension_limits_without_oom() {
        // Minimal GIF89a header declaring 65535x65535 logical screen dimensions (bomb header).
        let mut bomb_gif = Vec::new();
        bomb_gif.extend_from_slice(b"GIF89a");
        bomb_gif.extend_from_slice(&65_535u16.to_le_bytes()); // width
        bomb_gif.extend_from_slice(&65_535u16.to_le_bytes()); // height
        bomb_gif.extend_from_slice(&[0x80, 0x00, 0x00]); // GCT flag (2 colors)
        bomb_gif.extend_from_slice(&[0, 0, 0, 255, 255, 255]); // GCT
        bomb_gif.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0, 0x3B]);

        let mut viewer = ImageViewerState::new();
        let err = viewer
            .load_from_memory(&bomb_gif)
            .expect_err("65535x65535 GIF must be rejected by set_limits / MAX_IMAGE_DIMENSION");
        assert!(
            err.contains("16384") || err.contains("GIF") || err.contains("лимит"),
            "unexpected error: {err}"
        );
        assert!(!viewer.has_image());
    }

    #[test]
    fn crt07_luma8_11500x11500_png_rejected_before_decode_and_short_bgra_guarded() {
        // Synthesize a valid PNG stream (IHDR + IDAT + IEND) declaring 11,500x11,500 8-bit Luma8:
        // Raw Luma8 is ~132.25 MB (< 134.2 MiB `max_alloc`), which previously bypassed `max_alloc`
        // and expanded to >1 GiB during RGBA->BGRA conversion!
        let push_chunk = |out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
            out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(data);
            let mut crc: u32 = 0xFFFF_FFFF;
            for &b in tag.iter().chain(data.iter()) {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                }
            }
            out.extend_from_slice(&(!crc).to_be_bytes());
        };

        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&11_500u32.to_be_bytes());
        ihdr.extend_from_slice(&11_500u32.to_be_bytes());
        ihdr.extend_from_slice(&[8u8, 0u8, 0u8, 0u8, 0u8]); // 8-bit Luma8
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(
            &mut png,
            b"IDAT",
            &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        push_chunk(&mut png, b"IEND", &[]);

        let mut viewer = ImageViewerState::new();
        let err = viewer
            .load_from_memory(&png)
            .expect_err("11,500x11,500 Luma8 PNG MUST fail closed via into_dimensions pre-check");
        assert_eq!(
            err,
            crate::i18n_gui::viewer_ui::img_err_exceeds_ram_128mb(crate::i18n_gui::active_lang()),
            "unexpected CRT-07 error: {err}"
        );
        assert!(!viewer.has_image());

        // Short BGRA buffer passed to `load_single_bgra` MUST be rejected & zeroed (never passed to StretchDIBits).
        let short_buf = Zeroizing::new(vec![0xAAu8; 16]);
        viewer.load_single_bgra(100, 100, short_buf, "TEST");
        assert!(!viewer.has_image());
    }

    #[test]
    fn crt6_l09_extreme_pan_clamped_and_dest_rect_saturating_no_overflow() {
        let mut viewer = ImageViewerState::new();
        viewer.pan_by(i32::MAX, i32::MAX);
        assert_eq!(viewer.pan_offset(), (65_536, 65_536));
        viewer.pan_by(i32::MIN, i32::MIN);
        assert_eq!(viewer.pan_offset(), (-65_536, -65_536));

        // Direct `compute_dest_rect` must never overflow even with extreme raw `i32::MAX`/`MIN`.
        let (dx1, dy1, dw1, dh1) = compute_dest_rect(
            1920,
            1080,
            640,
            480,
            ImageZoomMode::Actual100,
            i32::MAX,
            i32::MAX,
        );
        assert_eq!(dx1, i32::MAX);
        assert_eq!(dy1, i32::MAX);
        assert_eq!((dw1, dh1), (640, 480));

        let (dx2, dy2, _, _) = compute_dest_rect(
            1920,
            1080,
            640,
            480,
            ImageZoomMode::Actual100,
            i32::MIN,
            i32::MIN,
        );
        assert!(dx2 <= 0 && dy2 <= 0);
    }
}
