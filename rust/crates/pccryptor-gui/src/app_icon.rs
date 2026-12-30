use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::GetDpiForSystem;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetSystemMetrics, LoadImageW, SendMessageW, HICON, ICON_BIG, ICON_SMALL,
    IMAGE_ICON, LR_DEFAULTCOLOR, LR_SHARED, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON,
    WM_SETICON,
};

use crate::theme::scale_px;

/// Win32 `RT_GROUP_ICON` resource ID embedded by `build.rs` into `PcCryptor.exe`.
pub const IDI_APP_ICON: u16 = 1;

/// Canonical embedded multi-size `PcCryptor` `B3-1` brand icon bytes (`16..256` px, 7 frames).
pub const PCCRYPTOR_ICO_BYTES: &[u8] = include_bytes!("../assets/pccryptor.ico");

/// Approved SHA-256 of `docs/design/assets/pccryptor.ico` (`DESIGN-SPEC-V2.2-FLUENT` §10.1).
pub const PCCRYPTOR_ICO_EXPECTED_SHA256: &str =
    "9a5df019aa86fb1fdbfdc9bc9c9045fabae2e14297fda5780d78adaa50c4aaa9";

/// Cached decoded RGBA image for the non-secret `B3-1` public brand artwork (`128x128` PNG frame).
#[derive(Debug)]
pub struct BrandIconRgba {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

static BRAND_ICON_CACHE: OnceLock<Option<BrandIconRgba>> = OnceLock::new();

/// Loads shared `(h_icon, h_icon_sm)` handles from the executable's `.rsrc` (`IDI_APP_ICON = 1`).
///
/// Uses `LR_SHARED` so Windows caches the handles for the module lifetime (`0` USER handle leaks
/// across repeated window open/close cycles). Returns `(null, null)` gracefully in unit-test
/// binaries that do not embed `.rsrc`.
#[must_use]
pub(crate) fn load_app_icons(hinstance: HINSTANCE) -> (HICON, HICON) {
    let res_id = usize::from(IDI_APP_ICON) as *const u16;
    // SAFETY: `res_id` is an `INTRESOURCE` integer ID (`IDI_APP_ICON = 1`); `LR_SHARED` returns
    // module-cached handles owned by Windows (`0` explicit `DestroyIcon` required).
    unsafe {
        let big_w = GetSystemMetrics(SM_CXICON).max(32);
        let big_h = GetSystemMetrics(SM_CYICON).max(32);
        let sm_w = GetSystemMetrics(SM_CXSMICON).max(16);
        let sm_h = GetSystemMetrics(SM_CYSMICON).max(16);
        let big = LoadImageW(
            hinstance,
            res_id,
            IMAGE_ICON,
            big_w,
            big_h,
            LR_DEFAULTCOLOR | LR_SHARED,
        )
        .cast();
        let small = LoadImageW(
            hinstance,
            res_id,
            IMAGE_ICON,
            sm_w,
            sm_h,
            LR_DEFAULTCOLOR | LR_SHARED,
        )
        .cast();
        (big, small)
    }
}

/// RAII owner of per-window DPI-specific `HICON` handles updated on `WM_DPICHANGED`.
///
/// Guarantees deterministic `DestroyIcon` cleanup on subsequent DPI changes and window drop,
/// ensuring `0` USER/GDI handle leaks.
pub struct DynamicWindowIcons {
    big: HICON,
    small: HICON,
}

impl Default for DynamicWindowIcons {
    fn default() -> Self {
        Self {
            big: ptr::null_mut(),
            small: ptr::null_mut(),
        }
    }
}

/// Returns the primary-monitor system DPI (`>= 96`), matching `GetSystemMetrics(SM_CXICON)` used
/// by [`load_app_icons`] (`BLK10-EXT-17`).
#[must_use]
pub(crate) fn system_dpi() -> u32 {
    // SAFETY: Read-only Win32 DPI query.
    unsafe { GetDpiForSystem() }.max(96)
}

impl DynamicWindowIcons {
    /// Stores newly attached `(new_big, new_small)` icon handles and returns previously owned
    /// handles so the caller destroys them strictly outside any `RefCell` borrow (`BLK10-EXT-17`).
    #[must_use]
    pub(crate) const fn replace_handles(
        &mut self,
        new_big: HICON,
        new_small: HICON,
    ) -> (HICON, HICON) {
        let old_big = if new_big.is_null() {
            ptr::null_mut()
        } else {
            core::mem::replace(&mut self.big, new_big)
        };
        let old_small = if new_small.is_null() {
            ptr::null_mut()
        } else {
            core::mem::replace(&mut self.small, new_small)
        };
        (old_big, old_small)
    }
}

/// Loads DPI-exact big (`32 px` logical) and small (`16 px` logical) icons from `PcCryptor.exe`,
/// applies them to `hwnd` via synchronous `SendMessageW(WM_SETICON, ...)` strictly with ZERO
/// `RefCell` borrows held, commits ownership via `swap_handles`, and destroys any replaced handles
/// (or newly loaded handles if `swap_handles` returns `None` on re-entrant destroy) (`BLK10-EXT-17`).
pub(crate) fn update_window_icons_for_dpi<F>(hwnd: HWND, dpi: u32, mut swap_handles: F)
where
    F: FnMut(HICON, HICON) -> Option<(HICON, HICON)>,
{
    if hwnd.is_null() {
        return;
    }
    // SAFETY: `GetModuleHandleW(null)` returns the current executable module handle.
    let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
    let res_id = usize::from(IDI_APP_ICON) as *const u16;
    let big_px = scale_px(32, dpi).clamp(16, 256);
    let sm_px = scale_px(16, dpi).clamp(16, 128);

    // SAFETY: `LoadImageW` without `LR_SHARED` creates owned `HICON` handles that are either
    // stored in `DynamicWindowIcons` or destroyed immediately on re-entrant fallback.
    let (new_big, new_small): (HICON, HICON) = unsafe {
        let b = LoadImageW(
            hinstance,
            res_id,
            IMAGE_ICON,
            big_px,
            big_px,
            LR_DEFAULTCOLOR,
        )
        .cast();
        let s = LoadImageW(hinstance, res_id, IMAGE_ICON, sm_px, sm_px, LR_DEFAULTCOLOR).cast();
        (b, s)
    };
    if new_big.is_null() && new_small.is_null() {
        return;
    }

    if !new_big.is_null() {
        // SAFETY: `hwnd` is live, zero `RefCell` borrows are held, and `new_big` stays alive
        // across synchronous `WM_SETICON`.
        unsafe {
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                usize::try_from(ICON_BIG).unwrap_or(1) as WPARAM,
                new_big as LPARAM,
            );
        }
    }
    if !new_small.is_null() {
        // SAFETY: `hwnd` is live, zero `RefCell` borrows are held, and `new_small` stays alive
        // across synchronous `WM_SETICON`.
        unsafe {
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                usize::try_from(ICON_SMALL).unwrap_or(0) as WPARAM,
                new_small as LPARAM,
            );
        }
    }

    let (destroy_big, destroy_small) =
        swap_handles(new_big, new_small).unwrap_or((new_big, new_small));
    if !destroy_big.is_null() {
        // SAFETY: Handle is no longer referenced by `hwnd` or `DynamicWindowIcons`.
        unsafe {
            let _ = DestroyIcon(destroy_big);
        }
    }
    if !destroy_small.is_null() {
        // SAFETY: Handle is no longer referenced by `hwnd` or `DynamicWindowIcons`.
        unsafe {
            let _ = DestroyIcon(destroy_small);
        }
    }
}

impl Drop for DynamicWindowIcons {
    fn drop(&mut self) {
        if !self.big.is_null() {
            // SAFETY: Owned non-shared `HICON` allocated by `LoadImageW`.
            unsafe {
                let _ = DestroyIcon(self.big);
            }
            self.big = ptr::null_mut();
        }
        if !self.small.is_null() {
            // SAFETY: Owned non-shared `HICON` allocated by `LoadImageW`.
            unsafe {
                let _ = DestroyIcon(self.small);
            }
            self.small = ptr::null_mut();
        }
    }
}

/// Returns the cached decoded `128x128` RGBA `B3-1` brand artwork for crisp DIB header & DWM
/// iconic thumbnail rendering (static public brand asset, zero disk I/O).
#[must_use]
pub fn brand_icon_rgba() -> Option<&'static BrandIconRgba> {
    BRAND_ICON_CACHE
        .get_or_init(decode_best_ico_png_frame)
        .as_ref()
}

fn decode_best_ico_png_frame() -> Option<BrandIconRgba> {
    let data = PCCRYPTOR_ICO_BYTES;
    if data.len() < 6 {
        return None;
    }
    let count = usize::from(u16::from_le_bytes([*data.get(4)?, *data.get(5)?]));
    // Prefer the 128x128 lossless PNG frame (falls back to largest PNG frame or image::load_from_memory).
    let mut best_png: Option<(u32, &[u8])> = None;
    for idx in 0..count {
        let off = 6 + idx * 16;
        let raw_w = u32::from(*data.get(off)?);
        let dim = if raw_w == 0 { 256 } else { raw_w };
        let size = usize::try_from(u32::from_le_bytes([
            *data.get(off + 8)?,
            *data.get(off + 9)?,
            *data.get(off + 10)?,
            *data.get(off + 11)?,
        ]))
        .ok()?;
        let img_off = usize::try_from(u32::from_le_bytes([
            *data.get(off + 12)?,
            *data.get(off + 13)?,
            *data.get(off + 14)?,
            *data.get(off + 15)?,
        ]))
        .ok()?;
        let payload = data.get(img_off..img_off.checked_add(size)?)?;
        if payload.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
            if dim == 128 {
                best_png = Some((dim, payload));
                break;
            }
            if best_png.is_none_or(|(prev_dim, _)| dim > prev_dim) {
                best_png = Some((dim, payload));
            }
        }
    }

    let img = if let Some((_, png_slice)) = best_png {
        image::load_from_memory_with_format(png_slice, image::ImageFormat::Png).ok()?
    } else {
        image::load_from_memory_with_format(data, image::ImageFormat::Ico).ok()?
    };
    let rgba_img = img.to_rgba8();
    let (width, height) = rgba_img.dimensions();
    Some(BrandIconRgba {
        width,
        height,
        rgba: rgba_img.into_raw(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex_simple(bytes: &[u8]) -> String {
        // Pure-Rust FIPS 180-4 SHA-256 for zero-extra-crate asset parity verification.
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let bit_len = (bytes.len() as u64).wrapping_mul(8);
        let mut msg = bytes.to_vec();
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
                if let Some(slot) = w.get_mut(i) {
                    *slot = u32::from_be_bytes(*word);
                }
            }
            for i in 16..64 {
                let w15 = w.get(i - 15).copied().unwrap_or(0);
                let w2 = w.get(i - 2).copied().unwrap_or(0);
                let w16 = w.get(i - 16).copied().unwrap_or(0);
                let w7 = w.get(i - 7).copied().unwrap_or(0);
                let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
                let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
                if let Some(slot) = w.get_mut(i) {
                    *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
                }
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K.get(i).copied().unwrap_or(0))
                    .wrapping_add(w.get(i).copied().unwrap_or(0));
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
            h[5] = h[5].wrapping_add(f);
            h[6] = h[6].wrapping_add(g);
            h[7] = h[7].wrapping_add(hh);
        }
        let mut out = String::with_capacity(64);
        for word in h {
            use std::fmt::Write;
            let _ = write!(out, "{word:08x}");
        }
        out
    }

    #[test]
    fn embedded_ico_matches_canonical_sha256_and_all_7_frames() {
        assert_eq!(PCCRYPTOR_ICO_BYTES.len(), 57_900);
        assert_eq!(
            sha256_hex_simple(PCCRYPTOR_ICO_BYTES),
            PCCRYPTOR_ICO_EXPECTED_SHA256
        );

        let count = u16::from_le_bytes([
            *PCCRYPTOR_ICO_BYTES.get(4).unwrap_or(&0),
            *PCCRYPTOR_ICO_BYTES.get(5).unwrap_or(&0),
        ]);
        assert_eq!(count, 7);

        let mut dims = Vec::new();
        for idx in 0..7usize {
            let w = *PCCRYPTOR_ICO_BYTES.get(6 + idx * 16).unwrap_or(&0);
            dims.push(if w == 0 { 256u32 } else { u32::from(w) });
        }
        assert_eq!(dims, vec![16, 24, 32, 48, 64, 128, 256]);
    }

    #[test]
    fn brand_icon_rgba_decodes_cleanly_to_128x128() {
        let icon = brand_icon_rgba().expect("brand icon must decode");
        assert_eq!(icon.width, 128);
        assert_eq!(icon.height, 128);
        assert_eq!(icon.rgba.len(), 128 * 128 * 4);
        let non_transparent = icon
            .rgba
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|&&[_, _, _, a]| a > 128)
            .count();
        assert!(
            non_transparent > 8_000,
            "brand icon should contain solid artwork, got {non_transparent} opaque pixels"
        );
    }
}
