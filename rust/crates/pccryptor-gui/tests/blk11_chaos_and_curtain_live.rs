//! Live Win32 regression & `CHAOS-FOOLPROOF-GATE` GUI tests for `BLK-11` Iter 2:
//! - `KB-11-05`: `SecureViewerWindow` `WM_ACTIVATE(WA_ACTIVE)` NEVER disarms `WTS_SESSION_LOCK`,
//!   `PBT_APMSUSPEND`, external-blur, or unowned-HWND curtains when a modal closes.
//! - `KB-11-06`: `SecureExplorerWindow` `WM_ACTIVATE(WA_ACTIVE)` preserves manual `ShowCurtainNow`
//!   curtain across child `SecureViewerWindow` close and validates `GW_OWNER` on `from_own_modal`.
//! - `KB-11-10` (`CF-M5`): Deterministic `1,000`-input seeded image decoder fuzzer (`PNG`/`JPEG`/
//!   `GIF`/`BMP`/`WebP`) against `decode_single_bgra_frame` & `ImageViewerState::load_from_memory`,
//!   plus huge-dimension `PNG` bomb rejection.
//! - `KB-11-11` (`DEC-009`): Main Window Decrypt mode `lbl_decrypt_info` wraps cleanly without
//!   clipping or overlap at `640×540` across `96..=192` DPI.

use std::cell::Cell;
use std::ptr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use pccryptor_core::{encrypt_bytes_to_tfs2_atomic, LockedBytes, OperationMode};
use pccryptor_gui::explorer_window::{SecureExplorerConfig, SecureExplorerWindow};
use pccryptor_gui::image_viewer::{decode_single_bgra_frame, ImageViewerState};
use pccryptor_gui::layout::{rect_h, rect_w, LayoutRects, MIN_WINDOW_H, MIN_WINDOW_W};
use pccryptor_gui::state::ThemeMode;
use pccryptor_gui::theme::{scale_px, ThemeResources};
use pccryptor_gui::viewer_window::{viewer_cmd, SecureViewerConfig, SecureViewerWindow};
use tempfile::tempdir;
use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DrawTextW, SelectObject, DT_CALCRECT, DT_LEFT, DT_NOPREFIX,
    DT_WORDBREAK,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, SendMessageW, PBT_APMSUSPEND, WA_ACTIVE, WA_INACTIVE,
    WM_ACTIVATE, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WS_POPUP, WTS_SESSION_LOCK,
};

const CHAOS_SEED: u64 = 0x5043_4352_5950_2210;

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn create_dummy_popup_window(owner: HWND) -> HWND {
    let cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
    let title: Vec<u16> = "modal\0".encode_utf16().collect();
    // SAFETY: Creates a hidden Win32 `STATIC` popup window with optional `owner` (`GW_OWNER`).
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls.as_ptr(),
            title.as_ptr(),
            WS_POPUP,
            0,
            0,
            100,
            60,
            owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert!(!hwnd.is_null(), "CreateWindowExW dummy popup failed");
    hwnd
}

#[test]
fn kb_11_05_viewer_wa_active_preserves_session_lock_suspend_and_rejects_unowned_modal() {
    let dir = tempdir().expect("tempdir");
    let pw = b"Kb11-05-Viewer-Curtain#2026";
    let enc_path = dir.path().join("note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"viewer curtain test body", &enc_path, pw, true, None)
        .expect("encrypt tfs2");

    let mut cfg = SecureViewerConfig::new(
        enc_path.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create viewer");
    let v_hwnd = viewer.hwnd();
    let owned_modal = create_dummy_popup_window(v_hwnd);
    let unowned_win = create_dummy_popup_window(ptr::null_mut());

    // Enter edit mode and dirty the document so `WM_CLOSE` enters `ViewerModalGuard` (`modal_depth == 1`).
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('X');
    assert!(viewer.snapshot().doc.dirty);

    let verified = Rc::new(Cell::new(false));
    let verified_cb = Rc::clone(&verified);
    let v_hwnd_val = v_hwnd as usize;
    let owned_val = owned_modal as usize;
    let unowned_val = unowned_win as usize;

    viewer.set_confirm_prompt(Some(Box::new(move |_title, _msg| {
        let vh = v_hwnd_val as HWND;
        let own = owned_val as HWND;
        let unown = unowned_val as HWND;

        // SAFETY: Sends genuine Win32 `WM_ACTIVATE`, `WM_WTSSESSION_CHANGE`, and `WM_POWERBROADCAST`
        // messages to the live `SecureViewerWindow` while `modal_depth == 1`.
        unsafe {
            // 1. Owned modal opens -> WA_INACTIVE(owned) arms non-latched curtain;
            //    WA_ACTIVE(unowned) MUST NOT disarm it (`KB-11-05`).
            let _ = SendMessageW(vh, WM_ACTIVATE, WA_INACTIVE as usize, own as LPARAM);
            let _ = SendMessageW(vh, WM_ACTIVATE, WA_ACTIVE as usize, unown as LPARAM);
        }
        verified_cb.set(true);
        // Return false (cancel close) so we can inspect snapshot right after modal unwinds,
        // and also run session-lock & suspend checks inside this modal window.
        false
    })));

    // Sub-check A: Unowned WA_ACTIVE during modal must leave curtain ARMED!
    viewer.send_wm_close();
    assert!(verified.get(), "confirm_prompt callback did not execute");
    assert!(
        viewer.snapshot().privacy.curtain_active,
        "KB-11-05: unowned WA_ACTIVE must NOT disarm Viewer curtain during modal"
    );
    viewer.dismiss_curtain();
    assert!(!viewer.snapshot().privacy.curtain_active);

    // Sub-check B: Normal owned modal open/close WITHOUT session lock MUST auto-restore cleanly.
    viewer.set_confirm_prompt(Some(Box::new(move |_t, _m| {
        let vh = v_hwnd_val as HWND;
        let own = owned_val as HWND;
        // SAFETY: Simulates owned modal activation + dismissal.
        unsafe {
            let _ = SendMessageW(vh, WM_ACTIVATE, WA_INACTIVE as usize, own as LPARAM);
            let _ = SendMessageW(vh, WM_ACTIVATE, WA_ACTIVE as usize, own as LPARAM);
        }
        false
    })));
    viewer.send_wm_close();
    assert!(
        !viewer.snapshot().privacy.curtain_active,
        "Normal owned modal close without lock/external blur should restore Viewer cleanly"
    );

    // Sub-check C (`KB-11-05` + `CRT-08`): WTS_SESSION_LOCK firing during modal MUST keep curtain
    // ARMED on owned modal close AND immediately wipe plaintext RAM + defer Viewer close!
    viewer.set_confirm_prompt(Some(Box::new(move |_t, _m| {
        let vh = v_hwnd_val as HWND;
        let own = owned_val as HWND;
        // SAFETY: Simulates owned modal open -> WTS_SESSION_LOCK -> owned modal close.
        unsafe {
            let _ = SendMessageW(vh, WM_ACTIVATE, WA_INACTIVE as usize, own as LPARAM);
            let _ = SendMessageW(vh, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as usize, 0);
            let _ = SendMessageW(vh, WM_ACTIVATE, WA_ACTIVE as usize, own as LPARAM);
        }
        false
    })));
    viewer.send_wm_close();
    let snap_c = viewer.snapshot();
    assert!(
        snap_c.privacy.curtain_active,
        "KB-11-05: WTS_SESSION_LOCK during modal MUST keep Viewer curtain armed on modal close"
    );
    assert!(
        snap_c.closed && viewer.document_text_zeroizing().is_empty(),
        "CRT-08: WTS_SESSION_LOCK during modal MUST wipe plaintext RAM immediately"
    );
    viewer.panic_close();

    // Sub-check D (`KB-11-05` + `CRT-08`): PBT_APMSUSPEND firing during modal MUST keep curtain
    // ARMED on owned modal close AND immediately wipe plaintext RAM + defer Viewer close!
    let mut cfg2 = SecureViewerConfig::new(enc_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg2.show_window = false;
    let viewer2 = SecureViewerWindow::create(cfg2).expect("create viewer2 for suspend check");
    let v_hwnd2 = viewer2.hwnd();
    let owned_modal2 = create_dummy_popup_window(v_hwnd2);
    viewer2.click_command(viewer_cmd::BTN_EDIT);
    viewer2.send_char('Y');
    assert!(viewer2.snapshot().doc.dirty);
    let v_hwnd2_val = v_hwnd2 as usize;
    let owned2_val = owned_modal2 as usize;
    viewer2.set_confirm_prompt(Some(Box::new(move |_t, _m| {
        let vh = v_hwnd2_val as HWND;
        let own = owned2_val as HWND;
        // SAFETY: Simulates owned modal open -> PBT_APMSUSPEND -> owned modal close.
        unsafe {
            let _ = SendMessageW(vh, WM_ACTIVATE, WA_INACTIVE as usize, own as LPARAM);
            let _ = SendMessageW(vh, WM_POWERBROADCAST, PBT_APMSUSPEND as usize, 0);
            let _ = SendMessageW(vh, WM_ACTIVATE, WA_ACTIVE as usize, own as LPARAM);
        }
        false
    })));
    viewer2.send_wm_close();
    let snap_d = viewer2.snapshot();
    assert!(
        snap_d.privacy.curtain_active,
        "KB-11-05: PBT_APMSUSPEND during modal MUST keep Viewer curtain armed on modal close"
    );
    assert!(
        snap_d.closed && viewer2.document_text_zeroizing().is_empty(),
        "CRT-08: PBT_APMSUSPEND during modal MUST wipe plaintext RAM immediately"
    );

    // SAFETY: Destroys temporary dummy popup windows cleanly.
    unsafe {
        let _ = DestroyWindow(owned_modal);
        let _ = DestroyWindow(owned_modal2);
        let _ = DestroyWindow(unowned_win);
    }
    viewer2.panic_close();
}

#[test]
fn kb_11_06_explorer_wa_active_preserves_manual_curtain_and_validates_modal_owner() {
    let dir = tempdir().expect("tempdir");
    let pw = b"Kb11-06-Explorer-Curtain#2026";
    let enc_path = dir.path().join("vault_note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"explorer curtain test body", &enc_path, pw, true, None)
        .expect("encrypt tfs2");

    let mut cfg = SecureExplorerConfig::new(
        dir.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");
    let e_hwnd = explorer.hwnd();

    // 1. Open child SecureViewerWindow and test normal non-manual child close restore.
    explorer.activate_row(0);
    assert!(explorer.snapshot().has_active_viewer);
    let child_hwnd = explorer.active_viewer_hwnd();
    assert!(!child_hwnd.is_null());

    // Simulate child viewer taking focus, then returning focus to Explorer.
    // SAFETY: Sends genuine `WM_ACTIVATE` transitions between Explorer and its live child Viewer.
    unsafe {
        let _ = SendMessageW(
            e_hwnd,
            WM_ACTIVATE,
            WA_INACTIVE as usize,
            child_hwnd as LPARAM,
        );
    }
    assert!(explorer.snapshot().session.curtain_active);
    // SAFETY: Returns focus from uncurtained child Viewer.
    unsafe {
        let _ = SendMessageW(
            e_hwnd,
            WM_ACTIVATE,
            WA_ACTIVE as usize,
            child_hwnd as LPARAM,
        );
    }
    assert!(
        !explorer.snapshot().session.curtain_active,
        "Normal child Viewer close without manual curtain should restore Explorer cleanly"
    );

    // 2. Arm MANUAL curtain (`ShowCurtainNow`) while child Viewer is open -> child Viewer close
    //    MUST NOT disarm Explorer's manual curtain (`KB-11-06`)!
    explorer.show_curtain_now();
    assert!(explorer.snapshot().session.curtain_active);
    // SAFETY: Sends `WM_ACTIVATE(WA_ACTIVE, child_hwnd)` simulating child Viewer close.
    unsafe {
        let _ = SendMessageW(
            e_hwnd,
            WM_ACTIVATE,
            WA_ACTIVE as usize,
            child_hwnd as LPARAM,
        );
    }
    assert!(
        explorer.snapshot().session.curtain_active,
        "KB-11-06: manual ShowCurtainNow MUST remain armed when child Viewer closes"
    );

    // 3. External blur (`WA_INACTIVE` with `lparam == 0`) followed by `WA_ACTIVE` from child Viewer
    //    MUST keep Explorer curtained (`KB-11-06`)!
    explorer.dismiss_curtain();
    assert!(!explorer.snapshot().session.curtain_active);
    explorer.trigger_focus_loss();
    assert!(explorer.snapshot().session.curtain_active);
    // SAFETY: Simulates child Viewer returning focus after external blur.
    unsafe {
        let _ = SendMessageW(
            e_hwnd,
            WM_ACTIVATE,
            WA_ACTIVE as usize,
            child_hwnd as LPARAM,
        );
    }
    assert!(
        explorer.snapshot().session.curtain_active,
        "KB-11-06: external focus loss MUST remain latched even if child Viewer later closes"
    );

    // 4. Unowned same-thread window `WA_ACTIVE` MUST NOT disarm Explorer curtain (`KB-11-06`).
    let unowned_win = create_dummy_popup_window(ptr::null_mut());
    // SAFETY: Sends `WM_ACTIVATE(WA_ACTIVE, unowned_win)`.
    unsafe {
        let _ = SendMessageW(
            e_hwnd,
            WM_ACTIVATE,
            WA_ACTIVE as usize,
            unowned_win as LPARAM,
        );
        let _ = DestroyWindow(unowned_win);
    }
    assert!(
        explorer.snapshot().session.curtain_active,
        "KB-11-06: unowned HWND WA_ACTIVE must never disarm Explorer curtain"
    );

    explorer.panic_close();
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn make_png_chunk(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let mut crc_in = Vec::with_capacity(4 + payload.len());
    crc_in.extend_from_slice(tag);
    crc_in.extend_from_slice(payload);
    out.extend_from_slice(&crc32_ieee(&crc_in).to_be_bytes());
    out
}

fn make_valid_1x1_png() -> Vec<u8> {
    let mut png = Vec::from(*b"\x89PNG\r\n\x1A\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png.extend_from_slice(&make_png_chunk(b"IHDR", &ihdr));
    // zlib stream for 1 scanline [0, 255, 0, 128, 255]
    let idat = [
        0x78u8, 0x01, 0x63, 0xF8, 0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x04, 0x80, 0x02, 0x7F,
    ];
    png.extend_from_slice(&make_png_chunk(b"IDAT", &idat));
    png.extend_from_slice(&make_png_chunk(b"IEND", &[]));
    png
}

fn make_png_dimension_bomb(w: u32, h: u32) -> Vec<u8> {
    let mut png = Vec::from(*b"\x89PNG\r\n\x1A\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png.extend_from_slice(&make_png_chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&make_png_chunk(
        b"IDAT",
        &[
            0x78, 0x01, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
        ],
    ));
    png.extend_from_slice(&make_png_chunk(b"IEND", &[]));
    png
}

#[test]
fn cf_m5_seeded_fuzz_image_decoders_1000_and_png_bomb() {
    let started = Instant::now();
    let mut rng = SplitMix64::new(CHAOS_SEED ^ 0x494D_4731);

    // 1. Huge-dimension PNG bomb (65535 x 65535) MUST be rejected cleanly with 0 OOM / 0 panic!
    let png_bomb = make_png_dimension_bomb(65_535, 65_535);
    assert!(
        decode_single_bgra_frame(&png_bomb).is_err(),
        "65535x65535 PNG bomb must be rejected by decode_single_bgra_frame"
    );
    let mut viewer_state = ImageViewerState::default();
    assert!(
        viewer_state.load_from_memory(&png_bomb).is_err(),
        "65535x65535 PNG bomb must be rejected by ImageViewerState::load_from_memory"
    );

    let seed_png = make_valid_1x1_png();
    let seed_gif: &[u8] =
        b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xFF\xFF\xFF!\xF9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";
    let seed_bmp: &[u8] = b"BM\x3A\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x18\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x11\x22\x33\x00";
    let seed_jpeg: &[u8] =
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xFF\xD9";
    let seed_webp: &[u8] = b"RIFF\x1A\x00\x00\x00WEBPVP8L\x0D\x00\x00\x00\x2F\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let seeds = [
        seed_png.as_slice(),
        seed_gif,
        seed_bmp,
        seed_jpeg,
        seed_webp,
        png_bomb.as_slice(),
    ];

    const ITERS: usize = 1_000;
    for i in 0..ITERS {
        let base = seeds[i % seeds.len()];
        let mut raw = base.to_vec();
        match rng.next_usize(6) {
            0 => {
                if !raw.is_empty() {
                    for _ in 0..(1 + rng.next_usize(6)) {
                        let p = rng.next_usize(raw.len());
                        raw[p] ^= 1u8 << (rng.next_usize(8) as u8);
                    }
                }
            }
            1 => {
                let cut = rng.next_usize(raw.len().saturating_add(1));
                raw.truncate(cut);
            }
            2 => {
                if raw.len() >= 16 {
                    let p = rng.next_usize(raw.len() - 8);
                    let huge = [0xFFu8, 0xFF, 0x7F, 0xFF, 0x00, 0x01, 0x00, 0x00];
                    raw[p..p + 8].copy_from_slice(&huge);
                }
            }
            3 => {
                let extra_len = 1 + rng.next_usize(128);
                let mut extra = vec![0u8; extra_len];
                rng.fill_bytes(&mut extra);
                raw.extend_from_slice(&extra);
            }
            4 => {
                let len = rng.next_usize(1024);
                raw.resize(len, 0);
                rng.fill_bytes(&mut raw);
            }
            _ => {
                if raw.len() > 8 {
                    let s = rng.next_usize(raw.len() - 4);
                    raw[s..s + 4].fill(0);
                }
            }
        }
        let _ = decode_single_bgra_frame(&raw);
        let _ = viewer_state.load_from_memory(&raw);
        viewer_state.wipe();
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(30),
        "CF-M5 1,000-input image decoder fuzzer exceeded 30s budget: {elapsed:?}"
    );
    println!(
        "CF_M5_IMAGE_FUZZ_SUMMARY seed=0x{CHAOS_SEED:016X} iters={ITERS} elapsed_ms={}",
        elapsed.as_millis()
    );
}

#[test]
fn kb_11_11_main_decrypt_lbl_info_wraps_cleanly_at_640px_all_dpis() {
    let text =
        "Автораспознавание TFS2 (MAC), совместимого TFS1, SendOtherSocials (.ssp / TFS1) и .age.";
    let wide: Vec<u16> = text.encode_utf16().collect();
    let len = i32::try_from(wide.len()).expect("len i32");

    // SAFETY: Creates a temporary memory DC for `DrawTextW(DT_CALCRECT | DT_WORDBREAK)` measurement.
    let dc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
    assert!(!dc.is_null(), "CreateCompatibleDC failed");

    for dpi in [96u32, 120, 144, 168, 192] {
        let theme = ThemeResources::new(ThemeMode::Light, dpi);
        let cw = scale_px(MIN_WINDOW_W, dpi);
        let ch = scale_px(MIN_WINDOW_H, dpi);
        let layout = LayoutRects::compute(cw, ch, dpi, OperationMode::Decrypt);

        assert!(
            layout.lbl_decrypt_info.bottom <= layout.card_mode.bottom,
            "dpi={dpi}: lbl_decrypt_info overflows card_mode"
        );
        assert!(
            layout.card_mode.bottom < layout.card_paths.top,
            "dpi={dpi}: card_mode overlaps card_paths in Decrypt mode"
        );

        let mut calc = RECT {
            left: 0,
            top: 0,
            right: rect_w(layout.lbl_decrypt_info),
            bottom: 0,
        };
        // SAFETY: Measures wrapped height using the live `theme.font_small` on `dc`.
        unsafe {
            let old = SelectObject(dc, theme.font_small.cast());
            let _ = DrawTextW(
                dc,
                wide.as_ptr(),
                len,
                ptr::from_mut(&mut calc),
                DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT,
            );
            let _ = SelectObject(dc, old);
        }
        let needed_h = rect_h(calc);
        let box_h = rect_h(layout.lbl_decrypt_info);
        assert!(
            needed_h <= box_h,
            "KB-11-11 dpi={dpi} width={cw}: lbl_decrypt_info needed {needed_h}px > allocated {box_h}px"
        );
    }

    // SAFETY: Releases temporary memory DC.
    unsafe {
        let _ = DeleteDC(dc);
    }
}

#[test]
fn ext_final_11_main_and_companion_dwm_anti_peek_and_wa_inactive_remask() {
    use std::cell::RefCell;

    use pccryptor_gui::companion::{companion_cmd, CompanionWindow};
    use pccryptor_gui::window::{control_id, AppWindow, WindowConfig};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        WM_COMMAND, WM_DWMSENDICONICLIVEPREVIEWBITMAP, WM_DWMSENDICONICTHUMBNAIL,
    };

    let dir = tempdir().expect("tempdir");
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        ..WindowConfig::default()
    })
    .expect("create AppWindow");
    let main_hwnd = app.hwnd();

    // 1. Reveal password in Main Window, then simulate WM_ACTIVATE(WA_INACTIVE) -> auto-re-masked!
    // SAFETY: Sends standard Win32 button click & activation messages to live MainWindow HWND.
    unsafe {
        let _ = SendMessageW(
            main_hwnd,
            WM_COMMAND,
            usize::from(control_id::BTN_TOGGLE_PW),
            0,
        );
    }
    assert!(
        app.snapshot()
            .expect("snapshot")
            .password_visibility
            .is_revealed(),
        "password should be revealed after toggling BTN_TOGGLE_PW"
    );
    // SAFETY: Simulates Alt+Tab / focus loss on live MainWindow HWND.
    unsafe {
        let _ = SendMessageW(main_hwnd, WM_ACTIVATE, WA_INACTIVE as usize, 0);
    }
    assert!(
        !app.snapshot()
            .expect("snapshot")
            .password_visibility
            .is_revealed(),
        "EXT-FINAL-11: Main Window must auto-re-mask revealed passwords on WM_ACTIVATE(WA_INACTIVE)"
    );

    // 2. DWM iconic thumbnail & live preview messages must be handled cleanly on Main Window.
    let thumb_lparam = ((200isize) << 16) | 120isize;
    // SAFETY: Sends genuine DWM iconic bitmap requests to live MainWindow HWND.
    unsafe {
        assert_eq!(
            SendMessageW(main_hwnd, WM_DWMSENDICONICTHUMBNAIL, 0, thumb_lparam),
            0
        );
        assert_eq!(
            SendMessageW(main_hwnd, WM_DWMSENDICONICLIVEPREVIEWBITMAP, 0, 0),
            0
        );
    }

    // 3. CompanionWindow DWM anti-peek + WM_ACTIVATE(WA_INACTIVE) password re-mask.
    let vault_slot = Rc::new(RefCell::new(None));
    let comp = CompanionWindow::create(
        vault_slot,
        dir.path().join("dummy.txt"),
        ThemeMode::Dark,
        false,
    )
    .expect("create CompanionWindow");
    let comp_hwnd = comp.hwnd();
    comp.type_password("CompanionRevealSecret#2026");
    comp.set_password_revealed(true);
    assert!(
        comp.is_password_revealed(),
        "EXT-P2-11 precondition: CompanionWindow password field must be revealed before WA_INACTIVE"
    );
    // SAFETY: Sends genuine DWM iconic bitmap and focus-loss activation messages to live CompanionWindow HWND.
    unsafe {
        assert_eq!(
            SendMessageW(comp_hwnd, WM_DWMSENDICONICTHUMBNAIL, 0, thumb_lparam),
            0
        );
        assert_eq!(
            SendMessageW(comp_hwnd, WM_DWMSENDICONICLIVEPREVIEWBITMAP, 0, 0),
            0
        );
        let _ = SendMessageW(comp_hwnd, WM_ACTIVATE, WA_INACTIVE as usize, 0);
    }
    assert!(
        !comp.is_password_revealed(),
        "EXT-P2-11: CompanionWindow must auto-re-mask revealed password on WM_ACTIVATE(WA_INACTIVE)"
    );
    comp.click_command(companion_cmd::BTN_CLOSE);
    drop(comp);
    drop(app);
}

#[test]
fn ext_final_12_curtain_dismisses_only_on_cta_button_in_viewer_and_explorer() {
    use pccryptor_gui::fluent_explorer::compute_overlay_cta_rect;
    use pccryptor_gui::fluent_viewer::compute_viewer_curtain_cta;
    use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetClientRect, WM_LBUTTONDOWN};

    let dir = tempdir().expect("tempdir");
    let pw = b"ExtFinal12Curtain#2026";
    let enc_path = dir.path().join("curtain_cta.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"curtain CTA-only dismiss test", &enc_path, pw, true, None)
        .expect("encrypt tfs2");

    let pack_lparam = |x: i32, y: i32| -> LPARAM {
        let lx = (x as u32 & 0xFFFF) as isize;
        let ly = ((y as u32 & 0xFFFF) as isize) << 16;
        lx | ly
    };

    // 1. SecureViewerWindow: click outside CTA keeps curtain ARMED; click inside CTA dismisses!
    let mut vcfg = SecureViewerConfig::new(enc_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create viewer");
    viewer.trigger_focus_loss();
    assert!(viewer.snapshot().privacy.curtain_active);

    let (v_client, v_dpi) = viewer.client_rect_and_dpi();
    let v_cta = compute_viewer_curtain_cta(v_client, v_dpi);
    // Background click outside CTA (e.g., 16, 16) MUST NOT dismiss the curtain!
    // SAFETY: Sends genuine `WM_LBUTTONDOWN` outside CTA rect to live Viewer HWND.
    unsafe {
        let _ = SendMessageW(viewer.hwnd(), WM_LBUTTONDOWN, 1, pack_lparam(16, 16));
    }
    assert!(
        viewer.snapshot().privacy.curtain_active,
        "EXT-FINAL-12: clicking background outside CTA must NOT dismiss Viewer Privacy Curtain"
    );

    // Click strictly inside CTA button MUST dismiss the curtain!
    let v_cx = i32::midpoint(v_cta.left, v_cta.right);
    let v_cy = i32::midpoint(v_cta.top, v_cta.bottom);
    // SAFETY: Sends genuine `WM_LBUTTONDOWN` inside CTA rect to live Viewer HWND.
    unsafe {
        let _ = SendMessageW(viewer.hwnd(), WM_LBUTTONDOWN, 1, pack_lparam(v_cx, v_cy));
    }
    assert!(
        !viewer.snapshot().privacy.curtain_active,
        "EXT-FINAL-12: clicking centered CTA button must dismiss Viewer Privacy Curtain"
    );
    viewer.panic_close();

    // 2. SecureExplorerWindow: click outside CTA keeps curtain ARMED; click inside CTA dismisses!
    let mut ecfg = SecureExplorerConfig::new(
        dir.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    ecfg.show_window = false;
    let explorer = SecureExplorerWindow::create(ecfg).expect("create explorer");
    explorer.show_curtain_now();
    assert!(explorer.snapshot().session.curtain_active);

    let mut e_client = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Queries client rect and DPI on live Explorer HWND.
    let e_dpi = unsafe {
        let _ = GetClientRect(explorer.hwnd(), ptr::from_mut(&mut e_client));
        GetDpiForWindow(explorer.hwnd()).max(96)
    };
    let e_cta = compute_overlay_cta_rect(e_client, e_dpi, true);

    // Click outside CTA MUST NOT dismiss Explorer curtain!
    // SAFETY: Sends genuine `WM_LBUTTONDOWN` outside CTA rect to live Explorer HWND.
    unsafe {
        let _ = SendMessageW(explorer.hwnd(), WM_LBUTTONDOWN, 1, pack_lparam(16, 16));
    }
    assert!(
        explorer.snapshot().session.curtain_active,
        "EXT-FINAL-12: clicking background outside CTA must NOT dismiss Explorer Privacy Curtain"
    );

    // Click inside CTA MUST dismiss Explorer curtain!
    let e_cx = i32::midpoint(e_cta.left, e_cta.right);
    let e_cy = i32::midpoint(e_cta.top, e_cta.bottom);
    // SAFETY: Sends genuine `WM_LBUTTONDOWN` inside CTA rect to live Explorer HWND.
    unsafe {
        let _ = SendMessageW(explorer.hwnd(), WM_LBUTTONDOWN, 1, pack_lparam(e_cx, e_cy));
    }
    assert!(
        !explorer.snapshot().session.curtain_active,
        "EXT-FINAL-12: clicking centered CTA button must dismiss Explorer Privacy Curtain"
    );
    explorer.panic_close();
}

#[test]
fn ext_final_13_zip_browser_and_xlsx_viewer_scroll_on_keys_and_mousewheel() {
    use pccryptor_core::build_zip_in_memory;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VK_DOWN, VK_HOME, VK_NEXT, VK_RIGHT};
    use windows_sys::Win32::UI::WindowsAndMessaging::{WM_KEYDOWN, WM_MOUSEWHEEL};

    let dir = tempdir().expect("tempdir");
    let pw = b"ExtFinal13Scroll#2026";

    // 1. 60-entry ZIP archive in SecureViewerWindow ZipBrowser mode.
    let mut zip_items: Vec<(String, Vec<u8>)> = Vec::with_capacity(60);
    for i in 0..60 {
        zip_items.push((
            format!("entry_{i:03}.txt"),
            format!("line {i}").into_bytes(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = zip_items
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let zip_bytes = build_zip_in_memory(&refs, true).expect("build 60-entry zip");
    let enc_zip = dir.path().join("many_entries.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &enc_zip, pw, true, None).expect("encrypt zip");

    let mut vcfg = SecureViewerConfig::new(enc_zip, LockedBytes::from_slice(pw), ThemeMode::Dark);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create zip viewer");
    let vhwnd = viewer.hwnd();
    assert_eq!(viewer.zip_browser_scroll_state(), (0, 0));

    // Press VK_DOWN 45 times -> selection advances AND scroll_row MUST advance!
    // SAFETY: Sends genuine `WM_KEYDOWN` messages to live Viewer HWND.
    unsafe {
        for _ in 0..45 {
            let _ = SendMessageW(vhwnd, WM_KEYDOWN, usize::from(VK_DOWN), 0);
        }
    }
    let (sel_after_down, scroll_after_down) = viewer.zip_browser_scroll_state();
    assert_eq!(sel_after_down, 45);
    assert!(
        scroll_after_down > 0,
        "EXT-FINAL-13: ZipBrowser scroll_row must increase when navigating down past viewport (got {scroll_after_down})"
    );

    // PageDown + MouseWheel down also scroll cleanly.
    // SAFETY: Sends `VK_NEXT` and negative `WM_MOUSEWHEEL` delta (-120 << 16).
    unsafe {
        let _ = SendMessageW(vhwnd, WM_KEYDOWN, usize::from(VK_NEXT), 0);
        let wheel_down_wparam = (((-120i16) as u16) as usize) << 16;
        let _ = SendMessageW(vhwnd, WM_MOUSEWHEEL, wheel_down_wparam, 0);
    }
    let (_, scroll_after_wheel) = viewer.zip_browser_scroll_state();
    assert!(scroll_after_wheel >= scroll_after_down);

    // VK_HOME jumps back to top (0, 0).
    // SAFETY: Sends `VK_HOME` to live Viewer HWND.
    unsafe {
        let _ = SendMessageW(vhwnd, WM_KEYDOWN, usize::from(VK_HOME), 0);
    }
    assert_eq!(viewer.zip_browser_scroll_state(), (0, 0));
    viewer.panic_close();

    // 2. 60-row x 20-col XLSX workbook in SecureViewerWindow OfficeXlsx mode.
    let mut sheet_xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
    );
    for r in 1..=60 {
        sheet_xml.push_str(&format!("<row r=\"{r}\">"));
        for c in 0..20 {
            let col = (b'A' + (c as u8)) as char;
            sheet_xml.push_str(&format!(
                "<c r=\"{col}{r}\" t=\"inlineStr\"><is><t>R{r}C{c}</t></is></c>"
            ));
        }
        sheet_xml.push_str("</row>");
    }
    sheet_xml.push_str("</sheetData></worksheet>");
    let wb_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
 xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
 <sheets><sheet name="Grid" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;
    let rels_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
 <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;
    let xlsx_bytes = build_zip_in_memory(
        &[
            ("xl/workbook.xml", wb_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ],
        true,
    )
    .expect("build xlsx zip");
    let enc_xlsx = dir.path().join("big_grid.xlsx.tfs2");
    encrypt_bytes_to_tfs2_atomic(&xlsx_bytes, &enc_xlsx, pw, true, None).expect("encrypt xlsx");

    let mut xcfg = SecureViewerConfig::new(enc_xlsx, LockedBytes::from_slice(pw), ThemeMode::Dark);
    xcfg.show_window = false;
    let xviewer = SecureViewerWindow::create(xcfg).expect("create xlsx viewer");
    let xhwnd = xviewer.hwnd();
    assert_eq!(xviewer.xlsx_scroll_state(), (0, 0, 0, 0));

    // Press VK_DOWN 45 times and VK_RIGHT 15 times -> BOTH scroll_row and scroll_col MUST advance!
    // SAFETY: Sends genuine `WM_KEYDOWN` messages to live XLSX Viewer HWND.
    unsafe {
        for _ in 0..45 {
            let _ = SendMessageW(xhwnd, WM_KEYDOWN, usize::from(VK_DOWN), 0);
        }
        for _ in 0..15 {
            let _ = SendMessageW(xhwnd, WM_KEYDOWN, usize::from(VK_RIGHT), 0);
        }
    }
    let (sel_r, sel_c, scr_r, scr_c) = xviewer.xlsx_scroll_state();
    assert_eq!((sel_r, sel_c), (45, 15));
    assert!(
        scr_r > 0 && scr_c > 0,
        "EXT-FINAL-13: XlsxViewer must scroll both vertically and horizontally with arrow keys (got scr_r={scr_r}, scr_c={scr_c})"
    );
    xviewer.panic_close();
}

#[test]
fn ext_final_17_viewer_explicitly_rejects_xlsx_sparse_and_png_65535_bombs() {
    use pccryptor_core::build_zip_in_memory;
    use pccryptor_gui::state::BannerTone;

    let dir = tempdir().expect("tempdir");
    let pw = b"ExtFinal17Bombs#2026";

    // 1. Sparse XLSX OOM bomb (2,100 rows x col 256 `IV` = 537,600 cells > 500,000 cap + XFD1048576)
    //    -> Viewer MUST fail closed with Error banner and 0 allocated sheets.
    let wb = br#"<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Bomb" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"#;
    let rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;
    let mut sparse_rows = String::with_capacity(2100 * 48 + 96);
    for r in 1..=2100u32 {
        use std::fmt::Write as _;
        let _ = write!(
            sparse_rows,
            r#"<row r="{r}"><c r="IV{r}"><v>1</v></c></row>"#
        );
    }
    sparse_rows.push_str(r#"<row r="1048576"><c r="XFD1048576"><v>1</v></c></row>"#);
    let sheet = format!(
        r#"<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{sparse_rows}</sheetData></worksheet>"#
    );
    let xlsx_bomb = build_zip_in_memory(
        &[
            ("xl/workbook.xml", wb.as_slice()),
            ("xl/_rels/workbook.xml.rels", rels.as_slice()),
            ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
        ],
        true,
    )
    .expect("build sparse xlsx bomb");
    let enc_xlsx = dir.path().join("sparse_oom.xlsx.tfs2");
    encrypt_bytes_to_tfs2_atomic(&xlsx_bomb, &enc_xlsx, pw, true, None).expect("encrypt xlsx bomb");

    let mut xcfg = SecureViewerConfig::new(enc_xlsx, LockedBytes::from_slice(pw), ThemeMode::Dark);
    xcfg.show_window = false;
    match SecureViewerWindow::create(xcfg) {
        Err(msg) => assert!(
            !msg.is_empty(),
            "EXT-FINAL-17: XLSX bomb rejection must return non-empty Russian error"
        ),
        Ok(viewer) => {
            let tone = viewer.banner_tone();
            let snap = viewer.snapshot();
            viewer.panic_close();
            assert_eq!(
                tone,
                BannerTone::Error,
                "EXT-FINAL-17: Viewer must display Error banner on sparse XLSX bomb (snap={snap:?})"
            );
            assert_eq!(
                snap.media.xlsx_sheet_count, 0,
                "EXT-FINAL-17: Viewer must allocate 0 XLSX sheets for sparse bomb"
            );
        }
    }

    // 2. 65535x65535 PNG dimension bomb -> decode_single_bgra_frame AND live Viewer MUST reject!
    let ieee_crc32 = |data: &[u8]| -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    };
    let mut png_bomb = Vec::new();
    png_bomb.extend_from_slice(b"\x89PNG\r\n\x1A\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&65_535u32.to_be_bytes());
    ihdr.extend_from_slice(&65_535u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    let push_chunk = |out: &mut Vec<u8>, tag: &[u8; 4], body: &[u8]| {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(body);
        let mut crc_in = Vec::with_capacity(4 + body.len());
        crc_in.extend_from_slice(tag);
        crc_in.extend_from_slice(body);
        out.extend_from_slice(&ieee_crc32(&crc_in).to_be_bytes());
    };
    push_chunk(&mut png_bomb, b"IHDR", &ihdr);
    push_chunk(&mut png_bomb, b"IEND", &[]);
    assert!(
        decode_single_bgra_frame(&png_bomb).is_err(),
        "EXT-FINAL-17: decode_single_bgra_frame must reject 65535x65535 PNG bomb"
    );

    let enc_png = dir.path().join("bomb_65535.png.tfs2");
    encrypt_bytes_to_tfs2_atomic(&png_bomb, &enc_png, pw, true, None).expect("encrypt png bomb");
    let mut pcfg = SecureViewerConfig::new(enc_png, LockedBytes::from_slice(pw), ThemeMode::Dark);
    pcfg.show_window = false;
    match SecureViewerWindow::create(pcfg) {
        Err(msg) => assert!(
            !msg.is_empty(),
            "EXT-FINAL-17: PNG bomb rejection must return non-empty Russian error"
        ),
        Ok(viewer) => {
            let tone = viewer.banner_tone();
            let snap = viewer.snapshot();
            viewer.panic_close();
            assert_eq!(
                tone,
                BannerTone::Error,
                "EXT-FINAL-17: Viewer must display Error banner on 65535x65535 PNG bomb (snap={snap:?})"
            );
            assert_eq!(
                snap.media.image_pixel_bytes, 0,
                "EXT-FINAL-17: Viewer must allocate 0 pixel bytes for PNG bomb"
            );
        }
    }
}

#[test]
fn ext_final_35_int08_monotonic_instant_timers_never_depend_on_wall_clock() {
    use pccryptor_gui::viewer_security::ClipboardReceipt;

    let t0 = Instant::now();
    let receipt = ClipboardReceipt {
        sequence_number: 42,
        copied_at: t0,
        clear_after: Duration::from_secs(20),
        byte_len: 16,
    };
    assert!(!receipt.is_expired(t0));
    assert_eq!(receipt.remaining_secs(t0), 20);
    assert_eq!(receipt.remaining_secs(t0 + Duration::from_secs(5)), 15);
    assert!(!receipt.is_expired(t0 + Duration::from_secs(19)));
    assert!(receipt.is_expired(t0 + Duration::from_secs(20)));
    assert_eq!(receipt.remaining_secs(t0 + Duration::from_secs(25)), 0);

    // Live Viewer & Explorer inactivity timers use monotonic Instant::now() and decrement smoothly.
    let dir = tempdir().expect("tempdir");
    let pw = b"ExtFinal35Timer#2026";
    let note = dir.path().join("timer_check.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"monotonic timer check", &note, pw, true, None)
        .expect("encrypt note");

    let mut vcfg = SecureViewerConfig::new(note, LockedBytes::from_slice(pw), ThemeMode::Dark);
    vcfg.show_window = false;
    let viewer = SecureViewerWindow::create(vcfg).expect("create viewer");
    let rem_v = viewer
        .snapshot()
        .privacy
        .inactivity_remaining_secs
        .expect("viewer inactivity timer enabled by default");
    assert!(rem_v > 0 && rem_v <= 300);
    viewer.panic_close();

    let mut ecfg = SecureExplorerConfig::new(
        dir.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    ecfg.show_window = false;
    let explorer = SecureExplorerWindow::create(ecfg).expect("create explorer");
    let rem_e = explorer
        .snapshot()
        .session
        .inactivity_remaining_secs
        .expect("explorer auto-lock timer enabled by default");
    assert!(rem_e > 0 && rem_e <= 900);
    explorer.panic_close();
}

#[test]
fn kb_14_01_main_idle_timer_wipes_main_passwords_without_killing_viewer_or_explorer() {
    use pccryptor_gui::companion::companion_cmd;
    use pccryptor_gui::state::BannerTone;
    use pccryptor_gui::viewer_security::AutoClosePreset;
    use pccryptor_gui::window::{control_id, AppWindow, WindowConfig};

    let dir = tempdir().expect("tempdir");
    let pw = "Kb14-01-MainIdle#2026";
    let note_path = dir.path().join("unsaved_safe_note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(
        b"initial safe note body",
        &note_path,
        pw.as_bytes(),
        true,
        None,
    )
    .expect("encrypt note");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create main app");

    // 1. Open Companion and unlock a PQ-A keypair + type password in Companion.
    app.click_control(control_id::BTN_COMPANION);
    app.pump_pending_messages();
    assert!(app.companion_hwnd().is_some(), "companion must open");
    app.click_companion_command(companion_cmd::BTN_GEN_PQA);
    app.type_companion_password("CompSecret#2026");
    let vault_slot = app.pq_vault_slot().expect("pq_vault_slot");
    assert!(vault_slot.borrow().is_some(), "PQ-A vault must be unlocked");
    assert!(app.companion_password_byte_len() > 0);

    // 2. Open Secure Viewer from Main, switch AutoClose -> Off, enter Edit mode, and make
    //    unsaved Safe TXT edits (`doc.dirty == true`).
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&note_path);
    app.type_password(pw);
    app.click_control(control_id::BTN_VIEWER);
    app.pump_pending_messages();
    assert!(app.viewer_hwnd().is_some(), "viewer must open");

    // Cycle default Sec120 -> Sec300 -> Off so Viewer itself stays open indefinitely.
    app.viewer_click_command(viewer_cmd::BTN_TIMEOUT);
    app.viewer_click_command(viewer_cmd::BTN_TIMEOUT);
    assert_eq!(
        app.viewer_snapshot()
            .expect("viewer snap")
            .privacy
            .auto_close,
        AutoClosePreset::Off
    );
    app.viewer_click_command(viewer_cmd::BTN_EDIT);
    for ch in " UNSAVED_EDIT_KB14".chars() {
        app.viewer_send_char(ch);
    }
    assert!(
        app.viewer_snapshot().expect("dirty viewer snap").doc.dirty,
        "Viewer must hold unsaved Safe TXT edits before Main idle timer ticks"
    );

    // 3. Re-populate Main password fields, then simulate 300 s of Main-local inactivity while
    //    Viewer was just typed into (shared UI activity is fresh!).
    app.click_control(control_id::BTN_MODE_ENCRYPT);
    app.type_password("MainLocalSecret#1");
    app.type_confirm_password("MainLocalSecret#1");
    // Touch Viewer again so shared UI activity is strictly from sibling Viewer.
    app.viewer_send_char('!');
    assert!(app.snapshot().expect("main snap").password_byte_len > 0);
    assert!(app.snapshot().expect("main snap").confirm_byte_len > 0);

    app.force_main_only_idle_tick_now();
    app.pump_pending_messages();

    let after_main_only = app.snapshot().expect("after main-only idle snap");
    assert_eq!(
        after_main_only.password_byte_len, 0,
        "KB-14-01: Main 300 s local idle must wipe Main primary password"
    );
    assert_eq!(
        after_main_only.confirm_byte_len, 0,
        "KB-14-01: Main 300 s local idle must wipe Main confirm password"
    );
    assert_eq!(after_main_only.banner_tone, BannerTone::Warning);
    assert_eq!(
        after_main_only.banner_text,
        pccryptor_gui::i18n_gui::main_ui::idle_lock_banner(
            true,
            false,
            pccryptor_gui::i18n_gui::active_lang()
        ),
        "KB-14-01: Main idle banner must not falsely claim child windows were wiped: {}",
        after_main_only.banner_text
    );
    // Viewer & unsaved Safe TXT edits MUST survive untouched!
    let v_after_local = app
        .viewer_snapshot()
        .expect("KB-14-01: Viewer must NOT be panic-closed by Main idle timer");
    assert!(!v_after_local.closed);
    assert!(
        v_after_local.doc.dirty,
        "KB-14-01: Unsaved Safe TXT edits must survive Main idle timer"
    );
    // Active PQ vault & Companion password MUST survive while sibling Viewer was active!
    assert!(
        vault_slot.borrow().is_some(),
        "KB-14-01: Shared pq_vault must NOT be wiped while sibling Viewer is active"
    );
    assert!(app.companion_password_byte_len() > 0);

    // 4. Now simulate TRUE 300 s whole-app inactivity: Main wipes Main passwords, shared pq_vault,
    //    idle Companion password & clipboard — STILL WITHOUT panic-closing Viewer!
    app.type_password("MainWholeAppPw#2");
    app.type_confirm_password("MainWholeAppPw#2");
    app.click_companion_command(companion_cmd::BTN_COPY_PUBKEY);
    assert!(app.companion_has_clipboard_receipt());

    app.force_idle_lock_timeout_now();
    app.pump_pending_messages();

    let after_whole = app.snapshot().expect("after whole-app idle snap");
    assert_eq!(after_whole.password_byte_len, 0);
    assert_eq!(after_whole.confirm_byte_len, 0);
    assert!(
        vault_slot.borrow().is_none(),
        "KB-14-01: True 300 s whole-app idle must wipe shared pq_vault"
    );
    assert_eq!(
        app.companion_password_byte_len(),
        0,
        "KB-14-01: True 300 s whole-app idle must wipe idle Companion password"
    );
    assert!(
        !app.companion_has_clipboard_receipt(),
        "KB-14-01: True 300 s whole-app idle must clear Companion protected clipboard"
    );
    let v_after_whole = app
        .viewer_snapshot()
        .expect("KB-14-01: Viewer must STILL stay alive under its own AutoClosePreset::Off");
    assert!(!v_after_whole.closed);
    assert!(
        v_after_whole.doc.dirty,
        "KB-14-01: Unsaved Safe TXT edits must survive whole-app Main idle tick"
    );

    // Cleanly close Viewer, then verify open SecureExplorerWindow also survives Main idle timer.
    app.close_active_viewer();
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(dir.path());
    app.type_password(pw);
    app.click_control(control_id::BTN_VIEWER);
    app.pump_pending_messages();
    let exp_open = app
        .explorer_snapshot()
        .expect("Explorer must open for folder source");
    assert!(!exp_open.closed);
    assert!(!exp_open.session.keyring.locked);

    app.click_control(control_id::BTN_MODE_ENCRYPT);
    app.type_password("MainExpIdlePw#3");
    app.type_confirm_password("MainExpIdlePw#3");
    app.force_idle_lock_timeout_now();
    app.pump_pending_messages();

    assert_eq!(app.snapshot().expect("main exp snap").password_byte_len, 0);
    let exp_after = app
        .explorer_snapshot()
        .expect("KB-14-01: Explorer must NOT be panic-closed by Main idle timer");
    assert!(!exp_after.closed);
    assert!(
        !exp_after.session.keyring.locked,
        "KB-14-01: Explorer must enforce its own ExplorerAutoLockPreset independently"
    );

    app.close();
}

#[test]
fn kb_14_01_companion_idle_timer_respects_sibling_window_activity_and_locks_on_whole_app_idle() {
    use pccryptor_gui::companion::companion_cmd;
    use pccryptor_gui::state::BannerTone;
    use pccryptor_gui::window::{control_id, AppWindow, WindowConfig};

    let dir = tempdir().expect("tempdir");
    let pw = "Kb14-01-CompIdle#2026";
    let note_path = dir.path().join("sibling_activity.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(
        b"sibling viewer activity body",
        &note_path,
        pw.as_bytes(),
        true,
        None,
    )
    .expect("encrypt note");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create main app");

    // 1. Open Companion, unlock PQ-A keypair, type password, and copy public key to clipboard.
    app.click_control(control_id::BTN_COMPANION);
    app.pump_pending_messages();
    app.click_companion_command(companion_cmd::BTN_GEN_PQA);
    app.type_companion_password("CompVaultSecret#2026");
    app.click_companion_command(companion_cmd::BTN_COPY_PUBKEY);

    let vault_slot = app.pq_vault_slot().expect("pq_vault_slot");
    assert!(vault_slot.borrow().is_some());
    assert!(app.companion_password_byte_len() > 0);
    assert!(app.companion_has_clipboard_receipt());

    // 2. Open Secure Viewer from Main and actively interact with Viewer (updates shared UI clock).
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&note_path);
    app.type_password(pw);
    app.click_control(control_id::BTN_VIEWER);
    app.pump_pending_messages();
    assert!(app.viewer_hwnd().is_some());
    app.viewer_click_command(viewer_cmd::BTN_WRAP);

    // 3. Companion-local timer hits 300 s while Viewer was just active -> MUST NOT wipe pq_vault!
    app.force_companion_only_idle_tick_now();
    app.pump_pending_messages();
    assert!(
        vault_slot.borrow().is_some(),
        "KB-14-01: Companion 300 s local timer must NOT wipe shared pq_vault while Viewer is active"
    );
    assert!(
        app.companion_password_byte_len() > 0,
        "KB-14-01: Companion password must remain intact while sibling window is active"
    );
    assert!(
        app.companion_has_clipboard_receipt(),
        "KB-14-01: Companion clipboard receipt must remain intact while sibling window is active"
    );

    // 4. True 300 s whole-app inactivity -> Companion MUST wipe pq_vault + password + clipboard!
    app.force_companion_idle_lock_timeout_now();
    app.pump_pending_messages();
    assert!(
        vault_slot.borrow().is_none(),
        "KB-14-01: True 300 s whole-app idle MUST wipe shared pq_vault"
    );
    assert_eq!(
        app.companion_password_byte_len(),
        0,
        "KB-14-01: True 300 s whole-app idle MUST wipe Companion password"
    );
    assert!(
        !app.companion_has_clipboard_receipt(),
        "KB-14-01: True 300 s whole-app idle MUST clear Companion protected clipboard"
    );
    let comp_snap = app
        .companion_snapshot()
        .expect("Companion remains open in locked state");
    assert!(!comp_snap.closed);
    assert!(!comp_snap.vault_unlocked);
    assert_eq!(comp_snap.status_tone, BannerTone::Warning);
    assert_eq!(
        comp_snap.status_text,
        pccryptor_gui::i18n_gui::companion_ui::idle_locked(pccryptor_gui::i18n_gui::active_lang()),
        "unexpected companion idle banner: {}",
        comp_snap.status_text
    );

    app.close();
}
