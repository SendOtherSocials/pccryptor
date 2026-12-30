//! Live Win32 GUI & multi-DPI (`96/120/144/192` DPI) integration tests for `BLK-09B` (`DEC-005`):
//! Opt-In Post-Verification Original File Shredding across Main Window, Secure Explorer, and
//! SendOtherSocials Companion.

use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pccryptor_core::{
    decrypt_age_file_atomic, decrypt_file_atomic, decrypt_sos_tfs1_extract_to_dir,
    decrypt_ssp1_file_atomic, encrypt_bytes_to_tfs2_atomic, encrypt_ssp1_file_atomic,
    legacy_tfs1_no_mac_shred_notice, pack_items_to_zip_tfs2_atomic, AgeDecryptCredentials,
    CryptoError, Lang, OperationMode, PqKeyPair, PqSuite, Ssp1EncryptOptions, ZipLimits,
    ZipPackItem, CONTENT_TYPE_FILE, SHRED_STORAGE_NOTICE_SHORT_RU,
};
use pccryptor_gui::companion::{
    companion_cmd, compute_companion_layout, generate_pq_key_in_vault, import_peer_sspk_file,
    CompanionWindow, COMP_DEF_H, COMP_DEF_W, COMP_MIN_H, COMP_MIN_W, COMP_SHRED_CHECKBOX_OFF_RU,
    COMP_SHRED_CHECKBOX_ON_RU,
};
use pccryptor_gui::explorer_ops::{
    compute_delete_confirm_layout, delete_confirm_copy, wrap_overlay_lines, DeleteTarget,
};
use pccryptor_gui::explorer_window::{
    compute_explorer_shred_rects_for_test, explorer_cmd, SecureExplorerConfig,
    SecureExplorerWindow, EXPLORER_SHRED_BTN_OFF_RU, EXPLORER_SHRED_BTN_ON_RU,
};
use pccryptor_gui::i18n_gui::{active_lang, companion_ui, explorer_ui, main_ui};
use pccryptor_gui::layout::{
    rect_h, rect_w, rect_xywh, LayoutRects, DEFAULT_WINDOW_H, DEFAULT_WINDOW_W, MIN_WINDOW_H,
    MIN_WINDOW_W,
};
use pccryptor_gui::state::{BannerTone, ThemeMode};
use pccryptor_gui::theme::{scale_px, ThemeResources};
use pccryptor_gui::viewer_window::viewer_cmd;
use pccryptor_gui::window::{
    control_id, AppWindow, WindowConfig, MAIN_SHRED_CHECKBOX_OFF_RU, MAIN_SHRED_CHECKBOX_ON_RU,
};
use tempfile::tempdir;
use windows_sys::Win32::Foundation::{RECT, SIZE};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DrawTextW, GetTextExtentPoint32W, GetTextMetricsW, SelectObject,
    DT_CALCRECT, DT_LEFT, DT_NOPREFIX, DT_WORDBREAK, HFONT, TEXTMETRICW,
};
use windows_sys::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};
use zeroize::Zeroizing;

const DPIS: [u32; 4] = [96, 120, 144, 192];

fn measure_gdi_single_line(font: HFONT, text: &str) -> (i32, i32) {
    let wide: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: Creates a memory DC, selects valid `HFONT`, measures `text`, and cleans up.
    unsafe {
        let hdc = CreateCompatibleDC(ptr::null_mut());
        assert!(!hdc.is_null(), "CreateCompatibleDC failed");
        let old = SelectObject(hdc, font.cast());
        let mut sz = SIZE { cx: 0, cy: 0 };
        let len = i32::try_from(wide.len()).expect("len fits i32");
        assert_ne!(
            GetTextExtentPoint32W(hdc, wide.as_ptr(), len, ptr::from_mut(&mut sz)),
            0
        );
        let mut tm: TEXTMETRICW = core::mem::zeroed();
        assert_ne!(GetTextMetricsW(hdc, ptr::from_mut(&mut tm)), 0);
        let _ = SelectObject(hdc, old);
        let _ = DeleteDC(hdc);
        (sz.cx, sz.cy.max(tm.tmHeight))
    }
}

fn measure_gdi_wrapped_height(font: HFONT, text: &str, max_width: i32) -> i32 {
    let wide: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: Uses `DrawTextW(DT_CALCRECT | DT_WORDBREAK)` on a memory DC with `font`.
    unsafe {
        let hdc = CreateCompatibleDC(ptr::null_mut());
        assert!(!hdc.is_null(), "CreateCompatibleDC failed");
        let old = SelectObject(hdc, font.cast());
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: max_width.max(1),
            bottom: 0,
        };
        let len = i32::try_from(wide.len()).expect("len fits i32");
        let h = DrawTextW(
            hdc,
            wide.as_ptr(),
            len,
            ptr::from_mut(&mut rc),
            DT_CALCRECT | DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
        );
        let _ = SelectObject(hdc, old);
        let _ = DeleteDC(hdc);
        h.max(rect_h(rc))
    }
}

fn assert_single_line_fits(label: &str, font: HFONT, text: &str, rc: RECT, inset: i32, dpi: u32) {
    let (tw, th) = measure_gdi_single_line(font, text);
    let avail_w = rect_w(rc) - inset * 2;
    let avail_h = rect_h(rc);
    assert!(
        tw <= avail_w,
        "dpi={dpi}: `{label}` width {tw}px > avail {avail_w}px for `{text}`"
    );
    assert!(
        th <= avail_h,
        "dpi={dpi}: `{label}` height {th}px > avail {avail_h}px for `{text}`"
    );
}

fn assert_wrapped_fits(label: &str, font: HFONT, text: &str, rc: RECT, dpi: u32) {
    let needed_h = measure_gdi_wrapped_height(font, text, rect_w(rc));
    assert!(
        needed_h <= rect_h(rc),
        "dpi={dpi}: `{label}` wrapped height {needed_h}px > rect height {}px (width={}px) for `{text}`",
        rect_h(rc),
        rect_w(rc)
    );
}

fn assert_contained(parent_name: &str, parent: RECT, child_name: &str, child: RECT, dpi: u32) {
    assert!(
        child.left >= parent.left
            && child.top >= parent.top
            && child.right <= parent.right
            && child.bottom <= parent.bottom,
        "dpi={dpi}: `{child_name}` escapes `{parent_name}`"
    );
}

fn query_recycle_bin_count(drive_root: &str) -> Option<i64> {
    let mut wide: Vec<u16> = drive_root.encode_utf16().collect();
    wide.push(0);
    let mut info = SHQUERYRBINFO {
        cbSize: u32::try_from(core::mem::size_of::<SHQUERYRBINFO>()).unwrap_or(24),
        i64Size: 0,
        i64NumItems: 0,
    };
    // SAFETY: Queries Windows Recycle Bin statistics for `drive_root` read-only.
    let hr = unsafe { SHQueryRecycleBinW(wide.as_ptr(), ptr::from_mut(&mut info)) };
    if hr == 0 {
        Some(info.i64NumItems)
    } else {
        None
    }
}

fn wait_until_worker_idle(app: &AppWindow) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(30) {
        app.pump_pending_messages();
        if let Some(snap) = app.snapshot() {
            if !snap.worker_running {
                return;
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("worker did not finish within 30s");
}

#[test]
fn blk09b_multi_dpi_zero_clipping_main_companion_explorer_and_delete_overlay() {
    for dpi in DPIS {
        let theme = ThemeResources::new(ThemeMode::Dark, dpi);

        // 1. Main Window at MIN and DEFAULT sizes.
        for (lw, lh) in [
            (MIN_WINDOW_W, MIN_WINDOW_H),
            (DEFAULT_WINDOW_W, DEFAULT_WINDOW_H),
        ] {
            let cw = scale_px(lw, dpi);
            let ch = scale_px(lh, dpi);
            let l = LayoutRects::compute(cw, ch, dpi, OperationMode::Encrypt);
            assert_contained(
                "card_mode",
                l.card_mode,
                "chk_shred_source",
                l.chk_shred_source,
                dpi,
            );
            assert_contained(
                "card_mode",
                l.card_mode,
                "lbl_shred_notice",
                l.lbl_shred_notice,
                dpi,
            );
            assert!(l.chk_shred_source.bottom < l.lbl_shred_notice.top);
            assert_single_line_fits(
                "main.chk_shred_off",
                theme.font_small,
                MAIN_SHRED_CHECKBOX_OFF_RU,
                l.chk_shred_source,
                4,
                dpi,
            );
            assert_single_line_fits(
                "main.chk_shred_on",
                theme.font_section,
                MAIN_SHRED_CHECKBOX_ON_RU,
                l.chk_shred_source,
                4,
                dpi,
            );
            assert_wrapped_fits(
                "main.lbl_shred_notice",
                theme.font_small,
                SHRED_STORAGE_NOTICE_SHORT_RU,
                l.lbl_shred_notice,
                dpi,
            );
            assert!(rect_h(l.status_banner) >= scale_px(70, dpi));
        }

        // 2. SendOtherSocials Companion at COMP_MIN_W x COMP_MIN_H (compact scrollable) and COMP_DEF_W x COMP_DEF_H (unscrolled).
        for (lw, lh, must_fit_unscrolled) in [
            (COMP_MIN_W, COMP_MIN_H, false),
            (COMP_DEF_W, COMP_DEF_H, true),
        ] {
            let ccw = scale_px(lw, dpi);
            let cch = scale_px(lh, dpi);
            let cl = compute_companion_layout(ccw, cch, dpi);
            if must_fit_unscrolled {
                assert!(
                    cl.content_height <= cch,
                    "dpi={dpi}: Companion default layout must fit without scroll (content_h={} > ch={cch})",
                    cl.content_height
                );
            }
            let ccanvas = rect_xywh(0, 0, ccw, cch.max(cl.content_height));
            assert_contained(
                "comp.card_encrypt",
                cl.card_encrypt,
                "chk_shred_source",
                cl.chk_shred_source,
                dpi,
            );
            assert_contained(
                "comp.card_encrypt",
                cl.card_encrypt,
                "shred_notice",
                cl.shred_notice,
                dpi,
            );
            assert_contained(
                "comp.canvas",
                ccanvas,
                "chk_shred_source",
                cl.chk_shred_source,
                dpi,
            );
            assert_contained("comp.canvas", ccanvas, "shred_notice", cl.shred_notice, dpi);
            assert!(cl.btn_row3[0].bottom < cl.chk_shred_source.top);
            assert!(cl.chk_shred_source.bottom < cl.shred_notice.top);
            assert!(cl.shred_notice.bottom < cl.status_bar.top);
            assert_single_line_fits(
                "comp.chk_shred_off",
                theme.font_small,
                COMP_SHRED_CHECKBOX_OFF_RU,
                cl.chk_shred_source,
                4,
                dpi,
            );
            assert_single_line_fits(
                "comp.chk_shred_on",
                theme.font_section,
                COMP_SHRED_CHECKBOX_ON_RU,
                cl.chk_shred_source,
                4,
                dpi,
            );
            assert_wrapped_fits(
                "comp.shred_notice",
                theme.font_small,
                SHRED_STORAGE_NOTICE_SHORT_RU,
                cl.shred_notice,
                dpi,
            );
        }

        // 3. Secure Explorer shred toolbar button + honest warning bar (2-line wrapped at compact 640px, 1-line at wide desktop).
        let (ex_client, shred_btn, shred_bar) = compute_explorer_shred_rects_for_test(dpi);
        assert_contained("explorer.client", ex_client, "btn_shred", shred_btn, dpi);
        assert_contained("explorer.client", ex_client, "shred_bar", shred_bar, dpi);
        assert_single_line_fits(
            "explorer.btn_shred_off",
            theme.font_small,
            EXPLORER_SHRED_BTN_OFF_RU,
            shred_btn,
            4,
            dpi,
        );
        assert_single_line_fits(
            "explorer.btn_shred_on",
            theme.font_section,
            EXPLORER_SHRED_BTN_ON_RU,
            shred_btn,
            4,
            dpi,
        );
        let shred_txt_rc = rect_xywh(
            shred_bar.left + scale_px(37, dpi),
            shred_bar.top + scale_px(4, dpi),
            (rect_w(shred_bar) - scale_px(121, dpi)).max(40),
            (rect_h(shred_bar) - scale_px(8, dpi)).max(16),
        );
        assert_wrapped_fits(
            "explorer.shred_bar.compact",
            theme.font_small,
            SHRED_STORAGE_NOTICE_SHORT_RU,
            shred_txt_rc,
            dpi,
        );
        let wide_rects = pccryptor_gui::fluent_explorer::compute_fluent_explorer_rects(
            scale_px(pccryptor_gui::fluent_explorer::FLUENT_EXPLORER_DEF_W, dpi),
            scale_px(pccryptor_gui::fluent_explorer::FLUENT_EXPLORER_DEF_H, dpi),
            dpi,
            pccryptor_gui::fluent_explorer::ExplorerLayoutInput::new(
                pccryptor_gui::fluent_explorer::ExplorerLayoutInput::TREE_VISIBLE
                    | pccryptor_gui::fluent_explorer::ExplorerLayoutInput::SHRED_ORIGINALS,
            ),
        );
        let wide_shred_txt = rect_xywh(
            wide_rects.shred_bar.left + scale_px(37, dpi),
            wide_rects.shred_bar.top,
            (wide_rects.btn_shred_off.left - scale_px(43, dpi)).max(40),
            rect_h(wide_rects.shred_bar),
        );
        assert_single_line_fits(
            "explorer.shred_bar.wide",
            theme.font_small,
            SHRED_STORAGE_NOTICE_SHORT_RU,
            wide_shred_txt,
            0,
            dpi,
        );

        // 4. Upgraded DeleteConfirmOverlay (CSPRNG + zeroes + MFT copy + SSD notice).
        let overlay_client = rect_xywh(0, 0, scale_px(860, dpi), scale_px(560, dpi));
        let target = DeleteTarget::DiskFile {
            path: PathBuf::from("vault.tfs2"),
            display_label: Zeroizing::new(String::from("vault.tfs2")),
        };
        for ow in [false, true] {
            let copy = delete_confirm_copy(&target, ow);
            let dl = compute_delete_confirm_layout(overlay_client, dpi, &target, ow);
            assert_contained("client", overlay_client, "del.card", dl.card, dpi);
            assert_single_line_fits(
                "del.toggle_shred",
                theme.font_small,
                copy.primary_ru,
                dl.toggle_zero,
                scale_px(6, dpi),
                dpi,
            );
            let (lines, cnt) = wrap_overlay_lines(copy.notice_ru, 60);
            assert_eq!(cnt, dl.notice_line_count);
            for i in 0..cnt {
                assert_single_line_fits(
                    &format!("del.notice[{i}]"),
                    theme.font_small,
                    lines[i],
                    dl.notice_lines[i],
                    0,
                    dpi,
                );
                assert!(dl.notice_lines[i].bottom < dl.btn_delete.top);
            }
        }
    }
}

#[test]
fn blk09b_main_window_shred_defaults_resets_confirm_decline_and_e2e_file_folder_tfs1() {
    let dir = tempdir().expect("tempdir");
    let prompts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let approve = Arc::new(Mutex::new(false));

    let prompts_hook = Arc::clone(&prompts);
    let approve_hook = Arc::clone(&approve);

    let cfg = WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: Some(Box::new(move |text| {
            prompts_hook.lock().expect("lock").push(text.to_owned());
            *approve_hook.lock().expect("lock")
        })),
    };
    let app = AppWindow::create(cfg).expect("create AppWindow");

    // 1. Strictly OFF by default.
    assert!(!app
        .snapshot()
        .expect("snap")
        .shred_source_after_verify
        .is_enabled());
    assert!(app.is_control_enabled(control_id::CHK_SHRED_SOURCE));

    // 2. Toggle ON -> Decrypt mode MUST reset to OFF & disable control.
    app.click_control(control_id::CHK_SHRED_SOURCE);
    assert!(app
        .snapshot()
        .expect("snap")
        .shred_source_after_verify
        .is_enabled());
    app.click_control(control_id::BTN_MODE_DECRYPT);
    let dec_snap = app.snapshot().expect("snap");
    assert_eq!(dec_snap.mode, OperationMode::Decrypt);
    assert!(!dec_snap.shred_source_after_verify.is_enabled());
    assert!(!app.is_control_enabled(control_id::CHK_SHRED_SOURCE));

    // 3. Back to Encrypt stays OFF -> toggle ON -> «Очистить» MUST reset to OFF!
    app.click_control(control_id::BTN_MODE_ENCRYPT);
    assert!(!app
        .snapshot()
        .expect("snap")
        .shred_source_after_verify
        .is_enabled());
    app.click_control(control_id::CHK_SHRED_SOURCE);
    assert!(app
        .snapshot()
        .expect("snap")
        .shred_source_after_verify
        .is_enabled());
    app.click_control(control_id::BTN_CLEAR_ALL);
    assert!(!app
        .snapshot()
        .expect("snap")
        .shred_source_after_verify
        .is_enabled());

    // 4. Decline confirmation leaves source 100% untouched and does not write dest.
    let src_file = dir.path().join("report.txt");
    let dst_file = dir.path().join("report.txt.tfs2");
    let payload = b"MAIN_WINDOW_VERIFIED_SHRED_BLK09B";
    fs::write(&src_file, payload).expect("write src");

    app.set_source_path(&src_file);
    app.set_destination_path(&dst_file);
    app.type_password("MainShredPass#09");
    app.type_confirm_password("MainShredPass#09");
    app.click_control(control_id::CHK_SHRED_SOURCE);
    assert!(app
        .snapshot()
        .expect("snap")
        .shred_source_after_verify
        .is_enabled());
    app.click_control(control_id::BTN_START);
    app.pump_pending_messages();

    assert_eq!(fs::read(&src_file).expect("src intact"), payload);
    assert!(!dst_file.exists());
    {
        let log = prompts.lock().expect("lock");
        assert_eq!(log.len(), 1);
        assert!(log[0].contains("CSPRNG"));
        assert!(log[0].contains("HMAC-SHA256"));
        assert!(log[0].contains("SSD/NVMe"));
    }

    // 5. Confirm single-file TFS2 shred -> removes source bypassing Recycle Bin, decrypts exact.
    *approve.lock().expect("lock") = true;
    let drive_root = format!(
        "{}\\",
        dir.path()
            .to_string_lossy()
            .chars()
            .take(2)
            .collect::<String>()
    );
    let rb_before = query_recycle_bin_count(&drive_root);

    app.type_password("MainShredPass#09");
    app.type_confirm_password("MainShredPass#09");
    app.click_control(control_id::BTN_START);
    wait_until_worker_idle(&app);

    assert!(
        !src_file.exists(),
        "source must be shredded after HMAC verification"
    );
    assert!(dst_file.exists());
    let snap_done = app.snapshot().expect("snap");
    assert_eq!(snap_done.banner_tone, BannerTone::Success);
    let expected_shred_1 = match active_lang() {
        Lang::En => "Shredded verified sources: 1",
        Lang::Ru => "Уничтожено исходников после проверки: 1",
        Lang::De => "Geschredderte Quellen nach Prüfung: 1",
        Lang::Fr => "Sources détruites après vérification : 1",
        Lang::Es => "Orígenes destruidos tras verificación: 1",
        Lang::PtBr => "Origens destruídas após verificação: 1",
        Lang::ZhCn => "校验后已粉碎源文件：1",
        Lang::Ja => "検証後に元ファイルを完全消去: 1",
    };
    assert!(
        snap_done.banner_text.contains(expected_shred_1),
        "banner={}",
        snap_done.banner_text
    );
    let before =
        rb_before.expect("EXT-37: SHQueryRecycleBinW must return Some(_) on local NTFS drive");
    let after = query_recycle_bin_count(&drive_root)
        .expect("EXT-37: post-shred SHQueryRecycleBinW must return Some(_) on local NTFS drive");
    assert!(
        after <= before,
        "shredding must bypass Windows Recycle Bin (before={before}, after={after})"
    );
    let dec_out = dir.path().join("report_restored.txt");
    decrypt_file_atomic(
        &dst_file,
        &dec_out,
        b"MainShredPass#09",
        false,
        None,
        |_, _| {},
    )
    .expect("decrypt tfs2");
    assert_eq!(fs::read(&dec_out).expect("dec"), payload);

    // 6. Confirmed folder TFS2 shred cleans empty source directory tree.
    let src_dir = dir.path().join("docs_src");
    let dst_dir = dir.path().join("docs_enc");
    fs::create_dir_all(src_dir.join("nested")).expect("mkdir");
    fs::write(src_dir.join("a.txt"), b"FOLDER_A").expect("write a");
    fs::write(src_dir.join("nested").join("b.txt"), b"FOLDER_B").expect("write b");

    app.set_source_path(&src_dir);
    app.set_destination_path(&dst_dir);
    app.type_password("FolderMainPass#09");
    app.type_confirm_password("FolderMainPass#09");
    app.click_control(control_id::BTN_START);
    wait_until_worker_idle(&app);

    assert!(
        !src_dir.exists(),
        "empty source folder tree must be removed"
    );
    assert!(dst_dir.join("a.txt").exists());
    assert!(dst_dir.join("nested").join("b.txt").exists());
    let snap_dir = app.snapshot().expect("snap");
    let expected_shred_2 = match active_lang() {
        Lang::En => "Shredded verified sources: 2",
        Lang::Ru => "Уничтожено исходников после проверки: 2",
        Lang::De => "Geschredderte Quellen nach Prüfung: 2",
        Lang::Fr => "Sources détruites après vérification : 2",
        Lang::Es => "Orígenes destruidos tras verificación: 2",
        Lang::PtBr => "Origens destruídas após verificação: 2",
        Lang::ZhCn => "校验后已粉碎源文件：2",
        Lang::Ja => "検証後に元ファイルを完全消去: 2",
    };
    assert!(
        snap_dir.banner_text.contains(expected_shred_2),
        "banner={}",
        snap_dir.banner_text
    );

    // 7. Confirmed legacy TFS1 shred emits explicit no-MAC warning in prompt & completion banner.
    let src_legacy = dir.path().join("old.txt");
    let dst_legacy = dir.path().join("old.txt.tfs1");
    fs::write(&src_legacy, b"LEGACY_MAIN_SHRED").expect("write legacy");
    app.click_control(control_id::BTN_FMT_TFS1);
    app.set_source_path(&src_legacy);
    app.set_destination_path(&dst_legacy);
    app.type_password("LegacyMain#09");
    app.type_confirm_password("LegacyMain#09");
    app.click_control(control_id::BTN_START);
    wait_until_worker_idle(&app);

    assert!(!src_legacy.exists());
    let snap_legacy = app.snapshot().expect("snap");
    assert_eq!(snap_legacy.banner_tone, BannerTone::Warning);
    assert!(
        snap_legacy
            .banner_text
            .contains(legacy_tfs1_no_mac_shred_notice(active_lang())),
        "banner={}",
        snap_legacy.banner_text
    );
    app.close();
}

#[test]
fn blk09b_explorer_shred_add_to_folder_add_to_zip_pack_zip_and_delete_overlay() {
    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let inbox_dir = dir.path().join("inbox");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&inbox_dir).expect("mkdir inbox");

    let pw = b"ExplorerShred#09";
    let existing_zip = vault_dir.join("box.zip.tfs2");
    pack_items_to_zip_tfs2_atomic(
        &[ZipPackItem::Memory {
            archive_path: Zeroizing::new(String::from("seed.txt")),
            data: Zeroizing::new(b"SEED_ENTRY".to_vec()),
            modified_unix_secs: None,
            compress: true,
        }],
        &existing_zip,
        pw,
        false,
        None,
    )
    .expect("create seed zip");

    let approve = Arc::new(Mutex::new(false));
    let approve_cb = Arc::clone(&approve);
    let mut cfg = SecureExplorerConfig::new(
        vault_dir.clone(),
        pccryptor_core::LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(move |_t, _m| *approve_cb.lock().expect("lock")));
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    // 1. Strictly OFF by default; Lock Session resets to OFF!
    assert!(!explorer.snapshot().vault.shred_source_after_verify);
    explorer.click_command(explorer_cmd::BTN_SHRED_ORIGINALS);
    assert!(explorer.snapshot().vault.shred_source_after_verify);
    explorer.click_command(explorer_cmd::BTN_LOCK_SESSION);
    assert!(!explorer.snapshot().vault.shred_source_after_verify);

    // Re-unlock session.
    explorer.activate_selected();
    explorer.submit_password_prompt("ExplorerShred#09", true);
    assert!(!explorer.snapshot().session.keyring.locked);

    // 2. Add file to disk folder: decline leaves source intact; confirm encrypts & shreds source.
    let ext_disk = inbox_dir.join("note_disk.txt");
    fs::write(&ext_disk, b"EXPLORER_DISK_SHRED_09").expect("write ext_disk");
    explorer.set_shred_source_after_verify(true);
    explorer.import_external_files(std::slice::from_ref(&ext_disk));
    assert!(ext_disk.exists(), "decline must leave source untouched");
    assert!(!vault_dir.join("note_disk.txt.tfs2").exists());

    *approve.lock().expect("lock") = true;
    explorer.import_external_files(std::slice::from_ref(&ext_disk));
    assert!(
        !ext_disk.exists(),
        "confirmed Add-to-folder must shred source"
    );
    let encrypted_disk = vault_dir.join("note_disk.txt.tfs2");
    assert!(encrypted_disk.exists());
    let dec_disk = dir.path().join("note_disk_dec.txt");
    decrypt_file_atomic(&encrypted_disk, &dec_disk, pw, false, None, |_, _| {}).expect("dec");
    assert_eq!(
        fs::read(&dec_disk).expect("read"),
        b"EXPLORER_DISK_SHRED_09"
    );

    // 3. Create ZIP vault from folder with shred ON -> packs, verifies HMAC+ZIP, shreds folder.
    let pack_src_dir = inbox_dir.join("pack_me");
    fs::create_dir_all(&pack_src_dir).expect("mkdir pack_me");
    fs::write(pack_src_dir.join("p.txt"), b"PACKED_IN_EXPLORER_09").expect("write p");
    explorer
        .create_zip_vault_from_paths(std::slice::from_ref(&pack_src_dir), "archive_new.zip.tfs2");
    assert!(
        !pack_src_dir.exists(),
        "Create ZIP vault must shred source dir after verification"
    );
    assert!(vault_dir.join("archive_new.zip.tfs2").exists());

    // 4. Add file into open TFS2 ZIP vault with shred ON -> verifies HMAC+entry, shreds source.
    let rows = explorer.row_display_names_zeroizing();
    let box_idx = rows
        .iter()
        .position(|n| n.as_str() == "box.zip.tfs2")
        .expect("find box.zip.tfs2");
    explorer.activate_row(box_idx);
    assert!(explorer.snapshot().view.in_archive);

    let ext_zip = inbox_dir.join("inside_zip.txt");
    fs::write(&ext_zip, b"EXPLORER_ZIP_SHRED_09").expect("write ext_zip");
    explorer.import_external_files(std::slice::from_ref(&ext_zip));
    assert!(
        !ext_zip.exists(),
        "Add-to-open-ZIP must shred source after verification"
    );
    let inner_names = explorer.row_display_names_zeroizing();
    assert!(inner_names.iter().any(|n| n.as_str() == "inside_zip.txt"));

    // 5. Go up to disk folder and verify upgraded DeleteConfirmOverlay shredder.
    explorer.click_command(explorer_cmd::BTN_UP);
    assert!(!explorer.snapshot().view.in_archive);
    let kill_file = vault_dir.join("to_shred.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"DELETE_SHRED_ME", &kill_file, pw, false, None).expect("enc");
    // Creating a folder triggers a synchronous refresh of `vault_dir` so `to_shred.tfs2` appears.
    explorer.create_folder("tmp_refresh");
    let disk_rows = explorer.row_display_names_zeroizing();
    let kill_idx = disk_rows
        .iter()
        .position(|n| n.as_str() == "to_shred.tfs2")
        .expect("find to_shred.tfs2");
    explorer.select_row(kill_idx);
    explorer.open_delete_confirm_for_selected();
    explorer.delete_confirm_set_zero_overwrite(true);
    explorer.confirm_active_delete();
    assert!(!kill_file.exists());
    assert_eq!(
        explorer.snapshot().banner_text,
        explorer_ui::exp_shred_done(active_lang()),
        "banner={}",
        explorer.snapshot().banner_text
    );
    explorer.panic_close();
}

#[test]
fn blk09b_companion_shred_defaults_clear_reset_and_ssp_age_sos_tfs1_e2e() {
    let dir = tempdir().expect("tempdir");
    let vault_slot = Rc::new(RefCell::new(None));
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "CompShredKey", None).expect("gen key");

    let comp = CompanionWindow::create(
        Rc::clone(&vault_slot),
        PathBuf::new(),
        ThemeMode::Light,
        false,
    )
    .expect("create CompanionWindow");

    // 1. Strictly OFF by default; Companion «Очистить» resets to OFF!
    assert!(!comp.snapshot().shred_source_after_verify.is_enabled());
    comp.click_command(companion_cmd::CHK_SHRED_SOURCE);
    assert!(comp.snapshot().shred_source_after_verify.is_enabled());
    comp.click_command(companion_cmd::BTN_CLEAR_ALL);
    assert!(!comp.snapshot().shred_source_after_verify.is_enabled());
    // Re-generate key since BTN_CLEAR_ALL wiped vault_slot.
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "CompShredKey2", None).expect("gen key 2");

    let approve = Arc::new(Mutex::new(false));
    let seen_prompts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let approve_cb = Arc::clone(&approve);
    let prompts_cb = Arc::clone(&seen_prompts);
    comp.set_confirm_prompt(Some(Box::new(move |_title, msg| {
        prompts_cb.lock().expect("lock").push(msg.to_owned());
        *approve_cb.lock().expect("lock")
    })));

    // 2. Toggle ON and decline -> .ssp source stays 100% untouched.
    comp.click_command(companion_cmd::CHK_SHRED_SOURCE);
    assert!(comp.snapshot().shred_source_after_verify.is_enabled());

    let ssp_src = dir.path().join("msg.bin");
    let ssp_dst = dir.path().join("msg.ssp");
    let ssp_dec = dir.path().join("msg_dec.bin");
    fs::write(&ssp_src, b"COMP_SSP_SHRED_09").expect("write ssp");
    assert!(!comp.execute_encrypt_ssp_to(&ssp_src, &ssp_dst));
    assert_eq!(fs::read(&ssp_src).expect("intact"), b"COMP_SSP_SHRED_09");
    assert!(!ssp_dst.exists());

    // 3. Approve -> .ssp encrypts, verifies AEAD, shreds source, decrypts byte-identically.
    *approve.lock().expect("lock") = true;
    assert!(comp.execute_encrypt_ssp_to(&ssp_src, &ssp_dst));
    assert!(!ssp_src.exists());
    let vault_ref = vault_slot.borrow().clone().expect("vault");
    let keys = vault_ref.own_keypairs();
    decrypt_ssp1_file_atomic(&ssp_dst, &ssp_dec, &keys, false, None).expect("dec ssp");
    assert_eq!(fs::read(&ssp_dec).expect("ssp dec"), b"COMP_SSP_SHRED_09");

    // 4. Companion .age with shred ON -> encrypts, verifies MAC+STREAM, shreds source.
    let age_src = dir.path().join("age_doc.txt");
    let age_dst = dir.path().join("age_doc.age");
    let age_dec = dir.path().join("age_doc_dec.txt");
    fs::write(&age_src, b"COMP_AGE_SHRED_09").expect("write age");
    comp.type_password("CompAgePass#09");
    assert!(comp.execute_encrypt_age_to(&age_src, &age_dst));
    assert!(!age_src.exists());
    let creds = AgeDecryptCredentials::passphrase(b"CompAgePass#09");
    decrypt_age_file_atomic(&age_dst, &age_dec, &creds, false, None).expect("dec age");
    assert_eq!(fs::read(&age_dec).expect("age dec"), b"COMP_AGE_SHRED_09");

    // 5. Companion SOS TFS1 with shred ON -> prompt includes legacy no-MAC warning, shreds source.
    let sos_src = dir.path().join("sos_doc.txt");
    let sos_dst = dir.path().join("sos_doc.zip");
    let sos_dec = dir.path().join("sos_out");
    fs::write(&sos_src, b"COMP_SOS_TFS1_SHRED_09").expect("write sos");
    comp.type_password("CompSosPass#09");
    assert!(comp.execute_encrypt_sos_tfs1_to(&sos_src, &sos_dst));
    assert!(!sos_src.exists());
    assert!(
        seen_prompts
            .lock()
            .expect("lock")
            .last()
            .expect("prompt")
            .contains(legacy_tfs1_no_mac_shred_notice(active_lang())),
        "SOS TFS1 shred prompt must contain legacy no-MAC warning"
    );
    decrypt_sos_tfs1_extract_to_dir(
        &sos_dst,
        &sos_dec,
        b"CompSosPass#09",
        ZipLimits::default(),
        false,
        None,
    )
    .expect("dec sos");
    assert_eq!(
        fs::read(sos_dec.join("sos_doc.txt")).expect("sos dec"),
        b"COMP_SOS_TFS1_SHRED_09"
    );

    comp.close();
}

#[test]
fn kb09_01_explorer_wts_session_lock_during_modal_aborts_disk_zip_create_and_open_zip_and_handles_hardlinks(
) {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageW, WM_COMMAND, WM_WTSSESSION_CHANGE,
    };

    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let inbox_dir = dir.path().join("inbox");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&inbox_dir).expect("mkdir inbox");

    let pw = b"Kb0901LockModal#2026";
    let existing_zip = vault_dir.join("open_box.zip.tfs2");
    pack_items_to_zip_tfs2_atomic(
        &[ZipPackItem::Memory {
            archive_path: Zeroizing::new(String::from("seed.txt")),
            data: Zeroizing::new(b"SEED_OPEN_ZIP".to_vec()),
            modified_unix_secs: None,
            compress: true,
        }],
        &existing_zip,
        pw,
        false,
        None,
    )
    .expect("create seed zip");

    // Shared hook state: when `lock_on_modal == true`, fires real `WM_WTSSESSION_CHANGE(0x7)`
    // AND attempts a re-entrant `WM_COMMAND` while the modal is open, THEN returns `true` (IDYES)!
    let hwnd_slot: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let lock_on_modal = Arc::new(Mutex::new(true));
    let reentrant_attempted = Arc::new(Mutex::new(false));
    let hwnd_cb = Arc::clone(&hwnd_slot);
    let lock_cb = Arc::clone(&lock_on_modal);
    let reent_cb = Arc::clone(&reentrant_attempted);

    let mut cfg = SecureExplorerConfig::new(
        vault_dir.clone(),
        pccryptor_core::LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(move |_t, _m| {
        let raw_hwnd = *hwnd_cb.lock().expect("lock") as HWND;
        if !raw_hwnd.is_null() {
            // Re-entrant mutating command while modal_depth > 0 MUST be ignored!
            *reent_cb.lock().expect("lock") = true;
            // SAFETY: Dispatches synthetic `WM_COMMAND(BTN_NEW_FOLDER)` while modal is open.
            unsafe {
                let _ = SendMessageW(
                    raw_hwnd,
                    WM_COMMAND,
                    usize::from(explorer_cmd::BTN_NEW_FOLDER),
                    0,
                );
            }
            if *lock_cb.lock().expect("lock") {
                // SAFETY: Dispatches real `WM_WTSSESSION_CHANGE(WTS_SESSION_LOCK=0x7)` during modal!
                unsafe {
                    let _ = SendMessageW(raw_hwnd, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
            }
        }
        // Attacker / stale dialog clicks IDYES AFTER WTS_SESSION_LOCK!
        true
    }));

    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");
    *hwnd_slot.lock().expect("lock") = explorer.hwnd() as usize;

    // 1. Disk folder import + shred ON -> WTS_SESSION_LOCK during confirm modal + IDYES ->
    //    MUST abort with 0 files encrypted & 0 files shredded!
    let victim_disk = inbox_dir.join("victim_disk.txt");
    fs::write(&victim_disk, b"VICTIM_DISK_MUST_SURVIVE").expect("write victim_disk");
    explorer.set_shred_source_after_verify(true);
    explorer.import_external_files(std::slice::from_ref(&victim_disk));

    assert!(*reentrant_attempted.lock().expect("lock"));
    let snap1 = explorer.snapshot();
    assert!(snap1.session.keyring.locked, "session must be locked");
    assert!(
        !snap1.vault.shred_source_after_verify,
        "shred flag must be wiped"
    );
    assert!(
        !snap1.overlay.text_input_open,
        "re-entrant BTN_NEW_FOLDER during native modal must be rejected by modal_depth"
    );
    assert_eq!(
        fs::read(&victim_disk).expect("victim_disk must survive intact"),
        b"VICTIM_DISK_MUST_SURVIVE"
    );
    assert!(
        !vault_dir.join("victim_disk.txt.tfs2").exists(),
        "must NOT encrypt file after WTS_SESSION_LOCK"
    );

    // 2. Unlock -> Create ZIP vault + shred ON -> WTS_SESSION_LOCK during confirm modal + IDYES ->
    //    MUST abort with 0 ZIPs created & 0 sources shredded!
    explorer.activate_selected();
    explorer.submit_password_prompt("Kb0901LockModal#2026", true);
    assert!(!explorer.snapshot().session.keyring.locked);

    let victim_zip = inbox_dir.join("victim_zip.txt");
    fs::write(&victim_zip, b"VICTIM_ZIP_MUST_SURVIVE").expect("write victim_zip");
    explorer.set_shred_source_after_verify(true);
    explorer.create_zip_vault_from_paths(std::slice::from_ref(&victim_zip), "aborted.zip.tfs2");

    let snap2 = explorer.snapshot();
    assert!(snap2.session.keyring.locked);
    assert!(!snap2.vault.shred_source_after_verify);
    assert_eq!(
        fs::read(&victim_zip).expect("victim_zip must survive intact"),
        b"VICTIM_ZIP_MUST_SURVIVE"
    );
    assert!(
        !vault_dir.join("aborted.zip.tfs2").exists(),
        "must NOT create ZIP vault after WTS_SESSION_LOCK"
    );

    // 3. Unlock -> Open TFS2 ZIP vault -> Add file + shred ON -> WTS_SESSION_LOCK during modal + IDYES ->
    //    MUST abort with 0 ZIP mutations & 0 sources shredded!
    explorer.activate_selected();
    explorer.submit_password_prompt("Kb0901LockModal#2026", true);
    let rows = explorer.row_display_names_zeroizing();
    let box_idx = rows
        .iter()
        .position(|n| n.as_str() == "open_box.zip.tfs2")
        .expect("find open_box.zip.tfs2");
    explorer.activate_row(box_idx);
    assert!(explorer.snapshot().view.in_archive);

    let victim_open_zip = inbox_dir.join("victim_open_zip.txt");
    fs::write(&victim_open_zip, b"VICTIM_OPEN_ZIP_MUST_SURVIVE").expect("write victim_open_zip");
    explorer.set_shred_source_after_verify(true);
    explorer.import_external_files(std::slice::from_ref(&victim_open_zip));

    let snap3 = explorer.snapshot();
    assert!(snap3.session.keyring.locked);
    assert!(!snap3.vault.shred_source_after_verify);
    assert!(
        !snap3.view.in_archive,
        "archive must be closed & wiped on lock"
    );
    assert_eq!(
        fs::read(&victim_open_zip).expect("victim_open_zip must survive intact"),
        b"VICTIM_OPEN_ZIP_MUST_SURVIVE"
    );

    // 4. Unlock -> Disable lock-on-modal -> Explorer disk import of NTFS hardlink siblings +
    //    duplicate path `[a.bin, b.bin, a.bin]` with shred ON -> BOTH decrypt byte-identically!
    *lock_on_modal.lock().expect("lock") = false;
    explorer.activate_selected();
    explorer.submit_password_prompt("Kb0901LockModal#2026", true);
    explorer.set_shred_source_after_verify(true);

    let hl_payload = vec![0x6Cu8; 80_000];
    let hl_a = inbox_dir.join("hl_a.bin");
    let hl_b = inbox_dir.join("hl_b.bin");
    fs::write(&hl_a, &hl_payload).expect("write hl_a");
    fs::hard_link(&hl_a, &hl_b).expect("hard_link hl_b");

    explorer.import_external_files(&[hl_a.clone(), hl_b.clone(), hl_a.clone()]);
    assert!(!hl_a.exists(), "hl_a must be shredded after both verified");
    assert!(!hl_b.exists(), "hl_b must be shredded after both verified");

    for (enc_name, dec_name) in [
        ("hl_a.bin.tfs2", "hl_a_dec.bin"),
        ("hl_b.bin.tfs2", "hl_b_dec.bin"),
    ] {
        let enc_p = vault_dir.join(enc_name);
        let dec_p = dir.path().join(dec_name);
        assert!(enc_p.is_file(), "missing {enc_name}");
        decrypt_file_atomic(&enc_p, &dec_p, pw, false, None, |_, _| {}).expect("dec hl");
        assert_eq!(
            fs::read(&dec_p).expect("read dec hl"),
            hl_payload,
            "Explorer disk import corrupted hardlink sibling {enc_name}"
        );
    }

    explorer.panic_close();
}

#[test]
fn ext04_main_window_wts_session_lock_wipes_passwords_and_aborts_mid_modal_shred() {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_WTSSESSION_CHANGE};

    let dir = tempdir().expect("tempdir");
    let src = dir.path().join("ext04_victim.txt");
    let dst = dir.path().join("ext04_victim.txt.tfs2");
    fs::write(&src, b"EXT04_VICTIM_DATA_MUST_SURVIVE").expect("write src");

    // 1. Standalone WTS_SESSION_LOCK on Main Window wipes passwords & resets shred flag.
    let hwnd_slot: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let hwnd_cb = Arc::clone(&hwnd_slot);
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: Some(Box::new(move |_| {
            let h = *hwnd_cb.lock().expect("lock") as HWND;
            if !h.is_null() {
                // SAFETY: Fires real `WM_WTSSESSION_CHANGE(WTS_SESSION_LOCK=0x7)` while modal is open.
                unsafe {
                    let _ = SendMessageW(h, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
            }
            // Stale modal clicks IDYES AFTER lock!
            true
        })),
    })
    .expect("create AppWindow");
    *hwnd_slot.lock().expect("lock") = app.hwnd() as usize;

    app.set_source_path(&src);
    app.set_destination_path(&dst);
    app.type_password("Ext04StandalonePw!");
    app.type_confirm_password("Ext04StandalonePw!");
    app.click_control(control_id::CHK_SHRED_SOURCE);
    let s_before = app.snapshot().expect("snap before lock");
    assert!(s_before.password_byte_len > 0);
    assert!(s_before.confirm_byte_len > 0);
    assert!(s_before.shred_source_after_verify.is_enabled());

    app.trigger_session_lock();
    let s_after_lock = app.snapshot().expect("snap after standalone lock");
    assert_eq!(s_after_lock.password_byte_len, 0);
    assert_eq!(s_after_lock.confirm_byte_len, 0);
    assert!(!s_after_lock.shred_source_after_verify.is_enabled());

    // 2. Mid-modal WTS_SESSION_LOCK + IDYES MUST abort encryption & shredding completely!
    app.set_source_path(&src);
    app.set_destination_path(&dst);
    app.type_password("Ext04MidModalPw!");
    app.type_confirm_password("Ext04MidModalPw!");
    app.click_control(control_id::CHK_SHRED_SOURCE);
    app.click_control(control_id::BTN_START);
    wait_until_worker_idle(&app);

    let s_after_modal = app.snapshot().expect("snap after mid-modal lock");
    assert_eq!(s_after_modal.password_byte_len, 0);
    assert_eq!(s_after_modal.confirm_byte_len, 0);
    assert!(!s_after_modal.shred_source_after_verify.is_enabled());
    assert_eq!(
        fs::read(&src).expect("victim must survive mid-modal lock"),
        b"EXT04_VICTIM_DATA_MUST_SURVIVE"
    );
    assert!(
        !dst.exists(),
        "mid-modal lock must abort before creating destination"
    );
    app.close();
}

#[test]
fn ext05_ext06_companion_wts_lock_idno_pw_wipe_post_lock_abort_and_overwrite_prompts() {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_WTSSESSION_CHANGE};

    let dir = tempdir().expect("tempdir");
    let vault_slot = Rc::new(RefCell::new(None));
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "Ext05Key", None).expect("gen key");

    let comp = CompanionWindow::create(
        Rc::clone(&vault_slot),
        PathBuf::new(),
        ThemeMode::Dark,
        false,
    )
    .expect("create CompanionWindow");

    // 1. Standalone WTS_SESSION_LOCK wipes field_pw, pq_vault, and shred_source_after_verify.
    comp.type_password("Ext05StandLockPw!");
    comp.click_command(companion_cmd::CHK_SHRED_SOURCE);
    assert!(comp.password_byte_len() > 0);
    assert!(comp.snapshot().vault_unlocked);
    assert!(comp.snapshot().shred_source_after_verify.is_enabled());

    comp.trigger_session_lock();
    assert_eq!(comp.password_byte_len(), 0);
    assert!(!comp.snapshot().vault_unlocked);
    assert!(!comp.snapshot().shred_source_after_verify.is_enabled());

    // Re-create PQ key for flow tests.
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "Ext05Key2", None).expect("gen key 2");

    // 2. IDNO on shred confirmation clears field_pw immediately (EXT-05).
    comp.set_confirm_prompt(Some(Box::new(|_t, _m| false)));
    comp.click_command(companion_cmd::CHK_SHRED_SOURCE);
    let src_age = dir.path().join("idno_age.txt");
    let dst_age = dir.path().join("idno_age.age");
    fs::write(&src_age, b"IDNO_AGE_KEEP").expect("write");
    comp.type_password("Ext05IdnoAgePw!");
    assert!(!comp.execute_encrypt_age_to(&src_age, &dst_age));
    assert_eq!(
        comp.password_byte_len(),
        0,
        "IDNO on .age shred confirm must wipe field_pw"
    );
    assert!(src_age.is_file());
    assert!(!dst_age.exists());

    // 3. Mid-modal WTS_SESSION_LOCK + IDYES aborts .age shred cleanly & wipes password (EXT-05).
    let comp_hwnd_raw = comp.hwnd() as usize;
    comp.set_confirm_prompt(Some(Box::new(move |_t, _m| {
        let h = comp_hwnd_raw as HWND;
        // SAFETY: Fires real `WM_WTSSESSION_CHANGE(0x7)` while Companion modal is active.
        unsafe {
            let _ = SendMessageW(h, WM_WTSSESSION_CHANGE, 0x7, 0);
        }
        true
    })));
    comp.type_password("Ext05ModalLockPw!");
    assert!(!comp.execute_encrypt_age_to(&src_age, &dst_age));
    assert_eq!(comp.password_byte_len(), 0);
    assert!(!comp.snapshot().shred_source_after_verify.is_enabled());
    assert_eq!(fs::read(&src_age).expect("intact"), b"IDNO_AGE_KEEP");
    assert!(!dst_age.exists());

    // 4. EXT-06: Overwrite confirmation across ALL 4 Companion flows (.ssbk, .ssp, .age, SOS TFS1).
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "Ext06Key", None).expect("gen key 3");
    let approve = Arc::new(Mutex::new(false));
    let seen_titles: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let approve_cb = Arc::clone(&approve);
    let titles_cb = Arc::clone(&seen_titles);
    comp.set_confirm_prompt(Some(Box::new(move |title, _msg| {
        titles_cb.lock().expect("lock").push(title.to_owned());
        *approve_cb.lock().expect("lock")
    })));

    let pre_ssbk = dir.path().join("existing.ssbk");
    let pre_ssp = dir.path().join("existing.ssp");
    let pre_age = dir.path().join("existing.age");
    let pre_sos = dir.path().join("existing_sos.zip");
    for f in [&pre_ssbk, &pre_ssp, &pre_age, &pre_sos] {
        fs::write(f, b"SENTINEL_EXISTING_DO_NOT_OVERWRITE").expect("write sentinel");
    }

    // Declined overwrite -> sentinel 100% untouched & password wiped for all 4 flows!
    comp.type_password("Ext06Pw!");
    assert!(!comp.execute_export_ssbk_to(&pre_ssbk));
    assert_eq!(comp.password_byte_len(), 0);
    assert_eq!(
        fs::read(&pre_ssbk).expect("read"),
        b"SENTINEL_EXISTING_DO_NOT_OVERWRITE"
    );

    assert!(!comp.execute_encrypt_ssp_to(&src_age, &pre_ssp));
    assert_eq!(
        fs::read(&pre_ssp).expect("read"),
        b"SENTINEL_EXISTING_DO_NOT_OVERWRITE"
    );

    comp.type_password("Ext06Pw!");
    assert!(!comp.execute_encrypt_age_to(&src_age, &pre_age));
    assert_eq!(comp.password_byte_len(), 0);
    assert_eq!(
        fs::read(&pre_age).expect("read"),
        b"SENTINEL_EXISTING_DO_NOT_OVERWRITE"
    );

    comp.type_password("Ext06Pw!");
    assert!(!comp.execute_encrypt_sos_tfs1_to(&src_age, &pre_sos));
    assert_eq!(comp.password_byte_len(), 0);
    assert_eq!(
        fs::read(&pre_sos).expect("read"),
        b"SENTINEL_EXISTING_DO_NOT_OVERWRITE"
    );

    let titles = seen_titles.lock().expect("lock");
    let expected_ow = companion_ui::title_overwrite(active_lang());
    assert_eq!(
        titles.iter().filter(|t| t.as_str() == expected_ow).count(),
        4,
        "all 4 Companion flows must prompt overwrite confirmation when target exists: {titles:?}"
    );
    drop(titles);

    // Approved overwrite -> replaces existing .ssbk atomically!
    *approve.lock().expect("lock") = true;
    comp.type_password("Ext06Pw!");
    assert!(comp.execute_export_ssbk_to(&pre_ssbk));
    assert_ne!(
        fs::read(&pre_ssbk).expect("read"),
        b"SENTINEL_EXISTING_DO_NOT_OVERWRITE"
    );
    comp.close();
}

#[test]
fn ext06_ext08b_explorer_open_zip_overwrite_confirm_and_disk_skip_warning() {
    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let inbox_dir = dir.path().join("inbox");
    let empty_sub = inbox_dir.join("just_a_folder");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&empty_sub).expect("mkdir sub");

    let pw = b"Ext06Ext08bPass#2026";
    let vault_zip = vault_dir.join("seed_box.zip.tfs2");
    pack_items_to_zip_tfs2_atomic(
        &[ZipPackItem::Memory {
            archive_path: Zeroizing::new(String::from("seed.txt")),
            data: Zeroizing::new(b"ORIGINAL_SEED_CONTENT".to_vec()),
            modified_unix_secs: None,
            compress: true,
        }],
        &vault_zip,
        pw,
        false,
        None,
    )
    .expect("create seed vault");

    let approve = Arc::new(Mutex::new(false));
    let prompts: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let approve_cb = Arc::clone(&approve);
    let prompts_cb = Arc::clone(&prompts);

    let mut cfg = SecureExplorerConfig::new(
        vault_dir.clone(),
        pccryptor_core::LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(move |title, msg| {
        prompts_cb
            .lock()
            .expect("lock")
            .push((title.to_owned(), msg.to_owned()));
        *approve_cb.lock().expect("lock")
    }));

    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    // EXT-08b: Importing ONLY a directory into disk folder mode MUST show BannerTone::Warning!
    explorer.import_external_files(std::slice::from_ref(&empty_sub));
    assert_eq!(explorer.banner_tone(), BannerTone::Warning);
    assert_eq!(
        explorer.snapshot().banner_text,
        explorer_ui::format_disk_import_no_regular(1, active_lang()),
        "expected explicit skip warning, got: {}",
        explorer.snapshot().banner_text
    );

    // EXT-06: Open TFS2 ZIP containing `seed.txt`, import colliding `seed.txt` -> decline keeps original!
    let rows = explorer.row_display_names_zeroizing();
    let idx = rows
        .iter()
        .position(|n| n.as_str() == "seed_box.zip.tfs2")
        .expect("find seed_box.zip.tfs2");
    explorer.activate_row(idx);
    assert!(explorer.snapshot().view.in_archive);

    let colliding = inbox_dir.join("seed.txt");
    fs::write(&colliding, b"OVERWRITTEN_SEED_CONTENT").expect("write colliding");

    explorer.import_external_files(std::slice::from_ref(&colliding));
    assert_eq!(
        prompts.lock().expect("lock").len(),
        1,
        "EXT-06: colliding entry in open ZIP must trigger overwrite confirmation"
    );
    assert_eq!(
        prompts.lock().expect("lock")[0].0,
        explorer_ui::exp_title_overwrite_zip(active_lang())
    );

    // Verify archive still contains ORIGINAL_SEED_CONTENT (0 mutation on decline!).
    let orig_bytes_before = {
        let ra = pccryptor_core::SecureRandomAccessReader::open(&vault_zip, pw, None).expect("ra");
        let mut z = pccryptor_core::StreamingZipArchive::open(
            pccryptor_core::SecureSeekSource::from_random_access(ra),
            pccryptor_core::StreamingZipLimits::default(),
        )
        .expect("open zip");
        z.read_entry_bytes(0, None)
            .expect("read")
            .as_bytes()
            .to_vec()
    };
    assert_eq!(orig_bytes_before, b"ORIGINAL_SEED_CONTENT");

    // Now approve overwrite -> updates atomically to OVERWRITTEN_SEED_CONTENT!
    *approve.lock().expect("lock") = true;
    explorer.import_external_files(std::slice::from_ref(&colliding));
    let new_bytes_after = {
        let ra = pccryptor_core::SecureRandomAccessReader::open(&vault_zip, pw, None).expect("ra");
        let mut z = pccryptor_core::StreamingZipArchive::open(
            pccryptor_core::SecureSeekSource::from_random_access(ra),
            pccryptor_core::StreamingZipLimits::default(),
        )
        .expect("open zip");
        z.read_entry_bytes(0, None)
            .expect("read")
            .as_bytes()
            .to_vec()
    };
    assert_eq!(new_bytes_after, b"OVERWRITTEN_SEED_CONTENT");
    explorer.panic_close();
}

#[test]
fn ext07_companion_and_explorer_background_workers_cancel_cleanly_without_shredding_source() {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE;

    let dir = tempdir().expect("tempdir");
    let big_payload: Vec<u8> = (0..(6 * 1024 * 1024usize))
        .map(|i| u8::try_from((i * 31 + 7) % 256).expect("byte"))
        .collect();

    // 1. Companion background worker (.age with shred ON) cancels cleanly leaving source 100% intact.
    let comp_src = dir.path().join("comp_big.bin");
    let comp_dst = dir.path().join("comp_big.age");
    fs::write(&comp_src, &big_payload).expect("write comp_big");
    let vault_slot = Rc::new(RefCell::new(None));
    let comp = CompanionWindow::create(
        Rc::clone(&vault_slot),
        PathBuf::new(),
        ThemeMode::Dark,
        false,
    )
    .expect("create comp");
    comp.set_confirm_prompt(Some(Box::new(|_t, _m| true)));
    comp.click_command(companion_cmd::CHK_SHRED_SOURCE);
    comp.type_password("Ext07CompBgCancel#2026");

    assert!(comp.start_encrypt_age_to(&comp_src, &comp_dst));
    assert!(
        comp.is_worker_running(),
        "EXT-07: Companion heavy crypto must execute asynchronously on background thread"
    );
    comp.cancel_worker();
    assert!(
        comp.wait_for_worker(Duration::from_secs(30)),
        "Companion worker must finish promptly after cancel"
    );
    assert!(
        comp_src.is_file() && comp_src.metadata().expect("meta").len() == big_payload.len() as u64,
        "Cancelled Companion worker must NEVER shred source"
    );
    assert!(
        !comp_dst.exists(),
        "Cancelled Companion worker must NOT commit partial destination"
    );
    comp.close();

    // 2. Explorer background worker (disk import & pack-zip with shred ON): Esc cancels worker
    //    WITHOUT closing Explorer window and preserves source 100% intact!
    let vault_dir = dir.path().join("exp_vault");
    let inbox_dir = dir.path().join("exp_inbox");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&inbox_dir).expect("mkdir inbox");
    let exp_src = inbox_dir.join("exp_big.bin");
    fs::write(&exp_src, &big_payload).expect("write exp_big");

    let mut cfg = SecureExplorerConfig::new(
        vault_dir.clone(),
        pccryptor_core::LockedBytes::from_str_secret("Ext07ExpBgCancel#2026"),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(|_t, _m| true));
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");
    explorer.set_shred_source_after_verify(true);

    assert!(explorer.start_import_external_files(std::slice::from_ref(&exp_src)));
    assert!(
        explorer.is_op_worker_running(),
        "EXT-07: Explorer disk import must run on background worker"
    );
    explorer.send_keydown(VK_ESCAPE);
    assert!(
        !explorer.snapshot().closed,
        "Esc while Explorer op worker runs must cancel worker without destroying window"
    );
    assert!(
        explorer.wait_for_op_worker(Duration::from_secs(30)),
        "Explorer op worker must finish promptly after Esc cancel"
    );
    assert!(
        exp_src.is_file() && exp_src.metadata().expect("meta").len() == big_payload.len() as u64,
        "Cancelled Explorer disk import must NEVER shred source"
    );

    // Pack-ZIP background worker + Esc cancel.
    assert!(explorer
        .start_create_zip_vault_from_paths(std::slice::from_ref(&exp_src), "cancel_pack.zip.tfs2"));
    assert!(explorer.is_op_worker_running());
    explorer.send_keydown(VK_ESCAPE);
    assert!(!explorer.snapshot().closed);
    assert!(explorer.wait_for_op_worker(Duration::from_secs(30)));
    assert!(
        exp_src.is_file() && exp_src.metadata().expect("meta").len() == big_payload.len() as u64,
        "Cancelled Explorer pack-zip must NEVER shred source"
    );
    assert!(!vault_dir.join("cancel_pack.zip.tfs2").exists());
    explorer.panic_close();
}

#[test]
fn ext_r3_01_open_zip_subdir_collision_lock_modal_and_post_modal_mutation() {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_WTSSESSION_CHANGE};

    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let inbox_dir = dir.path().join("inbox");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&inbox_dir).expect("mkdir inbox");

    let pw = b"ExtR301SubdirLock#2026!";
    let vault_zip = vault_dir.join("nested_box.zip.tfs2");
    pack_items_to_zip_tfs2_atomic(
        &[
            ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("SECRET_DIR_R301/SECRET_FILE_R301.txt")),
                data: Zeroizing::new(b"SECRET_PAYLOAD_R301".to_vec()),
                modified_unix_secs: None,
                compress: true,
            },
            ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("SECRET_DIR_R301/collide_me.txt")),
                data: Zeroizing::new(b"ORIGINAL_COLLIDE_R301".to_vec()),
                modified_unix_secs: None,
                compress: true,
            },
        ],
        &vault_zip,
        pw,
        false,
        None,
    )
    .expect("create nested_box");

    let hwnd_slot: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let lock_on_modal = Arc::new(Mutex::new(true));
    let titles_seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let hwnd_cb = Arc::clone(&hwnd_slot);
    let lock_cb = Arc::clone(&lock_on_modal);
    let titles_cb = Arc::clone(&titles_seen);

    let mut cfg = SecureExplorerConfig::new(
        vault_zip.clone(),
        pccryptor_core::LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(move |title, _msg| {
        titles_cb.lock().expect("lock").push(title.to_owned());
        if *lock_cb.lock().expect("lock") {
            let h = *hwnd_cb.lock().expect("lock") as HWND;
            if !h.is_null() {
                // SAFETY: Fires real `WM_WTSSESSION_CHANGE(0x7)` during overwrite modal!
                unsafe {
                    let _ = SendMessageW(h, WM_WTSSESSION_CHANGE, 0x7, 0);
                }
            }
        }
        true
    }));

    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");
    *hwnd_slot.lock().expect("lock") = explorer.hwnd() as usize;

    // Navigate inside `SECRET_DIR_R301`.
    assert!(explorer.snapshot().view.in_archive);
    let root_rows = explorer.row_display_names_zeroizing();
    let dir_idx = root_rows
        .iter()
        .position(|n| n.as_str() == "SECRET_DIR_R301")
        .expect("find SECRET_DIR_R301");
    explorer.activate_row(dir_idx);
    let sub_rows = explorer.row_display_names_zeroizing();
    assert!(sub_rows.iter().any(|n| n.as_str() == "collide_me.txt"));

    // 1. Import colliding file with shred ON -> lock fires inside overwrite confirm modal + IDYES:
    //    collision MUST be detected inside subdir, and lock MUST abort mutation & shred cleanly!
    let incoming = inbox_dir.join("collide_me.txt");
    fs::write(&incoming, b"NEW_COLLIDE_R301").expect("write incoming");
    explorer.set_shred_source_after_verify(true);
    explorer.import_external_files(std::slice::from_ref(&incoming));

    let expected_zip_ow = explorer_ui::exp_title_overwrite_zip(active_lang());
    assert!(
        titles_seen
            .lock()
            .expect("lock")
            .iter()
            .any(|t| t.as_str() == expected_zip_ow),
        "subdir collision must trigger overwrite modal"
    );
    let snap_locked = explorer.snapshot();
    assert!(snap_locked.session.keyring.locked);
    assert!(!snap_locked.view.in_archive);
    assert!(!snap_locked.vault.shred_source_after_verify);
    assert_eq!(fs::read(&incoming).expect("intact"), b"NEW_COLLIDE_R301");

    // 2. Unlock, re-open archive & subdir, approve overwrite without lock -> atomic update succeeds!
    *lock_on_modal.lock().expect("lock") = false;
    explorer.activate_selected();
    explorer.submit_password_prompt("ExtR301SubdirLock#2026!", true);
    let rows_disk = explorer.row_display_names_zeroizing();
    let zip_idx = rows_disk
        .iter()
        .position(|n| n.as_str() == "nested_box.zip.tfs2")
        .expect("find nested_box.zip.tfs2");
    explorer.activate_row(zip_idx);
    let root2 = explorer.row_display_names_zeroizing();
    let dir_idx2 = root2
        .iter()
        .position(|n| n.as_str() == "SECRET_DIR_R301")
        .expect("find SECRET_DIR_R301 again");
    explorer.activate_row(dir_idx2);

    explorer.import_external_files(std::slice::from_ref(&incoming));
    let ra = pccryptor_core::SecureRandomAccessReader::open(&vault_zip, pw, None).expect("ra");
    let mut z = pccryptor_core::StreamingZipArchive::open(
        pccryptor_core::SecureSeekSource::from_random_access(ra),
        pccryptor_core::StreamingZipLimits::default(),
    )
    .expect("open zip");
    let collide_idx = z
        .entries()
        .iter()
        .position(|e| e.name.as_str() == "SECRET_DIR_R301/collide_me.txt")
        .expect("find updated collide_me.txt");
    let keep_idx = z
        .entries()
        .iter()
        .position(|e| e.name.as_str() == "SECRET_DIR_R301/SECRET_FILE_R301.txt")
        .expect("find SECRET_FILE_R301.txt");
    assert_eq!(
        z.read_entry_bytes(collide_idx, None)
            .expect("read")
            .as_bytes(),
        b"NEW_COLLIDE_R301"
    );
    assert_eq!(
        z.read_entry_bytes(keep_idx, None).expect("read").as_bytes(),
        b"SECRET_PAYLOAD_R301"
    );
    explorer.panic_close();
}

#[test]
fn ext_r3_02_and_03_companion_async_ssbk_sync_worker_join_and_main_mid_modal_lock() {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IsWindow, SendMessageW, WM_WTSSESSION_CHANGE,
    };

    let dir = tempdir().expect("tempdir");
    let ssbk_path = dir.path().join("async_vault.ssbk");
    let ssbk_cancel_path = dir.path().join("cancelled_export.ssbk");

    // 1. Companion async cancellable .ssbk export & import + synchronous join on WTS_SESSION_LOCK!
    let vault_slot = Rc::new(RefCell::new(None));
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "ExtR302Key", None).expect("gen key");
    let comp = CompanionWindow::create(
        Rc::clone(&vault_slot),
        PathBuf::new(),
        ThemeMode::Dark,
        false,
    )
    .expect("create comp");

    // Export .ssbk asynchronously.
    comp.type_password("ExtR302AsyncPass#2026!");
    assert!(comp.start_export_ssbk_to(&ssbk_path));
    assert!(comp.is_worker_running(), "EXT-R3-02: export must run async");
    assert!(comp.wait_for_worker(Duration::from_secs(30)));
    assert!(ssbk_path.is_file());

    // Cancel async export promptly -> leaves 0 output file.
    comp.type_password("ExtR302AsyncPass#2026!");
    assert!(comp.start_export_ssbk_to(&ssbk_cancel_path));
    comp.cancel_worker();
    assert!(comp.wait_for_worker(Duration::from_secs(30)));
    assert!(!ssbk_cancel_path.exists());

    // Lock vault -> import .ssbk asynchronously -> cancel -> vault MUST stay locked.
    comp.click_command(companion_cmd::BTN_LOCK_VAULT);
    assert!(!comp.snapshot().vault_unlocked);
    comp.type_password("ExtR302AsyncPass#2026!");
    assert!(comp.start_import_ssbk_from(&ssbk_path));
    assert!(
        comp.is_worker_running(),
        "EXT-R3-02: .ssbk import must run on background worker, NOT UI thread"
    );
    comp.cancel_worker();
    assert!(comp.wait_for_worker(Duration::from_secs(30)));
    assert!(!comp.snapshot().vault_unlocked);

    // Import .ssbk asynchronously to completion -> unlocks vault into RAM!
    comp.type_password("ExtR302AsyncPass#2026!");
    assert!(comp.execute_import_ssbk_from(&ssbk_path));
    assert!(comp.snapshot().vault_unlocked);
    assert_eq!(comp.snapshot().own_key_count, 1);

    // Start async import -> trigger WTS_SESSION_LOCK mid-worker -> MUST synchronously join BEFORE
    // `trigger_session_lock()` returns (`EXT-R3-03`) and leave vault locked & password wiped!
    comp.click_command(companion_cmd::BTN_LOCK_VAULT);
    comp.type_password("ExtR302AsyncPass#2026!");
    assert!(comp.start_import_ssbk_from(&ssbk_path));
    comp.trigger_session_lock();
    assert!(
        !comp.is_worker_running(),
        "EXT-R3-03: handle_comp_session_lock must synchronously join worker before returning"
    );
    assert_eq!(comp.password_byte_len(), 0);
    assert!(!comp.snapshot().vault_unlocked);
    comp.close();

    // 2. EXT-R3-03: Main Window WTS_SESSION_LOCK while Companion has an active nested modal:
    //    MUST NOT call DestroyWindow mid-modal, MUST wipe all secrets immediately, abort post-modal,
    //    and close Companion cleanly via deferred WM_CLOSE once the modal unwinds!
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: Some(Box::new(|_| true)),
    })
    .expect("create AppWindow");

    let app_vault = app.pq_vault_slot().expect("vault slot");
    generate_pq_key_in_vault(&app_vault, PqSuite::PqB, "MainCompLockKey", None).expect("gen key");
    app.type_password("MainPwBeforeLock!");
    app.click_control(control_id::BTN_COMPANION);
    let comp_hwnd = app.companion_hwnd().expect("companion opened");
    let main_hwnd_raw = app.hwnd() as usize;
    let comp_hwnd_raw = comp_hwnd as usize;

    let observed_alive_during_modal = Arc::new(Mutex::new(false));
    let observed_vault_wiped_during_modal = Arc::new(Mutex::new(false));
    let alive_cb = Arc::clone(&observed_alive_during_modal);
    let wiped_cb = Arc::clone(&observed_vault_wiped_during_modal);
    let vault_for_cb = Rc::clone(&app_vault);

    app.set_companion_confirm_prompt(Some(Box::new(move |_t, _m| {
        let mh = main_hwnd_raw as HWND;
        let ch = comp_hwnd_raw as HWND;
        // SAFETY: Fires real `WM_WTSSESSION_CHANGE(0x7)` on MainWindow while Companion modal is active!
        unsafe {
            let _ = SendMessageW(mh, WM_WTSSESSION_CHANGE, 0x7, 0);
            *alive_cb.lock().expect("lock") = IsWindow(ch) != 0;
        }
        *wiped_cb.lock().expect("lock") = vault_for_cb.borrow().is_none();
        // Stale modal returns IDYES AFTER Main->Companion session lock!
        true
    })));

    let age_src = dir.path().join("modal_victim.txt");
    let age_dst = dir.path().join("modal_victim.age");
    fs::write(&age_src, b"MAIN_COMP_MODAL_VICTIM").expect("write victim");
    app.click_companion_command(companion_cmd::CHK_SHRED_SOURCE);
    app.type_companion_password("CompMidModalPw!");

    assert!(
        !app.start_companion_encrypt_age_to(&age_src, &age_dst),
        "stale IDYES after Main->Companion lock must abort cleanly"
    );
    assert!(
        *observed_alive_during_modal.lock().expect("lock"),
        "EXT-R3-03: Companion owner HWND must NOT be destroyed out from underneath active modal"
    );
    assert!(
        *observed_vault_wiped_during_modal.lock().expect("lock"),
        "EXT-R3-03: PQ vault must be wiped immediately during Main->Companion session lock"
    );
    assert_eq!(app.snapshot().expect("snap").password_byte_len, 0);
    assert_eq!(
        fs::read(&age_src).expect("intact"),
        b"MAIN_COMP_MODAL_VICTIM"
    );
    assert!(!age_dst.exists());

    // Pump messages so deferred WM_CLOSE posted by CompModalGuard::drop closes Companion cleanly!
    app.pump_pending_messages();
    // SAFETY: Verifies Companion HWND was cleanly destroyed by deferred WM_CLOSE after modal unwound.
    let still_alive = unsafe { IsWindow(comp_hwnd) != 0 };
    assert!(
        !still_alive,
        "EXT-R3-03: Companion HWND must close cleanly once modal unwinds"
    );
    assert!(app.companion_hwnd().is_none());
    assert!(app.companion_snapshot().expect("snap").closed);
    assert!(!app.has_active_child_windows());
    app.close();
}

#[test]
fn kb_09_r4_01_explorer_history_back_purged_on_up_child_pop_and_wts_lock() {
    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");

    let pw = b"Kb09R401HistoryWipe#2026!";

    // Build inner nested encrypted TFS2 ZIP with 2-level Cyrillic subdir.
    let inner_zip = dir.path().join("inner_tmp.zip.tfs2");
    pack_items_to_zip_tfs2_atomic(
        &[ZipPackItem::Memory {
            archive_path: Zeroizing::new(String::from("ВнутрПапка1/ВнутрПапка2/внутр_секрет.txt")),
            data: Zeroizing::new(b"INNER_NESTED_CONTAINER_SECRET".to_vec()),
            modified_unix_secs: None,
            compress: true,
        }],
        &inner_zip,
        pw,
        false,
        None,
    )
    .expect("pack inner zip");
    let inner_bytes = fs::read(&inner_zip).expect("read inner zip");
    let _ = fs::remove_file(&inner_zip);

    // Build outer encrypted TFS2 ZIP with BOTH 2-level Cyrillic subdir AND nested encrypted ZIP.
    let outer_zip = vault_dir.join("outer_two_level.zip.tfs2");
    pack_items_to_zip_tfs2_atomic(
        &[
            ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from(
                    "СекретПапка1/СекретПапка2/тайный_документ.txt",
                )),
                data: Zeroizing::new(b"OUTER_TWO_LEVEL_SECRET".to_vec()),
                modified_unix_secs: None,
                compress: true,
            },
            ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("вложенный.zip.tfs2")),
                data: Zeroizing::new(inner_bytes),
                modified_unix_secs: None,
                compress: false,
            },
        ],
        &outer_zip,
        pw,
        false,
        None,
    )
    .expect("pack outer zip");

    let mut cfg = SecureExplorerConfig::new(
        outer_zip.clone(),
        pccryptor_core::LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    let find_row = |name: &str| -> usize {
        explorer
            .row_display_names_zeroizing()
            .iter()
            .position(|r| r.as_str() == name)
            .unwrap_or_else(|| panic!("row {name:?} not found"))
    };

    // 1. Navigate 2 levels deep inside outer archive -> Up 3 times out of archive -> 0 ArchiveFrame in history_back!
    assert!(explorer.snapshot().view.in_archive);
    explorer.activate_row(find_row("СекретПапка1"));
    explorer.activate_row(find_row("СекретПапка2"));
    assert!(
        explorer.archive_history_count() >= 2,
        "expected >=2 ArchiveFrame entries while 2 levels deep inside archive"
    );

    explorer.click_command(explorer_cmd::BTN_UP); // СекретПапка2 -> СекретПапка1
    assert!(explorer.snapshot().view.in_archive);
    explorer.click_command(explorer_cmd::BTN_UP); // СекретПапка1 -> root
    assert!(explorer.snapshot().view.in_archive);
    explorer.click_command(explorer_cmd::BTN_UP); // root -> disk folder
    assert!(!explorer.snapshot().view.in_archive);
    assert_eq!(
        explorer.archive_history_count(),
        0,
        "KB-09-R4-01: Up out-of-archive must purge every ArchiveFrame entry from history_back"
    );

    // 2. Re-open outer archive -> enter nested encrypted child archive -> 2 levels deep -> pop child via Up:
    //    all popped child ArchiveFrame entries (frame_idx >= 1) MUST be purged!
    explorer.activate_row(find_row("outer_two_level.zip.tfs2"));
    assert!(explorer.snapshot().view.in_archive);
    explorer.activate_row(find_row("вложенный.zip.tfs2"));
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 1);
    explorer.activate_row(find_row("ВнутрПапка1"));
    explorer.activate_row(find_row("ВнутрПапка2"));
    let count_inside_child = explorer.archive_history_count();
    assert!(count_inside_child >= 3);

    explorer.click_command(explorer_cmd::BTN_UP); // ВнутрПапка2 -> ВнутрПапка1
    explorer.click_command(explorer_cmd::BTN_UP); // ВнутрПапка1 -> child root
    explorer.click_command(explorer_cmd::BTN_UP); // child root -> pop child frame back to depth 0
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(
        explorer.archive_history_count(),
        1,
        "KB-09-R4-01: popping nested child archive must purge all child frame_idx >= 1 history entries (leaving only outer root frame)"
    );
    // Pressing Back must stay at depth 0 (never re-enter popped child frame!).
    explorer.click_command(explorer_cmd::BTN_BACK);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);

    // 3. Navigate child again, jump directly to outer breadcrumb (truncating child frame) -> child history purged!
    explorer.activate_row(find_row("вложенный.zip.tfs2"));
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 1);
    explorer.activate_row(find_row("ВнутрПапка1"));
    explorer.activate_row(find_row("ВнутрПапка2"));
    // Breadcrumb 0 = vault disk dir, Breadcrumb 1 = outer_two_level.zip.tfs2 root!
    explorer.click_breadcrumb(1);
    assert!(explorer.snapshot().view.in_archive);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(
        explorer.archive_history_count(),
        1,
        "KB-09-R4-01: breadcrumb jump out of nested archive must purge all popped child ArchiveFrame entries"
    );

    // 4. Navigate 2 levels deep in outer archive -> fire real WTS_SESSION_LOCK -> 0 ArchiveFrame & history cleared!
    explorer.activate_row(find_row("СекретПапка1"));
    explorer.activate_row(find_row("СекретПапка2"));
    assert!(explorer.archive_history_count() >= 2);

    explorer.trigger_session_lock();
    let locked_snap = explorer.snapshot();
    assert!(locked_snap.session.keyring.locked);
    assert!(!locked_snap.view.in_archive);
    assert_eq!(
        explorer.archive_history_count(),
        0,
        "KB-09-R4-01: WTS_SESSION_LOCK must purge every ArchiveFrame entry from history_back"
    );

    explorer.panic_close();
}

#[test]
fn ext_r5_01_main_wts_lock_cancels_joins_workers_and_gates_epoch() {
    let dir = tempdir().expect("tempdir");
    // 24 MiB payload ensures worker stays active past PBKDF2 long enough to catch mid-flight.
    let big_payload = vec![0x3Cu8; 24 * 1024 * 1024];
    let src_plain = dir.path().join("big_secret.bin");
    fs::write(&src_plain, &big_payload).expect("write big_secret");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: Some(Box::new(|_| true)),
    })
    .expect("create AppWindow");

    // 1. Default Encrypt (`shred=false`): WTS_SESSION_LOCK MUST cancel & synchronously join worker,
    //    wipe passwords/PQ vault, leave 0 .tmp / dest, and gate late WM_APP_WORKER_DONE via epoch!
    let vault_slot = app.pq_vault_slot().expect("vault slot");
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "ExtR501MainKey", None).expect("gen key");
    let dst_noshred = dir.path().join("big_noshred.bin.tfs2");
    app.set_source_path(&src_plain);
    app.set_destination_path(&dst_noshred);
    app.type_password("ExtR501NoShredPw!");
    app.type_confirm_password("ExtR501NoShredPw!");
    app.click_control(control_id::BTN_START);
    assert!(
        app.snapshot().expect("snap").worker_running,
        "EXT-R5-01: encrypt (shred=false) worker must be running before lock"
    );
    thread::sleep(Duration::from_millis(15));
    app.trigger_session_lock();

    let snap_locked = app.snapshot().expect("snap after lock");
    assert!(
        !snap_locked.worker_running,
        "EXT-R5-01: Main WTS_SESSION_LOCK (shred=false) must synchronously cancel & join worker"
    );
    assert_eq!(snap_locked.password_byte_len, 0);
    assert_eq!(snap_locked.confirm_byte_len, 0);
    assert!(vault_slot.borrow().is_none());
    assert_eq!(snap_locked.banner_tone, BannerTone::Warning);
    assert_eq!(
        snap_locked.banner_text,
        main_ui::lock_session_banner(active_lang())
    );
    assert!(src_plain.exists());
    assert!(!dst_noshred.exists());

    // Pump queued WM_APP_WORKER_DONE messages and verify epoch gate preserves locked warning banner.
    app.pump_pending_messages();
    let snap_after_pump = app.snapshot().expect("snap after pump");
    assert_eq!(snap_after_pump.banner_tone, BannerTone::Warning);
    assert_eq!(
        snap_after_pump.banner_text,
        main_ui::lock_session_banner(active_lang())
    );
    for entry in fs::read_dir(dir.path()).expect("read_dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert!(!name.contains(".tmp"), "unexpected .tmp residue: {name}");
    }

    // 2. Shred Encrypt (`shred=true`): WTS_SESSION_LOCK MUST cancel & join worker synchronously
    //    without shredding a single byte of source!
    let dst_shred = dir.path().join("big_shred.bin.tfs2");
    app.set_source_path(&src_plain);
    app.set_destination_path(&dst_shred);
    app.click_control(control_id::CHK_SHRED_SOURCE);
    app.type_password("ExtR501ShredPw!");
    app.type_confirm_password("ExtR501ShredPw!");
    app.click_control(control_id::BTN_START);
    assert!(
        app.snapshot().expect("snap").worker_running,
        "EXT-R5-01: encrypt (shred=true) worker must be running before lock"
    );
    thread::sleep(Duration::from_millis(15));
    app.trigger_session_lock();

    let snap_shred_locked = app.snapshot().expect("snap after shred lock");
    assert!(
        !snap_shred_locked.worker_running,
        "EXT-R5-01: Main WTS_SESSION_LOCK (shred=true) must synchronously join worker"
    );
    assert!(!snap_shred_locked.shred_source_after_verify.is_enabled());
    assert_eq!(
        fs::metadata(&src_plain).expect("src intact").len(),
        big_payload.len() as u64,
        "EXT-R5-01: cancelled shred=true encrypt must never shred source"
    );
    assert!(!dst_shred.exists());
    app.pump_pending_messages();
    assert_eq!(
        app.snapshot().expect("snap").banner_text,
        main_ui::lock_session_banner(active_lang())
    );

    // 3. Decrypt `.ssp` with live `Arc<PqVault>` (`shred=false`): WTS_SESSION_LOCK MUST cancel &
    //    join worker synchronously and drop the worker's `Arc<PqVault>` before returning!
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "ExtR501SspKey", None).expect("gen ssp");
    let rec_card = vault_slot
        .borrow()
        .as_ref()
        .expect("vault")
        .own_keys
        .first()
        .expect("own key")
        .keypair
        .public_card()
        .clone();
    let rec_refs = [&rec_card];
    let ssp_path = dir.path().join("big_secret.ssp");
    let ssp_opts = Ssp1EncryptOptions {
        recipients: &rec_refs,
        content_type: CONTENT_TYPE_FILE,
        include_recipient_hint: true,
        filename: "big_secret.bin",
        mime_type: "application/octet-stream",
        overwrite: false,
    };
    encrypt_ssp1_file_atomic(&src_plain, &ssp_path, &ssp_opts, None).expect("encrypt big ssp");

    let ssp_dec_out = dir.path().join("big_secret_dec.bin");
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&ssp_path);
    app.set_destination_path(&ssp_dec_out);
    app.click_control(control_id::BTN_START);
    assert!(
        app.snapshot().expect("snap").worker_running,
        "EXT-R5-01: SSP decrypt worker must be running before lock"
    );
    thread::sleep(Duration::from_millis(10));
    app.trigger_session_lock();

    let snap_dec_locked = app.snapshot().expect("snap after dec lock");
    assert!(
        !snap_dec_locked.worker_running,
        "EXT-R5-01: Main WTS_SESSION_LOCK mid-SSP-decrypt must synchronously join worker"
    );
    assert!(vault_slot.borrow().is_none());
    assert!(!ssp_dec_out.exists());
    app.pump_pending_messages();
    assert_eq!(
        app.snapshot().expect("snap").banner_text,
        main_ui::lock_session_banner(active_lang())
    );
    for entry in fs::read_dir(dir.path()).expect("read_dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert!(
            !name.contains(".tmp"),
            "unexpected .tmp after decrypt lock: {name}"
        );
    }

    app.close();
}

#[test]
fn ext_r5_02_viewer_modal_safe_wts_lock_and_clean_slate_clear() {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IsWindow, SendMessageW, WM_COMMAND, WM_WTSSESSION_CHANGE,
    };

    let dir = tempdir().expect("tempdir");
    let pw = b"ExtR502ViewerModal#2026!";
    let enc_txt = dir.path().join("modal_doc.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"EXT_R5_02_VIEWER_SECRET_BODY", &enc_txt, pw, false, None)
        .expect("encrypt doc");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: Some(Box::new(|_| true)),
    })
    .expect("create AppWindow");

    // 1. Main -> Viewer mid-modal WTS_SESSION_LOCK:
    //    Viewer owner HWND MUST stay alive while modal is active, RAM MUST be wiped immediately,
    //    and Viewer MUST close cleanly via deferred WM_CLOSE once modal unwinds!
    app.set_source_path(&enc_txt);
    app.type_password("ExtR502ViewerModal#2026!");
    app.click_control(control_id::BTN_VIEWER);
    let vhwnd = app.viewer_hwnd().expect("viewer opened");
    app.viewer_click_command(viewer_cmd::BTN_EDIT);
    app.viewer_send_char('!');
    assert!(app.viewer_snapshot().expect("vsnap").doc.dirty);

    let main_hwnd_raw = app.hwnd() as usize;
    let viewer_hwnd_raw = vhwnd as usize;
    let alive_during_modal = Arc::new(Mutex::new(false));
    let alive_cb = Arc::clone(&alive_during_modal);
    app.set_viewer_confirm_prompt(Some(Box::new(move |_t, _m| {
        let mh = main_hwnd_raw as HWND;
        let vh = viewer_hwnd_raw as HWND;
        // SAFETY: Dispatches real `WTS_SESSION_LOCK` to MainWindow mid-modal and checks Viewer HWND liveness.
        unsafe {
            let _ = SendMessageW(mh, WM_WTSSESSION_CHANGE, 0x7, 0);
            *alive_cb.lock().expect("lock") = IsWindow(vh) != 0;
        }
        false
    })));
    app.viewer_click_command(viewer_cmd::BTN_PANIC_CLOSE);

    assert!(
        *alive_during_modal.lock().expect("lock"),
        "EXT-R5-02: Main->Viewer WTS_SESSION_LOCK must NOT destroy Viewer owner HWND mid-modal"
    );
    assert!(
        app.viewer_snapshot().expect("vsnap").closed,
        "EXT-R5-02: Viewer RAM must be wiped immediately during mid-modal lock"
    );
    app.pump_pending_messages();
    // SAFETY: Verifies deferred WM_CLOSE cleanly destroyed Viewer HWND once modal unwound.
    assert_eq!(
        unsafe { IsWindow(vhwnd) },
        0,
        "EXT-R5-02: deferred WM_CLOSE must destroy Viewer HWND after modal unwind"
    );
    assert!(!app.has_active_child_windows());

    // 2. Main -> Viewer mid-modal Clean-Slate «Очистить» (BTN_CLEAR_ALL):
    app.set_source_path(&enc_txt);
    app.type_password("ExtR502ViewerModal#2026!");
    app.click_control(control_id::BTN_VIEWER);
    let vhwnd2 = app.viewer_hwnd().expect("viewer #2 opened");
    app.viewer_click_command(viewer_cmd::BTN_EDIT);
    app.viewer_send_char('?');
    let viewer2_raw = vhwnd2 as usize;
    let alive2 = Arc::new(Mutex::new(false));
    let alive2_cb = Arc::clone(&alive2);
    app.set_viewer_confirm_prompt(Some(Box::new(move |_t, _m| {
        let mh = main_hwnd_raw as HWND;
        let vh = viewer2_raw as HWND;
        // SAFETY: Fires Main `BTN_CLEAR_ALL` while Viewer confirmation modal is active.
        unsafe {
            let _ = SendMessageW(mh, WM_COMMAND, usize::from(control_id::BTN_CLEAR_ALL), 0);
            *alive2_cb.lock().expect("lock") = IsWindow(vh) != 0;
        }
        false
    })));
    app.viewer_click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(
        *alive2.lock().expect("lock"),
        "EXT-R5-02: Main Clean-Slate «Очистить» must NOT destroy Viewer owner HWND mid-modal"
    );
    app.pump_pending_messages();
    // SAFETY: Verifies deferred WM_CLOSE destroyed Viewer #2 cleanly after modal unwind.
    assert_eq!(unsafe { IsWindow(vhwnd2) }, 0);
    assert!(!app.has_active_child_windows());
    app.close();

    // 3. Explorer -> ChildViewer mid-modal WTS_SESSION_LOCK:
    let mut ecfg = SecureExplorerConfig::new(
        dir.path().to_path_buf(),
        pccryptor_core::LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    ecfg.show_window = false;
    let explorer = SecureExplorerWindow::create(ecfg).expect("create explorer");
    let row_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "modal_doc.txt.tfs2")
        .expect("find encrypted txt row");
    explorer.activate_row(row_idx);
    let child_vhwnd = explorer.viewer_hwnd().expect("child viewer opened");
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    explorer.viewer_send_char('Z');
    assert!(explorer.viewer_snapshot().expect("child snap").doc.dirty);

    let exp_hwnd_raw = explorer.hwnd() as usize;
    let child_raw = child_vhwnd as usize;
    let child_alive = Arc::new(Mutex::new(false));
    let child_alive_cb = Arc::clone(&child_alive);
    explorer.set_viewer_confirm_prompt(Some(Box::new(move |_t, _m| {
        let eh = exp_hwnd_raw as HWND;
        let vh = child_raw as HWND;
        // SAFETY: Fires Explorer `WTS_SESSION_LOCK` while child Viewer modal is active.
        unsafe {
            let _ = SendMessageW(eh, WM_WTSSESSION_CHANGE, 0x7, 0);
            *child_alive_cb.lock().expect("lock") = IsWindow(vh) != 0;
        }
        false
    })));
    explorer.viewer_click_command(viewer_cmd::BTN_PANIC_CLOSE);

    assert!(
        *child_alive.lock().expect("lock"),
        "EXT-R5-02: Explorer->ChildViewer WTS_SESSION_LOCK must NOT destroy ChildViewer mid-modal"
    );
    assert!(explorer.snapshot().session.keyring.locked);
    assert!(!explorer.snapshot().has_active_viewer);
    assert!(explorer
        .viewer_document_text_zeroizing()
        .expect("doc text")
        .is_empty());

    explorer.pump_pending_messages();
    // SAFETY: Verifies deferred WM_CLOSE closed ChildViewer cleanly once modal unwound.
    assert_eq!(
        unsafe { IsWindow(child_vhwnd) },
        0,
        "EXT-R5-02: ChildViewer HWND must close cleanly via deferred WM_CLOSE after modal unwind"
    );
    explorer.panic_close();
}

#[test]
fn ext_r5_03_explorer_offloaded_shred_archive_delete_and_extract_cancel_and_lock() {
    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&out_dir).expect("mkdir out");

    let pw = b"ExtR503AsyncExplorer#2026!";
    let big_disk_1 = vault_dir.join("shred_cancel_me.bin");
    let big_disk_2 = vault_dir.join("shred_complete_me.bin");
    fs::write(&big_disk_1, vec![0x5Au8; 64 * 1024 * 1024]).expect("write big1");
    fs::write(&big_disk_2, vec![0x7Bu8; 1024 * 1024]).expect("write big2");

    let disk_enc_payload = vec![0x42u8; 8 * 1024 * 1024];
    let disk_enc_path = vault_dir.join("disk_extract.bin.tfs2");
    encrypt_bytes_to_tfs2_atomic(&disk_enc_payload, &disk_enc_path, pw, false, None)
        .expect("encrypt disk container");

    let archive_big_payload = vec![0x19u8; 32 * 1024 * 1024];
    let archive_keep_payload = b"KEEP_ME_IN_VAULT_R503".to_vec();
    let zip_vault_path = vault_dir.join("async_ops.zip.tfs2");
    pack_items_to_zip_tfs2_atomic(
        &[
            ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("big_entry.bin")),
                data: Zeroizing::new(archive_big_payload.clone()),
                modified_unix_secs: None,
                compress: false,
            },
            ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("keep_entry.txt")),
                data: Zeroizing::new(archive_keep_payload.clone()),
                modified_unix_secs: None,
                compress: true,
            },
        ],
        &zip_vault_path,
        pw,
        false,
        None,
    )
    .expect("pack async zip vault");

    let make_explorer = |target: PathBuf| {
        let mut cfg = SecureExplorerConfig::new(
            target,
            pccryptor_core::LockedBytes::from_slice(pw),
            ThemeMode::Light,
        );
        cfg.show_window = false;
        cfg.confirm_prompt = Some(Box::new(|_, _| true));
        SecureExplorerWindow::create(cfg).expect("create explorer")
    };

    let explorer = make_explorer(vault_dir.clone());
    let find_row = |exp: &SecureExplorerWindow, name: &str| -> usize {
        exp.row_display_names_zeroizing()
            .iter()
            .position(|r| r.as_str() == name)
            .unwrap_or_else(|| panic!("row {name:?} not found"))
    };

    // 1. Offloaded DeleteTarget::DiskFile (`zero_overwrite == true`): non-blocking + busy guard + cancel + complete.
    explorer.select_row(find_row(&explorer, "shred_cancel_me.bin"));
    explorer.open_delete_confirm_for_selected();
    explorer.delete_confirm_set_zero_overwrite(true);
    assert!(
        explorer.start_confirm_active_delete(),
        "EXT-R5-03: zero_overwrite disk delete must offload to background worker"
    );
    assert!(explorer.is_op_worker_running());
    // Busy guard must block concurrent mutations while worker is running.
    assert!(!explorer.start_extract_selected_to_path(&out_dir.join("blocked.bin")));
    explorer.cancel_op_worker();
    assert!(explorer.wait_for_op_worker(Duration::from_secs(30)));
    let cancel_banner = explorer.snapshot().banner_text;
    assert_eq!(
        cancel_banner,
        explorer_ui::exp_shred_cancelled(active_lang()),
        "EXT-22: cancelled shred worker must report honest cancellation banner (got {cancel_banner:?})"
    );
    // Per EXT-05: if cancel fired pre-Pass-1, file stays untouched at exact original size;
    // if cancel fired after >=1 byte overwritten, EXT-05 completes <1ms truncate+MFT rename+unlink
    // so no partial/corrupted plaintext tail remains under the original filename.
    if big_disk_1.exists() {
        assert_eq!(
            fs::metadata(&big_disk_1).expect("stat big_disk_1").len(),
            64 * 1024 * 1024,
            "EXT-22/EXT-05: surviving cancelled file must remain untouched at full original size"
        );
    }

    explorer.select_row(find_row(&explorer, "shred_complete_me.bin"));
    explorer.open_delete_confirm_for_selected();
    explorer.delete_confirm_set_zero_overwrite(true);
    assert!(explorer.start_confirm_active_delete());
    assert!(explorer.wait_for_op_worker(Duration::from_secs(30)));
    assert!(!big_disk_2.exists());
    assert_eq!(
        explorer.snapshot().banner_text,
        explorer_ui::exp_shred_done(active_lang())
    );

    // 2. Offloaded DiskContainer extraction: cancel + WTS_SESSION_LOCK epoch gate + normal async completion.
    let ext_disk_cancel = out_dir.join("disk_cancel.bin");
    explorer.select_row(find_row(&explorer, "disk_extract.bin.tfs2"));
    assert!(explorer.start_extract_selected_to_path(&ext_disk_cancel));
    explorer.cancel_op_worker();
    assert!(explorer.wait_for_op_worker(Duration::from_secs(30)));
    let cancel_banner = explorer.snapshot().banner_text;
    assert_eq!(
        cancel_banner,
        explorer_ui::exp_extract_cancelled(active_lang()),
        "EXT-22: cancelled extract worker must report honest cancellation banner (got {cancel_banner:?})"
    );
    assert!(!ext_disk_cancel.exists());

    let ext_disk_lock = out_dir.join("disk_lock.bin");
    explorer.select_row(find_row(&explorer, "disk_extract.bin.tfs2"));
    assert!(explorer.start_extract_selected_to_path(&ext_disk_lock));
    explorer.trigger_session_lock();
    assert!(!explorer.is_op_worker_running());
    assert!(explorer.snapshot().session.keyring.locked);
    assert!(!ext_disk_lock.exists());
    explorer.panic_close();

    // Fresh Explorer for normal DiskContainer async extract + ArchiveEntry async extract & delete.
    let explorer2 = make_explorer(vault_dir.clone());
    let ext_disk_ok = out_dir.join("disk_ok.bin");
    explorer2.select_row(find_row(&explorer2, "disk_extract.bin.tfs2"));
    assert!(explorer2.start_extract_selected_to_path(&ext_disk_ok));
    assert!(explorer2.wait_for_op_worker(Duration::from_secs(30)));
    assert_eq!(
        fs::read(&ext_disk_ok).expect("read extracted disk"),
        disk_enc_payload
    );

    // 3. Offloaded ArchiveEntry extraction: cancel restores archive_ctx, lock wipes archive_ctx, normal extracts.
    explorer2.activate_row(find_row(&explorer2, "async_ops.zip.tfs2"));
    assert!(explorer2.snapshot().view.in_archive);

    let ext_arc_cancel = out_dir.join("arc_cancel.bin");
    explorer2.select_row(find_row(&explorer2, "big_entry.bin"));
    assert!(explorer2.start_extract_selected_to_path(&ext_arc_cancel));
    assert!(
        explorer2.is_op_worker_running(),
        "EXT-22: 32 MiB archive extraction must be running before cancel"
    );
    explorer2.cancel_op_worker();
    assert!(explorer2.wait_for_op_worker(Duration::from_secs(30)));
    assert!(
        explorer2.snapshot().view.in_archive,
        "EXT-R5-03: Esc-cancelled archive extract must restore archive_ctx while session unlocked"
    );
    assert!(
        !ext_arc_cancel.exists(),
        "EXT-22: cancelled archive extraction must NOT commit destination file"
    );
    assert_eq!(
        explorer2.snapshot().banner_text,
        explorer_ui::exp_extract_arch_cancelled(active_lang()),
        "EXT-22: cancelled archive extraction must display cancellation banner (got {:?})",
        explorer2.snapshot().banner_text
    );

    let ext_arc_ok = out_dir.join("arc_ok.bin");
    explorer2.select_row(find_row(&explorer2, "big_entry.bin"));
    assert!(explorer2.start_extract_selected_to_path(&ext_arc_ok));
    assert!(explorer2.wait_for_op_worker(Duration::from_secs(30)));
    assert!(explorer2.snapshot().view.in_archive);
    assert_eq!(
        fs::read(&ext_arc_ok).expect("read arc extracted"),
        archive_big_payload
    );

    // WTS_SESSION_LOCK mid-archive-extract must synchronously join & drop archive_ctx (never reopen!).
    let ext_arc_lock = out_dir.join("arc_lock.bin");
    explorer2.select_row(find_row(&explorer2, "big_entry.bin"));
    assert!(explorer2.start_extract_selected_to_path(&ext_arc_lock));
    assert!(
        explorer2.is_op_worker_running(),
        "EXT-22: 32 MiB archive extraction must be running before session lock"
    );
    explorer2.trigger_session_lock();
    assert!(!explorer2.is_op_worker_running());
    assert!(explorer2.snapshot().session.keyring.locked);
    assert!(!explorer2.snapshot().view.in_archive);
    assert!(
        !ext_arc_lock.exists(),
        "EXT-22: WTS_SESSION_LOCK mid-archive-extract must NOT commit destination file"
    );
    explorer2.panic_close();

    // 4. Offloaded DeleteTarget::ArchiveEntry: cancel + lock epoch gate + normal completion.
    let explorer3 = make_explorer(zip_vault_path.clone());
    assert!(explorer3.snapshot().view.in_archive);

    explorer3.select_row(find_row(&explorer3, "big_entry.bin"));
    explorer3.open_delete_confirm_for_selected();
    assert!(explorer3.start_confirm_active_delete());
    explorer3.cancel_op_worker();
    assert!(explorer3.wait_for_op_worker(Duration::from_secs(30)));
    assert!(explorer3.snapshot().view.in_archive);
    assert_eq!(explorer3.snapshot().view.row_count, 2);

    explorer3.select_row(find_row(&explorer3, "big_entry.bin"));
    explorer3.open_delete_confirm_for_selected();
    assert!(explorer3.start_confirm_active_delete());
    explorer3.trigger_session_lock();
    assert!(!explorer3.is_op_worker_running());
    assert!(explorer3.snapshot().session.keyring.locked);
    assert!(
        !explorer3.snapshot().view.in_archive,
        "EXT-R5-03: WTS_SESSION_LOCK mid-archive-delete must never reopen archive"
    );
    explorer3.panic_close();

    let explorer4 = make_explorer(zip_vault_path);
    assert_eq!(explorer4.snapshot().view.row_count, 2);
    explorer4.select_row(find_row(&explorer4, "big_entry.bin"));
    explorer4.open_delete_confirm_for_selected();
    assert!(explorer4.start_confirm_active_delete());
    assert!(explorer4.wait_for_op_worker(Duration::from_secs(30)));
    assert!(explorer4.snapshot().view.in_archive);
    assert_eq!(explorer4.snapshot().view.row_count, 1);
    assert_eq!(
        explorer4.row_display_names_zeroizing()[0].as_str(),
        "keep_entry.txt"
    );
    for entry in fs::read_dir(&out_dir).expect("read out_dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert!(!name.contains(".tmp"), "unexpected .tmp in out_dir: {name}");
    }
    explorer4.panic_close();
}

#[test]
fn ext_r5_04_import_peer_sspk_rejects_ntfs_junction_ancestor() {
    let dir = tempdir().expect("tempdir");
    let real_dir = dir.path().join("real_peers");
    let junc_dir = dir.path().join("junc_peers");
    fs::create_dir_all(&real_dir).expect("mkdir real_peers");

    let kp = PqKeyPair::generate(PqSuite::PqB).expect("gen pqb");
    let sspk_real = real_dir.join("peer.sspk");
    fs::write(&sspk_real, kp.public_card().encode_sspk1_binary()).expect("write peer.sspk");

    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc_dir.to_string_lossy(),
            &real_dir.to_string_lossy(),
        ])
        .output()
        .expect("spawn mklink /J");
    assert!(
        status.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    let vault_slot = Rc::new(RefCell::new(None));
    let sspk_via_junction = junc_dir.join("peer.sspk");
    let err = import_peer_sspk_file(&vault_slot, &sspk_via_junction, "Mallory")
        .expect_err("EXT-R5-04: NTFS junction ancestor must be rejected");
    assert!(
        matches!(err, CryptoError::SymlinkRejected { .. }),
        "expected CryptoError::SymlinkRejected, got {err:?}"
    );
    assert!(vault_slot.borrow().is_none());

    // Direct non-junction path must succeed cleanly.
    let card = import_peer_sspk_file(&vault_slot, &sspk_real, "Alice")
        .expect("direct non-junction .sspk import must succeed");
    assert_eq!(card.suite(), PqSuite::PqB);
    assert_eq!(vault_slot.borrow().as_ref().expect("vault").peers.len(), 1);

    let _ = fs::remove_dir(&junc_dir);
}

#[test]
fn kb_09_r6_02_explorer_disk_empty_dir_rejects_ntfs_junction_ancestor() {
    let dir = tempdir().expect("tempdir");
    let real_parent = dir.path().join("real_parent");
    let real_sub = real_parent.join("sub_dir");
    let victim_empty = real_sub.join("victim_empty_dir");
    fs::create_dir_all(&victim_empty).expect("mkdir victim_empty_dir");

    let junc_parent = dir.path().join("junc_parent");
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc_parent.to_string_lossy(),
            &real_parent.to_string_lossy(),
        ])
        .output()
        .expect("spawn mklink /J");
    assert!(
        status.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    // `junc_parent\sub_dir` itself has `symlink_metadata().is_dir() == true`, while its ancestor
    // `junc_parent` is an NTFS directory junction (`KB-09-R6-02`, `EXT-FINAL-03`).
    let junc_sub = junc_parent.join("sub_dir");
    let junc_victim = junc_sub.join("victim_empty_dir");

    // 1) Opening Explorer directly under an NTFS junction ancestor now fails closed immediately
    // at directory enumeration (`EXT-FINAL-03` via `read_dir_zeroizing`).
    let mut cfg = SecureExplorerConfig::new(
        junc_sub.clone(),
        pccryptor_core::LockedBytes::from_slice(b"Kb09R602ExpDir#2026!"),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer under junction dir");
    assert!(
        explorer.row_display_names_zeroizing().is_empty(),
        "EXT-FINAL-03: read_dir_zeroizing must fail closed without listing entries under NTFS junction ancestor"
    );
    assert_eq!(explorer.banner_tone(), BannerTone::Error);
    assert!(
        victim_empty.is_dir(),
        "EXT-FINAL-03: victim_empty_dir must remain intact on fail-closed open"
    );
    explorer.panic_close();

    // 2) Direct core empty-dir delete helpers also reject NTFS junction ancestors fail-closed.
    assert!(
        matches!(
            pccryptor_core::validate_dir_safe_to_shred_remove(&junc_victim),
            Err(CryptoError::SymlinkRejected { .. })
        ),
        "KB-09-R6-02: validate_dir_safe_to_shred_remove must reject NTFS junction ancestor"
    );
    assert!(
        matches!(
            pccryptor_core::remove_empty_source_tree_safe(&junc_victim),
            Err(CryptoError::SymlinkRejected { .. })
        ),
        "KB-09-R6-02: remove_empty_source_tree_safe must reject NTFS junction ancestor"
    );
    assert!(victim_empty.is_dir());

    // 3) Live Explorer TOCTOU check: open on a genuine regular directory, swap the ancestor into
    // an NTFS junction before confirming `DeleteTarget::DiskEmptyDir`, and verify fail-closed rejection.
    let swap_parent = dir.path().join("swap_parent");
    let swap_sub = swap_parent.join("sub_dir");
    let swap_empty = swap_sub.join("victim_empty_dir");
    fs::create_dir_all(&swap_empty).expect("mkdir swap_empty");
    let mut cfg2 = SecureExplorerConfig::new(
        swap_sub,
        pccryptor_core::LockedBytes::from_slice(b"Kb09R602ExpDir#2026!"),
        ThemeMode::Dark,
    );
    cfg2.show_window = false;
    let explorer2 = SecureExplorerWindow::create(cfg2).expect("create explorer under real dir");
    let row_idx = explorer2
        .row_display_names_zeroizing()
        .iter()
        .position(|r| r.as_str() == "victim_empty_dir")
        .expect("victim_empty_dir row listed under real dir");
    explorer2.select_row(row_idx);
    explorer2.open_delete_confirm_for_selected();

    // Swap `swap_parent` into an NTFS junction targeting `real_parent` before confirming delete.
    fs::remove_dir_all(&swap_parent).expect("remove real swap_parent before junction swap");
    let swap_status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &swap_parent.to_string_lossy(),
            &real_parent.to_string_lossy(),
        ])
        .output()
        .expect("spawn mklink /J for swap_parent");
    assert!(
        swap_status.status.success(),
        "mklink /J swap_parent failed: {}",
        String::from_utf8_lossy(&swap_status.stderr)
    );

    explorer2.confirm_active_delete();

    assert!(
        victim_empty.is_dir(),
        "KB-09-R6-02: DiskEmptyDir delete through TOCTOU NTFS junction ancestor must be rejected"
    );
    assert_eq!(explorer2.banner_tone(), BannerTone::Error);

    explorer2.panic_close();
    let _ = fs::remove_dir(&swap_parent);
    let _ = fs::remove_dir(&junc_parent);
}

#[test]
fn kb_09_r6_03_main_wm_close_under_active_modal_wipes_secrets_and_defers_destroy() {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindow, SendMessageW, WM_CLOSE};

    let dir = tempdir().expect("tempdir");
    let src = dir.path().join("must_survive_modal_close.txt");
    let dst = dir.path().join("must_survive_modal_close.txt.tfs2");
    fs::write(&src, b"KB09_R6_03_ORIGINAL_INTACT").expect("write src");

    let main_hwnd_slot: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let vault_slot_holder: Rc<RefCell<Option<pccryptor_gui::companion::SharedPqVault>>> =
        Rc::new(RefCell::new(None));
    let owner_alive_during_modal = Arc::new(Mutex::new(false));
    let vault_wiped_during_modal = Arc::new(Mutex::new(false));

    let hwnd_cb = Arc::clone(&main_hwnd_slot);
    let vault_cb = Rc::clone(&vault_slot_holder);
    let alive_cb = Arc::clone(&owner_alive_during_modal);
    let wiped_cb = Arc::clone(&vault_wiped_during_modal);

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: Some(Box::new(move |_prompt| {
            let mh = (*hwnd_cb.lock().expect("lock")) as HWND;
            // SAFETY: Sends real `WM_CLOSE` to MainWindow while `ModalGuard` is active and checks
            // owner HWND liveness before modal unwind (`KB-09-R6-03`).
            unsafe {
                let _ = SendMessageW(mh, WM_CLOSE, 0, 0);
                *alive_cb.lock().expect("lock") = IsWindow(mh) != 0;
            }
            let wiped = vault_cb
                .borrow()
                .as_ref()
                .is_some_and(|v| v.borrow().is_none());
            *wiped_cb.lock().expect("lock") = wiped;
            // Return `true` ("Yes") to prove post-modal `lock_epoch` gate aborts operation cleanly!
            true
        })),
    })
    .expect("create AppWindow");

    let main_hwnd = app.hwnd();
    *main_hwnd_slot.lock().expect("lock") = main_hwnd as usize;
    let vault_slot = app.pq_vault_slot().expect("vault slot");
    generate_pq_key_in_vault(&vault_slot, PqSuite::PqB, "Kb09R603Key", None).expect("gen pq");
    *vault_slot_holder.borrow_mut() = Some(vault_slot);

    app.set_source_path(&src);
    app.set_destination_path(&dst);
    app.click_control(control_id::CHK_SHRED_SOURCE);
    app.type_password("Kb09R603MainModalClose!");
    app.type_confirm_password("Kb09R603MainModalClose!");
    app.click_control(control_id::BTN_START);

    assert!(
        *owner_alive_during_modal.lock().expect("lock"),
        "KB-09-R6-03: Main WM_CLOSE under active modal must NOT destroy owner HWND mid-modal"
    );
    assert!(
        *vault_wiped_during_modal.lock().expect("lock"),
        "KB-09-R6-03: Main WM_CLOSE under active modal must immediately wipe PQ vault in RAM"
    );
    let snap_before_deferred = app.snapshot().expect("snapshot before deferred WM_CLOSE");
    assert_eq!(snap_before_deferred.password_byte_len, 0);
    assert_eq!(snap_before_deferred.confirm_byte_len, 0);
    assert!(!snap_before_deferred.worker_running);
    assert!(!snap_before_deferred.shred_source_after_verify.is_enabled());
    assert_eq!(
        fs::read(&src).expect("src intact"),
        b"KB09_R6_03_ORIGINAL_INTACT"
    );
    assert!(!dst.exists());

    // Pumping queued messages executes the deferred `WM_CLOSE` posted by `ModalGuard::drop`.
    app.pump_pending_messages();
    // SAFETY: Verifies deferred `WM_CLOSE` cleanly destroyed Main HWND after modal unwind.
    assert_eq!(
        unsafe { IsWindow(main_hwnd) },
        0,
        "KB-09-R6-03: deferred WM_CLOSE must destroy Main HWND once modal unwinds"
    );
}

#[test]
fn kb_09_r6_04_explorer_wm_char_blocked_during_archive_extract_worker() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_MOUSEWHEEL};

    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&out_dir).expect("mkdir out");

    let pw = b"Kb09R604CharGuard#2026!";
    let big_payload = vec![0x33u8; 16 * 1024 * 1024];
    let zip_vault = vault_dir.join("char_guard.zip.tfs2");
    pack_items_to_zip_tfs2_atomic(
        &[
            ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("big_extract.bin")),
                data: Zeroizing::new(big_payload.clone()),
                modified_unix_secs: None,
                compress: false,
            },
            ZipPackItem::Memory {
                archive_path: Zeroizing::new(String::from("sibling.txt")),
                data: Zeroizing::new(b"SIBLING_STAY_INTACT".to_vec()),
                modified_unix_secs: None,
                compress: true,
            },
        ],
        &zip_vault,
        pw,
        false,
        None,
    )
    .expect("pack char_guard zip");

    let mut cfg = SecureExplorerConfig::new(
        zip_vault,
        pccryptor_core::LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(|_, _| true));
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");
    assert!(explorer.snapshot().view.in_archive);
    assert_eq!(explorer.snapshot().view.row_count, 2);

    // Open in-RAM search bar (`SEARCH_OPEN = true`) before launching archive extract worker.
    explorer.click_command(explorer_cmd::BTN_FIND);
    assert!(explorer.snapshot().view.filter.search_open);

    let big_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "big_extract.bin")
        .expect("find big_extract.bin");
    explorer.select_row(big_idx);

    let out_path = out_dir.join("extracted_big.bin");
    assert!(
        explorer.start_extract_selected_to_path(&out_path),
        "archive extract worker must start"
    );
    assert!(explorer.is_op_worker_running());

    // While `ExtractArchiveEntry` owns `archive_ctx`, `WM_CHAR` and `WM_MOUSEWHEEL` MUST be
    // ignored (must NOT mutate search query or invoke `scan_disk_rows` clobbering archive rows!).
    explorer.send_char('z');
    explorer.send_char('q');
    explorer.send_char('9');
    let exp_hwnd = explorer.hwnd();
    // SAFETY: Dispatches synthetic `WM_MOUSEWHEEL` to live Explorer HWND while worker is active.
    unsafe {
        let _ = SendMessageW(exp_hwnd, WM_MOUSEWHEEL, (120usize) << 16, 0);
    }

    let mid_snap = explorer.snapshot();
    assert_eq!(
        mid_snap.view.row_count, 2,
        "KB-09-R6-04: archive row listing must NOT be filtered or clobbered by disk scan mid-extract"
    );
    let mid_names: Vec<String> = explorer
        .row_display_names_zeroizing()
        .into_iter()
        .map(|s| s.as_str().to_owned())
        .collect();
    assert!(mid_names.contains(&String::from("big_extract.bin")));
    assert!(mid_names.contains(&String::from("sibling.txt")));

    assert!(explorer.wait_for_op_worker(Duration::from_secs(30)));
    let final_snap = explorer.snapshot();
    assert!(final_snap.view.in_archive);
    assert_eq!(
        final_snap.view.row_count, 2,
        "KB-09-R6-04: search query must still be empty after worker finishes"
    );
    assert_eq!(fs::read(&out_path).expect("read extracted"), big_payload);

    // Positive control: once idle, `WM_CHAR` filters normally (`SEARCH_OPEN` was genuinely active).
    explorer.send_char('s');
    assert_eq!(explorer.snapshot().view.row_count, 1);
    assert_eq!(
        explorer.row_display_names_zeroizing()[0].as_str(),
        "sibling.txt"
    );

    explorer.panic_close();
}

#[test]
fn kb_09_r7_01_explorer_panic_close_under_active_modal_wipes_secrets_and_defers_destroy() {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{IsWindow, SendMessageW, WM_COMMAND};

    let dir = tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let inbox_dir = dir.path().join("inbox");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    fs::create_dir_all(&inbox_dir).expect("mkdir inbox");

    let victim = inbox_dir.join("kb09_r7_01_victim.txt");
    fs::write(&victim, b"KB09_R7_01_VICTIM_MUST_SURVIVE_PANIC_CLOSE").expect("write victim");

    let exp_hwnd_slot: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
    let alive_mid_modal = Arc::new(Mutex::new(false));
    let alive_after_repeat = Arc::new(Mutex::new(false));
    let hwnd_cb = Arc::clone(&exp_hwnd_slot);
    let alive_cb = Arc::clone(&alive_mid_modal);
    let repeat_cb = Arc::clone(&alive_after_repeat);

    let mut cfg = SecureExplorerConfig::new(
        vault_dir.clone(),
        pccryptor_core::LockedBytes::from_slice(b"Kb09R701ExpPanicModal#2026!"),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(move |_title, _msg| {
        let eh = (*hwnd_cb.lock().expect("lock")) as HWND;
        // SAFETY: Dispatches real `WM_COMMAND(BTN_PANIC_CLOSE)` to live Explorer HWND while
        // `ExplorerModalGuard` is active (`modal_depth == 1`), then verifies HWND stays alive.
        unsafe {
            let _ = SendMessageW(
                eh,
                WM_COMMAND,
                usize::from(explorer_cmd::BTN_PANIC_CLOSE),
                0,
            );
            *alive_cb.lock().expect("lock") = IsWindow(eh) != 0;
            // Re-entrant commands while `PENDING_CLOSE_AFTER_MODAL` is armed must be no-ops.
            let _ = SendMessageW(eh, WM_COMMAND, usize::from(explorer_cmd::BTN_NEW_FOLDER), 0);
            let _ = SendMessageW(
                eh,
                WM_COMMAND,
                usize::from(explorer_cmd::BTN_PANIC_CLOSE),
                0,
            );
            *repeat_cb.lock().expect("lock") = IsWindow(eh) != 0;
        }
        // Return `true` (`IDYES`) to verify post-modal `lock_epoch` / `is_session_aborted` aborts!
        true
    }));

    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");
    let exp_hwnd = explorer.hwnd();
    *exp_hwnd_slot.lock().expect("lock") = exp_hwnd as usize;

    explorer.set_shred_source_after_verify(true);
    explorer.import_external_files(std::slice::from_ref(&victim));

    assert!(
        *alive_mid_modal.lock().expect("lock"),
        "KB-09-R7-01: BTN_PANIC_CLOSE under active modal must NOT destroy Explorer HWND mid-modal"
    );
    assert!(
        *alive_after_repeat.lock().expect("lock"),
        "KB-09-R7-01: repeated commands under PENDING_CLOSE_AFTER_MODAL must stay modal-safe"
    );
    let snap = explorer.snapshot();
    assert!(
        snap.session.keyring.locked,
        "KB-09-R7-01: BTN_PANIC_CLOSE under modal must immediately lock & wipe session keyring"
    );
    assert!(
        !snap.vault.shred_source_after_verify,
        "KB-09-R7-01: BTN_PANIC_CLOSE under modal must reset shred flag"
    );
    assert!(
        !snap.overlay.text_input_open,
        "KB-09-R7-01: re-entrant BTN_NEW_FOLDER during PENDING_CLOSE_AFTER_MODAL must be ignored"
    );
    assert_eq!(
        fs::read(&victim).expect("victim intact"),
        b"KB09_R7_01_VICTIM_MUST_SURVIVE_PANIC_CLOSE"
    );
    assert!(
        !vault_dir.join("kb09_r7_01_victim.txt.tfs2").exists(),
        "KB-09-R7-01: aborted modal must neither encrypt nor shred victim"
    );

    // Pumping Win32 messages executes the deferred `WM_CLOSE` posted by `ExplorerModalGuard::drop`.
    explorer.pump_pending_messages();
    // SAFETY: Verifies deferred `WM_CLOSE` cleanly destroyed Explorer HWND after modal unwind.
    assert_eq!(
        unsafe { IsWindow(exp_hwnd) },
        0,
        "KB-09-R7-01: deferred WM_CLOSE must destroy Explorer HWND once modal unwinds"
    );
}

#[test]
fn kb_09_r7_02_viewer_inactivity_timeout_during_active_modal_wipes_ram_and_defers_destroy() {
    use pccryptor_core::{encrypt_file_atomic, FileFormat, LockedBytes};
    use pccryptor_gui::viewer_window::{SecureViewerConfig, SecureViewerWindow};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowTextW, IsWindow};

    let read_title = |hwnd| -> String {
        let mut buf = [0u16; 256];
        // SAFETY: Queries live window caption into stack buffer.
        let n = unsafe {
            GetWindowTextW(
                hwnd,
                buf.as_mut_ptr(),
                i32::try_from(buf.len()).unwrap_or(256),
            )
        };
        String::from_utf16_lossy(&buf[..usize::try_from(n.max(0)).unwrap_or(0)])
    };

    let dir = tempdir().expect("tempdir");
    let pw = b"Kb09R702ViewerModalTimeout#2026!";

    // 1. Dirty TFS2 document with sibling + active Protected Clipboard: `WM_CLOSE` opens
    //    unsaved-changes confirmation modal; inactivity timeout fires INSIDE the modal -> HWND
    //    stays alive mid-modal, RAM/title/clipboard/closed wipe immediately, post-timeout
    //    `BTN_NEXT` & `BTN_PANIC_CLOSE` stay modal-safe no-ops (`EXT-25`), modal returns `false`,
    //    and deferred `WM_CLOSE` destroys HWND on pump!
    let tfs2_path = dir.path().join("01_r702_unsaved.txt.tfs2");
    let tfs2_sib = dir.path().join("02_r702_sibling.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(
        b"KB09_R7_02_SECRET_TEXT_CANARY_918273",
        &tfs2_path,
        pw,
        false,
        None,
    )
    .expect("encrypt tfs2");
    encrypt_bytes_to_tfs2_atomic(
        b"KB09_R7_02_SIBLING_MUST_NOT_LOAD_POST_TIMEOUT",
        &tfs2_sib,
        pw,
        false,
        None,
    )
    .expect("encrypt sibling tfs2");

    let mut cfg1 = SecureViewerConfig::new(tfs2_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg1.show_window = false;
    let viewer1 = Rc::new(SecureViewerWindow::create(cfg1).expect("create viewer1"));
    let vhwnd1 = viewer1.hwnd();
    viewer1.click_command(viewer_cmd::BTN_COPY);
    assert!(
        viewer1.snapshot().clipboard.active,
        "EXT-25: clipboard receipt must be armed before modal timeout"
    );
    viewer1.click_command(viewer_cmd::BTN_EDIT);
    viewer1.send_char('!');
    assert!(viewer1.snapshot().doc.dirty);
    assert!(!read_title(vhwnd1).is_empty());

    let v1_weak = Rc::downgrade(&viewer1);
    let mid1_alive = Arc::new(Mutex::new(false));
    let mid1_wiped = Arc::new(Mutex::new(false));
    let mid1_closed = Arc::new(Mutex::new(false));
    let mid1_title_empty = Arc::new(Mutex::new(false));
    let mid1_clip_cleared = Arc::new(Mutex::new(false));
    let mid1_post_cmds_safe = Arc::new(Mutex::new(false));
    let alive1_cb = Arc::clone(&mid1_alive);
    let wiped1_cb = Arc::clone(&mid1_wiped);
    let closed1_cb = Arc::clone(&mid1_closed);
    let title1_cb = Arc::clone(&mid1_title_empty);
    let clip1_cb = Arc::clone(&mid1_clip_cleared);
    let post1_cb = Arc::clone(&mid1_post_cmds_safe);

    viewer1.set_confirm_prompt(Some(Box::new(move |_title, _msg| {
        let v = v1_weak.upgrade().expect("viewer1 alive");
        assert!(
            v.is_modal_active(),
            "KB-09-R7-02: modal_depth must be > 0 inside confirm_prompt"
        );
        v.force_inactivity_timeout_now();
        // SAFETY: Checks Viewer HWND liveness while modal is still open.
        *alive1_cb.lock().expect("lock") = unsafe { IsWindow(v.hwnd()) != 0 };
        *wiped1_cb.lock().expect("lock") = v.document_text_zeroizing().is_empty();
        *closed1_cb.lock().expect("lock") = v.snapshot().closed;
        *title1_cb.lock().expect("lock") = read_title(v.hwnd()).is_empty();
        *clip1_cb.lock().expect("lock") = !v.snapshot().clipboard.active;
        // Post-timeout `BTN_NEXT` (sibling switch) & `BTN_PANIC_CLOSE` MUST stay modal-safe no-ops (`EXT-25`)!
        v.click_command(viewer_cmd::BTN_NEXT);
        v.click_command(viewer_cmd::BTN_PANIC_CLOSE);
        // SAFETY: Confirms Viewer HWND remained alive and sibling was NOT loaded post-timeout.
        *post1_cb.lock().expect("lock") =
            unsafe { IsWindow(v.hwnd()) != 0 } && v.document_text_zeroizing().is_empty();
        false
    })));

    viewer1.send_wm_close();
    assert!(
        *mid1_alive.lock().expect("lock"),
        "KB-09-R7-02: inactivity timeout mid-modal must NOT destroy Viewer HWND underneath modal"
    );
    assert!(
        *mid1_wiped.lock().expect("lock"),
        "KB-09-R7-02: inactivity timeout mid-modal must immediately wipe decrypted text in RAM"
    );
    assert!(
        *mid1_closed.lock().expect("lock"),
        "KB-09-R7-02: inactivity timeout mid-modal must immediately mark snapshot().closed == true"
    );
    assert!(
        *mid1_title_empty.lock().expect("lock"),
        "KB-09-R7-02: inactivity timeout mid-modal must immediately wipe Win32 window title"
    );
    assert!(
        *mid1_clip_cleared.lock().expect("lock"),
        "EXT-25: inactivity timeout mid-modal must immediately clear Protected Clipboard"
    );
    assert!(
        *mid1_post_cmds_safe.lock().expect("lock"),
        "EXT-25: post-timeout BTN_NEXT and BTN_PANIC_CLOSE mid-modal must stay modal-safe and never load sibling"
    );
    viewer1.pump_pending_messages();
    // SAFETY: Verifies deferred `WM_CLOSE` destroyed Viewer1 cleanly after modal unwind.
    assert_eq!(
        unsafe { IsWindow(vhwnd1) },
        0,
        "KB-09-R7-02: deferred WM_CLOSE must destroy Viewer1 HWND once modal unwinds"
    );

    // 2. Legacy TFS1 document: `BTN_SAVE` opens TFS1->TFS2 upgrade confirmation modal; inactivity
    //    timeout fires INSIDE the modal AND modal returns `true` ("Yes") -> RAM/title wiped
    //    immediately, post-modal save ABORTS cleanly (original TFS1 bytes untouched!), and
    //    deferred `WM_CLOSE` destroys Viewer2 once modal unwinds.
    let plain_tfs1 = dir.path().join("r702_legacy_plain.txt");
    let tfs1_path = dir.path().join("r702_legacy.txt.tfs1");
    fs::write(&plain_tfs1, b"KB09_R7_02_LEGACY_TFS1_CANARY_554433").expect("write plain");
    encrypt_file_atomic(
        &plain_tfs1,
        &tfs1_path,
        pw,
        FileFormat::Tfs1,
        false,
        None,
        |_, _| {},
    )
    .expect("encrypt legacy tfs1");
    let orig_tfs1_bytes = fs::read(&tfs1_path).expect("read orig tfs1");

    let mut cfg2 = SecureViewerConfig::new(
        tfs1_path.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg2.show_window = false;
    cfg2.allow_legacy_tfs1 = true;
    let viewer2 = Rc::new(SecureViewerWindow::create(cfg2).expect("create viewer2"));
    let vhwnd2 = viewer2.hwnd();
    viewer2.click_command(viewer_cmd::BTN_EDIT);
    viewer2.send_char('X');
    assert!(viewer2.snapshot().doc.dirty);

    let v2_weak = Rc::downgrade(&viewer2);
    let mid2_alive = Arc::new(Mutex::new(false));
    let mid2_wiped = Arc::new(Mutex::new(false));
    let alive2_cb = Arc::clone(&mid2_alive);
    let wiped2_cb = Arc::clone(&mid2_wiped);

    viewer2.set_confirm_prompt(Some(Box::new(move |_title, _msg| {
        let v = v2_weak.upgrade().expect("viewer2 alive");
        assert!(v.is_modal_active());
        v.force_inactivity_timeout_now();
        // SAFETY: Checks Viewer2 HWND liveness while modal is still open.
        *alive2_cb.lock().expect("lock") = unsafe { IsWindow(v.hwnd()) != 0 };
        *wiped2_cb.lock().expect("lock") =
            v.document_text_zeroizing().is_empty() && v.snapshot().closed;
        // Click "Yes" AFTER inactivity expiry -> save MUST abort because `privacy.closed == true`!
        true
    })));

    viewer2.click_command(viewer_cmd::BTN_SAVE);
    assert!(*mid2_alive.lock().expect("lock"));
    assert!(*mid2_wiped.lock().expect("lock"));
    assert_eq!(
        fs::read(&tfs1_path).expect("tfs1 intact"),
        orig_tfs1_bytes,
        "KB-09-R7-02: post-timeout IDYES on TFS1 upgrade confirm must NOT write to disk"
    );
    viewer2.pump_pending_messages();
    // SAFETY: Verifies deferred `WM_CLOSE` destroyed Viewer2 cleanly after modal unwind.
    assert_eq!(
        unsafe { IsWindow(vhwnd2) },
        0,
        "KB-09-R7-02: deferred WM_CLOSE must destroy Viewer2 HWND once modal unwinds"
    );
}
