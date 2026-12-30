use std::fs;
use std::io::Cursor;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use pccryptor_core::{
    build_zip_in_memory, decrypt_to_zeroizing_vec, encrypt_bytes_to_tfs2_atomic,
    encrypt_file_atomic, plain_archive_banner, ArchiveFormat, FileFormat, FileTypeFilter,
    LockedBytes, SortColumn,
};
use pccryptor_gui::explorer_state::ExplorerAutoLockPreset;
use pccryptor_gui::explorer_window::{explorer_cmd, SecureExplorerConfig, SecureExplorerWindow};
use pccryptor_gui::i18n_gui::{active_lang, explorer_ui};
use pccryptor_gui::state::{BannerTone, ThemeMode};
use pccryptor_gui::viewer_window::{viewer_cmd, ViewerMode};
use pccryptor_gui::window::{control_id, AppWindow, WindowConfig};
use tempfile::tempdir;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{VK_ESCAPE, VK_LEFT, VK_RETURN, VK_RIGHT};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GetClassNameW, GetWindowDisplayAffinity, GetWindowTextW, IsWindow,
    SendMessageW, WDA_EXCLUDEFROMCAPTURE, WM_DWMSENDICONICLIVEPREVIEWBITMAP,
    WM_DWMSENDICONICTHUMBNAIL,
};

static WIN32_EXPLORER_LOCK: Mutex<()> = Mutex::new(());

/// # Safety
/// Win32 `EnumChildWindows` callback; `lparam` points to a live `Vec<String>` on the caller stack.
unsafe extern "system" fn collect_child_classes(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let classes = &mut *(lparam as *mut Vec<String>);
    let mut buf = [0u16; 128];
    let len = GetClassNameW(hwnd, buf.as_mut_ptr(), 128);
    if len > 0 {
        classes.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    1
}

fn enumerate_child_class_names(parent: HWND) -> Vec<String> {
    let mut classes = Vec::new();
    // SAFETY: `classes` lives on the stack for the duration of synchronous `EnumChildWindows`.
    unsafe {
        let _ = EnumChildWindows(
            parent,
            Some(collect_child_classes),
            (&raw mut classes) as LPARAM,
        );
    }
    classes
}

fn read_window_title(hwnd: HWND) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: `buf` has 512 writable `u16` elements for `GetWindowTextW`.
    let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), 512) };
    if len > 0 {
        String::from_utf16_lossy(&buf[..len as usize])
    } else {
        String::new()
    }
}

fn encode_test_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
    let img = RgbaImage::from_pixel(w, h, Rgba(rgba));
    let mut out = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img)
        .write_to(&mut out, ImageFormat::Png)
        .expect("encode png");
    out.into_inner()
}

#[test]
fn live_explorer_hardening_zero_edit_zero_title_leak_curtain_and_session_lock() {
    let _guard = WIN32_EXPLORER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"explorer-hardening-pw-2026";
    let zip_bytes = build_zip_in_memory(
        &[(
            "secret_inner_bank_vault_999.txt",
            b"TOP_SECRET_BANK_PIN_4829",
        )],
        true,
    )
    .expect("build zip");
    let enc_zip = dir.path().join("outer_backup.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &enc_zip, pw, false, None).expect("encrypt zip");

    let mut cfg = SecureExplorerConfig::new(enc_zip, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let explorer = SecureExplorerWindow::create(cfg).expect("create SecureExplorerWindow");
    let hwnd = explorer.hwnd();
    assert!(!hwnd.is_null());

    let snap = explorer.snapshot();
    assert!(snap.view.in_archive);
    assert_eq!(snap.view.archive_format, Some(ArchiveFormat::Zip));
    assert!(snap.hardening.capture_protected);
    assert!(snap.hardening.session_watch_active);
    assert!(snap.hardening.keyring_virtual_locked);
    assert!(!snap.session.keyring.locked);
    assert_eq!(snap.view.row_count, 1);

    // Independently verify Win32 WDA_EXCLUDEFROMCAPTURE on live Explorer HWND.
    let mut affinity = 0u32;
    // SAFETY: Queries display affinity on live Explorer HWND.
    unsafe {
        assert_ne!(GetWindowDisplayAffinity(hwnd, &raw mut affinity), 0);
    }
    assert_eq!(affinity, WDA_EXCLUDEFROMCAPTURE);

    // Trigger DWM iconic thumbnail & live preview messages without crashing.
    // SAFETY: Dispatches standard DWM iconic preview queries to live Explorer HWND.
    unsafe {
        let _ = SendMessageW(hwnd, WM_DWMSENDICONICTHUMBNAIL, 0, (200 << 16) | 120);
        let _ = SendMessageW(hwnd, WM_DWMSENDICONICLIVEPREVIEWBITMAP, 0, 0);
    }

    // Verify ZERO Win32 child controls (and ZERO EDIT/RichEdit) inside Fluent single-surface DIB Explorer.
    let classes = enumerate_child_class_names(hwnd);
    assert!(
        classes.is_empty(),
        "Fluent single-surface DIB Explorer must have 0 Win32 child controls: {classes:?}"
    );

    // Verify ZERO decrypted inner archive filenames in SetWindowTextW title!
    let title = read_window_title(hwnd);
    assert!(
        !title.contains("secret_inner_bank_vault_999"),
        "inner archive filename leaked into Explorer window title: {title}"
    );

    // Open inner TXT entry in child SecureViewerWindow and verify zero title leak there too.
    explorer.activate_row(0);
    let vsnap = explorer.viewer_snapshot().expect("child viewer opened");
    assert!(vsnap.mode_check_text());
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("doc text")
            .as_str(),
        "TOP_SECRET_BANK_PIN_4829"
    );
    assert!(
        !vsnap.display_name.contains("secret_inner_bank_vault_999"),
        "inner filename leaked into ViewerSnapshot display_name: {}",
        vsnap.display_name
    );

    // Focus-loss privacy curtain.
    explorer.trigger_focus_loss();
    assert!(explorer.snapshot().session.curtain_active);
    explorer.dismiss_curtain();
    assert!(!explorer.snapshot().session.curtain_active);

    // WTS_SESSION_LOCK must lock keyring, wipe archive RAM, close child viewer, engage curtain.
    explorer.trigger_session_lock();
    let locked = explorer.snapshot();
    assert!(locked.session.keyring.locked);
    assert!(!locked.session.keyring.has_master);
    assert!(locked.session.curtain_active);
    assert!(!locked.view.in_archive);
    assert!(!locked.has_active_viewer);
    assert_eq!(locked.view.ram_budget_used_bytes, 0);

    // Escape panic-close wipes & destroys HWND.
    explorer.dismiss_curtain();
    explorer.send_keydown(VK_ESCAPE);
    assert!(explorer.snapshot().closed);
    // SAFETY: Verifies Win32 `IsWindow` returns 0 after Escape panic-close destroyed `hwnd`.
    unsafe {
        assert_eq!(IsWindow(hwnd), 0);
    }
}

trait ViewerSnapExt {
    fn mode_check_text(&self) -> bool;
}

impl ViewerSnapExt for pccryptor_gui::viewer_window::ViewerSnapshot {
    fn mode_check_text(&self) -> bool {
        self.media.mode == ViewerMode::Text
    }
}

#[test]
fn live_explorer_cross_boundary_nested_archives_search_filters_and_gallery() {
    let _guard = WIN32_EXPLORER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let sub = dir.path().join("vault_sub");
    fs::create_dir_all(&sub).expect("mkdir sub");

    let pw = "CrossBoundaryPass!2026";
    let png1 = encode_test_png(32, 24, [220, 30, 30, 255]);
    let png2 = encode_test_png(48, 36, [30, 80, 220, 255]);
    let inner_zip = build_zip_in_memory(&[("deep_secret.txt", b"NESTED_LEVEL_1_CONTENT")], true)
        .expect("build inner zip");
    let outer_zip = build_zip_in_memory(
        &[
            ("gallery/01_red.png", png1.as_slice()),
            ("gallery/02_blue.png", png2.as_slice()),
            ("notes/readme.txt", b"Outer note body"),
            ("nested/inner.zip", inner_zip.as_slice()),
        ],
        true,
    )
    .expect("build outer zip");

    let enc_outer = sub.join("outer_vault.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&outer_zip, &enc_outer, pw.as_bytes(), false, None)
        .expect("encrypt outer");

    // 1. Unified Main Window Entry: selecting a FOLDER + clicking BTN_VIEWER opens Explorer!
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");
    app.set_source_path(dir.path());
    app.type_password(pw);
    app.click_control(control_id::BTN_VIEWER);
    app.pump_pending_messages();

    let main_snap = app.snapshot().expect("main snap");
    assert_eq!(
        main_snap.password_byte_len, 0,
        "main password field must wipe immediately on Explorer launch"
    );
    let exp_snap = app
        .explorer_snapshot()
        .expect("folder must launch SecureExplorerWindow");
    assert!(!exp_snap.view.in_archive);
    assert_eq!(exp_snap.view.row_count, 1); // vault_sub
    app.close_active_explorer();
    app.close();

    // 2. Direct SecureExplorerWindow cross-boundary navigation & gallery test.
    let mut cfg = SecureExplorerConfig::new(
        dir.path().to_path_buf(),
        LockedBytes::from_slice(pw.as_bytes()),
        ThemeMode::Light,
    );
    cfg.show_window = false;
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    // Enter disk subfolder `vault_sub`.
    explorer.activate_row(0);
    assert_eq!(explorer.snapshot().view.row_count, 1);

    // Drill into `outer_vault.zip.tfs2`.
    explorer.activate_row(0);
    let in_outer = explorer.snapshot();
    assert!(in_outer.view.in_archive);
    assert_eq!(in_outer.view.archive_nesting_depth, 0);
    assert_eq!(in_outer.view.row_count, 3); // gallery, nested, notes

    // Recursive in-RAM search + type filter.
    explorer.click_command(explorer_cmd::BTN_RECURSIVE);
    explorer.set_search_query("blue");
    let names = explorer.row_display_names_zeroizing();
    assert_eq!(names.len(), 1);
    assert!(names[0].as_str().contains("02_blue.png"));
    explorer.set_search_query("");
    explorer.set_type_filter(FileTypeFilter::Photos);
    assert_eq!(explorer.snapshot().view.row_count, 2);
    explorer.set_type_filter(FileTypeFilter::All);
    explorer.click_command(explorer_cmd::BTN_RECURSIVE); // back to non-recursive

    // Sort toggle test.
    explorer.click_sort_column(SortColumn::Size);
    assert_eq!(
        explorer.snapshot().view.filter.sort_column,
        SortColumn::Size
    );
    explorer.click_sort_column(SortColumn::Name);

    // Navigate into virtual folder `gallery` and test Image Gallery Left/Right stepping!
    let gallery_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "gallery")
        .expect("gallery dir");
    explorer.activate_row(gallery_idx);
    assert_eq!(explorer.snapshot().view.row_count, 2);

    explorer.activate_row(0); // 01_red.png
    let v0 = explorer.viewer_snapshot().expect("image viewer opened");
    assert_eq!(v0.media.mode, ViewerMode::Image);
    assert_eq!(v0.sibling_count, 2);
    assert_eq!(v0.sibling_index, 0);
    assert_eq!(v0.media.image_dims, (32, 24));

    // Press Right arrow in FitToWindow Image mode -> steps to 02_blue.png (48x36)!
    explorer.viewer_send_keydown(VK_RIGHT);
    let v1 = explorer.viewer_snapshot().expect("image 2");
    assert_eq!(v1.sibling_index, 1);
    assert_eq!(v1.media.image_dims, (48, 36));

    // Press Left arrow -> steps back to 01_red.png (32x24).
    explorer.viewer_send_keydown(VK_LEFT);
    assert_eq!(
        explorer.viewer_snapshot().expect("back").media.image_dims,
        (32, 24)
    );
    explorer.viewer_click_command(viewer_cmd::BTN_NEXT);
    assert_eq!(explorer.viewer_snapshot().expect("next").sibling_index, 1);
    explorer.close_active_viewer();

    // Go up to outer archive root -> enter `nested` -> drill into `inner.zip` (depth 1).
    explorer.click_command(explorer_cmd::BTN_UP);
    let nested_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "nested")
        .expect("nested dir");
    explorer.activate_row(nested_idx);
    explorer.activate_row(0); // inner.zip
    let in_nested = explorer.snapshot();
    assert!(in_nested.view.in_archive);
    assert_eq!(in_nested.view.archive_nesting_depth, 1);
    assert_eq!(in_nested.view.row_count, 1);

    // Open `deep_secret.txt` from depth-1 nested archive.
    explorer.activate_row(0);
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("deep text")
            .as_str(),
        "NESTED_LEVEL_1_CONTENT"
    );
    explorer.close_active_viewer();

    // Jump via breadcrumb back to disk folder `vault_sub` (index 1) -> archive RAM wiped!
    explorer.click_breadcrumb(1);
    let back_disk = explorer.snapshot();
    assert!(!back_disk.view.in_archive);
    assert_eq!(back_disk.view.ram_budget_used_bytes, 0);

    explorer.panic_close();
}

#[test]
fn live_explorer_multi_password_prompt_autolock_plain_archive_and_rar_boundary() {
    let _guard = WIN32_EXPLORER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let master_pw = b"master-session-pass-1";
    let secondary_pw = "different-vault-pass-2";

    let zip_secret = build_zip_in_memory(&[("multi.txt", b"MULTI_PW_OK")], true).expect("zip");
    let enc_other = dir.path().join("01_other_vault.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(
        &zip_secret,
        &enc_other,
        secondary_pw.as_bytes(),
        false,
        None,
    )
    .expect("enc other");

    let plain_zip_path = dir.path().join("02_plain_archive.zip");
    let plain_bytes =
        build_zip_in_memory(&[("hello.txt", b"PLAIN_ARCHIVE_TEXT")], true).expect("plain");
    fs::write(&plain_zip_path, &plain_bytes).expect("write plain zip");

    let rar_path = dir.path().join("03_legacy.rar");
    fs::write(&rar_path, b"Rar!\x1A\x07\x01\x00dummy-rar-header").expect("write rar");

    let mut cfg = SecureExplorerConfig::new(
        dir.path().to_path_buf(),
        LockedBytes::from_slice(master_pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.auto_lock = ExplorerAutoLockPreset::Min2;
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");
    assert_eq!(explorer.snapshot().view.row_count, 3);

    // 1. Clicking .rar shows honest Russian unsupported notice.
    explorer.activate_row(2);
    let rar_snap = explorer.snapshot();
    assert!(!rar_snap.view.in_archive);
    assert_eq!(rar_snap.banner_tone, BannerTone::Error);
    assert!(
        rar_snap.banner_text.contains(".rar"),
        "expected honest .rar notice: {}",
        rar_snap.banner_text
    );

    // 2. Opening plain unencrypted .zip succeeds in RAM with persistent Russian banner!
    explorer.activate_row(1);
    let plain_snap = explorer.snapshot();
    assert!(plain_snap.view.in_archive);
    assert!(plain_snap.view.is_plain_archive);
    assert_eq!(plain_snap.banner_tone, BannerTone::Warning);
    assert!(
        plain_snap
            .banner_text
            .contains(plain_archive_banner(active_lang())),
        "missing persistent plain archive banner: {}",
        plain_snap.banner_text
    );
    explorer.click_command(explorer_cmd::BTN_UP);
    assert!(!explorer.snapshot().view.in_archive);

    // 3. Opening archive encrypted with a different password triggers custom Zeroizing prompt!
    explorer.activate_row(0);
    let prompt_snap = explorer.snapshot();
    assert!(prompt_snap.session.password_prompt_open);
    assert!(!prompt_snap.view.in_archive);

    // Even with password prompt open, ZERO Win32 EDIT/RichEdit controls exist!
    for cls in enumerate_child_class_names(explorer.hwnd()) {
        let low = cls.to_ascii_lowercase();
        assert!(!low.contains("edit") && !low.contains("richedit"));
    }

    // Submit secondary password with remember_in_session = true.
    explorer.submit_password_prompt(secondary_pw, true);
    let unlocked = explorer.snapshot();
    assert!(!unlocked.session.password_prompt_open);
    assert!(unlocked.view.in_archive);
    assert_eq!(unlocked.session.keyring.secondary_count, 1);

    // 4. Auto-lock inactivity timeout wipes master & secondary keys and closes archive RAM.
    explorer.force_autolock_timeout_now();
    let timed_out = explorer.snapshot();
    assert!(timed_out.session.keyring.locked);
    assert!(!timed_out.session.keyring.has_master);
    assert_eq!(timed_out.session.keyring.secondary_count, 0);
    assert!(!timed_out.view.in_archive);
    assert_eq!(timed_out.view.ram_budget_used_bytes, 0);

    explorer.panic_close();
}

#[test]
fn main_window_unified_entry_opens_plain_archive_and_rejects_rar_honestly() {
    let _guard = WIN32_EXPLORER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let plain_zip = dir.path().join("open_bundle.zip");
    fs::write(
        &plain_zip,
        build_zip_in_memory(&[("doc.txt", b"hello")], true).expect("zip"),
    )
    .expect("write zip");
    let rar_file = dir.path().join("unsupported.rar");
    fs::write(&rar_file, b"Rar!\x1A\x07\x00payload").expect("write rar");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");

    // Plain archive requires NO password in Main Window and opens SecureExplorerWindow directly.
    app.set_source_path(&plain_zip);
    app.click_control(control_id::BTN_VIEWER);
    app.pump_pending_messages();
    let snap = app.explorer_snapshot().expect("plain zip opens Explorer");
    assert!(snap.view.in_archive);
    assert!(snap.view.is_plain_archive);
    app.close_active_explorer();

    // .rar shows honest Russian unsupported notice in Main Window banner.
    app.set_source_path(&rar_file);
    app.click_control(control_id::BTN_VIEWER);
    app.pump_pending_messages();
    assert!(app.explorer_snapshot().is_none());
    let main_snap = app.snapshot().expect("main snap");
    assert_eq!(main_snap.banner_tone, BannerTone::Error);
    assert!(main_snap.banner_text.contains(".rar"));

    app.close();
}

#[test]
fn live_blk07c_new_ram_txt_ctrl_g_and_tfs2_zip_edit_with_zero_edit_zero_title_leak() {
    let _guard = WIN32_EXPLORER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"Blk07cExplorerSecret!2026";

    let mut cfg = SecureExplorerConfig::new(
        dir.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(|_, _| true));
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    // 1. Ctrl+N on disk folder via custom zero-trace DIB TextInputOverlay (0 Win32 EDIT).
    explorer.click_command(explorer_cmd::BTN_NEW_TXT);
    assert!(explorer.snapshot().overlay.text_input_open);
    for cls in enumerate_child_class_names(explorer.hwnd()) {
        let low = cls.to_ascii_lowercase();
        assert!(!low.contains("edit") && !low.contains("richedit"));
    }
    for ch in "diary".chars() {
        explorer.send_char(ch);
    }
    explorer.send_keydown(VK_RETURN);
    assert!(!explorer.snapshot().overlay.text_input_open);

    // Child viewer is open in edit mode with ZERO files written to disk yet!
    let vsnap = explorer.viewer_snapshot().expect("new txt viewer opened");
    assert!(vsnap.doc.edit_mode);
    assert!(!dir.path().join("diary.txt").exists());
    assert!(!dir.path().join("diary.txt.tfs2").exists());

    for ch in "Pin:".chars() {
        explorer.viewer_send_char(ch);
    }
    explorer.viewer_open_password_generator();
    explorer.viewer_password_gen_set_length(20);
    explorer.viewer_password_gen_insert();
    let expected_doc = explorer
        .viewer_document_text_zeroizing()
        .expect("viewer text");
    assert_eq!(expected_doc.len(), "Pin:".len() + 20);
    explorer.viewer_click_command(viewer_cmd::BTN_SAVE);
    explorer.close_active_viewer();

    // Verify atomic TFS2 created on disk & plaintext never existed.
    let diary_tfs2 = dir.path().join("diary.txt.tfs2");
    assert!(diary_tfs2.exists());
    assert!(!dir.path().join("diary.txt").exists());
    let dec_diary = decrypt_to_zeroizing_vec(&diary_tfs2, pw, 1024 * 1024, None).expect("dec");
    assert_eq!(dec_diary.as_bytes(), expected_doc.as_bytes());
    assert_eq!(explorer.snapshot().view.row_count, 1);

    // 2. Explorer Ctrl+G PasswordGenOverlay + Protected Clipboard + auto-clear.
    explorer.click_command(explorer_cmd::BTN_PASSGEN);
    let pg = explorer
        .snapshot()
        .overlay
        .password_gen
        .expect("explorer password gen open");
    assert!(pg.virtual_locked);
    assert!(!pg.can_insert);
    explorer.password_gen_set_length(32);
    assert_eq!(
        explorer
            .snapshot()
            .overlay
            .password_gen
            .expect("pg32")
            .length,
        32
    );
    explorer.password_gen_copy_protected();
    assert!(explorer.snapshot().overlay.password_gen.is_none());
    assert!(explorer.snapshot().vault.clipboard_active);
    explorer.force_clipboard_timeout_now();
    assert!(!explorer.snapshot().vault.clipboard_active);

    // 3. Edit existing .txt AND create new .txt INSIDE an open TFS2 .zip vault!
    let zip_bytes = build_zip_in_memory(
        &[
            ("notes/secret_alpha_77.txt", b"ALPHA_V1"),
            ("notes/secret_beta_88.txt", b"BETA_V1"),
        ],
        true,
    )
    .expect("build zip");
    let vault_zip = dir.path().join("work_vault.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &vault_zip, pw, false, None).expect("enc zip");
    explorer.panic_close();

    let mut cfg2 = SecureExplorerConfig::new(
        vault_zip.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg2.show_window = false;
    cfg2.confirm_prompt = Some(Box::new(|_, _| true));
    let exp2 = SecureExplorerWindow::create(cfg2).expect("open vault zip");
    assert!(exp2.snapshot().view.in_archive);

    // Enter virtual folder `notes`.
    exp2.activate_row(0);
    assert_eq!(exp2.snapshot().view.row_count, 2);

    // Open `secret_alpha_77.txt`, verify ZERO inner filename in Explorer title, edit & Ctrl+S!
    exp2.activate_row(0);
    assert!(!read_window_title(exp2.hwnd()).contains("secret_alpha_77"));
    let v_alpha = exp2.viewer_snapshot().expect("alpha viewer");
    assert!(!v_alpha.display_name.contains("secret_alpha_77"));
    exp2.viewer_click_command(viewer_cmd::BTN_EDIT);
    for ch in "_V2".chars() {
        exp2.viewer_send_char(ch);
    }
    exp2.viewer_click_command(viewer_cmd::BTN_SAVE);
    assert!(!exp2.viewer_snapshot().expect("saved").doc.dirty);

    // Step Right in gallery after TFS2 ZIP rewrite -> MUST still open `secret_beta_88.txt`!
    exp2.viewer_click_command(viewer_cmd::BTN_NEXT);
    assert_eq!(
        exp2.viewer_document_text_zeroizing()
            .expect("beta text")
            .as_str(),
        "BETA_V1"
    );
    exp2.close_active_viewer();

    // Create brand-new `gamma.txt` inside open `notes/` folder of TFS2 ZIP vault!
    exp2.create_new_ram_txt("gamma");
    for ch in "GAMMA_RAM".chars() {
        exp2.viewer_send_char(ch);
    }
    exp2.viewer_click_command(viewer_cmd::BTN_SAVE);
    exp2.close_active_viewer();
    assert_eq!(exp2.snapshot().view.row_count, 3);
    exp2.panic_close();

    // Independently decrypt `work_vault.zip.tfs2` and verify all 3 entries + 0 temp files!
    let dec_zip = decrypt_to_zeroizing_vec(&vault_zip, pw, 4 * 1024 * 1024, None).expect("dec zip");
    let arch = pccryptor_core::SecureZipArchive::parse(
        dec_zip.as_bytes(),
        pccryptor_core::ZipLimits::default(),
    )
    .expect("parse zip");
    let get_txt = |p: &str| {
        String::from_utf8(
            arch.read_entry_by_name(p)
                .expect("read entry")
                .as_bytes()
                .to_vec(),
        )
        .expect("utf8")
    };
    assert_eq!(get_txt("notes/secret_alpha_77.txt"), "_V2ALPHA_V1");
    assert_eq!(get_txt("notes/secret_beta_88.txt"), "BETA_V1");
    assert_eq!(get_txt("notes/gamma.txt"), "GAMMA_RAM");
}

#[test]
fn live_blk07c_vault_actions_add_pack_zip_extract_mkdir_rename_delete_and_audit() {
    let _guard = WIN32_EXPLORER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let vault_dir = tempdir().expect("vault dir");
    let external_dir = tempdir().expect("external dir");
    let extract_dir = tempdir().expect("extract dir");
    let pw = b"VaultActionsMaster!2026";

    let ext_a = external_dir.path().join("report_a.txt");
    let ext_b = external_dir.path().join("report_b.txt");
    let ext_c = external_dir.path().join("added_c.txt");
    fs::write(&ext_a, b"REPORT_A_BODY").expect("write a");
    fs::write(&ext_b, b"REPORT_B_BODY").expect("write b");
    fs::write(&ext_c, b"ADDED_C_BODY").expect("write c");

    let mut cfg = SecureExplorerConfig::new(
        vault_dir.path().to_path_buf(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(|_, _| true));
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    // 1. Add/Import external file into disk folder -> atomic TFS2.
    explorer.import_external_files(std::slice::from_ref(&ext_a));
    let enc_a = vault_dir.path().join("report_a.txt.tfs2");
    assert!(enc_a.exists());
    assert_eq!(
        decrypt_to_zeroizing_vec(&enc_a, pw, 1024 * 1024, None)
            .expect("dec a")
            .as_bytes(),
        b"REPORT_A_BODY"
    );

    // 2. Create encrypted .zip.tfs2 vault directly (0 temp .zip on disk).
    explorer.create_zip_vault_from_paths(&[ext_a.clone(), ext_b.clone()], "bundle");
    let bundle_path = vault_dir.path().join("bundle.zip.tfs2");
    assert!(bundle_path.exists());
    assert!(!vault_dir.path().join("bundle.zip").exists());

    // 3. Open `bundle.zip.tfs2` -> add `added_c.txt` -> extract `report_b.txt` -> delete `report_a.txt`!
    let bundle_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "bundle.zip.tfs2")
        .expect("bundle row");
    explorer.activate_row(bundle_idx);
    assert!(explorer.snapshot().view.in_archive);
    assert_eq!(explorer.snapshot().view.row_count, 2);

    explorer.import_external_files(&[ext_c]);
    assert_eq!(explorer.snapshot().view.row_count, 3);

    // Extract `report_b.txt` atomically to disk.
    let b_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "report_b.txt")
        .expect("report_b row");
    explorer.select_row(b_idx);
    let out_b = extract_dir.path().join("extracted_b.txt");
    explorer.extract_selected_to_path(&out_b);
    assert_eq!(fs::read(&out_b).expect("read extracted"), b"REPORT_B_BODY");

    // Delete `report_a.txt` inside TFS2 ZIP via custom DIB DeleteConfirmOverlay (0 Win32 EDIT).
    let a_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "report_a.txt")
        .expect("report_a row");
    explorer.select_row(a_idx);
    explorer.open_delete_confirm_for_selected();
    assert!(explorer.snapshot().overlay.delete_confirm_open);
    for cls in enumerate_child_class_names(explorer.hwnd()) {
        let low = cls.to_ascii_lowercase();
        assert!(!low.contains("edit") && !low.contains("richedit"));
    }
    explorer.confirm_active_delete();
    assert!(!explorer.snapshot().overlay.delete_confirm_open);
    assert_eq!(explorer.snapshot().view.row_count, 2);

    // Return to disk folder.
    explorer.click_command(explorer_cmd::BTN_UP);
    assert!(!explorer.snapshot().view.in_archive);

    // 4. Create folder -> Rename -> Delete empty folder + Delete disk file with zero-pass overwrite!
    explorer.create_folder("inbox");
    assert!(vault_dir.path().join("inbox").is_dir());
    let inbox_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "inbox")
        .expect("inbox row");
    explorer.select_row(inbox_idx);
    explorer.rename_selected("inbox_renamed");
    assert!(vault_dir.path().join("inbox_renamed").is_dir());
    assert!(!vault_dir.path().join("inbox").exists());

    let ren_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "inbox_renamed")
        .expect("renamed dir");
    explorer.select_row(ren_idx);
    explorer.open_delete_confirm_for_selected();
    explorer.confirm_active_delete();
    assert!(!vault_dir.path().join("inbox_renamed").exists());

    // Delete `report_a.txt.tfs2` with optional 1-pass zero overwrite enabled.
    let enc_a_idx = explorer
        .row_display_names_zeroizing()
        .iter()
        .position(|n| n.as_str() == "report_a.txt.tfs2")
        .expect("enc_a row");
    explorer.select_row(enc_a_idx);
    explorer.open_delete_confirm_for_selected();
    explorer.delete_confirm_set_zero_overwrite(true);
    explorer.confirm_active_delete();
    assert!(!enc_a.exists());

    // 5. Background constant-time Integrity Audit across valid TFS2 + corrupted TFS2 + legacy TFS1!
    let bad_tfs2 = vault_dir.path().join("corrupted.txt.tfs2");
    let mut bad_bytes = fs::read(&bundle_path).expect("read bundle");
    if let Some(last) = bad_bytes.last_mut() {
        *last ^= 0xAA;
    }
    fs::write(&bad_tfs2, &bad_bytes).expect("write bad");

    let legacy_tfs1 = vault_dir.path().join("old_legacy.txt.tfs1");
    encrypt_file_atomic(
        &ext_a,
        &legacy_tfs1,
        pw,
        FileFormat::Tfs1,
        true,
        None,
        |_, _| {},
    )
    .expect("enc legacy tfs1");

    explorer.start_background_audit();
    let deadline = Instant::now() + Duration::from_secs(15);
    while explorer.poll_background_audit() {
        assert!(Instant::now() < deadline, "background audit timed out");
        thread::sleep(Duration::from_millis(25));
    }

    let snap = explorer.snapshot();
    assert!(!snap.vault.audit_running);
    let audit = snap.vault.last_audit.expect("audit summary present");
    assert_eq!(audit.total_checked, 3);
    assert_eq!(audit.ok_count, 1);
    assert_eq!(audit.corrupted_count, 1);
    assert_eq!(audit.unauthenticated_count, 1);
    assert_eq!(snap.banner_tone, BannerTone::Error);
    assert!(
        snap.banner_text
            .contains(&explorer_ui::format_audit_summary(&audit, active_lang())),
        "unexpected audit summary banner: {}",
        snap.banner_text
    );

    explorer.panic_close();
}

#[test]
fn live_explorer_extract_rejects_same_input_and_output_without_touching_archive() {
    let dir = tempdir().expect("tempdir");
    let pw = b"LiveExtractGuard#2026";
    let zip_bytes =
        build_zip_in_memory(&[("notes/keep.txt", b"ARCHIVE_SELF_GUARD")], true).expect("zip");
    let vault_path = dir.path().join("self_guard.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &vault_path, pw, false, None).expect("enc");
    let orig_bytes = fs::read(&vault_path).expect("read orig");

    let mut cfg = SecureExplorerConfig::new(
        vault_path.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(|_, _| true));
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    // Navigate into `notes` -> select `keep.txt`, then attempt extraction onto `vault_path` itself!
    explorer.select_row(0);
    explorer.activate_selected();
    explorer.select_row(0);
    explorer.extract_selected_to_path(&vault_path);

    let snap = explorer.snapshot();
    assert_eq!(snap.banner_tone, BannerTone::Error);
    assert_eq!(
        fs::read(&vault_path).expect("vault untouched"),
        orig_bytes,
        "archive must remain untouched when extraction destination equals open archive"
    );

    explorer.panic_close();
}
