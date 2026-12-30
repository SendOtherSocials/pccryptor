use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pccryptor_core::{CryptoError, FileFormat, OperationMode, MAGIC_TFS1, MAGIC_TFS2};
use pccryptor_gui::dialogs::to_wide_null;
use pccryptor_gui::i18n_gui::{active_lang, errors_ui};
use pccryptor_gui::layout::{rect_h, rect_w, LayoutRects, MIN_WINDOW_H, MIN_WINDOW_W};
use pccryptor_gui::secure_field::MAX_PASSWORD_BYTES;
use pccryptor_gui::state::{BannerTone, ThemeMode};
use pccryptor_gui::theme::{scale_px, Palette, ThemeResources};
use pccryptor_gui::window::{
    control_id, AppWindow, PasswordVisibility, WindowConfig, WindowSnapshot,
};
use windows_sys::Win32::Foundation::{GlobalFree, HWND, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    DrawTextW, GetDC, GetObjectW, InvalidateRect, ReleaseDC, SelectObject, UpdateWindow,
    DT_CALCRECT, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_WORDBREAK, HBRUSH, HFONT, LOGBRUSH,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalUnlock, VirtualQueryEx, GMEM_MOVEABLE, GMEM_ZEROINIT,
    MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, SetFocus, VK_TAB};
use windows_sys::Win32::UI::Shell::DROPFILES;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetDlgItem, GetWindowDisplayAffinity, GetWindowRect, IsWindow, PostMessageW, SendMessageW,
    SetForegroundWindow, SetWindowPos, BN_DOUBLECLICKED, SIZE_MINIMIZED, SWP_NOMOVE, SWP_NOZORDER,
    WDA_EXCLUDEFROMCAPTURE, WM_CHAR, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DROPFILES,
    WM_GETTEXT, WM_GETTEXTLENGTH, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_PASTE, WM_SIZE,
};

fn wait_for_worker_finish(app: &AppWindow, timeout: Duration) -> WindowSnapshot {
    let deadline = Instant::now() + timeout;
    loop {
        app.pump_pending_messages();
        let snap = app.snapshot().expect("window snapshot");
        if !snap.worker_running {
            return snap;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for GUI worker to complete; last snap: {snap:?}"
        );
        thread::sleep(Duration::from_millis(15));
    }
}

fn count_tmp_files_recursive(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    let mut count = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&cur) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(".pccryptor.tmp") || n.ends_with(".tmp"))
                {
                    count += 1;
                }
            }
        }
    }
    count
}

fn golden_kat_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("evidence")
        .join("blk-00")
        .join("tfs1_golden_kat")
}

#[test]
fn gui_capture_protection_theme_resize_and_zero_password_scraping() {
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: true,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create live Win32 window");

    app.pump_pending_messages();
    let snap = app.snapshot().expect("snapshot");
    assert_eq!(snap.mode, OperationMode::Encrypt);
    assert_eq!(snap.format, FileFormat::Tfs2);
    assert_eq!(snap.theme, ThemeMode::Light);
    assert!(
        snap.password_locked,
        "VirtualLock must be active on password field"
    );
    assert!(
        snap.capture_protected,
        "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) must succeed on Windows 10/11"
    );

    let mut affinity = 0u32;
    // SAFETY: Querying display affinity on the live test window HWND.
    let ok = unsafe { GetWindowDisplayAffinity(app.hwnd(), std::ptr::from_mut(&mut affinity)) };
    assert_ne!(ok, 0);
    assert_eq!(affinity, WDA_EXCLUDEFROMCAPTURE);

    // Type password via real WM_CHAR and prove WM_GETTEXT / WM_GETTEXTLENGTH cannot scrape it.
    app.type_password("Секрет🔐123");
    app.pump_pending_messages();
    assert!(app.snapshot().expect("snap").password_byte_len > 0);

    let pw_hwnd = app.password_field_hwnd().expect("password hwnd");
    let mut scrape_buf = [0xAAAAu16; 64];
    // SAFETY: Adversarial WM_GETTEXT / WM_GETTEXTLENGTH probe against custom secure control.
    let (len_res, get_res) = unsafe {
        let l = SendMessageW(pw_hwnd, WM_GETTEXTLENGTH, 0, 0);
        let g = SendMessageW(
            pw_hwnd,
            WM_GETTEXT,
            scrape_buf.len(),
            scrape_buf.as_mut_ptr() as isize,
        );
        (l, g)
    };
    assert_eq!(len_res, 0);
    assert_eq!(get_res, 0);
    assert!(scrape_buf.iter().all(|&u| u == 0xAAAA));

    // Toggle theme Light -> Dark -> Light and resize across multiple sizes.
    app.click_control(control_id::BTN_THEME);
    app.pump_pending_messages();
    assert_eq!(app.snapshot().expect("dark snap").theme, ThemeMode::Dark);

    for (w, h) in [(980, 760), (660, 690), (780, 710)] {
        // SAFETY: Resizing the live window to verify WM_SIZE layout handling.
        unsafe {
            let _ = SetWindowPos(
                app.hwnd(),
                std::ptr::null_mut(),
                0,
                0,
                w,
                h,
                SWP_NOMOVE | SWP_NOZORDER,
            );
        }
        app.pump_pending_messages();
    }

    app.click_control(control_id::BTN_THEME);
    app.pump_pending_messages();
    assert_eq!(app.snapshot().expect("light snap").theme, ThemeMode::Light);

    app.close();
}

#[test]
fn gui_single_file_tfs2_encrypt_decrypt_wrong_password_and_immediate_zeroization() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("документ.bin");
    let enc = dir.path().join("документ.bin.enc");
    let dec = dir.path().join("документ_out.bin");
    let original: Vec<u8> = (0..65_543u32)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    fs::write(&src, &original).expect("write source");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create window");

    // 1. Encrypt single file with TFS2
    app.set_source_path(&src);
    app.set_destination_path(&enc);
    app.type_password("Пароль-Тест-2026!");
    app.type_confirm_password("Пароль-Тест-2026!");
    app.click_control(control_id::BTN_START);

    // Immediately after starting, UI password fields MUST already be zeroized!
    let immediate = app.snapshot().expect("immediate snap");
    assert_eq!(immediate.password_byte_len, 0);
    assert_eq!(immediate.confirm_byte_len, 0);

    let done_enc = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(
        done_enc.banner_tone,
        BannerTone::Success,
        "enc banner: {}",
        done_enc.banner_text
    );
    assert_eq!(done_enc.progress_permille, 1000);
    let enc_bytes = fs::read(&enc).expect("read encrypted");
    assert_eq!(enc_bytes.get(..4), Some(MAGIC_TFS2.as_slice()));
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);

    // 2. Switch to Decrypt mode and probe wrong password on TFS2
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&enc);
    app.set_destination_path(&dec);
    let hint_snap = app.snapshot().expect("hint snap");
    assert_eq!(hint_snap.source_hint_tone, BannerTone::Success);
    assert!(hint_snap.source_hint_text.contains("TFS2"));

    app.type_password("Неверный-Пароль");
    app.click_control(control_id::BTN_START);
    let bad_pw = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(bad_pw.banner_tone, BannerTone::Error);
    assert!(
        bad_pw.banner_text.contains(&errors_ui::format_error(
            &CryptoError::AuthenticationFailed,
            active_lang()
        )),
        "unexpected wrong-password banner: {}",
        bad_pw.banner_text
    );
    assert!(
        !dec.exists(),
        "wrong password must leave 0 output bytes on disk"
    );
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);

    // 3. Decrypt with correct password
    app.type_password("Пароль-Тест-2026!");
    app.click_control(control_id::BTN_START);
    let good_dec = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(
        good_dec.banner_tone,
        BannerTone::Success,
        "dec banner: {}",
        good_dec.banner_text
    );
    assert_eq!(fs::read(&dec).expect("read decrypted"), original);
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);

    app.close();
}

#[test]
fn gui_recursive_folder_encrypt_decrypt_and_overwrite_confirmation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("backup_src");
    let enc_dir = dir.path().join("backup_enc");
    let dec_dir = dir.path().join("backup_dec");
    fs::create_dir_all(src_dir.join("подпапка")).expect("mkdir nested");
    fs::create_dir_all(src_dir.join("пустая_папка")).expect("mkdir empty");
    fs::write(src_dir.join("root.txt"), b"hello-root-123").expect("write root");
    fs::write(
        src_dir.join("подпапка").join("отчёт.txt"),
        "Привет мир!".as_bytes(),
    )
    .expect("write nested");

    // Pre-create an existing file inside enc_dir to exercise overwrite confirmation hook.
    fs::create_dir_all(&enc_dir).expect("mkdir enc");
    fs::write(enc_dir.join("root.txt"), b"OLD_SENTINEL").expect("write sentinel");

    let prompt_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&prompt_calls);
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(move |check| {
            let n = calls_ref.fetch_add(1, Ordering::SeqCst);
            assert!(check.conflicting_files >= 1);
            // First prompt -> deny overwrite; second prompt -> approve overwrite.
            n >= 1
        })),
        shred_confirm_prompt: None,
    })
    .expect("create window");

    app.set_source_path(&src_dir);
    app.set_destination_path(&enc_dir);

    // Attempt 1: denied overwrite -> sentinel untouched, password cleared.
    app.type_password("FolderPass#99");
    app.type_confirm_password("FolderPass#99");
    app.click_control(control_id::BTN_START);
    app.pump_pending_messages();
    let denied = app.snapshot().expect("denied snap");
    assert!(!denied.worker_running);
    assert_eq!(denied.password_byte_len, 0);
    assert_eq!(
        fs::read(enc_dir.join("root.txt")).expect("sentinel"),
        b"OLD_SENTINEL"
    );

    // Attempt 2: approved overwrite -> full folder encrypted.
    app.type_password("FolderPass#99");
    app.type_confirm_password("FolderPass#99");
    app.click_control(control_id::BTN_START);
    let enc_done = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(
        enc_done.banner_tone,
        BannerTone::Success,
        "folder enc: {}",
        enc_done.banner_text
    );
    assert_eq!(prompt_calls.load(Ordering::SeqCst), 2);
    assert!(enc_dir.join("пустая_папка").is_dir());

    // Decrypt entire folder back and verify byte-for-byte parity.
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&enc_dir);
    app.set_destination_path(&dec_dir);
    app.type_password("FolderPass#99");
    app.click_control(control_id::BTN_START);
    let dec_done = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(
        dec_done.banner_tone,
        BannerTone::Success,
        "folder dec: {}",
        dec_done.banner_text
    );
    assert_eq!(
        fs::read(dec_dir.join("root.txt")).expect("dec root"),
        b"hello-root-123"
    );
    assert_eq!(
        fs::read(dec_dir.join("подпапка").join("отчёт.txt")).expect("dec nested"),
        "Привет мир!".as_bytes()
    );
    assert!(dec_dir.join("пустая_папка").is_dir());
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);

    app.close();
}

#[test]
fn gui_legacy_tfs1_golden_kat_auto_detect_warning_and_byte_parity() {
    let kat_dir = golden_kat_dir();
    let kat_enc = kat_dir.join("kat_06_multi_4096b_emoji.tfs1.enc");
    let kat_plain = kat_dir.join("kat_06_multi_4096b_emoji.plain.bin");
    assert!(
        kat_enc.exists(),
        "sealed KAT missing: {}",
        kat_enc.display()
    );
    assert!(
        kat_plain.exists(),
        "sealed KAT plain missing: {}",
        kat_plain.display()
    );

    let out_dir = tempfile::tempdir().expect("tempdir");
    let out_file = out_dir.path().join("kat_06_out.plain");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create window");

    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&kat_enc);
    app.set_destination_path(&out_file);

    let hint = app.snapshot().expect("tfs1 hint");
    assert_eq!(hint.source_hint_tone, BannerTone::Warning);
    assert!(hint.source_hint_text.contains("TFS1"));

    // CRT-03: Declining legacy TFS1 opt-in prompt MUST block decryption cleanly without touching output.
    app.set_legacy_tfs1_confirm_prompt(Some(Box::new(|_| false)));
    // Password from GOLDEN_KAT_MANIFEST.json for kat_06_multi_4096b_emoji: "🔐Ключ-Cloud-2026✓"
    app.type_password("🔐Ключ-Cloud-2026✓");
    app.click_control(control_id::BTN_START);
    let declined = app.snapshot().expect("declined tfs1 snap");
    assert!(!declined.worker_running);
    assert_eq!(declined.banner_tone, BannerTone::Neutral);
    assert!(declined.banner_text.contains("TFS1"));
    assert!(!out_file.exists());

    // Approving legacy TFS1 opt-in prompt decrypts with honest no-MAC warning and exact byte parity.
    app.set_legacy_tfs1_confirm_prompt(Some(Box::new(|_| true)));
    app.type_password("🔐Ключ-Cloud-2026✓");
    app.click_control(control_id::BTN_START);

    let done = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(
        done.banner_tone,
        BannerTone::Warning,
        "legacy TFS1 decrypt must display honest no-MAC warning: {}",
        done.banner_text
    );
    assert!(done.banner_text.contains("TFS1"));
    assert_eq!(
        fs::read(&out_file).expect("read out"),
        fs::read(&kat_plain).expect("read expected plain")
    );
    assert_eq!(count_tmp_files_recursive(out_dir.path()), 0);

    app.close();
}

#[test]
fn gui_mid_operation_cancel_leaves_zero_tmp_and_keeps_ui_responsive() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("many_files");
    let dst_dir = dir.path().join("many_enc");
    fs::create_dir_all(&src_dir).expect("mkdir");
    let payload = vec![0x5Au8; 256 * 1024];
    for idx in 0..24u32 {
        fs::write(src_dir.join(format!("file_{idx:02}.bin")), &payload).expect("write");
    }

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create window");

    app.set_source_path(&src_dir);
    app.set_destination_path(&dst_dir);
    app.type_password("CancelTest-2026!");
    app.type_confirm_password("CancelTest-2026!");
    app.click_control(control_id::BTN_START);

    // Immediately click Cancel while PBKDF2/encryption is in progress.
    app.pump_pending_messages();
    app.click_control(control_id::BTN_CANCEL);

    let done = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(
        done.banner_tone,
        BannerTone::Warning,
        "expected cancelled warning banner, got: {:?}",
        done
    );
    assert_eq!(
        done.banner_text,
        errors_ui::format_error(&CryptoError::Cancelled, active_lang())
    );
    assert_eq!(
        count_tmp_files_recursive(dir.path()),
        0,
        "cancelled GUI run must leave 0 .tmp files"
    );

    app.close();
}

#[test]
fn gui_tfs1_opt_in_encrypt_toggle_pw_auto_hide_and_dblclk_select_all() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("legacy_sample.bin");
    let enc = dir.path().join("legacy_sample.tfs1.enc");
    let dec = dir.path().join("legacy_sample_out.bin");
    let payload: Vec<u8> = (0..4099u32).map(|i| (i % 239) as u8).collect();
    fs::write(&src, &payload).expect("write src");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create window");

    // 1. Switch to legacy TFS1 format and verify honest warning banner.
    app.click_control(control_id::BTN_FMT_TFS1);
    app.pump_pending_messages();
    let fmt_snap = app.snapshot().expect("fmt snap");
    assert_eq!(fmt_snap.format, FileFormat::Tfs1);
    assert_eq!(fmt_snap.banner_tone, BannerTone::Warning);
    assert!(fmt_snap.banner_text.contains("TFS1"));

    // 2. Toggle password visibility on, verify revealed, and test WM_LBUTTONDBLCLK select-all replace.
    app.click_control(control_id::BTN_TOGGLE_PW);
    app.pump_pending_messages();
    assert_eq!(
        app.snapshot().expect("rev snap").password_visibility,
        PasswordVisibility::Revealed
    );

    app.set_source_path(&src);
    app.set_destination_path(&enc);
    app.type_password("OldMistypedPassword");
    let pw_hwnd = app.password_field_hwnd().expect("pw hwnd");
    // SAFETY: Dispatches real double-click to select all characters in SecurePasswordField.
    unsafe {
        let _ = SendMessageW(pw_hwnd, WM_LBUTTONDBLCLK, 0, 0);
    }
    app.type_password("Tfs1OptIn#2026");
    assert_eq!(
        app.snapshot().expect("replaced snap").password_byte_len,
        "Tfs1OptIn#2026".len()
    );
    app.type_confirm_password("Tfs1OptIn#2026");

    // 3. Start encryption: password & reveal state must both reset immediately.
    app.click_control(control_id::BTN_START);
    let started = app.snapshot().expect("started snap");
    assert_eq!(started.password_byte_len, 0);
    assert_eq!(started.confirm_byte_len, 0);
    assert_eq!(started.password_visibility, PasswordVisibility::Masked);

    let done_enc = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(done_enc.banner_tone, BannerTone::Success);
    let enc_bytes = fs::read(&enc).expect("read tfs1 enc");
    assert_eq!(enc_bytes.get(..4), Some(MAGIC_TFS1.as_slice()));

    // 4. Decrypt TFS1 back (with CRT-03 explicit opt-in) and verify byte-for-byte parity + honest no-MAC warning.
    app.set_legacy_tfs1_confirm_prompt(Some(Box::new(|_| true)));
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&enc);
    app.set_destination_path(&dec);
    app.type_password("Tfs1OptIn#2026");
    app.click_control(control_id::BTN_START);
    let done_dec = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(done_dec.banner_tone, BannerTone::Warning);
    assert!(done_dec.banner_text.contains("TFS1"));
    assert_eq!(fs::read(&dec).expect("read dec"), payload);
    assert_eq!(count_tmp_files_recursive(dir.path()), 0);

    app.close();
}

#[test]
fn gui_wm_dropfiles_real_hdrop_selects_source_and_encrypts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("dropped_файл.txt");
    let expected_enc = dir.path().join("dropped_файл.txt.enc");
    fs::write(&src, b"drag-and-drop-payload").expect("write dropped file");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create window");

    let mut wide_path: Vec<u16> = to_wide_null(&src.to_string_lossy());
    // Double NUL terminator required by DROPFILES.
    wide_path.push(0);
    let header_size = core::mem::size_of::<DROPFILES>();
    let total_bytes = header_size + wide_path.len() * core::mem::size_of::<u16>();

    // SAFETY: Builds a genuine Win32 HDROP global memory object (freed by DragFinish inside WM_DROPFILES).
    unsafe {
        let hglobal = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, total_bytes);
        assert!(!hglobal.is_null(), "GlobalAlloc for HDROP failed");
        let base = GlobalLock(hglobal).cast::<u8>();
        assert!(!base.is_null(), "GlobalLock for HDROP failed");
        let df = DROPFILES {
            pFiles: u32::try_from(header_size).expect("header_size fits u32"),
            pt: POINT { x: 0, y: 0 },
            fNC: 0,
            fWide: 1,
        };
        ptr::write_unaligned(base.cast::<DROPFILES>(), df);
        ptr::copy_nonoverlapping(
            wide_path.as_ptr().cast::<u8>(),
            base.add(header_size),
            wide_path.len() * core::mem::size_of::<u16>(),
        );
        let _ = GlobalUnlock(hglobal);
        let _ = SendMessageW(app.hwnd(), WM_DROPFILES, hglobal as usize, 0);
    }

    app.pump_pending_messages();
    let after_drop = app.snapshot().expect("after drop");
    assert_eq!(
        after_drop.source_hint_text,
        errors_ui::hint_file_size(b"drag-and-drop-payload".len() as u64, active_lang()),
        "unexpected drop hint: {}",
        after_drop.source_hint_text
    );

    app.type_password("DropPass#2026");
    app.type_confirm_password("DropPass#2026");
    app.click_control(control_id::BTN_START);
    let done = wait_for_worker_finish(&app, Duration::from_secs(30));
    assert_eq!(done.banner_tone, BannerTone::Success);
    assert!(expected_enc.exists(), "auto-suggested .enc output missing");
    assert_eq!(
        fs::read(&expected_enc).expect("read enc").get(..4),
        Some(MAGIC_TFS2.as_slice())
    );

    app.close();
}

#[test]
fn gui_negative_preflight_blocks_illegal_paths_without_invoking_overwrite_prompt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("Doc.bin");
    fs::write(&file, b"important-content").expect("write file");

    let src_dir = dir.path().join("src_tree");
    fs::create_dir_all(src_dir.join("sub")).expect("mkdir src_tree");
    fs::write(src_dir.join("sub").join("a.txt"), b"data").expect("write a.txt");

    let victim = dir.path().join("victim_outside");
    fs::create_dir_all(&victim).expect("mkdir victim");
    let dst_junc = dir.path().join("dst_with_junction");
    fs::create_dir_all(&dst_junc).expect("mkdir dst_junc");
    let junc_link = dst_junc.join("sub");
    let mk_status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc_link.to_string_lossy(),
            &victim.to_string_lossy(),
        ])
        .status()
        .expect("spawn mklink /J");
    assert!(mk_status.success(), "mklink /J must succeed");

    let prompt_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&prompt_calls);
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(move |_| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            true
        })),
        shred_confirm_prompt: None,
    })
    .expect("create window");

    // 1. Empty password
    app.set_source_path(&file);
    app.set_destination_path(&dir.path().join("ok.enc"));
    app.click_control(control_id::BTN_START);
    let s1 = app.snapshot().expect("s1");
    assert_eq!(s1.banner_tone, BannerTone::Error);
    assert_eq!(
        s1.banner_text,
        errors_ui::validate_inputs_for_lang(
            OperationMode::Encrypt,
            &file,
            &dir.path().join("ok.enc"),
            0,
            false,
            active_lang()
        )
        .expect_err("empty password must fail validation")
    );

    // 2. Password mismatch
    app.type_password("Alpha123!");
    app.type_confirm_password("Beta456!");
    app.click_control(control_id::BTN_START);
    let s2 = app.snapshot().expect("s2");
    assert_eq!(s2.banner_tone, BannerTone::Error);
    assert_eq!(
        s2.banner_text,
        errors_ui::validate_inputs_for_lang(
            OperationMode::Encrypt,
            &file,
            &dir.path().join("ok.enc"),
            8,
            false,
            active_lang()
        )
        .expect_err("mismatched password must fail validation")
    );

    // 3. in == out (Windows case-alias)
    let pw_hwnd = app.password_field_hwnd().expect("pw");
    let cf_hwnd = app.confirm_field_hwnd().expect("cf");
    app.set_source_path(&file);
    app.set_destination_path(&dir.path().join("DOC.BIN"));
    // SAFETY: Select-all immediately before typing into each field so WM_KILLFOCUS does not clear selection.
    unsafe {
        let _ = SendMessageW(pw_hwnd, WM_LBUTTONDBLCLK, 0, 0);
    }
    app.type_password("ValidPass#1");
    // SAFETY: Select-all confirm field via double-click before typing replacement password.
    unsafe {
        let _ = SendMessageW(cf_hwnd, WM_LBUTTONDBLCLK, 0, 0);
    }
    app.type_confirm_password("ValidPass#1");
    app.click_control(control_id::BTN_START);
    let s3 = app.snapshot().expect("s3");
    assert_eq!(s3.banner_tone, BannerTone::Error);
    assert_eq!(
        s3.banner_text,
        errors_ui::format_error(&CryptoError::SameInputAndOutput, active_lang())
    );
    assert_eq!(s3.password_byte_len, 0);

    // 4. out inside in
    app.set_source_path(&src_dir);
    app.set_destination_path(&src_dir.join("sub").join("inside_out"));
    app.type_password("ValidPass#1");
    app.type_confirm_password("ValidPass#1");
    app.click_control(control_id::BTN_START);
    let s4 = app.snapshot().expect("s4");
    assert_eq!(s4.banner_tone, BannerTone::Error);
    assert_eq!(
        s4.banner_text,
        errors_ui::format_error(&CryptoError::OutputInsideInput, active_lang())
    );
    assert_eq!(s4.password_byte_len, 0);

    // 5. Destination NTFS junction pointing outside
    app.set_source_path(&src_dir);
    app.set_destination_path(&dst_junc);
    app.type_password("ValidPass#1");
    app.type_confirm_password("ValidPass#1");
    app.click_control(control_id::BTN_START);
    let s5 = app.snapshot().expect("s5");
    assert_eq!(s5.banner_tone, BannerTone::Error);
    assert!(
        s5.banner_text.contains("NTFS") || s5.banner_text.contains("ссылка"),
        "unexpected junction error: {}",
        s5.banner_text
    );
    assert_eq!(s5.password_byte_len, 0);
    assert_eq!(
        fs::read_dir(&victim).expect("read victim").count(),
        0,
        "victim_outside must remain untouched"
    );

    assert_eq!(
        prompt_calls.load(Ordering::SeqCst),
        0,
        "overwrite_prompt MUST NEVER fire on illegal/invalid inputs"
    );
    assert_eq!(fs::read(&file).expect("orig intact"), b"important-content");

    app.close();
}

#[test]
fn gui_minimize_wipes_passwords_bn_doubleclicked_is_ignored_and_tab_cycles_cleanly() {
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: true,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create window");
    app.pump_pending_messages();

    // 1. SIZE_MINIMIZED wipes passwords, resets reveal, and preserves positive child layout.
    app.click_control(control_id::BTN_TOGGLE_PW);
    app.type_password("MinimizeSecret!");
    app.type_confirm_password("MinimizeSecret!");
    assert_eq!(
        app.snapshot().expect("pre-min").password_visibility,
        PasswordVisibility::Revealed
    );

    // SAFETY: Simulate Win32 minimize notification.
    unsafe {
        let _ = SendMessageW(app.hwnd(), WM_SIZE, SIZE_MINIMIZED as usize, 0);
    }
    app.pump_pending_messages();
    let post_min = app.snapshot().expect("post-min");
    assert_eq!(post_min.password_byte_len, 0);
    assert_eq!(post_min.confirm_byte_len, 0);
    assert_eq!(post_min.password_visibility, PasswordVisibility::Masked);

    let pw_hwnd = app.password_field_hwnd().expect("pw hwnd");
    let mut pw_rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: Query child control bounds to verify 0x0 relayout was skipped.
    unsafe {
        let _ = GetWindowRect(pw_hwnd, ptr::from_mut(&mut pw_rect));
    }
    assert!(rect_w(pw_rect) > 50 && rect_h(pw_rect) > 15);

    // 2. BN_DOUBLECLICKED must NOT double-fire Theme or Toggle buttons.
    let dbl_theme = ((BN_DOUBLECLICKED as usize) << 16) | usize::from(control_id::BTN_THEME);
    let dbl_toggle = ((BN_DOUBLECLICKED as usize) << 16) | usize::from(control_id::BTN_TOGGLE_PW);
    // SAFETY: Dispatches BN_DOUBLECLICKED command notifications directly to the live window.
    unsafe {
        let _ = SendMessageW(app.hwnd(), WM_COMMAND, dbl_theme, 0);
        let _ = SendMessageW(app.hwnd(), WM_COMMAND, dbl_toggle, 0);
    }
    let after_dbl = app.snapshot().expect("after dbl");
    assert_eq!(after_dbl.theme, ThemeMode::Light);
    assert_eq!(after_dbl.password_visibility, PasswordVisibility::Masked);

    // 3. Enabled-only Tab navigation cycles past btn_start -> btn_viewer -> btn_clear -> btn_theme
    //    (no trap, skips disabled btn_cancel; deterministic off-screen activation, `EXT-37`).
    // SAFETY: Moves window off-screen, activates it, and dispatches VK_TAB via the app message pump.
    unsafe {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetActiveWindow;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SetWindowPos, ShowWindow, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SW_SHOWNOACTIVATE,
        };
        let _ = SetWindowPos(
            app.hwnd(),
            ptr::null_mut(),
            -32_000,
            -32_000,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
        let _ = ShowWindow(app.hwnd(), SW_SHOWNOACTIVATE);
        let _ = SetActiveWindow(app.hwnd());
        let _ = SetForegroundWindow(app.hwnd());
        let btn_start = GetDlgItem(app.hwnd(), i32::from(control_id::BTN_START));
        let btn_viewer = GetDlgItem(app.hwnd(), i32::from(control_id::BTN_VIEWER));
        let btn_clear = GetDlgItem(app.hwnd(), i32::from(control_id::BTN_CLEAR_ALL));
        let btn_companion = GetDlgItem(app.hwnd(), i32::from(control_id::BTN_COMPANION));
        let btn_lang = GetDlgItem(app.hwnd(), i32::from(control_id::BTN_LANG));
        let btn_theme = GetDlgItem(app.hwnd(), i32::from(control_id::BTN_THEME));
        let btn_cancel = GetDlgItem(app.hwnd(), i32::from(control_id::BTN_CANCEL));
        assert!(
            !btn_start.is_null()
                && !btn_viewer.is_null()
                && !btn_clear.is_null()
                && !btn_companion.is_null()
                && !btn_lang.is_null()
                && !btn_theme.is_null()
                && !btn_cancel.is_null()
        );

        let _ = SetFocus(btn_start);
        assert_eq!(
            GetFocus(),
            btn_start,
            "EXT-37: btn_start must receive keyboard focus so Tab assertions are never vacuously skipped"
        );
        let _ = PostMessageW(btn_start, WM_KEYDOWN, usize::from(VK_TAB), 0);
        app.pump_pending_messages();
        let after_tab1 = GetFocus();
        assert_eq!(
            after_tab1, btn_viewer,
            "Tab from btn_start must advance to btn_viewer"
        );
        assert_ne!(after_tab1, btn_cancel);

        let _ = PostMessageW(btn_viewer, WM_KEYDOWN, usize::from(VK_TAB), 0);
        app.pump_pending_messages();
        let after_tab2 = GetFocus();
        assert_eq!(
            after_tab2, btn_clear,
            "Tab from btn_viewer must advance to btn_clear"
        );
        assert_ne!(after_tab2, btn_cancel);

        let _ = PostMessageW(btn_clear, WM_KEYDOWN, usize::from(VK_TAB), 0);
        app.pump_pending_messages();
        let after_tab3 = GetFocus();
        assert_eq!(
            after_tab3, btn_companion,
            "Tab from btn_clear must wrap to header btn_companion and never trap or land on disabled btn_cancel"
        );
        assert_ne!(after_tab3, btn_cancel);

        let _ = PostMessageW(btn_companion, WM_KEYDOWN, usize::from(VK_TAB), 0);
        app.pump_pending_messages();
        assert_eq!(
            GetFocus(),
            btn_lang,
            "Tab from btn_companion must advance to btn_lang"
        );

        let _ = PostMessageW(btn_lang, WM_KEYDOWN, usize::from(VK_TAB), 0);
        app.pump_pending_messages();
        assert_eq!(
            GetFocus(),
            btn_theme,
            "Tab from btn_lang must advance to btn_theme"
        );
    }

    app.close();
}

#[test]
fn gui_modal_reentrancy_and_close_inside_overwrite_hook_never_uaf_or_panic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("reenter.bin");
    let dst = dir.path().join("reenter.bin.enc");
    fs::write(&src, b"payload").expect("write src");
    fs::write(&dst, b"SENTINEL_STAY").expect("write sentinel");

    // Case A: Re-enter WM_PAINT, WM_SIZE, BTN_THEME, AND mutating BTN_START / BTN_FMT_TFS1
    // synchronously inside overwrite_prompt hook.
    let hook_hwnd_a = Arc::new(AtomicUsize::new(0));
    let hook_ref_a = Arc::clone(&hook_hwnd_a);
    let prompt_count_a = Arc::new(AtomicUsize::new(0));
    let prompt_count_ref_a = Arc::clone(&prompt_count_a);
    let app_a = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: true,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(move |_| {
            prompt_count_ref_a.fetch_add(1, Ordering::SeqCst);
            let hwnd = hook_ref_a.load(Ordering::SeqCst) as HWND;
            // SAFETY: Deliberately re-enters main_wnd_proc while overwrite_prompt is active.
            unsafe {
                let _ = InvalidateRect(hwnd, ptr::null(), 1);
                let _ = UpdateWindow(hwnd);
                let _ = SetWindowPos(
                    hwnd,
                    ptr::null_mut(),
                    0,
                    0,
                    820,
                    780,
                    SWP_NOMOVE | SWP_NOZORDER,
                );
                let _ = SendMessageW(hwnd, WM_COMMAND, usize::from(control_id::BTN_THEME), 0);
                // Re-entrant mutating commands MUST be ignored while modal_active is true.
                let _ = SendMessageW(hwnd, WM_COMMAND, usize::from(control_id::BTN_FMT_TFS1), 0);
                let _ = SendMessageW(hwnd, WM_COMMAND, usize::from(control_id::BTN_START), 0);
            }
            false
        })),
        shred_confirm_prompt: None,
    })
    .expect("create app_a");
    hook_hwnd_a.store(app_a.hwnd() as usize, Ordering::SeqCst);

    app_a.set_source_path(&src);
    app_a.set_destination_path(&dst);
    app_a.type_password("ReenterPass#1");
    app_a.type_confirm_password("ReenterPass#1");
    app_a.click_control(control_id::BTN_START);
    let snap_a = app_a.snapshot().expect("snap_a alive");
    assert_eq!(
        prompt_count_a.load(Ordering::SeqCst),
        1,
        "re-entrant BTN_START during modal prompt must be ignored (no nested prompt)"
    );
    assert_eq!(
        snap_a.format,
        FileFormat::Tfs2,
        "re-entrant BTN_FMT_TFS1 during modal prompt must be ignored"
    );
    assert_eq!(snap_a.theme, ThemeMode::Dark);
    assert!(!snap_a.worker_running);
    assert_eq!(fs::read(&dst).expect("sentinel a"), b"SENTINEL_STAY");
    app_a.close();

    // Case B: Send WM_CLOSE inside overwrite_prompt hook -> must keep owner HWND alive while
    // modal is active, wipe passwords immediately, abort overwrite on `true`, and cleanly destroy
    // via deferred WM_CLOSE on `ModalGuard::drop` with 0 UAF/panic (`KB-09-R6-03`).
    let hook_hwnd_b = Arc::new(AtomicUsize::new(0));
    let hook_ref_b = Arc::clone(&hook_hwnd_b);
    let alive_in_modal_b = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let alive_ref_b = Arc::clone(&alive_in_modal_b);
    let app_b = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(move |_| {
            let hwnd = hook_ref_b.load(Ordering::SeqCst) as HWND;
            // SAFETY: Sends `WM_CLOSE` during active modal prompt to verify modal-safe wipe and
            // deferred `DestroyWindow` (`KB-09-R6-03`).
            unsafe {
                let _ = SendMessageW(hwnd, WM_CLOSE, 0, 0);
                alive_ref_b.store(IsWindow(hwnd) != 0, Ordering::SeqCst);
            }
            true
        })),
        shred_confirm_prompt: None,
    })
    .expect("create app_b");
    let raw_b = app_b.hwnd();
    hook_hwnd_b.store(raw_b as usize, Ordering::SeqCst);

    app_b.set_source_path(&src);
    app_b.set_destination_path(&dst);
    app_b.type_password("CloseModal#1");
    app_b.type_confirm_password("CloseModal#1");
    app_b.click_control(control_id::BTN_START);

    assert!(
        alive_in_modal_b.load(Ordering::SeqCst),
        "KB-09-R6-03: WM_CLOSE during modal must NOT destroy owner HWND mid-modal"
    );
    let snap_b = app_b
        .snapshot()
        .expect("owner alive until deferred WM_CLOSE pumps");
    assert_eq!(snap_b.password_byte_len, 0);
    assert!(!snap_b.worker_running);
    assert_eq!(fs::read(&dst).expect("sentinel b intact"), b"SENTINEL_STAY");

    app_b.pump_pending_messages();
    // SAFETY: Verify deferred `WM_CLOSE` genuinely destroyed HWND and snapshot returns None.
    assert_eq!(unsafe { IsWindow(raw_b) }, 0);
    assert!(app_b.snapshot().is_none());
    assert_eq!(fs::read(&dst).expect("sentinel b intact"), b"SENTINEL_STAY");
    drop(app_b);
}

#[test]
fn gui_live_gdi_drawtext_fit_across_dpis_and_dark_wm_ctlcolorstatic() {
    fn measure_single(font: HFONT, text: &str) -> (i32, i32) {
        let wide = to_wide_null(text);
        let len = i32::try_from(wide.len().saturating_sub(1)).expect("len");
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        // SAFETY: Measures real Segoe UI GDI text dimensions via screen DC.
        unsafe {
            let hdc = GetDC(ptr::null_mut());
            assert!(!hdc.is_null());
            let old = SelectObject(hdc, font.cast());
            let _ = DrawTextW(
                hdc,
                wide.as_ptr(),
                len,
                ptr::from_mut(&mut rc),
                DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
            );
            let _ = SelectObject(hdc, old);
            let _ = ReleaseDC(ptr::null_mut(), hdc);
        }
        (rect_w(rc), rect_h(rc))
    }

    fn measure_wrapped_height(font: HFONT, text: &str, max_width: i32) -> i32 {
        let wide = to_wide_null(text);
        let len = i32::try_from(wide.len().saturating_sub(1)).expect("len");
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: max_width.max(1),
            bottom: 0,
        };
        // SAFETY: Measures wrapped GDI text height via screen DC.
        unsafe {
            let hdc = GetDC(ptr::null_mut());
            assert!(!hdc.is_null());
            let old = SelectObject(hdc, font.cast());
            let _ = DrawTextW(
                hdc,
                wide.as_ptr(),
                len,
                ptr::from_mut(&mut rc),
                DT_CALCRECT | DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
            );
            let _ = SelectObject(hdc, old);
            let _ = ReleaseDC(ptr::null_mut(), hdc);
        }
        rect_h(rc)
    }

    let worst_tfs1_hint = "Внимание: устаревший формат TFS1 (999.9 ГБ) — расшифровка поддерживается, но TFS1 не проверяет правильность пароля (нет MAC-тега).";
    let worst_banner = "Расшифровано: файлов — 1234 (999.9 ГБ) за 12.34 с • 999.9 МБ/с. Внимание: среди файлов был формат TFS1 (без MAC-тега проверки пароля) — проверьте открываемость расшифрованных данных.";

    for dpi in [96u32, 120u32, 144u32, 192u32] {
        let theme = ThemeResources::new(ThemeMode::Dark, dpi);
        let w = scale_px(MIN_WINDOW_W, dpi);
        let h = scale_px(MIN_WINDOW_H, dpi);
        let l = LayoutRects::compute(w, h, dpi, OperationMode::Encrypt);

        let (tw, th) = measure_single(theme.font_title, "PcCryptor");
        assert!(
            tw <= rect_w(l.title) && th <= rect_h(l.title),
            "title clipped at {dpi} DPI: {tw}x{th} vs {}x{}",
            rect_w(l.title),
            rect_h(l.title)
        );

        let (sw, sh) = measure_single(theme.font_small, "Локальное шифрование • 100% офлайн");
        assert!(
            sw <= rect_w(l.subtitle) && sh <= rect_h(l.subtitle),
            "subtitle clipped at {dpi} DPI: {sw}x{sh} vs {}x{}",
            rect_w(l.subtitle),
            rect_h(l.subtitle)
        );

        let (bw, bh) = measure_single(theme.font_small, "Защита экрана: недоступна");
        assert!(
            bw <= rect_w(l.badge_capture) && bh <= rect_h(l.badge_capture),
            "badge clipped at {dpi} DPI: {bw}x{bh} vs {}x{}",
            rect_w(l.badge_capture),
            rect_h(l.badge_capture)
        );

        let hint_inner_w = rect_w(l.source_hint) - 2 * scale_px(8, dpi);
        let hint_inner_h = rect_h(l.source_hint) - 2 * scale_px(5, dpi);
        let hint_measured_h =
            measure_wrapped_height(theme.font_small, worst_tfs1_hint, hint_inner_w);
        assert!(
            hint_measured_h <= hint_inner_h,
            "TFS1 source_hint clipped at {dpi} DPI: {hint_measured_h} > {hint_inner_h}"
        );

        let banner_inner_w = rect_w(l.status_banner) - 2 * scale_px(10, dpi);
        let banner_inner_h = rect_h(l.status_banner) - 2 * scale_px(6, dpi);
        let banner_measured_h =
            measure_wrapped_height(theme.font_small, worst_banner, banner_inner_w);
        assert!(
            banner_measured_h <= banner_inner_h,
            "status_banner clipped at {dpi} DPI: {banner_measured_h} > {banner_inner_h}"
        );
    }

    // Verify WM_CTLCOLORSTATIC returns Dark disabled_brush so disabled EDITs never flash light-gray.
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create dark window");

    // SAFETY: Probes WM_CTLCOLORSTATIC brush color via GetObjectW(LOGBRUSH).
    unsafe {
        let hdc = GetDC(app.hwnd());
        assert!(!hdc.is_null());
        let edit_src = GetDlgItem(app.hwnd(), i32::from(control_id::EDIT_SOURCE));
        let brush = SendMessageW(
            app.hwnd(),
            WM_CTLCOLORSTATIC,
            hdc as usize,
            edit_src as isize,
        ) as HBRUSH;
        let _ = ReleaseDC(app.hwnd(), hdc);
        assert!(
            !brush.is_null(),
            "WM_CTLCOLORSTATIC must return valid HBRUSH"
        );
        let mut lb = LOGBRUSH {
            lbStyle: 0,
            lbColor: 0,
            lbHatch: 0,
        };
        let got = GetObjectW(
            brush.cast(),
            i32::try_from(core::mem::size_of::<LOGBRUSH>()).expect("LOGBRUSH size"),
            ptr::from_mut(&mut lb).cast(),
        );
        assert!(got > 0);
        assert_eq!(lb.lbColor, Palette::for_mode(ThemeMode::Dark).disabled_bg);
    }

    app.close();
}

#[test]
fn gui_clipboard_over_4096_bytes_posts_truncation_warning_and_drop_destroys_hwnd() {
    const CF_UNICODETEXT_FMT: u32 = 13;

    let raw_hwnd = {
        let app = AppWindow::create(WindowConfig {
            initial_theme: ThemeMode::Light,
            show_window: false,
            quit_on_destroy: false,
            overwrite_prompt: None,
            shred_confirm_prompt: None,
        })
        .expect("create window");

        let oversized: Vec<u16> = core::iter::repeat_n(u16::from(b'Z'), MAX_PASSWORD_BYTES + 128)
            .chain(core::iter::once(0u16))
            .collect();

        // Populate Windows clipboard with > 4096 B UTF-16 password, paste via WM_PASTE, then clear.
        let mut pasted_via_clipboard = false;
        // SAFETY: Standard Win32 clipboard write/paste/cleanup sequence.
        unsafe {
            for _ in 0..5 {
                if OpenClipboard(app.hwnd()) != 0 {
                    let _ = EmptyClipboard();
                    let bytes = oversized.len() * core::mem::size_of::<u16>();
                    let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                    if !hmem.is_null() {
                        let dst = GlobalLock(hmem).cast::<u16>();
                        if !dst.is_null() {
                            ptr::copy_nonoverlapping(oversized.as_ptr(), dst, oversized.len());
                            let _ = GlobalUnlock(hmem);
                            if SetClipboardData(CF_UNICODETEXT_FMT, hmem).is_null() {
                                let _ = GlobalFree(hmem);
                            } else {
                                pasted_via_clipboard = true;
                            }
                        } else {
                            let _ = GlobalFree(hmem);
                        }
                    }
                    let _ = CloseClipboard();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
        assert!(pasted_via_clipboard, "failed to populate test clipboard");

        let pw_hwnd = app.password_field_hwnd().expect("pw hwnd");
        // SAFETY: Dispatches real WM_PASTE to SecurePasswordField.
        unsafe {
            let _ = SendMessageW(pw_hwnd, WM_PASTE, 0, 0);
        }
        // Clean up test clipboard immediately (with bounded retry on transient contention).
        // SAFETY: Clears test clipboard on owning thread with bounded retries.
        unsafe {
            for attempt in 0..10 {
                if OpenClipboard(app.hwnd()) != 0 {
                    let _ = EmptyClipboard();
                    let _ = CloseClipboard();
                    break;
                }
                if attempt + 1 < 10 {
                    thread::sleep(Duration::from_millis(15));
                }
            }
        }

        app.pump_pending_messages();
        let snap = app.snapshot().expect("trunc snap");
        assert_eq!(snap.password_byte_len, MAX_PASSWORD_BYTES);
        assert_eq!(snap.banner_tone, BannerTone::Warning);
        assert!(
            snap.banner_text.contains("4096"),
            "expected truncation warning banner, got: {}",
            snap.banner_text
        );

        let hwnd = app.hwnd();
        // SAFETY: Checks `IsWindow` on live `AppWindow` before dropping it.
        assert_ne!(unsafe { IsWindow(hwnd) }, 0);
        // Drop `app` without calling `.close()` to prove `impl Drop for AppWindow`.
        hwnd
    };

    // SAFETY: `Drop for AppWindow` must have deterministically destroyed the HWND.
    assert_eq!(unsafe { IsWindow(raw_hwnd) }, 0);
}

#[test]
fn gui_revealed_password_leaves_zero_utf8_and_utf16le_ram_canary_hits_after_minimize() {
    use windows_sys::Win32::Foundation::{BOOL, HANDLE};
    use zeroize::Zeroizing;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> HANDLE;
        fn ReadProcessMemory(
            hprocess: HANDLE,
            lpbaseaddress: *const core::ffi::c_void,
            lpbuffer: *mut core::ffi::c_void,
            nsize: usize,
            lpnumberofbytesread: *mut usize,
        ) -> BOOL;
    }

    const XOR_KEY: u8 = 0x5A;
    // Obfuscated 60-byte ASCII canary (never stored in plaintext in the test binary).
    // Plaintext length = 60 bytes (> 36 chars), exercised while BTN_TOGGLE_PW is active.
    const OBFUSCATED_CANARY: [u8; 60] = [
        b'C' ^ XOR_KEY,
        b'N' ^ XOR_KEY,
        b'R' ^ XOR_KEY,
        b'Y' ^ XOR_KEY,
        b'_' ^ XOR_KEY,
        b'R' ^ XOR_KEY,
        b'E' ^ XOR_KEY,
        b'V' ^ XOR_KEY,
        b'E' ^ XOR_KEY,
        b'A' ^ XOR_KEY,
        b'L' ^ XOR_KEY,
        b'_' ^ XOR_KEY,
        b'S' ^ XOR_KEY,
        b'T' ^ XOR_KEY,
        b'A' ^ XOR_KEY,
        b'C' ^ XOR_KEY,
        b'K' ^ XOR_KEY,
        b'_' ^ XOR_KEY,
        b'9' ^ XOR_KEY,
        b'8' ^ XOR_KEY,
        b'7' ^ XOR_KEY,
        b'6' ^ XOR_KEY,
        b'5' ^ XOR_KEY,
        b'4' ^ XOR_KEY,
        b'3' ^ XOR_KEY,
        b'2' ^ XOR_KEY,
        b'1' ^ XOR_KEY,
        b'0' ^ XOR_KEY,
        b'_' ^ XOR_KEY,
        b'Z' ^ XOR_KEY,
        b'E' ^ XOR_KEY,
        b'R' ^ XOR_KEY,
        b'O' ^ XOR_KEY,
        b'_' ^ XOR_KEY,
        b'U' ^ XOR_KEY,
        b'T' ^ XOR_KEY,
        b'F' ^ XOR_KEY,
        b'1' ^ XOR_KEY,
        b'6' ^ XOR_KEY,
        b'L' ^ XOR_KEY,
        b'E' ^ XOR_KEY,
        b'_' ^ XOR_KEY,
        b'L' ^ XOR_KEY,
        b'E' ^ XOR_KEY,
        b'A' ^ XOR_KEY,
        b'K' ^ XOR_KEY,
        b'_' ^ XOR_KEY,
        b'C' ^ XOR_KEY,
        b'H' ^ XOR_KEY,
        b'E' ^ XOR_KEY,
        b'C' ^ XOR_KEY,
        b'K' ^ XOR_KEY,
        b'_' ^ XOR_KEY,
        b'K' ^ XOR_KEY,
        b'B' ^ XOR_KEY,
        b'0' ^ XOR_KEY,
        b'3' ^ XOR_KEY,
        b'R' ^ XOR_KEY,
        b'2' ^ XOR_KEY,
        b'!' ^ XOR_KEY,
    ];

    fn count_private_memory_hits(obfuscated: &[u8]) -> (usize, usize) {
        let mut utf8_hits = 0usize;
        let mut utf16_hits = 0usize;
        let n = obfuscated.len();
        let n16 = n * 2;
        let mut chunk = vec![0u8; 256 * 1024];

        // SAFETY: Read-only enumeration and sampling of current process committed private memory.
        unsafe {
            let proc_handle = GetCurrentProcess();
            let mut addr: usize = 0;
            let mut mbi: MEMORY_BASIC_INFORMATION = core::mem::zeroed();
            let mbi_size = core::mem::size_of::<MEMORY_BASIC_INFORMATION>();
            let scan_buf_start = chunk.as_ptr() as usize;
            let scan_buf_end = scan_buf_start.saturating_add(chunk.len());

            while VirtualQueryEx(
                proc_handle,
                addr as *const _,
                ptr::from_mut(&mut mbi),
                mbi_size,
            ) == mbi_size
            {
                let base = mbi.BaseAddress as usize;
                let region_size = mbi.RegionSize;
                let readable = mbi.State == MEM_COMMIT
                    && mbi.Type == MEM_PRIVATE
                    && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
                    && matches!(
                        mbi.Protect & 0xFF,
                        PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY
                    );

                if readable && region_size >= n {
                    let mut offset = 0usize;
                    while offset < region_size {
                        let read_start = base.saturating_add(offset);
                        let to_read = (region_size - offset).min(chunk.len());
                        let mut bytes_read = 0usize;
                        let ok = ReadProcessMemory(
                            proc_handle,
                            read_start as *const _,
                            chunk.as_mut_ptr().cast(),
                            to_read,
                            ptr::from_mut(&mut bytes_read),
                        );
                        if ok != 0 && bytes_read >= n {
                            let slice = &chunk[..bytes_read];
                            // Skip matches that happen to fall inside our own `chunk` buffer.
                            let skip_own = |pos: usize, match_len: usize| -> bool {
                                let abs = read_start.saturating_add(pos);
                                abs < scan_buf_end && abs.saturating_add(match_len) > scan_buf_start
                            };
                            let first_plain = obfuscated[0] ^ XOR_KEY;
                            for i in 0..=(bytes_read - n) {
                                if slice[i] == first_plain
                                    && !skip_own(i, n)
                                    && obfuscated
                                        .iter()
                                        .enumerate()
                                        .all(|(k, &b)| slice[i + k] == (b ^ XOR_KEY))
                                {
                                    utf8_hits += 1;
                                }
                            }
                            if bytes_read >= n16 {
                                for i in 0..=(bytes_read - n16) {
                                    if slice[i] == first_plain
                                        && slice[i + 1] == 0
                                        && !skip_own(i, n16)
                                        && obfuscated.iter().enumerate().all(|(k, &b)| {
                                            slice[i + 2 * k] == (b ^ XOR_KEY)
                                                && slice[i + 2 * k + 1] == 0
                                        })
                                    {
                                        utf16_hits += 1;
                                    }
                                }
                            }
                        }
                        let step = if to_read > n16 {
                            to_read - n16
                        } else {
                            to_read
                        };
                        offset = offset.saturating_add(step.max(1));
                    }
                }

                let Some(next) = base.checked_add(region_size) else {
                    break;
                };
                if next <= addr {
                    break;
                }
                addr = next;
            }
        }
        (utf8_hits, utf16_hits)
    }

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: true,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create visible window");
    app.pump_pending_messages();

    // 1. Toggle "Показать" ON so SecurePasswordField encodes plaintext UTF-16LE during caret & WM_PAINT.
    app.click_control(control_id::BTN_TOGGLE_PW);
    app.pump_pending_messages();
    assert_eq!(
        app.snapshot().expect("revealed snap").password_visibility,
        PasswordVisibility::Revealed
    );

    // 2. Construct runtime canary inside Zeroizing<Vec<u8>> and type via real WM_CHAR, then drop it immediately.
    let pw_hwnd = app.password_field_hwnd().expect("pw hwnd");
    {
        let mut canary = Zeroizing::new(Vec::with_capacity(OBFUSCATED_CANARY.len()));
        for &b in &OBFUSCATED_CANARY {
            canary.push(b ^ XOR_KEY);
        }
        for &b in canary.iter() {
            // SAFETY: Synchronous WM_CHAR dispatch of revealed plaintext bytes to live SecurePasswordField.
            unsafe {
                let _ = SendMessageW(pw_hwnd, WM_CHAR, usize::from(b), 0);
            }
        }
    }

    // 3. Force live WM_PAINT (DrawTextW + GetTextExtentPoint32W) while password is revealed.
    // SAFETY: Forces immediate synchronous repaint of both main window and revealed SecurePasswordField.
    unsafe {
        let _ = InvalidateRect(pw_hwnd, ptr::null(), 1);
        let _ = UpdateWindow(pw_hwnd);
        let _ = InvalidateRect(app.hwnd(), ptr::null(), 1);
        let _ = UpdateWindow(app.hwnd());
    }
    app.pump_pending_messages();
    assert_eq!(
        app.snapshot().expect("typed snap").password_byte_len,
        OBFUSCATED_CANARY.len()
    );

    // Sanity check: scanner genuinely finds the active UTF-8 VirtualLock page while password is entered.
    let (pre_utf8, pre_utf16) = count_private_memory_hits(&OBFUSCATED_CANARY);
    assert!(
        pre_utf8 >= 1,
        "live private-memory scanner must detect active VirtualLock UTF-8 password before minimize"
    );
    assert_eq!(
        pre_utf16, 0,
        "revealed WM_PAINT / sync_scroll_and_caret must leave 0 plaintext UTF-16LE hits on UI stack"
    );

    // 4. Trigger SIZE_MINIMIZED (clear_passwords) and prove strictly 0 UTF-8 AND 0 UTF-16LE hits remain.
    // SAFETY: Dispatches Win32 minimize notification triggering clear_passwords().
    unsafe {
        let _ = SendMessageW(app.hwnd(), WM_SIZE, SIZE_MINIMIZED as usize, 0);
    }
    app.pump_pending_messages();
    let post_min = app.snapshot().expect("post-min snap");
    assert_eq!(post_min.password_byte_len, 0);
    assert_eq!(post_min.password_visibility, PasswordVisibility::Masked);

    let (post_utf8, post_utf16) = count_private_memory_hits(&OBFUSCATED_CANARY);
    assert_eq!(
        post_utf8, 0,
        "expected 0 UTF-8 canary hits after BTN_TOGGLE_PW + SIZE_MINIMIZED, found {post_utf8}"
    );
    assert_eq!(
        post_utf16, 0,
        "expected 0 UTF-16LE canary hits after BTN_TOGGLE_PW + SIZE_MINIMIZED, found {post_utf16}"
    );

    app.close();
}
