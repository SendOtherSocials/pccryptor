use std::fs;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use image::codecs::gif::GifEncoder;
use image::{Delay, DynamicImage, Frame, ImageFormat, Rgba, RgbaImage};
use pccryptor_core::{
    build_zip_in_memory, decrypt_to_zeroizing_vec, encrypt_age_file_atomic,
    encrypt_bytes_to_tfs1_atomic, encrypt_bytes_to_tfs2_atomic,
    encrypt_file_to_sos_tfs1_compat_atomic, inspect_file, AgeEncryptTarget, AgeX25519Identity,
    ContentKind, FileFormat, LockedBytes, PqSuite, DEFAULT_VIEWER_MAX_RAM_BYTES,
};
use pccryptor_gui::companion::{
    companion_cmd, encrypt_file_to_ssp_with_vault, export_unlocked_ssbk_vault,
    generate_pq_key_in_vault, import_peer_sspk_file, unlock_ssbk_vault, CompanionWindow,
    SharedPqVault,
};
use pccryptor_gui::i18n_gui::{active_lang, viewer_ui, viewer_window_title};
use pccryptor_gui::media_mf::PlaybackSpeed;
use pccryptor_gui::state::{BannerTone, ThemeMode};
use pccryptor_gui::viewer_window::{
    viewer_cmd, SecureViewerConfig, SecureViewerWindow, ViewerMode,
};
use pccryptor_gui::window::{control_id, AppWindow, WindowConfig};
use tempfile::tempdir;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows_sys::Win32::System::DataExchange::IsClipboardFormatAvailable;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    VK_DOWN, VK_ESCAPE, VK_F11, VK_HOME, VK_LEFT, VK_RETURN, VK_RIGHT, VK_SPACE, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GetClassNameW, GetWindowDisplayAffinity, GetWindowTextW, IsWindow,
    SendMessageW, PBT_APMSUSPEND, WDA_EXCLUDEFROMCAPTURE, WM_CHAR,
    WM_DWMSENDICONICLIVEPREVIEWBITMAP, WM_DWMSENDICONICTHUMBNAIL, WM_KEYDOWN, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_POWERBROADCAST, WM_SYSCOMMAND,
};

static WIN32_VIEWER_LOCK: Mutex<()> = Mutex::new(());
const CF_UNICODETEXT_FMT: u32 = 13;

/// # Safety
/// Win32 `EnumChildWindows` callback; `lparam` points to a live `Vec<String>` on the caller stack.
unsafe extern "system" fn collect_child_classes(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let classes = &mut *(lparam as *mut Vec<String>);
    let mut buf = [0u16; 128];
    let len = GetClassNameW(hwnd, buf.as_mut_ptr(), 128);
    if len > 0 {
        let name = String::from_utf16_lossy(&buf[..len as usize]);
        classes.push(name);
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

#[test]
fn live_viewer_hardening_no_edit_controls_curtain_clipboard_and_inactivity_autoclose() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let enc_path = dir.path().join("vault_passwords.txt.enc");
    let pw = b"viewer-hardening-pass-2026";
    let plaintext = "Строка 1: секрет\nСтрока 2: ПАРОЛЬ_БАНКА_999\nСтрока 3: финиш";
    encrypt_bytes_to_tfs2_atomic(plaintext.as_bytes(), &enc_path, pw, false, None)
        .expect("encrypt tfs2");

    let mut cfg = SecureViewerConfig::new(
        enc_path.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;

    let viewer = SecureViewerWindow::create(cfg).expect("create SecureViewerWindow");
    let hwnd = viewer.hwnd();
    assert!(!hwnd.is_null());

    let snap = viewer.snapshot();
    assert_eq!(snap.display_name, "vault_passwords.txt");
    assert_eq!(snap.format, Some(FileFormat::Tfs2));
    assert!(snap.authenticated);
    assert_eq!(snap.content_kind, Some(ContentKind::Text));
    assert!(
        snap.hardening.capture_protected,
        "WDA_EXCLUDEFROMCAPTURE must be active"
    );
    assert!(
        snap.hardening.session_watch_active,
        "WTS session notification must be registered"
    );
    assert_eq!(snap.doc.line_count, 3);
    assert_eq!(viewer.document_text_zeroizing().as_str(), plaintext);

    // Independently verify Win32 GetWindowDisplayAffinity on live HWND.
    let mut actual_affinity = 0u32;
    // SAFETY: Queries display affinity on live `SecureViewerWindow` HWND.
    unsafe {
        assert_ne!(GetWindowDisplayAffinity(hwnd, &raw mut actual_affinity), 0);
    }
    assert_eq!(actual_affinity, WDA_EXCLUDEFROMCAPTURE);

    // Trigger DWM iconic thumbnail & live preview messages — must succeed without crash.
    // SAFETY: Dispatches standard DWM iconic preview queries to live viewer HWND.
    unsafe {
        let _ = SendMessageW(hwnd, WM_DWMSENDICONICTHUMBNAIL, 0, (200 << 16) | 120);
        let _ = SendMessageW(hwnd, WM_DWMSENDICONICLIVEPREVIEWBITMAP, 0, 0);
    }

    // Verify ZERO Win32 child controls (and ZERO EDIT/RichEdit) inside Fluent single-surface DIB Viewer.
    let classes = enumerate_child_class_names(hwnd);
    assert!(
        classes.is_empty(),
        "Fluent single-surface DIB Viewer must have 0 Win32 child controls: {classes:?}"
    );

    // Focus-loss privacy curtain (WM_ACTIVATE WA_INACTIVE).
    assert!(!viewer.snapshot().privacy.curtain_active);
    viewer.trigger_focus_loss();
    assert!(
        viewer.snapshot().privacy.curtain_active,
        "privacy curtain must engage on focus loss"
    );
    viewer.dismiss_curtain();
    assert!(!viewer.snapshot().privacy.curtain_active);

    // Topmost toggle.
    viewer.click_command(viewer_cmd::BTN_TOPMOST);
    assert!(viewer.snapshot().privacy.topmost);
    viewer.click_command(viewer_cmd::BTN_TOPMOST);
    assert!(!viewer.snapshot().privacy.topmost);

    // In-memory Ctrl+F search + Protected Clipboard copy + WTS_SESSION_LOCK curtain & wipe.
    viewer.set_search_query("пароль_банка");
    assert_eq!(viewer.snapshot().search_match_count, 1);
    viewer.click_command(viewer_cmd::BTN_COPY);
    assert!(viewer.snapshot().clipboard.active);
    // SAFETY: Queries clipboard format availability serialized under `WIN32_VIEWER_LOCK`.
    unsafe {
        assert_ne!(IsClipboardFormatAvailable(CF_UNICODETEXT_FMT), 0);
    }

    // Verify timer-based clipboard auto-clear first while viewer is live.
    viewer.force_clipboard_timeout_now();
    assert!(!viewer.snapshot().clipboard.active);
    // SAFETY: Queries clipboard format availability after timer auto-clear.
    unsafe {
        assert_eq!(IsClipboardFormatAvailable(CF_UNICODETEXT_FMT), 0);
    }

    // CRT-08: Session lock must wipe owned protected clipboard, wipe plaintext RAM, and close HWND.
    viewer.click_command(viewer_cmd::BTN_COPY);
    assert!(viewer.snapshot().clipboard.active);
    viewer.trigger_session_lock();
    let locked_snap = viewer.snapshot();
    assert!(locked_snap.closed);
    assert_eq!(locked_snap.doc.byte_len, 0);
    assert!(!locked_snap.clipboard.active);
    // SAFETY: Queries clipboard and window state after CRT-08 session lock wipe & close.
    unsafe {
        assert_eq!(IsClipboardFormatAvailable(CF_UNICODETEXT_FMT), 0);
        assert_eq!(IsWindow(hwnd), 0);
    }

    // Inactivity timeout must automatically wipe RAM and close HWND.
    let mut cfg_idle = SecureViewerConfig::new(
        enc_path.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg_idle.show_window = false;
    let viewer_idle = SecureViewerWindow::create(cfg_idle).expect("create viewer for idle check");
    let hwnd_idle = viewer_idle.hwnd();
    viewer_idle.force_inactivity_timeout_now();
    let closed_snap = viewer_idle.snapshot();
    assert!(closed_snap.closed);
    assert_eq!(closed_snap.doc.byte_len, 0);
    // SAFETY: Verifies `IsWindow` returns 0 after inactivity auto-close destroyed `hwnd_idle`.
    unsafe {
        assert_eq!(IsWindow(hwnd_idle), 0);
    }

    // CRT-08: PBT_APMSUSPEND (sleep/hibernate) & WM_SYSCOMMAND(SC_SCREENSAVE) wipe RAM & close HWND.
    for (msg, wp) in [
        (WM_POWERBROADCAST, PBT_APMSUSPEND as usize),
        (WM_SYSCOMMAND, 0xF140usize),
    ] {
        let mut cfg_ev = SecureViewerConfig::new(
            enc_path.clone(),
            LockedBytes::from_slice(pw),
            ThemeMode::Dark,
        );
        cfg_ev.show_window = false;
        let v_ev = SecureViewerWindow::create(cfg_ev).expect("create viewer for CRT-08 check");
        let h_ev = v_ev.hwnd();
        // SAFETY: Dispatches genuine power/screensaver lock message to live Viewer HWND.
        unsafe {
            let _ = SendMessageW(h_ev, msg, wp, 0);
        }
        let s_ev = v_ev.snapshot();
        assert!(s_ev.closed, "CRT-08 msg {msg:#x} must wipe & close Viewer");
        assert_eq!(s_ev.doc.byte_len, 0);
        // SAFETY: Verifies `IsWindow` returns 0 after CRT-08 wipe & destroy.
        unsafe {
            assert_eq!(IsWindow(h_ev), 0);
        }
    }
}

#[test]
fn live_viewer_safe_txt_edit_atomic_tfs2_save_tfs1_upgrade_and_sibling_navigation() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"safe-edit-pass-777";
    let file_a = dir.path().join("01_alpha.txt.enc");
    let file_b = dir.path().join("02_beta.txt.tfs1");

    encrypt_bytes_to_tfs2_atomic(b"AlphaStart", &file_a, pw, false, None).expect("write a");
    encrypt_bytes_to_tfs1_atomic(b"LegacyTfs1Body", &file_b, pw, false, None).expect("write b");

    let confirm_allow = Arc::new(AtomicBool::new(false));
    let confirm_flag = Arc::clone(&confirm_allow);

    let mut cfg = SecureViewerConfig::new(
        file_a.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Light,
    );
    cfg.show_window = false;
    cfg.allow_legacy_tfs1 = true;
    cfg.confirm_prompt = Some(Box::new(move |_title, _msg| {
        confirm_flag.load(Ordering::Relaxed)
    }));

    let viewer = SecureViewerWindow::create(cfg).expect("create viewer");
    let snap0 = viewer.snapshot();
    assert_eq!(snap0.sibling_count, 2);
    assert_eq!(snap0.sibling_index, 0);
    assert_eq!(viewer.document_text_zeroizing().as_str(), "AlphaStart");

    // Enter Safe Edit Mode, type prefix via real WM_CHAR, and save atomically to TFS2.
    viewer.click_command(viewer_cmd::BTN_EDIT);
    assert!(viewer.snapshot().doc.edit_mode);
    for ch in "NEW_".chars() {
        viewer.send_char(ch);
    }
    assert!(viewer.snapshot().doc.dirty);
    assert_eq!(viewer.document_text_zeroizing().as_str(), "NEW_AlphaStart");

    viewer.click_command(viewer_cmd::BTN_SAVE);
    let after_save = viewer.snapshot();
    assert!(!after_save.doc.dirty);
    assert_eq!(after_save.banner_tone, BannerTone::Success);

    // Verify encrypted file on disk decrypts to edited text and zero temp files remain.
    let decrypted_a =
        decrypt_to_zeroizing_vec(&file_a, pw, DEFAULT_VIEWER_MAX_RAM_BYTES, None).expect("dec a");
    assert_eq!(decrypted_a.format(), FileFormat::Tfs2);
    assert_eq!(decrypted_a.as_bytes(), b"NEW_AlphaStart");
    let entries: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 2, "no lingering .tmp files allowed");

    // Navigate Next -> legacy TFS1 file.
    viewer.click_command(viewer_cmd::BTN_NEXT);
    let snap_b = viewer.snapshot();
    assert_eq!(snap_b.sibling_index, 1);
    assert_eq!(snap_b.format, Some(FileFormat::Tfs1));
    assert!(!snap_b.authenticated);
    assert_eq!(snap_b.banner_tone, BannerTone::Warning);
    assert_eq!(viewer.document_text_zeroizing().as_str(), "LegacyTfs1Body");

    // Edit TFS1, reject TFS2 upgrade first -> file on disk must remain TFS1 untouched.
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('!');
    assert!(viewer.snapshot().doc.dirty);
    confirm_allow.store(false, Ordering::Relaxed);
    viewer.click_command(viewer_cmd::BTN_SAVE);
    assert!(viewer.snapshot().doc.dirty);
    assert_eq!(
        inspect_file(&file_b).expect("inspect b").format,
        FileFormat::Tfs1
    );

    // Now accept TFS2 upgrade -> file on disk upgrades atomically to authenticated TFS2.
    confirm_allow.store(true, Ordering::Relaxed);
    viewer.click_command(viewer_cmd::BTN_SAVE);
    let snap_b_saved = viewer.snapshot();
    assert!(!snap_b_saved.doc.dirty);
    assert_eq!(snap_b_saved.format, Some(FileFormat::Tfs2));
    assert!(snap_b_saved.authenticated);
    let decrypted_b =
        decrypt_to_zeroizing_vec(&file_b, pw, DEFAULT_VIEWER_MAX_RAM_BYTES, None).expect("dec b");
    assert_eq!(decrypted_b.format(), FileFormat::Tfs2);
    assert_eq!(decrypted_b.as_bytes(), b"!LegacyTfs1Body");

    // Navigate Prev back to file_a and verify Escape panic-close wipes & destroys.
    viewer.click_command(viewer_cmd::BTN_PREV);
    assert_eq!(viewer.snapshot().sibling_index, 0);
    let hwnd = viewer.hwnd();
    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(viewer.snapshot().closed);
    assert_eq!(viewer.snapshot().doc.byte_len, 0);
    // SAFETY: Verifies `IsWindow` returns 0 after panic-close destroyed `hwnd`.
    unsafe {
        assert_eq!(IsWindow(hwnd), 0);
    }
}

#[test]
fn main_app_window_launches_secure_viewer_and_clears_password() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let enc_path = dir.path().join("secret_note.txt.enc");
    let pw = "MainLaunchPass!2026";
    encrypt_bytes_to_tfs2_atomic(
        b"Launched from main window",
        &enc_path,
        pw.as_bytes(),
        false,
        None,
    )
    .expect("encrypt");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: None,
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");

    app.set_source_path(&enc_path);
    app.type_password(pw);
    assert!(app.snapshot().expect("snap").password_byte_len > 0);

    app.click_control(control_id::BTN_VIEWER);
    app.pump_pending_messages();

    // Main window password must be wiped immediately after opening the Secure Viewer.
    let main_snap = app.snapshot().expect("main snap");
    assert_eq!(main_snap.password_byte_len, 0);

    let vsnap = app.viewer_snapshot().expect("active SecureViewerWindow");
    assert_eq!(vsnap.display_name, "secret_note.txt");
    assert!(vsnap.authenticated);
    assert!(vsnap.hardening.capture_protected);
    assert_eq!(vsnap.doc.byte_len, "Launched from main window".len());

    app.close_active_viewer();
    assert!(app.viewer_snapshot().is_none());
    app.close();
}

fn make_sample_png(w: u32, h: u32, color: [u8; 4]) -> Vec<u8> {
    let img = RgbaImage::from_fn(w, h, |x, y| {
        if (x + y) % 2 == 0 {
            Rgba(color)
        } else {
            Rgba([25, 55, 110, 255])
        }
    });
    let mut out = Vec::new();
    DynamicImage::ImageRgba8(img)
        .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .expect("encode png");
    out
}

fn make_two_frame_animated_gif(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = GifEncoder::new(&mut out);
        let f1 = Frame::from_parts(
            RgbaImage::from_pixel(w, h, Rgba([220, 40, 40, 255])),
            0,
            0,
            Delay::from_numer_denom_ms(40, 1),
        );
        let f2 = Frame::from_parts(
            RgbaImage::from_pixel(w, h, Rgba([40, 220, 80, 255])),
            0,
            0,
            Delay::from_numer_denom_ms(40, 1),
        );
        enc.encode_frame(f1).expect("gif frame 1");
        enc.encode_frame(f2).expect("gif frame 2");
    }
    out
}

fn make_two_page_pdf() -> Vec<u8> {
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = Vec::new();
    let objs: [&[u8]; 5] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 260] /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 260] >>\nendobj\n",
        b"5 0 obj\n<< /Length 28 >>\nstream\n0.2 0.4 0.8 rg 20 20 160 100 re f\nendstream\nendobj\n",
    ];
    for obj in objs {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj);
    }
    let xref_pos = pdf.len();
    pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n").as_bytes(),
    );
    pdf
}

fn make_sample_docx(embedded_png: &[u8]) -> Vec<u8> {
    let doc_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Секретный отчёт BLK-06B</w:t></w:r></w:p>
    <w:p><w:r><w:t>Проверка DOCX строго в оперативной памяти.</w:t></w:r></w:p>
    <w:tbl>
      <w:tr><w:tc><w:p><w:r><w:t>Параметр</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Статус</w:t></w:r></w:p></w:tc></w:tr>
      <w:tr><w:tc><w:p><w:r><w:t>Диск</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>0 байт</w:t></w:r></w:p></w:tc></w:tr>
    </w:tbl>
  </w:body>
</w:document>"#;
    build_zip_in_memory(
        &[
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/media/image1.png", embedded_png),
        ],
        true,
    )
    .expect("build docx")
    .to_vec()
}

fn make_sample_xlsx() -> Vec<u8> {
    let wb_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Бюджет" sheetId="1" r:id="rId1"/>
    <sheet name="Архив" sheetId="2" r:id="rId2"/>
  </sheets>
</workbook>"#;
    let rels_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Target="worksheets/sheet2.xml"/>
</Relationships>"#;
    let shared_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t>Статья</t></si>
  <si><t>Сервер</t></si>
</sst>"#;
    let sheet1_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Сумма</t></is></c></row>
    <row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2" t="b"><v>1</v></c><c r="C2"><v>4200</v></c></row>
  </sheetData>
</worksheet>"#;
    let sheet2_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData><row r="1"><c r="A1"><v>2026</v></c></row></sheetData>
</worksheet>"#;
    build_zip_in_memory(
        &[
            ("xl/workbook.xml", wb_xml.as_bytes()),
            ("xl/_rels/workbook.xml.rels", rels_xml.as_bytes()),
            ("xl/sharedStrings.xml", shared_xml.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1_xml.as_bytes()),
            ("xl/worksheets/sheet2.xml", sheet2_xml.as_bytes()),
        ],
        true,
    )
    .expect("build xlsx")
    .to_vec()
}

fn make_sample_pptx(embedded_png: &[u8]) -> Vec<u8> {
    let pres_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
                xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <p:sldIdLst>
    <p:sldId id="256" r:id="rId1"/>
    <p:sldId id="257" r:id="rId2"/>
  </p:sldIdLst>
</p:presentation>"#;
    let pres_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="slides/slide1.xml"/>
  <Relationship Id="rId2" Target="slides/slide2.xml"/>
</Relationships>"#;
    let slide1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree>
    <p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>
      <p:txBody><a:p><a:r><a:t>Слайд 1: Защита RAM</a:t></a:r></a:p></p:txBody></p:sp>
    <p:sp><p:nvSpPr><p:nvPr/></p:nvSpPr>
      <p:txBody><a:p><a:r><a:t>Без временных файлов</a:t></a:r></a:p></p:txBody></p:sp>
  </p:spTree></p:cSld>
</p:sld>"#;
    let slide2 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
       xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree>
    <p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>
      <p:txBody><a:p><a:r><a:t>Слайд 2: Итоги аудита</a:t></a:r></a:p></p:txBody></p:sp>
  </p:spTree></p:cSld>
</p:sld>"#;
    let slide1_rels = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Target="../notesSlides/notesSlide1.xml"/>
  <Relationship Id="rId2" Target="../media/chart1.png"/>
</Relationships>"#;
    let notes1 = r#"<?xml version="1.0" encoding="UTF-8"?>
<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
         xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Заметка докладчика: VirtualLock активен</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld>
</p:notes>"#;
    build_zip_in_memory(
        &[
            ("ppt/presentation.xml", pres_xml.as_bytes()),
            ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
            ("ppt/slides/slide1.xml", slide1.as_bytes()),
            ("ppt/slides/slide2.xml", slide2.as_bytes()),
            ("ppt/slides/_rels/slide1.xml.rels", slide1_rels.as_bytes()),
            ("ppt/notesSlides/notesSlide1.xml", notes1.as_bytes()),
            ("ppt/media/chart1.png", embedded_png),
        ],
        true,
    )
    .expect("build pptx")
    .to_vec()
}

fn make_zip_slip_bytes() -> Vec<u8> {
    let mut raw = build_zip_in_memory(&[("aa/evil.txt", b"escape")], false)
        .expect("build base zip")
        .to_vec();
    let needle = b"aa/evil.txt";
    let replacement = b"../evil.txt";
    let mut replaced = 0usize;
    let mut i = 0usize;
    while i + needle.len() <= raw.len() {
        if &raw[i..i + needle.len()] == needle {
            raw[i..i + needle.len()].copy_from_slice(replacement);
            replaced += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    assert_eq!(replaced, 2, "must patch both LFH and CDH filenames");
    raw
}

#[test]
fn live_viewer_image_gallery_animated_gif_rotate_zoom_and_sibling_wipe() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"blk06b-image-gallery-pass";
    let f_png = dir.path().join("01_photo.png.enc");
    let f_gif = dir.path().join("02_anim.gif.enc");
    let f_txt = dir.path().join("03_note.txt.enc");

    encrypt_bytes_to_tfs2_atomic(
        &make_sample_png(16, 12, [210, 70, 50, 255]),
        &f_png,
        pw,
        false,
        None,
    )
    .expect("enc png");
    encrypt_bytes_to_tfs2_atomic(&make_two_frame_animated_gif(10, 8), &f_gif, pw, false, None)
        .expect("enc gif");
    encrypt_bytes_to_tfs2_atomic(b"Gallery text tail", &f_txt, pw, false, None).expect("enc txt");

    let mut cfg = SecureViewerConfig::new(f_png, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create image viewer");

    let s0 = viewer.snapshot();
    assert_eq!(s0.media.mode, ViewerMode::Image);
    assert_eq!(s0.content_kind, Some(ContentKind::Image));
    assert_eq!(s0.media.image_dims, (16, 12));
    assert_eq!(s0.media.image_rotation_deg, 0);
    assert!(s0.media.image_pixel_bytes > 0);
    assert!(s0.hardening.capture_protected);

    // Context bar: Fit/100%, Rotate 90°, Zoom+, Zoom-.
    viewer.click_command(viewer_cmd::BTN_CTX_1);
    viewer.click_command(viewer_cmd::BTN_CTX_2);
    let s_rot = viewer.snapshot();
    assert_eq!(s_rot.media.image_rotation_deg, 90);
    assert_eq!(s_rot.media.image_dims, (12, 16));
    viewer.click_command(viewer_cmd::BTN_CTX_3);
    viewer.click_command(viewer_cmd::BTN_CTX_4);

    // Switch sibling -> 2-frame animated GIF; verify animation timer advances frame.
    viewer.click_command(viewer_cmd::BTN_NEXT);
    let s_gif = viewer.snapshot();
    assert_eq!(s_gif.media.mode, ViewerMode::Image);
    assert_eq!(s_gif.media.image_frames, 2);
    assert_eq!(s_gif.media.image_dims, (10, 8));
    assert_eq!(viewer.image_current_frame(), 0);
    thread::sleep(Duration::from_millis(60));
    viewer.pump_gif_timer();
    assert_eq!(viewer.image_current_frame(), 1);

    // Switch sibling -> Text file; previous decoded pixel buffers MUST be wiped to 0 bytes.
    viewer.click_command(viewer_cmd::BTN_NEXT);
    let s_txt = viewer.snapshot();
    assert_eq!(s_txt.media.mode, ViewerMode::Text);
    assert_eq!(s_txt.media.image_pixel_bytes, 0);
    assert_eq!(
        viewer.document_text_zeroizing().as_str(),
        "Gallery text tail"
    );

    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    let s_end = viewer.snapshot();
    assert!(s_end.closed);
    assert_eq!(s_end.media.image_pixel_bytes, 0);
    assert_eq!(s_end.doc.byte_len, 0);
}

#[test]
fn live_viewer_pdf_page_navigation_zoom_and_wipe() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"blk06b-pdf-pass";
    let f_pdf = dir.path().join("contract.pdf.enc");
    encrypt_bytes_to_tfs2_atomic(&make_two_page_pdf(), &f_pdf, pw, false, None).expect("enc pdf");

    let mut cfg = SecureViewerConfig::new(f_pdf, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create pdf viewer");

    let s0 = viewer.snapshot();
    assert_eq!(s0.media.mode, ViewerMode::Pdf);
    assert_eq!(s0.content_kind, Some(ContentKind::Pdf));
    assert_eq!(s0.media.pdf_page_count, 2);
    assert_eq!(s0.media.pdf_page, 0);
    assert_eq!(s0.media.pdf_zoom_pct, 100);
    assert!(s0.media.image_pixel_bytes > 0);
    let w0 = s0.media.image_dims.0;
    assert!(w0 >= 64);

    // Next page -> page 1, Prev page -> page 0.
    viewer.click_command(viewer_cmd::BTN_CTX_2);
    assert_eq!(viewer.snapshot().media.pdf_page, 1);
    viewer.click_command(viewer_cmd::BTN_CTX_1);
    assert_eq!(viewer.snapshot().media.pdf_page, 0);

    // Zoom + -> 125% (larger rendered width), Zoom - -> back to 100%.
    viewer.click_command(viewer_cmd::BTN_CTX_3);
    let s_zoom = viewer.snapshot();
    assert_eq!(s_zoom.media.pdf_zoom_pct, 125);
    assert!(s_zoom.media.image_dims.0 > w0);
    viewer.click_command(viewer_cmd::BTN_CTX_4);
    assert_eq!(viewer.snapshot().media.pdf_zoom_pct, 100);

    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    let s_end = viewer.snapshot();
    assert!(s_end.closed);
    assert_eq!(s_end.media.pdf_page_count, 0);
    assert_eq!(s_end.media.image_pixel_bytes, 0);
}

#[test]
fn live_viewer_office_docx_xlsx_pptx_modes_search_and_protected_clipboard() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"blk06b-office-pass";
    let png = make_sample_png(12, 10, [40, 140, 220, 255]);
    let f_docx = dir.path().join("01_report.docx.enc");
    let f_xlsx = dir.path().join("02_budget.xlsx.enc");
    let f_pptx = dir.path().join("03_deck.pptx.enc");

    encrypt_bytes_to_tfs2_atomic(&make_sample_docx(&png), &f_docx, pw, false, None)
        .expect("enc docx");
    encrypt_bytes_to_tfs2_atomic(&make_sample_xlsx(), &f_xlsx, pw, false, None).expect("enc xlsx");
    encrypt_bytes_to_tfs2_atomic(&make_sample_pptx(&png), &f_pptx, pw, false, None)
        .expect("enc pptx");

    let mut cfg = SecureViewerConfig::new(f_docx, LockedBytes::from_slice(pw), ThemeMode::Light);
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create office viewer");

    // 1. DOCX structured text + embedded PNG image (and Safe Edit disabled for OOXML).
    let s_docx = viewer.snapshot();
    assert_eq!(s_docx.media.mode, ViewerMode::OfficeDocx);
    assert_eq!(s_docx.media.docx_image_count, 1);
    assert!(s_docx.media.image_pixel_bytes > 0);
    let docx_text = viewer.document_text_zeroizing();
    assert!(docx_text.contains("# Секретный отчёт BLK-06B"));
    assert!(docx_text.contains("| Параметр | Статус |"));
    viewer.click_command(viewer_cmd::BTN_EDIT);
    assert!(!viewer.snapshot().doc.edit_mode);

    // 2. XLSX multi-sheet grid + Ctrl+F search + Protected Clipboard cell copy + sheet switch.
    viewer.click_command(viewer_cmd::BTN_NEXT);
    let s_xlsx = viewer.snapshot();
    assert_eq!(s_xlsx.media.mode, ViewerMode::OfficeXlsx);
    assert_eq!(s_xlsx.media.xlsx_sheet_count, 2);
    assert_eq!(s_xlsx.media.xlsx_active_sheet, 0);
    assert_eq!(s_xlsx.media.image_pixel_bytes, 0);
    assert_eq!(viewer.selected_xlsx_cell_zeroizing().as_str(), "Статья");

    viewer.set_search_query("4200");
    assert_eq!(viewer.snapshot().search_match_count, 1);
    assert_eq!(viewer.selected_xlsx_cell_zeroizing().as_str(), "4200");

    viewer.click_command(viewer_cmd::BTN_CTX_3);
    assert!(viewer.snapshot().clipboard.active);
    // SAFETY: Queries clipboard format availability after XLSX cell copy.
    unsafe {
        assert_ne!(IsClipboardFormatAvailable(CF_UNICODETEXT_FMT), 0);
    }
    viewer.force_clipboard_timeout_now();
    assert!(!viewer.snapshot().clipboard.active);

    viewer.click_command(viewer_cmd::BTN_CTX_2);
    assert_eq!(viewer.snapshot().media.xlsx_active_sheet, 1);
    assert_eq!(viewer.selected_xlsx_cell_zeroizing().as_str(), "2026");
    viewer.click_command(viewer_cmd::BTN_CTX_1);
    assert_eq!(viewer.snapshot().media.xlsx_active_sheet, 0);

    // 3. PPTX slide navigation + speaker notes + embedded image.
    viewer.click_command(viewer_cmd::BTN_NEXT);
    let s_pptx = viewer.snapshot();
    assert_eq!(s_pptx.media.mode, ViewerMode::OfficePptx);
    assert_eq!(s_pptx.media.pptx_slide_count, 2);
    assert_eq!(s_pptx.media.pptx_active_slide, 0);
    assert!(s_pptx.media.image_pixel_bytes > 0);
    let slide1_text = viewer.document_text_zeroizing();
    assert!(slide1_text.contains("Слайд 1: Защита RAM"));
    assert!(slide1_text.contains("Заметка докладчика: VirtualLock активен"));

    viewer.click_command(viewer_cmd::BTN_CTX_2);
    assert_eq!(viewer.snapshot().media.pptx_active_slide, 1);
    assert!(viewer
        .document_text_zeroizing()
        .contains("Слайд 2: Итоги аудита"));

    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    let s_end = viewer.snapshot();
    assert!(s_end.closed);
    assert_eq!(s_end.media.image_pixel_bytes, 0);
    assert_eq!(s_end.doc.byte_len, 0);
}

#[test]
fn live_viewer_zip_browser_back_wipe_nested_reject_and_cr003_negative_guards() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"blk06b-zip-cr003-pass";
    let inner_png = make_sample_png(14, 14, [90, 200, 120, 255]);
    let nested_zip = build_zip_in_memory(&[("deep.txt", b"nested")], false).expect("nested zip");
    let bundle_zip = build_zip_in_memory(
        &[
            ("01_note.txt", b"Secret inside ZIP in RAM"),
            ("02_pic.png", &inner_png),
            ("03_nested.zip", &nested_zip),
        ],
        true,
    )
    .expect("bundle zip");

    let f_bundle = dir.path().join("bundle.zip.enc");
    encrypt_bytes_to_tfs2_atomic(&bundle_zip, &f_bundle, pw, false, None).expect("enc bundle");

    let mut cfg = SecureViewerConfig::new(f_bundle, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create zip viewer");

    let s0 = viewer.snapshot();
    assert_eq!(s0.media.mode, ViewerMode::ZipBrowser);
    assert_eq!(s0.media.zip_entry_count, 3);
    assert_eq!(s0.media.zip_viewing_entry, None);

    // Open text entry inside ZIP -> must render in RAM and disallow Safe Edit.
    viewer.open_zip_entry_at(0);
    let s_txt = viewer.snapshot();
    assert_eq!(s_txt.media.mode, ViewerMode::Text);
    assert_eq!(
        s_txt.media.zip_viewing_entry.as_deref(),
        Some("01_note.txt")
    );
    assert_eq!(
        viewer.document_text_zeroizing().as_str(),
        "Secret inside ZIP in RAM"
    );
    viewer.click_command(viewer_cmd::BTN_EDIT);
    assert!(!viewer.snapshot().doc.edit_mode);

    // Back to archive -> text RAM must be wiped immediately.
    viewer.click_command(viewer_cmd::BTN_BACK_ARCHIVE);
    let s_back1 = viewer.snapshot();
    assert_eq!(s_back1.media.mode, ViewerMode::ZipBrowser);
    assert_eq!(s_back1.media.zip_viewing_entry, None);
    assert_eq!(s_back1.doc.byte_len, 0);

    // Open PNG entry inside ZIP -> pixels in RAM; Back to archive -> pixels wiped to 0.
    viewer.open_zip_entry_at(1);
    let s_img = viewer.snapshot();
    assert_eq!(s_img.media.mode, ViewerMode::Image);
    assert!(s_img.media.image_pixel_bytes > 0);
    viewer.click_command(viewer_cmd::BTN_BACK_ARCHIVE);
    let s_back2 = viewer.snapshot();
    assert_eq!(s_back2.media.mode, ViewerMode::ZipBrowser);
    assert_eq!(s_back2.media.image_pixel_bytes, 0);

    // Nested ZIP must be rejected strictly per CR-003.
    viewer.open_zip_entry_at(2);
    let s_nested = viewer.snapshot();
    assert_eq!(s_nested.media.mode, ViewerMode::ZipBrowser);
    assert_eq!(s_nested.media.zip_viewing_entry, None);
    assert_eq!(s_nested.banner_tone, BannerTone::Error);
    assert_eq!(
        s_nested.banner_text,
        viewer_ui::err_nested_zip_blocked(active_lang())
    );

    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(viewer.snapshot().closed);

    // CR-003 Negative 1: ZIP Bomb (extreme compression ratio) rejected in live viewer.
    let bomb_plain = vec![0u8; 2 * 1024 * 1024];
    let bomb_zip = build_zip_in_memory(&[("bomb.bin", &bomb_plain)], true).expect("build bomb");
    let f_bomb = dir.path().join("bomb.zip.enc");
    encrypt_bytes_to_tfs2_atomic(&bomb_zip, &f_bomb, pw, false, None).expect("enc bomb");
    let mut cfg_bomb =
        SecureViewerConfig::new(f_bomb, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg_bomb.show_window = false;
    let v_bomb = SecureViewerWindow::create(cfg_bomb).expect("open bomb viewer");
    let sb = v_bomb.snapshot();
    assert_eq!(sb.banner_tone, BannerTone::Error);
    assert_eq!(sb.media.zip_entry_count, 0);
    assert_eq!(sb.doc.byte_len, 0);
    v_bomb.click_command(viewer_cmd::BTN_PANIC_CLOSE);

    // CR-003 Negative 2: ZIP Slip (`../evil.txt`) rejected in live viewer with 0 disk writes.
    let f_slip = dir.path().join("slip.zip.enc");
    encrypt_bytes_to_tfs2_atomic(&make_zip_slip_bytes(), &f_slip, pw, false, None)
        .expect("enc slip");
    let mut cfg_slip =
        SecureViewerConfig::new(f_slip, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg_slip.show_window = false;
    let v_slip = SecureViewerWindow::create(cfg_slip).expect("open slip viewer");
    let ss = v_slip.snapshot();
    assert_eq!(ss.banner_tone, BannerTone::Error);
    assert_eq!(ss.media.zip_entry_count, 0);
    assert!(!dir.path().join("evil.txt").exists());
    v_slip.click_command(viewer_cmd::BTN_PANIC_CLOSE);

    // CR-003 Negative 3: XXE / Billion Laughs DTD inside DOCX rejected before display.
    let evil_xml = r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY lol "lolololol">]>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body><w:p><w:r><w:t>&lol;</w:t></w:r></w:p></w:body>
</w:document>"#;
    let xxe_docx = build_zip_in_memory(&[("word/document.xml", evil_xml.as_bytes())], false)
        .expect("build xxe docx");
    let f_xxe = dir.path().join("xxe.docx.enc");
    encrypt_bytes_to_tfs2_atomic(&xxe_docx, &f_xxe, pw, false, None).expect("enc xxe");
    let mut cfg_xxe = SecureViewerConfig::new(f_xxe, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg_xxe.show_window = false;
    let v_xxe = SecureViewerWindow::create(cfg_xxe).expect("open xxe viewer");
    let sx = v_xxe.snapshot();
    assert_eq!(sx.banner_tone, BannerTone::Error);
    assert_eq!(sx.doc.byte_len, 0);
    assert_eq!(sx.media.image_pixel_bytes, 0);
    v_xxe.click_command(viewer_cmd::BTN_PANIC_CLOSE);

    // Assert zero temporary/extracted files were created in the directory.
    let files: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(files.len(), 4, "zero extracted/temp files permitted");
}

fn make_test_wav_pcm16(sample_rate: u32, duration_ms: u32) -> Vec<u8> {
    let num_samples = (u64::from(sample_rate) * u64::from(duration_ms) / 1_000) as usize;
    let data_bytes = (num_samples * 2) as u32;
    let riff_size = 36 + data_bytes;
    let mut out = Vec::with_capacity((44 + data_bytes) as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for i in 0..num_samples {
        let phase = (i % 64) as i16;
        let sample = (phase - 32) * 16;
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

fn make_test_uncompressed_avi(width: u32, height: u32, frames: u32, fps: u32) -> Vec<u8> {
    let row_stride = ((width * 3) + 3) & !3;
    let frame_bytes = row_stride * height;
    let us_per_frame = 1_000_000 / fps.max(1);

    let mut movi_body = Vec::new();
    movi_body.extend_from_slice(b"movi");
    let mut idx_entries = Vec::new();
    let mut rel_off = 4u32;
    for f in 0..frames {
        movi_body.extend_from_slice(b"00db");
        movi_body.extend_from_slice(&frame_bytes.to_le_bytes());
        idx_entries.push((rel_off, frame_bytes));
        let b_val = ((f * 35) % 255) as u8;
        let g_val = ((60 + f * 25) % 255) as u8;
        let r_val = ((170 + f * 15) % 255) as u8;
        for _y in 0..height {
            for _x in 0..width {
                movi_body.push(b_val);
                movi_body.push(g_val);
                movi_body.push(r_val);
            }
            for _pad in (width * 3)..row_stride {
                movi_body.push(0);
            }
        }
        if frame_bytes % 2 == 1 {
            movi_body.push(0);
            rel_off += 8 + frame_bytes + 1;
        } else {
            rel_off += 8 + frame_bytes;
        }
    }

    let mut avih = Vec::with_capacity(56);
    avih.extend_from_slice(&us_per_frame.to_le_bytes());
    avih.extend_from_slice(&(frame_bytes * fps).to_le_bytes());
    avih.extend_from_slice(&0u32.to_le_bytes());
    avih.extend_from_slice(&0x10u32.to_le_bytes());
    avih.extend_from_slice(&frames.to_le_bytes());
    avih.extend_from_slice(&0u32.to_le_bytes());
    avih.extend_from_slice(&1u32.to_le_bytes());
    avih.extend_from_slice(&frame_bytes.to_le_bytes());
    avih.extend_from_slice(&width.to_le_bytes());
    avih.extend_from_slice(&height.to_le_bytes());
    avih.extend_from_slice(&[0u8; 16]);

    let mut strh = Vec::with_capacity(56);
    strh.extend_from_slice(b"vids");
    strh.extend_from_slice(b"DIB ");
    strh.extend_from_slice(&0u32.to_le_bytes());
    strh.extend_from_slice(&0u32.to_le_bytes());
    strh.extend_from_slice(&0u32.to_le_bytes());
    strh.extend_from_slice(&1u32.to_le_bytes());
    strh.extend_from_slice(&fps.to_le_bytes());
    strh.extend_from_slice(&0u32.to_le_bytes());
    strh.extend_from_slice(&frames.to_le_bytes());
    strh.extend_from_slice(&frame_bytes.to_le_bytes());
    strh.extend_from_slice(&0u32.to_le_bytes());
    strh.extend_from_slice(&0u32.to_le_bytes());
    strh.extend_from_slice(&0u16.to_le_bytes());
    strh.extend_from_slice(&0u16.to_le_bytes());
    strh.extend_from_slice(&(width as u16).to_le_bytes());
    strh.extend_from_slice(&(height as u16).to_le_bytes());

    let mut strf = Vec::with_capacity(40);
    strf.extend_from_slice(&40u32.to_le_bytes());
    strf.extend_from_slice(&(width as i32).to_le_bytes());
    strf.extend_from_slice(&(height as i32).to_le_bytes());
    strf.extend_from_slice(&1u16.to_le_bytes());
    strf.extend_from_slice(&24u16.to_le_bytes());
    strf.extend_from_slice(&0u32.to_le_bytes());
    strf.extend_from_slice(&frame_bytes.to_le_bytes());
    strf.extend_from_slice(&0i32.to_le_bytes());
    strf.extend_from_slice(&0i32.to_le_bytes());
    strf.extend_from_slice(&0u32.to_le_bytes());
    strf.extend_from_slice(&0u32.to_le_bytes());

    let mut strl = Vec::new();
    strl.extend_from_slice(b"strl");
    strl.extend_from_slice(b"strh");
    strl.extend_from_slice(&(strh.len() as u32).to_le_bytes());
    strl.extend_from_slice(&strh);
    strl.extend_from_slice(b"strf");
    strl.extend_from_slice(&(strf.len() as u32).to_le_bytes());
    strl.extend_from_slice(&strf);

    let mut hdrl = Vec::new();
    hdrl.extend_from_slice(b"hdrl");
    hdrl.extend_from_slice(b"avih");
    hdrl.extend_from_slice(&(avih.len() as u32).to_le_bytes());
    hdrl.extend_from_slice(&avih);
    hdrl.extend_from_slice(b"LIST");
    hdrl.extend_from_slice(&(strl.len() as u32).to_le_bytes());
    hdrl.extend_from_slice(&strl);

    let mut idx1 = Vec::with_capacity(idx_entries.len() * 16);
    for (off, sz) in idx_entries {
        idx1.extend_from_slice(b"00db");
        idx1.extend_from_slice(&0x10u32.to_le_bytes());
        idx1.extend_from_slice(&off.to_le_bytes());
        idx1.extend_from_slice(&sz.to_le_bytes());
    }

    let mut avi_body = Vec::new();
    avi_body.extend_from_slice(b"AVI ");
    avi_body.extend_from_slice(b"LIST");
    avi_body.extend_from_slice(&(hdrl.len() as u32).to_le_bytes());
    avi_body.extend_from_slice(&hdrl);
    avi_body.extend_from_slice(b"LIST");
    avi_body.extend_from_slice(&(movi_body.len() as u32).to_le_bytes());
    avi_body.extend_from_slice(&movi_body);
    avi_body.extend_from_slice(b"idx1");
    avi_body.extend_from_slice(&(idx1.len() as u32).to_le_bytes());
    avi_body.extend_from_slice(&idx1);

    let mut riff = Vec::with_capacity(8 + avi_body.len());
    riff.extend_from_slice(b"RIFF");
    riff.extend_from_slice(&(avi_body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&avi_body);
    riff
}

fn pack_lparam_xy(x: i32, y: i32) -> LPARAM {
    let lx = (x as u16) as usize;
    let ly = (y as u16) as usize;
    ((ly << 16) | lx) as LPARAM
}

#[test]
fn live_viewer_streaming_media_controls_scrub_fullscreen_curtain_and_panic_wipe() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"blk06c-live-media-pass";

    // 10s mono 8 kHz WAV (~160 KiB) & 10s uncompressed AVI (64x48, 20 frames @ 2 fps).
    let wav = make_test_wav_pcm16(8_000, 10_000);
    let avi = make_test_uncompressed_avi(64, 48, 20, 2);

    let f_wav = dir.path().join("01_voice.wav.enc");
    let f_avi = dir.path().join("02_clip.avi.enc");
    encrypt_bytes_to_tfs2_atomic(&wav, &f_wav, pw, false, None).expect("enc wav");
    encrypt_bytes_to_tfs2_atomic(&avi, &f_avi, pw, false, None).expect("enc avi");

    let mut cfg = SecureViewerConfig::new(f_wav, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create media viewer");
    let hwnd = viewer.hwnd();

    // 1. Streaming TFS2 WAV via SecureRandomAccessReader + IMFByteStream.
    let s0 = viewer.snapshot();
    assert_eq!(s0.media.mode, ViewerMode::Media);
    assert!(s0.media.media_player.loaded);
    assert!(s0.media.media_player.is_streaming_random_access());
    assert!(s0.media.media_player.caps.has_audio);
    assert!(!s0.media.media_player.caps.has_video);
    assert!(
        s0.media.media_player.duration_ms >= 9_000,
        "duration_ms={}",
        s0.media.media_player.duration_ms
    );
    assert!(s0.hardening.capture_protected);

    // Space toggles Play; pump_media_timer updates UI; BTN_CTX_1 pauses.
    viewer.send_keydown(VK_SPACE);
    assert!(viewer.snapshot().media.media_player.playing);
    thread::sleep(Duration::from_millis(180));
    viewer.pump_media_timer();
    assert!(viewer.snapshot().media.media_player.audio_samples_decoded > 0);
    viewer.click_command(viewer_cmd::BTN_CTX_1);
    assert!(!viewer.snapshot().media.media_player.playing);

    // Seek via Right (+5s), Left (-5s), Home (0), and real mouse WM_LBUTTONDOWN on scrub bar.
    viewer.send_keydown(VK_RIGHT);
    assert!(
        viewer.snapshot().media.media_player.position_ms >= 4_000,
        "pos after Right={}",
        viewer.snapshot().media.media_player.position_ms
    );
    viewer.send_keydown(VK_LEFT);
    assert!(
        viewer.snapshot().media.media_player.position_ms <= 1_500,
        "pos after Left={}",
        viewer.snapshot().media.media_player.position_ms
    );

    let track = viewer.media_scrub_track_rect();
    assert!(track.right > track.left + 20);
    let mid_x = track.left + (track.right - track.left) / 2;
    let mid_y = track.top + (track.bottom - track.top) / 2;
    // SAFETY: Dispatches mouse down/up click onto scrub track of live viewer HWND.
    unsafe {
        let lp = pack_lparam_xy(mid_x, mid_y);
        let _ = SendMessageW(hwnd, WM_LBUTTONDOWN, 1, lp);
        let _ = SendMessageW(hwnd, WM_LBUTTONUP, 0, lp);
    }
    let scrub_pos = viewer.snapshot().media.media_player.position_ms;
    assert!(
        (3_500..=6_500).contains(&scrub_pos),
        "scrub bar mid-click expected ~5000ms, got {scrub_pos}ms"
    );

    viewer.send_keydown(VK_HOME);
    assert_eq!(viewer.snapshot().media.media_player.position_ms, 0);

    // Volume Up/Down, Mute (M & BTN_CTX_2), Speed cycle (S & BTN_CTX_3: 0.5x..2.0x).
    let vol_init = viewer.snapshot().media.media_player.volume_pct;
    viewer.send_keydown(VK_DOWN);
    assert_eq!(
        viewer.snapshot().media.media_player.volume_pct,
        vol_init.saturating_sub(5)
    );
    viewer.send_keydown(VK_UP);
    assert_eq!(viewer.snapshot().media.media_player.volume_pct, vol_init);

    assert!(!viewer.snapshot().media.media_player.muted);
    viewer.send_keydown(0x4D); // 'M'
    assert!(viewer.snapshot().media.media_player.muted);
    viewer.click_command(viewer_cmd::BTN_CTX_2);
    assert!(!viewer.snapshot().media.media_player.muted);

    assert_eq!(
        viewer.snapshot().media.media_player.speed,
        PlaybackSpeed::X1_00
    );
    viewer.send_keydown(0x53); // 'S' -> 1.25x
    assert_eq!(
        viewer.snapshot().media.media_player.speed,
        PlaybackSpeed::X1_25
    );
    viewer.click_command(viewer_cmd::BTN_CTX_3); // -> 1.50x
    assert_eq!(
        viewer.snapshot().media.media_player.speed,
        PlaybackSpeed::X1_50
    );
    viewer.click_command(viewer_cmd::BTN_CTX_3); // -> 2.00x
    assert_eq!(
        viewer.snapshot().media.media_player.speed,
        PlaybackSpeed::X2_00
    );
    viewer.click_command(viewer_cmd::BTN_CTX_3); // -> 0.50x
    assert_eq!(
        viewer.snapshot().media.media_player.speed,
        PlaybackSpeed::X0_50
    );
    viewer.click_command(viewer_cmd::BTN_CTX_3); // -> 0.75x
    assert_eq!(
        viewer.snapshot().media.media_player.speed,
        PlaybackSpeed::X0_75
    );
    viewer.click_command(viewer_cmd::BTN_CTX_3); // -> 1.00x
    assert_eq!(
        viewer.snapshot().media.media_player.speed,
        PlaybackSpeed::X1_00
    );

    // 2. Navigate to sibling encrypted AVI video via streaming SecureRandomAccessReader.
    viewer.click_command(viewer_cmd::BTN_NEXT);
    let sv0 = viewer.snapshot();
    assert_eq!(sv0.media.mode, ViewerMode::Media);
    assert!(sv0.media.media_player.is_streaming_random_access());
    assert!(sv0.media.media_player.caps.has_video);
    assert_eq!(sv0.media.media_player.video_dims, (64, 48));
    assert_eq!(sv0.media.media_player.video_frame_bytes, 64 * 48 * 4);
    assert!(sv0.media.media_player.video_frames_decoded >= 1);

    viewer.media_seek_ms(1_000);
    viewer.send_keydown(VK_SPACE);
    thread::sleep(Duration::from_millis(650));
    viewer.pump_media_timer();
    assert!(viewer.snapshot().media.media_player.video_frames_decoded >= 2);

    // 3. F11 Fullscreen preserves WDA_EXCLUDEFROMCAPTURE; first Esc exits fullscreen only.
    assert!(!viewer.snapshot().media.fullscreen);
    viewer.send_keydown(VK_F11);
    let s_fs = viewer.snapshot();
    assert!(s_fs.media.fullscreen);
    assert!(s_fs.hardening.capture_protected);
    let mut actual_affinity = 0u32;
    // SAFETY: Queries display affinity while viewer is in fullscreen mode.
    unsafe {
        assert_ne!(GetWindowDisplayAffinity(hwnd, &raw mut actual_affinity), 0);
    }
    assert_eq!(actual_affinity, WDA_EXCLUDEFROMCAPTURE);

    // First Esc exits fullscreen without closing viewer.
    viewer.send_keydown(VK_ESCAPE);
    let s_after_esc1 = viewer.snapshot();
    assert!(!s_after_esc1.media.fullscreen);
    assert!(!s_after_esc1.closed);
    // SAFETY: Confirms HWND stays alive and capture-protected after exiting fullscreen.
    unsafe {
        assert_ne!(IsWindow(hwnd), 0);
        assert_ne!(GetWindowDisplayAffinity(hwnd, &raw mut actual_affinity), 0);
    }
    assert_eq!(actual_affinity, WDA_EXCLUDEFROMCAPTURE);

    // BTN_CTX_4 also toggles fullscreen cleanly.
    viewer.click_command(viewer_cmd::BTN_CTX_4);
    assert!(viewer.snapshot().media.fullscreen);
    viewer.click_command(viewer_cmd::BTN_CTX_4);
    assert!(!viewer.snapshot().media.fullscreen);

    // 4. Focus loss pauses playback and wipes video frame buffer to 0 bytes; dismiss restores frame.
    viewer.trigger_focus_loss();
    let s_curtain = viewer.snapshot();
    assert!(s_curtain.privacy.curtain_active);
    assert!(!s_curtain.media.media_player.playing);
    assert_eq!(s_curtain.media.media_player.video_frame_bytes, 0);

    viewer.dismiss_curtain();
    let mut s_restored = viewer.snapshot();
    for _ in 0..80 {
        if s_restored.media.media_player.video_frame_bytes == 64 * 48 * 4 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
        viewer.pump_media_timer();
        s_restored = viewer.snapshot();
    }
    assert!(!s_restored.privacy.curtain_active);
    assert_eq!(s_restored.media.media_player.video_frame_bytes, 64 * 48 * 4);

    // 5. Second Esc triggers Panic-Close and wipes all buffers.
    viewer.send_keydown(VK_ESCAPE);
    let s_end = viewer.snapshot();
    assert!(s_end.closed);
    assert_eq!(s_end.media.media_player.video_frame_bytes, 0);
    assert!(!s_end.media.media_player.loaded);
    // SAFETY: Confirms second Esc destroyed `hwnd`.
    unsafe {
        assert_eq!(IsWindow(hwnd), 0);
    }

    // Strictly zero temp/extracted files written to directory.
    let files: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(files.len(), 2, "zero temp media files permitted");
}

#[test]
fn live_viewer_zip_locked_memory_media_and_corrupt_mkv_honest_russian_error() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"blk06c-zip-media-pass";

    let wav = make_test_wav_pcm16(11_025, 600);
    let avi = make_test_uncompressed_avi(32, 32, 6, 6);
    let bundle = build_zip_in_memory(&[("01_alert.wav", &wav), ("02_mini.avi", &avi)], false)
        .expect("build media zip");

    let f_bundle = dir.path().join("media_bundle.zip.enc");
    let f_corrupt_mkv = dir.path().join("unsupported_codec.mkv.enc");
    encrypt_bytes_to_tfs2_atomic(&bundle, &f_bundle, pw, false, None).expect("enc bundle");
    encrypt_bytes_to_tfs2_atomic(
        b"CORRUPT_UNSUPPORTED_MKV_CONTAINER_PAYLOAD_1234567890",
        &f_corrupt_mkv,
        pw,
        false,
        None,
    )
    .expect("enc corrupt mkv");

    // 1. ZIP LockedMemory media (WAV + AVI) and Back-to-Archive RAM wipe.
    let mut cfg = SecureViewerConfig::new(f_bundle, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create zip media viewer");
    assert_eq!(viewer.snapshot().media.mode, ViewerMode::ZipBrowser);

    viewer.open_zip_entry_at(0);
    let s_wav = viewer.snapshot();
    assert_eq!(s_wav.media.mode, ViewerMode::Media);
    assert!(s_wav.media.media_player.loaded);
    assert!(!s_wav.media.media_player.is_streaming_random_access());
    assert!(s_wav.media.media_player.caps.has_audio);

    viewer.click_command(viewer_cmd::BTN_BACK_ARCHIVE);
    let s_back1 = viewer.snapshot();
    assert_eq!(s_back1.media.mode, ViewerMode::ZipBrowser);
    assert!(!s_back1.media.media_player.loaded);

    viewer.open_zip_entry_at(1);
    let s_avi = viewer.snapshot();
    assert_eq!(s_avi.media.mode, ViewerMode::Media);
    assert!(s_avi.media.media_player.caps.has_video);
    assert_eq!(s_avi.media.media_player.video_frame_bytes, 32 * 32 * 4);

    viewer.click_command(viewer_cmd::BTN_BACK_ARCHIVE);
    let s_back2 = viewer.snapshot();
    assert_eq!(s_back2.media.mode, ViewerMode::ZipBrowser);
    assert_eq!(s_back2.media.media_player.video_frame_bytes, 0);
    assert!(!s_back2.media.media_player.loaded);

    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(viewer.snapshot().closed);

    // 2. Corrupt/unsupported .mkv -> honest Russian MF codec error, 0 temp files.
    let mut cfg_mkv =
        SecureViewerConfig::new(f_corrupt_mkv, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg_mkv.show_window = false;
    let v_mkv = SecureViewerWindow::create(cfg_mkv).expect("create corrupt mkv viewer");
    let sm = v_mkv.snapshot();
    assert_eq!(sm.banner_tone, BannerTone::Error);
    assert!(
        sm.banner_text.contains("Windows Media Foundation"),
        "expected honest Russian MF error, got: {}",
        sm.banner_text
    );
    assert!(
        sm.banner_text.contains("MKV"),
        "expected MKV mentioned in error, got: {}",
        sm.banner_text
    );
    assert_eq!(sm.media.media_player.video_frame_bytes, 0);
    v_mkv.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(v_mkv.snapshot().closed);

    let files: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(files.len(), 2, "zero temp files permitted on codec error");
}

fn wait_app_idle(app: &AppWindow) {
    for _ in 0..400 {
        app.pump_pending_messages();
        if let Some(snap) = app.snapshot() {
            if !snap.worker_running {
                return;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("AppWindow worker timed out");
}

#[test]
fn live_d1_sendothersocials_tfs1_viewer_zip_and_app_window_decrypt() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let plain_src = dir.path().join("sos_secret.txt");
    let payload = "SendOtherSocials D1 RAM Viewer & GUI Decrypt Proof 2026";
    fs::write(&plain_src, payload).expect("write plain");

    let sos_enc = dir.path().join("sos_compat.zip");
    let pw = "SosD1LivePass!2026";
    encrypt_file_to_sos_tfs1_compat_atomic(&plain_src, &sos_enc, pw.as_bytes(), false, None)
        .expect("encrypt sos tfs1");

    // 1. Open SendOtherSocials TFS1 directly in SecureViewerWindow -> ZIP browser, authenticated=false.
    let mut cfg = SecureViewerConfig::new(
        sos_enc.clone(),
        LockedBytes::from_slice(pw.as_bytes()),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    cfg.allow_legacy_tfs1 = true;
    let viewer = SecureViewerWindow::create(cfg).expect("open sos tfs1 in viewer");
    let s0 = viewer.snapshot();
    assert!(!s0.authenticated, "legacy SendOtherSocials TFS1 has no MAC");
    assert_eq!(s0.banner_tone, BannerTone::Warning);
    assert_eq!(s0.media.mode, ViewerMode::ZipBrowser);
    assert!(s0.hardening.capture_protected);

    viewer.open_zip_entry_at(0);
    let s_entry = viewer.snapshot();
    assert_eq!(s_entry.media.mode, ViewerMode::Text);
    assert_eq!(viewer.document_text_zeroizing().as_str(), payload);
    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(viewer.snapshot().closed);

    // Zero stray temp files created during viewing.
    let before_dec: Vec<_> = fs::read_dir(dir.path())
        .expect("read_dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(before_dec.len(), 2);

    // 2. Decrypt via live AppWindow into directory (auto-extracts ZIP safely).
    let out_dir = dir.path().join("sos_out");
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");
    app.set_legacy_tfs1_confirm_prompt(Some(Box::new(|_| true)));
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&sos_enc);
    app.set_destination_path(&out_dir);
    app.type_password(pw);
    app.click_control(control_id::BTN_START);
    wait_app_idle(&app);

    let main_snap = app.snapshot().expect("main snap");
    assert_eq!(
        main_snap.banner_tone,
        BannerTone::Warning,
        "legacy SendOtherSocials TFS1 has no MAC and must show honest warning: {}",
        main_snap.banner_text
    );
    assert!(
        main_snap.banner_text.contains("TFS1") && main_snap.banner_text.contains("MAC"),
        "expected honest TFS1 no-MAC notice, got: {}",
        main_snap.banner_text
    );
    assert_eq!(
        fs::read_to_string(out_dir.join("sos_secret.txt")).expect("read extracted"),
        payload
    );
    app.close();
}

#[test]
fn live_d2_pq_companion_window_ssp_viewer_and_app_window_decrypt() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let plain_src = dir.path().join("secret_inner_pq_report_7777.txt");
    let payload = "Post-Quantum ML-KEM-1024 SSP1 Live GUI & RAM Viewer Proof";
    fs::write(&plain_src, payload).expect("write plain");

    // 1. Live CompanionWindow: WDA_EXCLUDEFROMCAPTURE, PQ-B keygen, Protected Clipboard, vault lock.
    let vault_slot: SharedPqVault = std::rc::Rc::new(std::cell::RefCell::new(None));
    let comp = CompanionWindow::create(
        std::rc::Rc::clone(&vault_slot),
        plain_src.clone(),
        ThemeMode::Dark,
        false,
    )
    .expect("create CompanionWindow");
    let c0 = comp.snapshot();
    assert!(
        c0.capture_protected,
        "CompanionWindow must enforce WDA_EXCLUDEFROMCAPTURE"
    );
    assert!(!c0.vault_unlocked);

    comp.click_command(companion_cmd::BTN_GEN_PQB);
    let c1 = comp.snapshot();
    assert!(c1.vault_unlocked);
    assert_eq!(c1.own_key_count, 1);
    assert!(c1
        .primary_pubkey_ascii
        .as_deref()
        .is_some_and(|s| s.starts_with("SOSPK1:")));
    assert!(c1
        .primary_fingerprint_ascii
        .as_deref()
        .is_some_and(|s| s.starts_with("SOSFP1:")));

    // Export encrypted .ssbk, encrypt .ssp, then lock vault and prove wipe.
    let ssbk_path = dir.path().join("vault.ssbk");
    let ssbk_pw = b"SsbkLivePass#2026";
    let ssbk_len =
        export_unlocked_ssbk_vault(&vault_slot, &ssbk_path, ssbk_pw, false).expect("export ssbk");
    assert!(ssbk_len > 64);

    let ssp_path = dir.path().join("outer_pq_container.ssp");
    let recipients = encrypt_file_to_ssp_with_vault(&vault_slot, &plain_src, &ssp_path, false)
        .expect("encrypt ssp");
    assert_eq!(recipients, 1);

    comp.click_command(companion_cmd::BTN_COPY_PUBKEY);
    comp.click_command(companion_cmd::BTN_LOCK_VAULT);
    let c_locked = comp.snapshot();
    assert!(!c_locked.vault_unlocked);
    assert_eq!(c_locked.own_key_count, 0);
    comp.close();

    // 2. Opening .ssp in SecureViewerWindow with locked vault MUST fail cleanly without crash.
    let mut cfg_locked = SecureViewerConfig::new(
        ssp_path.clone(),
        LockedBytes::from_slice(&[]),
        ThemeMode::Dark,
    );
    cfg_locked.show_window = false;
    let v_locked = SecureViewerWindow::create(cfg_locked).expect("open ssp without vault");
    assert_eq!(v_locked.snapshot().banner_tone, BannerTone::Error);
    assert_eq!(v_locked.snapshot().doc.byte_len, 0);
    v_locked.click_command(viewer_cmd::BTN_PANIC_CLOSE);

    // 3. Re-unlock .ssbk strictly into AppWindow's shared RAM vault -> open in SecureViewer & decrypt to disk.
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Dark,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");
    let app_vault = app.pq_vault_slot().expect("app vault slot");
    let (own_cnt, peer_cnt) =
        unlock_ssbk_vault(&app_vault, &ssbk_path, ssbk_pw).expect("unlock ssbk");
    assert_eq!((own_cnt, peer_cnt), (1, 0));

    // Also prove generating a second key in app_vault works seamlessly.
    let _extra = generate_pq_key_in_vault(&app_vault, PqSuite::PqA, "Secondary", None)
        .expect("gen extra pqa");

    app.set_source_path(&ssp_path);
    app.click_control(control_id::BTN_VIEWER);
    app.pump_pending_messages();
    let vsnap = app.viewer_snapshot().expect("ssp viewer snapshot");
    assert!(vsnap.authenticated, "SSP1 must be authenticated");
    // KB-06-R4-03: Outer container name only in ViewerSnapshot & AppWindow::banner_text (never inner SSP1 filename).
    assert_eq!(vsnap.display_name, "outer_pq_container");
    let main_snap = app.snapshot().expect("main app snapshot");
    assert!(
        main_snap.banner_text.contains("outer_pq_container"),
        "expected outer name in main banner: {}",
        main_snap.banner_text
    );
    assert!(
        !main_snap
            .banner_text
            .contains("secret_inner_pq_report_7777"),
        "KB-06-R4-03: decrypted inner SSP1 filename leaked into AppWindow banner_text: {}",
        main_snap.banner_text
    );
    assert_eq!(vsnap.doc.byte_len, payload.len());
    assert!(vsnap.hardening.capture_protected);
    app.close_active_viewer();

    // Decrypt .ssp atomically to disk via AppWindow worker.
    let dec_out = dir.path().join("pq_report_decrypted.txt");
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&ssp_path);
    app.set_destination_path(&dec_out);
    app.click_control(control_id::BTN_START);
    wait_app_idle(&app);

    let snap_done = app.snapshot().expect("snap_done");
    assert_eq!(
        snap_done.banner_tone,
        BannerTone::Success,
        "{}",
        snap_done.banner_text
    );
    assert_eq!(
        fs::read_to_string(&dec_out).expect("read decrypted ssp"),
        payload
    );
    app.close();
}

#[test]
fn live_d3_age_passphrase_and_x25519_viewer_and_app_window_decrypt() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let plain_src = dir.path().join("age_memo.txt");
    let payload = "External age-encryption.org/v1 Live RAM Viewer & GUI Proof";
    fs::write(&plain_src, payload).expect("write plain");

    // 1. Passphrase .age (`MIN_AGE_SCRYPT_WORK_FACTOR = 15` per `CRT-13`).
    let age_pw_path = dir.path().join("age_memo.txt.age");
    let pw = "AgePassphrase!2026";
    let target_pw = AgeEncryptTarget::Passphrase {
        passphrase: pw.as_bytes(),
        work_factor: pccryptor_core::MIN_AGE_SCRYPT_WORK_FACTOR,
    };
    encrypt_age_file_atomic(&plain_src, &age_pw_path, &target_pw, false, false, None)
        .expect("encrypt age passphrase");

    let mut cfg_pw = SecureViewerConfig::new(
        age_pw_path.clone(),
        LockedBytes::from_slice(pw.as_bytes()),
        ThemeMode::Dark,
    );
    cfg_pw.show_window = false;
    let v_pw = SecureViewerWindow::create(cfg_pw).expect("open age pw in viewer");
    let spw = v_pw.snapshot();
    assert!(spw.authenticated);
    assert_eq!(spw.display_name, "age_memo.txt");
    assert_eq!(v_pw.document_text_zeroizing().as_str(), payload);
    v_pw.click_command(viewer_cmd::BTN_PANIC_CLOSE);

    // 2. X25519 .age (ASCII armored) -> open in SecureViewer with AGE-SECRET-KEY-1... AND decrypt via AppWindow.
    let id = AgeX25519Identity::generate().expect("gen x25519");
    let recipient = id.to_recipient();
    let recips = [recipient];
    let age_x_path = dir.path().join("age_x25519.txt.age");
    let target_x = AgeEncryptTarget::X25519(&recips);
    encrypt_age_file_atomic(&plain_src, &age_x_path, &target_x, true, false, None)
        .expect("encrypt age x25519 armored");

    let secret_str = id.to_bech32_zeroizing();
    let mut cfg_x = SecureViewerConfig::new(
        age_x_path.clone(),
        LockedBytes::from_slice(secret_str.as_bytes()),
        ThemeMode::Light,
    );
    cfg_x.show_window = false;
    let v_x = SecureViewerWindow::create(cfg_x).expect("open age x25519 in viewer");
    assert!(v_x.snapshot().authenticated);
    assert_eq!(v_x.document_text_zeroizing().as_str(), payload);
    v_x.click_command(viewer_cmd::BTN_PANIC_CLOSE);

    let dec_out = dir.path().join("age_x25519_out.txt");
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");
    app.click_control(control_id::BTN_MODE_DECRYPT);
    app.set_source_path(&age_x_path);
    app.set_destination_path(&dec_out);
    app.type_password(&secret_str);
    app.click_control(control_id::BTN_START);
    wait_app_idle(&app);

    let snap_x = app.snapshot().expect("snap_x");
    assert_eq!(
        snap_x.banner_tone,
        BannerTone::Success,
        "{}",
        snap_x.banner_text
    );
    assert_eq!(fs::read_to_string(&dec_out).expect("read age out"), payload);
    app.close();
}

#[test]
fn live_kb06_06_10_companion_minimize_clipboard_autoclear_and_oversized_sspk_reject() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let dummy_src = dir.path().join("dummy.txt");
    fs::write(&dummy_src, b"dummy").expect("write dummy");

    // KB-06-06: Oversized (> 1 MiB) .sspk and directory must fail closed without unbounded fs::read.
    let vault_slot: SharedPqVault = std::rc::Rc::new(std::cell::RefCell::new(None));
    let huge_sspk = dir.path().join("huge.sspk");
    fs::write(&huge_sspk, vec![b'Z'; 1_200_000]).expect("write huge sspk");
    assert!(import_peer_sspk_file(&vault_slot, &huge_sspk, "HugePeer").is_err());
    assert!(import_peer_sspk_file(&vault_slot, dir.path(), "DirPeer").is_err());

    // KB-06-10: CompanionWindow SIZE_MINIMIZED wipes locked password field & clipboard receipt auto-clears.
    let comp = CompanionWindow::create(
        std::rc::Rc::clone(&vault_slot),
        dummy_src,
        ThemeMode::Dark,
        false,
    )
    .expect("create CompanionWindow");
    assert!(comp.current_dpi() >= 96);

    comp.type_password("CompSecret-2026!");
    assert_eq!(comp.password_byte_len(), "CompSecret-2026!".len());
    comp.trigger_minimize();
    assert_eq!(
        comp.password_byte_len(),
        0,
        "KB-06-10: SIZE_MINIMIZED must wipe CompanionWindow password buffer"
    );

    comp.click_command(companion_cmd::BTN_GEN_PQB);
    comp.click_command(companion_cmd::BTN_COPY_PUBKEY);
    assert!(
        comp.has_clipboard_receipt(),
        "KB-06-10: CompanionWindow must track Protected Clipboard receipt"
    );
    comp.force_clipboard_timeout_now();
    assert!(
        !comp.has_clipboard_receipt(),
        "KB-06-10: CompanionWindow clipboard receipt must auto-clear on timer expiry"
    );
    comp.close();
}

#[test]
fn live_kb06_12_wm_close_dirty_confirm_deny_and_allow() {
    use std::sync::atomic::AtomicUsize;

    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let enc_path = dir.path().join("dirty_close.txt.tfs2");
    let pw = b"Kb0612DirtyClosePass!";
    encrypt_bytes_to_tfs2_atomic(b"Initial clean text", &enc_path, pw, false, None)
        .expect("encrypt tfs2");

    let allow_discard = Arc::new(AtomicBool::new(false));
    let confirm_calls = Arc::new(AtomicUsize::new(0));
    let allow_cb = Arc::clone(&allow_discard);
    let calls_cb = Arc::clone(&confirm_calls);

    let mut cfg = SecureViewerConfig::new(enc_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(move |_title, _msg| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        allow_cb.load(Ordering::SeqCst)
    }));

    let viewer = SecureViewerWindow::create(cfg).expect("create viewer");
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('!');
    assert!(viewer.snapshot().doc.dirty);

    // 1. User clicks X / Alt+F4 (WM_CLOSE) and cancels discard -> window MUST remain open & dirty.
    viewer.send_wm_close();
    assert_eq!(confirm_calls.load(Ordering::SeqCst), 1);
    assert!(
        !viewer.snapshot().closed,
        "KB-06-12: WM_CLOSE with denied discard must keep dirty viewer open"
    );
    assert!(viewer.document_text_zeroizing().contains('!'));

    // 2. User clicks X / Alt+F4 (WM_CLOSE) and confirms discard -> window closes & scrubs cleanly.
    allow_discard.store(true, Ordering::SeqCst);
    viewer.send_wm_close();
    assert_eq!(confirm_calls.load(Ordering::SeqCst), 2);
    assert!(
        viewer.snapshot().closed,
        "KB-06-12: WM_CLOSE with confirmed discard must close viewer"
    );
}

#[test]
fn live_kb06_r3_modal_input_guard_and_zip_inner_title_non_leak() {
    use std::sync::atomic::AtomicUsize;

    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"Kb06R3ModalAndZipTitlePass!";

    // 1. Modal input guard: WM_KEYDOWN(VK_ESCAPE), WM_CHAR, and WM_LBUTTONDOWN dispatched while
    //    `modal_depth > 0` inside `ask_confirm` MUST be dropped without closing or mutating doc.
    let txt_path = dir.path().join("modal_guard.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"MODAL_BASE", &txt_path, pw, false, None).expect("encrypt txt");

    let hwnd_slot = Arc::new(AtomicUsize::new(0));
    let hwnd_cb = Arc::clone(&hwnd_slot);
    let injected = Arc::new(AtomicBool::new(false));
    let injected_cb = Arc::clone(&injected);
    let allow_close = Arc::new(AtomicBool::new(false));
    let allow_close_cb = Arc::clone(&allow_close);

    let mut cfg = SecureViewerConfig::new(txt_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(move |_title, _msg| {
        if !allow_close_cb.load(Ordering::SeqCst) {
            let raw_hwnd = hwnd_cb.load(Ordering::SeqCst) as HWND;
            assert!(!raw_hwnd.is_null(), "viewer HWND must be registered");
            // SAFETY: Synchronously injects input messages onto the live viewer HWND while `modal_depth > 0`.
            unsafe {
                let _ = SendMessageW(raw_hwnd, WM_KEYDOWN, usize::from(VK_ESCAPE), 0);
                let _ = SendMessageW(raw_hwnd, WM_CHAR, usize::from(b'Z'), 0);
                let _ = SendMessageW(raw_hwnd, WM_LBUTTONDOWN, 0, 0);
            }
            injected_cb.store(true, Ordering::SeqCst);
            false
        } else {
            true
        }
    }));

    let viewer = SecureViewerWindow::create(cfg).expect("create modal guard viewer");
    hwnd_slot.store(viewer.hwnd() as usize, Ordering::SeqCst);
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.send_char('!');
    viewer.send_wm_close();
    assert!(injected.load(Ordering::SeqCst));
    assert!(
        !viewer.snapshot().closed,
        "KB-06-R3-03: VK_ESCAPE during active modal_depth>0 must NOT close viewer"
    );
    assert!(
        !viewer.document_text_zeroizing().contains('Z'),
        "KB-06-R3-03: WM_CHAR during active modal_depth>0 must NOT mutate document"
    );
    allow_close.store(true, Ordering::SeqCst);
    viewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(viewer.snapshot().closed);

    // 2. Decrypted inner ZIP entry name MUST NEVER appear in Win32 window title (`SetWindowTextW`).
    let zip_bytes = build_zip_in_memory(
        &[(
            "secret_dir_2026/inner_canary_file_998877.txt",
            b"ZIP_INNER_PLAINTEXT_CANARY_998877",
        )],
        true,
    )
    .expect("build zip");
    let zip_path = dir.path().join("outer_container.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&zip_bytes, &zip_path, pw, false, None).expect("encrypt zip");

    let mut zcfg = SecureViewerConfig::new(zip_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    zcfg.show_window = false;
    let zviewer = SecureViewerWindow::create(zcfg).expect("create zip viewer");
    assert_eq!(zviewer.snapshot().media.mode, ViewerMode::ZipBrowser);

    // Open the selected inner entry via VK_RETURN.
    zviewer.send_keydown(VK_RETURN);
    let snap = zviewer.snapshot();
    assert_eq!(snap.media.mode, ViewerMode::Text);
    assert_eq!(
        snap.media.zip_viewing_entry.as_deref(),
        Some("secret_dir_2026/inner_canary_file_998877.txt")
    );

    let mut title_buf = [0u16; 512];
    // SAFETY: Queries live window title text into stack buffer.
    let title_len = unsafe {
        GetWindowTextW(
            zviewer.hwnd(),
            title_buf.as_mut_ptr(),
            i32::try_from(title_buf.len()).unwrap_or(512),
        )
    };
    let title =
        String::from_utf16_lossy(&title_buf[..usize::try_from(title_len.max(0)).unwrap_or(0)]);
    assert_eq!(
        title,
        viewer_window_title(active_lang()),
        "CRT5-02: PcCryptorSecView Win32 title must stay strictly static redacted"
    );
    assert!(
        !title.contains("outer_container"),
        "CRT5-02: outer container filename leaked into Win32 window title: {title:?}"
    );
    assert!(
        !title.contains("inner_canary_file_998877"),
        "KB-06-R3-02 / CRT5-02: decrypted inner ZIP entry name leaked into Win32 window title: {title:?}"
    );
    zviewer.click_command(viewer_cmd::BTN_PANIC_CLOSE);
    assert!(zviewer.snapshot().closed);
}

#[test]
fn live_blk07c_viewer_ctrl_g_password_gen_insert_and_protected_clipboard() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"Blk07cViewerPassGen!2026";
    let enc_path = dir.path().join("passgen_note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"Key=", &enc_path, pw, false, None).expect("encrypt tfs2");

    let mut cfg = SecureViewerConfig::new(
        enc_path.clone(),
        LockedBytes::from_slice(pw),
        ThemeMode::Dark,
    );
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create viewer");

    // 1. Open Ctrl+G in read-only mode -> can_insert == false, VirtualLock == true, 0 EDIT controls.
    viewer.click_command(viewer_cmd::BTN_PASSGEN);
    let snap_ro = viewer.snapshot();
    let pg_ro = snap_ro.password_gen.expect("password gen overlay open");
    assert_eq!(pg_ro.length, pccryptor_core::PASSWORD_GEN_DEFAULT_LEN);
    assert!(!pg_ro.can_insert);
    assert!(pg_ro.virtual_locked);
    assert!(pg_ro.entropy_bits >= 100);
    for cls in enumerate_child_class_names(viewer.hwnd()) {
        let low = cls.to_ascii_lowercase();
        assert!(
            !low.contains("edit") && !low.contains("richedit"),
            "forbidden Win32 EDIT/RichEdit with Ctrl+G open: {cls}"
        );
    }

    // Copy to Protected Clipboard & verify auto-clear timer wipes it.
    viewer.password_gen_set_length(28);
    assert_eq!(viewer.snapshot().password_gen.expect("pg").length, 28);
    viewer.password_gen_copy_protected();
    let after_copy = viewer.snapshot();
    assert!(after_copy.password_gen.is_none());
    assert!(after_copy.clipboard.active);
    viewer.force_clipboard_timeout_now();
    assert!(!viewer.snapshot().clipboard.active);

    // 2. Enable Safe TXT Edit mode -> Ctrl+G can_insert == true -> insert into Zeroizing doc -> Ctrl+S.
    viewer.click_command(viewer_cmd::BTN_EDIT);
    viewer.open_password_generator();
    let pg_ed = viewer.snapshot().password_gen.expect("pg in edit mode");
    assert!(pg_ed.can_insert);
    viewer.password_gen_set_length(24);
    viewer.password_gen_insert();

    let after_ins = viewer.snapshot();
    assert!(after_ins.password_gen.is_none());
    assert!(after_ins.doc.dirty);
    let doc_text = viewer.document_text_zeroizing();
    assert_eq!(doc_text.len(), "Key=".len() + 24);
    assert!(doc_text.ends_with("Key="));

    viewer.click_command(viewer_cmd::BTN_SAVE);
    assert!(!viewer.snapshot().doc.dirty);
    viewer.panic_close();

    // Independently verify encrypted TFS2 file on disk contains the inserted CSPRNG password.
    let decrypted =
        pccryptor_core::decrypt_to_zeroizing_vec(&enc_path, pw, 1024 * 1024, None).expect("dec");
    assert_eq!(decrypted.as_bytes(), doc_text.as_bytes());
}

#[test]
fn crt5_02_viewer_title_strictly_static_across_single_file_siblings_and_new_ram_doc() {
    let _guard = WIN32_VIEWER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let read_title = |hwnd: HWND| -> String {
        let mut buf = [0u16; 512];
        // SAFETY: Queries live window title text into stack buffer.
        let n = unsafe {
            GetWindowTextW(
                hwnd,
                buf.as_mut_ptr(),
                i32::try_from(buf.len()).unwrap_or(512),
            )
        };
        String::from_utf16_lossy(&buf[..usize::try_from(n.max(0)).unwrap_or(0)])
    };

    let dir = tempdir().expect("tempdir");
    let pw = b"Crt502StaticViewerTitle#2026";
    let file_a = dir.path().join("top_secret_wallet_seed_alpha.txt.tfs2");
    let file_b = dir.path().join("private_tax_return_beta.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(b"Alpha body", &file_a, pw, false, None).expect("enc A");
    encrypt_bytes_to_tfs2_atomic(b"Beta body", &file_b, pw, false, None).expect("enc B");

    // 1. Single encrypted file + sibling navigation -> Win32 title strictly static, client display_name intact.
    let mut cfg = SecureViewerConfig::new(file_a, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let viewer = SecureViewerWindow::create(cfg).expect("create viewer");
    let expected_viewer_title = viewer_window_title(active_lang());
    let t_a = read_title(viewer.hwnd());
    assert_eq!(t_a, expected_viewer_title);
    assert!(!t_a.contains("top_secret_wallet_seed_alpha"));
    assert_eq!(
        viewer.snapshot().display_name,
        "top_secret_wallet_seed_alpha.txt"
    );

    viewer.click_command(viewer_cmd::BTN_NEXT);
    let t_b = read_title(viewer.hwnd());
    assert_eq!(t_b, expected_viewer_title);
    assert!(!t_b.contains("private_tax_return_beta"));
    assert_eq!(
        viewer.snapshot().display_name,
        "private_tax_return_beta.txt"
    );
    viewer.panic_close();

    // 2. New in-RAM .txt document -> Win32 title strictly static, never leaks target filename.
    let new_path = dir.path().join("unsaved_secret_diary_gamma.txt.tfs2");
    let mut new_cfg =
        SecureViewerConfig::new(new_path, LockedBytes::from_slice(pw), ThemeMode::Light);
    new_cfg.start_in_edit_mode = true;
    new_cfg.show_window = false;
    let new_viewer = SecureViewerWindow::create(new_cfg).expect("create new RAM viewer");
    let t_new = read_title(new_viewer.hwnd());
    assert_eq!(t_new, expected_viewer_title);
    assert!(!t_new.contains("unsaved_secret_diary_gamma"));
    assert_eq!(
        new_viewer.snapshot().display_name,
        "unsaved_secret_diary_gamma.txt"
    );
    new_viewer.panic_close();
}
