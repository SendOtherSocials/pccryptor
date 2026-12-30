//! Live Win32 `SecureExplorerWindow` + `SecureViewerWindow` E2E tests for `BLK-08C`
//! nested encrypted containers (encrypted archives & single encrypted files inside open archives).

use std::fs;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
use pccryptor_core::{
    build_zip_in_memory, encrypt_age_bytes, encrypt_bytes_to_tfs2_atomic,
    encrypt_file_to_sos_tfs1_compat_atomic, encrypt_ssp1_file_atomic, encrypt_ssp1_text,
    encrypt_stream, AgeEncryptTarget, AgeX25519Identity, ArchiveFormat, ContainerKind, ContentKind,
    FileFormat, LockedBytes, PqKeyPair, PqSuite, PqVault, Ssp1EncryptOptions, VaultOwnKey,
    CONTENT_TYPE_FILE, CONTENT_TYPE_TEXT,
};
use pccryptor_gui::explorer_state::{
    ArchiveActionOutcome, ArchiveViewerOpenResult, ExplorerModel, ExtractedViewerPayload,
    SessionKeyring,
};
use pccryptor_gui::explorer_window::{explorer_cmd, SecureExplorerConfig, SecureExplorerWindow};
use pccryptor_gui::state::{BannerTone, ThemeMode};
use pccryptor_gui::viewer_window::{viewer_cmd, ViewerMode};
use tempfile::tempdir;
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GetClassNameW, GetWindowTextW,
};

static NESTED_CONTAINERS_WIN32_LOCK: Mutex<()> = Mutex::new(());

/// Deterministic USTAR `.tar.bz2` containing `notes/bz2_note.txt` with payload
/// `Tar-bz2 deterministic secret привет 2026!`.
const TAR_BZ2_VECTOR: [u8; 168] = [
    0x42, 0x5A, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xE3, 0x84, 0x77, 0x69, 0x00, 0x00,
    0x7F, 0x5F, 0xCA, 0xCA, 0x00, 0x60, 0x03, 0xFF, 0x80, 0x00, 0x01, 0x04, 0x00, 0xFE, 0x23, 0x9E,
    0x50, 0x50, 0x00, 0x12, 0x40, 0xE0, 0x00, 0x18, 0x08, 0x20, 0x00, 0x74, 0x1A, 0x93, 0xF5, 0x53,
    0xF4, 0x8D, 0x13, 0x43, 0x02, 0x7A, 0x8D, 0x06, 0x03, 0x50, 0x69, 0xFA, 0xA0, 0xD1, 0x40, 0x69,
    0xA0, 0x34, 0x00, 0x00, 0x00, 0x0C, 0x1C, 0xF8, 0xCC, 0x02, 0x01, 0xB6, 0x01, 0x00, 0x42, 0x1C,
    0x22, 0x40, 0x38, 0xD0, 0xD1, 0x00, 0x40, 0xC8, 0xF6, 0x55, 0x6F, 0x4A, 0x9B, 0x72, 0x52, 0x48,
    0x24, 0xC0, 0x0F, 0x20, 0x4D, 0xB9, 0xEF, 0x49, 0xB4, 0x73, 0x68, 0x91, 0xCD, 0xAA, 0x56, 0xD2,
    0x65, 0x8C, 0xDA, 0x46, 0xF9, 0x10, 0xAA, 0x1A, 0x6E, 0xE9, 0x76, 0x16, 0x55, 0x1D, 0x91, 0x0B,
    0x70, 0x38, 0xE4, 0x8E, 0xBD, 0x50, 0x64, 0x3B, 0xCE, 0x27, 0xD5, 0xD0, 0x4E, 0x30, 0x31, 0x1D,
    0x35, 0xA2, 0x01, 0x42, 0x81, 0xFB, 0x6D, 0xB9, 0x2A, 0xF8, 0x63, 0x18, 0x07, 0xF1, 0x77, 0x24,
    0x53, 0x85, 0x09, 0x0E, 0x38, 0x47, 0x76, 0x90,
];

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

fn assert_zero_win32_edit_controls(parent: HWND) {
    let mut classes: Vec<String> = Vec::new();
    // SAFETY: `classes` lives on the stack for the duration of synchronous `EnumChildWindows`.
    unsafe {
        let _ = EnumChildWindows(
            parent,
            Some(collect_child_classes),
            (&raw mut classes) as LPARAM,
        );
    }
    for cls in &classes {
        let low = cls.to_ascii_lowercase();
        assert!(
            !low.contains("edit") && !low.contains("richedit"),
            "FORBIDDEN Win32 EDIT/RichEdit child control: {cls}"
        );
    }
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

fn encrypt_mem(plain: &[u8], pw: &[u8], fmt: FileFormat) -> Vec<u8> {
    let mut cur = Cursor::new(plain);
    let mut out = Vec::new();
    encrypt_stream(
        &mut cur,
        &mut out,
        pw,
        plain.len() as u64,
        fmt,
        None,
        |_, _| {},
    )
    .expect("encrypt mem");
    out
}

fn encode_test_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
    let img = RgbaImage::from_pixel(w, h, Rgba(rgba));
    let mut out = Cursor::new(Vec::new());
    DynamicImage::ImageRgba8(img)
        .write_to(&mut out, ImageFormat::Png)
        .expect("encode png");
    out.into_inner()
}

fn find_row(explorer: &SecureExplorerWindow, needle: &str) -> usize {
    let names = explorer.row_display_names_zeroizing();
    names
        .iter()
        .position(|n| n.as_str() == needle)
        .unwrap_or_else(|| {
            let list: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
            panic!("row `{needle}` not found in {list:?}");
        })
}

fn make_pq_vault_and_card() -> (Arc<PqVault>, pccryptor_core::PublicKeyCard) {
    let kp = PqKeyPair::generate(PqSuite::PqB).expect("keygen pqb");
    let card = kp.public_card().clone();
    let mut vault = PqVault::default();
    vault.own_keys.push(VaultOwnKey {
        alias: String::from("LiveNestedContainers"),
        created_at_epoch_ms: 1_798_122_620_000,
        keypair: kp,
    });
    (Arc::new(vault), card)
}

#[test]
fn live_blk08c_nested_containers_archives_all_formats_badges_readonly_and_ram_wipe() {
    let _guard = NESTED_CONTAINERS_WIN32_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw_outer = b"LiveNestedOuter#2026";
    let pw_distinct = "LiveNestedDistinct!99";
    let (pq_vault, pq_card) = make_pq_vault_and_card();

    // 1. Same-password nested TFS2 ZIP (Store inside outer ZIP -> zero-copy SecureTfsStreamReader!)
    let inner_same_zip = build_zip_in_memory(
        &[("super_secret_nested_name_777.txt", b"SAME_PW_NESTED_ZIP_OK")],
        true,
    )
    .expect("same zip");
    let enc_same_tfs2 = encrypt_mem(&inner_same_zip, pw_outer, FileFormat::Tfs2);

    // 2. Distinct-password nested TFS2 ZIP (must open custom DIB PasswordPromptOverlay!)
    let inner_other_zip = build_zip_in_memory(
        &[("other_vault_secret.txt", b"DISTINCT_PW_NESTED_ZIP_OK")],
        true,
    )
    .expect("other zip");
    let enc_other_tfs2 = encrypt_mem(&inner_other_zip, pw_distinct.as_bytes(), FileFormat::Tfs2);

    // 3. Nested `.tar.bz2.tfs2`
    let enc_tbz2 = encrypt_mem(&TAR_BZ2_VECTOR, pw_outer, FileFormat::Tfs2);

    // 4. Nested PcCryptor `TFS1` (must show persistent Russian TFS1 no-MAC warning banner!)
    let inner_tfs1_zip = build_zip_in_memory(&[("legacy_doc.txt", b"LEGACY_TFS1_NESTED_OK")], true)
        .expect("tfs1 zip");
    let enc_tfs1 = encrypt_mem(&inner_tfs1_zip, pw_outer, FileFormat::Tfs1);

    // 5. Nested SendOtherSocials legacy `TFS1` (`inner_sos.zip`)
    let sos_src = dir.path().join("sos_payload.txt");
    fs::write(&sos_src, b"SOS_TFS1_NESTED_OK").expect("write sos src");
    let sos_tmp = dir.path().join("tmp_sos.zip");
    encrypt_file_to_sos_tfs1_compat_atomic(&sos_src, &sos_tmp, pw_outer, true, None)
        .expect("enc sos");
    let enc_sos = fs::read(&sos_tmp).expect("read sos");

    // 6. Nested `.ssp` (PQ-B wrapping a ZIP — must auto-promote onto NestedArchiveStack!)
    let ssp_zip_path = dir.path().join("ssp_inner.zip");
    fs::write(
        &ssp_zip_path,
        build_zip_in_memory(&[("pq_entry.txt", b"SSP1_PQB_NESTED_ARCHIVE_OK")], true)
            .expect("ssp zip"),
    )
    .expect("write ssp zip");
    let ssp_out_path = dir.path().join("tmp_inner.ssp");
    let ssp_opts = Ssp1EncryptOptions {
        recipients: &[&pq_card],
        content_type: CONTENT_TYPE_FILE,
        include_recipient_hint: true,
        filename: "ssp_inner.zip",
        mime_type: "application/zip",
        overwrite: true,
    };
    encrypt_ssp1_file_atomic(&ssp_zip_path, &ssp_out_path, &ssp_opts, None).expect("enc ssp");
    let enc_ssp = fs::read(&ssp_out_path).expect("read ssp");

    // 7. Nested `.zip.age` (passphrase)
    let age_zip =
        build_zip_in_memory(&[("age_entry.txt", b"AGE_NESTED_ARCHIVE_OK")], true).expect("age zip");
    let enc_age = encrypt_age_bytes(
        &age_zip,
        &AgeEncryptTarget::Passphrase {
            passphrase: pw_outer,
            work_factor: pccryptor_core::MIN_AGE_SCRYPT_WORK_FACTOR,
        },
        false,
    )
    .expect("enc age");

    // 8. Extensionless `secret_blob` (TFS2 wrapping a ZIP — magic-detected auto-promotion!)
    let extless_zip =
        build_zip_in_memory(&[("magic_entry.txt", b"EXTLESS_MAGIC_ARCHIVE_OK")], true)
            .expect("extless zip");
    let enc_extless = encrypt_mem(&extless_zip, pw_outer, FileFormat::Tfs2);

    // 9. Negative: tampered inner TFS2 (1 bit flipped) & nested `.rar.tfs2`
    let mut tampered_tfs2 = enc_same_tfs2.clone();
    let flip_pos = tampered_tfs2.len() - 40;
    tampered_tfs2[flip_pos] ^= 0xFF;
    let enc_rar = encrypt_mem(
        b"Rar!\x1A\x07\x01\x00nested-rar",
        pw_outer,
        FileFormat::Tfs2,
    );

    let outer_zip = build_zip_in_memory(
        &[
            ("01_same.zip.tfs2", enc_same_tfs2.as_slice()),
            ("02_other.zip.tfs2", enc_other_tfs2.as_slice()),
            ("03_archive.tar.bz2.tfs2", enc_tbz2.as_slice()),
            ("04_legacy.zip.tfs1", enc_tfs1.as_slice()),
            ("05_sos_bundle.zip", enc_sos.as_slice()),
            ("06_pq_vault.ssp", enc_ssp.as_slice()),
            ("07_age_vault.zip.age", enc_age.as_slice()),
            ("08_secret_blob", enc_extless.as_slice()),
            ("09_tampered.zip.tfs2", tampered_tfs2.as_slice()),
            ("10_nested.rar.tfs2", enc_rar.as_slice()),
        ],
        false,
    )
    .expect("outer zip");
    let outer_path = dir.path().join("outer_nested_containers.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&outer_zip, &outer_path, pw_outer, false, None)
        .expect("encrypt outer");

    let mut cfg = SecureExplorerConfig::new(
        outer_path,
        LockedBytes::from_slice(pw_outer),
        ThemeMode::Dark,
    );
    cfg.pq_vault = Some(pq_vault);
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(|_, _| true));
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");
    assert_zero_win32_edit_controls(explorer.hwnd());

    // Verify container badges for nested encrypted entries!
    let badges = explorer.row_format_badges();
    assert_eq!(badges[find_row(&explorer, "01_same.zip.tfs2")], "TFS2 ✓");
    assert_eq!(badges[find_row(&explorer, "04_legacy.zip.tfs1")], "TFS1 !");
    assert_eq!(badges[find_row(&explorer, "06_pq_vault.ssp")], "SSP1 PQ");
    assert_eq!(badges[find_row(&explorer, "07_age_vault.zip.age")], "AGE ✓");

    // 1. 1-click open `01_same.zip.tfs2` -> depth 1, zero title leak, view entry read-only, nested edit blocked!
    explorer.activate_row(find_row(&explorer, "01_same.zip.tfs2"));
    let s1 = explorer.snapshot();
    assert_eq!(s1.view.archive_nesting_depth, 1);
    assert_eq!(s1.view.archive_format, Some(ArchiveFormat::Zip));
    assert!(!read_window_title(explorer.hwnd()).contains("super_secret_nested_name_777"));
    assert!(!read_window_title(explorer.hwnd()).contains("01_same.zip.tfs2"));

    // Read-only enforcement at depth > 0: BTN_NEW_TXT, BTN_DELETE, BTN_RENAME must NOT open mutations!
    explorer.click_command(explorer_cmd::BTN_NEW_TXT);
    assert!(!explorer.snapshot().overlay.text_input_open);
    explorer.click_command(explorer_cmd::BTN_DELETE);
    assert!(!explorer.snapshot().overlay.delete_confirm_open);
    explorer.rename_selected("hacked.txt");
    assert_eq!(explorer.snapshot().banner_tone, BannerTone::Error);

    // View nested file -> read-only (BTN_EDIT blocked, 0 inner filename in Viewer title)
    explorer.activate_row(0);
    let v1 = explorer.viewer_snapshot().expect("nested viewer open");
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("v1 text")
            .as_str(),
        "SAME_PW_NESTED_ZIP_OK"
    );
    assert!(!v1.display_name.contains("super_secret_nested_name_777"));
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    assert!(
        !explorer
            .viewer_snapshot()
            .expect("v1 after edit")
            .doc
            .edit_mode
    );
    explorer.close_active_viewer();

    // Up pops nested frame & wipes RAM completely.
    explorer.click_command(explorer_cmd::BTN_UP);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().view.ram_budget_used_bytes, 0);

    // 2. Distinct-password `02_other.zip.tfs2` -> triggers custom DIB PasswordPromptOverlay (0 Win32 EDIT)!
    explorer.activate_row(find_row(&explorer, "02_other.zip.tfs2"));
    assert!(explorer.snapshot().session.password_prompt_open);
    assert_zero_win32_edit_controls(explorer.hwnd());
    // Wrong explicit password -> explicit error, depth stays 0!
    explorer.submit_password_prompt("WRONG_INNER_PW", false);
    assert!(!explorer.snapshot().session.password_prompt_open);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().banner_tone, BannerTone::Error);

    // Retry with right password + remember in session keyring -> opens cleanly!
    explorer.activate_row(find_row(&explorer, "02_other.zip.tfs2"));
    assert!(explorer.snapshot().session.password_prompt_open);
    explorer.submit_password_prompt(pw_distinct, true);
    let s2 = explorer.snapshot();
    assert_eq!(s2.view.archive_nesting_depth, 1);
    assert_eq!(s2.session.keyring.secondary_count, 1);
    explorer.activate_row(0);
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("v2 text")
            .as_str(),
        "DISTINCT_PW_NESTED_ZIP_OK"
    );
    explorer.close_active_viewer();
    explorer.click_command(explorer_cmd::BTN_BACK);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().view.ram_budget_used_bytes, 0);

    // 3. Nested `.tar.bz2.tfs2`
    explorer.activate_row(find_row(&explorer, "03_archive.tar.bz2.tfs2"));
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 1);
    assert_eq!(
        explorer.snapshot().view.archive_format,
        Some(ArchiveFormat::TarBz2)
    );
    explorer.click_command(explorer_cmd::BTN_UP);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().view.ram_budget_used_bytes, 0);

    // 4. Nested `04_legacy.zip.tfs1` -> MUST display persistent Russian TFS1 no-MAC Warning banner!
    explorer.activate_row(find_row(&explorer, "04_legacy.zip.tfs1"));
    let s4 = explorer.snapshot();
    assert_eq!(s4.view.archive_nesting_depth, 1);
    assert_eq!(s4.banner_tone, BannerTone::Warning);
    assert!(
        s4.banner_text.contains("TFS1") || s4.banner_text.contains("MAC"),
        "expected persistent TFS1 no-MAC banner, got: {}",
        s4.banner_text
    );
    explorer.activate_row(0);
    let v4 = explorer.viewer_snapshot().expect("nested tfs1 viewer");
    assert!(
        !v4.authenticated,
        "KB-08-02: nested TFS1 viewer must report authenticated=false"
    );
    assert_eq!(v4.container_kind, Some(ContainerKind::Tfs1));
    assert_eq!(
        v4.banner_tone,
        BannerTone::Warning,
        "KB-08-02: nested TFS1 viewer must show Warning banner, got: {:?}",
        v4.banner_text
    );
    assert!(
        v4.banner_text.contains("TFS1") || v4.banner_text.contains("MAC"),
        "KB-08-02: expected TFS1 no-MAC warning in Viewer, got: {}",
        v4.banner_text
    );
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("tfs1 text")
            .as_str(),
        "LEGACY_TFS1_NESTED_OK"
    );
    explorer.close_active_viewer();
    explorer.click_command(explorer_cmd::BTN_UP);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);

    // 5. Nested `05_sos_bundle.zip` (`SendOtherSocials` `TFS1` -> persistent no-MAC banner!)
    explorer.activate_row(find_row(&explorer, "05_sos_bundle.zip"));
    let s5 = explorer.snapshot();
    assert_eq!(s5.view.archive_nesting_depth, 1);
    assert_eq!(s5.banner_tone, BannerTone::Warning);
    assert!(s5.banner_text.contains("TFS1") || s5.banner_text.contains("MAC"));
    explorer.activate_row(0);
    let v5 = explorer.viewer_snapshot().expect("nested sos viewer");
    assert!(
        !v5.authenticated,
        "KB-08-02: nested SosTfs1 viewer must report authenticated=false"
    );
    assert_eq!(v5.container_kind, Some(ContainerKind::SosTfs1));
    assert_eq!(
        v5.banner_tone,
        BannerTone::Warning,
        "KB-08-02: nested SosTfs1 viewer must show Warning banner, got: {:?}",
        v5.banner_text
    );
    assert!(
        v5.banner_text.contains("TFS1") || v5.banner_text.contains("MAC"),
        "KB-08-02: expected SosTfs1 no-MAC warning in Viewer, got: {}",
        v5.banner_text
    );
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("sos text")
            .as_str(),
        "SOS_TFS1_NESTED_OK"
    );
    explorer.close_active_viewer();
    explorer.click_command(explorer_cmd::BTN_UP);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().view.ram_budget_used_bytes, 0);

    // 6. Nested `06_pq_vault.ssp` -> transparent PQ-B auto-promotion onto NestedArchiveStack!
    explorer.activate_row(find_row(&explorer, "06_pq_vault.ssp"));
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 1);
    assert_eq!(
        explorer.snapshot().view.archive_format,
        Some(ArchiveFormat::Zip)
    );
    explorer.activate_row(0);
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("ssp text")
            .as_str(),
        "SSP1_PQB_NESTED_ARCHIVE_OK"
    );
    explorer.close_active_viewer();
    explorer.click_command(explorer_cmd::BTN_UP);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().view.ram_budget_used_bytes, 0);

    // 7. Nested `07_age_vault.zip.age`
    explorer.activate_row(find_row(&explorer, "07_age_vault.zip.age"));
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 1);
    explorer.activate_row(0);
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("age text")
            .as_str(),
        "AGE_NESTED_ARCHIVE_OK"
    );
    explorer.close_active_viewer();
    explorer.click_command(explorer_cmd::BTN_UP);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().view.ram_budget_used_bytes, 0);

    // 8. Extensionless `08_secret_blob` -> magic-detected transparent archive promotion!
    explorer.activate_row(find_row(&explorer, "08_secret_blob"));
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 1);
    explorer.activate_row(0);
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("extless text")
            .as_str(),
        "EXTLESS_MAGIC_ARCHIVE_OK"
    );
    explorer.close_active_viewer();
    explorer.click_command(explorer_cmd::BTN_UP);
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().view.ram_budget_used_bytes, 0);

    // 9. Negative: tampered inner TFS2 rejected BEFORE parse; nested `.rar.tfs2` honest rejection!
    explorer.activate_row(find_row(&explorer, "09_tampered.zip.tfs2"));
    // Tampered Store TFS2 fails HMAC with session password -> prompts for another password; submitting
    // session password explicitly MUST reject with Error and keep depth == 0!
    if explorer.snapshot().session.password_prompt_open {
        explorer.submit_password_prompt("LiveNestedOuter#2026", false);
    }
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().banner_tone, BannerTone::Error);

    explorer.activate_row(find_row(&explorer, "10_nested.rar.tfs2"));
    assert_eq!(explorer.snapshot().view.archive_nesting_depth, 0);
    assert_eq!(explorer.snapshot().banner_tone, BannerTone::Error);
    assert!(explorer.snapshot().banner_text.contains(".rar"));

    // 10. Lock session wipes everything!
    explorer.click_command(explorer_cmd::BTN_LOCK_SESSION);
    let locked = explorer.snapshot();
    assert!(locked.session.keyring.locked);
    assert!(!locked.view.in_archive);
    assert_eq!(locked.view.ram_budget_used_bytes, 0);
    explorer.panic_close();
}

#[test]
fn live_blk08c_nested_containers_single_encrypted_files_viewer_symmetry_and_readonly_guard() {
    let _guard = NESTED_CONTAINERS_WIN32_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw_outer = b"SingleSymmetryOuter#2026";
    let pw_distinct = "SingleSymmetryDistinct!77";
    let (pq_vault, pq_card) = make_pq_vault_and_card();

    let png_bytes = encode_test_png(32, 24, [15, 190, 95, 255]);
    let enc_txt_same = encrypt_mem(b"SINGLE_TFS2_SAME_PW", pw_outer, FileFormat::Tfs2);
    let enc_txt_dist = encrypt_mem(
        b"SINGLE_TFS2_DISTINCT_PW",
        pw_distinct.as_bytes(),
        FileFormat::Tfs2,
    );
    let enc_png = encrypt_mem(&png_bytes, pw_outer, FileFormat::Tfs2);
    let enc_tfs1 = encrypt_mem(b"SINGLE_LEGACY_TFS1_NOTE", pw_outer, FileFormat::Tfs1);
    let enc_ssp = encrypt_ssp1_text(&pq_card, "SINGLE_SSP1_PQB_NOTE", CONTENT_TYPE_TEXT, true, 0)
        .expect("enc ssp text");
    let enc_age = encrypt_age_bytes(
        b"SINGLE_AGE_PASSPHRASE_NOTE",
        &AgeEncryptTarget::Passphrase {
            passphrase: pw_outer,
            work_factor: pccryptor_core::MIN_AGE_SCRYPT_WORK_FACTOR,
        },
        false,
    )
    .expect("enc age text");
    let age_id = AgeX25519Identity::generate().expect("age id");
    let age_rec = age_id.to_recipient();
    let age_id_str = age_id.to_bech32_zeroizing();
    let enc_age_x = encrypt_age_bytes(
        b"SINGLE_AGE_X25519_NOTE",
        &AgeEncryptTarget::X25519(&[age_rec]),
        true,
    )
    .expect("enc age x");
    let enc_extless = encrypt_mem(b"SINGLE_EXTLESS_MAGIC_TEXT", pw_outer, FileFormat::Tfs2);
    let mut enc_tampered = enc_txt_same.clone();
    let flip = enc_tampered.len() - 40;
    enc_tampered[flip] ^= 0x55;

    let vault_zip = build_zip_in_memory(
        &[
            ("01_plain.txt", b"EDITABLE_PLAIN_IN_TFS2_ZIP"),
            ("02_secret.txt.tfs2", enc_txt_same.as_slice()),
            ("03_distinct.txt.tfs2", enc_txt_dist.as_slice()),
            ("04_photo.png.tfs2", enc_png.as_slice()),
            ("05_legacy.txt.tfs1", enc_tfs1.as_slice()),
            ("06_note.ssp", enc_ssp.as_slice()),
            ("07_memo.txt.age", enc_age.as_slice()),
            ("08_x_memo.txt.age", enc_age_x.as_slice()),
            ("09_extless_secret", enc_extless.as_slice()),
            ("10_tampered.txt.tfs2", enc_tampered.as_slice()),
        ],
        true,
    )
    .expect("vault zip");
    let vault_path = dir.path().join("editable_root_vault.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&vault_zip, &vault_path, pw_outer, false, None)
        .expect("encrypt root vault");
    let original_vault_bytes = fs::read(&vault_path).expect("read original vault");

    let mut cfg = SecureExplorerConfig::new(
        vault_path.clone(),
        LockedBytes::from_slice(pw_outer),
        ThemeMode::Light,
    );
    cfg.pq_vault = Some(pq_vault);
    cfg.show_window = false;
    cfg.confirm_prompt = Some(Box::new(|_, _| true));
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    // 1. Open `01_plain.txt` (editable!), enter edit mode, then step NEXT -> `02_secret.txt.tfs2`
    //    MUST immediately disable edit mode so ciphertext is NEVER overwritten!
    explorer.activate_row(find_row(&explorer, "01_plain.txt"));
    let _v_plain = explorer.viewer_snapshot().expect("plain viewer");
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    assert!(explorer.viewer_snapshot().expect("edit on").doc.edit_mode);
    explorer.viewer_click_command(viewer_cmd::BTN_NEXT);
    let v_sec = explorer
        .viewer_snapshot()
        .expect("stepped to secret.txt.tfs2");
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("sec text")
            .as_str(),
        "SINGLE_TFS2_SAME_PW"
    );
    assert!(
        !v_sec.doc.edit_mode,
        "edit mode MUST be forcefully exited on nested encrypted file!"
    );
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    assert!(
        !explorer
            .viewer_snapshot()
            .expect("edit blocked")
            .doc
            .edit_mode,
        "BTN_EDIT must remain blocked on nested encrypted file!"
    );
    explorer.close_active_viewer();

    // 2. Open `02_secret.txt.tfs2` directly -> read-only (`saver = None`), 0 title leak!
    explorer.activate_row(find_row(&explorer, "02_secret.txt.tfs2"));
    let v_direct = explorer.viewer_snapshot().expect("direct tfs2");
    assert!(!v_direct.display_name.contains("02_secret"));
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    assert!(
        !explorer
            .viewer_snapshot()
            .expect("direct edit blocked")
            .doc
            .edit_mode
    );
    explorer.close_active_viewer();

    // 3. Distinct-password `03_distinct.txt.tfs2` -> custom DIB password prompt -> decrypts read-only!
    explorer.activate_row(find_row(&explorer, "03_distinct.txt.tfs2"));
    assert!(explorer.snapshot().session.password_prompt_open);
    explorer.submit_password_prompt(pw_distinct, false);
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("distinct single text")
            .as_str(),
        "SINGLE_TFS2_DISTINCT_PW"
    );
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    assert!(!explorer.viewer_snapshot().expect("v dist").doc.edit_mode);
    explorer.close_active_viewer();

    // 4. `04_photo.png.tfs2` -> ViewerMode::Image (32x24)!
    explorer.activate_row(find_row(&explorer, "04_photo.png.tfs2"));
    let v_img = explorer.viewer_snapshot().expect("photo viewer");
    assert_eq!(v_img.media.mode, ViewerMode::Image);
    assert_eq!(v_img.media.image_dims, (32, 24));
    explorer.close_active_viewer();

    // 5. `05_legacy.txt.tfs1` -> decrypts AND displays TFS1 no-MAC Warning banner + authenticated=false!
    explorer.activate_row(find_row(&explorer, "05_legacy.txt.tfs1"));
    let v_tfs1 = explorer.viewer_snapshot().expect("tfs1 viewer");
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("tfs1 single")
            .as_str(),
        "SINGLE_LEGACY_TFS1_NOTE"
    );
    assert!(
        !v_tfs1.authenticated,
        "KB-08-02: single unwrapped TFS1 entry must report authenticated=false"
    );
    assert_eq!(v_tfs1.container_kind, Some(ContainerKind::Tfs1));
    assert_eq!(v_tfs1.banner_tone, BannerTone::Warning);
    assert!(
        v_tfs1.banner_text.contains("TFS1") || v_tfs1.banner_text.contains("MAC"),
        "expected TFS1 no-MAC warning in Viewer, got: {}",
        v_tfs1.banner_text
    );
    // Stepping Next to `06_note.ssp` MUST refresh ViewerState back to SSP1 authenticated=true!
    explorer.viewer_click_command(viewer_cmd::BTN_NEXT);
    let v_step_ssp = explorer.viewer_snapshot().expect("stepped to ssp");
    assert!(v_step_ssp.authenticated);
    assert_eq!(v_step_ssp.container_kind, Some(ContainerKind::Ssp1));
    assert_eq!(v_step_ssp.banner_tone, BannerTone::Success);
    // Stepping Prev back to `05_legacy.txt.tfs1` MUST restore TFS1 Warning + authenticated=false!
    explorer.viewer_click_command(viewer_cmd::BTN_PREV);
    let v_back_tfs1 = explorer.viewer_snapshot().expect("back to tfs1");
    assert!(!v_back_tfs1.authenticated);
    assert_eq!(v_back_tfs1.container_kind, Some(ContainerKind::Tfs1));
    assert_eq!(v_back_tfs1.banner_tone, BannerTone::Warning);
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    assert!(
        !explorer
            .viewer_snapshot()
            .expect("tfs1 edit blocked")
            .doc
            .edit_mode
    );
    explorer.close_active_viewer();

    // 6. `06_note.ssp` (PQ-B via pq_vault)
    explorer.activate_row(find_row(&explorer, "06_note.ssp"));
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("ssp single")
            .as_str(),
        "SINGLE_SSP1_PQB_NOTE"
    );
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    assert!(!explorer.viewer_snapshot().expect("v ssp").doc.edit_mode);
    explorer.close_active_viewer();

    // 7. `07_memo.txt.age` (passphrase) & `08_x_memo.txt.age` (X25519 via prompt!)
    explorer.activate_row(find_row(&explorer, "07_memo.txt.age"));
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("age single")
            .as_str(),
        "SINGLE_AGE_PASSPHRASE_NOTE"
    );
    explorer.close_active_viewer();

    explorer.activate_row(find_row(&explorer, "08_x_memo.txt.age"));
    assert!(explorer.snapshot().session.password_prompt_open);
    explorer.submit_password_prompt(&age_id_str, false);
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("age x single")
            .as_str(),
        "SINGLE_AGE_X25519_NOTE"
    );
    explorer.close_active_viewer();

    // 8. `09_extless_secret` (extensionless magic-detected TFS2 text, read-only!)
    explorer.activate_row(find_row(&explorer, "09_extless_secret"));
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("extless single")
            .as_str(),
        "SINGLE_EXTLESS_MAGIC_TEXT"
    );
    explorer.viewer_click_command(viewer_cmd::BTN_EDIT);
    assert!(!explorer.viewer_snapshot().expect("v extless").doc.edit_mode);
    explorer.close_active_viewer();

    // 9. `10_tampered.txt.tfs2` -> rejected with Error banner, Viewer NOT opened!
    explorer.activate_row(find_row(&explorer, "10_tampered.txt.tfs2"));
    if explorer.snapshot().session.password_prompt_open {
        explorer.submit_password_prompt("SingleSymmetryOuter#2026", false);
    }
    assert!(!explorer.snapshot().has_active_viewer);
    assert_eq!(explorer.snapshot().banner_tone, BannerTone::Error);

    // Original vault on disk MUST be 100% untouched (0 bytes modified)!
    assert_eq!(
        fs::read(&vault_path).expect("re-read vault"),
        original_vault_bytes
    );
    explorer.panic_close();

    // 10. Live Win32 depth > 3 guard (`l0 -> l1 -> l2 -> l3 -> l4.zip.tfs2` rejected at depth 4!)
    let l4 = encrypt_mem(
        &build_zip_in_memory(&[("too_deep.txt", b"NO")], true).expect("l4"),
        pw_outer,
        FileFormat::Tfs2,
    );
    let l3 = encrypt_mem(
        &build_zip_in_memory(&[("l4.zip.tfs2", l4.as_slice())], true).expect("l3"),
        pw_outer,
        FileFormat::Tfs2,
    );
    let l2 = encrypt_mem(
        &build_zip_in_memory(&[("l3.zip.tfs2", l3.as_slice())], true).expect("l2"),
        pw_outer,
        FileFormat::Tfs2,
    );
    let l1 = encrypt_mem(
        &build_zip_in_memory(&[("l2.zip.tfs2", l2.as_slice())], true).expect("l1"),
        pw_outer,
        FileFormat::Tfs2,
    );
    let l0_zip = build_zip_in_memory(&[("l1.zip.tfs2", l1.as_slice())], true).expect("l0");
    let l0_path = dir.path().join("depth_root.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&l0_zip, &l0_path, pw_outer, false, None).expect("enc l0");

    let mut cfg_d =
        SecureExplorerConfig::new(l0_path, LockedBytes::from_slice(pw_outer), ThemeMode::Dark);
    cfg_d.show_window = false;
    let exp_d = SecureExplorerWindow::create(cfg_d).expect("create depth explorer");
    for expected_depth in 1..=3 {
        exp_d.activate_row(0);
        assert_eq!(exp_d.snapshot().view.archive_nesting_depth, expected_depth);
    }
    // Depth 4 MUST fail cleanly and keep depth == 3!
    exp_d.activate_row(0);
    assert_eq!(exp_d.snapshot().view.archive_nesting_depth, 3);
    assert_eq!(exp_d.snapshot().banner_tone, BannerTone::Error);
    exp_d.panic_close();
}

fn build_minimal_wav_pcm(sample_count: usize) -> Vec<u8> {
    let data_bytes = (sample_count * 2) as u32;
    let riff_size = 36u32 + data_bytes;
    let mut wav = Vec::with_capacity(44 + data_bytes as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes()); // PCM fmt chunk size
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&8_000u32.to_le_bytes()); // 8 kHz
    wav.extend_from_slice(&16_000u32.to_le_bytes()); // byte rate
    wav.extend_from_slice(&2u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    wav.resize(44 + data_bytes as usize, 0u8);
    wav
}

#[test]
fn live_blk08_kb0801_corrupted_suffixed_containers_fail_closed() {
    let _guard = NESTED_CONTAINERS_WIN32_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = tempdir().expect("tempdir");
    let pw = b"Kb0801FailClosed#2026";
    let valid_tfs2 = encrypt_mem(b"VALID_SECRET_PAYLOAD", pw, FileFormat::Tfs2);
    let mut corrupt_ver_tfs2 = valid_tfs2.clone();
    corrupt_ver_tfs2[4] = 0x02;
    let trunc_tfs2 = valid_tfs2[..valid_tfs2.len() - 1].to_vec();

    let valid_zip_tfs2 = encrypt_mem(
        &build_zip_in_memory(&[("inner.txt", b"ZIP_INNER")], true).expect("inner zip"),
        pw,
        FileFormat::Tfs2,
    );
    let mut corrupt_ver_zip_tfs2 = valid_zip_tfs2.clone();
    corrupt_ver_zip_tfs2[4] = 0x02;
    let trunc_zip_tfs2 = valid_zip_tfs2[..valid_zip_tfs2.len() - 1].to_vec();

    let wav_bytes = build_minimal_wav_pcm(400);
    let valid_wav_tfs2 = encrypt_mem(&wav_bytes, pw, FileFormat::Tfs2);
    let mut corrupt_ver_wav_tfs2 = valid_wav_tfs2.clone();
    corrupt_ver_wav_tfs2[4] = 0x02;
    let trunc_wav_tfs2 = valid_wav_tfs2[..valid_wav_tfs2.len() - 1].to_vec();

    let corrupt_age_bin = b"age-encryption.org/v99\n-> scrypt bad\n--- bad\nciphertext".to_vec();
    let corrupt_age_armor =
        b"-----BEGIN CORRUPTED AGE FILE-----\nYWJjZGVm\n-----END CORRUPTED AGE FILE-----\n"
            .to_vec();
    let corrupt_ssp_ver =
        b"SSP1\x09corrupted_ssp_version_bytes_payload_padding_12345678901234567890123456".to_vec();
    let plain_tfs2_prefix_txt = b"TFS2 specification notes and plain documentation\n".to_vec();

    // Store (compress=false) so both Store-media AND general archive-entry paths are exercised!
    let outer_zip = build_zip_in_memory(
        &[
            ("01_corrupt_ver.txt.tfs2", corrupt_ver_tfs2.as_slice()),
            ("02_trunc.txt.tfs2", trunc_tfs2.as_slice()),
            ("03_corrupt_hdr.txt.age", corrupt_age_bin.as_slice()),
            ("04_corrupt_armor.txt.age", corrupt_age_armor.as_slice()),
            ("05_corrupt_ver.ssp", corrupt_ssp_ver.as_slice()),
            ("06_corrupt_ver.zip.tfs2", corrupt_ver_zip_tfs2.as_slice()),
            ("07_trunc.zip.tfs2", trunc_zip_tfs2.as_slice()),
            ("08_corrupt_ver.wav.tfs2", corrupt_ver_wav_tfs2.as_slice()),
            ("09_trunc.wav.tfs2", trunc_wav_tfs2.as_slice()),
            ("10_plain_ascii_tfs2.txt", plain_tfs2_prefix_txt.as_slice()),
        ],
        false,
    )
    .expect("outer zip");
    let outer_path = dir.path().join("kb0801_corrupt.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&outer_zip, &outer_path, pw, false, None).expect("enc outer");

    let mut cfg =
        SecureExplorerConfig::new(outer_path, LockedBytes::from_slice(pw), ThemeMode::Dark);
    cfg.show_window = false;
    let explorer = SecureExplorerWindow::create(cfg).expect("create explorer");

    for bad_name in [
        "01_corrupt_ver.txt.tfs2",
        "02_trunc.txt.tfs2",
        "03_corrupt_hdr.txt.age",
        "04_corrupt_armor.txt.age",
        "05_corrupt_ver.ssp",
        "06_corrupt_ver.zip.tfs2",
        "07_trunc.zip.tfs2",
        "08_corrupt_ver.wav.tfs2",
        "09_trunc.wav.tfs2",
    ] {
        explorer.activate_row(find_row(&explorer, bad_name));
        let snap = explorer.snapshot();
        assert!(
            !snap.has_active_viewer,
            "KB-08-01: corrupted suffixed container `{bad_name}` MUST NOT open Viewer!"
        );
        assert_eq!(
            snap.view.archive_nesting_depth, 0,
            "KB-08-01: corrupted suffixed container `{bad_name}` MUST NOT push archive frame!"
        );
        assert_eq!(
            snap.banner_tone,
            BannerTone::Error,
            "KB-08-01: `{bad_name}` must report Error banner, got: {:?}",
            snap.banner_text
        );
    }

    // Plain `.txt` whose ASCII content begins with "TFS2" MUST still open cleanly as plain text!
    explorer.activate_row(find_row(&explorer, "10_plain_ascii_tfs2.txt"));
    assert!(explorer.snapshot().has_active_viewer);
    assert_eq!(
        explorer
            .viewer_document_text_zeroizing()
            .expect("plain txt")
            .as_str(),
        "TFS2 specification notes and plain documentation\n"
    );
    explorer.close_active_viewer();
    explorer.panic_close();
}

#[test]
fn live_blk08_kb0804_store_tfs2_and_tfs1_media_distinct_password_and_magic_sniff() {
    let dir = tempdir().expect("tempdir");
    let pw_outer = b"StoreMediaOuter#2026";
    let pw_tfs2_dist = b"StoreMediaTfs2Distinct#84";
    let pw_tfs1_dist = b"StoreMediaTfs1Distinct#84";
    let pw_tfs1_sec = b"StoreMediaTfs1Second#84";

    let wav_bytes = build_minimal_wav_pcm(1000);
    let enc_wav_tfs2 = encrypt_mem(&wav_bytes, pw_tfs2_dist, FileFormat::Tfs2);
    let enc_wav_tfs1 = encrypt_mem(&wav_bytes, pw_tfs1_dist, FileFormat::Tfs1);
    let enc_wav_tfs1_sec = encrypt_mem(&wav_bytes, pw_tfs1_sec, FileFormat::Tfs1);

    // Pack uncompressed (Store) inside outer ZIP so `direct_streamable == true`!
    let outer_zip = build_zip_in_memory(
        &[
            ("01_distinct_tfs2.wav.tfs2", enc_wav_tfs2.as_slice()),
            ("02_distinct_tfs1.wav.tfs1", enc_wav_tfs1.as_slice()),
            ("03_secondary_tfs1.wav.tfs1", enc_wav_tfs1_sec.as_slice()),
        ],
        false,
    )
    .expect("outer store zip");
    let outer_path = dir.path().join("store_media_kb0804.zip.tfs2");
    encrypt_bytes_to_tfs2_atomic(&outer_zip, &outer_path, pw_outer, false, None)
        .expect("enc outer");

    let keyring = SessionKeyring::new(LockedBytes::from_slice(pw_outer), None);
    let mut model = ExplorerModel::new(dir.path().to_path_buf(), keyring);
    assert!(matches!(
        model.open_disk_archive(&outer_path, None, false),
        ArchiveActionOutcome::Ready(())
    ));

    // 1. Distinct-password Store TFS2 media: MUST return NeedsPassword directly (zero-copy,
    //    never falling through to whole-file RAM extraction), reject wrong explicit password, and
    //    succeed with StreamingSubRange on right password!
    match model.prepare_archive_entry_for_viewer(0, None, false, false) {
        ArchiveActionOutcome::NeedsPassword { .. } => {}
        _ => panic!("KB-08-04: distinct-pw Store TFS2 media must return NeedsPassword"),
    }
    match model.prepare_archive_entry_for_viewer(0, Some(b"WRONG_MEDIA_PW"), false, false) {
        ArchiveActionOutcome::Failed { .. } => {}
        _ => panic!("KB-08-04: wrong explicit pw for Store TFS2 media must return Failed"),
    }
    match model.prepare_archive_entry_for_viewer(0, Some(pw_tfs2_dist), false, false) {
        ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::ViewerItem(item)) => {
            assert!(
                matches!(item.payload, ExtractedViewerPayload::StreamingSubRange(_)),
                "KB-08-04: Store TFS2 media must stream zero-copy via StreamingSubRange"
            );
            assert_eq!(item.content_kind, ContentKind::Audio);
            assert_eq!(item.effective_container, Some(ContainerKind::Tfs2));
            assert!(item.authenticated);
            assert_eq!(item.unwrapped_container, Some(ContainerKind::Tfs2));
        }
        _ => panic!("KB-08-04: valid distinct pw must open Store TFS2 media via StreamingSubRange"),
    }

    // 2. CRT-03: Distinct-password Store TFS1 media MUST first require explicit legacy TFS1 opt-in;
    //    once opted in, wrong outer password MUST be rejected by media-magic sniff (NeedsPassword),
    //    wrong explicit override MUST fail, and right password MUST stream with authenticated=false!
    match model.prepare_archive_entry_for_viewer(1, None, false, false) {
        ArchiveActionOutcome::NeedsLegacyTfs1OptIn => {}
        _ => panic!(
            "CRT-03: Store TFS1 media MUST fail closed with NeedsLegacyTfs1OptIn before opt-in"
        ),
    }
    model.set_allow_legacy_tfs1(true);
    match model.prepare_archive_entry_for_viewer(1, None, false, false) {
        ArchiveActionOutcome::NeedsPassword { .. } => {}
        _ => panic!(
            "KB-08-04: wrong-password Store TFS1 media must be rejected via magic sniff -> NeedsPassword"
        ),
    }
    match model.prepare_archive_entry_for_viewer(1, Some(b"WRONG_TFS1_PW"), false, false) {
        ArchiveActionOutcome::Failed { .. } => {}
        _ => panic!("KB-08-04: wrong explicit pw for Store TFS1 media must return Failed"),
    }
    match model.prepare_archive_entry_for_viewer(1, Some(pw_tfs1_dist), false, false) {
        ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::ViewerItem(item)) => {
            assert!(
                matches!(item.payload, ExtractedViewerPayload::StreamingSubRange(_)),
                "KB-08-04: Store TFS1 media must stream zero-copy via StreamingSubRange"
            );
            assert_eq!(item.content_kind, ContentKind::Audio);
            assert_eq!(item.effective_container, Some(ContainerKind::Tfs1));
            assert!(!item.authenticated);
            assert!(item.weak_banner.is_some());
            assert_eq!(item.unwrapped_container, Some(ContainerKind::Tfs1));
        }
        _ => panic!("KB-08-04: valid distinct pw must open Store TFS1 media via StreamingSubRange"),
    }

    // 3. Multi-candidate keyring for Store TFS1: candidates[0] (pw_outer) is wrong, candidates[1]
    //    (pw_tfs1_sec) is right -> MUST skip candidates[0] via magic sniff and succeed on [1]!
    model
        .keyring_mut()
        .add_secondary_password(LockedBytes::from_slice(pw_tfs1_sec));
    match model.prepare_archive_entry_for_viewer(2, None, false, false) {
        ArchiveActionOutcome::Ready(ArchiveViewerOpenResult::ViewerItem(item)) => {
            assert!(matches!(
                item.payload,
                ExtractedViewerPayload::StreamingSubRange(_)
            ));
            assert_eq!(item.effective_container, Some(ContainerKind::Tfs1));
            assert!(!item.authenticated);
            assert!(item.weak_banner.is_some());
        }
        _ => panic!("KB-08-04: Store TFS1 must skip wrong candidates[0] and match candidates[1]"),
    }

    model.wipe_all_secrets();
}
