//! Live Win32 GDI multi-DPI geometry verification (`BLK-08A`) & full clean-slate «Очистить»
//! tests (`BLK-08B`) for Main Window, SendOtherSocials Companion, and all 4 custom DIB overlays.

use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::ptr;
use std::rc::Rc;
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use pccryptor_core::{encrypt_bytes_to_tfs2_atomic, OperationMode};
use pccryptor_gui::companion::{
    companion_cmd, compute_companion_layout, CompanionWindow, COMP_MIN_H, COMP_MIN_W,
};
use pccryptor_gui::explorer_ops::{
    compute_delete_confirm_layout, compute_text_input_layout, delete_confirm_copy,
    wrap_overlay_lines, DeleteTarget,
};
use pccryptor_gui::explorer_window::{
    compute_password_prompt_layout, PASSWORD_PROMPT_HINT_RU, PASSWORD_PROMPT_REMEMBER_OFF_RU,
    PASSWORD_PROMPT_REMEMBER_ON_RU, PASSWORD_PROMPT_TITLE_RU,
};
use pccryptor_gui::i18n_gui::{active_lang, companion_ui, main_ui};
use pccryptor_gui::layout::{
    rect_h, rect_w, rect_xywh, LayoutRects, DEFAULT_WINDOW_H, DEFAULT_WINDOW_W, MIN_WINDOW_H,
    MIN_WINDOW_W,
};
use pccryptor_gui::password_gen_overlay::{
    compute_password_gen_layout, PASSWORD_GEN_HINT_LINE1_RU, PASSWORD_GEN_HINT_LINE2_RU,
    PASSWORD_GEN_TITLE_RU, PASSWORD_GEN_TOGGLE_LABELS_RU, PASSWORD_GEN_WDA_MASKED_NOTICE_RU,
};
use pccryptor_gui::state::{BannerTone, ThemeMode};
use pccryptor_gui::theme::{scale_px, ThemeResources};
use pccryptor_gui::window::{control_id, AppWindow, PasswordVisibility, WindowConfig};
use tempfile::tempdir;
use windows_sys::Win32::Foundation::{GlobalFree, HWND, RECT, SIZE};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, GetTextExtentPoint32W, GetTextMetricsW, SelectObject, HFONT,
    TEXTMETRICW,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyboardState, SetKeyboardState, VK_CONTROL, VK_DELETE, VK_MENU, VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, GetDlgItem, PostMessageW, SendMessageW, HWND_MESSAGE, WM_CHAR,
    WM_KEYDOWN,
};
use zeroize::Zeroizing;

const CF_UNICODETEXT_FMT: u32 = 13;
const DPIS: [u32; 4] = [96, 120, 144, 192];

static CLIP_LOCK: Mutex<()> = Mutex::new(());

fn measure_gdi_text(font: HFONT, text: &str) -> (i32, i32) {
    let wide: Vec<u16> = text.encode_utf16().collect();
    // SAFETY: Creates a memory DC, selects valid `HFONT`, measures `text`, and cleans up.
    unsafe {
        let hdc = CreateCompatibleDC(ptr::null_mut());
        assert!(!hdc.is_null(), "CreateCompatibleDC failed");
        let old = SelectObject(hdc, font.cast());
        let mut sz = SIZE { cx: 0, cy: 0 };
        let len = i32::try_from(wide.len()).expect("len fits i32");
        let ok = GetTextExtentPoint32W(hdc, wide.as_ptr(), len, ptr::from_mut(&mut sz));
        assert_ne!(ok, 0, "GetTextExtentPoint32W failed");
        let mut tm: TEXTMETRICW = core::mem::zeroed();
        let ok_tm = GetTextMetricsW(hdc, ptr::from_mut(&mut tm));
        assert_ne!(ok_tm, 0, "GetTextMetricsW failed");
        let _ = SelectObject(hdc, old);
        let _ = DeleteDC(hdc);
        (sz.cx, sz.cy.max(tm.tmHeight))
    }
}

fn assert_contained(parent_name: &str, parent: RECT, child_name: &str, child: RECT, dpi: u32) {
    assert!(
        child.left >= parent.left
            && child.top >= parent.top
            && child.right <= parent.right
            && child.bottom <= parent.bottom,
        "dpi={dpi}: `{child_name}` ({},{},{},{}) escapes `{parent_name}` ({},{},{},{})",
        child.left,
        child.top,
        child.right,
        child.bottom,
        parent.left,
        parent.top,
        parent.right,
        parent.bottom
    );
}

fn assert_non_overlapping(na: &str, a: RECT, nb: &str, b: RECT, dpi: u32) {
    let separated =
        a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top;
    assert!(
        separated,
        "dpi={dpi}: `{na}` ({},{},{},{}) overlaps `{nb}` ({},{},{},{})",
        a.left, a.top, a.right, a.bottom, b.left, b.top, b.right, b.bottom
    );
}

fn assert_text_fits_rect(
    label: &str,
    font: HFONT,
    text: &str,
    rc: RECT,
    horiz_inset: i32,
    dpi: u32,
) {
    let (tw, th) = measure_gdi_text(font, text);
    let avail_w = rect_w(rc) - horiz_inset * 2;
    let avail_h = rect_h(rc);
    assert!(
        tw <= avail_w,
        "dpi={dpi}: `{label}` text width {tw}px > avail rect width {avail_w}px for text `{text}`"
    );
    assert!(
        th <= avail_h,
        "dpi={dpi}: `{label}` text height {th}px > rect height {avail_h}px for text `{text}`"
    );
}

#[test]
fn blk08a_all_four_modal_overlays_zero_clipping_across_96_120_144_192_dpi() {
    for dpi in DPIS {
        let theme = ThemeResources::new(ThemeMode::Dark, dpi);
        let client = rect_xywh(0, 0, scale_px(860, dpi), scale_px(560, dpi));
        let btn_inset = scale_px(4, dpi);
        let card_btn_inset = scale_px(6, dpi);

        // 1. PasswordGenOverlay (both can_insert=true and can_insert=false).
        for can_insert in [false, true] {
            let l = compute_password_gen_layout(client, dpi, can_insert);
            assert_contained("client", client, "pwgen.card", l.card, dpi);
            assert!(
                l.hint_line2.bottom + l.pad <= l.card.bottom,
                "dpi={dpi}: PasswordGenOverlay bottom overflow ({} + {} > {})",
                l.hint_line2.bottom,
                l.pad,
                l.card.bottom
            );
            assert_eq!(
                l.hint_line2.bottom + l.pad,
                l.card.bottom,
                "dpi={dpi}: PasswordGenOverlay must have symmetric bottom padding"
            );

            let mut parts: Vec<(&str, RECT)> = vec![
                ("title", l.title),
                ("pw_box", l.pw_box),
                ("len_minus", l.len_minus),
                ("len_plus", l.len_plus),
                ("len_label", l.len_label),
                ("t0", l.toggles[0]),
                ("t1", l.toggles[1]),
                ("t2", l.toggles[2]),
                ("t3", l.toggles[3]),
                ("t4", l.toggles[4]),
                ("t5", l.toggles[5]),
                ("btn_regen", l.btn_regen),
                ("btn_copy", l.btn_copy),
                ("btn_close", l.btn_close),
                ("hint1", l.hint_line1),
                ("hint2", l.hint_line2),
            ];
            if can_insert {
                parts.push(("btn_insert", l.btn_insert));
            }
            for &(n, r) in &parts {
                assert_contained("pwgen.card", l.card, n, r, dpi);
            }
            for (i, &(na, ra)) in parts.iter().enumerate() {
                for &(nb, rb) in parts.iter().skip(i + 1) {
                    assert_non_overlapping(na, ra, nb, rb, dpi);
                }
            }

            assert_text_fits_rect(
                "pwgen.title",
                theme.font_section,
                PASSWORD_GEN_TITLE_RU,
                l.title,
                0,
                dpi,
            );
            assert_text_fits_rect(
                "pwgen.wda_masked_notice",
                theme.font_small,
                PASSWORD_GEN_WDA_MASKED_NOTICE_RU,
                l.pw_box,
                scale_px(10, dpi),
                dpi,
            );
            assert_text_fits_rect(
                "pwgen.len_label",
                theme.font_small,
                "Длина: 64 (12..64)  •  Энтропия: ~420 бит",
                l.len_label,
                0,
                dpi,
            );
            for (idx, (rc, txt)) in l
                .toggles
                .iter()
                .zip(PASSWORD_GEN_TOGGLE_LABELS_RU.iter())
                .enumerate()
            {
                assert_text_fits_rect(
                    &format!("pwgen.toggle[{idx}]"),
                    theme.font_small,
                    txt,
                    *rc,
                    btn_inset,
                    dpi,
                );
            }
            assert_text_fits_rect(
                "pwgen.btn_regen",
                theme.font_small,
                "Новый (R)",
                l.btn_regen,
                btn_inset,
                dpi,
            );
            if can_insert {
                assert_text_fits_rect(
                    "pwgen.btn_insert",
                    theme.font_small,
                    "Вставить (Enter)",
                    l.btn_insert,
                    btn_inset,
                    dpi,
                );
                assert_text_fits_rect(
                    "pwgen.btn_copy",
                    theme.font_small,
                    "В буфер (C)",
                    l.btn_copy,
                    btn_inset,
                    dpi,
                );
            } else {
                assert_text_fits_rect(
                    "pwgen.btn_copy",
                    theme.font_small,
                    "Копировать (защищённый буфер)",
                    l.btn_copy,
                    btn_inset,
                    dpi,
                );
            }
            assert_text_fits_rect(
                "pwgen.btn_close",
                theme.font_small,
                "Esc",
                l.btn_close,
                btn_inset,
                dpi,
            );
            assert_text_fits_rect(
                "pwgen.hint1",
                theme.font_small,
                PASSWORD_GEN_HINT_LINE1_RU,
                l.hint_line1,
                0,
                dpi,
            );
            assert_text_fits_rect(
                "pwgen.hint2",
                theme.font_small,
                PASSWORD_GEN_HINT_LINE2_RU,
                l.hint_line2,
                0,
                dpi,
            );
        }

        // 2. PasswordPromptOverlay across all long & short Russian reason prompts.
        let reasons = [
            "Архив защищён паролем (например, зашифрованные заголовки .7z). Введите пароль:",
            "Пароль сессии не подошёл для этого архива. Введите другой пароль:",
            "Внутренний архив внутри .ssp защищён паролем. Введите пароль:",
            "Сессия заблокирована. Введите мастер-пароль для разблокировки:",
            "Вложенный зашифрованный контейнер (TFS2/TFS1/AGE) требует отдельный пароль:",
        ];
        for reason in reasons {
            let l = compute_password_prompt_layout(client, dpi, reason);
            assert_contained("client", client, "pwprompt.card", l.card, dpi);
            assert_eq!(l.btn_ok.bottom + l.pad, l.card.bottom);
            assert_eq!(l.btn_cancel.bottom + l.pad, l.card.bottom);
            assert_non_overlapping("btn_cancel", l.btn_cancel, "btn_ok", l.btn_ok, dpi);
            assert!(l.hint.bottom < l.btn_ok.top);
            let (lines, cnt) = wrap_overlay_lines(reason, 60);
            assert_eq!(cnt, l.reason_line_count);
            assert_text_fits_rect(
                "pwprompt.title",
                theme.font_section,
                PASSWORD_PROMPT_TITLE_RU,
                l.title,
                0,
                dpi,
            );
            for i in 0..cnt {
                assert_text_fits_rect(
                    &format!("pwprompt.reason[{i}]"),
                    theme.font_small,
                    lines[i],
                    l.reason_lines[i],
                    0,
                    dpi,
                );
            }
            assert_text_fits_rect(
                "pwprompt.remember_on",
                theme.font_small,
                PASSWORD_PROMPT_REMEMBER_ON_RU,
                l.remember,
                0,
                dpi,
            );
            assert_text_fits_rect(
                "pwprompt.remember_off",
                theme.font_small,
                PASSWORD_PROMPT_REMEMBER_OFF_RU,
                l.remember,
                0,
                dpi,
            );
            assert_text_fits_rect(
                "pwprompt.hint",
                theme.font_small,
                PASSWORD_PROMPT_HINT_RU,
                l.hint,
                0,
                dpi,
            );
            assert_text_fits_rect(
                "pwprompt.btn_cancel",
                theme.font_small,
                "Отмена (Esc)",
                l.btn_cancel,
                card_btn_inset,
                dpi,
            );
            assert_text_fits_rect(
                "pwprompt.btn_ok",
                theme.font_section,
                "Открыть (Enter)",
                l.btn_ok,
                card_btn_inset,
                dpi,
            );
        }

        // 3. TextInputOverlay across all 4 production titles & hints.
        let text_inputs = [
            (
                "Новый зашифрованный .txt в RAM (TFS2)",
                "Введите имя файла (например: notes.txt) — 0 байт открытого текста на диске",
            ),
            (
                "Создать зашифрованный ZIP-сейф (TFS2)",
                "Имя нового сейфа (например: backup.zip.tfs2) — 0 байт временного .zip на диске",
            ),
            (
                "Создать новую папку",
                "Введите безопасное имя папки (без разделителей пути Windows)",
            ),
            (
                "Переименовать объект",
                "Введите новое безопасное имя (без путей)",
            ),
        ];
        for (title, hint) in text_inputs {
            let l = compute_text_input_layout(client, dpi, hint);
            assert_contained("client", client, "textinput.card", l.card, dpi);
            assert_eq!(l.btn_ok.bottom + l.pad, l.card.bottom);
            assert_eq!(l.btn_cancel.bottom + l.pad, l.card.bottom);
            assert_non_overlapping("btn_ok", l.btn_ok, "btn_cancel", l.btn_cancel, dpi);
            assert_text_fits_rect(
                "textinput.title",
                theme.font_section,
                title,
                l.title,
                0,
                dpi,
            );
            let (lines, cnt) = wrap_overlay_lines(hint, 58);
            for i in 0..cnt {
                assert_text_fits_rect(
                    &format!("textinput.hint[{i}]"),
                    theme.font_small,
                    lines[i],
                    l.hint_lines[i],
                    0,
                    dpi,
                );
            }
            assert_text_fits_rect(
                "textinput.btn_ok",
                theme.font_small,
                "Подтвердить (Enter)",
                l.btn_ok,
                card_btn_inset,
                dpi,
            );
            assert_text_fits_rect(
                "textinput.btn_cancel",
                theme.font_small,
                "Отмена (Esc)",
                l.btn_cancel,
                card_btn_inset,
                dpi,
            );
        }

        // 4. DeleteConfirmOverlay across all 3 DeleteTarget variants (including SSD wear-leveling notice).
        let targets = [
            DeleteTarget::DiskFile {
                path: PathBuf::from("secret.tfs2"),
                display_label: Zeroizing::new(String::from("secret.tfs2")),
            },
            DeleteTarget::DiskEmptyDir {
                path: PathBuf::from("empty_folder"),
                display_label: Zeroizing::new(String::from("empty_folder")),
            },
            DeleteTarget::ArchiveEntry {
                entry_path: Zeroizing::new(String::from("docs/notes.txt")),
                is_dir: false,
            },
        ];
        for target in &targets {
            for zero_ow in [false, true] {
                let copy = delete_confirm_copy(target, zero_ow);
                let l = compute_delete_confirm_layout(client, dpi, target, zero_ow);
                assert_contained("client", client, "delconfirm.card", l.card, dpi);
                assert_eq!(l.btn_delete.bottom + l.pad, l.card.bottom);
                assert_eq!(l.btn_cancel.bottom + l.pad, l.card.bottom);
                assert_non_overlapping("btn_delete", l.btn_delete, "btn_cancel", l.btn_cancel, dpi);
                assert_text_fits_rect(
                    "delconfirm.title",
                    theme.font_section,
                    copy.title_ru,
                    l.title,
                    0,
                    dpi,
                );
                if target.supports_zero_overwrite() {
                    assert_text_fits_rect(
                        "delconfirm.toggle_zero",
                        theme.font_small,
                        copy.primary_ru,
                        l.toggle_zero,
                        card_btn_inset,
                        dpi,
                    );
                } else {
                    let (plines, pcnt) = wrap_overlay_lines(copy.primary_ru, 60);
                    for i in 0..pcnt {
                        assert_text_fits_rect(
                            &format!("delconfirm.primary[{i}]"),
                            theme.font_small,
                            plines[i],
                            l.primary_lines[i],
                            0,
                            dpi,
                        );
                    }
                }
                let (nlines, ncnt) = wrap_overlay_lines(copy.notice_ru, 60);
                for i in 0..ncnt {
                    assert_text_fits_rect(
                        &format!("delconfirm.notice[{i}]"),
                        theme.font_small,
                        nlines[i],
                        l.notice_lines[i],
                        0,
                        dpi,
                    );
                    assert!(
                        l.notice_lines[i].bottom < l.btn_delete.top,
                        "dpi={dpi}: DeleteConfirmOverlay notice line overlaps action buttons"
                    );
                }
                assert_text_fits_rect(
                    "delconfirm.btn_delete",
                    theme.font_small,
                    "Удалить (Enter)",
                    l.btn_delete,
                    card_btn_inset,
                    dpi,
                );
                assert_text_fits_rect(
                    "delconfirm.btn_cancel",
                    theme.font_small,
                    "Отмена (Esc)",
                    l.btn_cancel,
                    card_btn_inset,
                    dpi,
                );
            }
        }
    }
}

#[test]
fn blk08a_main_window_and_companion_gdi_text_fit_across_96_120_144_192_dpi() {
    for dpi in DPIS {
        let theme = ThemeResources::new(ThemeMode::Light, dpi);

        // Main Window audit at MIN_WINDOW_W x MIN_WINDOW_H and DEFAULT_WINDOW_W x DEFAULT_WINDOW_H.
        for (lw, lh) in [
            (MIN_WINDOW_W, MIN_WINDOW_H),
            (DEFAULT_WINDOW_W, DEFAULT_WINDOW_H),
        ] {
            let cw = scale_px(lw, dpi);
            let ch = scale_px(lh, dpi);
            for mode in [OperationMode::Encrypt, OperationMode::Decrypt] {
                let l = LayoutRects::compute(cw, ch, dpi, mode);
                assert_text_fits_rect("main.title", theme.font_title, "PcCryptor", l.title, 0, dpi);
                assert_text_fits_rect(
                    "main.subtitle",
                    theme.font_small,
                    "Локальное шифрование • 100% офлайн",
                    l.subtitle,
                    0,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.badge_capture",
                    theme.font_small,
                    "Защита экрана: недоступна",
                    l.badge_capture,
                    2,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.btn_theme",
                    theme.font_small,
                    "Светлая тема",
                    l.btn_theme,
                    2,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.btn_companion",
                    theme.font_small,
                    "SendOtherSocials...",
                    l.btn_companion,
                    2,
                    dpi,
                );
                if mode == OperationMode::Encrypt {
                    assert_text_fits_rect(
                        "main.lbl_format",
                        theme.font_section,
                        "Формат:",
                        l.lbl_format,
                        0,
                        dpi,
                    );
                    assert_text_fits_rect(
                        "main.btn_fmt_tfs2",
                        theme.font_section,
                        "TFS2 (рекомендуется, с MAC)",
                        l.btn_fmt_tfs2,
                        2,
                        dpi,
                    );
                    assert_text_fits_rect(
                        "main.btn_fmt_tfs1",
                        theme.font_section,
                        "TFS1 (совместимость, без MAC)",
                        l.btn_fmt_tfs1,
                        2,
                        dpi,
                    );
                } else {
                    assert_text_fits_rect(
                        "main.lbl_decrypt_info",
                        theme.font_small,
                        "Автоматическое распознавание формата TFS2 (с проверкой MAC) и совместимого TFS1.",
                        l.lbl_decrypt_info,
                        0,
                        dpi,
                    );
                }
                assert_text_fits_rect(
                    "main.lbl_password",
                    theme.font_section,
                    "Пароль:",
                    l.lbl_password,
                    0,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.lbl_confirm",
                    theme.font_section,
                    "Подтверждение:",
                    l.lbl_confirm,
                    0,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.lbl_pw_hint",
                    theme.font_small,
                    "Память VirtualLock • немедленная очистка при запуске, отмене и закрытии",
                    l.lbl_pw_hint,
                    0,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.btn_start",
                    theme.font_section,
                    "Расшифровать",
                    l.btn_start,
                    2,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.btn_viewer",
                    theme.font_small,
                    "Проводник в RAM...",
                    l.btn_viewer,
                    2,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.btn_clear",
                    theme.font_small,
                    "Очистить",
                    l.btn_clear,
                    2,
                    dpi,
                );
                assert_text_fits_rect(
                    "main.btn_cancel",
                    theme.font_section,
                    "Отмена",
                    l.btn_cancel,
                    2,
                    dpi,
                );
            }
        }

        // SendOtherSocials Companion audit at COMP_MIN_W x COMP_MIN_H (compact scrollable) and
        // full desktop 804x692 (non-scrollable).
        for (clw, clh) in [(COMP_MIN_W, COMP_MIN_H), (804, 692)] {
            let ccw = scale_px(clw, dpi);
            let cch = scale_px(clh, dpi);
            let cl = compute_companion_layout(ccw, cch, dpi);
            let csurface = rect_xywh(0, 0, ccw, cl.content_height.max(cch));
            if clw >= 804 && clh >= 692 {
                assert!(
                    cl.content_height <= cch,
                    "dpi={dpi}: default Companion 804x692 must fit without scrollbar"
                );
            }
            let comp_rects: &[(&str, RECT)] = &[
                ("header", cl.header),
                ("badge_wda", cl.badge_wda),
                ("vault_box", cl.vault_box),
                ("pw_label", cl.pw_label),
                ("pw_field", cl.pw_field),
                ("r1_0", cl.btn_row1[0]),
                ("r1_1", cl.btn_row1[1]),
                ("r1_2", cl.btn_row1[2]),
                ("r1_3", cl.btn_row1[3]),
                ("r2_0", cl.btn_row2[0]),
                ("r2_1", cl.btn_row2[1]),
                ("r2_2", cl.btn_row2[2]),
                ("r2_3", cl.btn_row2[3]),
                ("r3_0", cl.btn_row3[0]),
                ("r3_1", cl.btn_row3[1]),
                ("r3_2", cl.btn_row3[2]),
                ("r3_3", cl.btn_row3[3]),
                ("r3_4", cl.btn_row3[4]),
                ("chk_shred_source", cl.chk_shred_source),
                ("shred_notice", cl.shred_notice),
                ("status_bar", cl.status_bar),
            ];
            for &(n, r) in comp_rects {
                assert_contained("comp.surface", csurface, n, r, dpi);
            }
            for (i, &(na, ra)) in comp_rects.iter().enumerate() {
                for &(nb, rb) in comp_rects.iter().skip(i + 1) {
                    assert_non_overlapping(na, ra, nb, rb, dpi);
                }
            }
            let hdr_font = if rect_w(cl.header) < scale_px(640, dpi) {
                theme.font_modal_title
            } else {
                theme.font_title
            };
            assert_text_fits_rect(
                "comp.header",
                hdr_font,
                "ПК-компаньон SendOtherSocials (PQ .ssp / .age / TFS1)",
                cl.header,
                0,
                dpi,
            );
            assert_text_fits_rect(
                "comp.pw_label",
                theme.font_body,
                "Пароль (.ssbk / .age / TFS1):",
                cl.pw_label,
                0,
                dpi,
            );
            let row1_labels = [
                ("Создать PQ-A", theme.font_section),
                ("Создать PQ-B", theme.font_section),
                ("Открыть .ssbk...", theme.font_small),
                ("Сохранить .ssbk...", theme.font_small),
            ];
            for (idx, (&(txt, font), rc)) in row1_labels.iter().zip(cl.btn_row1.iter()).enumerate()
            {
                assert_text_fits_rect(&format!("comp.r1[{idx}]"), font, txt, *rc, 2, dpi);
            }
            let row2_labels = [
                ("Очистить ключи", theme.font_section),
                ("Копир. SOSPK1:", theme.font_small),
                ("Копир. SOSFP1:", theme.font_small),
                ("Контакт .sspk...", theme.font_small),
            ];
            for (idx, (&(txt, font), rc)) in row2_labels.iter().zip(cl.btn_row2.iter()).enumerate()
            {
                assert_text_fits_rect(&format!("comp.r2[{idx}]"), font, txt, *rc, 2, dpi);
            }
            let row3_labels = [
                ("Шифр. в .ssp", theme.font_section),
                ("Шифр. в .age", theme.font_small),
                ("Совм. TFS1", theme.font_small),
                ("Очистить", theme.font_small),
                ("Закрыть", theme.font_small),
            ];
            for (idx, (&(txt, font), rc)) in row3_labels.iter().zip(cl.btn_row3.iter()).enumerate()
            {
                assert_text_fits_rect(&format!("comp.r3[{idx}]"), font, txt, *rc, 2, dpi);
            }
        }
    }
}

/// # Safety
/// Calls Win32 `OpenClipboard` with bounded retries on the test thread.
unsafe fn open_clipboard_retry_test(owner: HWND) -> bool {
    for attempt in 0..20 {
        if OpenClipboard(owner) != 0 {
            return true;
        }
        if attempt + 1 < 20 {
            thread::sleep(Duration::from_millis(15));
        }
    }
    false
}

fn write_foreign_clipboard_utf8(text: &str) {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    let bytes = wide.len() * core::mem::size_of::<u16>();
    // SAFETY: Standard Win32 clipboard write simulating an external application (bounded retry).
    unsafe {
        assert!(
            open_clipboard_retry_test(ptr::null_mut()),
            "OpenClipboard failed after bounded retries"
        );
        assert_ne!(EmptyClipboard(), 0);
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
        assert!(!hmem.is_null());
        let p = GlobalLock(hmem);
        assert!(!p.is_null());
        ptr::copy_nonoverlapping(wide.as_ptr(), p.cast::<u16>(), wide.len());
        let _ = GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT_FMT, hmem).is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            panic!("SetClipboardData failed");
        }
        let _ = CloseClipboard();
    }
}

fn read_clipboard_utf8() -> Option<String> {
    // SAFETY: Standard Win32 clipboard read with bounded retry on transient contention.
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT_FMT) == 0 {
            return None;
        }
        if !open_clipboard_retry_test(ptr::null_mut()) {
            return None;
        }
        let h = GetClipboardData(CF_UNICODETEXT_FMT);
        let res = if h.is_null() {
            None
        } else {
            let bytes = GlobalSize(h);
            let p = GlobalLock(h).cast::<u16>();
            if p.is_null() {
                None
            } else {
                let units = core::slice::from_raw_parts(p, bytes / core::mem::size_of::<u16>());
                let nul = units.iter().position(|&u| u == 0).unwrap_or(units.len());
                let s = String::from_utf16_lossy(&units[..nul]);
                let _ = GlobalUnlock(h);
                Some(s)
            }
        };
        let _ = CloseClipboard();
        res
    }
}

fn clear_clipboard_for_test() {
    // SAFETY: Cleans clipboard after test finishes (bounded retry).
    unsafe {
        if open_clipboard_retry_test(ptr::null_mut()) {
            let _ = EmptyClipboard();
            let _ = CloseClipboard();
        }
    }
}

#[test]
fn blk08b_main_window_clean_slate_wipes_fields_children_vault_owned_clipboard_and_respects_foreign_and_busy(
) {
    let _clip_guard = CLIP_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempdir().expect("tempdir");
    let enc_file = dir.path().join("note.txt.tfs2");
    encrypt_bytes_to_tfs2_atomic(
        b"SECRET_NOTE_BLK08B",
        &enc_file,
        b"VaultPass#08B",
        false,
        None,
    )
    .expect("encrypt test file");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");

    // 1. Populate paths, revealed passwords, open Explorer AND Companion, generate PQ key, copy to Protected Clipboard.
    app.set_source_path(dir.path());
    app.type_password("VaultPass#08B");
    app.click_control(control_id::BTN_VIEWER);
    assert!(
        app.explorer_snapshot().is_some(),
        "SecureExplorerWindow must be open"
    );

    app.click_control(control_id::BTN_COMPANION);
    assert!(
        app.companion_snapshot().is_some(),
        "CompanionWindow must be open"
    );
    let vault_slot = app.pq_vault_slot().expect("vault slot");
    pccryptor_gui::companion::generate_pq_key_in_vault(
        &vault_slot,
        pccryptor_core::PqSuite::PqB,
        "CleanSlateKey",
        None,
    )
    .expect("gen pq key");
    assert!(vault_slot.borrow().is_some());

    // Open a standalone Companion on the same vault to exercise copy_protected_utf8 via real button.
    let comp_helper = CompanionWindow::create(
        Rc::clone(&vault_slot),
        enc_file.clone(),
        ThemeMode::Light,
        false,
    )
    .expect("create helper companion");
    comp_helper.click_command(companion_cmd::BTN_COPY_PUBKEY);
    let clip_before = read_clipboard_utf8();
    assert!(
        clip_before
            .as_deref()
            .is_some_and(|s| s.starts_with("SOSPK1:")),
        "Protected Clipboard should contain SOSPK1: before clean-slate; got={clip_before:?}"
    );
    // Keep clipboard owned by PcCryptor (drop helper ONLY after verifying clean-slate OR verify via Main Window).
    // Even if comp_helper is still alive, Main Window's clean_slate_clear clears process-owned clipboard!

    // Populate Main Window paths & revealed passwords again before clicking «Очистить».
    app.set_source_path(&enc_file);
    app.set_destination_path(&dir.path().join("out.txt"));
    app.type_password("MainSecretPass#08B");
    app.type_confirm_password("MainSecretPass#08B");
    app.click_control(control_id::BTN_TOGGLE_PW);
    let before = app.snapshot().expect("before snap");
    assert_eq!(before.password_visibility, PasswordVisibility::Revealed);
    assert_eq!(before.password_byte_len, "MainSecretPass#08B".len());
    assert_eq!(before.confirm_byte_len, "MainSecretPass#08B".len());
    assert!(app.is_control_enabled(control_id::BTN_CLEAR_ALL));

    // 2. Click «Очистить» -> full clean-slate reset!
    app.click_control(control_id::BTN_CLEAR_ALL);
    let after = app.snapshot().expect("after snap");
    assert!(
        !app.has_active_child_windows(),
        "All child windows must close"
    );
    assert!(app.explorer_snapshot().is_none());
    assert!(app.viewer_snapshot().is_none());
    assert!(app.companion_snapshot().is_none());
    assert!(app.source_path_text().as_os_str().is_empty());
    assert!(app.dest_path_text().as_os_str().is_empty());
    assert_eq!(after.password_byte_len, 0);
    assert_eq!(after.confirm_byte_len, 0);
    assert_eq!(after.password_visibility, PasswordVisibility::Masked);
    assert!(
        vault_slot.borrow().is_none(),
        "pq_vault must be zeroized/dropped"
    );
    assert_eq!(after.progress_permille, 0);
    assert_eq!(after.banner_tone, BannerTone::Neutral);
    assert_eq!(after.banner_text, main_ui::clear_done_banner(active_lang()));
    assert!(
        read_clipboard_utf8().is_none(),
        "Owned Protected Clipboard must be emptied by «Очистить»"
    );
    comp_helper.close();

    // 3. Foreign clipboard MUST remain untouched when clicking «Очистить»!
    write_foreign_clipboard_utf8("USER_FOREIGN_CLIPBOARD_KEEP_ME");
    app.set_source_path(&enc_file);
    app.type_password("TempPw");
    app.click_control(control_id::BTN_CLEAR_ALL);
    assert_eq!(
        read_clipboard_utf8().as_deref(),
        Some("USER_FOREIGN_CLIPBOARD_KEEP_ME"),
        "Foreign clipboard MUST NOT be erased by «Очистить»"
    );
    clear_clipboard_for_test();

    // 4. Busy guard: during active encryption worker, «Очистить» MUST be disabled and ignored (`EXT-23`)!
    let big_src = dir.path().join("big.bin");
    let big_dst = dir.path().join("big.bin.tfs2");
    fs::write(&big_src, vec![0xA5u8; 32 * 1024 * 1024]).expect("write big file");
    app.set_source_path(&big_src);
    app.set_destination_path(&big_dst);
    app.type_password("BusyGuardPass#08B");
    app.type_confirm_password("BusyGuardPass#08B");
    app.click_control(control_id::BTN_START);

    let snap_busy = app.snapshot().expect("busy snap");
    assert!(
        snap_busy.worker_running,
        "EXT-23: encryption worker MUST enter busy state so clean-slate busy-guard is deterministically exercised"
    );
    assert!(
        !app.is_control_enabled(control_id::BTN_CLEAR_ALL),
        "«Очистить» MUST be disabled while worker is running"
    );
    // Dispatching BTN_CLEAR_ALL while busy MUST be a no-op (never clears paths or interrupts worker).
    app.click_control(control_id::BTN_CLEAR_ALL);
    assert!(!app.source_path_text().as_os_str().is_empty());
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        app.pump_pending_messages();
        if !app.snapshot().expect("poll").worker_running {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !app.snapshot().expect("done").worker_running,
        "EXT-23: worker must finish cleanly within timeout"
    );
    assert!(
        big_dst.is_file(),
        "EXT-23: completed worker must commit big_dst on disk"
    );
    assert!(
        app.is_control_enabled(control_id::BTN_CLEAR_ALL),
        "«Очистить» MUST re-enable after worker finishes"
    );
    app.close();
}

#[test]
fn blk08b_companion_local_clean_slate_wipes_path_password_vault_and_owned_clipboard() {
    let _clip_guard = CLIP_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let vault_slot = Rc::new(RefCell::new(None));
    let comp = CompanionWindow::create(
        Rc::clone(&vault_slot),
        PathBuf::from("C:\\dummy\\file.bin"),
        ThemeMode::Dark,
        false,
    )
    .expect("create companion");

    assert!(comp.is_button_enabled(companion_cmd::BTN_CLEAR_ALL));
    assert!(!comp.source_path_is_empty());
    comp.click_command(companion_cmd::BTN_GEN_PQB);
    comp.type_password("CompSecret#08B");
    comp.click_command(companion_cmd::BTN_COPY_PUBKEY);
    assert_eq!(comp.password_byte_len(), "CompSecret#08B".len());
    assert!(comp.snapshot().vault_unlocked);
    assert!(comp.has_clipboard_receipt());
    let clip_comp = read_clipboard_utf8();
    assert!(
        clip_comp
            .as_deref()
            .is_some_and(|s| s.starts_with("SOSPK1:")),
        "Companion Protected Clipboard should contain SOSPK1:; got={clip_comp:?}"
    );

    // Click Companion local «Очистить».
    comp.click_command(companion_cmd::BTN_CLEAR_ALL);
    let snap = comp.snapshot();
    assert!(comp.source_path_is_empty());
    assert_eq!(comp.password_byte_len(), 0);
    assert!(!snap.vault_unlocked);
    assert!(!comp.has_clipboard_receipt());
    assert!(read_clipboard_utf8().is_none());
    assert_eq!(snap.status_tone, BannerTone::Neutral);
    assert_eq!(snap.status_text, companion_ui::clear_done(active_lang()));

    // Foreign clipboard untouched by Companion «Очистить».
    write_foreign_clipboard_utf8("FOREIGN_COMP_TEXT");
    comp.type_password("TmpCompPw");
    comp.click_command(companion_cmd::BTN_CLEAR_ALL);
    assert_eq!(comp.password_byte_len(), 0);
    assert_eq!(read_clipboard_utf8().as_deref(), Some("FOREIGN_COMP_TEXT"));
    clear_clipboard_for_test();
    comp.close();
}

/// RAII guard holding the Windows clipboard open on a separate thread with a dedicated
/// message-only `HWND`, deterministically forcing `OpenClipboard` contention (`RetryBusy`).
struct ForeignClipboardLockGuard {
    release_tx: Option<mpsc::Sender<()>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ForeignClipboardLockGuard {
    fn acquire() -> Self {
        let (locked_tx, locked_rx) = mpsc::channel::<bool>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            let cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
            // SAFETY: Creates a dedicated message-only HWND on this worker thread, holds the
            // Windows clipboard lock until signaled, then cleanly closes & destroys it.
            unsafe {
                let hwnd = CreateWindowExW(
                    0,
                    cls.as_ptr(),
                    ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                );
                let ok = !hwnd.is_null() && open_clipboard_retry_test(hwnd);
                let _ = locked_tx.send(ok);
                if ok {
                    let _ = release_rx.recv();
                    let _ = CloseClipboard();
                }
                if !hwnd.is_null() {
                    let _ = DestroyWindow(hwnd);
                }
            }
        });
        let acquired = locked_rx.recv().unwrap_or(false);
        assert!(acquired, "worker thread failed to acquire clipboard lock");
        Self {
            release_tx: Some(release_tx),
            handle: Some(handle),
        }
    }

    fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if let Some(tx) = self.release_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ForeignClipboardLockGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

#[test]
fn blk08b_clean_slate_warns_and_preserves_receipt_when_clipboard_busy() {
    let _clip_guard = CLIP_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // 1. Companion local «Очистить» while another thread holds the Windows clipboard lock.
    let vault_slot = Rc::new(RefCell::new(None));
    let comp = CompanionWindow::create(
        Rc::clone(&vault_slot),
        PathBuf::from("C:\\dummy\\busy.bin"),
        ThemeMode::Light,
        false,
    )
    .expect("create companion");
    comp.click_command(companion_cmd::BTN_GEN_PQB);
    comp.type_password("CompBusySecret");
    comp.click_command(companion_cmd::BTN_COPY_PUBKEY);
    assert!(comp.has_clipboard_receipt());

    let lock = ForeignClipboardLockGuard::acquire();
    comp.click_command(companion_cmd::BTN_CLEAR_ALL);
    let busy_snap = comp.snapshot();
    assert_eq!(comp.password_byte_len(), 0);
    assert!(!busy_snap.vault_unlocked);
    assert!(
        comp.has_clipboard_receipt(),
        "KB-08-03: Companion must preserve clipboard receipt on RetryBusy"
    );
    assert_eq!(
        busy_snap.status_tone,
        BannerTone::Warning,
        "KB-08-03: Companion must show Warning (NOT fake Neutral success) on RetryBusy; got: {}",
        busy_snap.status_text
    );
    lock.release();

    // Retry once unlocked -> must clear clipboard and show Neutral success!
    comp.click_command(companion_cmd::BTN_CLEAR_ALL);
    let ok_snap = comp.snapshot();
    assert!(!comp.has_clipboard_receipt());
    assert_eq!(ok_snap.status_tone, BannerTone::Neutral);
    assert!(read_clipboard_utf8().is_none());
    comp.close();

    // 2. Main Window «Очистить» while another thread holds the Windows clipboard lock.
    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");
    let main_vault = app.pq_vault_slot().expect("vault slot");
    let helper_comp = CompanionWindow::create(
        Rc::clone(&main_vault),
        PathBuf::from("C:\\dummy\\main_busy.bin"),
        ThemeMode::Light,
        false,
    )
    .expect("create helper comp");
    helper_comp.click_command(companion_cmd::BTN_GEN_PQB);
    helper_comp.click_command(companion_cmd::BTN_COPY_PUBKEY);

    app.type_password("MainBusySecret");
    let lock2 = ForeignClipboardLockGuard::acquire();
    app.click_control(control_id::BTN_CLEAR_ALL);
    let main_busy = app.snapshot().expect("main busy snap");
    assert_eq!(main_busy.password_byte_len, 0);
    assert_eq!(
        main_busy.banner_tone,
        BannerTone::Warning,
        "KB-08-03: Main Window must show Warning (NOT fake Neutral success) on RetryBusy; got: {}",
        main_busy.banner_text
    );
    lock2.release();

    // Retry «Очистить» on Main Window -> preserved global receipt clears clipboard!
    app.click_control(control_id::BTN_CLEAR_ALL);
    let main_ok = app.snapshot().expect("main ok snap");
    assert_eq!(main_ok.banner_tone, BannerTone::Neutral);
    assert!(
        read_clipboard_utf8().is_none(),
        "KB-08-03: retry must empty preserved Protected Clipboard"
    );
    helper_comp.close();
    app.close();
    clear_clipboard_for_test();
}

/// RAII guard temporarily setting per-thread `Ctrl+Shift` key state (does NOT affect physical
/// keyboard or other threads/processes; restores exact prior 256-byte state on drop).
struct ThreadCtrlShiftGuard {
    saved: [u8; 256],
}

impl ThreadCtrlShiftGuard {
    fn activate() -> Self {
        let mut saved = [0u8; 256];
        // SAFETY: Queries and updates only this thread's input keyboard state table.
        unsafe {
            let _ = GetKeyboardState(saved.as_mut_ptr());
            let mut next = saved;
            next[usize::from(VK_CONTROL)] = 0x80;
            next[usize::from(VK_SHIFT)] = 0x80;
            next[usize::from(VK_MENU)] = 0x00;
            let _ = SetKeyboardState(next.as_ptr());
        }
        Self { saved }
    }
}

impl Drop for ThreadCtrlShiftGuard {
    fn drop(&mut self) {
        // SAFETY: Restores prior per-thread keyboard state table.
        unsafe {
            let _ = SetKeyboardState(self.saved.as_ptr());
        }
    }
}

#[test]
fn blk08b_companion_ctrl_shift_delete_works_from_field_pw_and_child_button() {
    let _clip_guard = CLIP_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempdir().expect("tempdir");
    let src_file = dir.path().join("keep_main.txt");
    fs::write(&src_file, b"MAIN_KEEP").expect("write src");

    let app = AppWindow::create(WindowConfig {
        initial_theme: ThemeMode::Light,
        show_window: false,
        quit_on_destroy: false,
        overwrite_prompt: Some(Box::new(|_| true)),
        shred_confirm_prompt: None,
    })
    .expect("create AppWindow");
    app.set_source_path(&src_file);
    app.type_password("MainKeepPw#085");
    app.click_control(control_id::BTN_COMPANION);
    let comp_hwnd = app.companion_hwnd().expect("companion hwnd");
    // SAFETY: Queries live Companion child control handles on the owning UI thread.
    let (comp_pw_hwnd, comp_btn_hwnd) = unsafe {
        (
            GetDlgItem(comp_hwnd, i32::from(companion_cmd::FIELD_COMP_PASSWORD)),
            GetDlgItem(comp_hwnd, i32::from(companion_cmd::BTN_GEN_PQA)),
        )
    };
    assert!(!comp_pw_hwnd.is_null(), "companion field_pw HWND missing");
    assert!(!comp_btn_hwnd.is_null(), "companion child BUTTON missing");

    // 1. Populate Companion (vault + password + clipboard) and fire Ctrl+Shift+Delete with focus
    //    on `field_pw` via the real app message pump (`dispatch_app_message`).
    // SAFETY: Dispatches `WM_COMMAND` and `WM_CHAR` to live Companion handles on owning thread.
    unsafe {
        let _ = SendMessageW(
            comp_hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::WM_COMMAND,
            usize::from(companion_cmd::BTN_GEN_PQB),
            0,
        );
        let _ = SendMessageW(
            comp_hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::WM_COMMAND,
            usize::from(companion_cmd::BTN_COPY_PUBKEY),
            0,
        );
        let _ = SendMessageW(comp_pw_hwnd, WM_CHAR, usize::from(b'Z'), 0);
    }
    assert!(app.companion_snapshot().expect("comp snap").vault_unlocked);
    assert!(read_clipboard_utf8().is_some());

    {
        let _kb = ThreadCtrlShiftGuard::activate();
        // SAFETY: Posts `WM_KEYDOWN(VK_DELETE)` to live Companion password control.
        unsafe {
            let _ = PostMessageW(comp_pw_hwnd, WM_KEYDOWN, usize::from(VK_DELETE), 0);
        }
        app.pump_pending_messages();
    }

    let c1 = app.companion_snapshot().expect("comp after pw shortcut");
    assert!(
        !c1.vault_unlocked,
        "KB-08-05: Ctrl+Shift+Delete on Companion field_pw must clear Companion vault"
    );
    assert_eq!(c1.status_tone, BannerTone::Neutral);
    assert!(
        read_clipboard_utf8().is_none(),
        "KB-08-05: Ctrl+Shift+Delete on Companion field_pw must clear owned clipboard"
    );
    // Main Window fields MUST remain untouched by Companion local shortcut!
    assert_eq!(
        app.snapshot().expect("main snap").password_byte_len,
        "MainKeepPw#085".len()
    );
    assert_eq!(app.source_path_text(), src_file);

    // 2. Re-populate Companion and fire Ctrl+Shift+Delete targeting a child `BUTTON` inside Companion.
    // SAFETY: Dispatches `WM_COMMAND` to live Companion window on owning UI thread.
    unsafe {
        let _ = SendMessageW(
            comp_hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::WM_COMMAND,
            usize::from(companion_cmd::BTN_GEN_PQA),
            0,
        );
        let _ = SendMessageW(
            comp_hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::WM_COMMAND,
            usize::from(companion_cmd::BTN_COPY_PUBKEY),
            0,
        );
    }
    assert!(
        app.companion_snapshot()
            .expect("comp snap 2")
            .vault_unlocked
    );
    {
        let _kb = ThreadCtrlShiftGuard::activate();
        // SAFETY: Posts `WM_KEYDOWN(VK_DELETE)` to live Companion child button.
        unsafe {
            let _ = PostMessageW(comp_btn_hwnd, WM_KEYDOWN, usize::from(VK_DELETE), 0);
        }
        app.pump_pending_messages();
    }
    let c2 = app.companion_snapshot().expect("comp after btn shortcut");
    assert!(
        !c2.vault_unlocked,
        "KB-08-05: Ctrl+Shift+Delete on Companion child BUTTON must clear Companion vault"
    );
    assert!(read_clipboard_utf8().is_none());
    assert_eq!(
        app.snapshot().expect("main snap 2").password_byte_len,
        "MainKeepPw#085".len()
    );
    app.close();

    // 3. Standalone CompanionWindow: direct WM_KEYDOWN(VK_DELETE) on `field_pw` with Ctrl+Shift
    //    must NOT be swallowed by `secure_field.rs` as delete_forward(); it must forward to
    //    `comp_wnd_proc` and run local clean-slate clear!
    let standalone_vault = Rc::new(RefCell::new(None));
    let comp = CompanionWindow::create(
        Rc::clone(&standalone_vault),
        PathBuf::from("C:\\dummy\\standalone.bin"),
        ThemeMode::Dark,
        false,
    )
    .expect("create standalone comp");
    comp.click_command(companion_cmd::BTN_GEN_PQB);
    comp.type_password("StandalonePw");
    let pw_h = comp.password_field_hwnd().expect("standalone pw hwnd");
    {
        let _kb = ThreadCtrlShiftGuard::activate();
        // SAFETY: Sends `WM_KEYDOWN(VK_DELETE)` to live standalone Companion password control.
        unsafe {
            let _ = SendMessageW(pw_h, WM_KEYDOWN, usize::from(VK_DELETE), 0);
        }
    }
    assert_eq!(
        comp.password_byte_len(),
        0,
        "KB-08-05: SecurePasswordField must forward Ctrl+Shift+Delete to CompanionWindow"
    );
    assert!(!comp.snapshot().vault_unlocked);
    assert!(comp.source_path_is_empty());
    comp.close();
    clear_clipboard_for_test();
}
