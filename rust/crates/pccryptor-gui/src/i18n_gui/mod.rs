//! Built-in compile-time offline Top-8 GUI internationalization (`BLK-15A`, `DEC-025`, `v2.3.0`).
//!
//! Zero external crates, zero external runtime translation files, zero disk/registry persistence.
//! Supports `en` (default/worldwide), `ru`, `de`, `fr`, `es`, `pt-BR`, `zh-CN`, `ja`.

pub mod companion_ui;
pub mod errors_ui;
pub mod explorer_ui;
pub mod main_ui;
pub mod viewer_ui;

use std::sync::atomic::{AtomicU8, Ordering};

use pccryptor_core::{detect_default_lang, pick, Lang};

use crate::state::ThemeMode;
use crate::viewer_security::AutoClosePreset;

/// 8-locale compile-time string table ordered `[En, Ru, De, Fr, Es, PtBr, ZhCn, Ja]`.
pub type L8 = [&'static str; 8];

const UNSET_LANG_SENTINEL: u8 = 255;

static ACTIVE_LANG: AtomicU8 = AtomicU8::new(UNSET_LANG_SENTINEL);

/// Encodes [`Lang`] into a compact `u8` (`0..=7`) for lock-free atomics and Win32 `WPARAM`.
#[must_use]
pub const fn encode_lang(lang: Lang) -> u8 {
    match lang {
        Lang::En => 0,
        Lang::Ru => 1,
        Lang::De => 2,
        Lang::Fr => 3,
        Lang::Es => 4,
        Lang::PtBr => 5,
        Lang::ZhCn => 6,
        Lang::Ja => 7,
    }
}

/// Decodes a compact `u8` (`0..=7`) back into [`Lang`], defaulting unknown values to [`Lang::En`].
#[must_use]
pub const fn decode_lang(code: u8) -> Lang {
    match code {
        1 => Lang::Ru,
        2 => Lang::De,
        3 => Lang::Fr,
        4 => Lang::Es,
        5 => Lang::PtBr,
        6 => Lang::ZhCn,
        7 => Lang::Ja,
        _ => Lang::En,
    }
}

/// Returns the active GUI locale, lazily resolving `PCCRYPTOR_LANG -> OS UI -> En` on first call.
#[must_use]
pub fn active_lang() -> Lang {
    let raw = ACTIVE_LANG.load(Ordering::Acquire);
    if raw != UNSET_LANG_SENTINEL {
        return decode_lang(raw);
    }
    let detected = detect_default_lang(None);
    let encoded = encode_lang(detected);
    match ACTIVE_LANG.compare_exchange(
        UNSET_LANG_SENTINEL,
        encoded,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => detected,
        Err(prev) => decode_lang(prev),
    }
}

/// Sets the active in-memory GUI locale (`0` disk writes, `0` registry writes).
pub fn set_active_lang(lang: Lang) {
    ACTIVE_LANG.store(encode_lang(lang), Ordering::Release);
}

// ---------------------------------------------------------------------------
// Strictly static non-secret localized OS window titles (`CRT5-02`, all 8 locales)
// ---------------------------------------------------------------------------

/// All 8 static redacted non-secret Main Window titles.
pub const ALL_MAIN_WINDOW_TITLES: L8 = [
    "PcCryptor — Local Encryption (TFS2 / TFS1)",
    "PcCryptor — Локальное шифрование (TFS2 / TFS1)",
    "PcCryptor — Lokale Verschlüsselung (TFS2 / TFS1)",
    "PcCryptor — Chiffrement local (TFS2 / TFS1)",
    "PcCryptor — Cifrado local (TFS2 / TFS1)",
    "PcCryptor — Criptografia local (TFS2 / TFS1)",
    "PcCryptor — 本地加密 (TFS2 / TFS1)",
    "PcCryptor — ローカル暗号化 (TFS2 / TFS1)",
];

/// All 8 static redacted non-secret `SendOtherSocials` Companion titles.
pub const ALL_COMPANION_WINDOW_TITLES: L8 = [
    "PcCryptor — SendOtherSocials PC Companion (PQ / .age / TFS1)",
    "PcCryptor — ПК-компаньон SendOtherSocials (PQ / .age / TFS1)",
    "PcCryptor — SendOtherSocials PC-Begleiter (PQ / .age / TFS1)",
    "PcCryptor — Compagnon PC SendOtherSocials (PQ / .age / TFS1)",
    "PcCryptor — Asistente PC SendOtherSocials (PQ / .age / TFS1)",
    "PcCryptor — Parceiro PC SendOtherSocials (PQ / .age / TFS1)",
    "PcCryptor — SendOtherSocials 电脑助手 (PQ / .age / TFS1)",
    "PcCryptor — SendOtherSocials PC連携 (PQ / .age / TFS1)",
];

/// All 8 static redacted non-secret Secure RAM Explorer titles (`CRT5-02`: 0 paths/names).
pub const ALL_EXPLORER_WINDOW_TITLES: L8 = [
    "PcCryptor — Secure RAM Explorer",
    "PcCryptor — Защищённый проводник в RAM",
    "PcCryptor — Sicherer RAM-Explorer",
    "PcCryptor — Explorateur sécurisé en RAM",
    "PcCryptor — Explorador seguro en RAM",
    "PcCryptor — Explorador seguro na RAM",
    "PcCryptor — 安全内存资源管理器",
    "PcCryptor — 安全な RAM エクスプローラー",
];

/// All 8 static redacted non-secret Secure Viewer titles (`CRT5-02`: 0 paths/names).
pub const ALL_VIEWER_WINDOW_TITLES: L8 = [
    "PcCryptor — Secure Viewer",
    "PcCryptor — Безопасный просмотр",
    "PcCryptor — Sicherer Betrachter",
    "PcCryptor — Visionneuse sécurisée",
    "PcCryptor — Visor seguro",
    "PcCryptor — Visualizador seguro",
    "PcCryptor — 安全查看器",
    "PcCryptor — 安全ビューアー",
];

/// Returns the strictly static redacted Main Window OS title for `lang`.
#[must_use]
pub const fn main_window_title(lang: Lang) -> &'static str {
    pick(lang, ALL_MAIN_WINDOW_TITLES)
}

/// Returns the strictly static redacted Companion Window OS title for `lang`.
#[must_use]
pub const fn companion_window_title(lang: Lang) -> &'static str {
    pick(lang, ALL_COMPANION_WINDOW_TITLES)
}

/// Returns the strictly static redacted Secure Explorer OS title for `lang`.
#[must_use]
pub const fn explorer_window_title(lang: Lang) -> &'static str {
    pick(lang, ALL_EXPLORER_WINDOW_TITLES)
}

/// Returns the strictly static redacted Secure Viewer OS title for `lang`.
#[must_use]
pub const fn viewer_window_title(lang: Lang) -> &'static str {
    pick(lang, ALL_VIEWER_WINDOW_TITLES)
}

// ---------------------------------------------------------------------------
// Shared GUI primitives (Theme, Toggle, Dialog filters, Timers, Security, PasswordGen)
// ---------------------------------------------------------------------------

const T_THEME_DARK: L8 = [
    "Dark theme",
    "Тёмная тема",
    "Dunkelmodus",
    "Thème sombre",
    "Tema oscuro",
    "Tema escuro",
    "深色主题",
    "ダークテーマ",
];
const T_THEME_LIGHT: L8 = [
    "Light theme",
    "Светлая тема",
    "Hellmodus",
    "Thème clair",
    "Tema claro",
    "Tema claro",
    "浅色主题",
    "ライトテーマ",
];

/// Localized button caption for switching to the opposite visual theme.
#[must_use]
pub const fn theme_toggle_label(mode: ThemeMode, lang: Lang) -> &'static str {
    match mode {
        ThemeMode::Light => pick(lang, T_THEME_DARK),
        ThemeMode::Dark => pick(lang, T_THEME_LIGHT),
    }
}

const T_PILL_ON: L8 = ["On", "Вкл", "Ein", "Oui", "On", "On", "开", "オン"];
const T_PILL_OFF: L8 = ["Off", "Выкл", "Aus", "Non", "Off", "Off", "关", "オフ"];

/// Compact pill text for Fluent toggle-switch rows.
#[must_use]
pub const fn toggle_pill_label_for_lang(is_on: bool, lang: Lang) -> &'static str {
    if is_on {
        pick(lang, T_PILL_ON)
    } else {
        pick(lang, T_PILL_OFF)
    }
}

const T_ALL_FILES_FILTER: L8 = [
    "All files (*.*)",
    "Все файлы (*.*)",
    "Alle Dateien (*.*)",
    "Tous les fichiers (*.*)",
    "Todos los archivos (*.*)",
    "Todos os arquivos (*.*)",
    "所有文件 (*.*)",
    "すべてのファイル (*.*)",
];

/// Builds a double-NUL-terminated UTF-16 Win32 `OPENFILENAMEW` file filter for `lang`.
#[must_use]
pub fn all_files_dialog_filter_w(lang: Lang) -> Vec<u16> {
    let label = pick(lang, T_ALL_FILES_FILTER);
    let mut out: Vec<u16> = label.encode_utf16().collect();
    out.push(0);
    out.extend("*.*".encode_utf16());
    out.push(0);
    out.push(0);
    out
}

const T_TIMER_60: L8 = [
    "Timer: 60 s",
    "Таймер: 60 с",
    "Timer: 60 s",
    "Minuteur : 60 s",
    "Temporiz.: 60 s",
    "Timer: 60 s",
    "计时器：60 秒",
    "タイマー: 60秒",
];
const T_TIMER_120: L8 = [
    "Timer: 120 s",
    "Таймер: 120 с",
    "Timer: 120 s",
    "Minuteur : 120 s",
    "Temporiz.: 120 s",
    "Timer: 120 s",
    "计时器：120 秒",
    "タイマー: 120秒",
];
const T_TIMER_300: L8 = [
    "Timer: 300 s",
    "Таймер: 300 с",
    "Timer: 300 s",
    "Minuteur : 300 s",
    "Temporiz.: 300 s",
    "Timer: 300 s",
    "计时器：300 秒",
    "タイマー: 300秒",
];
const T_TIMER_OFF: L8 = [
    "Timer: Off",
    "Таймер: Выкл",
    "Timer: Aus",
    "Minuteur : Non",
    "Temporiz.: Off",
    "Timer: Desl.",
    "计时器：关",
    "タイマー: オフ",
];

/// Localized toolbar label for [`AutoClosePreset`].
#[must_use]
pub const fn auto_close_preset_label(preset: AutoClosePreset, lang: Lang) -> &'static str {
    let table = match preset {
        AutoClosePreset::Sec60 => T_TIMER_60,
        AutoClosePreset::Sec120 => T_TIMER_120,
        AutoClosePreset::Sec300 => T_TIMER_300,
        AutoClosePreset::Off => T_TIMER_OFF,
    };
    pick(lang, table)
}

// Security degradation banner pieces (`CRT6-L02`, `CRT6-L05`, `CRT7-L06`)
const T_SEC_WARN_PREFIX: L8 = [
    "Warning",
    "Внимание",
    "Warnung",
    "Attention",
    "Atención",
    "Atenção",
    "警告",
    "警告",
];
const T_SEC_VLOCK_DEGRADED: L8 = [
    "VirtualLock exhausted (Zeroizing RAM)",
    "VirtualLock исчерпан (Zeroizing RAM)",
    "VirtualLock erschöpft (Zeroizing RAM)",
    "VirtualLock épuisé (RAM Zeroizing)",
    "VirtualLock agotado (RAM Zeroizing)",
    "VirtualLock esgotado (RAM Zeroizing)",
    "VirtualLock 已耗尽（Zeroizing RAM）",
    "VirtualLock 上限超過（Zeroizing RAM）",
];
const T_SEC_DACL_DEGRADED: L8 = [
    "DACL not applied",
    "DACL не применён",
    "DACL nicht angewendet",
    "DACL non appliqué",
    "DACL no aplicado",
    "DACL não aplicado",
    "未应用 DACL",
    "DACL 未適用",
];
const T_SEC_MITIGATIONS_KEY: L8 = [
    "protection policies",
    "политик защиты",
    "Schutzrichtlinien",
    "politiques de protection",
    "políticas de protección",
    "políticas de proteção",
    "保护策略",
    "保護ポリシー",
];
const T_SEC_MITIGATIONS_PREFIX: L8 = [
    "Some protection policies inactive",
    "Часть политик защиты не активна",
    "Einige Schutzrichtlinien inaktiv",
    "Certaines politiques de protection inactives",
    "Algunas políticas de protección inactivas",
    "Algumas políticas de proteção inativas",
    "部分保护策略未激活",
    "一部の保護ポリシーが無効",
];

/// Localized security degradation warning word (`Warning` / `Внимание` / ...).
#[must_use]
pub const fn security_warning_prefix(lang: Lang) -> &'static str {
    pick(lang, T_SEC_WARN_PREFIX)
}

/// Localized `VirtualLock` degradation fragment.
#[must_use]
pub const fn security_vlock_degraded(lang: Lang) -> &'static str {
    pick(lang, T_SEC_VLOCK_DEGRADED)
}

/// Localized Process/Thread DACL degradation fragment.
#[must_use]
pub const fn security_dacl_degraded(lang: Lang) -> &'static str {
    pick(lang, T_SEC_DACL_DEGRADED)
}

/// Substring marker used to avoid duplicate startup-mitigation fragments in composed banners.
#[must_use]
pub const fn security_mitigations_dedup_key(lang: Lang) -> &'static str {
    pick(lang, T_SEC_MITIGATIONS_KEY)
}

/// Formats missing critical startup mitigation bitmask in `lang`.
#[must_use]
pub fn security_mitigations_degraded(mask: u32, lang: Lang) -> String {
    format!("{} (0x{mask:08X})", pick(lang, T_SEC_MITIGATIONS_PREFIX))
}

// ---------------------------------------------------------------------------
// PasswordGenOverlay strings (`Ctrl+G`)
// ---------------------------------------------------------------------------

const T_PWGEN_TITLE: L8 = [
    "Offline OS CSPRNG Password Generator (VirtualLock RAM)",
    "Офлайн-генератор паролей OS CSPRNG (VirtualLock RAM)",
    "Offline-Passwortgenerator OS CSPRNG (VirtualLock RAM)",
    "Générateur hors ligne OS CSPRNG (RAM VirtualLock)",
    "Generador sin conexión OS CSPRNG (RAM VirtualLock)",
    "Gerador offline OS CSPRNG (RAM VirtualLock)",
    "离线 OS CSPRNG 密码生成器（VirtualLock RAM）",
    "オフライン OS CSPRNG パスワード生成（VirtualLock RAM）",
];
const T_PWGEN_WDA_MASKED: L8 = [
    "WDA inactive: preview hidden (Insert / Copy remain active)",
    "WDA не активна: показ скрыт (Вставить / Копировать активны)",
    "WDA inaktiv: Vorschau ausgeblendet (Einfügen / Kopieren aktiv)",
    "WDA inactif : aperçu masqué (Insérer / Copier actifs)",
    "WDA inactivo: vista oculta (Insertar / Copiar activos)",
    "WDA inativo: prévia oculta (Inserir / Copiar ativos)",
    "WDA 未激活：已隐藏预览（插入 / 复制仍可用）",
    "WDA 無効：プレビュー非表示（挿入 / コピーは有効）",
];
const T_PWGEN_HINT1: L8 = [
    "←/→ length • 1–6 options • R/Space — new password",
    "←/→ длина • 1–6 опции • R/Пробел — новый пароль",
    "←/→ Länge • 1–6 Optionen • R/Leertaste — neu erzeugen",
    "←/→ longueur • 1–6 options • R/Espace — nouveau mot de passe",
    "←/→ longitud • 1–6 opciones • R/Espacio — nueva contraseña",
    "←/→ tamanho • 1–6 opções • R/Espaço — nova senha",
    "←/→ 长度 • 1–6 选项 • R/空格 — 重新生成",
    "←/→ 長さ • 1–6 設定 • R/Space — 新規生成",
];
const T_PWGEN_HINT2: L8 = [
    "Protected clipboard (no Windows history or cloud sync)",
    "Защищённый буфер обмена (без истории и облака Windows)",
    "Geschützte Zwischenablage (kein Windows-Verlauf/Cloud)",
    "Presse-papiers protégé (sans historique ni cloud Windows)",
    "Portapapeles protegido (sin historial ni nube de Windows)",
    "Área de transferência protegida (sem histórico ou nuvem)",
    "受保护剪贴板（不进入 Windows 历史记录或云同步）",
    "保護クリップボード（Windows 履歴・クラウド同期なし）",
];
const T_PWGEN_TOGGLE_5: L8 = [
    "5: No 0O1lI",
    "5: Без 0O1lI",
    "5: Ohne 0O1lI",
    "5: Sans 0O1lI",
    "5: Sin 0O1lI",
    "5: Sem 0O1lI",
    "5: 排除 0O1lI",
    "5: 0O1lI除外",
];
const T_PWGEN_TOGGLE_6: L8 = [
    "6: Pronounceable",
    "6: Произносимый",
    "6: Aussprechbar",
    "6: Prononçable",
    "6: Pronunciable",
    "6: Pronunciável",
    "6: 易读音节",
    "6: 発音可能",
];
const T_PWGEN_ERR: L8 = [
    "Failed to generate password from system OS CSPRNG.",
    "Ошибка генерации пароля из системного OS CSPRNG.",
    "Passwort konnte nicht über den OS-CSPRNG erzeugt werden.",
    "Échec de génération du mot de passe via l'OS CSPRNG.",
    "Error al generar la contraseña desde el OS CSPRNG.",
    "Falha ao gerar senha pelo OS CSPRNG do sistema.",
    "无法从系统 OS CSPRNG 生成密码。",
    "システム OS CSPRNG からのパスワード生成に失敗しました。",
];
const T_PWGEN_BTN_NEW: L8 = [
    "New (R)",
    "Новый (R)",
    "Neu (R)",
    "Nouveau (R)",
    "Nueva (R)",
    "Nova (R)",
    "重新生成 (R)",
    "新規 (R)",
];
const T_PWGEN_BTN_INSERT: L8 = [
    "Insert (Enter)",
    "Вставить (Enter)",
    "Einfügen (Enter)",
    "Insérer (Entrée)",
    "Insertar (Enter)",
    "Inserir (Enter)",
    "插入 (Enter)",
    "挿入 (Enter)",
];
const T_PWGEN_BTN_COPY_SHORT: L8 = [
    "Copy (C)",
    "В буфер (C)",
    "Kopieren (C)",
    "Copier (C)",
    "Copiar (C)",
    "Copiar (C)",
    "复制 (C)",
    "コピー (C)",
];
const T_PWGEN_BTN_COPY_FULL: L8 = [
    "Copy (protected clipboard)",
    "Копировать (защищённый буфер)",
    "Kopieren (geschützt)",
    "Copier (presse-papiers protégé)",
    "Copiar (portapapeles protegido)",
    "Copiar (área de transferência protegida)",
    "复制（受保护剪贴板）",
    "コピー（保護クリップボード）",
];
const T_BTN_CLOSE_ESC: L8 = [
    "Close (Esc)",
    "Закрыть (Esc)",
    "Schließen (Esc)",
    "Fermer (Échap)",
    "Cerrar (Esc)",
    "Fechar (Esc)",
    "关闭 (Esc)",
    "閉じる (Esc)",
];

#[must_use]
pub const fn pwgen_title(lang: Lang) -> &'static str {
    pick(lang, T_PWGEN_TITLE)
}

#[must_use]
pub const fn pwgen_wda_masked(lang: Lang) -> &'static str {
    pick(lang, T_PWGEN_WDA_MASKED)
}

#[must_use]
pub const fn pwgen_hint1(lang: Lang) -> &'static str {
    pick(lang, T_PWGEN_HINT1)
}

#[must_use]
pub const fn pwgen_hint2(lang: Lang) -> &'static str {
    pick(lang, T_PWGEN_HINT2)
}

#[must_use]
pub const fn pwgen_toggle_labels(lang: Lang) -> [&'static str; 6] {
    [
        "1: A–Z",
        "2: a–z",
        "3: 0–9",
        "4: !@#",
        pick(lang, T_PWGEN_TOGGLE_5),
        pick(lang, T_PWGEN_TOGGLE_6),
    ]
}

#[must_use]
pub const fn pwgen_err(lang: Lang) -> &'static str {
    pick(lang, T_PWGEN_ERR)
}

#[must_use]
pub fn pwgen_length_entropy_line(len: usize, entropy_bits: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Length: {len} (12..64)  •  Entropy: ~{entropy_bits} bits"),
        Lang::Ru => format!("Длина: {len} (12..64)  •  Энтропия: ~{entropy_bits} бит"),
        Lang::De => format!("Länge: {len} (12..64)  •  Entropie: ~{entropy_bits} Bit"),
        Lang::Fr => format!("Longueur : {len} (12..64)  •  Entropie : ~{entropy_bits} bits"),
        Lang::Es => format!("Longitud: {len} (12..64)  •  Entropía: ~{entropy_bits} bits"),
        Lang::PtBr => format!("Tamanho: {len} (12..64)  •  Entropia: ~{entropy_bits} bits"),
        Lang::ZhCn => format!("长度：{len} (12..64)  •  熵值：~{entropy_bits} 位"),
        Lang::Ja => format!("長さ: {len} (12..64)  •  エントロピー: ~{entropy_bits} ビット"),
    }
}

#[must_use]
pub const fn pwgen_btn_new(lang: Lang) -> &'static str {
    pick(lang, T_PWGEN_BTN_NEW)
}

#[must_use]
pub const fn pwgen_btn_insert(lang: Lang) -> &'static str {
    pick(lang, T_PWGEN_BTN_INSERT)
}

#[must_use]
pub const fn pwgen_btn_copy(can_insert: bool, lang: Lang) -> &'static str {
    if can_insert {
        pick(lang, T_PWGEN_BTN_COPY_SHORT)
    } else {
        pick(lang, T_PWGEN_BTN_COPY_FULL)
    }
}

#[must_use]
pub const fn btn_close_esc(lang: Lang) -> &'static str {
    pick(lang, T_BTN_CLOSE_ESC)
}

// Language Switcher Popover header
const T_LANG_POPOVER_HEADER: L8 = [
    "Interface language",
    "Язык интерфейса",
    "Sprache",
    "Langue de l'interface",
    "Idioma de la interfaz",
    "Idioma da interface",
    "界面语言",
    "表示言語",
];

#[must_use]
pub const fn lang_popover_header(lang: Lang) -> &'static str {
    pick(lang, T_LANG_POPOVER_HEADER)
}

/// Localized compact keyboard-shortcut badge for `Ctrl+F` (`DE`: `Strg+F`, `CRT15-S5-01`).
#[must_use]
pub const fn kbd_ctrl_f(lang: Lang) -> &'static str {
    match lang {
        Lang::De => "Strg+F",
        _ => "Ctrl+F",
    }
}

/// Localized compact keyboard-shortcut badge for `Ctrl+N` (`DE`: `Strg+N`, `CRT15-S5-01`).
#[must_use]
pub const fn kbd_ctrl_n(lang: Lang) -> &'static str {
    match lang {
        Lang::De => "Strg+N",
        _ => "Ctrl+N",
    }
}

/// Localized compact keyboard-shortcut badge for `Ctrl+G` (`DE`: `Strg+G`, `CRT15-S5-01`).
#[must_use]
pub const fn kbd_ctrl_g(lang: Lang) -> &'static str {
    match lang {
        Lang::De => "Strg+G",
        _ => "Ctrl+G",
    }
}

/// Localized compact keyboard-shortcut badge for `Del` (`DE`: `Entf`, `FR`: `Suppr`, `ES`: `Supr`, `CRT15-S5-01`).
#[must_use]
pub const fn kbd_del(lang: Lang) -> &'static str {
    match lang {
        Lang::De => "Entf",
        Lang::Fr => "Suppr",
        Lang::Es => "Supr",
        _ => "Del",
    }
}

/// Localized compact keyboard-shortcut badge for `Enter` (`FR`: `Entrée`, `CRT16-S1-01`).
#[must_use]
pub const fn kbd_enter(lang: Lang) -> &'static str {
    match lang {
        Lang::Fr => "Entrée",
        _ => "Enter",
    }
}

/// Localized search-bar shortcut hint for `Enter / Shift+Enter` (`CRT16-S1-01`).
///
/// Max UTF-8 length is `22` bytes (`"Enter / Umschalt+Enter"`), fitting strictly inside the
/// `+96` B zero-realloc `Zeroizing` capacity in `fluent_viewer.rs`.
#[must_use]
pub const fn kbd_enter_shift_enter(lang: Lang) -> &'static str {
    match lang {
        Lang::De => "Enter / Umschalt+Enter",
        Lang::Fr => "Entrée / Maj+Entrée",
        Lang::Es => "Enter / Mayús+Enter",
        _ => "Enter / Shift+Enter",
    }
}

/// Localized compact keyboard-shortcut badge for `Esc` (`FR`: `Échap`, `CRT16-S1-01`).
#[must_use]
pub const fn kbd_esc(lang: Lang) -> &'static str {
    match lang {
        Lang::Fr => "Échap",
        _ => "Esc",
    }
}

// Protected Clipboard error messages (`viewer_security::copy_protected_utf8`)
const T_CLIP_ERR_MARKERS: L8 = [
    "Failed to register Windows protected clipboard markers.",
    "Не удалось зарегистрировать защитные маркеры буфера обмена Windows.",
    "Schutzmarker für die Windows-Zwischenablage konnten nicht registriert werden.",
    "Impossible d'enregistrer les marqueurs de protection du presse-papiers Windows.",
    "No se pudieron registrar los marcadores de protección del portapapeles de Windows.",
    "Falha ao registrar marcadores de proteção da área de transferência do Windows.",
    "无法注册 Windows 受保护剪贴板标记。",
    "Windows 保護クリップボードマーカーを登録できませんでした。",
];
const T_CLIP_ERR_OPEN: L8 = [
    "Failed to open the Windows clipboard (busy in another application).",
    "Не удалось открыть буфер обмена Windows (занят другой программой).",
    "Windows-Zwischenablage konnte nicht geöffnet werden (durch anderes Programm belegt).",
    "Impossible d'ouvrir le presse-papiers Windows (occupé par une autre application).",
    "No se pudo abrir el portapapeles de Windows (ocupado por otra aplicación).",
    "Falha ao abrir a área de transferência do Windows (ocupada por outro aplicativo).",
    "无法打开 Windows 剪贴板（正被其他程序占用）。",
    "Windows クリップボードを開けませんでした（他のアプリが使用中）。",
];
const T_CLIP_ERR_EMPTY: L8 = [
    "Failed to clear the clipboard before protected copy.",
    "Не удалось очистить буфер обмена перед защищённым копированием.",
    "Zwischenablage konnte vor dem geschützten Kopieren nicht geleert werden.",
    "Impossible de vider le presse-papiers avant la copie protégée.",
    "No se pudo vaciar el portapapeles antes de la copia protegida.",
    "Falha ao limpar a área de transferência antes da cópia protegida.",
    "受保护复制前无法清空剪贴板。",
    "保護コピー前にクリップボードを空にできませんでした。",
];
const T_CLIP_ERR_ALLOC: L8 = [
    "Insufficient memory for protected clipboard copy.",
    "Недостаточно памяти для защищённого копирования в буфер обмена.",
    "Nicht genügend Speicher für geschütztes Kopieren in die Zwischenablage.",
    "Mémoire insuffisante pour la copie protégée dans le presse-papiers.",
    "Memoria insuficiente para la copia protegida en el portapapeles.",
    "Memória insuficiente para cópia protegida na área de transferência.",
    "内存不足，无法执行受保护剪贴板复制。",
    "保護クリップボードコピー用のメモリが不足しています。",
];
const T_CLIP_ERR_LOCK: L8 = [
    "Failed to lock clipboard memory.",
    "Не удалось заблокировать память буфера обмена.",
    "Zwischenablagespeicher konnte nicht gesperrt werden.",
    "Impossible de verrouiller la mémoire du presse-papiers.",
    "No se pudo bloquear la memoria del portapapeles.",
    "Falha ao bloquear a memória da área de transferência.",
    "无法锁定剪贴板内存。",
    "クリップボードメモリをロックできませんでした。",
];
const T_CLIP_ERR_SET: L8 = [
    "Failed to write text to the Windows clipboard.",
    "Не удалось записать текст в буфер обмена Windows.",
    "Text konnte nicht in die Windows-Zwischenablage geschrieben werden.",
    "Impossible d'écrire le texte dans le presse-papiers Windows.",
    "No se pudo escribir el texto en el portapapeles de Windows.",
    "Falha ao gravar texto na área de transferência do Windows.",
    "无法向 Windows 剪贴板写入文本。",
    "Windows クリップボードへテキストを書き込めませんでした。",
];
const T_CLIP_ERR_APPLY_MARKERS: L8 = [
    "Failed to apply Windows protected clipboard markers (copy cancelled).",
    "Не удалось установить защитные маркеры буфера обмена Windows (операция отменена).",
    "Schutzmarker für die Windows-Zwischenablage konnten nicht gesetzt werden (abgebrochen).",
    "Impossible d'appliquer les marqueurs de protection du presse-papiers Windows (copie annulée).",
    "No se pudieron aplicar los marcadores de protección del portapapeles de Windows (cancelado).",
    "Falha ao aplicar marcadores de proteção na área de transferência do Windows (cancelado).",
    "无法应用 Windows 受保护剪贴板标记（操作已取消）。",
    "Windows 保護クリップボードマーカーの設定に失敗しました（操作中止）。",
];

#[must_use]
pub const fn clip_err_markers(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_ERR_MARKERS)
}
#[must_use]
pub const fn clip_err_open(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_ERR_OPEN)
}
#[must_use]
pub const fn clip_err_empty(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_ERR_EMPTY)
}
#[must_use]
pub const fn clip_err_alloc(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_ERR_ALLOC)
}
#[must_use]
pub const fn clip_err_lock(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_ERR_LOCK)
}
#[must_use]
pub const fn clip_err_set(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_ERR_SET)
}
#[must_use]
pub const fn clip_err_apply_markers(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_ERR_APPLY_MARKERS)
}
