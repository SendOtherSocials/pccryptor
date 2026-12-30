//! Top-8 localization for `state.rs` (bytes/speed units, error messages, overwrite/shred prompts,
//! batch summaries, form validation, and source-path inspection hints).

use std::fmt::Write as _;
use std::io;
use std::path::Path;

use pccryptor_core::{
    legacy_tfs1_no_mac_shred_notice, localize_crypto_format_reason,
    localize_zip_archive_error_text, pick, rar_unsupported_notice, ssd_wear_leveling_notice,
    BatchSummary, CryptoError, FileFormat, Lang, OperationMode,
};

use crate::i18n_gui::L8;
use crate::state::{plural_files_ru, plural_objects_ru, BannerTone, OverwriteCheck};

const T_UNIT_B: L8 = ["B", "Б", "B", "o", "B", "B", "B", "B"];
const T_UNIT_KB: L8 = ["KB", "КБ", "KB", "ko", "KB", "KB", "KB", "KB"];
const T_UNIT_MB: L8 = ["MB", "МБ", "MB", "Mo", "MB", "MB", "MB", "MB"];
const T_UNIT_GB: L8 = ["GB", "ГБ", "GB", "Go", "GB", "GB", "GB", "GB"];
const T_PER_SEC: L8 = ["/s", "/с", "/s", "/s", "/s", "/s", "/秒", "/秒"];

/// Formats a byte count into concise units for `lang`.
#[must_use]
pub fn format_bytes(bytes: u64, lang: Lang) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;

    if bytes >= GIB {
        let whole = bytes / GIB;
        let tenths = ((bytes % GIB) * 10) / GIB;
        format!("{whole}.{tenths} {}", pick(lang, T_UNIT_GB))
    } else if bytes >= MIB {
        let whole = bytes / MIB;
        let tenths = ((bytes % MIB) * 10) / MIB;
        format!("{whole}.{tenths} {}", pick(lang, T_UNIT_MB))
    } else if bytes >= KIB {
        let whole = bytes / KIB;
        let tenths = ((bytes % KIB) * 10) / KIB;
        format!("{whole}.{tenths} {}", pick(lang, T_UNIT_KB))
    } else {
        format!("{bytes} {}", pick(lang, T_UNIT_B))
    }
}

/// Formats throughput in bytes/sec into concise units for `lang`.
#[must_use]
pub fn format_speed(bytes_per_sec: u64, lang: Lang) -> String {
    format!(
        "{}{}",
        format_bytes(bytes_per_sec, lang),
        pick(lang, T_PER_SEC)
    )
}

/// Returns a grammatically localized file count phrase (`"1 file"`, `"3 файла"`, `"3 Dateien"`, ...).
#[must_use]
pub fn format_files_count(n: u64, lang: Lang) -> String {
    match lang {
        Lang::En => {
            if n == 1 {
                String::from("1 file")
            } else {
                format!("{n} files")
            }
        }
        Lang::Ru => format!(
            "{n} {}",
            plural_files_ru(usize::try_from(n).unwrap_or(usize::MAX))
        ),
        Lang::De => {
            if n == 1 {
                String::from("1 Datei")
            } else {
                format!("{n} Dateien")
            }
        }
        Lang::Fr => {
            if n <= 1 {
                format!("{n} fichier")
            } else {
                format!("{n} fichiers")
            }
        }
        Lang::Es => {
            if n == 1 {
                String::from("1 archivo")
            } else {
                format!("{n} archivos")
            }
        }
        Lang::PtBr => {
            if n == 1 {
                String::from("1 arquivo")
            } else {
                format!("{n} arquivos")
            }
        }
        Lang::ZhCn => format!("{n} 个文件"),
        Lang::Ja => format!("{n} 件のファイル"),
    }
}

/// Returns a grammatically localized item/object count phrase (`"5 items"`, `"5 объектов"`, ...).
#[must_use]
pub fn format_objects_count(n: usize, lang: Lang) -> String {
    match lang {
        Lang::En => {
            if n == 1 {
                String::from("1 item")
            } else {
                format!("{n} items")
            }
        }
        Lang::Ru => format!("{n} {}", plural_objects_ru(n)),
        Lang::De => {
            if n == 1 {
                String::from("1 Objekt")
            } else {
                format!("{n} Objekte")
            }
        }
        Lang::Fr => {
            if n <= 1 {
                format!("{n} élément")
            } else {
                format!("{n} éléments")
            }
        }
        Lang::Es => {
            if n == 1 {
                String::from("1 elemento")
            } else {
                format!("{n} elementos")
            }
        }
        Lang::PtBr => {
            if n == 1 {
                String::from("1 item")
            } else {
                format!("{n} itens")
            }
        }
        Lang::ZhCn => format!("{n} 项"),
        Lang::Ja => format!("{n} 件"),
    }
}

// ---------------------------------------------------------------------------
// Source-path hints & form validation
// ---------------------------------------------------------------------------

const T_HINT_EMPTY_ENC: L8 = [
    "Choose a file or folder (or drag and drop it here) to encrypt.",
    "Выберите файл или папку (или перетащите их в окно) для шифрования.",
    "Datei oder Ordner wählen (oder ins Fenster ziehen) zum Verschlüsseln.",
    "Choisissez un fichier ou dossier (ou glissez-le ici) à chiffrer.",
    "Elija un archivo o carpeta (o arrástrelo aquí) para cifrar.",
    "Escolha um arquivo ou pasta (ou arraste para cá) para criptografar.",
    "选择文件或文件夹（或拖拽到窗口中）进行加密。",
    "暗号化するファイルまたはフォルダを選択（またはここへドロップ）してください。",
];
const T_HINT_EMPTY_DEC: L8 = [
    "Choose an encrypted file or folder to decrypt (TFS2/TFS1/.ssp/.age).",
    "Выберите зашифрованный файл или папку для расшифровки (TFS2/TFS1/.ssp/.age).",
    "Verschlüsselte Datei oder Ordner zum Entschlüsseln wählen (TFS2/TFS1/.ssp/.age).",
    "Choisissez un fichier ou dossier chiffré à déchiffrer (TFS2/TFS1/.ssp/.age).",
    "Elija un archivo o carpeta cifrada para descifrar (TFS2/TFS1/.ssp/.age).",
    "Escolha um arquivo ou pasta criptografada para descriptografar (TFS2/TFS1/.ssp/.age).",
    "选择要解密的加密文件或文件夹（TFS2/TFS1/.ssp/.age）。",
    "復号する暗号化ファイルまたはフォルダを選択してください（TFS2/TFS1/.ssp/.age）。",
];
const T_HINT_NOT_FOUND: L8 = [
    "The specified source path was not found on disk yet.",
    "Указанный исходный путь пока не найден на диске.",
    "Der angegebene Quellpfad wurde auf dem Datenträger nicht gefunden.",
    "Le chemin source indiqué est introuvable sur le disque.",
    "La ruta de origen indicada no se encontró en el disco.",
    "O caminho de origem informado não foi encontrado no disco.",
    "磁盘上未找到指定的源路径。",
    "指定されたソースパスがディスク上に見つかりません。",
];
const T_HINT_SYMLINK: L8 = [
    "Symbolic links and NTFS junctions are forbidden by security policy.",
    "Символические ссылки и точки соединения NTFS запрещены политикой безопасности.",
    "Symbolische Links und NTFS-Verbindungspunkte sind aus Sicherheitsgründen verboten.",
    "Les liens symboliques et jonctions NTFS sont interdits par la politique de sécurité.",
    "Los enlaces simbólicos y puntos de unión NTFS están prohibidos por seguridad.",
    "Links simbólicos e junções NTFS são proibidos pela política de segurança.",
    "安全策略禁止符号链接和 NTFS 联接点。",
    "セキュリティポリシーにより、シンボリックリンクおよび NTFS ジャンクションは禁止されています。",
];
const T_HINT_DIR_ENC: L8 = [
    "Source: folder — the entire directory tree will be encrypted recursively.",
    "Источник: папка — вся структура каталогов будет зашифрована рекурсивно.",
    "Quelle: Ordner — die gesamte Verzeichnisstruktur wird rekursiv verschlüsselt.",
    "Source : dossier — toute l'arborescence sera chiffrée récursivement.",
    "Origen: carpeta — toda la estructura de directorios se cifrará recursivamente.",
    "Origem: pasta — toda a árvore de diretórios será criptografada recursivamente.",
    "源：文件夹 — 将递归加密整个目录树。",
    "ソース：フォルダ — ディレクトリ構造全体を再帰的に暗号化します。",
];
const T_HINT_DIR_DEC: L8 = [
    "Source: folder — TFS2 / TFS1 format is detected automatically for every file.",
    "Источник: папка — формат TFS2 / TFS1 определится автоматически для каждого файла.",
    "Quelle: Ordner — das Format TFS2 / TFS1 wird für jede Datei automatisch erkannt.",
    "Source : dossier — le format TFS2 / TFS1 est détecté automatiquement par fichier.",
    "Origen: carpeta — el formato TFS2 / TFS1 se detecta automáticamente en cada archivo.",
    "Origem: pasta — o formato TFS2 / TFS1 é detectado automaticamente em cada arquivo.",
    "源：文件夹 — 自动识别每个文件的 TFS2 / TFS1 格式。",
    "ソース：フォルダ — 各ファイルの TFS2 / TFS1 形式を自動判別します。",
];
const T_HINT_NOT_REGULAR: L8 = [
    "Source must be a regular file or folder.",
    "Источник должен быть обычным файлом или папкой.",
    "Die Quelle muss eine reguläre Datei oder ein Ordner sein.",
    "La source doit être un fichier standard ou un dossier.",
    "El origen debe ser un archivo normal o una carpeta.",
    "A origem deve ser um arquivo comum ou uma pasta.",
    "源必须是普通文件或文件夹。",
    "ソースは通常のファイルまたはフォルダである必要があります。",
];

#[must_use]
pub const fn hint_empty(mode: OperationMode, lang: Lang) -> &'static str {
    match mode {
        OperationMode::Encrypt => pick(lang, T_HINT_EMPTY_ENC),
        OperationMode::Decrypt => pick(lang, T_HINT_EMPTY_DEC),
    }
}

#[must_use]
pub const fn hint_not_found(lang: Lang) -> &'static str {
    pick(lang, T_HINT_NOT_FOUND)
}

#[must_use]
pub const fn hint_symlink(lang: Lang) -> &'static str {
    pick(lang, T_HINT_SYMLINK)
}

#[must_use]
pub const fn hint_dir(mode: OperationMode, lang: Lang) -> &'static str {
    match mode {
        OperationMode::Encrypt => pick(lang, T_HINT_DIR_ENC),
        OperationMode::Decrypt => pick(lang, T_HINT_DIR_DEC),
    }
}

#[must_use]
pub const fn hint_not_regular(lang: Lang) -> &'static str {
    pick(lang, T_HINT_NOT_REGULAR)
}

#[must_use]
pub fn hint_file_size(bytes: u64, lang: Lang) -> String {
    let sz = format_bytes(bytes, lang);
    match lang {
        Lang::En => format!("Source: file ({sz})."),
        Lang::Ru => format!("Источник: файл ({sz})."),
        Lang::De => format!("Quelle: Datei ({sz})."),
        Lang::Fr => format!("Source : fichier ({sz})."),
        Lang::Es => format!("Origen: archivo ({sz})."),
        Lang::PtBr => format!("Origem: arquivo ({sz})."),
        Lang::ZhCn => format!("源：文件（{sz}）。"),
        Lang::Ja => format!("ソース：ファイル（{sz}）。"),
    }
}

#[must_use]
pub fn hint_detected_tfs2(orig_size: u64, lang: Lang) -> String {
    let sz = format_bytes(orig_size, lang);
    match lang {
        Lang::En => format!("Detected TFS2 format (HMAC-SHA256, original size {sz})."),
        Lang::Ru => format!("Обнаружен формат TFS2 (HMAC-SHA256, исходный размер {sz})."),
        Lang::De => format!("TFS2-Format erkannt (HMAC-SHA256, Originalgröße {sz})."),
        Lang::Fr => format!("Format TFS2 détecté (HMAC-SHA256, taille d'origine {sz})."),
        Lang::Es => format!("Formato TFS2 detectado (HMAC-SHA256, tamaño original {sz})."),
        Lang::PtBr => format!("Formato TFS2 detectado (HMAC-SHA256, tamanho original {sz})."),
        Lang::ZhCn => format!("检测到 TFS2 格式（HMAC-SHA256，原始大小 {sz}）。"),
        Lang::Ja => format!("TFS2 形式を検出しました（HMAC-SHA256、元サイズ {sz}）。"),
    }
}

#[must_use]
pub fn hint_detected_tfs1(orig_size: u64, lang: Lang) -> String {
    let sz = format_bytes(orig_size, lang);
    match lang {
        Lang::En => format!(
            "Warning: legacy TFS1 format ({sz}) — decryption is supported, but TFS1 does not verify password correctness (no MAC tag)."
        ),
        Lang::Ru => format!(
            "Внимание: устаревший формат TFS1 ({sz}) — расшифровка поддерживается, но TFS1 не проверяет правильность пароля (нет MAC-тега)."
        ),
        Lang::De => format!(
            "Warnung: veraltetes TFS1-Format ({sz}) — Entschlüsselung möglich, aber TFS1 prüft das Passwort nicht (kein MAC-Tag)."
        ),
        Lang::Fr => format!(
            "Attention : format TFS1 hérité ({sz}) — déchiffrement pris en charge, mais TFS1 ne vérifie pas le mot de passe (sans MAC)."
        ),
        Lang::Es => format!(
            "Atención: formato TFS1 heredado ({sz}) — se admite el descifrado, pero TFS1 no verifica la contraseña (sin etiqueta MAC)."
        ),
        Lang::PtBr => format!(
            "Atenção: formato TFS1 legado ({sz}) — descriptografia suportada, mas TFS1 não verifica a senha (sem tag MAC)."
        ),
        Lang::ZhCn => format!(
            "警告：旧版 TFS1 格式（{sz}）— 支持解密，但 TFS1 不校验密码正确性（无 MAC 标签）。"
        ),
        Lang::Ja => format!(
            "警告：レガシー TFS1 形式（{sz}）— 復号には対応していますが、TFS1 はパスワードの正しさを検証しません（MAC タグなし）。"
        ),
    }
}

#[must_use]
pub fn hint_detected_sos_tfs1(file_size: u64, lang: Lang) -> String {
    let sz = format_bytes(file_size, lang);
    match lang {
        Lang::En => format!(
            "Warning: SendOtherSocials TFS1 format ({sz}, ZIP archive without MAC tag) — decryption and RAM viewing are supported."
        ),
        Lang::Ru => format!(
            "Внимание: формат SendOtherSocials TFS1 ({sz}, архив ZIP без MAC-тега) — поддерживаются расшифровка и просмотр в RAM."
        ),
        Lang::De => format!(
            "Warnung: SendOtherSocials-TFS1-Format ({sz}, ZIP ohne MAC-Tag) — Entschlüsselung und RAM-Ansicht werden unterstützt."
        ),
        Lang::Fr => format!(
            "Attention : format SendOtherSocials TFS1 ({sz}, archive ZIP sans MAC) — déchiffrement et vue en RAM pris en charge."
        ),
        Lang::Es => format!(
            "Atención: formato SendOtherSocials TFS1 ({sz}, ZIP sin etiqueta MAC) — admite descifrado y vista en RAM."
        ),
        Lang::PtBr => format!(
            "Atenção: formato SendOtherSocials TFS1 ({sz}, ZIP sem tag MAC) — suporta descriptografia e visualização em RAM."
        ),
        Lang::ZhCn => format!(
            "警告：SendOtherSocials TFS1 格式（{sz}，无 MAC 标签的 ZIP 归档）— 支持解密与 RAM 查看。"
        ),
        Lang::Ja => format!(
            "警告：SendOtherSocials TFS1 形式（{sz}、MAC なし ZIP アーカイブ）— 復号および RAM 表示に対応しています。"
        ),
    }
}

#[must_use]
pub fn hint_detected_ssp1(version: u8, recipients: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Detected post-quantum SendOtherSocials SSP1 v{version} (ML-KEM + AES-256-GCM, recipients: {recipients}). Requires .ssbk key vault."
        ),
        Lang::Ru => format!(
            "Обнаружен постквантовый SendOtherSocials SSP1 v{version} (ML-KEM + AES-256-GCM, получателей: {recipients}). Требуется хранилище ключей .ssbk."
        ),
        Lang::De => format!(
            "Post-Quantum SendOtherSocials SSP1 v{version} erkannt (ML-KEM + AES-256-GCM, Empfänger: {recipients}). .ssbk-Schlüsselspeicher erforderlich."
        ),
        Lang::Fr => format!(
            "SendOtherSocials SSP1 v{version} post-quantique détecté (ML-KEM + AES-256-GCM, destinataires : {recipients}). Coffre .ssbk requis."
        ),
        Lang::Es => format!(
            "Detectado SendOtherSocials SSP1 v{version} poscuántico (ML-KEM + AES-256-GCM, destinatarios: {recipients}). Requiere bóveda .ssbk."
        ),
        Lang::PtBr => format!(
            "Detectado SendOtherSocials SSP1 v{version} pós-quântico (ML-KEM + AES-256-GCM, destinatários: {recipients}). Requer cofre .ssbk."
        ),
        Lang::ZhCn => format!(
            "检测到后量子 SendOtherSocials SSP1 v{version}（ML-KEM + AES-256-GCM，接收方：{recipients}）。需要 .ssbk 密钥库。"
        ),
        Lang::Ja => format!(
            "耐量子 SendOtherSocials SSP1 v{version} を検出しました（ML-KEM + AES-256-GCM、受信者数: {recipients}）。.ssbk 鍵保管庫が必要です。"
        ),
    }
}

#[must_use]
pub fn hint_detected_age(armored: bool, scrypt: bool, lang: Lang) -> String {
    let enc = if armored {
        "ASCII"
    } else {
        pick(
            lang,
            [
                "binary",
                "бинарный",
                "binär",
                "binaire",
                "binario",
                "binário",
                "二进制",
                "バイナリ",
            ],
        )
    };
    let auth = if scrypt {
        pick(
            lang,
            [
                "scrypt password",
                "пароль scrypt",
                "scrypt-Passwort",
                "mot de passe scrypt",
                "contraseña scrypt",
                "senha scrypt",
                "scrypt 密码",
                "scrypt パスワード",
            ],
        )
    } else {
        pick(
            lang,
            [
                "X25519 key (AGE-SECRET-KEY-1...)",
                "ключ X25519 (AGE-SECRET-KEY-1...)",
                "X25519-Schlüssel (AGE-SECRET-KEY-1...)",
                "clé X25519 (AGE-SECRET-KEY-1...)",
                "clave X25519 (AGE-SECRET-KEY-1...)",
                "chave X25519 (AGE-SECRET-KEY-1...)",
                "X25519 密钥 (AGE-SECRET-KEY-1...)",
                "X25519 鍵 (AGE-SECRET-KEY-1...)",
            ],
        )
    };
    match lang {
        Lang::En => format!(
            "Detected age-encryption.org/v1 ({enc}, {auth}) — decryption and RAM viewing are supported."
        ),
        Lang::Ru => format!(
            "Обнаружен формат age-encryption.org/v1 ({enc}, {auth}) — поддерживаются расшифровка и просмотр в RAM."
        ),
        Lang::De => format!(
            "age-encryption.org/v1 erkannt ({enc}, {auth}) — Entschlüsselung und RAM-Ansicht werden unterstützt."
        ),
        Lang::Fr => format!(
            "Format age-encryption.org/v1 détecté ({enc}, {auth}) — déchiffrement et vue en RAM pris en charge."
        ),
        Lang::Es => format!(
            "Formato age-encryption.org/v1 detectado ({enc}, {auth}) — admite descifrado y vista en RAM."
        ),
        Lang::PtBr => format!(
            "Formato age-encryption.org/v1 detectado ({enc}, {auth}) — suporta descriptografia e visualização em RAM."
        ),
        Lang::ZhCn => format!(
            "检测到 age-encryption.org/v1 格式（{enc}，{auth}）— 支持解密与 RAM 查看。"
        ),
        Lang::Ja => format!(
            "age-encryption.org/v1 形式を検出しました（{enc}、{auth}）— 復号および RAM 表示に対応しています。"
        ),
    }
}

#[must_use]
pub fn hint_plain_archive(badge: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Detected plain {badge} archive (without outer PcCryptor encryption) — safe RAM inspection available (\"RAM Explorer...\")."
        ),
        Lang::Ru => format!(
            "Обнаружен открытый архив {badge} (без внешнего шифрования PcCryptor) — доступен безопасный просмотр в RAM («Проводник в RAM...»)."
        ),
        Lang::De => format!(
            "Unverschlüsseltes {badge}-Archiv erkannt (ohne äußere PcCryptor-Verschlüsselung) — sichere RAM-Ansicht über „RAM-Explorer...“."
        ),
        Lang::Fr => format!(
            "Archive {badge} en clair détectée (sans chiffrement externe PcCryptor) — inspection sécurisée en RAM disponible (« Explorateur RAM... »)."
        ),
        Lang::Es => format!(
            "Archivo comprimido {badge} sin cifrado externo de PcCryptor — inspección segura en RAM disponible («Explorador RAM...»)."
        ),
        Lang::PtBr => format!(
            "Arquivo compactado {badge} sem criptografia externa do PcCryptor — inspeção segura na RAM disponível (\"Explorador RAM...\")."
        ),
        Lang::ZhCn => format!(
            "检测到未加密的 {badge} 普通归档（无外层 PcCryptor 加密）— 可在 RAM 中安全查看（“内存资源管理器...”）。"
        ),
        Lang::Ja => format!(
            "未暗号化の {badge} 通常アーカイブを検出しました（外層暗号化なし）— 「RAM エクスプローラー...」で安全に閲覧できます。"
        ),
    }
}

#[must_use]
pub const fn hint_rar_unsupported(lang: Lang) -> &'static str {
    rar_unsupported_notice(lang)
}

const T_VAL_NO_SRC: L8 = [
    "Specify a source file or folder.",
    "Укажите исходный файл или папку.",
    "Geben Sie eine Quelldatei oder einen Quellordner an.",
    "Indiquez un fichier ou un dossier source.",
    "Indique un archivo o carpeta de origen.",
    "Informe um arquivo ou pasta de origem.",
    "请指定源文件或文件夹。",
    "ソースファイルまたはフォルダを指定してください。",
];
const T_VAL_SRC_MISSING: L8 = [
    "Source file or folder was not found.",
    "Исходный файл или папка не найдены.",
    "Quelldatei oder Quellordner wurde nicht gefunden.",
    "Fichier ou dossier source introuvable.",
    "No se encontró el archivo o la carpeta de origen.",
    "Arquivo ou pasta de origem não encontrado.",
    "未找到源文件或文件夹。",
    "ソースファイルまたはフォルダが見つかりません。",
];
const T_VAL_NO_DST: L8 = [
    "Specify a destination path or folder (\"Save result to\").",
    "Укажите путь или папку назначения («Куда сохранить»).",
    "Geben Sie einen Zielpfad oder Zielordner an („Zielspeicherort“).",
    "Indiquez un chemin ou dossier de destination (« Enregistrer le résultat dans »).",
    "Indique una ruta o carpeta de destino («Guardar resultado en»).",
    "Informe um caminho ou pasta de destino (\"Salvar resultado em\").",
    "请指定目标保存路径或文件夹（“结果保存位置”）。",
    "保存先のパスまたはフォルダ（「保存先」）を指定してください。",
];
const T_VAL_NO_PW: L8 = [
    "Enter a password.",
    "Введите пароль.",
    "Geben Sie ein Passwort ein.",
    "Saisissez un mot de passe.",
    "Introduzca una contraseña.",
    "Digite uma senha.",
    "请输入密码。",
    "パスワードを入力してください。",
];
const T_VAL_PW_MISMATCH: L8 = [
    "Password and confirmation do not match.",
    "Пароль и подтверждение пароля не совпадают.",
    "Passwort und Bestätigung stimmen nicht überein.",
    "Le mot de passe et sa confirmation ne correspondent pas.",
    "La contraseña y la confirmación no coinciden.",
    "A senha e a confirmação não coincidem.",
    "两次输入的密码不一致。",
    "パスワードと確認用パスワードが一致しません。",
];

/// Validates form inputs returning a concise localized validation message for `lang`.
///
/// # Errors
/// Returns a static localized error string when any required input is missing or mismatched.
pub fn validate_inputs_for_lang(
    mode: OperationMode,
    source: &Path,
    destination: &Path,
    password_len: usize,
    confirm_matches: bool,
    lang: Lang,
) -> Result<(), &'static str> {
    if source.as_os_str().is_empty() {
        return Err(pick(lang, T_VAL_NO_SRC));
    }
    if std::fs::symlink_metadata(source).is_err() {
        return Err(pick(lang, T_VAL_SRC_MISSING));
    }
    if destination.as_os_str().is_empty() {
        return Err(pick(lang, T_VAL_NO_DST));
    }
    if password_len == 0 {
        return Err(pick(lang, T_VAL_NO_PW));
    }
    if mode == OperationMode::Encrypt && !confirm_matches {
        return Err(pick(lang, T_VAL_PW_MISMATCH));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Overwrite & shred confirmation prompts
// ---------------------------------------------------------------------------

/// Builds a localized overwrite confirmation prompt for existing destination files.
#[must_use]
pub fn format_overwrite_prompt(check: &OverwriteCheck, lang: Lang) -> String {
    if check.conflicting_files <= 1 {
        let fallback = pick(
            lang,
            [
                "target file",
                "целевой файл",
                "Zieldatei",
                "fichier cible",
                "archivo de destino",
                "arquivo de destino",
                "目标文件",
                "出力先ファイル",
            ],
        );
        let target = check
            .first_conflict
            .as_ref()
            .map_or_else(|| String::from(fallback), |p| p.display().to_string());
        match lang {
            Lang::En => format!(
                "The destination file already exists and will be overwritten:\n{target}\n\nContinue overwriting?"
            ),
            Lang::Ru => format!(
                "Целевой файл уже существует и будет перезаписан:\n{target}\n\nПродолжить перезапись?"
            ),
            Lang::De => format!(
                "Die Zieldatei existiert bereits und wird überschrieben:\n{target}\n\nÜberschreiben fortsetzen?"
            ),
            Lang::Fr => format!(
                "Le fichier de destination existe déjà et sera remplacé :\n{target}\n\nContinuer le remplacement ?"
            ),
            Lang::Es => format!(
                "El archivo de destino ya existe y se sobrescribirá:\n{target}\n\n¿Continuar sobrescribiendo?"
            ),
            Lang::PtBr => format!(
                "O arquivo de destino já existe e será sobrescrito:\n{target}\n\nContinuar sobrescrevendo?"
            ),
            Lang::ZhCn => format!(
                "目标文件已存在，继续操作将被覆盖：\n{target}\n\n是否继续覆盖？"
            ),
            Lang::Ja => format!(
                "出力先ファイルはすでに存在し、上書きされます：\n{target}\n\n上書きを続行しますか？"
            ),
        }
    } else {
        let count_phrase = format_files_count(
            u64::try_from(check.conflicting_files).unwrap_or(u64::MAX),
            lang,
        );
        let example = check.first_conflict.as_ref().map_or_else(String::new, |p| {
            let ex_lbl = pick(
                lang,
                [
                    "For example:",
                    "Например:",
                    "Zum Beispiel:",
                    "Par exemple :",
                    "Por ejemplo:",
                    "Por exemplo:",
                    "例如：",
                    "例：",
                ],
            );
            if matches!(lang, Lang::ZhCn | Lang::Ja) {
                format!("\n{ex_lbl}{}", p.display())
            } else {
                format!("\n{ex_lbl} {}", p.display())
            }
        });
        match lang {
            Lang::En => format!(
                "The destination folder already contains {count_phrase} that will be overwritten.{example}\n\nContinue overwriting?"
            ),
            Lang::Ru => format!(
                "В папке назначения уже есть {count_phrase} (будут перезаписаны).{example}\n\nПродолжить перезапись?"
            ),
            Lang::De => format!(
                "Der Zielordner enthält bereits {count_phrase}, die überschrieben werden.{example}\n\nÜberschreiben fortsetzen?"
            ),
            Lang::Fr => format!(
                "Le dossier de destination contient déjà {count_phrase} qui seront remplacés.{example}\n\nContinuer le remplacement ?"
            ),
            Lang::Es => format!(
                "La carpeta de destino ya contiene {count_phrase} que se sobrescribirán.{example}\n\n¿Continuar sobrescribiendo?"
            ),
            Lang::PtBr => format!(
                "A pasta de destino já contém {count_phrase} que serão sobrescritos.{example}\n\nContinuar sobrescrevendo?"
            ),
            Lang::ZhCn => format!(
                "目标文件夹中已存在 {count_phrase}，将被覆盖。{example}\n\n是否继续覆盖？"
            ),
            Lang::Ja => format!(
                "保存先フォルダにはすでに {count_phrase}が存在し、上書きされます。{example}\n\n上書きを続行しますか？"
            ),
        }
    }
}

const T_SHRED_DESC_TFS2: L8 = [
    "The original source will be permanently shredded (CSPRNG + zeros + truncate + random MFT rename, bypassing Recycle Bin) ONLY after atomic sync_all and full on-disk HMAC-SHA256 verification.",
    "Исходный объект будет безвозвратно уничтожен шреддером (CSPRNG + нули + обнуление + случайное имя MFT, мимо Корзины) ТОЛЬКО после атомарного sync_all и полной проверки HMAC-SHA256 на диске.",
    "Das Original wird dauerhaft geschreddert (CSPRNG + Nullen + Kürzen + zufälliger MFT-Name, ohne Papierkorb) NUR nach atomarem sync_all und vollständiger HMAC-SHA256-Prüfung auf dem Datenträger.",
    "L'original sera définitivement détruit (CSPRNG + zéros + troncature + renommage MFT aléatoire, hors Corbeille) UNIQUEMENT après sync_all atomique et vérification HMAC-SHA256 complète sur disque.",
    "El original se destruirá de forma irreversible (CSPRNG + ceros + truncado + renombre MFT aleatorio, sin Papelera) SOLO tras sync_all atómico y verificación HMAC-SHA256 completa en disco.",
    "O original será destruído permanentemente (CSPRNG + zeros + truncamento + renomeação MFT aleatória, sem Lixeira) SOMENTE após sync_all atômico e verificação HMAC-SHA256 completa em disco.",
    "仅在原子 sync_all 且磁盘上完整 HMAC-SHA256 校验通过后，原始对象才会被永久粉碎（CSPRNG + 零覆盖 + 截断 + 随机 MFT 重命名，绕过回收站）。",
    "アトミックな sync_all とディスク上の完全な HMAC-SHA256 検証が完了した後にのみ、元ファイルは完全消去されます（CSPRNG + ゼロ上書き + 切り詰め + ランダム MFT 改名、ごみ箱経由なし）。",
];
const T_SHRED_DESC_TFS1: L8 = [
    "The original source will be permanently shredded (CSPRNG + zeros + truncate + random MFT rename, bypassing Recycle Bin) after verifying header, exact size, and on-disk ciphertext SHA-256.",
    "Исходный объект будет безвозвратно уничтожен шреддером (CSPRNG + нули + обнуление + случайное имя MFT, мимо Корзины) после проверки заголовка, точного размера и SHA-256 шифротекста на диске.",
    "Das Original wird dauerhaft geschreddert (CSPRNG + Nullen + Kürzen + zufälliger MFT-Name, ohne Papierkorb) nach Prüfung von Header, exakter Größe und Chiffretext-SHA-256 auf dem Datenträger.",
    "L'original sera définitivement détruit (CSPRNG + zéros + troncature + renommage MFT aléatoire, hors Corbeille) après vérification de l'en-tête, de la taille exacte et du SHA-256 du texte chiffré.",
    "El original se destruirá de forma irreversible (CSPRNG + ceros + truncado + renombre MFT aleatorio, sin Papelera) tras verificar cabecera, tamaño exacto y SHA-256 del cifrado en disco.",
    "O original será destruído permanentemente (CSPRNG + zeros + truncamento + renomeação MFT aleatória, sem Lixeira) após verificar cabeçalho, tamanho exato e SHA-256 do texto cifrado em disco.",
    "在校验文件头、精确大小与磁盘密文 SHA-256 后，原始对象将被永久粉碎（CSPRNG + 零覆盖 + 截断 + 随机 MFT 重命名，绕过回收站）。",
    "ヘッダー、正確なサイズ、ディスク上の暗号文 SHA-256 を検証した後に、元ファイルは完全消去されます（CSPRNG + ゼロ上書き + 切り詰め + ランダム MFT 改名、ごみ箱経由なし）。",
];

/// Builds a localized confirmation prompt before opt-in post-verification source shredding.
#[must_use]
pub fn format_shred_confirm_prompt(source: &Path, format: FileFormat, lang: Lang) -> String {
    let verify_desc = match format {
        FileFormat::Tfs2 => String::from(pick(lang, T_SHRED_DESC_TFS2)),
        FileFormat::Tfs1 => format!(
            "{}\n{}",
            pick(lang, T_SHRED_DESC_TFS1),
            legacy_tfs1_no_mac_shred_notice(lang)
        ),
    };
    let ssd = ssd_wear_leveling_notice(lang);
    let src = source.display();
    match lang {
        Lang::En => format!(
            "Post-verification source deletion is enabled:\n{src}\n\n{verify_desc}\nOn any error or cancellation, the source remains untouched (0 bytes).\n\n{ssd}\n\nContinue encrypting and shredding the source?"
        ),
        Lang::Ru => format!(
            "Включено удаление исходного файла/папки после проверки:\n{src}\n\n{verify_desc}\nПри любой ошибке или отмене исходник не будет затронут (0 байт).\n\n{ssd}\n\nПродолжить шифрование с удалением исходника?"
        ),
        Lang::De => format!(
            "Löschen der Quelle nach Verifizierung ist aktiviert:\n{src}\n\n{verify_desc}\nBei jedem Fehler oder Abbruch bleibt die Quelle unangetastet (0 Bytes).\n\n{ssd}\n\nVerschlüsselung mit Schreddern der Quelle fortsetzen?"
        ),
        Lang::Fr => format!(
            "La suppression de la source après vérification est activée :\n{src}\n\n{verify_desc}\nEn cas d'erreur ou d'annulation, la source reste intacte (0 octet).\n\n{ssd}\n\nPoursuivre le chiffrement avec destruction de la source ?"
        ),
        Lang::Es => format!(
            "La eliminación del origen tras la verificación está activada:\n{src}\n\n{verify_desc}\nAnte cualquier error o cancelación, el origen queda intacto (0 bytes).\n\n{ssd}\n\n¿Continuar el cifrado y destruir el origen?"
        ),
        Lang::PtBr => format!(
            "A exclusão da origem após verificação está ativada:\n{src}\n\n{verify_desc}\nEm caso de erro ou cancelamento, a origem permanece intacta (0 bytes).\n\n{ssd}\n\nContinuar criptografando e destruindo a origem?"
        ),
        Lang::ZhCn => format!(
            "已启用校验后删除源文件/文件夹：\n{src}\n\n{verify_desc}\n发生任何错误或取消时，源文件将保持原样（0 字节改动）。\n\n{ssd}\n\n是否继续加密并粉碎源文件？"
        ),
        Lang::Ja => format!(
            "検証後の元ファイル/フォルダ消去が有効です：\n{src}\n\n{verify_desc}\nエラーやキャンセルが発生した場合、元ファイルには一切触れません（0 バイト）。\n\n{ssd}\n\n暗号化と元ファイルの完全消去を続行しますか？"
        ),
    }
}

// ---------------------------------------------------------------------------
// CryptoError & std::io::Error localizers (`0` raw OS English tails in non-EN)
// ---------------------------------------------------------------------------

const T_ERR_UTF8: L8 = [
    "Password contains an invalid UTF-8 character sequence.",
    "Пароль содержит недопустимую последовательность символов UTF-8.",
    "Das Passwort enthält eine ungültige UTF-8-Zeichenfolge.",
    "Le mot de passe contient une séquence UTF-8 invalide.",
    "La contraseña contiene una secuencia UTF-8 no válida.",
    "A senha contém uma sequência UTF-8 inválida.",
    "密码包含无效的 UTF-8 字符序列。",
    "パスワードに無効な UTF-8 文字列が含まれています。",
];
const T_ERR_MAGIC: L8 = [
    "File is not a PcCryptor encrypted file (expected TFS2 or TFS1).",
    "Файл не является зашифрованным файлом PcCryptor (ожидается TFS2 или TFS1).",
    "Die Datei ist keine verschlüsselte PcCryptor-Datei (TFS2 oder TFS1 erwartet).",
    "Ce fichier n'est pas un fichier chiffré PcCryptor (TFS2 ou TFS1 attendu).",
    "El archivo no es un archivo cifrado de PcCryptor (se esperaba TFS2 o TFS1).",
    "O arquivo não é um arquivo criptografado do PcCryptor (esperado TFS2 ou TFS1).",
    "该文件不是 PcCryptor 加密文件（应为 TFS2 或 TFS1）。",
    "PcCryptor の暗号化ファイルではありません（TFS2 または TFS1 が必要です）。",
];
const T_ERR_TRUNC: L8 = [
    "Encrypted file is corrupted or truncated.",
    "Зашифрованный файл повреждён или обрезан.",
    "Die verschlüsselte Datei ist beschädigt oder abgeschnitten.",
    "Le fichier chiffré est corrompu ou tronqué.",
    "El archivo cifrado está dañado o truncado.",
    "O arquivo criptografado está corrompido ou truncado.",
    "加密文件已损坏或被截断。",
    "暗号化ファイルが破損しているか途中で切れています。",
];
const T_ERR_NO_KEY: L8 = [
    "No matching key or password to decrypt this container.",
    "Нет подходящего ключа или пароля для расшифровки данного контейнера.",
    "Kein passender Schlüssel oder kein passendes Passwort für diesen Container.",
    "Aucune clé ni aucun mot de passe correspondant pour déchiffrer ce conteneur.",
    "No hay ninguna clave o contraseña válida para descifrar este contenedor.",
    "Nenhuma chave ou senha correspondente para descriptografar este contêiner.",
    "没有匹配的密钥或密码可解密此容器。",
    "このコンテナを復号できる一致する鍵またはパスワードがありません。",
];
const T_ERR_AUTH: L8 = [
    "Wrong password, wrong key, or corrupted file (integrity verification failed). No output file was created.",
    "Неверный пароль, ключ или файл повреждён (проверка целостности не пройдена). Выходной файл не создан.",
    "Falsches Passwort, falscher Schlüssel oder beschädigte Datei (Integritätsprüfung fehlgeschlagen). Keine Ausgabedatei erstellt.",
    "Mot de passe ou clé incorrect, ou fichier corrompu (échec de vérification d'intégrité). Aucun fichier créé.",
    "Contraseña o clave incorrecta, o archivo dañado (falló la verificación de integridad). No se creó ningún archivo.",
    "Senha ou chave incorreta, ou arquivo corrompido (falha na verificação de integridade). Nenhum arquivo criado.",
    "密码/密钥错误或文件已损坏（完整性校验未通过）。未创建输出文件。",
    "パスワード・鍵が誤っているか、ファイルが破損しています（整合性検証失敗）。出力ファイルは作成されませんでした。",
];
const T_ERR_SAME_PATH: L8 = [
    "Source and destination paths are identical. Choose a different output path.",
    "Исходный и целевой пути совпадают. Выберите другой путь для сохранения.",
    "Quell- und Zielpfad sind identisch. Wählen Sie einen anderen Speicherort.",
    "Les chemins source et destination sont identiques. Choisissez un autre chemin.",
    "Las rutas de origen y destino coinciden. Elija una ruta distinta.",
    "Os caminhos de origem e destino são iguais. Escolha outro caminho.",
    "源路径与目标路径相同。请选择其他保存路径。",
    "ソースと保存先のパスが同一です。別の保存先を選択してください。",
];
const T_ERR_OUT_INSIDE: L8 = [
    "Destination folder is inside the source folder. Choose a folder outside the source directory.",
    "Папка назначения находится внутри исходной папки. Выберите папку вне исходного каталога.",
    "Der Zielordner liegt innerhalb des Quellordners. Wählen Sie einen Ordner außerhalb.",
    "Le dossier de destination est situé dans le dossier source. Choisissez un dossier externe.",
    "La carpeta de destino está dentro de la carpeta de origen. Elija una carpeta externa.",
    "A pasta de destino está dentro da pasta de origem. Escolha uma pasta externa.",
    "目标文件夹位于源文件夹内部。请选择源目录之外的文件夹。",
    "保存先フォルダがソースフォルダの内部にあります。別の場所を選択してください。",
];
const T_ERR_DEST_TYPE: L8 = [
    "Destination path type conflict: a file and a folder cannot share the same path.",
    "Конфликт типа пути назначения: файл и папка не могут иметь одинаковый путь.",
    "Zielpfad-Typkonflikt: Datei und Ordner können nicht denselben Pfad teilen.",
    "Conflit de type de destination : un fichier et un dossier ne peuvent pas partager le même chemin.",
    "Conflicto de tipo de destino: un archivo y una carpeta no pueden compartir ruta.",
    "Conflito de tipo no destino: um arquivo e uma pasta não podem ter o mesmo caminho.",
    "目标路径类型冲突：文件和文件夹不能使用相同路径。",
    "保存先パスの種別が競合しています：ファイルとフォルダに同じパスは使えません。",
];
const T_ERR_NOT_REGULAR: L8 = [
    "Selected object is not a regular file.",
    "Выбранный объект не является обычным файлом.",
    "Das ausgewählte Objekt ist keine reguläre Datei.",
    "L'objet sélectionné n'est pas un fichier standard.",
    "El objeto seleccionado no es un archivo normal.",
    "O objeto selecionado não é um arquivo comum.",
    "所选对象不是普通文件。",
    "選択された対象は通常のファイルではありません。",
];
const T_ERR_INPUT_MOD: L8 = [
    "Source file changed during encryption. Operation safely aborted.",
    "Исходный файл изменился во время шифрования. Операция безопасно прервана.",
    "Quelldatei wurde während der Verschlüsselung geändert. Vorgang sicher abgebrochen.",
    "Le fichier source a changé pendant le chiffrement. Opération interrompue en toute sécurité.",
    "El archivo de origen cambió durante el cifrado. Operación cancelada de forma segura.",
    "O arquivo de origem foi alterado durante a criptografia. Operação interrompida com segurança.",
    "加密过程中源文件发生变动，操作已安全中止。",
    "暗号化中にソースファイルが変更されました。操作を安全に中断しました。",
];
const T_ERR_INTERNAL_KDF: L8 = [
    "Internal encryption parameter error.",
    "Внутренняя ошибка параметров шифрования.",
    "Interner Fehler bei den Verschlüsselungsparametern.",
    "Erreur interne des paramètres de chiffrement.",
    "Error interno de los parámetros de cifrado.",
    "Erro interno nos parâmetros de criptografia.",
    "内部加密参数错误。",
    "内部暗号化パラメータエラー。",
];
const T_ERR_RNG: L8 = [
    "Failed to obtain cryptographically secure random bytes from the operating system.",
    "Не удалось получить криптостойкие случайные байты от операционной системы.",
    "Kryptografisch sichere Zufallsbytes konnten nicht vom Betriebssystem bezogen werden.",
    "Impossible d'obtenir des octets aléatoires cryptographiques du système.",
    "No se pudieron obtener bytes aleatorios criptográficos del sistema operativo.",
    "Não foi possível obter bytes aleatórios criptográficos do sistema operacional.",
    "无法从操作系统获取加密安全随机字节。",
    "OS から暗号学的に安全な乱数バイトを取得できませんでした。",
];
const T_ERR_POOL: L8 = [
    "Failed to start worker processing threads.",
    "Не удалось запустить рабочие потоки обработки.",
    "Arbeits-Threads konnten nicht gestartet werden.",
    "Impossible de démarrer les threads de traitement.",
    "No se pudieron iniciar los hilos de procesamiento.",
    "Não foi possível iniciar as threads de processamento.",
    "无法启动工作处理线程。",
    "処理ワーカースレッドを起動できませんでした。",
];
const T_ERR_CANCELLED: L8 = [
    "Operation cancelled. Temporary files were deleted and source data was untouched.",
    "Операция отменена. Временные файлы удалены, исходные данные не затронуты.",
    "Vorgang abgebrochen. Temporäre Dateien wurden entfernt, Quelldaten blieben unangetastet.",
    "Opération annulée. Les fichiers temporaires ont été supprimés et la source est intacte.",
    "Operación cancelada. Se eliminaron los temporales y el origen quedó intacto.",
    "Operação cancelada. Arquivos temporários removidos e dados originais intactos.",
    "操作已取消。临时文件已删除，原始数据未受影响。",
    "操作をキャンセルしました。一時ファイルは削除され、元データはそのままです。",
];

/// Maps any [`CryptoError`] into a safe, localized message for `lang`.
#[must_use]
pub fn format_error(err: &CryptoError, lang: Lang) -> String {
    match err {
        CryptoError::InvalidPasswordUtf8 => String::from(pick(lang, T_ERR_UTF8)),
        CryptoError::InvalidMagic { .. } => String::from(pick(lang, T_ERR_MAGIC)),
        CryptoError::UnsupportedVersion { format, version } => {
            format_err_unsupported_version(format, *version, lang)
        }
        CryptoError::InvalidOriginalSize { .. }
        | CryptoError::TruncatedFile { .. }
        | CryptoError::TrailingBytes { .. }
        | CryptoError::SizeOverflow => String::from(pick(lang, T_ERR_TRUNC)),
        CryptoError::MemoryLimitExceeded {
            size_bytes,
            limit_bytes,
        } => format_err_mem_limit(*size_bytes, *limit_bytes, lang),
        CryptoError::InvalidFormat { format, reason } => {
            format_err_invalid_format(format, reason, lang)
        }
        CryptoError::UnsupportedSuite { suite_id } => format_err_suite(*suite_id, lang),
        CryptoError::NoMatchingKey => String::from(pick(lang, T_ERR_NO_KEY)),
        CryptoError::WorkFactorExceeded {
            work_factor,
            max_allowed,
        } => format_err_work_factor(*work_factor, *max_allowed, lang),
        CryptoError::ZipArchiveError(msg) => format_err_zip(msg, lang),
        CryptoError::AuthenticationFailed => String::from(pick(lang, T_ERR_AUTH)),
        CryptoError::LegacyFormatOptInRequired { format } => format_err_legacy_opt_in(format, lang),
        CryptoError::SameInputAndOutput => String::from(pick(lang, T_ERR_SAME_PATH)),
        CryptoError::OutputInsideInput => String::from(pick(lang, T_ERR_OUT_INSIDE)),
        CryptoError::SymlinkRejected { path } => format_err_symlink(path, lang),
        CryptoError::ExternalHardlinkRejected { path, link_count } => {
            format_err_hardlink(path, *link_count, lang)
        }
        CryptoError::DestinationExists { path } => format_err_dest_exists(path, lang),
        CryptoError::InvalidDestinationType { .. } => String::from(pick(lang, T_ERR_DEST_TYPE)),
        CryptoError::PathCollision { path } => format_err_collision(path, lang),
        CryptoError::NotARegularFile => String::from(pick(lang, T_ERR_NOT_REGULAR)),
        CryptoError::InputFileModified { .. } => String::from(pick(lang, T_ERR_INPUT_MOD)),
        CryptoError::InvalidKdfParameters(_) | CryptoError::InvalidBlockLength { .. } => {
            String::from(pick(lang, T_ERR_INTERNAL_KDF))
        }
        CryptoError::RngFailure(_) => String::from(pick(lang, T_ERR_RNG)),
        CryptoError::ThreadPoolError(_) => String::from(pick(lang, T_ERR_POOL)),
        CryptoError::BatchFailed { file, source } => {
            format_err_batch(file, &format_error(source, lang), lang)
        }
        CryptoError::Cancelled => String::from(pick(lang, T_ERR_CANCELLED)),
        CryptoError::Io(io_err) => format_io_error(io_err, lang),
    }
}

fn format_err_unsupported_version(format: &str, version: u8, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Unsupported {format} format version (v{version})."),
        Lang::Ru => format!("Неподдерживаемая версия формата {format} (v{version})."),
        Lang::De => format!("Nicht unterstützte Version des {format}-Formats (v{version})."),
        Lang::Fr => format!("Version du format {format} non prise en charge (v{version})."),
        Lang::Es => format!("Versión no compatible del formato {format} (v{version})."),
        Lang::PtBr => format!("Versão não suportada do formato {format} (v{version})."),
        Lang::ZhCn => format!("不支持的 {format} 格式版本（v{version}）。"),
        Lang::Ja => format!("未対応の {format} 形式バージョンです（v{version}）。"),
    }
}

fn format_err_mem_limit(size_bytes: u64, limit_bytes: u64, lang: Lang) -> String {
    let sz = format_bytes(size_bytes, lang);
    let lim = format_bytes(limit_bytes, lang);
    match lang {
        Lang::En => format!(
            "File ({sz}) exceeds the safe RAM decryption limit ({lim}). Use streaming mode for large media files."
        ),
        Lang::Ru => format!(
            "Файл ({sz}) превышает безопасный лимит расшифровки в RAM ({lim}). Для крупных медиафайлов используйте потоковый режим."
        ),
        Lang::De => format!(
            "Datei ({sz}) überschreitet das sichere RAM-Entschlüsselungslimit ({lim}). Für große Medien Streaming nutzen."
        ),
        Lang::Fr => format!(
            "Le fichier ({sz}) dépasse la limite sécurisée de déchiffrement en RAM ({lim}). Utilisez le mode flux pour les gros médias."
        ),
        Lang::Es => format!(
            "El archivo ({sz}) supera el límite seguro de descifrado en RAM ({lim}). Use modo streaming para archivos grandes."
        ),
        Lang::PtBr => format!(
            "O arquivo ({sz}) excede o limite seguro de descriptografia na RAM ({lim}). Use modo streaming para mídias grandes."
        ),
        Lang::ZhCn => format!(
            "文件（{sz}）超过安全 RAM 解密上限（{lim}）。大型媒体文件请使用流式模式。"
        ),
        Lang::Ja => format!(
            "ファイル（{sz}）が安全な RAM 復号上限（{lim}）を超えています。大容量メディアにはストリーミングを使用してください。"
        ),
    }
}

fn format_err_invalid_format(format: &str, reason: &str, lang: Lang) -> String {
    localize_crypto_format_reason(reason, lang).map_or_else(
        || match lang {
            Lang::En => format!("Invalid or corrupted {format} container format."),
            Lang::Ru => format!("Некорректный или повреждённый формат контейнера {format}."),
            Lang::De => format!("Ungültiges oder beschädigtes {format}-Containerformat."),
            Lang::Fr => format!("Format de conteneur {format} invalide ou corrompu."),
            Lang::Es => format!("Formato de contenedor {format} no válido o dañado."),
            Lang::PtBr => format!("Formato de contêiner {format} inválido ou corrompido."),
            Lang::ZhCn => format!("无效或已损坏的 {format} 容器格式。"),
            Lang::Ja => format!("無効または破損した {format} コンテナ形式です。"),
        },
        |loc| match lang {
            Lang::En => format!("Invalid {format} container format: {loc}"),
            Lang::Ru => format!("Некорректный формат контейнера {format}: {loc}"),
            Lang::De => format!("Ungültiges {format}-Containerformat: {loc}"),
            Lang::Fr => format!("Format de conteneur {format} invalide : {loc}"),
            Lang::Es => format!("Formato de contenedor {format} no válido: {loc}"),
            Lang::PtBr => format!("Formato de contêiner {format} inválido: {loc}"),
            Lang::ZhCn => format!("无效的 {format} 容器格式：{loc}"),
            Lang::Ja => format!("無効な {format} コンテナ形式：{loc}"),
        },
    )
}

fn format_err_suite(suite_id: u16, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Unsupported post-quantum cryptographic suite (0x{suite_id:04x})."),
        Lang::Ru => format!("Неподдерживаемый постквантовый криптонабор (0x{suite_id:04x})."),
        Lang::De => format!("Nicht unterstützte Post-Quantum-Kryptosuite (0x{suite_id:04x})."),
        Lang::Fr => {
            format!("Suite cryptographique post-quantique non prise en charge (0x{suite_id:04x}).")
        }
        Lang::Es => format!("Conjunto criptográfico poscuántico no compatible (0x{suite_id:04x})."),
        Lang::PtBr => format!("Suíte criptográfica pós-quântica não suportada (0x{suite_id:04x})."),
        Lang::ZhCn => format!("不支持的后量子密码套件（0x{suite_id:04x}）。"),
        Lang::Ja => format!("未対応の耐量子暗号スイートです（0x{suite_id:04x}）。"),
    }
}

fn format_err_work_factor(work_factor: u32, max_allowed: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "scrypt work factor ({work_factor}) exceeds safe limit ({max_allowed}). File rejected to protect memory."
        ),
        Lang::Ru => format!(
            "Параметр стойкости scrypt ({work_factor}) превышает безопасный лимит ({max_allowed}). Файл отклонён для защиты памяти."
        ),
        Lang::De => format!(
            "scrypt-Aufwandsfaktor ({work_factor}) überschreitet das sichere Limit ({max_allowed}). Datei zum Speicherschutz abgelehnt."
        ),
        Lang::Fr => format!(
            "Le facteur scrypt ({work_factor}) dépasse la limite sécurisée ({max_allowed}). Fichier rejeté pour protéger la mémoire."
        ),
        Lang::Es => format!(
            "El factor scrypt ({work_factor}) supera el límite seguro ({max_allowed}). Archivo rechazado para proteger la memoria."
        ),
        Lang::PtBr => format!(
            "O fator scrypt ({work_factor}) excede o limite seguro ({max_allowed}). Arquivo rejeitado para proteger a memória."
        ),
        Lang::ZhCn => format!(
            "scrypt 强度参数（{work_factor}）超过安全上限（{max_allowed}）。为保护内存已拒绝该文件。"
        ),
        Lang::Ja => format!(
            "scrypt コスト係数（{work_factor}）が安全上限（{max_allowed}）を超えています。メモリ保護のため拒否しました。"
        ),
    }
}

fn format_err_zip(msg: &str, lang: Lang) -> String {
    let loc = localize_zip_archive_error_text(msg, lang);
    match lang {
        Lang::En => format!("ZIP archive verification or extraction error: {loc}"),
        Lang::Ru => format!("Ошибка проверки или распаковки ZIP-архива: {loc}"),
        Lang::De => format!("Fehler beim Prüfen oder Entpacken des ZIP-Archivs: {loc}"),
        Lang::Fr => format!("Erreur de vérification ou d'extraction de l'archive ZIP : {loc}"),
        Lang::Es => format!("Error al verificar o extraer el archivo ZIP: {loc}"),
        Lang::PtBr => format!("Erro ao verificar ou extrair o arquivo ZIP: {loc}"),
        Lang::ZhCn => format!("ZIP 归档校验或解压错误：{loc}"),
        Lang::Ja => format!("ZIP アーカイブの検証または展開エラー：{loc}"),
    }
}

fn format_err_legacy_opt_in(format: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Legacy format {format} lacks cryptographic integrity authentication (MAC) and is blocked by default. Confirm explicit opening or use authenticated TFS2."
        ),
        Lang::Ru => format!(
            "Устаревший формат {format} не имеет криптографической проверки целостности (MAC) и заблокирован по умолчанию. Подтвердите явное открытие или используйте защищённый формат TFS2."
        ),
        Lang::De => format!(
            "Das veraltete Format {format} besitzt keine MAC-Integritätsprüfung und ist standardmäßig blockiert. Explizit bestätigen oder TFS2 verwenden."
        ),
        Lang::Fr => format!(
            "Le format hérité {format} n'a pas de contrôle d'intégrité MAC et est bloqué par défaut. Confirmez l'ouverture explicite ou utilisez TFS2."
        ),
        Lang::Es => format!(
            "El formato heredado {format} no tiene verificación MAC y está bloqueado por defecto. Confirme la apertura explícita o use TFS2."
        ),
        Lang::PtBr => format!(
            "O formato legado {format} não possui verificação MAC e está bloqueado por padrão. Confirme a abertura explícita ou use TFS2."
        ),
        Lang::ZhCn => format!(
            "旧版格式 {format} 缺少加密完整性校验（MAC），默认已被阻止。请显式确认打开，或改用受认证的 TFS2 格式。"
        ),
        Lang::Ja => format!(
            "レガシー形式 {format} には暗号整合性検証（MAC）がないため既定でブロックされています。明示的に確認して開くか、認証付き TFS2 を使用してください。"
        ),
    }
}

fn format_err_symlink(path: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Symbolic link or NTFS junction detected (forbidden): {path}"),
        Lang::Ru => {
            format!("Обнаружена символическая ссылка или точка соединения NTFS (запрещено): {path}")
        }
        Lang::De => {
            format!("Symbolischer Link oder NTFS-Verbindungspunkt erkannt (verboten): {path}")
        }
        Lang::Fr => format!("Lien symbolique ou jonction NTFS détecté (interdit) : {path}"),
        Lang::Es => {
            format!("Se detectó un enlace simbólico o punto de unión NTFS (prohibido): {path}")
        }
        Lang::PtBr => format!("Link simbólico ou junção NTFS detectado (proibido): {path}"),
        Lang::ZhCn => format!("检测到符号链接或 NTFS 联接点（已禁止）：{path}"),
        Lang::Ja => {
            format!("シンボリックリンクまたは NTFS ジャンクションを検出しました（禁止）：{path}")
        }
    }
}

fn format_err_hardlink(path: &str, link_count: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "Source file has external NTFS hardlinks (total links: {link_count}) and was not shredded/overwritten to protect unselected files: {path}. Encrypted output was saved."
        ),
        Lang::Ru => format!(
            "Исходный файл имеет сторонние жёсткие ссылки NTFS (всего ссылок: {link_count}) и не был удалён/перезаписан, чтобы не повредить невыбранные файлы: {path}. Зашифрованный файл сохранён."
        ),
        Lang::De => format!(
            "Quelldatei besitzt externe NTFS-Hardlinks (Links gesamt: {link_count}) und wurde zum Schutz anderer Dateien nicht gelöscht: {path}. Verschlüsselte Datei wurde gespeichert."
        ),
        Lang::Fr => format!(
            "Le fichier source possède des liens physiques NTFS externes (liens : {link_count}) et n'a pas été détruit pour protéger d'autres fichiers : {path}. Le fichier chiffré est enregistré."
        ),
        Lang::Es => format!(
            "El archivo de origen tiene enlaces duros NTFS externos (enlaces: {link_count}) y no se destruyó para proteger otros archivos: {path}. El archivo cifrado se guardó."
        ),
        Lang::PtBr => format!(
            "O arquivo de origem possui hardlinks NTFS externos (links: {link_count}) e não foi destruído para proteger outros arquivos: {path}. O arquivo criptografado foi salvo."
        ),
        Lang::ZhCn => format!(
            "源文件存在外部 NTFS 硬链接（总链接数：{link_count}），为避免破坏未选文件，未将其粉碎：{path}。加密输出已保存。"
        ),
        Lang::Ja => format!(
            "元ファイルには外部 NTFS ハードリンク（総リンク数: {link_count}）があるため、他ファイル保護のため消去しませんでした：{path}。暗号化出力は保存済みです。"
        ),
    }
}

fn format_err_dest_exists(path: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Destination file already exists (overwrite not confirmed): {path}"),
        Lang::Ru => format!("Целевой файл уже существует (перезапись не подтверждена): {path}"),
        Lang::De => format!("Zieldatei existiert bereits (Überschreiben nicht bestätigt): {path}"),
        Lang::Fr => format!("Le fichier cible existe déjà (remplacement non confirmé) : {path}"),
        Lang::Es => {
            format!("El archivo de destino ya existe (sobrescritura no confirmada): {path}")
        }
        Lang::PtBr => {
            format!("O arquivo de destino já existe (sobrescrita não confirmada): {path}")
        }
        Lang::ZhCn => format!("目标文件已存在（未确认覆盖）：{path}"),
        Lang::Ja => format!("出力先ファイルがすでに存在します（上書き未確認）：{path}"),
    }
}

fn format_err_collision(path: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Multiple source files map to the same destination path: {path}"),
        Lang::Ru => format!("Несколько исходных файлов указывают на один целевой путь: {path}"),
        Lang::De => format!("Mehrere Quelldateien zeigen auf denselben Zielpfad: {path}"),
        Lang::Fr => {
            format!("Plusieurs fichiers source pointent vers le même chemin cible : {path}")
        }
        Lang::Es => format!("Varios archivos de origen apuntan a la misma ruta de destino: {path}"),
        Lang::PtBr => {
            format!("Vários arquivos de origem apontam para o mesmo caminho de destino: {path}")
        }
        Lang::ZhCn => format!("多个源文件映射到同一目标路径：{path}"),
        Lang::Ja => format!("複数のソースファイルが同じ保存先パスに競合しています：{path}"),
    }
}

fn format_err_batch(file: &str, inner: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Error processing \"{file}\": {inner}"),
        Lang::Ru => format!("Ошибка при обработке «{file}»: {inner}"),
        Lang::De => format!("Fehler beim Verarbeiten von „{file}“: {inner}"),
        Lang::Fr => format!("Erreur lors du traitement de « {file} » : {inner}"),
        Lang::Es => format!("Error al procesar «{file}»: {inner}"),
        Lang::PtBr => format!("Erro ao processar \"{file}\": {inner}"),
        Lang::ZhCn => format!("处理“{file}”时出错：{inner}"),
        Lang::Ja => format!("「{file}」の処理中にエラーが発生しました：{inner}"),
    }
}

const T_IO_NOT_FOUND: L8 = [
    "File or folder not found.",
    "Файл или папка не найдены.",
    "Datei oder Ordner nicht gefunden.",
    "Fichier ou dossier introuvable.",
    "Archivo o carpeta no encontrado.",
    "Arquivo ou pasta não encontrado.",
    "未找到文件或文件夹。",
    "ファイルまたはフォルダが見つかりません。",
];
const T_IO_PERM: L8 = [
    "Access denied to file or folder (check permissions and file locks).",
    "Нет прав доступа к файлу или папке (проверьте права и блокировку файла).",
    "Zugriff auf Datei oder Ordner verweigert (Rechte und Sperren prüfen).",
    "Accès refusé au fichier ou dossier (vérifiez les droits et verrous).",
    "Sin permisos de acceso al archivo o carpeta (revise permisos y bloqueos).",
    "Acesso negado ao arquivo ou pasta (verifique permissões e bloqueios).",
    "没有访问文件或文件夹的权限（请检查权限与文件占用）。",
    "ファイルまたはフォルダへのアクセス権限がありません（権限とロックを確認してください）。",
];
const T_IO_EXISTS: L8 = [
    "Destination file or folder already exists.",
    "Целевой файл или папка уже существуют.",
    "Zieldatei oder Zielordner existiert bereits.",
    "Le fichier ou dossier cible existe déjà.",
    "El archivo o carpeta de destino ya existe.",
    "O arquivo ou pasta de destino já existe.",
    "目标文件或文件夹已存在。",
    "出力先ファイルまたはフォルダはすでに存在します。",
];
const T_IO_INVALID: L8 = [
    "Invalid file or folder path.",
    "Указан некорректный путь к файлу или папке.",
    "Ungültiger Datei- oder Ordnerpfad.",
    "Chemin de fichier ou de dossier invalide.",
    "Ruta de archivo o carpeta no válida.",
    "Caminho de arquivo ou pasta inválido.",
    "无效的文件或文件夹路径。",
    "無効なファイルまたはフォルダパスです。",
];
const T_IO_BUSY: L8 = [
    "File is currently in use by another program.",
    "Файл занят другой программой.",
    "Die Datei wird von einem anderen Programm verwendet.",
    "Le fichier est utilisé par un autre programme.",
    "El archivo está siendo usado por otro programa.",
    "O arquivo está em uso por outro programa.",
    "文件正被其他程序占用。",
    "ファイルは別のプログラムによって使用中です。",
];
const T_IO_DISK_FULL: L8 = [
    "Not enough free disk space.",
    "Недостаточно свободного места на диске.",
    "Nicht genügend freier Speicherplatz auf dem Datenträger.",
    "Espace disque disponible insuffisant.",
    "No hay suficiente espacio libre en el disco.",
    "Espaço livre insuficiente no disco.",
    "磁盘可用空间不足。",
    "ディスクの空き容量が不足しています。",
];
const T_IO_PATH_LONG: L8 = [
    "File path is too long.",
    "Слишком длинный путь к файлу.",
    "Der Dateipfad ist zu lang.",
    "Le chemin du fichier est trop long.",
    "La ruta del archivo es demasiado larga.",
    "O caminho do arquivo é muito longo.",
    "文件路径过长。",
    "ファイルパスが長すぎます。",
];
const T_IO_GENERIC: L8 = [
    "Disk read or write error.",
    "Ошибка чтения или записи файла на диске.",
    "Fehler beim Lesen oder Schreiben der Datei.",
    "Erreur de lecture ou d'écriture sur le disque.",
    "Error de lectura o escritura en disco.",
    "Erro de leitura ou gravação no disco.",
    "磁盘读写文件失败。",
    "ディスクの読み取りまたは書き込みエラーが発生しました。",
];

/// Maps an `std::io::Error` into clean localized text for `lang` without raw OS English tails.
#[must_use]
pub fn format_io_error(err: &io::Error, lang: Lang) -> String {
    let table = match err.kind() {
        io::ErrorKind::NotFound => T_IO_NOT_FOUND,
        io::ErrorKind::PermissionDenied => T_IO_PERM,
        io::ErrorKind::AlreadyExists => T_IO_EXISTS,
        io::ErrorKind::InvalidInput => T_IO_INVALID,
        _ => match err.raw_os_error() {
            Some(53) => T_IO_NOT_FOUND,
            Some(32 | 33) => T_IO_BUSY,
            Some(112 | 39) => T_IO_DISK_FULL,
            Some(206) => T_IO_PATH_LONG,
            Some(87 | 123 | 161) => T_IO_INVALID,
            _ => T_IO_GENERIC,
        },
    };
    String::from(pick(lang, table))
}

// ---------------------------------------------------------------------------
// Batch summary formatter
// ---------------------------------------------------------------------------

const T_SUM_ENC: L8 = [
    "Encrypted",
    "Зашифровано",
    "Verschlüsselt",
    "Chiffré",
    "Cifrado",
    "Criptografado",
    "已加密",
    "暗号化完了",
];
const T_SUM_DEC: L8 = [
    "Decrypted",
    "Расшифровано",
    "Entschlüsselt",
    "Déchiffré",
    "Descifrado",
    "Descriptografado",
    "已解密",
    "復号完了",
];
const T_SUM_TFS1_DEC_WARN: L8 = [
    " Warning: at least one file used legacy TFS1 (no password MAC verification) — check that decrypted output opens properly.",
    " Внимание: среди файлов был формат TFS1 (без MAC-тега проверки пароля) — проверьте открываемость расшифрованных данных.",
    " Warnung: Mindestens eine Datei nutzte veraltetes TFS1 (ohne MAC-Passwortprüfung) — prüfen Sie die entschlüsselten Daten.",
    " Attention : au moins un fichier utilisait le format TFS1 hérité (sans MAC) — vérifiez que les données déchiffrées s'ouvrent bien.",
    " Atención: al menos un archivo usó TFS1 heredado (sin verificación MAC) — compruebe que los datos descifrados se abran bien.",
    " Atenção: pelo menos um arquivo usou TFS1 legado (sem MAC) — verifique se os dados descriptografados abrem corretamente.",
    " 警告：包含旧版 TFS1 格式文件（无密码 MAC 校验）— 请检查解密后的文件能否正常打开。",
    " 警告：レガシー TFS1 形式（MAC 検証なし）のファイルが含まれていました — 復号結果が正しく開けるか確認してください。",
];

/// Formats a completed [`BatchSummary`] into a localized status message and banner tone.
#[must_use]
pub fn format_summary(summary: &BatchSummary, lang: Lang) -> (BannerTone, String) {
    let action = match summary.mode {
        OperationMode::Encrypt => pick(lang, T_SUM_ENC),
        OperationMode::Decrypt => pick(lang, T_SUM_DEC),
    };
    let secs = summary.elapsed_ms / 1000;
    let hundredths = (summary.elapsed_ms % 1000) / 10;
    let speed = format_speed(summary.bytes_per_sec, lang);
    let size = format_bytes(summary.total_bytes, lang);
    let n = summary.files_processed;

    let mut msg = match lang {
        Lang::En | Lang::De => format!(
            "{action}: {} ({size}) in {secs}.{hundredths:02} s • {speed}.",
            format_files_count(n, lang)
        ),
        Lang::Ru => {
            format!("{action}: файлов — {n} ({size}) за {secs}.{hundredths:02} с • {speed}.")
        }
        Lang::Fr => format!(
            "{action} : {} ({size}) en {secs}.{hundredths:02} s • {speed}.",
            format_files_count(n, lang)
        ),
        Lang::Es => format!(
            "{action}: {} ({size}) en {secs}.{hundredths:02} s • {speed}.",
            format_files_count(n, lang)
        ),
        Lang::PtBr => format!(
            "{action}: {} ({size}) em {secs}.{hundredths:02} s • {speed}.",
            format_files_count(n, lang)
        ),
        Lang::ZhCn => {
            format!("{action}：{n} 个文件（{size}），耗时 {secs}.{hundredths:02} 秒 • {speed}。")
        }
        Lang::Ja => format!("{action}：{n} 件（{size}）、{secs}.{hundredths:02} 秒 • {speed}。"),
    };

    if summary.mode == OperationMode::Encrypt && summary.shredded_sources > 0 {
        append_shred_summary(
            &mut msg,
            summary.shredded_sources,
            summary.removed_source_dirs,
            lang,
        );
        if summary.tfs1_files > 0 {
            msg.push(' ');
            msg.push_str(legacy_tfs1_no_mac_shred_notice(lang));
            return (BannerTone::Warning, msg);
        }
    }

    if summary.mode == OperationMode::Decrypt && summary.tfs1_files > 0 {
        msg.push_str(pick(lang, T_SUM_TFS1_DEC_WARN));
        return (BannerTone::Warning, msg);
    }

    (BannerTone::Success, msg)
}

fn append_shred_summary(msg: &mut String, shredded: u64, dirs: u64, lang: Lang) {
    match (lang, dirs > 0) {
        (Lang::En, true) => {
            let _ = write!(
                msg,
                " Shredded verified sources: {shredded} (empty folders: {dirs})."
            );
        }
        (Lang::En, false) => {
            let _ = write!(msg, " Shredded verified sources: {shredded}.");
        }
        (Lang::Ru, true) => {
            let _ = write!(
                msg,
                " Уничтожено исходников после проверки: {shredded} (пустых папок: {dirs})."
            );
        }
        (Lang::Ru, false) => {
            let _ = write!(msg, " Уничтожено исходников после проверки: {shredded}.");
        }
        (Lang::De, true) => {
            let _ = write!(
                msg,
                " Geschredderte Quellen nach Prüfung: {shredded} (leere Ordner: {dirs})."
            );
        }
        (Lang::De, false) => {
            let _ = write!(msg, " Geschredderte Quellen nach Prüfung: {shredded}.");
        }
        (Lang::Fr, true) => {
            let _ = write!(
                msg,
                " Sources détruites après vérification : {shredded} (dossiers vides : {dirs})."
            );
        }
        (Lang::Fr, false) => {
            let _ = write!(msg, " Sources détruites après vérification : {shredded}.");
        }
        (Lang::Es, true) => {
            let _ = write!(
                msg,
                " Orígenes destruidos tras verificación: {shredded} (carpetas vacías: {dirs})."
            );
        }
        (Lang::Es, false) => {
            let _ = write!(msg, " Orígenes destruidos tras verificación: {shredded}.");
        }
        (Lang::PtBr, true) => {
            let _ = write!(
                msg,
                " Origens destruídas após verificação: {shredded} (pastas vazias: {dirs})."
            );
        }
        (Lang::PtBr, false) => {
            let _ = write!(msg, " Origens destruídas após verificação: {shredded}.");
        }
        (Lang::ZhCn, true) => {
            let _ = write!(msg, " 校验后已粉碎源文件：{shredded}（空文件夹：{dirs}）。");
        }
        (Lang::ZhCn, false) => {
            let _ = write!(msg, " 校验后已粉碎源文件：{shredded}。");
        }
        (Lang::Ja, true) => {
            let _ = write!(
                msg,
                " 検証後に元ファイルを完全消去: {shredded}（空フォルダ: {dirs}）。"
            );
        }
        (Lang::Ja, false) => {
            let _ = write!(msg, " 検証後に元ファイルを完全消去: {shredded}。");
        }
    }
}
