//! Built-in compile-time offline Top-8 internationalization (`BLK-15A`, `DEC-025`, `v2.3.0`).
//!
//! Supported locales (strictly offline, `0` external crates, `0` external runtime files):
//! - `en`: English (default / worldwide fallback)
//! - `ru`: Русский
//! - `de`: Deutsch
//! - `fr`: Français
//! - `es`: Español
//! - `pt-BR`: Português (Brasil)
//! - `zh-CN`: 简体中文
//! - `ja`: 日本語

use zeroize::Zeroizing;

use crate::archive_formats::{
    ArchiveError, ArchiveOpenMode, FileTypeFilter, PLAIN_ARCHIVE_BANNER_RU,
    RAR_UNSUPPORTED_NOTICE_RU,
};
use crate::error::CryptoError;
use crate::office_docs::plural_bytes_ru;
use crate::secure_zip::ZipError;
use crate::streaming_zip::WEAK_ZIPCRYPTO_BANNER_RU;
use crate::vault_ops::{
    LEGACY_TFS1_NO_MAC_SHRED_NOTICE_RU, SHRED_STORAGE_NOTICE_SHORT_RU, SSD_WEAR_LEVELING_NOTICE_RU,
};
use crate::viewer::{ContainerKind, ContentKind};

/// 8-locale compile-time string table ordered `[En, Ru, De, Fr, Es, PtBr, ZhCn, Ja]`.
pub type L8 = [&'static str; 8];

/// Built-in Top-8 offline UI & CLI locales (`DEC-025`).
///
/// `Lang::En` is the worldwide default fallback when an OS locale or override is unrecognized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    #[default]
    En,
    Ru,
    De,
    Fr,
    Es,
    PtBr,
    ZhCn,
    Ja,
}

/// Canonical ordered list of all 8 built-in offline locales.
pub const ALL_LANGS: [Lang; 8] = [
    Lang::En,
    Lang::Ru,
    Lang::De,
    Lang::Fr,
    Lang::Es,
    Lang::PtBr,
    Lang::ZhCn,
    Lang::Ja,
];

/// Compile-time exhaustive 8-locale table selector (`0` slice indexing, `0` heap allocations).
///
/// Order: `[En, Ru, De, Fr, Es, PtBr, ZhCn, Ja]`.
#[must_use]
pub const fn pick<T: Copy>(lang: Lang, values: [T; 8]) -> T {
    let [en, ru, de, fr, es, pt_br, zh_cn, ja] = values;
    match lang {
        Lang::En => en,
        Lang::Ru => ru,
        Lang::De => de,
        Lang::Fr => fr,
        Lang::Es => es,
        Lang::PtBr => pt_br,
        Lang::ZhCn => zh_cn,
        Lang::Ja => ja,
    }
}

impl Lang {
    /// Canonical BCP-47 language tag.
    #[must_use]
    pub const fn bcp47(self) -> &'static str {
        pick(self, ["en", "ru", "de", "fr", "es", "pt-BR", "zh-CN", "ja"])
    }

    /// Compact header pill label (crisp in the Main Window header across all DPIs).
    #[must_use]
    pub const fn short_code(self) -> &'static str {
        pick(self, ["EN", "RU", "DE", "FR", "ES", "PT", "中文", "日本語"])
    }

    /// Compact ASCII code used in diagnostics and screenshots.
    #[must_use]
    pub const fn ascii_code(self) -> &'static str {
        pick(self, ["EN", "RU", "DE", "FR", "ES", "PT", "ZH", "JA"])
    }

    /// Native endonym displayed inside the Language Switcher popover.
    #[must_use]
    pub const fn endonym(self) -> &'static str {
        pick(
            self,
            [
                "English",
                "Русский",
                "Deutsch",
                "Français",
                "Español",
                "Português (Brasil)",
                "简体中文",
                "日本語",
            ],
        )
    }

    /// Parses a BCP-47 / ISO language tag or regional alias (case-insensitive, accepts `-` or `_`).
    ///
    /// Returns `None` for empty or unrecognized tags so `--lang <invalid>` fails closed.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 32 {
            return None;
        }
        let norm: String = trimmed
            .chars()
            .map(|ch| {
                if ch == '_' {
                    '-'
                } else {
                    ch.to_ascii_lowercase()
                }
            })
            .collect();
        match norm.as_str() {
            "en" | "en-us" | "en-gb" | "en-au" | "en-ca" | "en-nz" | "en-ie" => Some(Self::En),
            "ru" | "ru-ru" | "ru-by" | "ru-kz" => Some(Self::Ru),
            "de" | "de-de" | "de-at" | "de-ch" | "de-lu" => Some(Self::De),
            "fr" | "fr-fr" | "fr-ca" | "fr-be" | "fr-ch" => Some(Self::Fr),
            "es" | "es-es" | "es-419" | "es-mx" | "es-ar" | "es-co" | "es-cl" | "es-us" => {
                Some(Self::Es)
            }
            "pt" | "pt-br" | "pt-pt" => Some(Self::PtBr),
            "zh" | "zh-cn" | "zh-hans" | "zh-hans-cn" | "zh-sg" => Some(Self::ZhCn),
            "ja" | "ja-jp" | "jp" => Some(Self::Ja),
            _ => None,
        }
    }
}

/// Maps a Win32 `LANGID` (from `kernel32!GetUserDefaultUILanguage()`) to a built-in Top-8 locale,
/// falling back to `Lang::En` (`0x09` English and all non-Top-8 languages worldwide).
#[must_use]
pub const fn lang_from_win32_langid(lang_id: u16) -> Lang {
    match lang_id & 0x03FF {
        0x19 => Lang::Ru,
        0x07 => Lang::De,
        0x0C => Lang::Fr,
        0x0A => Lang::Es,
        0x16 => Lang::PtBr,
        0x04 => Lang::ZhCn,
        0x11 => Lang::Ja,
        _ => Lang::En, // 0x09 English + worldwide fallback
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetUserDefaultUILanguage() -> u16;
}

/// Queries the Windows OS UI language via `kernel32!GetUserDefaultUILanguage()` (`0` network DLLs)
/// and maps it to Top-8, falling back to `Lang::En`.
#[must_use]
pub fn detect_os_ui_lang() -> Lang {
    #[cfg(windows)]
    {
        // SAFETY: `GetUserDefaultUILanguage` takes no pointers and returns a plain `LANGID` (`u16`).
        let lang_id = unsafe { GetUserDefaultUILanguage() };
        lang_from_win32_langid(lang_id)
    }
    #[cfg(not(windows))]
    {
        Lang::En
    }
}

/// Resolves the startup locale with precedence:
/// 1. Explicit `--lang` value (if valid)
/// 2. `PCCRYPTOR_LANG` environment variable (if valid)
/// 3. Windows OS UI language (`GetUserDefaultUILanguage()`) mapped to Top-8
/// 4. Worldwide default fallback [`Lang::En`]
#[must_use]
pub fn detect_default_lang(explicit: Option<&str>) -> Lang {
    if let Some(tag) = explicit {
        if let Some(parsed) = Lang::parse(tag) {
            return parsed;
        }
    }
    if let Ok(env_tag) = std::env::var("PCCRYPTOR_LANG") {
        if let Some(parsed) = Lang::parse(&env_tag) {
            return parsed;
        }
    }
    detect_os_ui_lang()
}

// ---------------------------------------------------------------------------
// Core notices & banners (8-locale compile-time tables)
// ---------------------------------------------------------------------------

const T_SSD_NOTICE: L8 = [
    "SSD/NVMe (wear-leveling), small/compressed/sparse/EFS NTFS, VSS, and cloud sync (OneDrive/Dropbox) may retain copies — create secrets in RAM (Ctrl+N / Explorer).",
    SSD_WEAR_LEVELING_NOTICE_RU,
    "SSD/NVMe (Wear-Leveling), kleine/komprimierte/Sparse/EFS-NTFS, VSS & Cloud-Sync können Kopien behalten — Geheimnisse im RAM erstellen (Strg+N / Explorer).",
    "SSD/NVMe (wear-leveling), NTFS petits/compressés/sparse/EFS, VSS et cloud (OneDrive/Dropbox) peuvent garder des copies — créez vos secrets en RAM (Ctrl+N / Explorateur).",
    "SSD/NVMe (wear-leveling), NTFS pequeños/comprimidos/sparse/EFS, VSS y nube (OneDrive/Dropbox) pueden guardar copias — cree secretos en RAM (Ctrl+N / Explorador).",
    "SSD/NVMe (wear-leveling), NTFS pequenos/compactados/sparse/EFS, VSS e nuvem (OneDrive/Dropbox) podem reter cópias — crie segredos na RAM (Ctrl+N / Explorador).",
    "SSD/NVMe（磨损均衡）、小/压缩/稀疏/EFS NTFS 文件、VSS 及云同步（OneDrive/Dropbox）可能保留副本 — 建议在 RAM 中创建机密（Ctrl+N / 资源管理器）。",
    "SSD/NVMe（ウェアレベリング）、小型・圧縮・スパース・EFS NTFS、VSS、クラウド同期はコピーを残す場合があります。機密は RAM 上で作成してください（Ctrl+N / エクスプローラー）。",
];

const T_SHRED_NOTICE_SHORT: L8 = [
    "SSD/NVMe (wear-leveling), compressed/EFS NTFS, VSS & cloud sync may retain copies — use RAM (Ctrl+N / Explorer).",
    SHRED_STORAGE_NOTICE_SHORT_RU,
    "SSD/NVMe, kompr./EFS-NTFS, VSS & Cloud können Kopien behalten — RAM nutzen (Strg+N / Explorer).",
    "SSD/NVMe, NTFS comp./EFS, VSS et cloud peuvent garder des copies — utilisez la RAM (Ctrl+N / Explorateur).",
    "SSD/NVMe, NTFS comp./EFS, VSS y nube pueden guardar copias — use RAM (Ctrl+N / Explorador).",
    "SSD/NVMe, NTFS comp./EFS, VSS e nuvem podem reter cópias — use a RAM (Ctrl+N / Explorador).",
    "SSD/NVMe、压缩/EFS NTFS、VSS 与云同步可能保留副本 — 建议使用 RAM（Ctrl+N / 资源管理器）。",
    "SSD/NVMe・圧縮/EFS NTFS・VSS・クラウドはコピーを残す場合があります — RAM を使用（Ctrl+N / エクスプローラー）。",
];

const T_LEGACY_TFS1_SHRED: L8 = [
    "Warning: legacy TFS1 format lacks a MAC tag (verified header, exact size, and on-disk ciphertext SHA-256; use TFS2 for authenticated verification).",
    LEGACY_TFS1_NO_MAC_SHRED_NOTICE_RU,
    "Warnung: Das veraltete TFS1-Format besitzt kein MAC-Tag (Header, genaue Größe und SHA-256 des Chiffretexts geprüft; für MAC-Schutz TFS2 verwenden).",
    "Attention : le format TFS1 hérité n'a pas de balise MAC (en-tête, taille exacte et SHA-256 du texte chiffré vérifiés ; utilisez TFS2 pour l'authentification).",
    "Atención: el formato TFS1 heredado no tiene etiqueta MAC (se verificaron cabecera, tamaño exacto y SHA-256 del cifrado; use TFS2 para verificación autenticada).",
    "Atenção: o formato TFS1 legado não possui tag MAC (cabeçalho, tamanho exato e SHA-256 do texto cifrado verificados; use TFS2 para verificação autenticada).",
    "警告：旧版 TFS1 格式不含 MAC 校验标签（已校验文件头、精确大小与磁盘密文 SHA-256；请使用 TFS2 获得认证校验）。",
    "警告：レガシー TFS1 形式には MAC タグがありません（ヘッダー、正確なサイズ、ディスク上の暗号文 SHA-256 を検証済み。認証付き検証には TFS2 を使用してください）。",
];

const T_PLAIN_ARCHIVE_BANNER: L8 = [
    "Plain archive without outer PcCryptor encryption — RAM view only, 0 bytes on disk",
    PLAIN_ARCHIVE_BANNER_RU,
    "Unverschlüsseltes Archiv ohne äußere PcCryptor-Verschlüsselung — RAM-Ansicht, 0 Bytes auf Datenträger",
    "Archive en clair sans chiffrement externe PcCryptor — vue en RAM, 0 octet sur disque",
    "Archivo comprimido sin cifrado externo de PcCryptor — vista en RAM, 0 bytes en disco",
    "Arquivo compactado sem criptografia externa do PcCryptor — visualização em RAM, 0 bytes no disco",
    "无外层 PcCryptor 加密的普通归档 — 仅在 RAM 中查看，磁盘写入 0 字节",
    "PcCryptor の外層暗号化がない通常アーカイブ — RAM 表示のみ、ディスク書き込み 0 バイト",
];

const T_LEGACY_TFS1_ARCHIVE: L8 = [
    "Legacy TFS1 format without MAC integrity check — read-only RAM view",
    "Устаревший формат TFS1 без MAC-проверки целостности — только просмотр в RAM",
    "Veraltetes TFS1-Format ohne MAC-Integritätsprüfung — schreibgeschützte RAM-Ansicht",
    "Format TFS1 hérité sans contrôle d'intégrité MAC — lecture seule en RAM",
    "Formato TFS1 heredado sin verificación de integridad MAC — solo lectura en RAM",
    "Formato TFS1 legado sem verificação de integridade MAC — somente leitura na RAM",
    "旧版 TFS1 格式无 MAC 完整性校验 — 仅限 RAM 只读查看",
    "MAC 整合性検証のないレガシー TFS1 形式 — RAM 読み取り専用表示",
];

const T_RAR_UNSUPPORTED: L8 = [
    "The proprietary .rar format is not supported in PcCryptor (non-free unrar code and external archivers are never used). Use .zip (ZIP64), .7z, or .tar.* instead.",
    RAR_UNSUPPORTED_NOTICE_RU,
    "Das proprietäre .rar-Format wird in PcCryptor nicht unterstützt (unfreier unrar-Code und externe Packer werden nicht genutzt). Bitte .zip (ZIP64), .7z oder .tar.* verwenden.",
    "Le format propriétaire .rar n'est pas pris en charge par PcCryptor (aucun code unrar non libre ni archiveur externe n'est utilisé). Utilisez .zip (ZIP64), .7z ou .tar.*.",
    "El formato propietario .rar no es compatible con PcCryptor (no se usa código unrar no libre ni programas externos). Use .zip (ZIP64), .7z o .tar.*.",
    "O formato proprietário .rar não é compatível com o PcCryptor (código unrar não livre e extratores externos não são usados). Use .zip (ZIP64), .7z ou .tar.*.",
    "PcCryptor 不支持专有的 .rar 格式（绝不使用非自由 unrar 代码或外部解压程序）。建议改用 .zip (ZIP64)、.7z 或 .tar.*。",
    "プロプライエタリな .rar 形式は PcCryptor では非対応です（非自由な unrar や外部アーカイバは一切使用しません）。.zip (ZIP64)、.7z、または .tar.* をご使用ください。",
];

const T_WEAK_ZIPCRYPTO: L8 = [
    "Warning: this ZIP entry uses weak legacy ZipCrypto encryption (read-only). Re-save sensitive data inside an authenticated TFS2 container.",
    WEAK_ZIPCRYPTO_BANNER_RU,
    "Warnung: Dieser ZIP-Eintrag nutzt schwache veraltete ZipCrypto-Verschlüsselung (schreibgeschützt). Daten besser in einem TFS2-Container neu speichern.",
    "Attention : cette entrée ZIP utilise le chiffrement faible hérité ZipCrypto (lecture seule). Réenregistrez vos données dans un conteneur TFS2 authentifié.",
    "Atención: esta entrada ZIP usa el cifrado débil heredado ZipCrypto (solo lectura). Vuelva a guardar los datos en un contenedor TFS2 autenticado.",
    "Atenção: esta entrada ZIP usa a criptografia fraca legada ZipCrypto (somente leitura). Salve os dados novamente em um contêiner TFS2 autenticado.",
    "警告：此 ZIP 条目使用较弱的旧版 ZipCrypto 加密（只读）。建议将数据重新保存至受认证的 TFS2 容器中。",
    "警告：この ZIP エントリは脆弱なレガシー ZipCrypto 暗号化を使用しています（読み取り専用）。機密データは認証付き TFS2 コンテナへ保存し直すことを推奨します。",
];

/// Honest storage boundary warning shown alongside best-effort file shredding across Top-8 locales.
#[must_use]
pub const fn ssd_wear_leveling_notice(lang: Lang) -> &'static str {
    pick(lang, T_SSD_NOTICE)
}

/// Compact 1-2 line honest storage boundary notice for tight horizontal GUI layouts (`96..=192` DPI).
#[must_use]
pub const fn shred_storage_notice_short(lang: Lang) -> &'static str {
    pick(lang, T_SHRED_NOTICE_SHORT)
}

/// Honest notice explaining that legacy `TFS1` lacks a MAC tag while post-`CRT-27` shredding checks
/// header, exact size, and on-disk ciphertext `SHA-256`.
#[must_use]
pub const fn legacy_tfs1_no_mac_shred_notice(lang: Lang) -> &'static str {
    pick(lang, T_LEGACY_TFS1_SHRED)
}

/// Persistent banner displayed when inspecting an unencrypted (plain) archive in RAM.
#[must_use]
pub const fn plain_archive_banner(lang: Lang) -> &'static str {
    pick(lang, T_PLAIN_ARCHIVE_BANNER)
}

/// Persistent banner displayed for legacy unauthenticated `TFS1` / `SosTfs1` archive envelopes.
#[must_use]
pub const fn legacy_tfs1_archive_banner(lang: Lang) -> &'static str {
    pick(lang, T_LEGACY_TFS1_ARCHIVE)
}

/// Persistent banner for [`ArchiveOpenMode`] in `lang`.
#[must_use]
pub const fn archive_open_mode_banner(mode: ArchiveOpenMode, lang: Lang) -> Option<&'static str> {
    match mode {
        ArchiveOpenMode::PlainOptIn => Some(plain_archive_banner(lang)),
        ArchiveOpenMode::EncryptedOuter(ContainerKind::Tfs1 | ContainerKind::SosTfs1) => {
            Some(legacy_tfs1_archive_banner(lang))
        }
        ArchiveOpenMode::EncryptedOuter(
            ContainerKind::Tfs2 | ContainerKind::Ssp1 | ContainerKind::Age,
        ) => None,
    }
}

/// Honest notice displayed whenever proprietary `.rar` (`Rar!\x1A\x07`) is encountered.
#[must_use]
pub const fn rar_unsupported_notice(lang: Lang) -> &'static str {
    pick(lang, T_RAR_UNSUPPORTED)
}

/// Persistent warning shown when inspecting an entry encrypted with legacy `ZipCrypto`.
#[must_use]
pub const fn weak_zipcrypto_banner(lang: Lang) -> &'static str {
    pick(lang, T_WEAK_ZIPCRYPTO)
}

// ---------------------------------------------------------------------------
// ContentKind, ContainerKind, FileTypeFilter & Office labels
// ---------------------------------------------------------------------------

const T_FILTER_ALL: L8 = [
    "All",
    "Все",
    "Alle",
    "Tous",
    "Todos",
    "Todos",
    "全部",
    "すべて",
];
const T_FILTER_TEXT: L8 = [
    "Text",
    "Текст",
    "Text",
    "Texte",
    "Texto",
    "Texto",
    "文本",
    "テキスト",
];
const T_FILTER_PHOTOS: L8 = [
    "Photos", "Фото", "Fotos", "Photos", "Fotos", "Fotos", "图片", "写真",
];
const T_FILTER_DOCS: L8 = [
    "Docs",
    "Документы",
    "Dok.",
    "Docs",
    "Docs",
    "Docs",
    "文档",
    "文書",
];
const T_FILTER_MEDIA: L8 = [
    "Media",
    "Медиа",
    "Medien",
    "Médias",
    "Multimedia",
    "Mídia",
    "媒体",
    "メディア",
];
const T_FILTER_ARCHIVES: L8 = [
    "Archives",
    "Архивы",
    "Archive",
    "Archives",
    "Comprimidos",
    "Compactados",
    "归档",
    "アーカイブ",
];

/// Localized label for Explorer [`FileTypeFilter`] chips.
#[must_use]
pub const fn file_type_filter_label(filter: FileTypeFilter, lang: Lang) -> &'static str {
    let table = match filter {
        FileTypeFilter::All => T_FILTER_ALL,
        FileTypeFilter::Text => T_FILTER_TEXT,
        FileTypeFilter::Photos => T_FILTER_PHOTOS,
        FileTypeFilter::Documents => T_FILTER_DOCS,
        FileTypeFilter::Media => T_FILTER_MEDIA,
        FileTypeFilter::Archives => T_FILTER_ARCHIVES,
    };
    pick(lang, table)
}

const T_CK_IMAGE: L8 = [
    "Image",
    "Изображение",
    "Bild",
    "Image",
    "Imagen",
    "Imagem",
    "图像",
    "画像",
];
const T_CK_PDF: L8 = [
    "PDF document",
    "PDF-документ",
    "PDF-Dokument",
    "Document PDF",
    "Documento PDF",
    "Documento PDF",
    "PDF 文档",
    "PDF 文書",
];
const T_CK_DOCX: L8 = [
    "DOCX document",
    "Документ DOCX",
    "DOCX-Dokument",
    "Document DOCX",
    "Documento DOCX",
    "Documento DOCX",
    "DOCX 文档",
    "DOCX 文書",
];
const T_CK_XLSX: L8 = [
    "XLSX spreadsheet",
    "Таблица XLSX",
    "XLSX-Tabelle",
    "Feuille XLSX",
    "Hoja XLSX",
    "Planilha XLSX",
    "XLSX 表格",
    "XLSX 表計算",
];
const T_CK_PPTX: L8 = [
    "PPTX presentation",
    "Презентация PPTX",
    "PPTX-Präsentation",
    "Présentation PPTX",
    "Presentación PPTX",
    "Apresentação PPTX",
    "PPTX 演示文稿",
    "PPTX プレゼン",
];
const T_CK_ZIP: L8 = [
    "ZIP archive",
    "ZIP-архив",
    "ZIP-Archiv",
    "Archive ZIP",
    "Archivo ZIP",
    "Arquivo ZIP",
    "ZIP 归档",
    "ZIP アーカイブ",
];
const T_CK_7Z: L8 = [
    "7Z archive",
    "7Z-архив",
    "7Z-Archiv",
    "Archive 7Z",
    "Archivo 7Z",
    "Arquivo 7Z",
    "7Z 归档",
    "7Z アーカイブ",
];
const T_CK_TAR: L8 = [
    "TAR archive",
    "TAR-архив",
    "TAR-Archiv",
    "Archive TAR",
    "Archivo TAR",
    "Arquivo TAR",
    "TAR 归档",
    "TAR アーカイブ",
];
const T_CK_RAR: L8 = [
    "RAR archive (proprietary)",
    "RAR-архив (проприетарный)",
    "RAR-Archiv (proprietär)",
    "Archive RAR (propriétaire)",
    "Archivo RAR (propietario)",
    "Arquivo RAR (proprietário)",
    "RAR 归档（专有）",
    "RAR アーカイブ（独自形式）",
];
const T_CK_VIDEO: L8 = [
    "Video",
    "Видео",
    "Video",
    "Vidéo",
    "Video",
    "Vídeo",
    "视频",
    "動画",
];
const T_CK_AUDIO: L8 = [
    "Audio",
    "Аудио",
    "Audio",
    "Audio",
    "Audio",
    "Áudio",
    "音频",
    "音声",
];
const T_CK_BIN: L8 = [
    "Binary file",
    "Двоичный файл",
    "Binärdatei",
    "Fichier binaire",
    "Archivo binario",
    "Arquivo binário",
    "二进制文件",
    "バイナリファイル",
];

/// Localized label describing a [`ContentKind`] category in the Viewer status bar.
#[must_use]
pub const fn content_kind_label(kind: ContentKind, lang: Lang) -> &'static str {
    let table = match kind {
        ContentKind::Text => T_FILTER_TEXT,
        ContentKind::Image => T_CK_IMAGE,
        ContentKind::Pdf => T_CK_PDF,
        ContentKind::OfficeDocx => T_CK_DOCX,
        ContentKind::OfficeXlsx => T_CK_XLSX,
        ContentKind::OfficePptx => T_CK_PPTX,
        ContentKind::ZipArchive => T_CK_ZIP,
        ContentKind::SevenZArchive => T_CK_7Z,
        ContentKind::TarArchive => T_CK_TAR,
        ContentKind::RarArchive => T_CK_RAR,
        ContentKind::Video => T_CK_VIDEO,
        ContentKind::Audio => T_CK_AUDIO,
        ContentKind::BinaryUnknown => T_CK_BIN,
    };
    pick(lang, table)
}

const T_CONT_TFS1: L8 = [
    "TFS1 (legacy, no MAC)",
    "TFS1 (устаревший, без MAC)",
    "TFS1 (veraltet, ohne MAC)",
    "TFS1 (hérité, sans MAC)",
    "TFS1 (heredado, sin MAC)",
    "TFS1 (legado, sem MAC)",
    "TFS1（旧版，无 MAC）",
    "TFS1（レガシー、MAC なし）",
];
const T_CONT_SOS_TFS1: L8 = [
    "SendOtherSocials TFS1 (ZIP, no MAC)",
    "SendOtherSocials TFS1 (ZIP, без MAC)",
    "SendOtherSocials TFS1 (ZIP, ohne MAC)",
    "SendOtherSocials TFS1 (ZIP, sans MAC)",
    "SendOtherSocials TFS1 (ZIP, sin MAC)",
    "SendOtherSocials TFS1 (ZIP, sem MAC)",
    "SendOtherSocials TFS1（ZIP，无 MAC）",
    "SendOtherSocials TFS1（ZIP、MAC なし）",
];

/// Localized label describing an outer encrypted [`ContainerKind`].
#[must_use]
pub const fn container_kind_label(kind: ContainerKind, lang: Lang) -> &'static str {
    match kind {
        ContainerKind::Tfs2 => "TFS2 (HMAC-SHA256)",
        ContainerKind::Tfs1 => pick(lang, T_CONT_TFS1),
        ContainerKind::SosTfs1 => pick(lang, T_CONT_SOS_TFS1),
        ContainerKind::Ssp1 => "Post-Quantum SSP1 (.ssp)",
        ContainerKind::Age => "age-encryption.org/v1 (.age)",
    }
}

/// Localized byte unit for Office embedded image sizes.
#[must_use]
pub const fn plural_bytes_for_lang(count: usize, lang: Lang) -> &'static str {
    match lang {
        Lang::En | Lang::Es | Lang::PtBr => {
            if count == 1 {
                "byte"
            } else {
                "bytes"
            }
        }
        Lang::Ru => plural_bytes_ru(count),
        Lang::De => {
            if count == 1 {
                "Byte"
            } else {
                "Bytes"
            }
        }
        Lang::Fr => {
            if count <= 1 {
                "octet"
            } else {
                "octets"
            }
        }
        Lang::ZhCn => "字节",
        Lang::Ja => "バイト",
    }
}

const T_DOCX_EMPTY: L8 = [
    "(DOCX document contains no text paragraphs)",
    "(Документ DOCX не содержит текстовых абзацев)",
    "(DOCX-Dokument enthält keine Textabsätze)",
    "(Le document DOCX ne contient aucun paragraphe de texte)",
    "(El documento DOCX no contiene párrafos de texto)",
    "(O documento DOCX não contém parágrafos de texto)",
    "（DOCX 文档不包含文本段落）",
    "（DOCX 文書にテキスト段落がありません）",
];
const T_EMBED_IMGS: L8 = [
    "Embedded images",
    "Встроенные изображения",
    "Eingebettete Bilder",
    "Images intégrées",
    "Imágenes incrustadas",
    "Imagens incorporadas",
    "嵌入图片",
    "埋め込み画像",
];
const T_SLIDE_IMGS: L8 = [
    "Images on slide",
    "Изображения на слайде",
    "Bilder auf der Folie",
    "Images sur la diapositive",
    "Imágenes en la diapositiva",
    "Imagens no slide",
    "幻灯片上的图片",
    "スライド内の画像",
];
const T_IMG_WORD: L8 = [
    "Image",
    "Изображение",
    "Bild",
    "Image",
    "Imagen",
    "Imagem",
    "图片",
    "画像",
];
const T_SPEAKER_NOTES: L8 = [
    "Speaker notes",
    "Заметки докладчика",
    "Sprechernotizen",
    "Notes du présentateur",
    "Notas del orador",
    "Notas do apresentador",
    "演讲者备注",
    "発表者ノート",
];

/// Localized placeholder when a `.docx` document contains no text paragraphs.
#[must_use]
pub const fn office_docx_empty_placeholder(lang: Lang) -> &'static str {
    pick(lang, T_DOCX_EMPTY)
}

/// Localized heading for embedded images in a `.docx` document.
#[must_use]
pub const fn office_embedded_images_heading(lang: Lang) -> &'static str {
    pick(lang, T_EMBED_IMGS)
}

/// Localized heading for images on a `.pptx` slide.
#[must_use]
pub const fn office_slide_images_heading(lang: Lang) -> &'static str {
    pick(lang, T_SLIDE_IMGS)
}

/// Localized word `"Image"` for Office embedded image lines.
#[must_use]
pub const fn office_image_word(lang: Lang) -> &'static str {
    pick(lang, T_IMG_WORD)
}

/// Localized heading for `.pptx` speaker notes.
#[must_use]
pub const fn office_speaker_notes_heading(lang: Lang) -> &'static str {
    pick(lang, T_SPEAKER_NOTES)
}

const T_DEFAULT_SHEET_NAME: L8 = [
    "Sheet",
    "Лист",
    "Blatt",
    "Feuille",
    "Hoja",
    "Planilha",
    "工作表",
    "シート",
];

/// Localized fallback worksheet tab name when an `.xlsx` `<sheet>` omits the `name` attribute.
#[must_use]
pub const fn office_default_sheet_name(lang: Lang) -> &'static str {
    pick(lang, T_DEFAULT_SHEET_NAME)
}

/// Localized slide banner for `.pptx` slides.
#[must_use]
pub fn office_slide_banner(index_one_based: usize, total: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!("=== Slide {index_one_based} of {total} ==="),
        Lang::Ru => format!("=== Слайд {index_one_based} из {total} ==="),
        Lang::De => format!("=== Folie {index_one_based} von {total} ==="),
        Lang::Fr => format!("=== Diapositive {index_one_based} sur {total} ==="),
        Lang::Es => format!("=== Diapositiva {index_one_based} de {total} ==="),
        Lang::PtBr => format!("=== Slide {index_one_based} de {total} ==="),
        Lang::ZhCn => format!("=== 第 {index_one_based} / {total} 页幻灯片 ==="),
        Lang::Ja => format!("=== スライド {index_one_based} / {total} ==="),
    }
}

// ---------------------------------------------------------------------------
// Error reason & I/O localizers (module-level L8 tables -> concise functions)
// ---------------------------------------------------------------------------

const T_FMT_EXT_MISMATCH: L8 = [
    "file extension does not match actual container signature (possible format spoofing).",
    "расширение файла не соответствует фактической сигнатуре контейнера (возможна подмена формата).",
    "Dateiendung stimmt nicht mit der Container-Signatur überein (mögliche Formatfälschung).",
    "l'extension du fichier ne correspond pas à la signature réelle du conteneur (usurpation possible).",
    "la extensión del archivo no coincide con la firma real del contenedor (posible suplantación).",
    "a extensão do arquivo não corresponde à assinatura real do contêiner (possível falsificação).",
    "文件扩展名与实际容器签名不匹配（可能存在格式伪造）。",
    "ファイルの拡張子が実際のコンテナ署名と一致しません（形式偽装の可能性）。",
];
const T_FMT_NO_RECIPIENT: L8 = [
    "recipient public key is missing.",
    "не указан публичный ключ получателя.",
    "öffentlicher Empfängerschlüssel fehlt.",
    "la clé publique du destinataire est manquante.",
    "falta la clave pública del destinatario.",
    "a chave pública do destinatário está ausente.",
    "缺少接收方公钥。",
    "受信者の公開鍵が指定されていません。",
];
const T_FMT_RECIPIENT_LIMIT: L8 = [
    "maximum number of recipients exceeded.",
    "превышено допустимое число получателей.",
    "maximale Anzahl an Empfängern überschritten.",
    "nombre maximal de destinataires dépassé.",
    "se superó el número máximo de destinatarios.",
    "número máximo de destinatários excedido.",
    "超过允许的接收方数量上限。",
    "受信者数の上限を超えています。",
];
const T_FMT_UTF8: L8 = [
    "key or metadata file contains invalid UTF-8 encoding.",
    "файл ключа или метаданных содержит некорректную кодировку UTF-8.",
    "Schlüssel- oder Metadatendatei enthält ungültiges UTF-8.",
    "le fichier de clé ou de métadonnées contient un encodage UTF-8 invalide.",
    "el archivo de clave o metadatos contiene UTF-8 no válido.",
    "o arquivo de chave ou metadados contém codificação UTF-8 inválida.",
    "密钥或元数据文件包含无效的 UTF-8 编码。",
    "鍵またはメタデータファイルに無効な UTF-8 が含まれています。",
];
const T_FMT_ARMOR: L8 = [
    "ASCII Armor wrapper is corrupted.",
    "повреждена текстовая оболочка ASCII Armor.",
    "ASCII-Armor-Hülle ist beschädigt.",
    "l'enveloppe ASCII Armor est corrompue.",
    "la envoltura ASCII Armor está dañada.",
    "o invólucro ASCII Armor está corrompido.",
    "ASCII Armor 文本封装已损坏。",
    "ASCII Armor 外装が破損しています。",
];
const T_FMT_TRUST: L8 = [
    "invalid contact trust state.",
    "некорректный статус доверия контакта.",
    "ungültiger Vertrauensstatus des Kontakts.",
    "état de confiance du contact invalide.",
    "estado de confianza del contacto no válido.",
    "estado de confiança do contato inválido.",
    "联系人信任状态无效。",
    "連絡先の信頼状態が無効です。",
];
const T_FMT_HEADER: L8 = [
    "container header is corrupted or truncated.",
    "повреждён или усечён заголовок контейнера.",
    "Container-Header ist beschädigt oder abgeschnitten.",
    "l'en-tête du conteneur est corrompu ou tronqué.",
    "la cabecera del contenedor está dañada o truncada.",
    "o cabeçalho do contêiner está corrompido ou truncado.",
    "容器文件头已损坏或被截断。",
    "コンテナのヘッダーが破損または途切れています。",
];
const T_FMT_TRUNCATED: L8 = [
    "container is truncated or corrupted.",
    "контейнер обрезан или повреждён.",
    "Container ist abgeschnitten oder beschädigt.",
    "le conteneur est tronqué ou corrompu.",
    "el contenedor está truncado o dañado.",
    "o contêiner está truncado ou corrompido.",
    "容器数据被截断或已损坏。",
    "コンテナが途中で切れているか破損しています。",
];
const T_FMT_ENCODING: L8 = [
    "invalid key or header encoding.",
    "некорректная кодировка ключа или заголовка.",
    "ungültige Schlüssel- oder Header-Kodierung.",
    "encodage de clé ou d'en-tête invalide.",
    "codificación de clave o cabecera no válida.",
    "codificação de chave ou cabeçalho inválida.",
    "密钥或文件头编码无效。",
    "鍵またはヘッダーのエンコードが無効です。",
];
const T_FMT_VERSION: L8 = [
    "unsupported format version.",
    "неподдерживаемая версия формата.",
    "nicht unterstützte Formatversion.",
    "version de format non prise en charge.",
    "versión de formato no compatible.",
    "versão de formato não suportada.",
    "不支持的格式版本。",
    "未対応の形式バージョンです。",
];
const T_FMT_SIGNATURE: L8 = [
    "invalid format signature.",
    "неверная сигнатура формата.",
    "ungültige Formatsignatur.",
    "signature de format invalide.",
    "firma de formato no válida.",
    "assinatura de formato inválida.",
    "格式签名无效。",
    "形式の署名が無効です。",
];
const T_FMT_SUITE: L8 = [
    "invalid key or cryptographic suite parameters.",
    "некорректные параметры ключа или криптонабора.",
    "ungültige Schlüssel- oder Krypto-Suite-Parameter.",
    "paramètres de clé ou de suite cryptographique invalides.",
    "parámetros de clave o conjunto criptográfico no válidos.",
    "parâmetros de chave ou suíte criptográfica inválidos.",
    "密钥或密码套件参数无效。",
    "鍵または暗号スイートのパラメータが無効です。",
];
const T_FMT_SCRYPT_FLOOR: L8 = [
    "scrypt work factor is below the minimum allowed value (16).",
    "параметр стойкости scrypt ниже минимально допустимого значения (16).",
    "scrypt-Kostenfaktor liegt unter dem zulässigen Mindestwert (16).",
    "le facteur de travail scrypt est inférieur au minimum autorisé (16).",
    "el factor de trabajo scrypt está por debajo del mínimo permitido (16).",
    "o fator de trabalho scrypt está abaixo do mínimo permitido (16).",
    "scrypt 工作因子低于允许的最小值（16）。",
    "scrypt ワークファクターが許容下限（16）未満です。",
];

fn is_scrypt_floor_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("work factor") && lower.contains("minimum")
}

/// Maps known core English `CryptoError::InvalidFormat.reason` payloads into `lang` (`CRT9-L17`).
#[must_use]
pub fn localize_crypto_format_reason(reason: &str, lang: Lang) -> Option<&'static str> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let table = if lower.contains("work factor") && lower.contains("minimum") {
        T_FMT_SCRYPT_FLOOR
    } else if lower.contains("extension")
        && (lower.contains("tfs1") || lower.contains("forged") || lower.contains("mismatch"))
    {
        T_FMT_EXT_MISMATCH
    } else if lower.contains("missing recipient") || lower.contains("no recipient") {
        T_FMT_NO_RECIPIENT
    } else if lower.contains("recipient") && lower.contains("limit") {
        T_FMT_RECIPIENT_LIMIT
    } else if lower.contains("utf-8") || lower.contains("utf8") {
        T_FMT_UTF8
    } else if lower.contains("armor") {
        T_FMT_ARMOR
    } else if lower.contains("trust state") {
        T_FMT_TRUST
    } else if lower.contains("header") || lower.contains("stanza") || lower.contains("mac") {
        T_FMT_HEADER
    } else if lower.contains("truncat") || lower.contains("eof") || lower.contains("payload") {
        T_FMT_TRUNCATED
    } else if lower.contains("base64") || lower.contains("bech32") || lower.contains("hex") {
        T_FMT_ENCODING
    } else if lower.contains("version") {
        T_FMT_VERSION
    } else if lower.contains("signature") || lower.contains("magic") {
        T_FMT_SIGNATURE
    } else if lower.contains("suite") || lower.contains("ml-kem") || lower.contains("key") {
        T_FMT_SUITE
    } else {
        return None;
    };
    Some(pick(lang, table))
}

const T_ZIP_SLIP: L8 = [
    "unsafe path inside archive blocked by zip-slip guard.",
    "небезопасный путь внутри архива заблокирован защитой от zip-slip.",
    "unsicherer Pfad im Archiv durch Zip-Slip-Schutz blockiert.",
    "chemin non sûr dans l'archive bloqué par la protection zip-slip.",
    "ruta insegura dentro del archivo comprimido bloqueada por protección zip-slip.",
    "caminho inseguro no arquivo compactado bloqueado pela proteção zip-slip.",
    "归档中的不安全路径已被 zip-slip 防护拦截。",
    "アーカイブ内の危険なパスは zip-slip 保護によりブロックされました。",
];
const T_ZIP_SYMLINK: L8 = [
    "symbolic link inside archive rejected.",
    "символическая ссылка внутри архива отклонена.",
    "symbolischer Link im Archiv abgelehnt.",
    "lien symbolique dans l'archive rejeté.",
    "enlace simbólico dentro del archivo comprimido rechazado.",
    "link simbólico dentro do arquivo compactado rejeitado.",
    "归档中的符号链接已被拒绝。",
    "アーカイブ内のシンボリックリンクは拒否されました。",
];
const T_ZIP_BOMB: L8 = [
    "anomalous compression ratio detected (zip-bomb protection).",
    "обнаружена аномальная степень сжатия (защита от zip-bomb).",
    "ungewöhnliches Kompressionsverhältnis erkannt (Zip-Bomb-Schutz).",
    "taux de compression anormal détecté (protection anti-bombe ZIP).",
    "relación de compresión anómala detectada (protección contra zip-bomb).",
    "taxa de compressão anômala detectada (proteção contra zip-bomb).",
    "检测到异常压缩比（zip 炸弹防护）。",
    "異常な圧縮率を検出しました（zip ボム保護）。",
];
const T_ZIP_MANY: L8 = [
    "archive entry count exceeds safety limit.",
    "превышен лимит числа записей в архиве.",
    "Anzahl der Archiveinträge überschreitet das Sicherheitslimit.",
    "le nombre d'entrées de l'archive dépasse la limite de sécurité.",
    "la cantidad de entradas del archivo comprimido supera el límite de seguridad.",
    "o número de entradas do arquivo compactado excede o limite de segurança.",
    "归档条目数量超过安全上限。",
    "アーカイブ内のエントリ数が安全上限を超えています。",
];
const T_ZIP_ENTRY_LIM: L8 = [
    "archive entry exceeds safe RAM read limit.",
    "файл внутри архива превышает лимит безопасного чтения в RAM.",
    "Archiveintrag überschreitet das sichere RAM-Leselimit.",
    "un fichier de l'archive dépasse la limite de lecture sécurisée en RAM.",
    "un archivo interno supera el límite de lectura segura en RAM.",
    "um arquivo interno excede o limite de leitura segura em RAM.",
    "归档内文件超过安全 RAM 读取上限。",
    "アーカイブ内のファイルが RAM 安全読み込み上限を超えています。",
];
const T_ZIP_TOTAL_LIM: L8 = [
    "total uncompressed archive size exceeds safety limit.",
    "суммарный распакованный объём архива превышает лимит безопасности.",
    "entpackte Gesamtgröße des Archivs überschreitet das Sicherheitslimit.",
    "la taille totale décompressée de l'archive dépasse la limite de sécurité.",
    "el tamaño total descomprimido del archivo comprimido supera el límite de seguridad.",
    "o tamanho total descompactado do arquivo compactado excede o limite de segurança.",
    "归档解压总大小超过安全上限。",
    "アーカイブの展開合計サイズが安全上限を超えています。",
];
const T_ZIP_CRC: L8 = [
    "CRC-32 checksum mismatch on archive entry.",
    "не совпала контрольная сумма CRC-32 записи архива.",
    "CRC-32-Prüfsumme des Archiveintrags stimmt nicht überein.",
    "somme de contrôle CRC-32 incorrecte pour l'entrée de l'archive.",
    "la suma de comprobación CRC-32 de la entrada no coincide.",
    "falha na soma de verificação CRC-32 da entrada do arquivo compactado.",
    "归档条目的 CRC-32 校验和不匹配。",
    "アーカイブエントリの CRC-32 チェックサムが一致しません。",
];
const T_ZIP_WRONG_PW: L8 = [
    "wrong password or corrupted encrypted archive entry.",
    "неверный пароль или повреждённая зашифрованная запись архива.",
    "falsches Passwort oder beschädigter verschlüsselter Eintrag.",
    "mot de passe incorrect ou entrée chiffrée corrompue.",
    "contraseña incorrecta o entrada cifrada dañada.",
    "senha incorreta ou entrada criptografada corrompida.",
    "密码错误或加密的归档条目已损坏。",
    "パスワードが異なるか、暗号化されたエントリが破損しています。",
];
const T_ZIP_PW_REQ: L8 = [
    "a password is required to read this encrypted archive entry.",
    "для чтения зашифрованной записи архива требуется пароль.",
    "zum Lesen dieses verschlüsselten Archiveintrags ist ein Passwort erforderlich.",
    "un mot de passe est requis pour lire cette entrée chiffrée.",
    "se requiere contraseña para leer esta entrada cifrada.",
    "uma senha é necessária para ler esta entrada criptografada.",
    "读取此加密归档条目需要输入密码。",
    "この暗号化エントリを読み込むにはパスワードが必要です。",
];
const T_ZIP_ZIPCRYPTO: L8 = [
    "entry uses weak legacy ZipCrypto encryption and requires explicit confirmation.",
    "запись использует устаревшее шифрование ZipCrypto и требует явного подтверждения.",
    "Eintrag nutzt schwaches ZipCrypto und erfordert ausdrückliche Bestätigung.",
    "l'entrée utilise le chiffrement faible ZipCrypto et requiert une confirmation explicite.",
    "la entrada usa el cifrado débil ZipCrypto y requiere confirmación explícita.",
    "a entrada usa criptografia fraca ZipCrypto e requer confirmação explícita.",
    "条目使用了较弱的旧版 ZipCrypto 加密，需要明确确认。",
    "エントリは脆弱な ZipCrypto 暗号化を使用しており、明示的な確認が必要です。",
];
const T_ZIP_UNSUPP: L8 = [
    "unsupported ZIP compression method or archive variant.",
    "неподдерживаемый метод сжатия или формат ZIP-архива.",
    "nicht unterstützte ZIP-Kompressionsmethode oder Archivvariante.",
    "méthode de compression ZIP ou variante d'archive non prise en charge.",
    "método de compresión ZIP o variante de archivo comprimido no compatible.",
    "método de compressão ZIP ou variante de arquivo compactado não suportada.",
    "不支持的 ZIP 压缩方式或归档变体。",
    "未対応の ZIP 圧縮方式またはアーカイブ形式です。",
];
const T_ZIP_CANCEL: L8 = [
    "archive operation cancelled by user.",
    "операция с архивом отменена пользователем.",
    "Archivvorgang vom Benutzer abgebrochen.",
    "opération sur l'archive annulée par l'utilisateur.",
    "operación con el archivo comprimido cancelada por el usuario.",
    "operação com o arquivo compactado cancelada pelo usuário.",
    "用户已取消归档操作。",
    "アーカイブ操作はユーザーによりキャンセルされました。",
];
const T_ZIP_NOT_FOUND: L8 = [
    "selected entry was not found in the archive.",
    "выбранная запись не найдена в архиве.",
    "ausgewählter Eintrag wurde im Archiv nicht gefunden.",
    "l'entrée sélectionnée est introuvable dans l'archive.",
    "no se encontró la entrada seleccionada en el archivo comprimido.",
    "a entrada selecionada não foi encontrada no arquivo compactado.",
    "在归档中未找到所选条目。",
    "選択されたエントリはアーカイブ内に見つかりません。",
];
const T_ZIP_CORRUPT: L8 = [
    "archive is corrupted or has an invalid structure.",
    "архив повреждён или имеет некорректную структуру.",
    "Archiv ist beschädigt oder hat eine ungültige Struktur.",
    "l'archive est corrompue ou sa structure est invalide.",
    "el archivo comprimido está dañado o tiene una estructura no válida.",
    "o arquivo compactado está corrompido ou possui estrutura inválida.",
    "归档已损坏或结构无效。",
    "アーカイブが破損しているか構造が無効です。",
];

/// Maps `CryptoError::ZipArchiveError` string payloads into `lang` (`CRT9-L17`).
#[must_use]
pub fn localize_zip_archive_error_text(msg: &str, lang: Lang) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if extract_os_error_code(&lower).is_some() {
        return localize_io_error_text(msg, lang);
    }
    let table = if lower.contains("zip-slip") || lower.contains("unsafe") || lower.contains("path")
    {
        T_ZIP_SLIP
    } else if lower.contains("symlink") || lower.contains("symbolic") {
        T_ZIP_SYMLINK
    } else if lower.contains("zip-bomb") || lower.contains("ratio") {
        T_ZIP_BOMB
    } else if lower.contains("too many entries") || lower.contains("entry limit") {
        T_ZIP_MANY
    } else if lower.contains("single-entry") || (lower.contains("entry") && lower.contains("limit"))
    {
        T_ZIP_ENTRY_LIM
    } else if lower.contains("cumulative") || (lower.contains("total") && lower.contains("limit")) {
        T_ZIP_TOTAL_LIM
    } else if lower.contains("crc") {
        T_ZIP_CRC
    } else if lower.contains("wrong password") {
        T_ZIP_WRONG_PW
    } else if lower.contains("password required") || lower.contains("password-encrypted") {
        T_ZIP_PW_REQ
    } else if lower.contains("zipcrypto") {
        T_ZIP_ZIPCRYPTO
    } else if lower.contains("unsupported compression") || lower.contains("multi-disk") {
        T_ZIP_UNSUPP
    } else if lower.contains("cancel") {
        T_ZIP_CANCEL
    } else if lower.contains("not found") {
        T_ZIP_NOT_FOUND
    } else {
        T_ZIP_CORRUPT
    };
    pick(lang, table)
}

const T_IO_DENIED: L8 = [
    "access denied to file or folder.",
    "нет прав доступа к файлу или папке.",
    "Zugriff auf Datei oder Ordner verweigert.",
    "accès refusé au fichier ou au dossier.",
    "acceso denegado al archivo o carpeta.",
    "acesso negado ao arquivo ou pasta.",
    "无权访问该文件或文件夹。",
    "ファイルまたはフォルダへのアクセスが拒否されました。",
];
const T_IO_NOT_FOUND: L8 = [
    "file or folder not found.",
    "файл или папка не найдены.",
    "Datei oder Ordner nicht gefunden.",
    "fichier ou dossier introuvable.",
    "archivo o carpeta no encontrados.",
    "arquivo ou pasta não encontrados.",
    "未找到文件或文件夹。",
    "ファイルまたはフォルダが見つかりません。",
];
const T_IO_EXISTS: L8 = [
    "destination file or folder already exists.",
    "целевой файл или папка уже существуют.",
    "Zieldatei oder -ordner existiert bereits.",
    "le fichier ou dossier de destination existe déjà.",
    "el archivo o carpeta de destino ya existe.",
    "o arquivo ou pasta de destino já existe.",
    "目标文件或文件夹已存在。",
    "保存先のファイルまたはフォルダは既に存在します。",
];
const T_IO_IN_USE: L8 = [
    "file is in use by another program.",
    "файл занят другой программой.",
    "Datei wird von einem anderen Programm verwendet.",
    "le fichier est utilisé par un autre programme.",
    "el archivo está siendo usado por otro programa.",
    "o arquivo está em uso por outro programa.",
    "文件正被其他程序占用。",
    "ファイルは別のプログラムで使用中です。",
];
const T_IO_NO_SPACE: L8 = [
    "not enough free disk space.",
    "недостаточно свободного места на диске.",
    "nicht genügend freier Speicherplatz.",
    "espace disque libre insuffisant.",
    "no hay suficiente espacio libre en disco.",
    "espaço livre em disco insuficiente.",
    "磁盘可用空间不足。",
    "ディスクの空き容量が不足しています。",
];
const T_IO_PATH_LONG: L8 = [
    "file path is too long.",
    "слишком длинный путь к файлу.",
    "Dateipfad ist zu lang.",
    "le chemin du fichier est trop long.",
    "la ruta del archivo es demasiado larga.",
    "o caminho do arquivo é muito longo.",
    "文件路径过长。",
    "ファイルパスが長すぎます。",
];
const T_IO_EOF: L8 = [
    "file is corrupted or truncated unexpectedly.",
    "файл повреждён или неожиданно обрывается.",
    "Datei ist beschädigt oder unerwartet abgeschnitten.",
    "le fichier est corrompu ou tronqué de manière inattendue.",
    "el archivo está dañado o se truncó inesperadamente.",
    "o arquivo está corrompido ou truncado inesperadamente.",
    "文件已损坏或意外截断。",
    "ファイルが破損しているか途中で途切れています。",
];
const T_IO_INVALID: L8 = [
    "invalid or forbidden path.",
    "указан некорректный или запрещённый путь.",
    "ungültiger oder verbotener Pfad.",
    "chemin invalide ou interdit.",
    "ruta no válida o prohibida.",
    "caminho inválido ou proibido.",
    "路径无效或被禁止。",
    "無効または禁止されたパスです。",
];
const T_IO_GENERIC: L8 = [
    "disk read or write error.",
    "ошибка чтения или записи файла на диске.",
    "Lese- oder Schreibfehler auf dem Datenträger.",
    "erreur de lecture ou d'écriture sur le disque.",
    "error de lectura o escritura en disco.",
    "erro de leitura ou gravação no disco.",
    "磁盘读写错误。",
    "ディスクの読み書きエラーが発生しました。",
];

fn extract_os_error_code(lower: &str) -> Option<u32> {
    let mut rest = lower;
    while let Some((_, after)) = rest.split_once("os error ") {
        let digit_len = after.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len > 0 {
            if let Some(digits) = after.get(..digit_len) {
                if let Ok(code) = digits.parse::<u32>() {
                    return Some(code);
                }
            }
        }
        rest = after;
    }
    None
}

/// Maps raw English `io::Error` text into clean localized text (`CRT9-L17`, `CRT15-S3-01`).
#[must_use]
pub fn localize_io_error_text(msg: &str, lang: Lang) -> &'static str {
    let lower = msg.to_ascii_lowercase();
    if let Some(code) = extract_os_error_code(&lower) {
        let by_code = match code {
            5 => Some(T_IO_DENIED),
            2 | 3 | 53 => Some(T_IO_NOT_FOUND),
            80 | 183 => Some(T_IO_EXISTS),
            32 | 33 => Some(T_IO_IN_USE),
            39 | 112 => Some(T_IO_NO_SPACE),
            206 => Some(T_IO_PATH_LONG),
            87 | 123 | 161 => Some(T_IO_INVALID),
            _ => None,
        };
        if let Some(table) = by_code {
            return pick(lang, table);
        }
    }
    let table = if lower.contains("permission denied") || lower.contains("access is denied") {
        T_IO_DENIED
    } else if lower.contains("not found") || lower.contains("cannot find") {
        T_IO_NOT_FOUND
    } else if lower.contains("already exists") {
        T_IO_EXISTS
    } else if lower.contains("sharing violation") || lower.contains("being used by another process")
    {
        T_IO_IN_USE
    } else if lower.contains("no space")
        || lower.contains("disk full")
        || lower.contains("not enough space")
    {
        T_IO_NO_SPACE
    } else if lower.contains("filename or extension is too long") {
        T_IO_PATH_LONG
    } else if lower.contains("unexpected eof") || lower.contains("failed to fill whole buffer") {
        T_IO_EOF
    } else if lower.contains("invalid") || lower.contains("symlink") || lower.contains("reparse") {
        T_IO_INVALID
    } else {
        T_IO_GENERIC
    };
    pick(lang, table)
}

const T_KIND_SYMLINK: L8 = [
    "symbolic link",
    "символическая ссылка",
    "symbolischer Link",
    "lien symbolique",
    "enlace simbólico",
    "link simbólico",
    "符号链接",
    "シンボリックリンク",
];
const T_KIND_HARDLINK: L8 = [
    "hard link",
    "жёсткая ссылка",
    "Hardlink",
    "lien matériel",
    "enlace duro",
    "link físico",
    "硬链接",
    "ハードリンク",
];
const T_KIND_JUNCTION: L8 = [
    "NTFS junction",
    "точка соединения NTFS",
    "NTFS-Verbindungspunkt",
    "jonction NTFS",
    "punto de unión NTFS",
    "junção NTFS",
    "NTFS 联接点",
    "NTFS ジャンクション",
];
const T_KIND_PIPE: L8 = [
    "named pipe",
    "именованный канал",
    "Named Pipe",
    "tube nommé",
    "canalización con nombre",
    "pipe nomeado",
    "命名管道",
    "名前付きパイプ",
];
const T_KIND_DEVICE: L8 = [
    "special device",
    "специальное устройство",
    "Spezialgerät",
    "périphérique spécial",
    "dispositivo especial",
    "dispositivo especial",
    "特殊设备",
    "特殊デバイス",
];
const T_KIND_FORBIDDEN: L8 = [
    "forbidden object type",
    "запрещённый тип объекта",
    "verbotener Objekttyp",
    "type d'objet interdit",
    "tipo de objeto prohibido",
    "tipo de objeto proibido",
    "禁止的对象类型",
    "禁止されたオブジェクト種別",
];

fn localize_blocked_entry_kind(kind: &str, lang: Lang) -> &'static str {
    let lower = kind.to_ascii_lowercase();
    let table = if lower.contains("symlink") || lower.contains("symbolic") {
        T_KIND_SYMLINK
    } else if lower.contains("hardlink") || lower.contains("hard") || lower.contains("link") {
        T_KIND_HARDLINK
    } else if lower.contains("reparse") || lower.contains("junction") {
        T_KIND_JUNCTION
    } else if lower.contains("fifo") || lower.contains("pipe") {
        T_KIND_PIPE
    } else if lower.contains("char") || lower.contains("block") || lower.contains("device") {
        T_KIND_DEVICE
    } else {
        T_KIND_FORBIDDEN
    };
    pick(lang, table)
}

const T_UNSUPP_DIR: L8 = [
    "Cannot extract a folder as a single file.",
    "Нельзя извлечь папку как отдельный файл.",
    "Ein Ordner kann nicht als einzelne Datei extrahiert werden.",
    "Impossible d'extraire un dossier comme fichier unique.",
    "No se puede extraer una carpeta como un solo archivo.",
    "Não é possível extrair uma pasta como arquivo único.",
    "无法将文件夹作为单个文件提取。",
    "フォルダを単一ファイルとして展開することはできません。",
];
const T_UNSUPP_ZIPCRYPTO: L8 = [
    "Weak legacy ZipCrypto encryption requires explicit confirmation.",
    "Устаревшее шифрование ZipCrypto требует явного подтверждения.",
    "Veraltete ZipCrypto-Verschlüsselung erfordert ausdrückliche Bestätigung.",
    "Le chiffrement faible ZipCrypto requiert une confirmation explicite.",
    "El cifrado heredado ZipCrypto requiere confirmación explícita.",
    "A criptografia legada ZipCrypto requer confirmação explícita.",
    "旧版 ZipCrypto 加密需要明确确认。",
    "レガシー ZipCrypto 暗号化には明示的な確認が必要です。",
];
const T_UNSUPP_ATOMIC_TFS2: L8 = [
    "Atomic ZIP updates are supported only for authenticated TFS2 containers.",
    "Атомарное обновление ZIP поддерживается только для аутентифицированных контейнеров TFS2.",
    "Atomare ZIP-Aktualisierungen werden nur für authentifizierte TFS2-Container unterstützt.",
    "La mise à jour atomique ZIP n'est prise en charge que pour les conteneurs TFS2 authentifiés.",
    "La actualización atómica de ZIP solo se admite para contenedores TFS2 autenticados.",
    "A atualização atômica de ZIP é suportada apenas para contêineres TFS2 autenticados.",
    "仅受认证的 TFS2 容器支持原子 ZIP 更新。",
    "アトミック ZIP 更新は認証付き TFS2 コンテナのみ対応しています。",
];
const T_UNSUPP_UNKNOWN_FMT: L8 = [
    "Unknown or unsupported archive format.",
    "Неизвестный или неподдерживаемый формат архива.",
    "Unbekanntes oder nicht unterstütztes Archivformat.",
    "Format d'archive inconnu ou non pris en charge.",
    "Formato de archivo comprimido desconocido o no compatible.",
    "Formato de arquivo compactado desconhecido ou não suportado.",
    "未知或不支持的归档格式。",
    "不明または未対応のアーカイブ形式です。",
];
const T_UNSUPP_ENC_ENTRY: L8 = [
    "Unsupported archive entry encryption method.",
    "Неподдерживаемый способ шифрования записи архива.",
    "Nicht unterstützte Verschlüsselungsmethode des Archiveintrags.",
    "Méthode de chiffrement d'entrée d'archive non prise en charge.",
    "Método de cifrado de entrada del archivo comprimido no compatible.",
    "Método de criptografia de entrada do arquivo compactado não suportado.",
    "不支持的归档条目加密方式。",
    "未対応のアーカイブエントリ暗号化方式です。",
];
const T_UNSUPP_STREAM: L8 = [
    "Streaming access is not supported for this compression method.",
    "Потоковый доступ для данного метода сжатия не поддерживается.",
    "Streaming-Zugriff wird für diese Kompressionsmethode nicht unterstützt.",
    "L'accès en continu n'est pas pris en charge pour cette méthode de compression.",
    "El acceso en streaming no es compatible con este método de compresión.",
    "O acesso em streaming não é suportado para este método de compressão.",
    "此压缩方式不支持流式访问。",
    "この圧縮方式ではストリーミングアクセスに対応していません。",
];
const T_UNSUPP_GENERIC: L8 = [
    "Unsupported compression method or archive format.",
    "Неподдерживаемый метод сжатия или формат архива.",
    "Nicht unterstützte Kompressionsmethode oder Archivformat.",
    "Méthode de compression ou format d'archive non pris en charge.",
    "Método de compresión o formato de archivo comprimido no compatible.",
    "Método de compressão ou formato de arquivo compactado não suportado.",
    "不支持的压缩方式或归档格式。",
    "未対応の圧縮方式またはアーカイブ形式です。",
];

fn localize_unsupported_method(reason: &str, lang: Lang) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("rar") {
        return rar_unsupported_notice(lang);
    }
    let table = if lower.contains("directory") {
        T_UNSUPP_DIR
    } else if lower.contains("zipcrypto") {
        T_UNSUPP_ZIPCRYPTO
    } else if lower.contains("atomic") && lower.contains("tfs2") {
        T_UNSUPP_ATOMIC_TFS2
    } else if lower.contains("unknown") && lower.contains("archive format") {
        T_UNSUPP_UNKNOWN_FMT
    } else if lower.contains("encrypted") || lower.contains("aes") {
        T_UNSUPP_ENC_ENTRY
    } else if lower.contains("stream") || lower.contains("seek") {
        T_UNSUPP_STREAM
    } else {
        T_UNSUPP_GENERIC
    };
    pick(lang, table)
}

// ---------------------------------------------------------------------------
// ArchiveError & nested CryptoError formatters
// ---------------------------------------------------------------------------

const T_ARC_PW_REQ: L8 = [
    "A password is required to open or read this archive.",
    "Для открытия или чтения этого архива требуется пароль.",
    "Zum Öffnen oder Lesen dieses Archivs ist ein Passwort erforderlich.",
    "Un mot de passe est requis pour ouvrir ou lire cette archive.",
    "Se requiere una contraseña para abrir o leer este archivo comprimido.",
    "É necessária uma senha para abrir ou ler este arquivo compactado.",
    "打开或读取此归档需要密码。",
    "このアーカイブを開くか読み込むにはパスワードが必要です。",
];
const T_ARC_WRONG_PW: L8 = [
    "Wrong password or corrupted archive data.",
    "Неверный пароль или повреждённые данные архива.",
    "Falsches Passwort oder beschädigte Archivdaten.",
    "Mot de passe incorrect ou données d'archive corrompues.",
    "Contraseña incorrecta o datos del archivo comprimido dañados.",
    "Senha incorreta ou dados do arquivo compactado corrompidos.",
    "密码错误或归档数据已损坏。",
    "パスワードが異なるか、アーカイブデータが破損しています。",
];
const T_ARC_SYMLINK: L8 = [
    "Symbolic link inside archive blocked by security policy.",
    "Символическая ссылка внутри архива заблокирована политикой безопасности.",
    "Symbolischer Link im Archiv durch Sicherheitsrichtlinie blockiert.",
    "Lien symbolique dans l'archive bloqué par la politique de sécurité.",
    "Enlace simbólico dentro del archivo comprimido bloqueado por la política de seguridad.",
    "Link simbólico dentro do arquivo compactado bloqueado pela política de segurança.",
    "归档中的符号链接已被安全策略拦截。",
    "アーカイブ内のシンボリックリンクはセキュリティポリシーによりブロックされました。",
];
const T_ARC_UNSAFE_PATH: L8 = [
    "Unsafe path inside archive blocked by zip-slip protection.",
    "Небезопасный путь внутри архива заблокирован защитой от zip-slip.",
    "Unsicherer Pfad im Archiv durch Zip-Slip-Schutz blockiert.",
    "Chemin non sûr dans l'archive bloqué par la protection zip-slip.",
    "Ruta insegura dentro del archivo comprimido bloqueada por protección zip-slip.",
    "Caminho inseguro no arquivo compactado bloqueado pela proteção zip-slip.",
    "归档中的不安全路径已被 zip-slip 防护拦截。",
    "アーカイブ内の危険なパスは zip-slip 保護によりブロックされました。",
];
const T_ARC_CORRUPT: L8 = [
    "Archive is corrupted or has an invalid structure.",
    "Архив повреждён или имеет некорректную структуру.",
    "Archiv ist beschädigt oder hat eine ungültige Struktur.",
    "L'archive est corrompue ou sa structure est invalide.",
    "El archivo comprimido está dañado o tiene una estructura no válida.",
    "O arquivo compactado está corrompido ou possui estrutura inválida.",
    "归档已损坏或结构无效。",
    "アーカイブが破損しているか構造が無効です。",
];
const T_ARC_NOT_FOUND: L8 = [
    "Selected file was not found in the archive.",
    "Выбранный файл не найден в архиве.",
    "Ausgewählte Datei wurde im Archiv nicht gefunden.",
    "Le fichier sélectionné est introuvable dans l'archive.",
    "No se encontró el archivo seleccionado en el archivo comprimido.",
    "O arquivo selecionado não foi encontrado no arquivo compactado.",
    "在归档中未找到所选文件。",
    "選択したファイルはアーカイブ内に見つかりません。",
];
const T_ARC_CANCEL: L8 = [
    "Archive operation cancelled by user.",
    "Операция с архивом отменена пользователем.",
    "Archivvorgang vom Benutzer abgebrochen.",
    "Opération sur l'archive annulée par l'utilisateur.",
    "Operación con el archivo comprimido cancelada por el usuario.",
    "Operação com o arquivo compactado cancelada pelo usuário.",
    "用户已取消归档操作。",
    "アーカイブ操作はユーザーによりキャンセルされました。",
];
const T_ARC_VARIANT: L8 = [
    "Unsupported multi-disk or non-standard ZIP archive.",
    "Неподдерживаемый многотомный или нестандартный ZIP-архив.",
    "Nicht unterstütztes mehrteiliges oder nicht standardmäßiges ZIP-Archiv.",
    "Archive ZIP multivolume ou non standard non prise en charge.",
    "Archivo ZIP multivolumen o no estándar no compatible.",
    "Arquivo ZIP multivolume ou fora do padrão não suportado.",
    "不支持的多卷或非标准 ZIP 归档。",
    "未対応の分割または非標準 ZIP アーカイブです。",
];
const T_ARC_ENC_UNSUPP: L8 = [
    "Encrypted ZIP entry is not supported in this mode.",
    "Зашифрованная запись внутри ZIP не поддерживается в данном режиме.",
    "Verschlüsselter ZIP-Eintrag wird in diesem Modus nicht unterstützt.",
    "Les entrées ZIP chiffrées ne sont pas prises en charge dans ce mode.",
    "Las entradas ZIP cifradas no son compatibles en este modo.",
    "Entradas ZIP criptografadas não são suportadas neste modo.",
    "当前模式不支持加密的 ZIP 条目。",
    "このモードでは暗号化 ZIP エントリに対応していません。",
];
const T_ARC_ZIPCRYPTO_REQ: L8 = [
    "ZIP entry uses weak legacy ZipCrypto encryption and requires explicit confirmation.",
    "Запись внутри ZIP использует устаревшее шифрование ZipCrypto и требует явного подтверждения.",
    "ZIP-Eintrag nutzt schwache ZipCrypto-Verschlüsselung und erfordert ausdrückliche Bestätigung.",
    "L'entrée ZIP utilise le chiffrement faible ZipCrypto et requiert une confirmation explicite.",
    "La entrada ZIP usa el cifrado débil ZipCrypto y requiere confirmación explícita.",
    "A entrada ZIP usa criptografia fraca ZipCrypto e requer confirmação explícita.",
    "ZIP 条目使用较弱的旧版 ZipCrypto 加密，需要明确确认。",
    "ZIP エントリは脆弱なレガシー ZipCrypto 暗号化を使用しており、明示的な確認が必要です。",
];
const T_ARC_BUILD_FAIL: L8 = [
    "Failed to build ZIP archive.",
    "Не удалось собрать ZIP-архив.",
    "ZIP-Archiv konnte nicht erstellt werden.",
    "Impossible de créer l'archive ZIP.",
    "No se pudo crear el archivo ZIP.",
    "Falha ao criar o arquivo ZIP.",
    "无法创建 ZIP 归档。",
    "ZIP アーカイブの作成に失敗しました。",
];

/// Formats an [`ArchiveError`] in any of the Top-8 locales without leaking secrets or raw OS English.
#[must_use]
pub fn format_archive_error(err: &ArchiveError, lang: Lang) -> Zeroizing<String> {
    let s = match err {
        ArchiveError::RarUnsupported => String::from(rar_unsupported_notice(lang)),
        ArchiveError::PasswordRequired | ArchiveError::Zip(ZipError::PasswordRequired { .. }) => {
            String::from(pick(lang, T_ARC_PW_REQ))
        }
        ArchiveError::WrongPassword
        | ArchiveError::Zip(ZipError::WrongPassword { .. })
        | ArchiveError::Crypto(CryptoError::AuthenticationFailed) => {
            String::from(pick(lang, T_ARC_WRONG_PW))
        }
        ArchiveError::Zip(ZipError::SymlinkEntryRejected { .. }) => {
            String::from(pick(lang, T_ARC_SYMLINK))
        }
        ArchiveError::UnsafePath { .. } | ArchiveError::Zip(ZipError::UnsafePath { .. }) => {
            String::from(pick(lang, T_ARC_UNSAFE_PATH))
        }
        ArchiveError::UnsupportedMethod { reason } => {
            String::from(localize_unsupported_method(reason, lang))
        }
        ArchiveError::CorruptedArchive { reason } => {
            if extract_os_error_code(&reason.to_ascii_lowercase()).is_some() {
                format_archive_io_err(localize_io_error_text(reason, lang), lang)
            } else {
                String::from(pick(lang, T_ARC_CORRUPT))
            }
        }
        ArchiveError::Zip(
            ZipError::CorruptedStructure
            | ZipError::MissingEocd
            | ZipError::CrcMismatch { .. }
            | ZipError::SizeMismatch { .. }
            | ZipError::DecompressFailed { .. },
        ) => String::from(pick(lang, T_ARC_CORRUPT)),
        ArchiveError::EntryNotFound { .. } | ArchiveError::Zip(ZipError::EntryNotFound { .. }) => {
            String::from(pick(lang, T_ARC_NOT_FOUND))
        }
        ArchiveError::Zip(ZipError::Cancelled) => String::from(pick(lang, T_ARC_CANCEL)),
        ArchiveError::Zip(ZipError::UnsupportedZipVariant) => {
            String::from(pick(lang, T_ARC_VARIANT))
        }
        ArchiveError::Zip(ZipError::EncryptedEntryUnsupported { .. }) => {
            String::from(pick(lang, T_ARC_ENC_UNSUPP))
        }
        ArchiveError::Zip(ZipError::WeakZipCryptoOptInRequired { .. }) => {
            String::from(pick(lang, T_ARC_ZIPCRYPTO_REQ))
        }
        ArchiveError::Zip(ZipError::BuildFailed(reason)) => {
            if extract_os_error_code(&reason.to_ascii_lowercase()).is_some() {
                format_zip_io_err(localize_io_error_text(reason, lang), lang)
            } else {
                String::from(pick(lang, T_ARC_BUILD_FAIL))
            }
        }
        ArchiveError::Crypto(crypto_err) => localize_nested_crypto_error(crypto_err, lang),
        _ => format_archive_parameterized_error(err, lang),
    };
    Zeroizing::new(s)
}

fn format_archive_parameterized_error(err: &ArchiveError, lang: Lang) -> String {
    match err {
        ArchiveError::NestingDepthExceeded { max_depth } => {
            format_nesting_depth_err(*max_depth, lang)
        }
        ArchiveError::RamBudgetExceeded { limit, .. } => {
            format_ram_budget_err(limit / (1024 * 1024), lang)
        }
        ArchiveError::SymlinkOrDeviceRejected { kind, .. } => {
            format_blocked_kind_err(localize_blocked_entry_kind(kind, lang), lang)
        }
        ArchiveError::TooManyEntries { limit, .. }
        | ArchiveError::Zip(ZipError::TooManyEntries { limit, .. }) => {
            format_too_many_entries_err(*limit, lang)
        }
        ArchiveError::EntryTooLarge { limit, .. }
        | ArchiveError::Zip(ZipError::EntryTooLarge { limit, .. }) => {
            format_entry_too_large_err(limit / (1024 * 1024), lang)
        }
        ArchiveError::TotalSizeExceeded { limit, .. }
        | ArchiveError::Zip(ZipError::TotalSizeExceeded { limit, .. }) => {
            format_total_size_err(limit / (1024 * 1024), lang)
        }
        ArchiveError::CompressionRatioExceeded { limit, .. }
        | ArchiveError::Zip(ZipError::CompressionRatioExceeded { limit, .. }) => {
            format_ratio_err(*limit, lang)
        }
        ArchiveError::ArchiveTooLargeForRewrite { limit, .. } => {
            format_rewrite_limit_err(limit / (1024 * 1024), lang)
        }
        ArchiveError::Zip(ZipError::UnsupportedCompressionMethod { method, .. }) => {
            format_zip_method_err(*method, lang)
        }
        ArchiveError::Zip(ZipError::Io(msg)) => {
            format_zip_io_err(localize_io_error_text(msg, lang), lang)
        }
        ArchiveError::Io(msg) => format_archive_io_err(localize_io_error_text(msg, lang), lang),
        _ => String::from(pick(lang, T_ARC_CORRUPT)),
    }
}

fn format_nesting_depth_err(max_depth: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Maximum nested archive depth exceeded (at most {max_depth} levels allowed)."),
        Lang::Ru => format!("Превышена максимальная глубина вложенности архивов (допускается не более {max_depth} уровней)."),
        Lang::De => format!("Maximale Verschachtelungstiefe überschritten (höchstens {max_depth} Ebenen zulässig)."),
        Lang::Fr => format!("Profondeur maximale d'imbrication dépassée ({max_depth} niveaux maximum)."),
        Lang::Es => format!("Se superó la profundidad máxima de anidamiento (máximo {max_depth} niveles)."),
        Lang::PtBr => format!("Profundidade máxima de aninhamento excedida (máximo de {max_depth} níveis)."),
        Lang::ZhCn => format!("超过最大归档嵌套深度（最多允许 {max_depth} 层）。"),
        Lang::Ja => format!("アーカイブの最大ネスト深度を超えました（最大 {max_depth} 階層）。"),
    }
}

fn format_ram_budget_err(mib: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Total protected RAM limit ({mib} MiB) exceeded for open archives."),
        Lang::Ru => {
            format!("Превышен общий лимит защищённой RAM ({mib} МиБ) для открытых архивов.")
        }
        Lang::De => {
            format!("Gesamtlimit für geschützten RAM ({mib} MiB) für offene Archive überschritten.")
        }
        Lang::Fr => format!(
            "Limite totale de RAM protégée ({mib} Mio) dépassée pour les archives ouvertes."
        ),
        Lang::Es => format!(
            "Se superó el límite total de RAM protegida ({mib} MiB) para archivos comprimidos abiertos."
        ),
        Lang::PtBr => {
            format!("Limite total de RAM protegida ({mib} MiB) excedido para arquivos compactados abertos.")
        }
        Lang::ZhCn => format!("已打开归档超出受保护 RAM 总上限（{mib} MiB）。"),
        Lang::Ja => format!("開いているアーカイブの保護 RAM 合計上限（{mib} MiB）を超えました。"),
    }
}

fn format_blocked_kind_err(k: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Archive entry blocked by security policy (forbidden type: {k})."),
        Lang::Ru => {
            format!("Запись архива заблокирована политикой безопасности (запрещённый тип: {k}).")
        }
        Lang::De => {
            format!("Archiveintrag durch Sicherheitsrichtlinie blockiert (verbotener Typ: {k}).")
        }
        Lang::Fr => {
            format!("Entrée d'archive bloquée par la politique de sécurité (type interdit : {k}).")
        }
        Lang::Es => format!(
            "Entrada del archivo comprimido bloqueada por la política de seguridad (tipo prohibido: {k})."
        ),
        Lang::PtBr => {
            format!("Entrada do arquivo compactado bloqueada pela política de segurança (tipo proibido: {k}).")
        }
        Lang::ZhCn => format!("归档条目已被安全策略拦截（禁止的类型：{k}）。"),
        Lang::Ja => format!(
            "セキュリティポリシーによりアーカイブエントリをブロックしました（禁止種別：{k}）。"
        ),
    }
}

fn format_too_many_entries_err(limit: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Too many entries in archive (safety limit: {limit})."),
        Lang::Ru => format!("Слишком много записей в архиве (лимит безопасности: {limit})."),
        Lang::De => format!("Zu viele Einträge im Archiv (Sicherheitslimit: {limit})."),
        Lang::Fr => format!("Trop d'entrées dans l'archive (limite de sécurité : {limit})."),
        Lang::Es => {
            format!("Demasiadas entradas en el archivo comprimido (límite de seguridad: {limit}).")
        }
        Lang::PtBr => {
            format!("Entradas demais no arquivo compactado (limite de segurança: {limit}).")
        }
        Lang::ZhCn => format!("归档条目过多（安全上限：{limit}）。"),
        Lang::Ja => format!("アーカイブ内のエントリが多すぎます（安全上限：{limit}）。"),
    }
}

fn format_entry_too_large_err(mib: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Archive entry exceeds safe RAM read limit ({mib} MiB)."),
        Lang::Ru => {
            format!("Файл внутри архива превышает лимит безопасного чтения в RAM ({mib} МиБ).")
        }
        Lang::De => format!("Datei im Archiv überschreitet das sichere RAM-Leselimit ({mib} MiB)."),
        Lang::Fr => format!(
            "Le fichier dans l'archive dépasse la limite de lecture sécurisée en RAM ({mib} Mio)."
        ),
        Lang::Es => {
            format!("El archivo interno supera el límite de lectura segura en RAM ({mib} MiB).")
        }
        Lang::PtBr => {
            format!("O arquivo interno excede o limite de leitura segura em RAM ({mib} MiB).")
        }
        Lang::ZhCn => format!("归档内文件超过安全 RAM 读取上限（{mib} MiB）。"),
        Lang::Ja => {
            format!("アーカイブ内ファイルが RAM 安全読み込み上限（{mib} MiB）を超えています。")
        }
    }
}

fn format_total_size_err(mib: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Total uncompressed archive size exceeds safety limit ({mib} MiB)."),
        Lang::Ru => format!(
            "Суммарный распакованный объём архива превышает лимит безопасности ({mib} МиБ)."
        ),
        Lang::De => format!(
            "Entpackte Gesamtgröße des Archivs überschreitet das Sicherheitslimit ({mib} MiB)."
        ),
        Lang::Fr => format!(
            "La taille totale décompressée de l'archive dépasse la limite de sécurité ({mib} Mio)."
        ),
        Lang::Es => {
            format!("El tamaño total descomprimido supera el límite de seguridad ({mib} MiB).")
        }
        Lang::PtBr => {
            format!("O tamanho total descompactado excede o limite de segurança ({mib} MiB).")
        }
        Lang::ZhCn => format!("归档解压总大小超过安全上限（{mib} MiB）。"),
        Lang::Ja => format!("アーカイブの展開合計サイズが安全上限（{mib} MiB）を超えています。"),
    }
}

fn format_ratio_err(limit: u64, lang: Lang) -> String {
    match lang {
        Lang::En => {
            format!("Anomalous compression ratio detected (zip-bomb protection, limit {limit}:1).")
        }
        Lang::Ru => {
            format!("Обнаружена аномальная степень сжатия (защита от zip-bomb, лимит {limit}:1).")
        }
        Lang::De => format!(
            "Ungewöhnliches Kompressionsverhältnis erkannt (Zip-Bomb-Schutz, Limit {limit}:1)."
        ),
        Lang::Fr => format!(
            "Taux de compression anormal détecté (protection anti-bombe ZIP, limite {limit}:1)."
        ),
        Lang::Es => format!(
            "Relación de compresión anómala detectada (protección zip-bomb, límite {limit}:1)."
        ),
        Lang::PtBr => {
            format!("Taxa de compressão anômala detectada (proteção zip-bomb, limite {limit}:1).")
        }
        Lang::ZhCn => format!("检测到异常压缩比（zip 炸弹防护，上限 {limit}:1）。"),
        Lang::Ja => format!("異常な圧縮率を検出しました（zip ボム保護、上限 {limit}:1）。"),
    }
}

fn format_rewrite_limit_err(mib: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Archive exceeds safe in-RAM atomic update limit ({mib} MiB)."),
        Lang::Ru => {
            format!("Архив превышает безопасный предел атомарного обновления в RAM ({mib} МиБ).")
        }
        Lang::De => {
            format!("Archiv überschreitet das sichere Limit für atomare RAM-Updates ({mib} MiB).")
        }
        Lang::Fr => format!(
            "L'archive dépasse la limite sécurisée de mise à jour atomique en RAM ({mib} Mio)."
        ),
        Lang::Es => format!(
            "El archivo comprimido supera el límite seguro de actualización atómica en RAM ({mib} MiB)."
        ),
        Lang::PtBr => {
            format!("O arquivo compactado excede o limite seguro de atualização atômica em RAM ({mib} MiB).")
        }
        Lang::ZhCn => format!("归档超出 RAM 内安全原子更新上限（{mib} MiB）。"),
        Lang::Ja => {
            format!("アーカイブが RAM 内アトミック更新の安全上限（{mib} MiB）を超えています。")
        }
    }
}

fn format_zip_method_err(method: u16, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Unsupported ZIP compression method ({method})."),
        Lang::Ru => format!("Неподдерживаемый метод сжатия ZIP ({method})."),
        Lang::De => format!("Nicht unterstützte ZIP-Kompressionsmethode ({method})."),
        Lang::Fr => format!("Méthode de compression ZIP non prise en charge ({method})."),
        Lang::Es => format!("Método de compresión ZIP no compatible ({method})."),
        Lang::PtBr => format!("Método de compressão ZIP não suportado ({method})."),
        Lang::ZhCn => format!("不支持的 ZIP 压缩方法（{method}）。"),
        Lang::Ja => format!("未対応の ZIP 圧縮方式です（{method}）。"),
    }
}

fn format_zip_io_err(io_msg: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("ZIP archive I/O error: {io_msg}"),
        Lang::Ru => format!("Ошибка ввода-вывода ZIP-архива: {io_msg}"),
        Lang::De => format!("ZIP-Archiv-E/A-Fehler: {io_msg}"),
        Lang::Fr => format!("Erreur d'E/S de l'archive ZIP : {io_msg}"),
        Lang::Es => format!("Error de E/S del archivo ZIP: {io_msg}"),
        Lang::PtBr => format!("Erro de E/S do arquivo ZIP: {io_msg}"),
        Lang::ZhCn => format!("ZIP 归档读写错误：{io_msg}"),
        Lang::Ja => format!("ZIP アーカイブ I/O エラー：{io_msg}"),
    }
}

fn format_archive_io_err(io_msg: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Archive I/O error: {io_msg}"),
        Lang::Ru => format!("Ошибка ввода-вывода архива: {io_msg}"),
        Lang::De => format!("Archiv-E/A-Fehler: {io_msg}"),
        Lang::Fr => format!("Erreur d'E/S de l'archive : {io_msg}"),
        Lang::Es => format!("Error de E/S del archivo comprimido: {io_msg}"),
        Lang::PtBr => format!("Erro de E/S do arquivo compactado: {io_msg}"),
        Lang::ZhCn => format!("归档读写错误：{io_msg}"),
        Lang::Ja => format!("アーカイブ I/O エラー：{io_msg}"),
    }
}

const T_NC_UTF8: L8 = [
    "Password contains an invalid UTF-8 byte sequence.",
    "Пароль содержит недопустимую последовательность символов UTF-8.",
    "Passwort enthält eine ungültige UTF-8-Zeichenfolge.",
    "Le mot de passe contient une séquence UTF-8 invalide.",
    "La contraseña contiene una secuencia UTF-8 no válida.",
    "A senha contém uma sequência UTF-8 inválida.",
    "密码包含无效的 UTF-8 字符序列。",
    "パスワードに無効な UTF-8 バイト列が含まれています。",
];
const T_NC_MAGIC: L8 = [
    "Nested encrypted container is corrupted (invalid format signature).",
    "Вложенный зашифрованный контейнер повреждён (неверная сигнатура формата).",
    "Verschachtelter verschlüsselter Container ist beschädigt (ungültige Signatur).",
    "Le conteneur chiffré imbriqué est corrompu (signature de format invalide).",
    "El contenedor cifrado anidado está dañado (firma de formato no válida).",
    "O contêiner criptografado aninhado está corrompido (assinatura inválida).",
    "嵌套加密容器已损坏（格式签名无效）。",
    "ネストされた暗号化コンテナが破損しています（形式署名が無効）。",
];
const T_NC_TRUNC: L8 = [
    "Nested encrypted container is corrupted or truncated.",
    "Вложенный зашифрованный контейнер повреждён или обрезан.",
    "Verschachtelter verschlüsselter Container ist beschädigt oder abgeschnitten.",
    "Le conteneur chiffré imbriqué est corrompu ou tronqué.",
    "El contenedor cifrado anidado está dañado o truncado.",
    "O contêiner criptografado aninhado está corrompido ou truncado.",
    "嵌套加密容器已损坏或被截断。",
    "ネストされた暗号化コンテナが破損または途切れています。",
];
const T_NC_AUTH: L8 = [
    "Wrong password or corrupted container data.",
    "Неверный пароль или повреждённые данные контейнера.",
    "Falsches Passwort oder beschädigte Containerdaten.",
    "Mot de passe incorrect ou données du conteneur corrompues.",
    "Contraseña incorrecta o datos del contenedor dañados.",
    "Senha incorreta ou dados do contêiner corrompidos.",
    "密码错误或容器数据已损坏。",
    "パスワードが異なるか、コンテナデータが破損しています。",
];
const T_NC_NO_KEY: L8 = [
    "No matching key or password for this nested container.",
    "Нет подходящего ключа или пароля для вложенного контейнера.",
    "Kein passender Schlüssel oder kein passendes Passwort für den verschachtelten Container.",
    "Aucune clé ni aucun mot de passe correspondant pour ce conteneur imbriqué.",
    "No hay ninguna clave o contraseña coincidente para este contenedor anidado.",
    "Nenhuma chave ou senha correspondente para este contêiner aninhado.",
    "没有适用于此嵌套容器的匹配密钥或密码。",
    "このネストされたコンテナに一致する鍵またはパスワードがありません。",
];
const T_NC_SAME_IO: L8 = [
    "Source and destination paths are identical.",
    "Исходный и целевой пути совпадают.",
    "Quell- und Zielpfad sind identisch.",
    "Les chemins source et destination sont identiques.",
    "Las rutas de origen y destino coinciden.",
    "Os caminhos de origem e destino são idênticos.",
    "源路径与目标路径相同。",
    "元パスと保存先パスが同一です。",
];
const T_NC_OUT_IN: L8 = [
    "Destination path is inside the source folder.",
    "Путь назначения находится внутри исходной папки.",
    "Der Zielpfad liegt innerhalb des Quellordners.",
    "Le chemin de destination se trouve dans le dossier source.",
    "La ruta de destino está dentro de la carpeta de origen.",
    "O caminho de destino está dentro da pasta de origem.",
    "目标路径位于源文件夹内部。",
    "保存先パスが元フォルダの内部にあります。",
];
const T_NC_SYMLINK: L8 = [
    "Symbolic link or NTFS junction rejected.",
    "Символическая ссылка или точка соединения NTFS отклонена.",
    "Symbolischer Link oder NTFS-Verbindungspunkt abgelehnt.",
    "Lien symbolique ou jonction NTFS rejeté.",
    "Enlace simbólico o punto de unión NTFS rechazado.",
    "Link simbólico ou junção NTFS rejeitado.",
    "符号链接或 NTFS 联接点已被拒绝。",
    "シンボリックリンクまたは NTFS ジャンクションは拒否されました。",
];
const T_NC_HARDLINK: L8 = [
    "Source file has external NTFS hard links and was left untouched.",
    "Исходный файл имеет сторонние жёсткие ссылки NTFS и не был изменён.",
    "Die Quelldatei besitzt externe NTFS-Hardlinks und blieb unverändert.",
    "Le fichier source possède des liens matériels NTFS externes et n'a pas été modifié.",
    "El archivo de origen tiene enlaces duros NTFS externos y no fue modificado.",
    "O arquivo de origem possui links físicos NTFS externos e não foi alterado.",
    "源文件存在外部 NTFS 硬链接，因此未被修改。",
    "元ファイルには外部の NTFS ハードリンクがあるため変更されませんでした。",
];
const T_NC_DST_EXISTS: L8 = [
    "Destination file already exists (enable overwrite to replace).",
    "Файл назначения уже существует (включите перезапись для замены).",
    "Zieldatei existiert bereits (Überschreiben zum Ersetzen aktivieren).",
    "Le fichier de destination existe déjà (activez l'écrasement pour remplacer).",
    "El archivo de destino ya existe (habilite la sobrescritura para reemplazar).",
    "O arquivo de destino já existe (ative a substituição para sobrescrever).",
    "目标文件已存在（请启用覆盖以替换）。",
    "保存先ファイルは既に存在します（置き換えるには上書きを許可してください）。",
];
const T_NC_DST_TYPE: L8 = [
    "Invalid destination path type.",
    "Указан некорректный путь назначения.",
    "Ungültiger Zielpfadtyp.",
    "Type de chemin de destination invalide.",
    "Tipo de ruta de destino no válido.",
    "Tipo de caminho de destino inválido.",
    "目标路径类型无效。",
    "保存先パスの種別が無効です。",
];
const T_NC_COLLISION: L8 = [
    "Name collision: multiple entries map to the same path.",
    "Конфликт имён: несколько записей указывают на один путь.",
    "Namenskonflikt: mehrere Einträge verweisen auf denselben Pfad.",
    "Conflit de noms : plusieurs entrées pointent vers le même chemin.",
    "Conflicto de nombres: varias entradas apuntan a la misma ruta.",
    "Conflito de nomes: várias entradas apontam para o mesmo caminho.",
    "名称冲突：多个条目指向同一路径。",
    "名前の衝突：複数のエントリが同じパスを指しています。",
];
const T_NC_NOT_REG: L8 = [
    "Selected item is not a regular file.",
    "Выбранный объект не является обычным файлом.",
    "Das ausgewählte Objekt ist keine reguläre Datei.",
    "L'élément sélectionné n'est pas un fichier ordinaire.",
    "El elemento seleccionado no es un archivo regular.",
    "O item selecionado não é um arquivo comum.",
    "所选对象不是常规文件。",
    "選択した項目は通常ファイルではありません。",
];
const T_NC_MODIFIED: L8 = [
    "Source file changed during processing.",
    "Исходный файл изменился во время обработки.",
    "Die Quelldatei wurde während der Verarbeitung geändert.",
    "Le fichier source a été modifié pendant le traitement.",
    "El archivo de origen cambió durante el procesamiento.",
    "O arquivo de origem foi alterado durante o processamento.",
    "源文件在处理过程中发生变化。",
    "処理中に元ファイルが変更されました。",
];
const T_NC_KDF_ERR: L8 = [
    "Internal encryption parameter error.",
    "Внутренняя ошибка параметров шифрования.",
    "Interner Fehler der Verschlüsselungsparameter.",
    "Erreur interne des paramètres de chiffrement.",
    "Error interno en los parámetros de cifrado.",
    "Erro interno nos parâmetros de criptografia.",
    "内部加密参数错误。",
    "暗号化パラメータの内部エラーです。",
];
const T_NC_RNG: L8 = [
    "Operating system random number generator failed.",
    "Ошибка системного генератора случайных чисел.",
    "Fehler des System-Zufallszahlengenerators.",
    "Échec du générateur aléatoire du système.",
    "Error del generador aleatorio del sistema operativo.",
    "Falha no gerador de números aleatórios do sistema.",
    "操作系统随机数生成器出错。",
    "OS の乱数生成器でエラーが発生しました。",
];
const T_NC_POOL: L8 = [
    "Failed to start worker threads.",
    "Не удалось запустить рабочие потоки обработки.",
    "Arbeiter-Threads konnten nicht gestartet werden.",
    "Impossible de démarrer les threads de traitement.",
    "No se pudieron iniciar los hilos de trabajo.",
    "Falha ao iniciar as threads de trabalho.",
    "无法启动工作线程。",
    "ワーカースレッドを開始できませんでした。",
];
const T_NC_CANCEL: L8 = [
    "Operation cancelled by user.",
    "Операция отменена пользователем.",
    "Vorgang vom Benutzer abgebrochen.",
    "Opération annulée par l'utilisateur.",
    "Operación cancelada por el usuario.",
    "Operação cancelada pelo usuário.",
    "操作已由用户取消。",
    "操作はユーザーによりキャンセルされました。",
];

fn localize_nested_crypto_error(err: &CryptoError, lang: Lang) -> String {
    match err {
        CryptoError::InvalidPasswordUtf8 => String::from(pick(lang, T_NC_UTF8)),
        CryptoError::InvalidMagic { .. } => String::from(pick(lang, T_NC_MAGIC)),
        CryptoError::InvalidOriginalSize { .. }
        | CryptoError::TruncatedFile { .. }
        | CryptoError::TrailingBytes { .. }
        | CryptoError::SizeOverflow => String::from(pick(lang, T_NC_TRUNC)),
        CryptoError::AuthenticationFailed => String::from(pick(lang, T_NC_AUTH)),
        CryptoError::NoMatchingKey => String::from(pick(lang, T_NC_NO_KEY)),
        CryptoError::SameInputAndOutput => String::from(pick(lang, T_NC_SAME_IO)),
        CryptoError::OutputInsideInput => String::from(pick(lang, T_NC_OUT_IN)),
        CryptoError::SymlinkRejected { .. } => String::from(pick(lang, T_NC_SYMLINK)),
        CryptoError::ExternalHardlinkRejected { .. } => String::from(pick(lang, T_NC_HARDLINK)),
        CryptoError::DestinationExists { .. } => String::from(pick(lang, T_NC_DST_EXISTS)),
        CryptoError::InvalidDestinationType { .. } => String::from(pick(lang, T_NC_DST_TYPE)),
        CryptoError::PathCollision { .. } => String::from(pick(lang, T_NC_COLLISION)),
        CryptoError::NotARegularFile => String::from(pick(lang, T_NC_NOT_REG)),
        CryptoError::InputFileModified { .. } => String::from(pick(lang, T_NC_MODIFIED)),
        CryptoError::InvalidKdfParameters(_) | CryptoError::InvalidBlockLength { .. } => {
            String::from(pick(lang, T_NC_KDF_ERR))
        }
        CryptoError::RngFailure(_) => String::from(pick(lang, T_NC_RNG)),
        CryptoError::ThreadPoolError(_) => String::from(pick(lang, T_NC_POOL)),
        CryptoError::BatchFailed { source, .. } => localize_nested_crypto_error(source, lang),
        CryptoError::Cancelled => String::from(pick(lang, T_NC_CANCEL)),
        _ => localize_nested_crypto_parameterized(err, lang),
    }
}

fn localize_nested_crypto_parameterized(err: &CryptoError, lang: Lang) -> String {
    match err {
        CryptoError::UnsupportedVersion { format, version } => match lang {
            Lang::En => format!("Nested container {format} is corrupted or has an unsupported version (v{version})."),
            Lang::Ru => format!("Вложенный контейнер {format} повреждён или имеет неподдерживаемую версию (v{version})."),
            Lang::De => format!("Verschachtelter Container {format} ist beschädigt oder hat eine nicht unterstützte Version (v{version})."),
            Lang::Fr => format!("Le conteneur imbriqué {format} est corrompu ou utilise une version non prise en charge (v{version})."),
            Lang::Es => format!("El contenedor anidado {format} está dañado o tiene una versión no compatible (v{version})."),
            Lang::PtBr => format!("O contêiner aninhado {format} está corrompido ou tem versão não suportada (v{version})."),
            Lang::ZhCn => format!("嵌套容器 {format} 已损坏或版本不受支持（v{version}）。"),
            Lang::Ja => format!("ネストされたコンテナ {format} が破損しているか未対応バージョン（v{version}）です。"),
        },
        CryptoError::LegacyFormatOptInRequired { format } => match lang {
            Lang::En => format!("Legacy {format} format lacks MAC integrity verification and requires explicit confirmation."),
            Lang::Ru => format!("Устаревший формат {format} без проверки целостности MAC требует явного подтверждения."),
            Lang::De => format!("Veraltetes Format {format} ohne MAC-Integritätsprüfung erfordert ausdrückliche Bestätigung."),
            Lang::Fr => format!("Le format hérité {format} sans contrôle d'intégrité MAC requiert une confirmation explicite."),
            Lang::Es => format!("El formato heredado {format} sin verificación de integridad MAC requiere confirmación explícita."),
            Lang::PtBr => format!("O formato legado {format} sem verificação de integridade MAC requer confirmação explícita."),
            Lang::ZhCn => format!("旧版 {format} 格式缺少 MAC 完整性校验，需要明确确认。"),
            Lang::Ja => format!("レガシー形式 {format} には MAC 整合性検証がなく、明示的な確認が必要です。"),
        },
        CryptoError::MemoryLimitExceeded { limit_bytes, .. } => {
            let mib = limit_bytes / (1024 * 1024);
            match lang {
                Lang::En => format!("Nested container exceeds safe RAM read limit ({mib} MiB)."),
                Lang::Ru => format!("Вложенный контейнер превышает лимит безопасного чтения в RAM ({mib} МиБ)."),
                Lang::De => format!("Verschachtelter Container überschreitet das sichere RAM-Leselimit ({mib} MiB)."),
                Lang::Fr => format!("Le conteneur imbriqué dépasse la limite de lecture sécurisée en RAM ({mib} Mio)."),
                Lang::Es => format!("El contenedor anidado supera el límite de lectura segura en RAM ({mib} MiB)."),
                Lang::PtBr => format!("O contêiner aninhado excede o limite de leitura segura em RAM ({mib} MiB)."),
                Lang::ZhCn => format!("嵌套容器超过安全 RAM 读取上限（{mib} MiB）。"),
                Lang::Ja => format!("ネストされたコンテナが RAM 安全読み込み上限（{mib} MiB）を超えています。"),
            }
        }
        CryptoError::InvalidFormat { format, reason } => format_nested_invalid_fmt(format, reason, lang),
        CryptoError::UnsupportedSuite { suite_id } => format_unsupported_suite(*suite_id, lang),
        CryptoError::WorkFactorExceeded {
            work_factor,
            max_allowed,
        } => format_work_factor_err(*work_factor, *max_allowed, lang),
        CryptoError::ZipArchiveError(msg) => {
            format_zip_archive_err(localize_zip_archive_error_text(msg, lang), lang)
        }
        CryptoError::Io(io_err) => {
            format_archive_io_err(localize_io_error_text(&io_err.to_string(), lang), lang)
        }
        _ => String::from(pick(lang, T_NC_TRUNC)),
    }
}

fn format_invalid_params_err(format: &str, loc: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Invalid {format} parameters: {loc}"),
        Lang::Ru => format!("Некорректные параметры {format}: {loc}"),
        Lang::De => format!("Ungültige {format}-Parameter: {loc}"),
        Lang::Fr => format!("Paramètres {format} invalides : {loc}"),
        Lang::Es => format!("Parámetros de {format} no válidos: {loc}"),
        Lang::PtBr => format!("Parâmetros de {format} inválidos: {loc}"),
        Lang::ZhCn => format!("{format} 参数无效：{loc}"),
        Lang::Ja => format!("{format} パラメータが無効です：{loc}"),
    }
}

fn format_nested_invalid_fmt(format: &str, reason: &str, lang: Lang) -> String {
    if is_scrypt_floor_reason(reason) {
        return format_invalid_params_err(format, pick(lang, T_FMT_SCRYPT_FLOOR), lang);
    }
    localize_crypto_format_reason(reason, lang).map_or_else(
        || match lang {
            Lang::En => format!("Nested container {format} is corrupted or has an invalid format."),
            Lang::Ru => {
                format!("Вложенный контейнер {format} повреждён или имеет некорректный формат.")
            }
            Lang::De => format!(
                "Verschachtelter Container {format} ist beschädigt oder hat ein ungültiges Format."
            ),
            Lang::Fr => {
                format!("Le conteneur imbriqué {format} est corrompu ou son format est invalide.")
            }
            Lang::Es => {
                format!("El contenedor anidado {format} está dañado o tiene un formato no válido.")
            }
            Lang::PtBr => {
                format!("O contêiner aninhado {format} está corrompido ou tem formato inválido.")
            }
            Lang::ZhCn => format!("嵌套容器 {format} 已损坏或格式无效。"),
            Lang::Ja => format!("ネストされたコンテナ {format} が破損しているか形式が無効です。"),
        },
        |loc| match lang {
            Lang::En => format!("Nested container {format} is corrupted: {loc}"),
            Lang::Ru => format!("Вложенный контейнер {format} повреждён: {loc}"),
            Lang::De => format!("Verschachtelter Container {format} ist beschädigt: {loc}"),
            Lang::Fr => format!("Le conteneur imbriqué {format} est corrompu : {loc}"),
            Lang::Es => format!("El contenedor anidado {format} está dañado: {loc}"),
            Lang::PtBr => format!("O contêiner aninhado {format} está corrompido: {loc}"),
            Lang::ZhCn => format!("嵌套容器 {format} 已损坏：{loc}"),
            Lang::Ja => format!("ネストされたコンテナ {format} が破損しています：{loc}"),
        },
    )
}

fn format_unsupported_suite(suite_id: u16, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Unsupported post-quantum suite (0x{suite_id:04x})."),
        Lang::Ru => format!("Неподдерживаемый постквантовый криптонабор (0x{suite_id:04x})."),
        Lang::De => format!("Nicht unterstützte Post-Quanten-Suite (0x{suite_id:04x})."),
        Lang::Fr => format!("Suite post-quantique non prise en charge (0x{suite_id:04x})."),
        Lang::Es => format!("Conjunto poscuántico no compatible (0x{suite_id:04x})."),
        Lang::PtBr => format!("Suíte pós-quântica não suportada (0x{suite_id:04x})."),
        Lang::ZhCn => format!("不支持的后量子密码套件（0x{suite_id:04x}）。"),
        Lang::Ja => format!("未対応の耐量子暗号スイートです（0x{suite_id:04x}）。"),
    }
}

fn format_work_factor_err(work_factor: u32, max_allowed: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!("scrypt work factor ({work_factor}) exceeds safety limit ({max_allowed})."),
        Lang::Ru => format!("Параметр стойкости scrypt ({work_factor}) превышает безопасный лимит ({max_allowed})."),
        Lang::De => format!("scrypt-Kostenfaktor ({work_factor}) überschreitet das Sicherheitslimit ({max_allowed})."),
        Lang::Fr => format!("Le facteur de travail scrypt ({work_factor}) dépasse la limite de sécurité ({max_allowed})."),
        Lang::Es => format!("El factor de trabajo scrypt ({work_factor}) supera el límite de seguridad ({max_allowed})."),
        Lang::PtBr => format!("O fator de trabalho scrypt ({work_factor}) excede o limite de segurança ({max_allowed})."),
        Lang::ZhCn => format!("scrypt 工作因子（{work_factor}）超过安全上限（{max_allowed}）。"),
        Lang::Ja => format!("scrypt ワークファクター（{work_factor}）が安全上限（{max_allowed}）を超えています。"),
    }
}

const T_TOP_MAGIC: L8 = [
    "Encrypted container is corrupted (invalid format signature).",
    "Зашифрованный контейнер повреждён (неверная сигнатура формата).",
    "Verschlüsselter Container ist beschädigt (ungültige Signatur).",
    "Le conteneur chiffré est corrompu (signature de format invalide).",
    "El contenedor cifrado está dañado (firma de formato no válida).",
    "O contêiner criptografado está corrompido (assinatura de formato inválida).",
    "加密容器已损坏（格式签名无效）。",
    "暗号化コンテナが破損しています（形式署名が無効）。",
];
const T_TOP_TRUNC: L8 = [
    "Encrypted container is corrupted or truncated.",
    "Зашифрованный контейнер повреждён или обрезан.",
    "Verschlüsselter Container ist beschädigt oder abgeschnitten.",
    "Le conteneur chiffré est corrompu ou tronqué.",
    "El contenedor cifrado está dañado o truncado.",
    "O contêiner criptografado está corrompido ou truncado.",
    "加密容器已损坏或被截断。",
    "暗号化コンテナが破損または途切れています。",
];
const T_TOP_NO_KEY: L8 = [
    "No matching key or password for this container.",
    "Нет подходящего ключа или пароля для этого контейнера.",
    "Kein passender Schlüssel oder kein passendes Passwort für diesen Container.",
    "Aucune clé ni aucun mot de passe correspondant pour ce conteneur.",
    "No hay ninguna clave o contraseña coincidente para este contenedor.",
    "Nenhuma chave ou senha correspondente para este contêiner.",
    "没有适用于此容器的匹配密钥或密码。",
    "このコンテナに一致する鍵またはパスワードがありません。",
];

fn format_top_level_io_err(io_msg: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("I/O error: {io_msg}"),
        Lang::Ru => format!("Ошибка ввода-вывода: {io_msg}"),
        Lang::De => format!("E/A-Fehler: {io_msg}"),
        Lang::Fr => format!("Erreur d'E/S : {io_msg}"),
        Lang::Es => format!("Error de E/S: {io_msg}"),
        Lang::PtBr => format!("Erro de E/S: {io_msg}"),
        Lang::ZhCn => format!("读写错误：{io_msg}"),
        Lang::Ja => format!("I/O エラー：{io_msg}"),
    }
}

fn format_top_level_invalid_fmt(format: &str, reason: &str, lang: Lang) -> String {
    if is_scrypt_floor_reason(reason) {
        return format_invalid_params_err(format, pick(lang, T_FMT_SCRYPT_FLOOR), lang);
    }
    localize_crypto_format_reason(reason, lang).map_or_else(
        || match lang {
            Lang::En => format!("Container {format} is corrupted or has an invalid format."),
            Lang::Ru => format!("Контейнер {format} повреждён или имеет некорректный формат."),
            Lang::De => {
                format!("Container {format} ist beschädigt oder hat ein ungültiges Format.")
            }
            Lang::Fr => {
                format!("Le conteneur {format} est corrompu ou son format est invalide.")
            }
            Lang::Es => format!("El contenedor {format} está dañado o tiene un formato no válido."),
            Lang::PtBr => format!("O contêiner {format} está corrompido ou tem formato inválido."),
            Lang::ZhCn => format!("容器 {format} 已损坏或格式无效。"),
            Lang::Ja => format!("コンテナ {format} が破損しているか形式が無効です。"),
        },
        |loc| match lang {
            Lang::En => format!("Container {format} is corrupted: {loc}"),
            Lang::Ru => format!("Контейнер {format} повреждён: {loc}"),
            Lang::De => format!("Container {format} ist beschädigt: {loc}"),
            Lang::Fr => format!("Le conteneur {format} est corrompu : {loc}"),
            Lang::Es => format!("El contenedor {format} está dañado: {loc}"),
            Lang::PtBr => format!("O contêiner {format} está corrompido: {loc}"),
            Lang::ZhCn => format!("容器 {format} 已损坏：{loc}"),
            Lang::Ja => format!("コンテナ {format} が破損しています：{loc}"),
        },
    )
}

/// Formats a top-level [`CryptoError`] in `lang` with non-nested container wording across all 8
/// locales (`KB-15A-01`).
#[must_use]
pub fn format_crypto_error(err: &CryptoError, lang: Lang) -> String {
    match err {
        CryptoError::InvalidPasswordUtf8 => String::from(pick(lang, T_NC_UTF8)),
        CryptoError::InvalidMagic { .. } => String::from(pick(lang, T_TOP_MAGIC)),
        CryptoError::InvalidOriginalSize { .. }
        | CryptoError::TruncatedFile { .. }
        | CryptoError::TrailingBytes { .. }
        | CryptoError::SizeOverflow => String::from(pick(lang, T_TOP_TRUNC)),
        CryptoError::AuthenticationFailed => String::from(pick(lang, T_NC_AUTH)),
        CryptoError::NoMatchingKey => String::from(pick(lang, T_TOP_NO_KEY)),
        CryptoError::SameInputAndOutput => String::from(pick(lang, T_NC_SAME_IO)),
        CryptoError::OutputInsideInput => String::from(pick(lang, T_NC_OUT_IN)),
        CryptoError::SymlinkRejected { .. } => String::from(pick(lang, T_NC_SYMLINK)),
        CryptoError::ExternalHardlinkRejected { .. } => String::from(pick(lang, T_NC_HARDLINK)),
        CryptoError::DestinationExists { .. } => String::from(pick(lang, T_NC_DST_EXISTS)),
        CryptoError::InvalidDestinationType { .. } => String::from(pick(lang, T_NC_DST_TYPE)),
        CryptoError::PathCollision { .. } => String::from(pick(lang, T_NC_COLLISION)),
        CryptoError::NotARegularFile => String::from(pick(lang, T_NC_NOT_REG)),
        CryptoError::InputFileModified { .. } => String::from(pick(lang, T_NC_MODIFIED)),
        CryptoError::InvalidKdfParameters(_) | CryptoError::InvalidBlockLength { .. } => {
            String::from(pick(lang, T_NC_KDF_ERR))
        }
        CryptoError::RngFailure(_) => String::from(pick(lang, T_NC_RNG)),
        CryptoError::ThreadPoolError(_) => String::from(pick(lang, T_NC_POOL)),
        CryptoError::BatchFailed { source, .. } => format_crypto_error(source, lang),
        CryptoError::Cancelled => String::from(pick(lang, T_NC_CANCEL)),
        CryptoError::UnsupportedVersion { format, version } => match lang {
            Lang::En => {
                format!("Container {format} is corrupted or has an unsupported version (v{version}).")
            }
            Lang::Ru => {
                format!("Контейнер {format} повреждён или имеет неподдерживаемую версию (v{version}).")
            }
            Lang::De => format!(
                "Container {format} ist beschädigt oder hat eine nicht unterstützte Version (v{version})."
            ),
            Lang::Fr => format!(
                "Le conteneur {format} est corrompu ou utilise une version non prise en charge (v{version})."
            ),
            Lang::Es => format!(
                "El contenedor {format} está dañado o tiene una versión no compatible (v{version})."
            ),
            Lang::PtBr => format!(
                "O contêiner {format} está corrompido ou tem versão não suportada (v{version})."
            ),
            Lang::ZhCn => format!("容器 {format} 已损坏或版本不受支持（v{version}）。"),
            Lang::Ja => format!("コンテナ {format} が破損しているか未対応バージョン（v{version}）です。"),
        },
        CryptoError::LegacyFormatOptInRequired { format } => match lang {
            Lang::En => format!(
                "Legacy {format} format lacks MAC integrity verification and requires explicit confirmation."
            ),
            Lang::Ru => format!(
                "Устаревший формат {format} без проверки целостности MAC требует явного подтверждения."
            ),
            Lang::De => format!(
                "Veraltetes Format {format} ohne MAC-Integritätsprüfung erfordert ausdrückliche Bestätigung."
            ),
            Lang::Fr => format!(
                "Le format hérité {format} sans contrôle d'intégrité MAC requiert une confirmation explicite."
            ),
            Lang::Es => format!(
                "El formato heredado {format} sin verificación de integridad MAC requiere confirmación explícita."
            ),
            Lang::PtBr => format!(
                "O formato legado {format} sem verificação de integridade MAC requer confirmação explícita."
            ),
            Lang::ZhCn => format!("旧版 {format} 格式缺少 MAC 完整性校验，需要明确确认。"),
            Lang::Ja => format!("レガシー形式 {format} には MAC 整合性検証がなく、明示的な確認が必要です。"),
        },
        CryptoError::MemoryLimitExceeded { limit_bytes, .. } => {
            let mib = limit_bytes / (1024 * 1024);
            match lang {
                Lang::En => format!("Container exceeds safe RAM read limit ({mib} MiB)."),
                Lang::Ru => format!("Контейнер превышает лимит безопасного чтения в RAM ({mib} МиБ)."),
                Lang::De => format!("Container überschreitet das sichere RAM-Leselimit ({mib} MiB)."),
                Lang::Fr => format!("Le conteneur dépasse la limite de lecture sécurisée en RAM ({mib} Mio)."),
                Lang::Es => format!("El contenedor supera el límite de lectura segura en RAM ({mib} MiB)."),
                Lang::PtBr => format!("O contêiner excede o limite de leitura segura em RAM ({mib} MiB)."),
                Lang::ZhCn => format!("容器超过安全 RAM 读取上限（{mib} MiB）。"),
                Lang::Ja => format!("コンテナが RAM 安全読み込み上限（{mib} MiB）を超えています。"),
            }
        }
        CryptoError::InvalidFormat { format, reason } => {
            format_top_level_invalid_fmt(format, reason, lang)
        }
        CryptoError::UnsupportedSuite { suite_id } => format_unsupported_suite(*suite_id, lang),
        CryptoError::WorkFactorExceeded {
            work_factor,
            max_allowed,
        } => format_work_factor_err(*work_factor, *max_allowed, lang),
        CryptoError::ZipArchiveError(msg) => {
            format_zip_archive_err(localize_zip_archive_error_text(msg, lang), lang)
        }
        CryptoError::Io(io_err) => {
            format_top_level_io_err(localize_io_error_text(&io_err.to_string(), lang), lang)
        }
    }
}

fn format_zip_archive_err(loc: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("ZIP archive verification or extraction error: {loc}"),
        Lang::Ru => format!("Ошибка проверки или распаковки ZIP-архива: {loc}"),
        Lang::De => format!("ZIP-Archivprüf- oder Entpackfehler: {loc}"),
        Lang::Fr => format!("Erreur de vérification ou d'extraction ZIP : {loc}"),
        Lang::Es => format!("Error de verificación o extracción ZIP: {loc}"),
        Lang::PtBr => format!("Erro de verificação ou extração ZIP: {loc}"),
        Lang::ZhCn => format!("ZIP 归档校验或解压错误：{loc}"),
        Lang::Ja => format!("ZIP アーカイブの検証または展開エラー：{loc}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contains_cyrillic(s: &str) -> bool {
        s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    }

    #[test]
    fn lang_parse_and_win32_langid_mapping_cover_all_top8_and_fallback_to_en() {
        assert_eq!(Lang::default(), Lang::En);
        assert_eq!(ALL_LANGS.len(), 8);
        for lang in ALL_LANGS {
            assert_eq!(Lang::parse(lang.bcp47()), Some(lang));
            assert!(!lang.short_code().is_empty());
            assert!(!lang.endonym().is_empty());
        }
        assert_eq!(Lang::parse("EN_us"), Some(Lang::En));
        assert_eq!(Lang::parse("ru_RU"), Some(Lang::Ru));
        assert_eq!(Lang::parse("DE-at"), Some(Lang::De));
        assert_eq!(Lang::parse("fr_CA"), Some(Lang::Fr));
        assert_eq!(Lang::parse("es-MX"), Some(Lang::Es));
        assert_eq!(Lang::parse("pt"), Some(Lang::PtBr));
        assert_eq!(Lang::parse("pt_BR"), Some(Lang::PtBr));
        assert_eq!(Lang::parse("zh"), Some(Lang::ZhCn));
        assert_eq!(Lang::parse("zh-Hans"), Some(Lang::ZhCn));
        assert_eq!(Lang::parse("ja_JP"), Some(Lang::Ja));
        assert_eq!(Lang::parse(""), None);
        assert_eq!(Lang::parse("xx-ZZ"), None);
        assert_eq!(Lang::parse("klingon"), None);

        assert_eq!(lang_from_win32_langid(0x0409), Lang::En);
        assert_eq!(lang_from_win32_langid(0x0419), Lang::Ru);
        assert_eq!(lang_from_win32_langid(0x0407), Lang::De);
        assert_eq!(lang_from_win32_langid(0x040C), Lang::Fr);
        assert_eq!(lang_from_win32_langid(0x0C0A), Lang::Es);
        assert_eq!(lang_from_win32_langid(0x0416), Lang::PtBr);
        assert_eq!(lang_from_win32_langid(0x0804), Lang::ZhCn);
        assert_eq!(lang_from_win32_langid(0x0411), Lang::Ja);
        // Non-Top-8 OS languages (Polish, Korean, Arabic) fall back to En!
        assert_eq!(lang_from_win32_langid(0x0415), Lang::En);
        assert_eq!(lang_from_win32_langid(0x0412), Lang::En);
        assert_eq!(lang_from_win32_langid(0x0401), Lang::En);
    }

    #[test]
    fn core_notices_and_labels_are_non_empty_and_zero_cyrillic_in_non_ru_locales() {
        for lang in ALL_LANGS {
            let samples = [
                ssd_wear_leveling_notice(lang),
                shred_storage_notice_short(lang),
                legacy_tfs1_no_mac_shred_notice(lang),
                plain_archive_banner(lang),
                legacy_tfs1_archive_banner(lang),
                rar_unsupported_notice(lang),
                weak_zipcrypto_banner(lang),
                office_docx_empty_placeholder(lang),
                office_embedded_images_heading(lang),
                office_slide_images_heading(lang),
                office_image_word(lang),
                office_speaker_notes_heading(lang),
                office_default_sheet_name(lang),
            ];
            for sample in samples {
                assert!(!sample.trim().is_empty(), "empty sample for {lang:?}");
                if lang != Lang::Ru {
                    assert!(
                        !contains_cyrillic(sample),
                        "Cyrillic leak in {lang:?}: {sample:?}"
                    );
                }
            }
            for filter in [
                FileTypeFilter::All,
                FileTypeFilter::Text,
                FileTypeFilter::Photos,
                FileTypeFilter::Documents,
                FileTypeFilter::Media,
                FileTypeFilter::Archives,
            ] {
                let lbl = file_type_filter_label(filter, lang);
                assert!(!lbl.is_empty());
                if lang != Lang::Ru {
                    assert!(
                        !contains_cyrillic(lbl),
                        "Cyrillic leak in {lang:?}: {lbl:?}"
                    );
                }
            }
            for kind in [
                ContentKind::Text,
                ContentKind::Image,
                ContentKind::Pdf,
                ContentKind::OfficeDocx,
                ContentKind::OfficeXlsx,
                ContentKind::OfficePptx,
                ContentKind::ZipArchive,
                ContentKind::SevenZArchive,
                ContentKind::TarArchive,
                ContentKind::RarArchive,
                ContentKind::Video,
                ContentKind::Audio,
                ContentKind::BinaryUnknown,
            ] {
                let lbl = content_kind_label(kind, lang);
                assert!(!lbl.is_empty());
                if lang != Lang::Ru {
                    assert!(
                        !contains_cyrillic(lbl),
                        "Cyrillic leak in {lang:?}: {lbl:?}"
                    );
                }
            }
            let err_samples = [
                ArchiveError::RarUnsupported,
                ArchiveError::PasswordRequired,
                ArchiveError::WrongPassword,
                ArchiveError::NestingDepthExceeded { max_depth: 3 },
                ArchiveError::RamBudgetExceeded {
                    requested: 1,
                    remaining: 0,
                    limit: 512 * 1024 * 1024,
                },
                ArchiveError::Crypto(CryptoError::AuthenticationFailed),
                ArchiveError::Crypto(CryptoError::InvalidMagic { found: *b"XXXX" }),
                ArchiveError::Io(String::from("Access is denied. (os error 5)")),
            ];
            for err in &err_samples {
                let msg = format_archive_error(err, lang);
                assert!(!msg.trim().is_empty());
                if lang != Lang::Ru {
                    assert!(
                        !contains_cyrillic(msg.as_str()),
                        "Cyrillic leak in {lang:?}: {:?}",
                        msg.as_str()
                    );
                }
            }
            let top_crypto_samples = [
                CryptoError::InvalidMagic { found: *b"XXXX" },
                CryptoError::TruncatedFile {
                    expected_bytes: 100,
                    actual_bytes: 10,
                },
                CryptoError::NoMatchingKey,
                CryptoError::UnsupportedVersion {
                    format: "TFS2",
                    version: 9,
                },
                CryptoError::MemoryLimitExceeded {
                    size_bytes: 1024 * 1024 * 600,
                    limit_bytes: 1024 * 1024 * 512,
                },
                CryptoError::InvalidFormat {
                    format: "TFS2",
                    reason: String::from("bad header"),
                },
                CryptoError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "not found",
                )),
            ];
            let forbidden_nested_words = [
                "Nested",
                "nested",
                "Вложенный",
                "вложенного",
                "Verschachtelter",
                "verschachtelten",
                "imbriqué",
                "anidado",
                "aninhado",
                "嵌套",
                "ネスト",
            ];
            for err in &top_crypto_samples {
                let msg = format_crypto_error(err, lang);
                assert!(!msg.trim().is_empty());
                if lang != Lang::Ru {
                    assert!(
                        !contains_cyrillic(&msg),
                        "Cyrillic leak in format_crypto_error({lang:?}): {msg:?}"
                    );
                }
                for bad in forbidden_nested_words {
                    assert!(
                        !msg.contains(bad),
                        "Top-level format_crypto_error({lang:?}) leaked nested word {bad:?}: {msg:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn win32_os_error_codes_and_non_io_archive_errors_disambiguate_cleanly_across_top8() {
        let cases: &[(u32, L8)] = &[
            (2, T_IO_NOT_FOUND),
            (3, T_IO_NOT_FOUND),
            (5, T_IO_DENIED),
            (32, T_IO_IN_USE),
            (33, T_IO_IN_USE),
            (39, T_IO_NO_SPACE),
            (53, T_IO_NOT_FOUND),
            (80, T_IO_EXISTS),
            (112, T_IO_NO_SPACE),
            (123, T_IO_INVALID),
            (161, T_IO_INVALID),
            (183, T_IO_EXISTS),
            (206, T_IO_PATH_LONG),
        ];
        for &(code, expected_table) in cases {
            let simulated_ru_os = format!("Системная ошибка Windows (os error {code})");
            for lang in ALL_LANGS {
                let localized = localize_io_error_text(&simulated_ru_os, lang);
                assert_eq!(
                    localized,
                    pick(lang, expected_table),
                    "os error {code} misclassified for {lang:?}: got {localized:?}"
                );
                if lang != Lang::Ru {
                    assert!(
                        !contains_cyrillic(localized),
                        "Cyrillic leak for os error {code} in {lang:?}: {localized:?}"
                    );
                }
            }
        }

        let lock_msg = "Процесс не может получить доступ к файлу, так как часть этого файла заблокирована другим процессом. (os error 33)";
        let share_msg = "Процесс не может получить доступ к файлу, так как этот файл занят другим процессом. (os error 32)";
        for lang in ALL_LANGS {
            let corr = format_archive_error(
                &ArchiveError::CorruptedArchive {
                    reason: String::from(lock_msg),
                },
                lang,
            );
            assert!(
                corr.contains(pick(lang, T_IO_IN_USE)),
                "CorruptedArchive(os error 33) must map to T_IO_IN_USE in {lang:?}: {corr:?}"
            );
            let build = format_archive_error(
                &ArchiveError::Zip(ZipError::BuildFailed(String::from(share_msg))),
                lang,
            );
            assert!(
                build.contains(pick(lang, T_IO_IN_USE)),
                "BuildFailed(os error 32) must map to T_IO_IN_USE in {lang:?}: {build:?}"
            );
            let zip_ce =
                format_crypto_error(&CryptoError::ZipArchiveError(String::from(lock_msg)), lang);
            assert!(
                zip_ce.contains(pick(lang, T_IO_IN_USE)),
                "ZipArchiveError(os error 33) must map to T_IO_IN_USE in {lang:?}: {zip_ce:?}"
            );
            let floor_err = format_crypto_error(
                &CryptoError::InvalidFormat {
                    format: "age",
                    reason: String::from("scrypt work factor 10 is below minimum allowed floor 16"),
                },
                lang,
            );
            assert!(
                floor_err.contains(pick(lang, T_FMT_SCRYPT_FLOOR)),
                "scrypt floor error must use T_FMT_SCRYPT_FLOOR in {lang:?}: {floor_err:?}"
            );
            assert!(
                !floor_err.to_ascii_lowercase().contains("corrupted")
                    && !floor_err.contains("повреждён"),
                "scrypt floor error must not claim corruption in {lang:?}: {floor_err:?}"
            );
            if lang != Lang::Ru {
                assert!(!contains_cyrillic(corr.as_str()));
                assert!(!contains_cyrillic(build.as_str()));
                assert!(!contains_cyrillic(&zip_ce));
                assert!(!contains_cyrillic(&floor_err));
            }
        }
        assert_eq!(plural_bytes_for_lang(0, Lang::Fr), "octet");
        assert_eq!(plural_bytes_for_lang(1, Lang::Fr), "octet");
        assert_eq!(plural_bytes_for_lang(2, Lang::Fr), "octets");
    }
}
