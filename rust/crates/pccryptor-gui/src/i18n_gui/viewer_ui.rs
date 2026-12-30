//! Built-in compile-time offline Top-8 localization for `SecureViewerWindow`, `fluent_viewer`,
//! `viewer_modes`, `image_viewer`, `media_mf`, and `pdf_winrt` (`BLK-15A`, `DEC-025`, `v2.3.0`).
//!
//! Zero external crates, zero external runtime files, zero disk/registry writes.
//! `PCC-GAP-10`: strictly neutral terminology across all 8 locales.

use pccryptor_core::{pick, Lang, OfficeError, ZipError};

use crate::i18n_gui::L8;
use crate::media_mf::{MediaPlayerSnapshot, MediaSourceKind, PlaybackSpeed};

// ---------------------------------------------------------------------------
// Section 1: `fluent_viewer.rs` chrome, search bar, privacy curtain & popover
// ---------------------------------------------------------------------------

const T_BTN_BACK_ARCHIVE: L8 = [
    "Archive",
    "К архиву",
    "Archiv",
    "Archive",
    "Volver",
    "Voltar",
    "返回压缩包",
    "アーカイブ",
];
const T_BTN_EDIT_ACTIVE: L8 = [
    "Editing",
    "Правка",
    "Bearb.",
    "Édition",
    "Editando",
    "Editando",
    "编辑中",
    "編集中",
];
const T_BTN_EDIT_IDLE: L8 = [
    "Edit",
    "Редактировать",
    "Bearbeiten",
    "Modifier",
    "Editar",
    "Editar",
    "编辑",
    "編集",
];
const T_BTN_SAVE: L8 = [
    "Save",
    "Сохранить",
    "Speichern",
    "Enregistrer",
    "Guardar",
    "Salvar",
    "保存",
    "保存",
];
const T_BTN_COPY: L8 = [
    "Copy",
    "Копировать",
    "Kopieren",
    "Copier",
    "Copiar",
    "Copiar",
    "复制",
    "コピー",
];
const T_BTN_PRIVACY: L8 = [
    "Privacy",
    "Защита",
    "Schutz",
    "Sécurité",
    "Privac.",
    "Privac.",
    "隐私",
    "保護",
];
const T_SEARCH_PLACEHOLDER: L8 = [
    "Search in document (RAM): type text • Enter — next • Esc — close",
    "Поиск в документе (RAM): введите текст • Enter — далее • Esc — закрыть",
    "Im Dokument suchen (RAM): Text eingeben • Enter — weiter • Esc — schließen",
    "Rechercher dans le document (RAM) : saisir • Entrée — suivant • Échap — fermer",
    "Buscar en documento (RAM): escriba texto • Enter — sig. • Esc — cerrar",
    "Buscar no documento (RAM): digite texto • Enter — próx. • Esc — fechar",
    "在文档中搜索（RAM）：输入文本 • Enter — 下一个 • Esc — 关闭",
    "ドキュメント内検索（RAM）：入力 • Enter — 次へ • Esc — 閉じる",
];
const T_CURTAIN_TITLE: L8 = [
    "Privacy curtain active",
    "Шторка конфиденциальности активна",
    "Sichtschutz aktiv",
    "Rideau de confidentialité actif",
    "Cortina de privacidad activa",
    "Cortina de privacidade ativa",
    "隐私遮罩已启用",
    "プライバシーカーテン有効",
];
const T_CURTAIN_SUBTITLE: L8 = [
    "Content hidden on focus loss • Esc — close and wipe RAM",
    "Содержимое скрыто при потере фокуса • Esc — закрыть и очистить RAM",
    "Inhalt bei Fokusverlust verborgen • Esc — schließen & RAM löschen",
    "Contenu masqué hors focus • Échap — fermer et effacer la RAM",
    "Contenido oculto al perder foco • Esc — cerrar y borrar RAM",
    "Conteúdo oculto ao perder foco • Esc — fechar e limpar RAM",
    "失去焦点时已隐藏内容 • Esc — 关闭并擦除内存",
    "フォーカス喪失により非表示 • Esc — 閉じて RAM 消去",
];
const T_CURTAIN_CTA: L8 = [
    "Return to viewer (Space / Enter)",
    "Вернуться к просмотру (Пробел / Enter)",
    "Zur Ansicht zurückkehren (Leertaste / Enter)",
    "Revenir à la vue (Espace / Entrée)",
    "Volver a la vista (Espacio / Enter)",
    "Voltar à visualização (Espaço / Enter)",
    "返回查看（空格 / Enter）",
    "表示に戻る（Space / Enter）",
];
const T_POP_WDA_ACTIVE: L8 = [
    "WDA active",
    "WDA активна",
    "WDA aktiv",
    "WDA actif",
    "WDA activo",
    "WDA ativo",
    "WDA 已启用",
    "WDA 有効",
];
const T_POP_WDA_UNAVAIL: L8 = [
    "WDA unavailable",
    "WDA недоступна",
    "WDA inaktiv",
    "WDA indisponible",
    "WDA no disponible",
    "WDA indisponível",
    "WDA 不可用",
    "WDA 利用不可",
];
const T_POP_HEADER: L8 = [
    "Viewer privacy",
    "Приватность просмотра",
    "Ansichtsschutz",
    "Confidentialité",
    "Privacidad de vista",
    "Privacidade",
    "查看隐私设置",
    "ビューアー保護",
];
const T_POP_CURTAIN: L8 = [
    "Curtain on focus loss",
    "Шторка при потере фокуса",
    "Sichtschutz bei Fokusverlust",
    "Rideau à la perte de focus",
    "Cortina al perder el foco",
    "Cortina ao perder o foco",
    "失去焦点时自动遮罩",
    "フォーカス喪失時に隠す",
];
const T_POP_TOPMOST: L8 = [
    "Always on top",
    "Поверх всех окон",
    "Immer im Vordergrund",
    "Toujours au premier plan",
    "Siempre visible",
    "Sempre no topo",
    "窗口置顶",
    "常に最前面に表示",
];
const T_POP_WRAP: L8 = [
    "Word wrap",
    "Перенос длинных строк",
    "Zeilenumbruch",
    "Retour à la ligne",
    "Ajuste de línea",
    "Quebra automática de linha",
    "自动换行",
    "右端で折り返す",
];
const T_POP_AUTOCLOSE: L8 = [
    "Auto-close",
    "Автозакрытие",
    "Auto-Schließen",
    "Fermeture auto",
    "Cierre automático",
    "Fechamento auto",
    "自动关闭",
    "自動クローズ",
];
const T_POP_PASSGEN: L8 = [
    "Password generator",
    "Генератор паролей",
    "Passwortgenerator",
    "Générateur de mots de passe",
    "Generador de contraseñas",
    "Gerador de senhas",
    "密码生成器",
    "パスワード生成",
];
const T_POP_CLEAR_CLIP: L8 = [
    "Clear clipboard now",
    "Очистить буфер обмена сейчас",
    "Zwischenablage jetzt leeren",
    "Vider le presse-papiers",
    "Limpiar portapapeles ahora",
    "Limpar área de transferência",
    "立即清空剪贴板",
    "クリップボードを今すぐ消去",
];

#[must_use]
pub const fn btn_back_archive(lang: Lang) -> &'static str {
    pick(lang, T_BTN_BACK_ARCHIVE)
}
#[must_use]
pub const fn btn_edit_active(lang: Lang) -> &'static str {
    pick(lang, T_BTN_EDIT_ACTIVE)
}
#[must_use]
pub const fn btn_edit_idle(lang: Lang) -> &'static str {
    pick(lang, T_BTN_EDIT_IDLE)
}
#[must_use]
pub const fn btn_save(lang: Lang) -> &'static str {
    pick(lang, T_BTN_SAVE)
}
#[must_use]
pub const fn btn_copy(lang: Lang) -> &'static str {
    pick(lang, T_BTN_COPY)
}
#[must_use]
pub const fn btn_privacy(lang: Lang) -> &'static str {
    pick(lang, T_BTN_PRIVACY)
}
#[must_use]
pub const fn search_placeholder(lang: Lang) -> &'static str {
    pick(lang, T_SEARCH_PLACEHOLDER)
}
#[must_use]
pub const fn curtain_title(lang: Lang) -> &'static str {
    pick(lang, T_CURTAIN_TITLE)
}
#[must_use]
pub const fn curtain_subtitle(lang: Lang) -> &'static str {
    pick(lang, T_CURTAIN_SUBTITLE)
}
#[must_use]
pub const fn curtain_cta(lang: Lang) -> &'static str {
    pick(lang, T_CURTAIN_CTA)
}
#[must_use]
pub const fn popover_wda_active(lang: Lang) -> &'static str {
    pick(lang, T_POP_WDA_ACTIVE)
}
#[must_use]
pub const fn popover_wda_unavailable(lang: Lang) -> &'static str {
    pick(lang, T_POP_WDA_UNAVAIL)
}
#[must_use]
pub const fn popover_header(lang: Lang) -> &'static str {
    pick(lang, T_POP_HEADER)
}
#[must_use]
pub const fn popover_row_curtain(lang: Lang) -> &'static str {
    pick(lang, T_POP_CURTAIN)
}
#[must_use]
pub const fn popover_row_topmost(lang: Lang) -> &'static str {
    pick(lang, T_POP_TOPMOST)
}
#[must_use]
pub const fn popover_row_wrap(lang: Lang) -> &'static str {
    pick(lang, T_POP_WRAP)
}
#[must_use]
pub const fn popover_row_autoclose(lang: Lang) -> &'static str {
    pick(lang, T_POP_AUTOCLOSE)
}
#[must_use]
pub const fn popover_row_passgen(lang: Lang) -> &'static str {
    pick(lang, T_POP_PASSGEN)
}
#[must_use]
pub const fn popover_row_clear_clip(lang: Lang) -> &'static str {
    pick(lang, T_POP_CLEAR_CLIP)
}

#[must_use]
pub const fn popover_timeout_chips(lang: Lang) -> [&'static str; 4] {
    match lang {
        Lang::En | Lang::Es | Lang::PtBr => ["60 s", "120 s", "300 s", "Off"],
        Lang::Ru => ["60 с", "120 с", "300 с", "Выкл"],
        Lang::De => ["60 s", "120 s", "300 s", "Aus"],
        Lang::Fr => ["60 s", "120 s", "300 s", "Non"],
        Lang::ZhCn => ["60 秒", "120 秒", "300 秒", "关"],
        Lang::Ja => ["60秒", "120秒", "300秒", "オフ"],
    }
}

#[must_use]
pub fn format_clip_countdown(secs: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Clip: {secs}s ✕"),
        Lang::Ru => format!("Буфер: {secs}с ✕"),
        Lang::De => format!("Abl.: {secs}s ✕"),
        Lang::Fr => format!("PP : {secs} s ✕"),
        Lang::Es => format!("Port.: {secs}s ✕"),
        Lang::PtBr => format!("Área: {secs}s ✕"),
        Lang::ZhCn => format!("剪贴：{secs}s ✕"),
        Lang::Ja => format!("複製: {secs}s ✕"),
    }
}

#[must_use]
pub fn format_status_right(auto_close_rem_secs: Option<u64>, lang: Lang) -> String {
    let auto_str = auto_close_rem_secs.map_or_else(
        || match lang {
            Lang::En => String::from("Auto-close: Off"),
            Lang::Ru => String::from("Автозакрытие: Выкл"),
            Lang::De => String::from("Auto-Schließen: Aus"),
            Lang::Fr => String::from("Fermeture auto : Non"),
            Lang::Es => String::from("Cierre auto: Off"),
            Lang::PtBr => String::from("Fechamento auto: Off"),
            Lang::ZhCn => String::from("自动关闭：关"),
            Lang::Ja => String::from("自動クローズ: オフ"),
        },
        |s| {
            let (m, sec) = (s / 60, s % 60);
            match lang {
                Lang::En => format!("Auto-close {m:02}:{sec:02}"),
                Lang::Ru => format!("Автозакрытие {m:02}:{sec:02}"),
                Lang::De => format!("Auto-Schließen {m:02}:{sec:02}"),
                Lang::Fr => format!("Fermeture {m:02}:{sec:02}"),
                Lang::Es => format!("Cierre {m:02}:{sec:02}"),
                Lang::PtBr => format!("Fechamento {m:02}:{sec:02}"),
                Lang::ZhCn => format!("自动关闭 {m:02}:{sec:02}"),
                Lang::Ja => format!("自動クローズ {m:02}:{sec:02}"),
            }
        },
    );
    let zero_disk = match lang {
        Lang::En => "0 bytes on disk",
        Lang::Ru => "0 байт на диске",
        Lang::De => "0 Bytes auf Datenträger",
        Lang::Fr => "0 octet sur disque",
        Lang::Es => "0 bytes en disco",
        Lang::PtBr => "0 bytes em disco",
        Lang::ZhCn => "磁盘 0 字节",
        Lang::Ja => "ディスク 0 バイト",
    };
    format!("VirtualLock • {zero_disk} • {auto_str}")
}

// ---------------------------------------------------------------------------
// Section 2: `image_viewer.rs` zoom labels, format names & decode errors
// ---------------------------------------------------------------------------

const T_ZOOM_FIT: L8 = [
    "Fit",
    "По окну",
    "Einpassen",
    "Ajuster",
    "Ajustar",
    "Ajustar",
    "适应窗口",
    "画面に合わせる",
];
const T_IMG_GIF_ANIM: L8 = [
    "GIF (animated)",
    "GIF (анимация)",
    "GIF (animiert)",
    "GIF (animé)",
    "GIF (animado)",
    "GIF (animado)",
    "GIF（动画）",
    "GIF（アニメーション）",
];
const T_IMG_GENERIC: L8 = [
    "Image",
    "Изображение",
    "Bild",
    "Image",
    "Imagen",
    "Imagem",
    "图像",
    "画像",
];
const T_IMG_ERR_NO_FRAMES: L8 = [
    "Image contains no frames.",
    "Изображение не содержит кадров.",
    "Das Bild enthält keine Frames.",
    "L'image ne contient aucune trame.",
    "La imagen no contiene fotogramas.",
    "A imagem não contém quadros.",
    "图像不包含任何帧。",
    "画像にフレームが含まれていません。",
];
const T_IMG_ERR_GUESS_FMT: L8 = [
    "Failed to detect image format in RAM.",
    "Не удалось определить формат изображения в RAM.",
    "Bildformat im RAM konnte nicht erkannt werden.",
    "Impossible de détecter le format d'image en RAM.",
    "No se pudo detectar el formato de imagen en RAM.",
    "Falha ao detectar o formato da imagem na RAM.",
    "无法在内存中识别图像格式。",
    "RAM 上の画像形式を判別できませんでした。",
];
const T_IMG_ERR_DIMS: L8 = [
    "Failed to read image dimensions in memory (corrupted or unsupported file).",
    "Не удалось прочитать размеры изображения в памяти (повреждённый или неподдерживаемый файл).",
    "Bildabmessungen im Speicher konnten nicht gelesen werden (beschädigt oder nicht unterstützt).",
    "Impossible de lire les dimensions de l'image en mémoire (fichier corrompu ou non pris en charge).",
    "No se pudieron leer las dimensiones de la imagen en memoria (archivo dañado o no compatible).",
    "Falha ao ler dimensões da imagem na memória (arquivo corrompido ou não suportado).",
    "无法在内存中读取图像尺寸（文件已损坏或格式不支持）。",
    "メモリ上の画像サイズを読み取れません（破損または非対応形式）。",
];
const T_IMG_ERR_RAM_LIMIT: L8 = [
    "Image size exceeds the safe RAM limit.",
    "Размер изображения превышает безопасный лимит оперативной памяти.",
    "Die Bildgröße überschreitet das sichere RAM-Limit.",
    "La taille de l'image dépasse la limite de sécurité RAM.",
    "El tamaño de la imagen supera el límite seguro de RAM.",
    "O tamanho da imagem excede o limite seguro de RAM.",
    "图像尺寸超过安全内存上限。",
    "画像サイズが安全な RAM 上限を超えています。",
];
const T_IMG_ERR_RAM_128: L8 = [
    "Image size exceeds the safe RAM limit (128 MB).",
    "Размер изображения превышает безопасный лимит оперативной памяти (128 МБ).",
    "Die Bildgröße überschreitet das sichere RAM-Limit (128 MB).",
    "La taille de l'image dépasse la limite de sécurité RAM (128 Mo).",
    "El tamaño de la imagen supera el límite seguro de RAM (128 MB).",
    "O tamanho da imagem excede o limite seguro de RAM (128 MB).",
    "图像尺寸超过安全内存上限（128 MB）。",
    "画像サイズが安全な RAM 上限（128 MB）を超えています。",
];
const T_IMG_ERR_DECODE: L8 = [
    "Failed to decode image in memory (corrupted or unsupported file).",
    "Не удалось декодировать изображение в памяти (повреждённый или неподдерживаемый файл).",
    "Bild konnte im Speicher nicht dekodiert werden (beschädigt oder nicht unterstützt).",
    "Impossible de décoder l'image en mémoire (fichier corrompu ou non pris en charge).",
    "No se pudo decodificar la imagen en memoria (archivo dañado o no compatible).",
    "Falha ao decodificar a imagem na memória (arquivo corrompido ou não suportado).",
    "无法在内存中解码图像（文件已损坏或格式不支持）。",
    "メモリ上で画像をデコードできませんでした（破損または非対応形式）。",
];
const T_IMG_ERR_GIF_DECODE: L8 = [
    "Failed to decode GIF image in memory.",
    "Не удалось декодировать GIF-изображение в памяти.",
    "GIF-Bild konnte im Speicher nicht dekodiert werden.",
    "Impossible de décoder l'image GIF en mémoire.",
    "No se pudo decodificar la imagen GIF en memoria.",
    "Falha ao decodificar a imagem GIF na memória.",
    "无法在内存中解码 GIF 图像。",
    "メモリ上で GIF 画像をデコードできませんでした。",
];
const T_IMG_ERR_GIF_LIMITS: L8 = [
    "GIF image exceeds safe dimension or memory limits.",
    "GIF-изображение превышает безопасные лимиты размеров или памяти.",
    "GIF-Bild überschreitet sichere Größen- oder Speicherlimits.",
    "L'image GIF dépasse les limites de dimensions ou de mémoire.",
    "La imagen GIF supera los límites seguros de tamaño o memoria.",
    "A imagem GIF excede os limites seguros de tamanho ou memória.",
    "GIF 图像超过安全的尺寸或内存限制。",
    "GIF 画像が安全なサイズまたはメモリ上限を超えています。",
];
const T_IMG_ERR_GIF_DIMS: L8 = [
    "GIF image exceeds the safe dimension limit.",
    "GIF-изображение превышает безопасный лимит размеров.",
    "GIF-Bild überschreitet das sichere Größenlimit.",
    "L'image GIF dépasse la limite de dimensions autorisée.",
    "La imagen GIF supera el límite seguro de dimensiones.",
    "A imagem GIF excede o limite seguro de dimensões.",
    "GIF 图像超过安全尺寸上限。",
    "GIF 画像が安全なサイズ上限を超えています。",
];
const T_IMG_ERR_GIF_FRAME_DEC: L8 = [
    "Failed to decode animated GIF frame in memory.",
    "Ошибка декодирования кадра GIF-анимации в памяти.",
    "Fehler beim Dekodieren eines GIF-Animationsframes im Speicher.",
    "Échec du décodage d'une trame GIF animée en mémoire.",
    "Error al decodificar un fotograma de la animación GIF en memoria.",
    "Erro ao decodificar quadro da animação GIF na memória.",
    "无法在内存中解码 GIF 动画帧。",
    "メモリ上で GIF アニメーションフレームのデコードに失敗しました。",
];
const T_IMG_ERR_GIF_FRAME_DIMS: L8 = [
    "GIF frame exceeds the safe dimension limit.",
    "Кадр GIF превышает безопасный лимит размеров.",
    "GIF-Frame überschreitet das sichere Größenlimit.",
    "Une trame GIF dépasse la limite de dimensions autorisée.",
    "Un fotograma GIF supera el límite seguro de dimensiones.",
    "Um quadro GIF excede o limite seguro de dimensões.",
    "GIF 帧超过安全尺寸上限。",
    "GIF フレームが安全なサイズ上限を超えています。",
];
const T_IMG_ERR_GIF_RAM_128: L8 = [
    "Animated GIF exceeds the safe RAM limit (128 MB).",
    "GIF-анимация превышает безопасный лимит оперативной памяти (128 МБ).",
    "GIF-Animation überschreitet das sichere RAM-Limit (128 MB).",
    "L'animation GIF dépasse la limite de sécurité RAM (128 Mo).",
    "La animación GIF supera el límite seguro de RAM (128 MB).",
    "A animação GIF excede o limite seguro de RAM (128 MB).",
    "GIF 动画超过安全内存上限（128 MB）。",
    "GIF アニメーションが安全な RAM 上限（128 MB）を超えています。",
];
const T_IMG_ERR_GIF_EMPTY: L8 = [
    "GIF file contains no displayable frames.",
    "GIF-файл не содержит кадров для отображения.",
    "GIF-Datei enthält keine darstellbaren Frames.",
    "Le fichier GIF ne contient aucune trame affichable.",
    "El archivo GIF no contiene fotogramas mostrables.",
    "O arquivo GIF não contém quadros exibíveis.",
    "GIF 文件不包含可显示的帧。",
    "GIF ファイルに表示可能なフレームがありません。",
];

#[must_use]
pub const fn zoom_fit(lang: Lang) -> &'static str {
    pick(lang, T_ZOOM_FIT)
}
#[must_use]
pub const fn img_format_gif_anim(lang: Lang) -> &'static str {
    pick(lang, T_IMG_GIF_ANIM)
}
#[must_use]
pub const fn img_format_generic(lang: Lang) -> &'static str {
    pick(lang, T_IMG_GENERIC)
}
#[must_use]
pub const fn img_err_no_frames(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_NO_FRAMES)
}
#[must_use]
pub const fn img_err_guess_format(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_GUESS_FMT)
}
#[must_use]
pub const fn img_err_read_dims(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_DIMS)
}
#[must_use]
pub const fn img_err_exceeds_ram(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_RAM_LIMIT)
}
#[must_use]
pub const fn img_err_exceeds_ram_128mb(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_RAM_128)
}
#[must_use]
pub const fn img_err_decode(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_DECODE)
}
#[must_use]
pub const fn img_err_gif_decode(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_GIF_DECODE)
}
#[must_use]
pub const fn img_err_gif_limits(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_GIF_LIMITS)
}
#[must_use]
pub const fn img_err_gif_dims(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_GIF_DIMS)
}
#[must_use]
pub const fn img_err_gif_frame_decode(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_GIF_FRAME_DEC)
}
#[must_use]
pub const fn img_err_gif_frame_dims(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_GIF_FRAME_DIMS)
}
#[must_use]
pub const fn img_err_gif_ram_128mb(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_GIF_RAM_128)
}
#[must_use]
pub const fn img_err_gif_empty(lang: Lang) -> &'static str {
    pick(lang, T_IMG_ERR_GIF_EMPTY)
}

// ---------------------------------------------------------------------------
// Section 3: `viewer_modes.rs` ZIP browser & PPTX strings
// ---------------------------------------------------------------------------

const T_ZIP_MISSING_EOCD: L8 = [
    "ZIP error: archive EOCD header is corrupted.",
    "Ошибка ZIP: повреждён заголовок EOCD архива.",
    "ZIP-Fehler: EOCD-Header des Archivs beschädigt.",
    "Erreur ZIP : en-tête EOCD de l'archive corrompu.",
    "Error ZIP: cabecera EOCD del archivo comprimido dañada.",
    "Erro ZIP: cabeçalho EOCD do arquivo compactado corrompido.",
    "ZIP 错误：压缩包 EOCD 头部已损坏。",
    "ZIP エラー: アーカイブの EOCD ヘッダーが破損しています。",
];
const T_ZIP_UNSUP_VARIANT: L8 = [
    "ZIP error: unsupported archive variant (ZIP64 or multi-volume).",
    "Ошибка ZIP: неподдерживаемый вариант архива (ZIP64 или многотомный).",
    "ZIP-Fehler: nicht unterstützte Archivvariante (ZIP64 oder mehrteilig).",
    "Erreur ZIP : variante d'archive non prise en charge (ZIP64 ou multivolume).",
    "Error ZIP: variante de archivo comprimido no compatible (ZIP64 o multivolumen).",
    "Erro ZIP: variante de arquivo compactado não suportada (ZIP64 ou multivolume).",
    "ZIP 错误：不支持的压缩包变体（ZIP64 或分卷压缩包）。",
    "ZIP エラー: 非対応のアーカイブ形式（ZIP64 または分割アーカイブ）です。",
];
const T_ZIP_CORRUPTED: L8 = [
    "ZIP error: internal archive structure is corrupted.",
    "Ошибка ZIP: повреждена внутренняя структура архива.",
    "ZIP-Fehler: interne Archivstruktur ist beschädigt.",
    "Erreur ZIP : structure interne de l'archive corrompue.",
    "Error ZIP: la estructura interna del archivo comprimido está dañada.",
    "Erro ZIP: a estrutura interna do arquivo compactado está corrompida.",
    "ZIP 错误：压缩包内部结构已损坏。",
    "ZIP エラー: アーカイブの内部構造が破損しています。",
];
const T_ZIP_TOO_MANY: L8 = [
    "ZIP rejected by security policy: archive entry count limit exceeded.",
    "ZIP отклонён защитой безопасности: превышен лимит числа файлов в архиве.",
    "ZIP aus Sicherheitsgründen abgelehnt: Dateianzahl-Limit überschritten.",
    "ZIP rejeté par sécurité : limite du nombre de fichiers dépassée.",
    "ZIP rechazado por seguridad: se superó el límite de archivos en el contenedor.",
    "ZIP rejeitado por segurança: limite de arquivos excedido.",
    "安全策略拒绝了该 ZIP：超出压缩包文件数量上限。",
    "セキュリティ制限により ZIP を拒否しました：ファイル数上限を超過。",
];
const T_ZIP_ENTRY_TOO_LARGE: L8 = [
    "ZIP entry rejected by security policy: per-file RAM limit exceeded.",
    "Элемент ZIP отклонён защитой безопасности: превышен лимит размера файла в RAM.",
    "ZIP-Eintrag aus Sicherheitsgründen abgelehnt: RAM-Dateigrößenlimit überschritten.",
    "Élément ZIP rejeté par sécurité : limite RAM par fichier dépassée.",
    "Elemento ZIP rechazado por seguridad: se superó el límite de RAM por archivo.",
    "Item ZIP rejeitado por segurança: limite de RAM por arquivo excedido.",
    "安全策略拒绝了该 ZIP 条目：超出单文件内存大小上限。",
    "セキュリティ制限により ZIP 項目を拒否しました：RAM サイズ上限を超過。",
];
const T_ZIP_TOTAL_EXCEEDED: L8 = [
    "ZIP rejected by security policy: total RAM extraction limit exceeded.",
    "ZIP отклонён защитой безопасности: превышен суммарный лимит распаковки в RAM.",
    "ZIP aus Sicherheitsgründen abgelehnt: Gesamt-RAM-Entpacklimit überschritten.",
    "ZIP rejeté par sécurité : limite totale d'extraction en RAM dépassée.",
    "ZIP rechazado por seguridad: se superó el límite total de extracción en RAM.",
    "ZIP rejeitado por segurança: limite total de extração em RAM excedido.",
    "安全策略拒绝了该 ZIP：超出总内存解压上限。",
    "セキュリティ制限により ZIP を拒否しました：総 RAM 展開上限を超過。",
];
const T_ZIP_RATIO: L8 = [
    "ZIP rejected by security policy: suspicious compression ratio (zip-bomb).",
    "ZIP отклонён защитой безопасности: подозрительный коэффициент сжатия (zip-bomb).",
    "ZIP aus Sicherheitsgründen abgelehnt: verdächtiges Kompressionsverhältnis (Zip-Bombe).",
    "ZIP rejeté par sécurité : taux de compression suspect (bombe ZIP).",
    "ZIP rechazado por seguridad: relación de compresión sospechosa (bomba ZIP).",
    "ZIP rejeitado por segurança: taxa de compressão suspeita (bomba ZIP).",
    "安全策略拒绝了该 ZIP：压缩比异常（疑似 ZIP 炸弹）。",
    "セキュリティ制限により ZIP を拒否しました：異常な圧縮率（ZIP 爆弾の疑い）。",
];
const T_ZIP_UNSAFE_PATH: L8 = [
    "ZIP rejected by security policy: unsafe entry path (zip-slip).",
    "ZIP отклонён защитой безопасности: небезопасный путь элемента (zip-slip).",
    "ZIP aus Sicherheitsgründen abgelehnt: unsicherer Eintragspfad (Zip-Slip).",
    "ZIP rejeté par sécurité : chemin d'élément non sécurisé (zip-slip).",
    "ZIP rechazado por seguridad: ruta de elemento insegura (zip-slip).",
    "ZIP rejeitado por segurança: caminho de item inseguro (zip-slip).",
    "安全策略拒绝了该 ZIP：条目路径不安全（路径穿越）。",
    "セキュリティ制限により ZIP を拒否しました：危険なパス（zip-slip）。",
];
const T_ZIP_UNSUP_METHOD: L8 = [
    "ZIP error: unsupported compression method for entry.",
    "Ошибка ZIP: неподдерживаемый метод сжатия элемента.",
    "ZIP-Fehler: nicht unterstützte Kompressionsmethode.",
    "Erreur ZIP : méthode de compression non prise en charge.",
    "Error ZIP: método de compresión no compatible.",
    "Erro ZIP: método de compressão não suportado.",
    "ZIP 错误：不支持该条目的压缩算法。",
    "ZIP エラー: 非対応の圧縮方式です。",
];
const T_ZIP_ENC_UNSUP: L8 = [
    "ZIP error: archive entry is protected by a separate password.",
    "Ошибка ZIP: элемент внутри архива защищён отдельным паролем.",
    "ZIP-Fehler: Eintrag im Archiv ist durch ein eigenes Passwort geschützt.",
    "Erreur ZIP : élément protégé par un mot de passe distinct.",
    "Error ZIP: el elemento está protegido con una contraseña distinta.",
    "Erro ZIP: o item está protegido por uma senha separada.",
    "ZIP 错误：压缩包内的该条目受独立密码保护。",
    "ZIP エラー: この項目は個別のパスワードで保護されています。",
];
const T_ZIP_WEAK_ZIPCRYPTO: L8 = [
    "ZIP rejected: entry uses legacy weak ZipCrypto and requires explicit confirmation.",
    "ZIP отклонён: элемент использует устаревший слабый алгоритм ZipCrypto и требует явного подтверждения.",
    "ZIP abgelehnt: Eintrag nutzt veraltetes schwaches ZipCrypto und erfordert Bestätigung.",
    "ZIP rejeté : l'élément utilise le faible ZipCrypto hérité et exige une confirmation.",
    "ZIP rechazado: el elemento usa ZipCrypto débil heredado y requiere confirmación.",
    "ZIP rejeitado: o item usa ZipCrypto fraco legado e exige confirmação explícita.",
    "已拒绝 ZIP：条目使用陈旧的弱加密 ZipCrypto，需要明确确认。",
    "ZIP を拒否しました：項目は脆弱な旧式 ZipCrypto を使用しており明示的な確認が必要です。",
];
const T_ZIP_CRC: L8 = [
    "ZIP error: CRC-32 checksum mismatch during extraction.",
    "Ошибка ZIP: несовпадение контрольной суммы CRC-32 при распаковке.",
    "ZIP-Fehler: CRC-32-Prüfsummenfehler beim Entpacken.",
    "Erreur ZIP : somme de contrôle CRC-32 invalide lors de l'extraction.",
    "Error ZIP: la suma de verificación CRC-32 no coincide al extraer.",
    "Erro ZIP: incompatibilidade de soma CRC-32 ao extrair.",
    "ZIP 错误：解压时 CRC-32 校验和不匹配。",
    "ZIP エラー: 展開時の CRC-32 チェックサムが一致しません。",
];
const T_ZIP_SIZE_MISMATCH: L8 = [
    "ZIP error: extracted entry size mismatch.",
    "Ошибка ZIP: несовпадение размера распакованного элемента.",
    "ZIP-Fehler: Größe des entpackten Eintrags stimmt nicht überein.",
    "Erreur ZIP : taille de l'élément extrait incohérente.",
    "Error ZIP: el tamaño del elemento extraído no coincide.",
    "Erro ZIP: tamanho do item extraído incompatível.",
    "ZIP 错误：解压后条目大小不匹配。",
    "ZIP エラー: 展開後の項目サイズが一致しません。",
];
const T_ZIP_NOT_FOUND: L8 = [
    "ZIP error: selected entry was not found in the archive.",
    "Ошибка ZIP: выбранный элемент не найден в архиве.",
    "ZIP-Fehler: ausgewählter Eintrag im Archiv nicht gefunden.",
    "Erreur ZIP : élément sélectionné introuvable dans l'archive.",
    "Error ZIP: el elemento seleccionado no se encontró en el archivo comprimido.",
    "Erro ZIP: item selecionado não encontrado no arquivo compactado.",
    "ZIP 错误：压缩包中未找到所选条目。",
    "ZIP エラー: 選択された項目がアーカイブ内に見つかりません。",
];
const T_ZIP_DECOMPRESS: L8 = [
    "Failed to decompress corrupted ZIP entry in RAM.",
    "Не удалось распаковать повреждённый элемент ZIP в RAM.",
    "Beschädigter ZIP-Eintrag konnte im RAM nicht entpackt werden.",
    "Échec de décompression d'un élément ZIP corrompu en RAM.",
    "No se pudo descomprimir el elemento ZIP dañado en RAM.",
    "Falha ao descompactar item ZIP corrompido na RAM.",
    "无法在内存中解压损坏的 ZIP 条目。",
    "破損した ZIP 項目を RAM に展開できませんでした。",
];
const T_ZIP_BUILD: L8 = [
    "Failed to build ZIP archive in memory.",
    "Ошибка формирования ZIP-архива в памяти.",
    "Fehler beim Erstellen des ZIP-Archivs im Speicher.",
    "Erreur lors de la création de l'archive ZIP en mémoire.",
    "Error al crear el archivo ZIP en memoria.",
    "Erro ao montar o arquivo ZIP na memória.",
    "在内存中生成 ZIP 压缩包失败。",
    "メモリ上での ZIP アーカイブ作成に失敗しました。",
];
const T_ZIP_PW_REQ: L8 = [
    "A password is required to open or read this ZIP entry.",
    "Для открытия или чтения этого элемента ZIP требуется пароль.",
    "Zum Öffnen oder Lesen dieses ZIP-Eintrags ist ein Passwort erforderlich.",
    "Un mot de passe est requis pour ouvrir ou lire cet élément ZIP.",
    "Se requiere una contraseña para abrir o leer este elemento ZIP.",
    "É necessária uma senha para abrir ou ler este item ZIP.",
    "打开或读取此 ZIP 条目需要密码。",
    "この ZIP 項目を開くか読み取るにはパスワードが必要です。",
];
const T_ZIP_WRONG_PW: L8 = [
    "Wrong password or corrupted encrypted ZIP entry data.",
    "Неверный пароль или повреждённые зашифрованные данные элемента ZIP.",
    "Falsches Passwort oder beschädigte verschlüsselte ZIP-Eintragsdaten.",
    "Mot de passe incorrect ou données chiffrées de l'élément ZIP corrompues.",
    "Contraseña incorrecta o datos cifrados del elemento ZIP dañados.",
    "Senha incorreta ou dados criptografados do item ZIP corrompidos.",
    "密码错误或加密的 ZIP 条目数据已损坏。",
    "パスワードが違うか、暗号化された ZIP 項目データが破損しています。",
];
const T_ZIP_SYMLINK: L8 = [
    "ZIP rejected by security policy: symbolic links inside archives are forbidden.",
    "ZIP отклонён защитой безопасности: символическая ссылка внутри архива запрещена.",
    "ZIP aus Sicherheitsgründen abgelehnt: symbolische Links im Archiv sind verboten.",
    "ZIP rejeté par sécurité : les liens symboliques dans l'archive sont interdits.",
    "ZIP rechazado por seguridad: se prohíben enlaces simbólicos en el archivo comprimido.",
    "ZIP rejeitado por segurança: links simbólicos dentro do arquivo compactado são proibidos.",
    "安全策略拒绝了该 ZIP：禁止压缩包内包含符号链接。",
    "セキュリティ制限により ZIP を拒否しました：アーカイブ内のシンボリックリンクは禁止です。",
];
const T_ZIP_IO: L8 = [
    "I/O error while reading or writing ZIP archive data.",
    "Ошибка чтения или записи данных ZIP-архива.",
    "Lese- oder Schreibfehler bei ZIP-Archivdaten.",
    "Erreur d'E/S lors de la lecture ou de l'écriture de l'archive ZIP.",
    "Error de lectura o escritura en los datos del archivo ZIP.",
    "Erro de leitura ou gravação nos dados do arquivo ZIP.",
    "读写 ZIP 压缩包数据时发生 I/O 错误。",
    "ZIP アーカイブの読み書き中に I/O エラーが発生しました。",
];
const T_ZIP_CANCELLED: L8 = [
    "ZIP archive operation cancelled by user.",
    "Операция с ZIP-архивом отменена пользователем.",
    "ZIP-Archivvorgang vom Benutzer abgebrochen.",
    "Opération sur l'archive ZIP annulée par l'utilisateur.",
    "Operación con el archivo ZIP cancelada por el usuario.",
    "Operação com o arquivo ZIP cancelada pelo usuário.",
    "用户已取消 ZIP 压缩包操作。",
    "ZIP アーカイブ操作はユーザーによりキャンセルされました。",
];
const T_ZIP_ENTRY_NOT_FOUND_SHORT: L8 = [
    "Selected archive entry was not found.",
    "Выбранный элемент архива не найден.",
    "Ausgewählter Archiveintrag wurde nicht gefunden.",
    "Élément d'archive sélectionné introuvable.",
    "No se encontró el elemento seleccionado del archivo comprimido.",
    "Item selecionado do arquivo compactado não encontrado.",
    "未找到所选的压缩包条目。",
    "選択されたアーカイブ項目が見つかりません。",
];
const T_PPTX_NO_SLIDES: L8 = [
    "(PPTX presentation contains no slides)",
    "(Презентация PPTX не содержит слайдов)",
    "(PPTX-Präsentation enthält keine Folien)",
    "(La présentation PPTX ne contient aucune diapositive)",
    "(La presentación PPTX no contiene diapositivas)",
    "(A apresentação PPTX não contém slides)",
    "（PPTX 演示文稿不包含任何幻灯片）",
    "（PPTX プレゼンテーションにスライドがありません）",
];
const T_ZIP_HDR_PREFIX: L8 = [
    "ZIP archive in RAM: ",
    "ZIP-архив в RAM: ",
    "ZIP-Archiv im RAM: ",
    "Archive ZIP en RAM : ",
    "Archivo ZIP en RAM: ",
    "Arquivo ZIP na RAM: ",
    "内存中的 ZIP 压缩包：",
    "RAM 上の ZIP アーカイブ: ",
];
const T_ZIP_HDR_SUFFIX: L8 = [
    " • Enter / double-click — open in Secure Viewer, 0 bytes on disk)",
    " • Enter / двойной клик — открыть в защищённом просмотрщике, 0 байт на диске)",
    " • Enter / Doppelklick — im sicheren Betrachter öffnen, 0 Bytes auf Datenträger)",
    " • Entrée / double-clic — ouvrir dans la visionneuse sécurisée, 0 octet sur disque)",
    " • Enter / doble clic — abrir en visor seguro, 0 bytes en disco)",
    " • Enter / clique duplo — abrir no visualizador seguro, 0 bytes em disco)",
    " • Enter / 双击 — 在安全查看器中打开，磁盘 0 字节）",
    " • Enter / ダブルクリック — 安全ビューアーで開く、ディスク 0 バイト）",
];
const T_ZIP_COMPRESSED_PREFIX: L8 = [
    "   (compressed: ",
    "   (сжато: ",
    "   (komprimiert: ",
    "   (compressé : ",
    "   (comprimido: ",
    "   (compactado: ",
    "   （压缩后：",
    "   （圧縮後: ",
];

/// Maps [`ZipError`] to a sanitized localized user-facing message that NEVER echoes inner paths.
#[must_use]
pub const fn format_zip_error(err: &ZipError, lang: Lang) -> &'static str {
    let table = match err {
        ZipError::MissingEocd => T_ZIP_MISSING_EOCD,
        ZipError::UnsupportedZipVariant => T_ZIP_UNSUP_VARIANT,
        ZipError::CorruptedStructure => T_ZIP_CORRUPTED,
        ZipError::TooManyEntries { .. } => T_ZIP_TOO_MANY,
        ZipError::EntryTooLarge { .. } => T_ZIP_ENTRY_TOO_LARGE,
        ZipError::TotalSizeExceeded { .. } => T_ZIP_TOTAL_EXCEEDED,
        ZipError::CompressionRatioExceeded { .. } => T_ZIP_RATIO,
        ZipError::UnsafePath { .. } => T_ZIP_UNSAFE_PATH,
        ZipError::UnsupportedCompressionMethod { .. } => T_ZIP_UNSUP_METHOD,
        ZipError::EncryptedEntryUnsupported { .. } => T_ZIP_ENC_UNSUP,
        ZipError::WeakZipCryptoOptInRequired { .. } => T_ZIP_WEAK_ZIPCRYPTO,
        ZipError::CrcMismatch { .. } => T_ZIP_CRC,
        ZipError::SizeMismatch { .. } => T_ZIP_SIZE_MISMATCH,
        ZipError::EntryNotFound { .. } => T_ZIP_NOT_FOUND,
        ZipError::DecompressFailed { .. } => T_ZIP_DECOMPRESS,
        ZipError::BuildFailed(_) => T_ZIP_BUILD,
        ZipError::PasswordRequired { .. } => T_ZIP_PW_REQ,
        ZipError::WrongPassword { .. } => T_ZIP_WRONG_PW,
        ZipError::SymlinkEntryRejected { .. } => T_ZIP_SYMLINK,
        ZipError::Io(_) => T_ZIP_IO,
        ZipError::Cancelled => T_ZIP_CANCELLED,
    };
    pick(lang, table)
}

#[must_use]
pub const fn zip_err_entry_not_found_short(lang: Lang) -> &'static str {
    pick(lang, T_ZIP_ENTRY_NOT_FOUND_SHORT)
}
#[must_use]
pub const fn pptx_no_slides(lang: Lang) -> &'static str {
    pick(lang, T_PPTX_NO_SLIDES)
}
#[must_use]
pub const fn zip_hdr_prefix(lang: Lang) -> &'static str {
    pick(lang, T_ZIP_HDR_PREFIX)
}
#[must_use]
pub const fn zip_hdr_suffix(lang: Lang) -> &'static str {
    pick(lang, T_ZIP_HDR_SUFFIX)
}
#[must_use]
pub const fn zip_compressed_prefix(lang: Lang) -> &'static str {
    pick(lang, T_ZIP_COMPRESSED_PREFIX)
}

// ---------------------------------------------------------------------------
// Section 4: `media_mf.rs` errors & HUD transport strings
// ---------------------------------------------------------------------------

const T_MF_NO_MFPLAT: L8 = [
    "Built-in media player unavailable: Windows Media Foundation library (mfplat.dll) was not found.",
    "Встроенный медиаплеер недоступен: системная библиотека Windows Media Foundation (mfplat.dll) не найдена.",
    "Integrierter Medienplayer nicht verfügbar: Windows Media Foundation (mfplat.dll) nicht gefunden.",
    "Lecteur multimédia intégré indisponible : bibliothèque Windows Media Foundation (mfplat.dll) introuvable.",
    "Reproductor integrado no disponible: falta la biblioteca Windows Media Foundation (mfplat.dll).",
    "Reprodutor integrado indisponível: biblioteca Windows Media Foundation (mfplat.dll) não encontrada.",
    "内置媒体播放器不可用：未找到系统库 Windows Media Foundation (mfplat.dll)。",
    "内蔵メディアプレーヤーを利用できません：Windows Media Foundation (mfplat.dll) が見つかりません。",
];
const T_MF_NO_MFREADWRITE: L8 = [
    "Built-in media player unavailable: mfreadwrite.dll was not found (possibly Windows N edition without Media Feature Pack).",
    "Встроенный медиаплеер недоступен: системная библиотека mfreadwrite.dll не найдена (возможна редакция Windows N без Media Feature Pack).",
    "Integrierter Medienplayer nicht verfügbar: mfreadwrite.dll nicht gefunden (evtl. Windows N ohne Media Feature Pack).",
    "Lecteur multimédia indisponible : mfreadwrite.dll introuvable (édition Windows N sans Media Feature Pack ?).",
    "Reproductor integrado no disponible: falta mfreadwrite.dll (posible edición Windows N sin Media Feature Pack).",
    "Reprodutor integrado indisponível: mfreadwrite.dll não encontrada (possível Windows N sem Media Feature Pack).",
    "内置媒体播放器不可用：未找到 mfreadwrite.dll（可能是未安装 Media Feature Pack 的 Windows N 版本）。",
    "内蔵メディアプレーヤーを利用できません：mfreadwrite.dll が見つかりません（Media Feature Pack 未導入の Windows N の可能性）。",
];
const T_MF_NO_OLE32: L8 = [
    "Built-in media player unavailable: system library ole32.dll was not found.",
    "Встроенный медиаплеер недоступен: системная библиотека ole32.dll не найдена.",
    "Integrierter Medienplayer nicht verfügbar: Systembibliothek ole32.dll nicht gefunden.",
    "Lecteur multimédia indisponible : bibliothèque système ole32.dll introuvable.",
    "Reproductor integrado no disponible: falta la biblioteca del sistema ole32.dll.",
    "Reprodutor integrado indisponível: biblioteca do sistema ole32.dll não encontrada.",
    "内置媒体播放器不可用：未找到系统库 ole32.dll。",
    "内蔵メディアプレーヤーを利用できません：システムライブラリ ole32.dll が見つかりません。",
];
const T_MF_NO_EXPORTS: L8 = [
    "Built-in media player unavailable: required Windows Media Foundation functions are missing.",
    "Встроенный медиаплеер недоступен: отсутствуют требуемые функции Windows Media Foundation.",
    "Integrierter Medienplayer nicht verfügbar: erforderliche Media-Foundation-Funktionen fehlen.",
    "Lecteur multimédia indisponible : fonctions Windows Media Foundation requises manquantes.",
    "Reproductor integrado no disponible: faltan funciones requeridas de Windows Media Foundation.",
    "Reprodutor integrado indisponível: funções obrigatórias do Windows Media Foundation ausentes.",
    "内置媒体播放器不可用：缺少所需的 Windows Media Foundation 函数。",
    "内蔵メディアプレーヤーを利用できません：必要な Windows Media Foundation 関数がありません。",
];
const T_MF_UNSUP_CODEC: L8 = [
    "Windows Media Foundation does not support the video/audio codec in this container (install the required Windows system codec). External players and temp files are never used.",
    "Windows Media Foundation не поддерживает кодек видео/аудио в этом контейнере (установите нужный системный кодек Windows). Внешние плееры и временные файлы не используются.",
    "Windows Media Foundation unterstützt den Video-/Audiocodec dieses Containers nicht (erforderlichen Windows-Codec installieren). Externe Player und Temp-Dateien werden nie genutzt.",
    "Windows Media Foundation ne prend pas en charge le codec vidéo/audio de ce conteneur (installez le codec Windows requis). Aucun lecteur externe ni fichier temporaire n'est utilisé.",
    "Windows Media Foundation no admite el códec de vídeo/audio de este contenedor (instale el códec del sistema Windows). Nunca se usan reproductores externos ni archivos temporales.",
    "O Windows Media Foundation não suporta o codec de vídeo/áudio deste contêiner (instale o codec do Windows necessário). Reprodutores externos e arquivos temporários nunca são usados.",
    "Windows Media Foundation 不支持此容器中的视频/音频编解码器（请安装对应的 Windows 系统编解码器）。程序绝不启动外部播放器，也不写入临时文件。",
    "Windows Media Foundation はこのコンテナの映像/音声コーデックに非対応です（必要な Windows コーデックをインストールしてください）。外部プレーヤーや一時ファイルは一切使用しません。",
];
const T_MF_SPAWN_ERR: L8 = [
    "Failed to start Windows Media Foundation decoding thread.",
    "Не удалось запустить поток декодирования Windows Media Foundation.",
    "Dekodierthread für Windows Media Foundation konnte nicht gestartet werden.",
    "Impossible de démarrer le thread de décodage Windows Media Foundation.",
    "No se pudo iniciar el hilo de decodificación de Windows Media Foundation.",
    "Falha ao iniciar a thread de decodificação do Windows Media Foundation.",
    "无法启动 Windows Media Foundation 解码线程。",
    "Windows Media Foundation デコードスレッドを起動できませんでした。",
];
const T_MF_INIT_TIMEOUT: L8 = [
    "Windows Media Foundation initialization timed out (15 s).",
    "Превышено время ожидания инициализации Windows Media Foundation (15 с).",
    "Zeitüberschreitung bei der Initialisierung von Windows Media Foundation (15 s).",
    "Délai d'initialisation de Windows Media Foundation dépassé (15 s).",
    "Se agotó el tiempo de espera al inicializar Windows Media Foundation (15 s).",
    "Tempo limite excedido ao inicializar o Windows Media Foundation (15 s).",
    "Windows Media Foundation 初始化超时（15 秒）。",
    "Windows Media Foundation の初期化がタイムアウトしました（15 秒）。",
];
const T_MF_AUDIO_PLAYING: L8 = [
    "▶ Playing in protected RAM (0 bytes on disk)",
    "▶ Воспроизведение в защищённой RAM (0 байт на диске)",
    "▶ Wiedergabe im geschützten RAM (0 Bytes auf Datenträger)",
    "▶ Lecture en RAM protégée (0 octet sur disque)",
    "▶ Reproduciendo en RAM protegida (0 bytes en disco)",
    "▶ Reproduzindo na RAM protegida (0 bytes em disco)",
    "▶ 正在受保护内存中播放（磁盘 0 字节）",
    "▶ 保護 RAM で再生中（ディスク 0 バイト）",
];
const T_MF_AUDIO_PAUSED: L8 = [
    "⏸ Paused • Space — play / pause",
    "⏸ На паузе • Пробел — воспроизвести / пауза",
    "⏸ Pausiert • Leertaste — Wiedergabe / Pause",
    "⏸ En pause • Espace — lecture / pause",
    "⏸ En pausa • Espacio — reproducir / pausa",
    "⏸ Pausado • Espaço — reproduzir / pausar",
    "⏸ 已暂停 • 空格 — 播放 / 暂停",
    "⏸ 一時停止 • Space — 再生 / 一時停止",
];
const T_MF_SRC_STREAM: L8 = [
    "Streaming RAM read",
    "Потоковое чтение в RAM",
    "RAM-Streaming",
    "Lecture en flux RAM",
    "Lectura en flujo RAM",
    "Leitura em fluxo RAM",
    "内存流式读取",
    "RAM ストリーミング",
];
const T_MF_SRC_LOCKED: L8 = [
    "Protected RAM buffer",
    "Буфер в защищённой RAM",
    "Geschützter RAM-Puffer",
    "Tampon RAM protégé",
    "Búfer en RAM protegida",
    "Buffer na RAM protegida",
    "受保护内存缓冲区",
    "保護 RAM バッファ",
];
const T_MF_PAUSE: L8 = [
    "⏸ Pause",
    "⏸ Пауза",
    "⏸ Pause",
    "⏸ Pause",
    "⏸ Pausa",
    "⏸ Pausar",
    "⏸ 暂停",
    "⏸ 一時停止",
];
const T_MF_PLAY: L8 = [
    "▶ Play",
    "▶ Воспр.",
    "▶ Start",
    "▶ Lire",
    "▶ Repr.",
    "▶ Repr.",
    "▶ 播放",
    "▶ 再生",
];

#[must_use]
pub const fn mf_err_no_mfplat(lang: Lang) -> &'static str {
    pick(lang, T_MF_NO_MFPLAT)
}
#[must_use]
pub const fn mf_err_no_mfreadwrite(lang: Lang) -> &'static str {
    pick(lang, T_MF_NO_MFREADWRITE)
}
#[must_use]
pub const fn mf_err_no_ole32(lang: Lang) -> &'static str {
    pick(lang, T_MF_NO_OLE32)
}
#[must_use]
pub const fn mf_err_missing_exports(lang: Lang) -> &'static str {
    pick(lang, T_MF_NO_EXPORTS)
}
#[must_use]
pub const fn mf_err_unsupported_codec(lang: Lang) -> &'static str {
    pick(lang, T_MF_UNSUP_CODEC)
}
#[must_use]
pub const fn mf_err_spawn_thread(lang: Lang) -> &'static str {
    pick(lang, T_MF_SPAWN_ERR)
}
#[must_use]
pub const fn mf_err_init_timeout(lang: Lang) -> &'static str {
    pick(lang, T_MF_INIT_TIMEOUT)
}
#[must_use]
pub const fn mf_audio_playing(lang: Lang) -> &'static str {
    pick(lang, T_MF_AUDIO_PLAYING)
}
#[must_use]
pub const fn mf_audio_paused(lang: Lang) -> &'static str {
    pick(lang, T_MF_AUDIO_PAUSED)
}

#[must_use]
pub fn mf_err_stream_attrs(hr: i32, lang: Lang) -> String {
    let code = hr.cast_unsigned();
    match lang {
        Lang::En => format!("Failed to initialize Media Foundation stream attributes (0x{code:08X})."),
        Lang::Ru => format!("Не удалось инициализировать атрибуты потока Media Foundation (0x{code:08X})."),
        Lang::De => format!("Stream-Attribute von Media Foundation konnten nicht initialisiert werden (0x{code:08X})."),
        Lang::Fr => format!("Impossible d'initialiser les attributs de flux Media Foundation (0x{code:08X})."),
        Lang::Es => format!("No se pudieron inicializar los atributos de flujo de Media Foundation (0x{code:08X})."),
        Lang::PtBr => format!("Falha ao inicializar atributos de fluxo do Media Foundation (0x{code:08X})."),
        Lang::ZhCn => format!("无法初始化 Media Foundation 流属性 (0x{code:08X})。"),
        Lang::Ja => format!("Media Foundation ストリーム属性の初期化に失敗しました (0x{code:08X})。"),
    }
}

#[must_use]
pub fn mf_err_open_codec(ext: &str, hr: i32, lang: Lang) -> String {
    let code = hr.cast_unsigned();
    match lang {
        Lang::En => format!(
            "Failed to open media file ({ext}) via Windows Media Foundation (code 0x{code:08X}). \
             The file may be damaged or use a codec not installed in Windows (e.g. HEVC/AV1/MKV from Microsoft Store). \
             No external player is launched and no temporary disk files are created."
        ),
        Lang::Ru => format!(
            "Не удалось открыть медиафайл ({ext}) через Windows Media Foundation (код 0x{code:08X}). \
             Возможно, файл повреждён или использует кодек, не установленный в Windows (например, HEVC/AV1/MKV-кодек из Microsoft Store). \
             Внешний плеер не запускается, временные файлы на диске не создаются."
        ),
        Lang::De => format!(
            "Mediendatei ({ext}) konnte über Windows Media Foundation nicht geöffnet werden (Code 0x{code:08X}). \
             Die Datei ist evtl. beschädigt oder nutzt einen nicht installierten Codec (z. B. HEVC/AV1/MKV aus dem Microsoft Store). \
             Es wird kein externer Player gestartet und keine temporäre Datei erstellt."
        ),
        Lang::Fr => format!(
            "Impossible d'ouvrir le fichier multimédia ({ext}) via Windows Media Foundation (code 0x{code:08X}). \
             Le fichier est peut-être corrompu ou utilise un codec non installé (ex. HEVC/AV1/MKV du Microsoft Store). \
             Aucun lecteur externe n'est lancé et aucun fichier temporaire n'est créé."
        ),
        Lang::Es => format!(
            "No se pudo abrir el archivo multimedia ({ext}) con Windows Media Foundation (código 0x{code:08X}). \
             El archivo puede estar dañado o usar un códec no instalado en Windows (p. ej., HEVC/AV1/MKV de Microsoft Store). \
             No se abre ningún reproductor externo ni se crean archivos temporales."
        ),
        Lang::PtBr => format!(
            "Falha ao abrir arquivo de mídia ({ext}) pelo Windows Media Foundation (código 0x{code:08X}). \
             O arquivo pode estar corrompido ou usar um codec não instalado no Windows (ex.: HEVC/AV1/MKV da Microsoft Store). \
             Nenhum reprodutor externo é iniciado e nenhum arquivo temporário é criado."
        ),
        Lang::ZhCn => format!(
            "无法通过 Windows Media Foundation 打开媒体文件 ({ext})（代码 0x{code:08X}）。\
             文件可能已损坏，或使用了 Windows 未安装的编解码器（例如 Microsoft Store 中的 HEVC/AV1/MKV 编解码器）。\
             程序不会启动外部播放器，也不会在磁盘创建临时文件。"
        ),
        Lang::Ja => format!(
            "Windows Media Foundation でメディアファイル ({ext}) を開けませんでした（コード 0x{code:08X}）。\
             ファイルが破損しているか、Windows に未導入のコーデック（Microsoft Store の HEVC/AV1/MKV 等）を使用している可能性があります。\
             外部プレーヤーは起動せず、ディスクに一時ファイルも作成しません。"
        ),
    }
}

#[must_use]
pub fn mf_err_startup(hr: i32, lang: Lang) -> String {
    let code = hr.cast_unsigned();
    match lang {
        Lang::En => format!("Failed to start Windows Media Foundation (0x{code:08X})."),
        Lang::Ru => format!("Не удалось запустить Windows Media Foundation (0x{code:08X})."),
        Lang::De => {
            format!("Windows Media Foundation konnte nicht gestartet werden (0x{code:08X}).")
        }
        Lang::Fr => format!("Impossible de démarrer Windows Media Foundation (0x{code:08X})."),
        Lang::Es => format!("No se pudo iniciar Windows Media Foundation (0x{code:08X})."),
        Lang::PtBr => format!("Falha ao iniciar o Windows Media Foundation (0x{code:08X})."),
        Lang::ZhCn => format!("无法启动 Windows Media Foundation (0x{code:08X})。"),
        Lang::Ja => format!("Windows Media Foundation を起動できませんでした (0x{code:08X})。"),
    }
}

#[must_use]
pub fn mf_format_audio_tech(
    sample_rate: u32,
    channels: u16,
    is_random_access: bool,
    lang: Lang,
) -> String {
    let src = if is_random_access {
        pick(lang, T_MF_SRC_STREAM)
    } else {
        pick(lang, T_MF_SRC_LOCKED)
    };
    match lang {
        Lang::En => format!(
            "Streaming playback (Windows Media Foundation) • {sample_rate} Hz • {channels} ch • {src}"
        ),
        Lang::Ru => format!(
            "Потоковое воспроизведение (Windows Media Foundation) • {sample_rate} Гц • {channels} кан. • {src}"
        ),
        Lang::De => format!(
            "Streaming-Wiedergabe (Windows Media Foundation) • {sample_rate} Hz • {channels} Kan. • {src}"
        ),
        Lang::Fr => format!(
            "Lecture en flux (Windows Media Foundation) • {sample_rate} Hz • {channels} can. • {src}"
        ),
        Lang::Es => format!(
            "Reproducción en flujo (Windows Media Foundation) • {sample_rate} Hz • {channels} can. • {src}"
        ),
        Lang::PtBr => format!(
            "Reprodução em fluxo (Windows Media Foundation) • {sample_rate} Hz • {channels} can. • {src}"
        ),
        Lang::ZhCn => format!(
            "流式播放（Windows Media Foundation）• {sample_rate} Hz • {channels} 声道 • {src}"
        ),
        Lang::Ja => format!(
            "ストリーミング再生（Windows Media Foundation）• {sample_rate} Hz • {channels} ch • {src}"
        ),
    }
}

#[must_use]
pub fn mf_format_transport_left(playing: bool, pos: &str, dur: &str, lang: Lang) -> String {
    let play_sym = if playing {
        pick(lang, T_MF_PAUSE)
    } else {
        pick(lang, T_MF_PLAY)
    };
    let space_lbl = match lang {
        Lang::En | Lang::Ja => "Space",
        Lang::Ru => "Пробел",
        Lang::De => "Leertaste",
        Lang::Fr => "Espace",
        Lang::Es => "Espacio",
        Lang::PtBr => "Espaço",
        Lang::ZhCn => "空格",
    };
    format!("{play_sym} ({space_lbl})  •  {pos} / {dur}")
}

#[must_use]
pub fn mf_format_transport_right(
    muted: bool,
    vol_pct: u8,
    speed: &str,
    fullscreen: bool,
    lang: Lang,
) -> String {
    let vol_str = if muted {
        match lang {
            Lang::En => String::from("Muted (M)"),
            Lang::Ru => String::from("Без звука (M)"),
            Lang::De => String::from("Stumm (M)"),
            Lang::Fr => String::from("Muet (M)"),
            Lang::Es => String::from("Silencio (M)"),
            Lang::PtBr => String::from("Mudo (M)"),
            Lang::ZhCn => String::from("静音 (M)"),
            Lang::Ja => String::from("ミュート (M)"),
        }
    } else {
        match lang {
            Lang::En | Lang::Es | Lang::PtBr => format!("Vol.: {vol_pct}%"),
            Lang::Fr => format!("Vol. : {vol_pct}%"),
            Lang::Ru => format!("Громк.: {vol_pct}%"),
            Lang::De => format!("Lautst.: {vol_pct}%"),
            Lang::ZhCn => format!("音量：{vol_pct}%"),
            Lang::Ja => format!("音量: {vol_pct}%"),
        }
    };
    let fs_str = if fullscreen {
        match lang {
            Lang::En => "Fullscreen (Esc — exit)",
            Lang::Ru => "Полный экран (Esc — выход)",
            Lang::De => "Vollbild (Esc — beenden)",
            Lang::Fr => "Plein écran (Échap — quitter)",
            Lang::Es => "Pantalla completa (Esc — salir)",
            Lang::PtBr => "Tela cheia (Esc — sair)",
            Lang::ZhCn => "全屏（Esc — 退出）",
            Lang::Ja => "全画面（Esc — 終了）",
        }
    } else {
        match lang {
            Lang::En => "F11 — fullscreen",
            Lang::Ru => "F11 — полный экран",
            Lang::De => "F11 — Vollbild",
            Lang::Fr => "F11 — plein écran",
            Lang::Es => "F11 — pantalla completa",
            Lang::PtBr => "F11 — tela cheia",
            Lang::ZhCn => "F11 — 全屏",
            Lang::Ja => "F11 — 全画面",
        }
    };
    let speed_part = match lang {
        Lang::En => format!("Speed: {speed}"),
        Lang::Ru => format!("Скорость: {speed}"),
        Lang::De => format!("Tempo: {speed}"),
        Lang::Fr => format!("Vitesse : {speed}"),
        Lang::Es | Lang::PtBr => format!("Veloc.: {speed}"),
        Lang::ZhCn => format!("倍速：{speed}"),
        Lang::Ja => format!("速度：{speed}"),
    };
    format!("{vol_str}  •  {speed_part}  •  {fs_str}")
}

// ---------------------------------------------------------------------------
// Section 5: `pdf_winrt.rs` WinRT PDF renderer errors
// ---------------------------------------------------------------------------

const T_PDF_NO_COMBASE: L8 = [
    "Built-in PDF renderer unavailable: Windows WinRT system library (combase.dll) was not found.",
    "Встроенный рендерер PDF недоступен: системная библиотека Windows WinRT (combase.dll) не найдена.",
    "Integrierter PDF-Renderer nicht verfügbar: Windows-WinRT-Bibliothek (combase.dll) nicht gefunden.",
    "Moteur de rendu PDF intégré indisponible : bibliothèque Windows WinRT (combase.dll) introuvable.",
    "Renderizador PDF integrado no disponible: falta la biblioteca Windows WinRT (combase.dll).",
    "Renderizador de PDF integrado indisponível: biblioteca Windows WinRT (combase.dll) não encontrada.",
    "内置 PDF 渲染器不可用：未找到系统库 Windows WinRT (combase.dll)。",
    "内蔵 PDF レンダラーを利用できません：Windows WinRT (combase.dll) が見つかりません。",
];
const T_PDF_HSTRING_OVF: L8 = [
    "WinRT HSTRING length overflow.",
    "Переполнение длины строки WinRT HSTRING.",
    "Längenüberlauf bei WinRT HSTRING.",
    "Débordement de longueur WinRT HSTRING.",
    "Desbordamiento de longitud en WinRT HSTRING.",
    "Estouro de comprimento em WinRT HSTRING.",
    "WinRT HSTRING 字符串长度溢出。",
    "WinRT HSTRING の長さオーバーフロー。",
];
const T_PDF_SPAWN_ERR: L8 = [
    "Failed to start PDF rendering thread.",
    "Не удалось запустить поток рендеринга PDF.",
    "PDF-Rendering-Thread konnte nicht gestartet werden.",
    "Impossible de démarrer le thread de rendu PDF.",
    "No se pudo iniciar el hilo de renderizado PDF.",
    "Falha ao iniciar a thread de renderização de PDF.",
    "无法启动 PDF 渲染线程。",
    "PDF レンダリングスレッドを起動できませんでした。",
];
const T_PDF_INIT_TIMEOUT: L8 = [
    "Windows system PDF renderer initialization timed out.",
    "Превышено время ожидания инициализации системного PDF-рендерера Windows.",
    "Zeitüberschreitung bei der Initialisierung des Windows-PDF-Renderers.",
    "Délai d'initialisation du moteur PDF Windows dépassé.",
    "Se agotó el tiempo de espera al inicializar el renderizador PDF de Windows.",
    "Tempo limite excedido ao inicializar o renderizador de PDF do Windows.",
    "Windows 系统 PDF 渲染器初始化超时。",
    "Windows 標準 PDF レンダラーの初期化がタイムアウトしました。",
];
const T_PDF_SESSION_CLOSED: L8 = [
    "PDF viewing session is already closed.",
    "Сеанс PDF-просмотра уже закрыт.",
    "PDF-Ansichtssitzung wurde bereits geschlossen.",
    "La session d'affichage PDF est déjà fermée.",
    "La sesión de visualización PDF ya está cerrada.",
    "A sessão de visualização de PDF já está fechada.",
    "PDF 查看会话已关闭。",
    "PDF 表示セッションは既に閉じられています。",
];
const T_PDF_WORKER_DIED: L8 = [
    "PDF rendering thread terminated unexpectedly.",
    "Поток рендеринга PDF неожиданно завершился.",
    "PDF-Rendering-Thread wurde unerwartet beendet.",
    "Le thread de rendu PDF s'est arrêté de manière inattendue.",
    "El hilo de renderizado PDF finalizó inesperadamente.",
    "A thread de renderização de PDF foi encerrada inesperadamente.",
    "PDF 渲染线程意外终止。",
    "PDF レンダリングスレッドが予期せず終了しました。",
];
const T_PDF_RENDER_TIMEOUT: L8 = [
    "PDF page rendering timed out.",
    "Превышено время рендеринга страницы PDF.",
    "Zeitüberschreitung beim Rendern der PDF-Seite.",
    "Délai de rendu de la page PDF dépassé.",
    "Se agotó el tiempo de renderizado de la página PDF.",
    "Tempo limite excedido ao renderizar a página PDF.",
    "PDF 页面渲染超时。",
    "PDF ページのレンダリングがタイムアウトしました。",
];
const T_PDF_OPEN_CANCELLED: L8 = [
    "PDF open operation was cancelled.",
    "Операция открытия PDF отменена.",
    "Öffnen der PDF-Datei wurde abgebrochen.",
    "L'ouverture du PDF a été annulée.",
    "Se canceló la apertura del PDF.",
    "A abertura do PDF foi cancelada.",
    "PDF 打开操作已取消。",
    "PDF を開く操作はキャンセルされました。",
];
const T_PDF_WINRT_UNAVAIL: L8 = [
    "Windows.Data.Pdf component is unavailable on this system. Zero-disk PDF viewing is not possible; use an external copy only at your own risk.",
    "Компонент Windows.Data.Pdf недоступен на этой системе. Просмотр PDF без записи на диск невозможен; используйте внешнюю копию только на свой риск.",
    "Komponente Windows.Data.Pdf auf diesem System nicht verfügbar. PDF-Ansicht ohne Festplattenzugriff nicht möglich; externe Kopie nur auf eigenes Risiko.",
    "Le composant Windows.Data.Pdf est indisponible sur ce système. L'affichage PDF sans écriture disque est impossible ; utilisez une copie externe à vos propres risques.",
    "El componente Windows.Data.Pdf no está disponible en este sistema. No es posible ver PDF sin escritura en disco; use una copia externa bajo su responsabilidad.",
    "O componente Windows.Data.Pdf não está disponível neste sistema. A visualização de PDF sem gravação em disco não é possível; use uma cópia externa por sua conta e risco.",
    "此系统缺少 Windows.Data.Pdf 组件。无法在零磁盘写入模式下查看 PDF；如需使用外部副本请自行承担风险。",
    "このシステムでは Windows.Data.Pdf を利用できません。ディスク書き込みなしの PDF 表示は不可能です（外部コピーの利用は自己責任となります）。",
];
const T_PDF_LOAD_START: L8 = [
    "Windows.Data.Pdf failed to start loading the PDF from protected memory.",
    "Windows.Data.Pdf не смог начать загрузку PDF из защищённой памяти.",
    "Windows.Data.Pdf konnte das Laden aus dem geschützten Speicher nicht starten.",
    "Windows.Data.Pdf n'a pas pu démarrer le chargement depuis la mémoire protégée.",
    "Windows.Data.Pdf no pudo iniciar la carga del PDF desde la memoria protegida.",
    "Windows.Data.Pdf falhou ao iniciar o carregamento do PDF da memória protegida.",
    "Windows.Data.Pdf 无法从受保护内存启动 PDF 加载。",
    "Windows.Data.Pdf が保護メモリからの PDF 読み込みを開始できませんでした。",
];
const T_PDF_REJECTED: L8 = [
    "PDF document was rejected by the Windows system renderer (invalid or password-protected PDF).",
    "PDF-документ отклонён системным рендерером Windows (некорректный PDF или защищён паролем).",
    "PDF-Dokument wurde vom Windows-Renderer abgelehnt (ungültige oder passwortgeschützte PDF-Datei).",
    "Document PDF rejeté par le moteur Windows (PDF invalide ou protégé par mot de passe).",
    "El renderizador de Windows rechazó el documento PDF (PDF no válido o protegido con contraseña).",
    "Documento PDF rejeitado pelo renderizador do Windows (PDF inválido ou protegido por senha).",
    "Windows 系统渲染器拒绝了该 PDF 文档（PDF 无效或受密码保护）。",
    "Windows 標準レンダラーが PDF を拒否しました（破損またはパスワード保護された PDF）。",
];
const T_PDF_NO_PAGES: L8 = [
    "PDF document contains no pages.",
    "PDF-документ не содержит страниц.",
    "Das PDF-Dokument enthält keine Seiten.",
    "Le document PDF ne contient aucune page.",
    "El documento PDF no contiene páginas.",
    "O documento PDF não contém páginas.",
    "PDF 文档不包含任何页面。",
    "PDF ドキュメントにページがありません。",
];
const T_PDF_RENDER_START: L8 = [
    "Failed to start rendering PDF page.",
    "Не удалось запустить рендеринг страницы PDF.",
    "Rendern der PDF-Seite konnte nicht gestartet werden.",
    "Impossible de démarrer le rendu de la page PDF.",
    "No se pudo iniciar el renderizado de la página PDF.",
    "Falha ao iniciar a renderização da página PDF.",
    "无法启动 PDF 页面渲染。",
    "PDF ページのレンダリングを開始できませんでした。",
];
const T_PDF_RENDER_FINISH: L8 = [
    "Failed to complete PDF page rendering.",
    "Ошибка завершения рендеринга страницы PDF.",
    "Fehler beim Abschließen des PDF-Seitenrenderings.",
    "Échec de finalisation du rendu de la page PDF.",
    "Error al finalizar el renderizado de la página PDF.",
    "Erro ao concluir a renderização da página PDF.",
    "完成 PDF 页面渲染时出错。",
    "PDF ページのレンダリング完了時にエラーが発生しました。",
];
const T_PDF_RENDER_OPTS: L8 = [
    "Failed to create Windows.Data.Pdf render options.",
    "Не удалось создать параметры рендеринга Windows.Data.Pdf.",
    "Windows.Data.Pdf-Renderoptionen konnten nicht erstellt werden.",
    "Impossible de créer les options de rendu Windows.Data.Pdf.",
    "No se pudieron crear las opciones de renderizado de Windows.Data.Pdf.",
    "Falha ao criar opções de renderização do Windows.Data.Pdf.",
    "无法创建 Windows.Data.Pdf 渲染选项。",
    "Windows.Data.Pdf のレンダリング設定を作成できませんでした。",
];
const T_PDF_CREATE_STREAM: L8 = [
    "Failed to create WinRT InMemoryRandomAccessStream.",
    "Не удалось создать WinRT InMemoryRandomAccessStream.",
    "WinRT InMemoryRandomAccessStream konnte nicht erstellt werden.",
    "Impossible de créer WinRT InMemoryRandomAccessStream.",
    "No se pudo crear WinRT InMemoryRandomAccessStream.",
    "Falha ao criar WinRT InMemoryRandomAccessStream.",
    "无法创建 WinRT InMemoryRandomAccessStream。",
    "WinRT InMemoryRandomAccessStream を作成できませんでした。",
];
const T_PDF_GET_BUF_FAC: L8 = [
    "Failed to acquire Windows.Storage.Streams.Buffer.",
    "Не удалось получить Windows.Storage.Streams.Buffer.",
    "Windows.Storage.Streams.Buffer konnte nicht abgerufen werden.",
    "Impossible d'obtenir Windows.Storage.Streams.Buffer.",
    "No se pudo obtener Windows.Storage.Streams.Buffer.",
    "Falha ao obter Windows.Storage.Streams.Buffer.",
    "无法获取 Windows.Storage.Streams.Buffer。",
    "Windows.Storage.Streams.Buffer を取得できませんでした。",
];
const T_PDF_ALLOC_BUF: L8 = [
    "Failed to allocate WinRT IBuffer in RAM.",
    "Не удалось выделить WinRT IBuffer в RAM.",
    "WinRT IBuffer konnte nicht im RAM zugewiesen werden.",
    "Impossible d'allouer WinRT IBuffer en RAM.",
    "No se pudo asignar WinRT IBuffer en RAM.",
    "Falha ao alocar WinRT IBuffer na RAM.",
    "无法在内存中分配 WinRT IBuffer。",
    "RAM 上に WinRT IBuffer を確保できませんでした。",
];
const T_PDF_TOO_LARGE_BUF: L8 = [
    "PDF file is too large for the WinRT buffer.",
    "PDF-файл слишком велик для WinRT буфера.",
    "PDF-Datei ist zu groß für den WinRT-Puffer.",
    "Le fichier PDF est trop volumineux pour le tampon WinRT.",
    "El archivo PDF es demasiado grande para el búfer WinRT.",
    "O arquivo PDF é grande demais para o buffer WinRT.",
    "PDF 文件过大，超出 WinRT 缓冲区限制。",
    "PDF ファイルが WinRT バッファの上限を超えています。",
];
const T_PDF_BUF_ACCESS: L8 = [
    "Failed to access WinRT IBuffer memory.",
    "Ошибка доступа к памяти WinRT IBuffer.",
    "Fehler beim Speicherzugriff auf WinRT IBuffer.",
    "Erreur d'accès mémoire à WinRT IBuffer.",
    "Error de acceso a la memoria de WinRT IBuffer.",
    "Erro ao acessar a memória do WinRT IBuffer.",
    "访问 WinRT IBuffer 内存失败。",
    "WinRT IBuffer メモリへのアクセスに失敗しました。",
];
const T_PDF_BUF_LEN: L8 = [
    "Failed to set WinRT IBuffer length.",
    "Ошибка установки длины WinRT IBuffer.",
    "Länge von WinRT IBuffer konnte nicht gesetzt werden.",
    "Impossible de définir la longueur de WinRT IBuffer.",
    "Error al establecer la longitud de WinRT IBuffer.",
    "Erro ao definir o comprimento do WinRT IBuffer.",
    "设置 WinRT IBuffer 长度失败。",
    "WinRT IBuffer の長さ設定に失敗しました。",
];
const T_PDF_WRITE_STREAM: L8 = [
    "Failed to write PDF into WinRT stream.",
    "Ошибка записи PDF в WinRT-поток.",
    "Fehler beim Schreiben des PDF in den WinRT-Stream.",
    "Erreur d'écriture du PDF dans le flux WinRT.",
    "Error al escribir el PDF en el flujo WinRT.",
    "Erro ao gravar o PDF no fluxo WinRT.",
    "向 WinRT 流写入 PDF 数据失败。",
    "WinRT ストリームへの PDF 書き込みに失敗しました。",
];
const T_PDF_EMPTY_IMG_STREAM: L8 = [
    "PDF renderer returned an empty image stream.",
    "Рендерер PDF вернул пустой поток изображения.",
    "PDF-Renderer gab einen leeren Bildstream zurück.",
    "Le moteur PDF a renvoyé un flux d'image vide.",
    "El renderizador PDF devolvió un flujo de imagen vacío.",
    "O renderizador de PDF retornou um fluxo de imagem vazio.",
    "PDF 渲染器返回了空的图像流。",
    "PDF レンダラーが空の画像ストリームを返しました。",
];
const T_PDF_PAGE_64MB: L8 = [
    "Rendered PDF page image exceeds the safe memory limit (64 MB).",
    "Изображение страницы PDF превышает безопасный лимит памяти (64 МБ).",
    "Gerenderte PDF-Seite überschreitet das sichere Speicherlimit (64 MB).",
    "L'image de la page PDF dépasse la limite mémoire de sécurité (64 Mo).",
    "La imagen de la página PDF supera el límite seguro de memoria (64 MB).",
    "A imagem da página PDF excede o limite seguro de memória (64 MB).",
    "渲染后的 PDF 页面图像超出安全内存上限（64 MB）。",
    "レンダリングされた PDF ページ画像が安全なメモリ上限（64 MB）を超えています。",
];
const T_PDF_PAGE_LIMIT: L8 = [
    "Rendered PDF page image exceeds the allowed size.",
    "Изображение страницы PDF превышает допустимый размер.",
    "Gerenderte PDF-Seite überschreitet die zulässige Größe.",
    "L'image de la page PDF dépasse la taille autorisée.",
    "La imagen de la página PDF supera el tamaño permitido.",
    "A imagem da página PDF excede o tamanho permitido.",
    "渲染后的 PDF 页面图像超出允许大小。",
    "レンダリングされた PDF ページ画像が許容サイズを超えています。",
];
const T_PDF_READ_RENDERED: L8 = [
    "Failed to read rendered PDF page.",
    "Ошибка чтения отрендеренной страницы PDF.",
    "Fehler beim Lesen der gerenderten PDF-Seite.",
    "Erreur de lecture de la page PDF rendue.",
    "Error al leer la página PDF renderizada.",
    "Erro ao ler a página PDF renderizada.",
    "读取已渲染的 PDF 页面失败。",
    "レンダリング済み PDF ページの読み取りに失敗しました。",
];
const T_PDF_ZERO_LEN: L8 = [
    "Rendered PDF page has zero length.",
    "Отрендеренная страница PDF имеет нулевую длину.",
    "Die gerenderte PDF-Seite hat die Länge Null.",
    "La page PDF rendue a une longueur nulle.",
    "La página PDF renderizada tiene longitud cero.",
    "A página PDF renderizada tem comprimento zero.",
    "已渲染的 PDF 页面长度为零。",
    "レンダリングされた PDF ページの長さが 0 です。",
];
const T_PDF_READ_PIXELS: L8 = [
    "Failed to read PDF page pixels.",
    "Не удалось прочитать пиксели страницы PDF.",
    "Pixel der PDF-Seite konnten nicht gelesen werden.",
    "Impossible de lire les pixels de la page PDF.",
    "No se pudieron leer los píxeles de la página PDF.",
    "Falha ao ler os pixels da página PDF.",
    "无法读取 PDF 页面像素。",
    "PDF ページのピクセルを読み取れませんでした。",
];
const T_PDF_SEEK_STREAM: L8 = [
    "WinRT stream seek error.",
    "Ошибка позиционирования WinRT-потока.",
    "Fehler beim Positionieren des WinRT-Streams.",
    "Erreur de positionnement du flux WinRT.",
    "Error al posicionar el flujo WinRT.",
    "Erro ao posicionar o fluxo WinRT.",
    "WinRT 流定位失败。",
    "WinRT ストリームのシークに失敗しました。",
];
const T_PDF_WINRT_CANCELLED: L8 = [
    "WinRT operation was cancelled.",
    "Операция WinRT отменена.",
    "WinRT-Vorgang wurde abgebrochen.",
    "L'opération WinRT a été annulée.",
    "La operación WinRT fue cancelada.",
    "A operação WinRT foi cancelada.",
    "WinRT 操作已取消。",
    "WinRT 操作がキャンセルされました。",
];
const T_PDF_WINRT_TIMEOUT: L8 = [
    "WinRT operation timed out.",
    "Превышено время ожидания WinRT-операции.",
    "Zeitüberschreitung beim WinRT-Vorgang.",
    "Délai d'attente de l'opération WinRT dépassé.",
    "Se agotó el tiempo de espera de la operación WinRT.",
    "Tempo limite excedido na operação WinRT.",
    "WinRT 操作超时。",
    "WinRT 操作がタイムアウトしました。",
];

#[must_use]
pub const fn pdf_err_no_combase(lang: Lang) -> &'static str {
    pick(lang, T_PDF_NO_COMBASE)
}
#[must_use]
pub const fn pdf_err_hstring_overflow(lang: Lang) -> &'static str {
    pick(lang, T_PDF_HSTRING_OVF)
}
#[must_use]
pub const fn pdf_err_spawn_thread(lang: Lang) -> &'static str {
    pick(lang, T_PDF_SPAWN_ERR)
}
#[must_use]
pub const fn pdf_err_init_timeout(lang: Lang) -> &'static str {
    pick(lang, T_PDF_INIT_TIMEOUT)
}
#[must_use]
pub const fn pdf_err_session_closed(lang: Lang) -> &'static str {
    pick(lang, T_PDF_SESSION_CLOSED)
}
#[must_use]
pub const fn pdf_err_worker_died(lang: Lang) -> &'static str {
    pick(lang, T_PDF_WORKER_DIED)
}
#[must_use]
pub const fn pdf_err_render_timeout(lang: Lang) -> &'static str {
    pick(lang, T_PDF_RENDER_TIMEOUT)
}
#[must_use]
pub const fn pdf_err_open_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_PDF_OPEN_CANCELLED)
}
#[must_use]
pub const fn pdf_err_winrt_unavailable(lang: Lang) -> &'static str {
    pick(lang, T_PDF_WINRT_UNAVAIL)
}
#[must_use]
pub const fn pdf_err_load_start(lang: Lang) -> &'static str {
    pick(lang, T_PDF_LOAD_START)
}
#[must_use]
pub const fn pdf_err_rejected(lang: Lang) -> &'static str {
    pick(lang, T_PDF_REJECTED)
}
#[must_use]
pub const fn pdf_err_no_pages(lang: Lang) -> &'static str {
    pick(lang, T_PDF_NO_PAGES)
}
#[must_use]
pub const fn pdf_err_render_start(lang: Lang) -> &'static str {
    pick(lang, T_PDF_RENDER_START)
}
#[must_use]
pub const fn pdf_err_render_finish(lang: Lang) -> &'static str {
    pick(lang, T_PDF_RENDER_FINISH)
}
#[must_use]
pub const fn pdf_err_render_options(lang: Lang) -> &'static str {
    pick(lang, T_PDF_RENDER_OPTS)
}
#[must_use]
pub const fn pdf_err_create_stream(lang: Lang) -> &'static str {
    pick(lang, T_PDF_CREATE_STREAM)
}
#[must_use]
pub const fn pdf_err_get_buffer_factory(lang: Lang) -> &'static str {
    pick(lang, T_PDF_GET_BUF_FAC)
}
#[must_use]
pub const fn pdf_err_alloc_buffer(lang: Lang) -> &'static str {
    pick(lang, T_PDF_ALLOC_BUF)
}
#[must_use]
pub const fn pdf_err_too_large_buffer(lang: Lang) -> &'static str {
    pick(lang, T_PDF_TOO_LARGE_BUF)
}
#[must_use]
pub const fn pdf_err_buffer_access(lang: Lang) -> &'static str {
    pick(lang, T_PDF_BUF_ACCESS)
}
#[must_use]
pub const fn pdf_err_buffer_len(lang: Lang) -> &'static str {
    pick(lang, T_PDF_BUF_LEN)
}
#[must_use]
pub const fn pdf_err_write_stream(lang: Lang) -> &'static str {
    pick(lang, T_PDF_WRITE_STREAM)
}
#[must_use]
pub const fn pdf_err_empty_image_stream(lang: Lang) -> &'static str {
    pick(lang, T_PDF_EMPTY_IMG_STREAM)
}
#[must_use]
pub const fn pdf_err_page_exceeds_64mb(lang: Lang) -> &'static str {
    pick(lang, T_PDF_PAGE_64MB)
}
#[must_use]
pub const fn pdf_err_page_exceeds_limit(lang: Lang) -> &'static str {
    pick(lang, T_PDF_PAGE_LIMIT)
}
#[must_use]
pub const fn pdf_err_read_rendered(lang: Lang) -> &'static str {
    pick(lang, T_PDF_READ_RENDERED)
}
#[must_use]
pub const fn pdf_err_zero_len(lang: Lang) -> &'static str {
    pick(lang, T_PDF_ZERO_LEN)
}
#[must_use]
pub const fn pdf_err_read_pixels(lang: Lang) -> &'static str {
    pick(lang, T_PDF_READ_PIXELS)
}
#[must_use]
pub const fn pdf_err_seek_stream(lang: Lang) -> &'static str {
    pick(lang, T_PDF_SEEK_STREAM)
}
#[must_use]
pub const fn pdf_err_winrt_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_PDF_WINRT_CANCELLED)
}
#[must_use]
pub const fn pdf_err_winrt_timeout(lang: Lang) -> &'static str {
    pick(lang, T_PDF_WINRT_TIMEOUT)
}

#[must_use]
pub fn pdf_err_missing_sym(sym: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Built-in PDF renderer unavailable on this Windows version (missing {sym})."),
        Lang::Ru => format!("Встроенный рендерер PDF недоступен на данной версии Windows (нет {sym})."),
        Lang::De => format!("Integrierter PDF-Renderer auf dieser Windows-Version nicht verfügbar ({sym} fehlt)."),
        Lang::Fr => format!("Moteur PDF intégré indisponible sur cette version de Windows ({sym} manquant)."),
        Lang::Es => format!("Renderizador PDF no disponible en esta versión de Windows (falta {sym})."),
        Lang::PtBr => format!("Renderizador de PDF indisponível nesta versão do Windows (falta {sym})."),
        Lang::ZhCn => format!("此 Windows 版本不支持内置 PDF 渲染器（缺少 {sym}）。"),
        Lang::Ja => format!("この Windows バージョンでは内蔵 PDF レンダラーを利用できません（{sym} がありません）。"),
    }
}

#[must_use]
pub fn pdf_err_hstring(hr: i32, lang: Lang) -> String {
    let code = hr.cast_unsigned();
    match lang {
        Lang::En => format!("Failed to create WinRT HSTRING (code 0x{code:08X})."),
        Lang::Ru => format!("Ошибка создания строки WinRT HSTRING (код 0x{code:08X})."),
        Lang::De => format!("Fehler beim Erstellen von WinRT HSTRING (Code 0x{code:08X})."),
        Lang::Fr => format!("Erreur de création de WinRT HSTRING (code 0x{code:08X})."),
        Lang::Es => format!("Error al crear la cadena WinRT HSTRING (código 0x{code:08X})."),
        Lang::PtBr => format!("Erro ao criar string WinRT HSTRING (código 0x{code:08X})."),
        Lang::ZhCn => format!("创建 WinRT HSTRING 字符串失败（代码 0x{code:08X}）。"),
        Lang::Ja => format!("WinRT HSTRING の作成に失敗しました（コード 0x{code:08X}）。"),
    }
}

#[must_use]
pub fn pdf_err_async_info(hr: i32, lang: Lang) -> String {
    let code = hr.cast_unsigned();
    match lang {
        Lang::En => format!("WinRT AsyncInfo status error (code 0x{code:08X})."),
        Lang::Ru => format!("Ошибка состояния WinRT AsyncInfo (код 0x{code:08X})."),
        Lang::De => format!("Statusfehler bei WinRT AsyncInfo (Code 0x{code:08X})."),
        Lang::Fr => format!("Erreur d'état WinRT AsyncInfo (code 0x{code:08X})."),
        Lang::Es => format!("Error de estado de WinRT AsyncInfo (código 0x{code:08X})."),
        Lang::PtBr => format!("Erro de estado do WinRT AsyncInfo (código 0x{code:08X})."),
        Lang::ZhCn => format!("WinRT AsyncInfo 状态错误（代码 0x{code:08X}）。"),
        Lang::Ja => format!("WinRT AsyncInfo ステータスエラー（コード 0x{code:08X}）。"),
    }
}

#[must_use]
pub fn pdf_err_op(err_code: i32, lang: Lang) -> String {
    let code = err_code.cast_unsigned();
    match lang {
        Lang::En => format!("WinRT PDF operation error (code 0x{code:08X})."),
        Lang::Ru => format!("Ошибка операции WinRT PDF (код 0x{code:08X})."),
        Lang::De => format!("Fehler bei WinRT-PDF-Vorgang (Code 0x{code:08X})."),
        Lang::Fr => format!("Erreur d'opération WinRT PDF (code 0x{code:08X})."),
        Lang::Es => format!("Error en la operación WinRT PDF (código 0x{code:08X})."),
        Lang::PtBr => format!("Erro na operação WinRT PDF (código 0x{code:08X})."),
        Lang::ZhCn => format!("WinRT PDF 操作失败（代码 0x{code:08X}）。"),
        Lang::Ja => format!("WinRT PDF 操作エラー（コード 0x{code:08X}）。"),
    }
}

#[must_use]
pub fn pdf_err_ro_init_mta(hr: i32, lang: Lang) -> String {
    let code = hr.cast_unsigned();
    match lang {
        Lang::En => format!("Failed to initialize Windows Runtime (MTA) for PDF: 0x{code:08X}."),
        Lang::Ru => {
            format!("Не удалось инициализировать Windows Runtime (MTA) для PDF: 0x{code:08X}.")
        }
        Lang::De => format!(
            "Windows Runtime (MTA) für PDF konnte nicht initialisiert werden: 0x{code:08X}."
        ),
        Lang::Fr => {
            format!("Impossible d'initialiser Windows Runtime (MTA) pour PDF : 0x{code:08X}.")
        }
        Lang::Es => format!("No se pudo inicializar Windows Runtime (MTA) para PDF: 0x{code:08X}."),
        Lang::PtBr => format!("Falha ao inicializar Windows Runtime (MTA) para PDF: 0x{code:08X}."),
        Lang::ZhCn => format!("无法为 PDF 初始化 Windows Runtime (MTA)：0x{code:08X}。"),
        Lang::Ja => format!("PDF 用 Windows Runtime (MTA) の初期化に失敗しました: 0x{code:08X}。"),
    }
}

#[must_use]
pub fn pdf_err_open_failed(msg: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Failed to open PDF in memory (file may be damaged or password-protected): {msg}"),
        Lang::Ru => format!("Не удалось открыть PDF в памяти (возможно, файл повреждён или защищён внутренним паролем PDF): {msg}"),
        Lang::De => format!("PDF konnte im Speicher nicht geöffnet werden (Datei beschädigt oder passwortgeschützt): {msg}"),
        Lang::Fr => format!("Impossible d'ouvrir le PDF en mémoire (fichier corrompu ou protégé par mot de passe) : {msg}"),
        Lang::Es => format!("No se pudo abrir el PDF en memoria (archivo dañado o protegido con contraseña): {msg}"),
        Lang::PtBr => format!("Falha ao abrir PDF na memória (arquivo corrompido ou protegido por senha): {msg}"),
        Lang::ZhCn => format!("无法在内存中打开 PDF（文件可能已损坏或受内部密码保护）：{msg}"),
        Lang::Ja => format!("メモリ上で PDF を開けませんでした（破損または内部パスワード保護の可能性）：{msg}"),
    }
}

#[must_use]
pub fn pdf_err_get_page(page_num: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Failed to obtain PDF page #{page_num}."),
        Lang::Ru => format!("Не удалось получить страницу PDF #{page_num}."),
        Lang::De => format!("PDF-Seite #{page_num} konnte nicht abgerufen werden."),
        Lang::Fr => format!("Impossible d'obtenir la page PDF n°{page_num}."),
        Lang::Es => format!("No se pudo obtener la página PDF #{page_num}."),
        Lang::PtBr => format!("Falha ao obter a página PDF #{page_num}."),
        Lang::ZhCn => format!("无法获取第 {page_num} 页 PDF。"),
        Lang::Ja => format!("PDF ページ #{page_num} を取得できませんでした。"),
    }
}

#[must_use]
pub fn pdf_err_get_iface(iface: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Failed to acquire WinRT interface {iface}."),
        Lang::Ru => format!("Не удалось получить интерфейс {iface}."),
        Lang::De => format!("WinRT-Schnittstelle {iface} konnte nicht abgerufen werden."),
        Lang::Fr => format!("Impossible d'obtenir l'interface WinRT {iface}."),
        Lang::Es => format!("No se pudo obtener la interfaz WinRT {iface}."),
        Lang::PtBr => format!("Falha ao obter a interface WinRT {iface}."),
        Lang::ZhCn => format!("无法获取 WinRT 接口 {iface}。"),
        Lang::Ja => format!("WinRT インターフェイス {iface} を取得できませんでした。"),
    }
}

// ---------------------------------------------------------------------------
// Section 6: `viewer_window.rs` banners, pills, context bar, dialogs & status
// ---------------------------------------------------------------------------

const T_WDA_FAILED_BANNER: L8 = [
    "WARNING: Windows rejected WDA_EXCLUDEFROMCAPTURE — screen capture protection is inactive!",
    "ВНИМАНИЕ: Windows отклонила WDA_EXCLUDEFROMCAPTURE — защита от снимков экрана не активна!",
    "WARNUNG: Windows hat WDA_EXCLUDEFROMCAPTURE abgelehnt — Bildschirmschutz inaktiv!",
    "ATTENTION : Windows a rejeté WDA_EXCLUDEFROMCAPTURE — la protection anti-capture est inactive !",
    "ADVERTENCIA: Windows rechazó WDA_EXCLUDEFROMCAPTURE — la protección contra capturas está inactiva.",
    "AVISO: o Windows rejeitou WDA_EXCLUDEFROMCAPTURE — a proteção contra captura de tela está inativa!",
    "警告：Windows 拒绝了 WDA_EXCLUDEFROMCAPTURE — 屏幕防截屏保护未激活！",
    "警告：Windows が WDA_EXCLUDEFROMCAPTURE を拒否しました — 画面キャプチャ保護が無効です！",
];
const T_WDA_FS_REVERT: L8 = [
    "WARNING: Windows rejected WDA_EXCLUDEFROMCAPTURE after entering fullscreen — reverted to windowed mode!",
    "ВНИМАНИЕ: Windows отклонила WDA_EXCLUDEFROMCAPTURE после перехода в полноэкранный режим — выполнен возврат в оконный режим!",
    "WARNUNG: Windows hat WDA_EXCLUDEFROMCAPTURE im Vollbild abgelehnt — Rückkehr in den Fenstermodus!",
    "ATTENTION : Windows a rejeté WDA_EXCLUDEFROMCAPTURE en plein écran — retour en mode fenêtré !",
    "ADVERTENCIA: Windows rechazó WDA_EXCLUDEFROMCAPTURE en pantalla completa — se volvió al modo ventana.",
    "AVISO: o Windows rejeitou WDA_EXCLUDEFROMCAPTURE em tela cheia — retornando ao modo janela!",
    "警告：进入全屏后 Windows 拒绝了 WDA_EXCLUDEFROMCAPTURE — 已自动退回窗口模式！",
    "警告：全画面移行後に Windows が WDA_EXCLUDEFROMCAPTURE を拒否したためウィンドウ表示に戻しました！",
];
const T_WDA_DISPLAY_MODE: L8 = [
    "WARNING: Windows rejected WDA_EXCLUDEFROMCAPTURE after changing display mode!",
    "ВНИМАНИЕ: Windows отклонила WDA_EXCLUDEFROMCAPTURE после смены режима экрана!",
    "WARNUNG: Windows hat WDA_EXCLUDEFROMCAPTURE nach Wechsel des Anzeigemodus abgelehnt!",
    "ATTENTION : Windows a rejeté WDA_EXCLUDEFROMCAPTURE après changement de mode d'affichage !",
    "ADVERTENCIA: Windows rechazó WDA_EXCLUDEFROMCAPTURE tras cambiar el modo de pantalla.",
    "AVISO: o Windows rejeitou WDA_EXCLUDEFROMCAPTURE após alterar o modo de exibição!",
    "警告：切换显示模式后 Windows 拒绝了 WDA_EXCLUDEFROMCAPTURE！",
    "警告：表示モード変更後に Windows が WDA_EXCLUDEFROMCAPTURE を拒否しました！",
];
const T_PILL_PLAIN: L8 = [
    "Plain",
    "Открытый",
    "Unverschl.",
    "Non chiffré",
    "Sin cifrar",
    "Sem cifra",
    "未加密",
    "平文",
];
const T_PILL_TFS1_NO_MAC: L8 = [
    "TFS1 no MAC",
    "TFS1 без MAC",
    "TFS1 o. MAC",
    "TFS1 sans MAC",
    "TFS1 sin MAC",
    "TFS1 sem MAC",
    "TFS1 无 MAC",
    "TFS1 MACなし",
];
const T_PILL_NO_MAC: L8 = [
    "No MAC",
    "Без MAC",
    "Ohne MAC",
    "Sans MAC",
    "Sin MAC",
    "Sem MAC",
    "无 MAC",
    "MACなし",
];
const T_ERR_CREATE_WINDOW: L8 = [
    "Failed to create the Windows Secure Viewer window.",
    "Не удалось создать окно безопасного просмотра Windows.",
    "Windows-Fenster für den sicheren Betrachter konnte nicht erstellt werden.",
    "Impossible de créer la fenêtre Windows de la visionneuse sécurisée.",
    "No se pudo crear la ventana de Windows del visor seguro.",
    "Falha ao criar a janela do Windows para o visualizador seguro.",
    "无法创建 Windows 安全查看器窗口。",
    "Windows 安全ビューアーウィンドウを作成できませんでした。",
];
const T_BANNER_NEW_RAM_TXT: L8 = [
    "New .txt in RAM (VirtualLock, 0 bytes on disk). Ctrl+G — password generator, Ctrl+S — save atomically to TFS2.",
    "Новый .txt в RAM (VirtualLock, 0 байт на диске). Ctrl+G — генератор паролей, Ctrl+S — атомарно сохранить в TFS2.",
    "Neue .txt im RAM (VirtualLock, 0 Bytes auf Datenträger). Strg+G — Passwortgenerator, Strg+S — atomar als TFS2 speichern.",
    "Nouveau .txt en RAM (VirtualLock, 0 octet sur disque). Ctrl+G — générateur, Ctrl+S — enregistrer atomiquement en TFS2.",
    "Nuevo .txt en RAM (VirtualLock, 0 bytes en disco). Ctrl+G — generador de contraseñas, Ctrl+S — guardar atómicamente en TFS2.",
    "Novo .txt na RAM (VirtualLock, 0 bytes em disco). Ctrl+G — gerador de senhas, Ctrl+S — salvar atomicamente em TFS2.",
    "内存中的新建 .txt（VirtualLock，磁盘 0 字节）。Ctrl+G — 密码生成器，Ctrl+S — 原子保存为 TFS2。",
    "RAM 上の新規 .txt（VirtualLock・ディスク 0 バイト）。Ctrl+G — パスワード生成、Ctrl+S — TFS2 へアトミック保存。",
];
const T_BANNER_NEW_RAM_VLOCK_EXH: L8 = [
    "New .txt in RAM (0 bytes on disk) • Warning: Windows VirtualLock quota exhausted (using Zeroizing RAM).",
    "Новый .txt в RAM (0 байт на диске) • Внимание: квота VirtualLock Windows исчерпана (используется Zeroizing RAM).",
    "Neue .txt im RAM (0 Bytes auf Datenträger) • Warnung: Windows-VirtualLock-Kontingent erschöpft (Zeroizing RAM aktiv).",
    "Nouveau .txt en RAM (0 octet sur disque) • Attention : quota VirtualLock épuisé (RAM Zeroizing utilisée).",
    "Nuevo .txt en RAM (0 bytes en disco) • Aviso: cuota VirtualLock agotada (usando RAM Zeroizing).",
    "Novo .txt na RAM (0 bytes em disco) • Aviso: cota VirtualLock esgotada (usando RAM Zeroizing).",
    "内存中的新建 .txt（磁盘 0 字节）• 警告：Windows VirtualLock 配额已耗尽（正在使用 Zeroizing RAM）。",
    "RAM 上の新規 .txt（ディスク 0 バイト）• 警告：Windows VirtualLock 上限超過（Zeroizing RAM を使用）。",
];
const T_BANNER_NEW_RAM_SHORT: L8 = [
    "New .txt in RAM (0 bytes on disk)",
    "Новый .txt в RAM (0 байт на диске)",
    "Neue .txt im RAM (0 Bytes auf Datenträger)",
    "Nouveau .txt en RAM (0 octet sur disque)",
    "Nuevo .txt en RAM (0 bytes en disco)",
    "Novo .txt na RAM (0 bytes em disco)",
    "内存中的新建 .txt（磁盘 0 字节）",
    "RAM 上の新規 .txt（ディスク 0 バイト）",
];
const T_BANNER_EDIT_ENABLED: L8 = [
    "Secure edit mode enabled (RAM + VirtualLock). Ctrl+G — password generator, Ctrl+S — save to TFS2.",
    "Безопасный режим редактирования включён (RAM + VirtualLock). Ctrl+G — генератор паролей, Ctrl+S — сохранить в TFS2.",
    "Sicherer Bearbeitungsmodus aktiv (RAM + VirtualLock). Strg+G — Passwortgenerator, Strg+S — als TFS2 speichern.",
    "Mode édition sécurisé activé (RAM + VirtualLock). Ctrl+G — générateur, Ctrl+S — enregistrer en TFS2.",
    "Modo de edición seguro activado (RAM + VirtualLock). Ctrl+G — generador, Ctrl+S — guardar en TFS2.",
    "Modo de edição seguro ativado (RAM + VirtualLock). Ctrl+G — gerador de senhas, Ctrl+S — salvar em TFS2.",
    "已启用安全编辑模式（RAM + VirtualLock）。Ctrl+G — 密码生成器，Ctrl+S — 保存为 TFS2。",
    "安全な編集モードが有効（RAM + VirtualLock）。Ctrl+G — パスワード生成、Ctrl+S — TFS2 保存。",
];
const T_BANNER_READ_ONLY: L8 = [
    "Read-only mode.",
    "Режим только для чтения.",
    "Schreibgeschützter Modus.",
    "Mode lecture seule.",
    "Modo de solo lectura.",
    "Modo somente leitura.",
    "只读模式。",
    "読み取り専用モード。",
];
const T_BANNER_DECRYPTING: L8 = [
    "Decrypting into protected RAM...",
    "Расшифровка в защищённую оперативную память...",
    "Entschlüsselung in geschützten RAM...",
    "Déchiffrement en RAM protégée...",
    "Descifrando en RAM protegida...",
    "Descriptografando na RAM protegida...",
    "正在解密至受保护内存...",
    "保護 RAM へ復号中...",
];
const T_OFF_ZIP: L8 = [
    "Office document ZIP container error.",
    "Ошибка ZIP-контейнера документа Office.",
    "ZIP-Containerfehler im Office-Dokument.",
    "Erreur du conteneur ZIP du document Office.",
    "Error en el contenedor ZIP del documento Office.",
    "Erro no contêiner ZIP do documento Office.",
    "Office 文档 ZIP 容器错误。",
    "Office ドキュメントの ZIP コンテナエラー。",
];
const T_OFF_MISSING: L8 = [
    "Office document parse error: required part is missing.",
    "Ошибка разбора документа Office: отсутствует обязательная часть.",
    "Office-Dokumentfehler: erforderlicher Bestandteil fehlt.",
    "Erreur d'analyse du document Office : partie obligatoire manquante.",
    "Error al analizar el documento Office: falta una parte obligatoria.",
    "Erro ao analisar documento Office: parte obrigatória ausente.",
    "解析 Office 文档失败：缺少必需部件。",
    "Office ドキュメント解析エラー：必須パーツが欠落しています。",
];
const T_OFF_XXE: L8 = [
    "Office document rejected by security policy (forbidden DTD/XXE XML declaration).",
    "Документ Office отклонён защитой безопасности (запрещённая DTD/XXE декларация XML).",
    "Office-Dokument aus Sicherheitsgründen abgelehnt (verbotene DTD/XXE-XML-Deklaration).",
    "Document Office rejeté par sécurité (déclaration XML DTD/XXE interdite).",
    "Documento Office rechazado por seguridad (declaración XML DTD/XXE prohibida).",
    "Documento Office rejeitado por segurança (declaração XML DTD/XXE proibida).",
    "安全策略拒绝了该 Office 文档（禁止的 XML DTD/XXE 声明）。",
    "セキュリティ制限により Office ドキュメントを拒否しました（禁止された DTD/XXE XML 宣言）。",
];
const T_OFF_LIMIT: L8 = [
    "Office document rejected by security policy: XML size, node, or attribute limit exceeded.",
    "Документ Office отклонён защитой безопасности: превышен лимит размера, узлов или атрибутов XML.",
    "Office-Dokument aus Sicherheitsgründen abgelehnt: Limit für XML-Größe, Knoten oder Attribute überschritten.",
    "Document Office rejeté par sécurité : limite de taille, de nœuds ou d'attributs XML dépassée.",
    "Documento Office rechazado por seguridad: se superó el límite de tamaño, nodos o atributos XML.",
    "Documento Office rejeitado por segurança: limite de tamanho, nós ou atributos XML excedido.",
    "安全策略拒绝了该 Office 文档：超出 XML 大小、节点或属性限制。",
    "セキュリティ制限により Office ドキュメントを拒否しました：XML サイズ・ノード・属性上限を超過。",
];
const T_OFF_UTF8: L8 = [
    "Office document parse error: corrupted UTF-8 encoding in XML.",
    "Ошибка разбора документа Office: повреждена кодировка UTF-8 в XML.",
    "Office-Dokumentfehler: beschädigte UTF-8-Kodierung im XML.",
    "Erreur d'analyse du document Office : encodage UTF-8 corrompu dans le XML.",
    "Error al analizar el documento Office: codificación UTF-8 dañada en XML.",
    "Erro ao analisar documento Office: codificação UTF-8 corrompida no XML.",
    "解析 Office 文档失败：XML 中的 UTF-8 编码已损坏。",
    "Office ドキュメント解析エラー：XML の UTF-8 エンコーディングが破損しています。",
];
const T_OFF_XML: L8 = [
    "Office document parse error: malformed XML document structure.",
    "Ошибка разбора документа Office: повреждена структура XML-документа.",
    "Office-Dokumentfehler: beschädigte XML-Dokumentstruktur.",
    "Erreur d'analyse du document Office : structure XML endommagée.",
    "Error al analizar el documento Office: estructura XML dañada.",
    "Erro ao analisar documento Office: estrutura XML corrompida.",
    "解析 Office 文档失败：XML 文档结构已损坏。",
    "Office ドキュメント解析エラー：XML 構造が破損しています。",
];
const T_ERR_NESTED_ZIP_BLOCKED: L8 = [
    "Nested ZIP archives inside an open archive are blocked by security policy.",
    "Вложенные ZIP-архивы внутри открытого архива заблокированы политикой безопасности.",
    "Verschachtelte ZIP-Archive innerhalb eines geöffneten Archivs sind aus Sicherheitsgründen gesperrt.",
    "Les archives ZIP imbriquées dans une archive ouverte sont bloquées par la politique de sécurité.",
    "Los archivos ZIP anidados dentro de un archivo comprimido abierto están bloqueados por la política de seguridad.",
    "Arquivos ZIP aninhados dentro de um arquivo compactado aberto são bloqueados pela política de segurança.",
    "安全策略禁止在已打开的压缩包内直接展开嵌套 ZIP。",
    "セキュリティポリシーにより、開いているアーカイブ内の入れ子 ZIP はブロックされています。",
];
const T_ERR_OPEN_IN_EXPLORER: L8 = [
    "Open this archive via \"Secure RAM Explorer\" to browse all files in streaming mode.",
    "Откройте этот архив через «Защищённый проводник в RAM» для потокового просмотра всех файлов.",
    "Öffnen Sie dieses Archiv im „Sicheren RAM-Explorer“, um alle Dateien per Streaming anzuzeigen.",
    "Ouvrez cette archive via « Explorateur sécurisé en RAM » pour parcourir tous les fichiers en flux.",
    "Abra este archivo comprimido mediante «Explorador seguro en RAM» para explorar todos los archivos en flujo.",
    "Abra este arquivo compactado pelo \"Explorador seguro na RAM\" para explorar todos os arquivos em fluxo.",
    "请通过“安全内存资源管理器”打开此压缩包，以流式浏览所有文件。",
    "すべてのファイルをストリーミング表示するには「安全な RAM エクスプローラー」から開いてください。",
];
const T_BANNER_SOS_TFS1: L8 = [
    "SendOtherSocials TFS1 format (no MAC integrity check): viewing ZIP archive in RAM • 0 bytes on disk.",
    "Формат SendOtherSocials TFS1 (без проверки целостности MAC): просмотр ZIP-архива в RAM • 0 байт на диске.",
    "SendOtherSocials-TFS1-Format (ohne MAC-Integritätsprüfung): ZIP-Ansicht im RAM • 0 Bytes auf Datenträger.",
    "Format SendOtherSocials TFS1 (sans vérification MAC) : aperçu ZIP en RAM • 0 octet sur disque.",
    "Formato SendOtherSocials TFS1 (sin verificación MAC): vista de ZIP en RAM • 0 bytes en disco.",
    "Formato SendOtherSocials TFS1 (sem verificação MAC): visualização ZIP na RAM • 0 bytes em disco.",
    "SendOtherSocials TFS1 格式（无 MAC 完整性校验）：在内存中查看 ZIP 压缩包 • 磁盘 0 字节。",
    "SendOtherSocials TFS1 形式（MAC 検証なし）：RAM 上で ZIP 表示 • ディスク 0 バイト。",
];
const T_BANNER_LEGACY_TFS1: L8 = [
    "Legacy TFS1 format (no MAC integrity check): read-only mode. Saving text will prompt to re-save into authenticated TFS2.",
    "Устаревший формат TFS1 (без проверки целостности MAC): режим только для чтения. При сохранении текста будет предложено пересохранить в защищённый TFS2.",
    "Veraltetes TFS1-Format (ohne MAC-Prüfung): schreibgeschützt. Beim Speichern wird ein Wechsel zu authentifiziertem TFS2 angeboten.",
    "Format TFS1 hérité (sans vérification MAC) : lecture seule. L'enregistrement proposera de passer au format authentifié TFS2.",
    "Formato TFS1 heredado (sin verificación MAC): solo lectura. Al guardar se ofrecerá migrar a TFS2 autenticado.",
    "Formato TFS1 legado (sem verificação MAC): somente leitura. Ao salvar será oferecida a conversão para TFS2 autenticado.",
    "旧版 TFS1 格式（无 MAC 完整性校验）：只读模式。保存文本时将提示转存为受认证的 TFS2。",
    "旧式 TFS1 形式（MAC 検証なし）：読み取り専用。保存時に認証付き TFS2 への再保存を確認します。",
];
const T_BANNER_WDA_MAC_SHORT: L8 = [
    "Screen protection active • MAC/AEAD verified",
    "Защита экрана активна • MAC/AEAD подтверждён",
    "Bildschirmschutz aktiv • MAC/AEAD bestätigt",
    "Protection écran active • MAC/AEAD vérifié",
    "Protección de pantalla activa • MAC/AEAD verificado",
    "Proteção de tela ativa • MAC/AEAD verificado",
    "防截屏保护已激活 • MAC/AEAD 校验通过",
    "画面保護有効 • MAC/AEAD 検証済み",
];
const T_BANNER_SSP1_OK: L8 = [
    "Screen capture protection active • SendOtherSocials SSP1 (ML-KEM + AES-256-GCM) verified • 0 bytes on disk.",
    "Защита от захвата экрана активна • SendOtherSocials SSP1 (ML-KEM + AES-256-GCM) подтверждён • 0 байт на диске.",
    "Bildschirmschutz aktiv • SendOtherSocials SSP1 (ML-KEM + AES-256-GCM) bestätigt • 0 Bytes auf Datenträger.",
    "Protection anti-capture active • SendOtherSocials SSP1 (ML-KEM + AES-256-GCM) vérifié • 0 octet sur disque.",
    "Protección contra capturas activa • SendOtherSocials SSP1 (ML-KEM + AES-256-GCM) verificado • 0 bytes en disco.",
    "Proteção contra captura ativa • SendOtherSocials SSP1 (ML-KEM + AES-256-GCM) verificado • 0 bytes em disco.",
    "防截屏保护已激活 • SendOtherSocials SSP1 (ML-KEM + AES-256-GCM) 校验通过 • 磁盘 0 字节。",
    "画面キャプチャ保護有効 • SendOtherSocials SSP1 (ML-KEM + AES-256-GCM) 検証済み • ディスク 0 バイト。",
];
const T_BANNER_AGE_OK: L8 = [
    "Screen capture protection active • age-encryption.org/v1 (AEAD) verified • 0 bytes on disk.",
    "Защита от захвата экрана активна • age-encryption.org/v1 (AEAD) подтверждён • 0 байт на диске.",
    "Bildschirmschutz aktiv • age-encryption.org/v1 (AEAD) bestätigt • 0 Bytes auf Datenträger.",
    "Protection anti-capture active • age-encryption.org/v1 (AEAD) vérifié • 0 octet sur disque.",
    "Protección contra capturas activa • age-encryption.org/v1 (AEAD) verificado • 0 bytes en disco.",
    "Proteção contra captura ativa • age-encryption.org/v1 (AEAD) verificado • 0 bytes em disco.",
    "防截屏保护已激活 • age-encryption.org/v1 (AEAD) 校验通过 • 磁盘 0 字节。",
    "画面キャプチャ保護有効 • age-encryption.org/v1 (AEAD) 検証済み • ディスク 0 バイト。",
];
const T_BANNER_TFS2_VLOCK_LIM: L8 = [
    "Screen protection active • TFS2 MAC verified • VirtualLock limited by Windows quota (using Zeroizing RAM).",
    "Защита экрана активна • TFS2 MAC подтверждён • VirtualLock ограничен квотой Windows (используется Zeroizing RAM).",
    "Bildschirmschutz aktiv • TFS2-MAC bestätigt • VirtualLock durch Windows-Kontingent begrenzt (Zeroizing RAM aktiv).",
    "Protection écran active • MAC TFS2 vérifié • VirtualLock limité par le quota Windows (RAM Zeroizing).",
    "Protección de pantalla activa • MAC TFS2 verificado • VirtualLock limitado por cuota Windows (RAM Zeroizing).",
    "Proteção de tela ativa • MAC TFS2 verificado • VirtualLock limitado pela cota Windows (RAM Zeroizing).",
    "防截屏保护已激活 • TFS2 MAC 校验通过 • VirtualLock 受 Windows 配额限制（使用 Zeroizing RAM）。",
    "画面保護有効 • TFS2 MAC 検証済み • VirtualLock 上限により Zeroizing RAM を使用。",
];
const T_BANNER_MEDIA_STREAM_VLOCK: L8 = [
    "Screen protection active • Streaming playback in RAM (<= 2 MiB VirtualLock) • TFS2 MAC verified • 0 bytes on disk.",
    "Защита экрана активна • Потоковое воспроизведение в RAM (<= 2 МиБ VirtualLock) • TFS2 MAC подтверждён • 0 байт на диске.",
    "Bildschirmschutz aktiv • RAM-Streaming (<= 2 MiB VirtualLock) • TFS2-MAC bestätigt • 0 Bytes auf Datenträger.",
    "Protection écran active • Lecture en flux RAM (<= 2 Mio VirtualLock) • MAC TFS2 vérifié • 0 octet sur disque.",
    "Protección de pantalla activa • Reproducción en flujo RAM (<= 2 MiB VirtualLock) • MAC TFS2 verificado • 0 bytes en disco.",
    "Proteção de tela ativa • Reprodução em fluxo RAM (<= 2 MiB VirtualLock) • MAC TFS2 verificado • 0 bytes em disco.",
    "防截屏保护已激活 • 内存流式播放（<= 2 MiB VirtualLock）• TFS2 MAC 校验通过 • 磁盘 0 字节。",
    "画面保護有効 • RAM ストリーミング再生（<= 2 MiB VirtualLock）• TFS2 MAC 検証済み • ディスク 0 バイト。",
];
const T_BANNER_MEDIA_STREAM_NOVLOCK: L8 = [
    "Screen protection active • Streaming playback in RAM (VirtualLock limited by quota) • TFS2 MAC verified • 0 bytes on disk.",
    "Защита экрана активна • Потоковое воспроизведение в RAM (VirtualLock ограничен квотой) • TFS2 MAC подтверждён • 0 байт на диске.",
    "Bildschirmschutz aktiv • RAM-Streaming (VirtualLock durch Kontingent begrenzt) • TFS2-MAC bestätigt • 0 Bytes auf Datenträger.",
    "Protection écran active • Lecture en flux RAM (VirtualLock limité) • MAC TFS2 vérifié • 0 octet sur disque.",
    "Protección de pantalla activa • Flujo RAM (VirtualLock limitado por cuota) • MAC TFS2 verificado • 0 bytes en disco.",
    "Proteção de tela ativa • Fluxo RAM (VirtualLock limitado pela cota) • MAC TFS2 verificado • 0 bytes em disco.",
    "防截屏保护已激活 • 内存流式播放（VirtualLock 受配额限制）• TFS2 MAC 校验通过 • 磁盘 0 字节。",
    "画面保護有効 • RAM ストリーミング再生（VirtualLock 上限超過）• TFS2 MAC 検証済み • ディスク 0 バイト。",
];
const T_BANNER_MEDIA_RAM_OK: L8 = [
    "Screen capture protection active • TFS2 MAC verified • Media in Zeroizing/VirtualLock RAM • 0 bytes on disk.",
    "Защита от захвата экрана активна • TFS2 MAC подтверждён • Медиа в Zeroizing/VirtualLock RAM • 0 байт на диске.",
    "Bildschirmschutz aktiv • TFS2-MAC bestätigt • Medien im Zeroizing/VirtualLock-RAM • 0 Bytes auf Datenträger.",
    "Protection anti-capture active • MAC TFS2 vérifié • Média en RAM Zeroizing/VirtualLock • 0 octet sur disque.",
    "Protección contra capturas activa • MAC TFS2 verificado • Multimedia en RAM Zeroizing/VirtualLock • 0 bytes en disco.",
    "Proteção contra captura ativa • MAC TFS2 verificado • Mídia na RAM Zeroizing/VirtualLock • 0 bytes em disco.",
    "防截屏保护已激活 • TFS2 MAC 校验通过 • 媒体位于 Zeroizing/VirtualLock 内存 • 磁盘 0 字节。",
    "画面キャプチャ保護有効 • TFS2 MAC 検証済み • メディアは Zeroizing/VirtualLock RAM • ディスク 0 バイト。",
];
const T_BANNER_TFS2_OK: L8 = [
    "Screen capture protection active • TFS2 MAC verified • Zeroizing/VirtualLock RAM • 0 bytes on disk.",
    "Защита от захвата экрана активна • TFS2 MAC подтверждён • Память Zeroizing/VirtualLock • 0 байт на диске.",
    "Bildschirmschutz aktiv • TFS2-MAC bestätigt • Zeroizing/VirtualLock-RAM • 0 Bytes auf Datenträger.",
    "Protection anti-capture active • MAC TFS2 vérifié • RAM Zeroizing/VirtualLock • 0 octet sur disque.",
    "Protección contra capturas activa • MAC TFS2 verificado • RAM Zeroizing/VirtualLock • 0 bytes en disco.",
    "Proteção contra captura ativa • MAC TFS2 verificado • RAM Zeroizing/VirtualLock • 0 bytes em disco.",
    "防截屏保护已激活 • TFS2 MAC 校验通过 • Zeroizing/VirtualLock 内存 • 磁盘 0 字节。",
    "画面キャプチャ保護有効 • TFS2 MAC 検証済み • Zeroizing/VirtualLock RAM • ディスク 0 バイト。",
];
const T_TFS1_OPEN_TITLE: L8 = [
    "Legacy TFS1 format without MAC",
    "Устаревший формат TFS1 без MAC",
    "Veraltetes TFS1-Format ohne MAC",
    "Format TFS1 hérité sans MAC",
    "Formato TFS1 heredado sin MAC",
    "Formato TFS1 legado sem MAC",
    "无 MAC 的旧版 TFS1 格式",
    "MAC なしの旧式 TFS1 形式",
];
const T_TFS1_OPEN_BODY: L8 = [
    "This file uses the legacy TFS1 format without MAC integrity verification (undetected tampering is possible).\n\nOpen it in Secure Viewer in RAM?",
    "Файл использует устаревший формат TFS1 без проверки целостности MAC (возможна подмена данных без обнаружения).\n\nОткрыть его в защищённом просмотрщике в RAM?",
    "Diese Datei nutzt das veraltete TFS1-Format ohne MAC-Integritätsprüfung (unbemerkte Manipulation möglich).\n\nIm sicheren Betrachter im RAM öffnen?",
    "Ce fichier utilise le format TFS1 hérité sans vérification MAC (une altération non détectée est possible).\n\nL'ouvrir dans la visionneuse sécurisée en RAM ?",
    "Este archivo usa el formato TFS1 heredado sin verificación MAC (posible alteración no detectada).\n\n¿Abrirlo en el visor seguro en RAM?",
    "Este arquivo usa o formato TFS1 legado sem verificação MAC (possível adulteração não detectada).\n\nAbri-lo no visualizador seguro na RAM?",
    "此文件使用无 MAC 完整性校验的旧版 TFS1 格式（数据篡改无法被检测）。\n\n是否在内存安全查看器中打开？",
    "このファイルは MAC 検証のない旧式 TFS1 形式です（改ざんを検出できません）。\n\nRAM の安全ビューアーで開きますか？",
];
const T_ERR_SSP1_UNLOCK: L8 = [
    "To open a .ssp (SendOtherSocials SSP1) file, first unlock your .ssbk key vault in the \"SOS Companion\" window.",
    "Для открытия файла .ssp (SendOtherSocials SSP1) сначала разблокируйте хранилище ключей .ssbk в окне «Компаньон SOS».",
    "Um eine .ssp-Datei (SendOtherSocials SSP1) zu öffnen, entsperren Sie zuerst den .ssbk-Schlüsseltresor im Fenster „SOS-Begleiter“.",
    "Pour ouvrir un fichier .ssp (SendOtherSocials SSP1), déverrouillez d'abord le coffre .ssbk dans la fenêtre « Compagnon SOS ».",
    "Para abrir un archivo .ssp (SendOtherSocials SSP1), desbloquee primero su bóveda .ssbk en «Asistente SOS».",
    "Para abrir um arquivo .ssp (SendOtherSocials SSP1), desbloqueie primeiro o cofre .ssbk na janela \"Parceiro SOS\".",
    "要打开 .ssp（SendOtherSocials SSP1）文件，请先在“SOS 助手”窗口中解锁 .ssbk 密钥库。",
    ".ssp（SendOtherSocials SSP1）ファイルを開くには、先に「SOS 連携」ウィンドウで .ssbk 鍵保管庫をロック解除してください。",
];
const T_ZIP_VIEW_SHORT: L8 = [
    "Viewing from ZIP in RAM",
    "Просмотр из ZIP в RAM",
    "Ansicht aus ZIP im RAM",
    "Aperçu depuis ZIP en RAM",
    "Vista desde ZIP en RAM",
    "Visualização de ZIP na RAM",
    "正在内存中查看 ZIP 条目",
    "RAM 上の ZIP 項目を表示中",
];
const T_ZIP_RETURNED: L8 = [
    "File memory wiped (0 bytes residual) • Returned to ZIP archive contents.",
    "Память файла очищена (0 байт остатка) • Возврат к содержимому ZIP-архива.",
    "Dateispeicher gelöscht (0 Bytes Rest) • Zurück zum ZIP-Archivinhalt.",
    "Mémoire du fichier effacée (0 octet résiduel) • Retour au contenu de l'archive ZIP.",
    "Memoria del archivo borrada (0 bytes residuales) • Regreso al contenido del archivo ZIP.",
    "Memória do arquivo limpa (0 bytes residuais) • Retorno ao conteúdo do arquivo ZIP.",
    "文件内存已擦除（0 字节残留）• 已返回 ZIP 压缩包目录。",
    "ファイルのメモリを消去しました（残留 0 バイト）• ZIP アーカイブ一覧に戻りました。",
];
const T_TFS1_UPG_TITLE: L8 = [
    "Save from legacy TFS1 to TFS2",
    "Сохранение из устаревшего TFS1 в TFS2",
    "Von veraltetem TFS1 als TFS2 speichern",
    "Enregistrer du TFS1 hérité vers TFS2",
    "Guardar de TFS1 heredado a TFS2",
    "Salvar de TFS1 legado para TFS2",
    "从旧版 TFS1 转存为 TFS2",
    "旧式 TFS1 から TFS2 へ保存",
];
const T_TFS1_SAVE_CANCELLED: L8 = [
    "Save cancelled: the TFS1 file was not overwritten without confirming upgrade to TFS2.",
    "Сохранение отменено: файл TFS1 не был перезаписан без подтверждения перехода на TFS2.",
    "Speichern abgebrochen: TFS1-Datei wurde ohne Bestätigung des Wechsels auf TFS2 nicht überschrieben.",
    "Enregistrement annulé : le fichier TFS1 n'a pas été écrasé sans confirmation de migration vers TFS2.",
    "Guardado cancelado: no se sobrescribió el archivo TFS1 sin confirmar la actualización a TFS2.",
    "Salvamento cancelado: o arquivo TFS1 não foi sobrescrito sem confirmar a migração para TFS2.",
    "已取消保存：未经确认升级为 TFS2，未覆盖原 TFS1 文件。",
    "保存をキャンセルしました：TFS2 移行の確認なしに TFS1 ファイルは上書きされません。",
];
const T_COPY_EMPTY_CELL: L8 = [
    "Selected spreadsheet cell is empty.",
    "Выбранная ячейка таблицы пуста.",
    "Die ausgewählte Tabellenzelle ist leer.",
    "La cellule sélectionnée est vide.",
    "La celda seleccionada está vacía.",
    "A célula selecionada está vazia.",
    "所选表格单元格为空。",
    "選択されたセルは空です。",
];
const T_COPY_EMPTY_LINE: L8 = [
    "No text to copy on the current line.",
    "Нет текста для копирования в текущей строке.",
    "Kein Text zum Kopieren in der aktuellen Zeile.",
    "Aucun texte à copier sur la ligne actuelle.",
    "No hay texto para copiar en la línea actual.",
    "Não há texto para copiar na linha atual.",
    "当前行没有可复制的文本。",
    "現在の行にコピーするテキストがありません。",
];
const T_UNSAVED_TITLE: L8 = [
    "Unsaved changes",
    "Несохранённые изменения",
    "Ungespeicherte Änderungen",
    "Modifications non enregistrées",
    "Cambios sin guardar",
    "Alterações não salvas",
    "未保存的更改",
    "未保存の変更",
];
const T_UNSAVED_SWITCH: L8 = [
    "The current file has unsaved changes. Switch to another file without saving?",
    "В текущем файле есть несохранённые изменения. Переключиться на другой файл без сохранения?",
    "Die aktuelle Datei enthält ungespeicherte Änderungen. Ohne Speichern zu einer anderen Datei wechseln?",
    "Le fichier actuel contient des modifications non enregistrées. Changer de fichier sans enregistrer ?",
    "El archivo actual tiene cambios sin guardar. ¿Cambiar a otro archivo sin guardar?",
    "O arquivo atual tem alterações não salvas. Trocar para outro arquivo sem salvar?",
    "当前文件有未保存的更改。不保存而切换到其他文件吗？",
    "現在のファイルに未保存の変更があります。保存せずに別のファイルへ切り替えますか？",
];
const T_UNSAVED_CLOSE: L8 = [
    "The file has unsaved changes. Close the window and permanently wipe them from RAM?",
    "В файле есть несохранённые изменения. Закрыть окно и безвозвратно стереть их из RAM?",
    "Die Datei enthält ungespeicherte Änderungen. Fenster schließen und dauerhaft aus dem RAM löschen?",
    "Le fichier contient des modifications non enregistrées. Fermer la fenêtre et tout effacer de la RAM ?",
    "El archivo tiene cambios sin guardar. ¿Cerrar la ventana y borrarlos permanentemente de la RAM?",
    "O arquivo tem alterações não salvas. Fechar a janela e apagá-las permanentemente da RAM?",
    "文件中有未保存的更改。关闭窗口并从内存中永久擦除它们吗？",
    "ファイルに未保存の変更があります。ウィンドウを閉じて RAM から完全に消去しますか？",
];
const T_PWGEN_INSERTED: L8 = [
    "Generated password inserted into document (RAM + VirtualLock). Ctrl+S — save to TFS2.",
    "Сгенерированный пароль вставлен в документ (RAM + VirtualLock). Ctrl+S — сохранить в TFS2.",
    "Erzeugtes Passwort ins Dokument eingefügt (RAM + VirtualLock). Strg+S — als TFS2 speichern.",
    "Mot de passe généré inséré dans le document (RAM + VirtualLock). Ctrl+S — enregistrer en TFS2.",
    "Contraseña generada insertada en el documento (RAM + VirtualLock). Ctrl+S — guardar en TFS2.",
    "Senha gerada inserida no documento (RAM + VirtualLock). Ctrl+S — salvar em TFS2.",
    "生成的密码已插入文档（RAM + VirtualLock）。Ctrl+S — 保存为 TFS2。",
    "生成されたパスワードをドキュメントに挿入しました（RAM + VirtualLock）。Ctrl+S — TFS2 保存。",
];
const T_CLIP_CLEARED_MANUAL: L8 = [
    "Windows clipboard cleared.",
    "Буфер обмена Windows очищен.",
    "Windows-Zwischenablage geleert.",
    "Presse-papiers Windows vidé.",
    "Portapapeles de Windows limpiado.",
    "Área de transferência do Windows limpa.",
    "Windows 剪贴板已清空。",
    "Windows クリップボードを消去しました。",
];
const T_CLIP_BUSY_MANUAL: L8 = [
    "Clipboard is busy in another application — retry clearing or wait for auto-clear.",
    "Буфер обмена занят другой программой — повторите очистку или дождитесь автоочистки.",
    "Zwischenablage von anderem Programm belegt — erneut versuchen oder auf automatisches Leeren warten.",
    "Le presse-papiers est occupé par une autre application — réessayez ou attendez l'effacement auto.",
    "El portapapeles está ocupado por otra aplicación — reintente o espere el borrado automático.",
    "A área de transferência está ocupada por outro aplicativo — tente novamente ou aguarde a limpeza automática.",
    "剪贴板正被其他程序占用 — 请重试清空或等待自动清除。",
    "クリップボードは他のアプリが使用中です — 再試行するか自動消去をお待ちください。",
];

// Context bar button tables
const T_CTX_FIT_100: L8 = [
    "Fit / 100%",
    "По окну / 100%",
    "Einp. / 100%",
    "Ajust. / 100%",
    "Ajust. / 100%",
    "Ajust. / 100%",
    "适应 / 100%",
    "全体 / 100%",
];
const T_CTX_ROTATE_90: L8 = [
    "Rotate 90°",
    "Повернуть 90°",
    "Drehen 90°",
    "Pivoter 90°",
    "Girar 90°",
    "Girar 90°",
    "旋转 90°",
    "90° 回転",
];
const T_CTX_ZOOM_IN: L8 = [
    "Zoom +",
    "Масштаб +",
    "Zoom +",
    "Zoom +",
    "Zoom +",
    "Zoom +",
    "放大 +",
    "拡大 +",
];
const T_CTX_ZOOM_OUT: L8 = [
    "Zoom −",
    "Масштаб −",
    "Zoom −",
    "Zoom −",
    "Zoom −",
    "Zoom −",
    "缩小 −",
    "縮小 −",
];
const T_CTX_PREV_PAGE: L8 = [
    "‹ Page",
    "‹ Стр.",
    "‹ Seite",
    "‹ Page",
    "‹ Pág.",
    "‹ Pág.",
    "‹ 上一页",
    "‹ 前ページ",
];
const T_CTX_NEXT_PAGE: L8 = [
    "Page ›",
    "Стр. ›",
    "Seite ›",
    "Page ›",
    "Pág. ›",
    "Pág. ›",
    "下一页 ›",
    "次ページ ›",
];
const T_CTX_PREV_SHEET: L8 = [
    "‹ Sheet",
    "‹ Лист",
    "‹ Blatt",
    "‹ Feuille",
    "‹ Hoja",
    "‹ Plan.",
    "‹ 上一表",
    "‹ 前シート",
];
const T_CTX_NEXT_SHEET: L8 = [
    "Sheet ›",
    "Лист ›",
    "Blatt ›",
    "Feuille ›",
    "Hoja ›",
    "Plan. ›",
    "下一表 ›",
    "次シート ›",
];
const T_CTX_COPY_CELL: L8 = [
    "Copy cell",
    "Копир. ячейку",
    "Zelle kop.",
    "Copier cell.",
    "Copiar celda",
    "Copiar cél.",
    "复制单元格",
    "セルをコピー",
];
const T_CTX_PREV_SLIDE: L8 = [
    "‹ Slide",
    "‹ Слайд",
    "‹ Folie",
    "‹ Diapo",
    "‹ Diap.",
    "‹ Slide",
    "‹ 上一页",
    "‹ 前スライド",
];
const T_CTX_NEXT_SLIDE: L8 = [
    "Slide ›",
    "Слайд ›",
    "Folie ›",
    "Diapo ›",
    "Diap. ›",
    "Slide ›",
    "下一页 ›",
    "次スライド ›",
];
const T_CTX_NEXT_IMG: L8 = [
    "Next image",
    "След. рисунок",
    "Nächstes Bild",
    "Image suiv.",
    "Sig. imagen",
    "Próx. imagem",
    "下一张图",
    "次の画像",
];
const T_CTX_IMG_ONE: L8 = [
    "Image: 1/1",
    "Рисунок: 1/1",
    "Bild: 1/1",
    "Image : 1/1",
    "Imagen: 1/1",
    "Imagem: 1/1",
    "图像：1/1",
    "画像: 1/1",
];
const T_CTX_NO_IMGS: L8 = [
    "No images",
    "Без рисунков",
    "Keine Bilder",
    "Aucune image",
    "Sin imágenes",
    "Sem imagens",
    "无图像",
    "画像なし",
];
const T_CTX_OPEN_FILE: L8 = [
    "Open file",
    "Открыть файл",
    "Datei öffnen",
    "Ouvrir fichier",
    "Abrir archivo",
    "Abrir arquivo",
    "打开文件",
    "ファイルを開く",
];
const T_CTX_UNMUTE: L8 = [
    "Unmute",
    "Вкл. звук",
    "Ton ein",
    "Act. son",
    "Act. sonido",
    "Ativar som",
    "取消静音",
    "ミュート解除",
];
const T_CTX_MUTE: L8 = [
    "Mute",
    "Без звука",
    "Stumm",
    "Muet",
    "Silenciar",
    "Silenciar",
    "静音",
    "ミュート",
];
const T_CTX_WINDOWED: L8 = [
    "Windowed",
    "Оконный режим",
    "Fenstermodus",
    "Fenêtré",
    "Ventana",
    "Janela",
    "窗口模式",
    "ウィンドウ",
];
const T_CTX_FULLSCREEN: L8 = [
    "Fullscreen",
    "Полный экран",
    "Vollbild",
    "Plein écran",
    "Pant. compl.",
    "Tela cheia",
    "全屏",
    "全画面",
];
const T_META_MEDIA: L8 = [
    "Streaming render • Media Foundation in RAM",
    "Потоковый рендер • Media Foundation в RAM",
    "Streaming-Render • Media Foundation im RAM",
    "Rendu en flux • Media Foundation en RAM",
    "Renderizado en flujo • Media Foundation en RAM",
    "Renderização em fluxo • Media Foundation na RAM",
    "流式渲染 • 内存中的 Media Foundation",
    "ストリーミング描画 • RAM 上の Media Foundation",
];
const T_META_ZIP: L8 = [
    "Secure ZIP browsing in RAM",
    "Безопасный обзор ZIP в RAM",
    "Sichere ZIP-Ansicht im RAM",
    "Exploration ZIP sécurisée en RAM",
    "Exploración segura de ZIP en RAM",
    "Navegação segura de ZIP na RAM",
    "内存中的安全 ZIP 浏览",
    "RAM 上の安全な ZIP 閲覧",
];
const T_STATUS_MEDIA_UNLOADED: L8 = [
    "Media • Not loaded",
    "Медиа • Не загружено",
    "Medien • Nicht geladen",
    "Média • Non chargé",
    "Multimedia • No cargado",
    "Mídia • Não carregada",
    "媒体 • 未加载",
    "メディア • 未読込",
];

#[must_use]
pub const fn wda_failed_banner(lang: Lang) -> &'static str {
    pick(lang, T_WDA_FAILED_BANNER)
}
#[must_use]
pub const fn wda_failed_fullscreen_revert(lang: Lang) -> &'static str {
    pick(lang, T_WDA_FS_REVERT)
}
#[must_use]
pub const fn wda_failed_display_mode(lang: Lang) -> &'static str {
    pick(lang, T_WDA_DISPLAY_MODE)
}
#[must_use]
pub const fn pill_plain(lang: Lang) -> &'static str {
    pick(lang, T_PILL_PLAIN)
}
#[must_use]
pub const fn pill_tfs1_no_mac(lang: Lang) -> &'static str {
    pick(lang, T_PILL_TFS1_NO_MAC)
}
#[must_use]
pub const fn pill_no_mac(lang: Lang) -> &'static str {
    pick(lang, T_PILL_NO_MAC)
}
#[must_use]
pub const fn err_create_window(lang: Lang) -> &'static str {
    pick(lang, T_ERR_CREATE_WINDOW)
}
#[must_use]
pub const fn banner_new_ram_txt(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_NEW_RAM_TXT)
}
#[must_use]
pub const fn banner_new_ram_txt_vlock_exhausted(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_NEW_RAM_VLOCK_EXH)
}
#[must_use]
pub const fn banner_new_ram_txt_short(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_NEW_RAM_SHORT)
}
#[must_use]
pub const fn banner_edit_enabled(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_EDIT_ENABLED)
}
#[must_use]
pub const fn banner_read_only(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_READ_ONLY)
}
#[must_use]
pub const fn banner_decrypting(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_DECRYPTING)
}

#[must_use]
pub const fn format_office_error(err: &OfficeError, lang: Lang) -> &'static str {
    let table = match err {
        OfficeError::Zip(_) => T_OFF_ZIP,
        OfficeError::MissingPart { .. } => T_OFF_MISSING,
        OfficeError::UnsafeXmlDeclaration { .. } => T_OFF_XXE,
        OfficeError::ResourceLimitExceeded { .. } => T_OFF_LIMIT,
        OfficeError::InvalidUtf8 { .. } => T_OFF_UTF8,
        OfficeError::XmlParse { .. } => T_OFF_XML,
    };
    pick(lang, table)
}

#[must_use]
pub const fn err_nested_zip_blocked(lang: Lang) -> &'static str {
    pick(lang, T_ERR_NESTED_ZIP_BLOCKED)
}
#[must_use]
pub const fn err_open_in_explorer(lang: Lang) -> &'static str {
    pick(lang, T_ERR_OPEN_IN_EXPLORER)
}
#[must_use]
pub const fn banner_sos_tfs1(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_SOS_TFS1)
}
#[must_use]
pub const fn banner_legacy_tfs1(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_LEGACY_TFS1)
}
#[must_use]
pub const fn banner_wda_mac_ok_short(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_WDA_MAC_SHORT)
}
#[must_use]
pub const fn banner_ssp1_ok(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_SSP1_OK)
}
#[must_use]
pub const fn banner_age_ok(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_AGE_OK)
}
#[must_use]
pub const fn banner_tfs2_vlock_limited(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_TFS2_VLOCK_LIM)
}
#[must_use]
pub const fn banner_media_stream_vlock(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_MEDIA_STREAM_VLOCK)
}
#[must_use]
pub const fn banner_media_stream_no_vlock(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_MEDIA_STREAM_NOVLOCK)
}
#[must_use]
pub const fn banner_media_ram_ok(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_MEDIA_RAM_OK)
}
#[must_use]
pub const fn banner_tfs2_ok(lang: Lang) -> &'static str {
    pick(lang, T_BANNER_TFS2_OK)
}
#[must_use]
pub const fn tfs1_open_confirm_title(lang: Lang) -> &'static str {
    pick(lang, T_TFS1_OPEN_TITLE)
}
#[must_use]
pub const fn tfs1_open_confirm_body(lang: Lang) -> &'static str {
    pick(lang, T_TFS1_OPEN_BODY)
}
#[must_use]
pub const fn err_ssp1_unlock_companion(lang: Lang) -> &'static str {
    pick(lang, T_ERR_SSP1_UNLOCK)
}
#[must_use]
pub const fn zip_view_short(lang: Lang) -> &'static str {
    pick(lang, T_ZIP_VIEW_SHORT)
}
#[must_use]
pub const fn zip_returned_banner(lang: Lang) -> &'static str {
    pick(lang, T_ZIP_RETURNED)
}
#[must_use]
pub const fn tfs1_upgrade_title(lang: Lang) -> &'static str {
    pick(lang, T_TFS1_UPG_TITLE)
}
#[must_use]
pub const fn tfs1_save_cancelled(lang: Lang) -> &'static str {
    pick(lang, T_TFS1_SAVE_CANCELLED)
}
#[must_use]
pub const fn copy_empty_cell(lang: Lang) -> &'static str {
    pick(lang, T_COPY_EMPTY_CELL)
}
#[must_use]
pub const fn copy_empty_line(lang: Lang) -> &'static str {
    pick(lang, T_COPY_EMPTY_LINE)
}
#[must_use]
pub const fn unsaved_title(lang: Lang) -> &'static str {
    pick(lang, T_UNSAVED_TITLE)
}
#[must_use]
pub const fn unsaved_switch_body(lang: Lang) -> &'static str {
    pick(lang, T_UNSAVED_SWITCH)
}
#[must_use]
pub const fn unsaved_close_body(lang: Lang) -> &'static str {
    pick(lang, T_UNSAVED_CLOSE)
}
#[must_use]
pub const fn pwgen_inserted(lang: Lang) -> &'static str {
    pick(lang, T_PWGEN_INSERTED)
}
#[must_use]
pub const fn clip_cleared_manual(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_CLEARED_MANUAL)
}
#[must_use]
pub const fn clip_busy_manual(lang: Lang) -> &'static str {
    pick(lang, T_CLIP_BUSY_MANUAL)
}

#[must_use]
pub const fn ctx_fit_100(lang: Lang) -> &'static str {
    pick(lang, T_CTX_FIT_100)
}
#[must_use]
pub const fn ctx_rotate_90(lang: Lang) -> &'static str {
    pick(lang, T_CTX_ROTATE_90)
}
#[must_use]
pub const fn ctx_zoom_in(lang: Lang) -> &'static str {
    pick(lang, T_CTX_ZOOM_IN)
}
#[must_use]
pub const fn ctx_zoom_out(lang: Lang) -> &'static str {
    pick(lang, T_CTX_ZOOM_OUT)
}
#[must_use]
pub const fn ctx_prev_page(lang: Lang) -> &'static str {
    pick(lang, T_CTX_PREV_PAGE)
}
#[must_use]
pub const fn ctx_next_page(lang: Lang) -> &'static str {
    pick(lang, T_CTX_NEXT_PAGE)
}
#[must_use]
pub const fn ctx_prev_sheet(lang: Lang) -> &'static str {
    pick(lang, T_CTX_PREV_SHEET)
}
#[must_use]
pub const fn ctx_next_sheet(lang: Lang) -> &'static str {
    pick(lang, T_CTX_NEXT_SHEET)
}
#[must_use]
pub const fn ctx_copy_cell(lang: Lang) -> &'static str {
    pick(lang, T_CTX_COPY_CELL)
}
#[must_use]
pub const fn ctx_prev_slide(lang: Lang) -> &'static str {
    pick(lang, T_CTX_PREV_SLIDE)
}
#[must_use]
pub const fn ctx_next_slide(lang: Lang) -> &'static str {
    pick(lang, T_CTX_NEXT_SLIDE)
}
#[must_use]
pub const fn ctx_next_img(lang: Lang) -> &'static str {
    pick(lang, T_CTX_NEXT_IMG)
}
#[must_use]
pub const fn ctx_img_one(lang: Lang) -> &'static str {
    pick(lang, T_CTX_IMG_ONE)
}
#[must_use]
pub const fn ctx_no_imgs(lang: Lang) -> &'static str {
    pick(lang, T_CTX_NO_IMGS)
}
#[must_use]
pub const fn ctx_open_file(lang: Lang) -> &'static str {
    pick(lang, T_CTX_OPEN_FILE)
}
#[must_use]
pub const fn ctx_media_play(playing: bool, lang: Lang) -> &'static str {
    if playing {
        pick(lang, T_MF_PAUSE)
    } else {
        pick(lang, T_MF_PLAY)
    }
}
#[must_use]
pub const fn ctx_media_mute(muted: bool, lang: Lang) -> &'static str {
    if muted {
        pick(lang, T_CTX_UNMUTE)
    } else {
        pick(lang, T_CTX_MUTE)
    }
}
#[must_use]
pub const fn ctx_media_fullscreen(fullscreen: bool, lang: Lang) -> &'static str {
    if fullscreen {
        pick(lang, T_CTX_WINDOWED)
    } else {
        pick(lang, T_CTX_FULLSCREEN)
    }
}

const T_SPD_050: L8 = [
    "Speed: 0.5x",
    "Скор.: 0.5x",
    "Tempo: 0.5x",
    "Vit. : 0.5x",
    "Vel.: 0.5x",
    "Vel.: 0.5x",
    "倍速：0.5x",
    "速度: 0.5x",
];
const T_SPD_075: L8 = [
    "Speed: 0.75x",
    "Скор.: 0.75x",
    "Tempo: 0.75x",
    "Vit. : 0.75x",
    "Vel.: 0.75x",
    "Vel.: 0.75x",
    "倍速：0.75x",
    "速度: 0.75x",
];
const T_SPD_100: L8 = [
    "Speed: 1.0x",
    "Скор.: 1.0x",
    "Tempo: 1.0x",
    "Vit. : 1.0x",
    "Vel.: 1.0x",
    "Vel.: 1.0x",
    "倍速：1.0x",
    "速度: 1.0x",
];
const T_SPD_125: L8 = [
    "Speed: 1.25x",
    "Скор.: 1.25x",
    "Tempo: 1.25x",
    "Vit. : 1.25x",
    "Vel.: 1.25x",
    "Vel.: 1.25x",
    "倍速：1.25x",
    "速度: 1.25x",
];
const T_SPD_150: L8 = [
    "Speed: 1.5x",
    "Скор.: 1.5x",
    "Tempo: 1.5x",
    "Vit. : 1.5x",
    "Vel.: 1.5x",
    "Vel.: 1.5x",
    "倍速：1.5x",
    "速度: 1.5x",
];
const T_SPD_200: L8 = [
    "Speed: 2.0x",
    "Скор.: 2.0x",
    "Tempo: 2.0x",
    "Vit. : 2.0x",
    "Vel.: 2.0x",
    "Vel.: 2.0x",
    "倍速：2.0x",
    "速度: 2.0x",
];

#[must_use]
pub const fn ctx_media_speed(speed: PlaybackSpeed, lang: Lang) -> &'static str {
    let table = match speed {
        PlaybackSpeed::X0_50 => T_SPD_050,
        PlaybackSpeed::X0_75 => T_SPD_075,
        PlaybackSpeed::X1_00 => T_SPD_100,
        PlaybackSpeed::X1_25 => T_SPD_125,
        PlaybackSpeed::X1_50 => T_SPD_150,
        PlaybackSpeed::X2_00 => T_SPD_200,
    };
    pick(lang, table)
}

#[must_use]
pub const fn meta_media(lang: Lang) -> &'static str {
    pick(lang, T_META_MEDIA)
}
#[must_use]
pub const fn meta_zip(lang: Lang) -> &'static str {
    pick(lang, T_META_ZIP)
}
#[must_use]
pub const fn status_media_unloaded(lang: Lang) -> &'static str {
    pick(lang, T_STATUS_MEDIA_UNLOADED)
}

/// Static parts `(p1, p2, p4)` for exact-capacity `Zeroizing<String>` binary preview text.
#[must_use]
pub const fn binary_preview_parts(lang: Lang) -> (&'static str, &'static str, &'static str) {
    match lang {
        Lang::En => (
            "File \"",
            "\" decrypted into protected RAM (",
            ").\nBuilt-in preview is unavailable for this binary format; external apps are never launched.\nDisk footprint: 0 bytes.",
        ),
        Lang::Ru => (
            "Файл «",
            "» расшифрован в защищённую RAM (",
            ").\nВстроенный просмотр для данного двоичного формата недоступен; внешние программы никогда не запускаются.\nДисковый след: 0 байт.",
        ),
        Lang::De => (
            "Datei „",
            "“ in geschützten RAM entschlüsselt (",
            ").\nFür dieses Binärformat gibt es keine integrierte Vorschau; externe Programme werden nie gestartet.\nFestplattenspur: 0 Bytes.",
        ),
        Lang::Fr => (
            "Fichier « ",
            " » déchiffré en RAM protégée (",
            ").\nAucun aperçu intégré n'est disponible pour ce format binaire ; aucune application externe n'est jamais lancée.\nEmpreinte disque : 0 octet.",
        ),
        Lang::Es => (
            "Archivo «",
            "» descifrado en RAM protegida (",
            ").\nNo hay vista integrada para este formato binario; nunca se ejecutan programas externos.\nHuella en disco: 0 bytes.",
        ),
        Lang::PtBr => (
            "Arquivo \"",
            "\" descriptografado na RAM protegida (",
            ").\nA visualização integrada não está disponível para este formato binário; programas externos nunca são abertos.\nRastro em disco: 0 bytes.",
        ),
        Lang::ZhCn => (
            "文件“",
            "”已解密至受保护内存（",
            "）。\n此二进制格式暂不支持内置预览；程序绝不启动外部软件。\n磁盘痕迹：0 字节。",
        ),
        Lang::Ja => (
            "ファイル「",
            "」を保護 RAM へ復号しました（",
            "）。\nこのバイナリ形式の内蔵プレビューは利用できません。外部アプリは一切起動しません。\nディスク痕跡: 0 バイト。",
        ),
    }
}

/// Static parts `(p1, p2, p3)` for exact-capacity `Zeroizing<String>` ZIP-entry view banner.
#[must_use]
pub const fn zip_view_parts(lang: Lang) -> (&'static str, &'static str, &'static str) {
    match lang {
        Lang::En => (
            "Viewing from ZIP in RAM: \"",
            "\" (",
            ") • 0 bytes on disk.",
        ),
        Lang::Ru => ("Просмотр из ZIP в RAM: «", "» (", ") • 0 байт на диске."),
        Lang::De => (
            "Ansicht aus ZIP im RAM: „",
            "“ (",
            ") • 0 Bytes auf Datenträger.",
        ),
        Lang::Fr => (
            "Aperçu depuis ZIP en RAM : « ",
            " » (",
            ") • 0 octet sur disque.",
        ),
        Lang::Es => ("Vista desde ZIP en RAM: «", "» (", ") • 0 bytes en disco."),
        Lang::PtBr => (
            "Visualização de ZIP na RAM: \"",
            "\" (",
            ") • 0 bytes em disco.",
        ),
        Lang::ZhCn => ("内存中查看 ZIP 条目：“", "”（", "）• 磁盘 0 字节。"),
        Lang::Ja => (
            "RAM 上の ZIP から表示：「",
            "」（",
            "）• ディスク 0 バイト。",
        ),
    }
}

#[must_use]
pub fn format_tfs1_upgrade_body(display_name: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!(
            "File \"{display_name}\" uses the legacy TFS1 format without MAC integrity verification.\n\nSave changes in the authenticated TFS2 format (recommended)?"
        ),
        Lang::Ru => format!(
            "Файл «{display_name}» использует устаревший формат TFS1 без проверки целостности MAC.\n\nСохранить изменения в защищённый аутентифицированный формат TFS2 (рекомендуется)?"
        ),
        Lang::De => format!(
            "Die Datei „{display_name}“ nutzt das veraltete TFS1-Format ohne MAC-Integritätsprüfung.\n\nÄnderungen im authentifizierten TFS2-Format speichern (empfohlen)?"
        ),
        Lang::Fr => format!(
            "Le fichier « {display_name} » utilise le format TFS1 hérité sans vérification MAC.\n\nEnregistrer les modifications au format authentifié TFS2 (recommandé) ?"
        ),
        Lang::Es => format!(
            "El archivo «{display_name}» usa el formato TFS1 heredado sin verificación MAC.\n\n¿Guardar los cambios en el formato autenticado TFS2 (recomendado)?"
        ),
        Lang::PtBr => format!(
            "O arquivo \"{display_name}\" usa o formato TFS1 legado sem verificação MAC.\n\nSalvar alterações no formato autenticado TFS2 (recomendado)?"
        ),
        Lang::ZhCn => format!(
            "文件“{display_name}”使用无 MAC 完整性校验的旧版 TFS1 格式。\n\n是否将更改保存为受认证的 TFS2 格式（推荐）？"
        ),
        Lang::Ja => format!(
            "ファイル「{display_name}」は MAC 検証のない旧式 TFS1 形式です。\n\n変更を認証付き TFS2 形式で保存しますか（推奨）？"
        ),
    }
}

#[must_use]
pub fn format_saved_tfs2(encoding: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Changes atomically saved from RAM to TFS2 ({encoding}, 0 plaintext bytes on disk)."),
        Lang::Ru => format!("Изменения атомарно сохранены из RAM в TFS2 ({encoding}, 0 байт открытого текста на диске)."),
        Lang::De => format!("Änderungen atomar aus dem RAM als TFS2 gespeichert ({encoding}, 0 Klartext-Bytes auf Datenträger)."),
        Lang::Fr => format!("Modifications enregistrées atomiquement depuis la RAM en TFS2 ({encoding}, 0 octet en clair sur disque)."),
        Lang::Es => format!("Cambios guardados atómicamente desde RAM en TFS2 ({encoding}, 0 bytes en claro en disco)."),
        Lang::PtBr => format!("Alterações salvas atomicamente da RAM em TFS2 ({encoding}, 0 bytes em claro em disco)."),
        Lang::ZhCn => format!("更改已从内存原子保存为 TFS2（{encoding}，磁盘 0 字节明文）。"),
        Lang::Ja => format!("変更を RAM から TFS2 へアトミック保存しました（{encoding}、ディスク平文 0 バイト）。"),
    }
}

#[must_use]
pub fn format_save_failed(err: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Failed to save file: {err}"),
        Lang::Ru => format!("Не удалось сохранить файл: {err}"),
        Lang::De => format!("Datei konnte nicht gespeichert werden: {err}"),
        Lang::Fr => format!("Impossible d'enregistrer le fichier : {err}"),
        Lang::Es => format!("No se pudo guardar el archivo: {err}"),
        Lang::PtBr => format!("Falha ao salvar o arquivo: {err}"),
        Lang::ZhCn => format!("保存文件失败：{err}"),
        Lang::Ja => format!("ファイルの保存に失敗しました：{err}"),
    }
}

#[must_use]
pub fn format_copied_protected(clear_secs: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Copied to protected clipboard (no history or cloud sync). Auto-clear in {clear_secs} s."),
        Lang::Ru => format!("Скопировано в защищённый буфер обмена (без истории и облака). Автоочистка через {clear_secs} с."),
        Lang::De => format!("In geschützte Zwischenablage kopiert (ohne Verlauf/Cloud). Auto-Löschung in {clear_secs} s."),
        Lang::Fr => format!("Copié dans le presse-papiers protégé (sans historique ni cloud). Effacement auto dans {clear_secs} s."),
        Lang::Es => format!("Copiado al portapapeles protegido (sin historial ni nube). Borrado automático en {clear_secs} s."),
        Lang::PtBr => format!("Copiado para a área de transferência protegida (sem histórico ou nuvem). Limpeza automática em {clear_secs} s."),
        Lang::ZhCn => format!("已复制到受保护剪贴板（无历史与云同步）。{clear_secs} 秒后自动清除。"),
        Lang::Ja => format!("保護クリップボードにコピーしました（履歴・クラウド同期なし）。{clear_secs} 秒後に自動消去。"),
    }
}

#[must_use]
pub fn format_pwgen_copied(clear_secs: u64, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Password copied to protected clipboard (no history or cloud sync). Auto-clear in {clear_secs} s."),
        Lang::Ru => format!("Пароль скопирован в защищённый буфер обмена (без истории и облака). Автоочистка через {clear_secs} с."),
        Lang::De => format!("Passwort in geschützte Zwischenablage kopiert (ohne Verlauf/Cloud). Auto-Löschung in {clear_secs} s."),
        Lang::Fr => format!("Mot de passe copié dans le presse-papiers protégé (sans historique ni cloud). Effacement dans {clear_secs} s."),
        Lang::Es => format!("Contraseña copiada al portapapeles protegido (sin historial ni nube). Borrado automático en {clear_secs} s."),
        Lang::PtBr => format!("Senha copiada para a área de transferência protegida (sem histórico ou nuvem). Limpeza automática em {clear_secs} s."),
        Lang::ZhCn => format!("密码已复制到受保护剪贴板（无历史与云同步）。{clear_secs} 秒后自动清除。"),
        Lang::Ja => format!("パスワードを保護クリップボードにコピーしました（履歴・クラウド同期なし）。{clear_secs} 秒後に自動消去。"),
    }
}

#[must_use]
pub fn format_meta_image(w: u32, h: u32, zoom: &str, lang: Lang) -> String {
    match lang {
        Lang::En => format!("{w} × {h} px • {zoom} • DIB in RAM"),
        Lang::Ru => format!("{w} × {h} px • {zoom} • DIB в RAM"),
        Lang::De => format!("{w} × {h} px • {zoom} • DIB im RAM"),
        Lang::Fr | Lang::Es => format!("{w} × {h} px • {zoom} • DIB en RAM"),
        Lang::PtBr => format!("{w} × {h} px • {zoom} • DIB na RAM"),
        Lang::ZhCn => format!("{w} × {h} px • {zoom} • 内存 DIB"),
        Lang::Ja => format!("{w} × {h} px • {zoom} • RAM DIB"),
    }
}

#[must_use]
pub fn format_meta_pdf(cur_one_based: u32, cnt: u32, zoom: u32, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Page {cur_one_based} of {cnt} • {zoom}% • WinRT PDF Stream"),
        Lang::Ru => format!("Страница {cur_one_based} из {cnt} • {zoom}% • WinRT PDF Stream"),
        Lang::De => format!("Seite {cur_one_based} von {cnt} • {zoom}% • WinRT PDF Stream"),
        Lang::Fr => format!("Page {cur_one_based} sur {cnt} • {zoom}% • Flux PDF WinRT"),
        Lang::Es => format!("Página {cur_one_based} de {cnt} • {zoom}% • Flujo PDF WinRT"),
        Lang::PtBr => format!("Página {cur_one_based} de {cnt} • {zoom}% • Fluxo PDF WinRT"),
        Lang::ZhCn => format!("第 {cur_one_based}/{cnt} 页 • {zoom}% • WinRT PDF 流"),
        Lang::Ja => format!("ページ {cur_one_based}/{cnt} • {zoom}% • WinRT PDF ストリーム"),
    }
}

#[must_use]
pub fn format_meta_xlsx(cur_one_based: usize, cnt: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Sheet {cur_one_based}/{cnt} • Pure Rust Office XML"),
        Lang::Ru => format!("Лист {cur_one_based}/{cnt} • Чистый Rust Office XML"),
        Lang::De => format!("Blatt {cur_one_based}/{cnt} • Reines Rust Office XML"),
        Lang::Fr => format!("Feuille {cur_one_based}/{cnt} • Rust pur Office XML"),
        Lang::Es => format!("Hoja {cur_one_based}/{cnt} • Rust puro Office XML"),
        Lang::PtBr => format!("Planilha {cur_one_based}/{cnt} • Rust puro Office XML"),
        Lang::ZhCn => format!("工作表 {cur_one_based}/{cnt} • 纯 Rust Office XML"),
        Lang::Ja => format!("シート {cur_one_based}/{cnt} • 純 Rust Office XML"),
    }
}

#[must_use]
pub fn format_meta_pptx(cur_one_based: usize, cnt: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Slide {cur_one_based} of {cnt} • Pure Rust Office XML"),
        Lang::Ru => format!("Слайд {cur_one_based} из {cnt} • Чистый Rust Office XML"),
        Lang::De => format!("Folie {cur_one_based} von {cnt} • Reines Rust Office XML"),
        Lang::Fr => format!("Diapo {cur_one_based} sur {cnt} • Rust pur Office XML"),
        Lang::Es => format!("Diapositiva {cur_one_based} de {cnt} • Rust puro Office XML"),
        Lang::PtBr => format!("Slide {cur_one_based} de {cnt} • Rust puro Office XML"),
        Lang::ZhCn => format!("第 {cur_one_based}/{cnt} 张幻灯片 • 纯 Rust Office XML"),
        Lang::Ja => format!("スライド {cur_one_based}/{cnt} • 純 Rust Office XML"),
    }
}

#[must_use]
pub fn format_meta_docx(imgs: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!("Images: {imgs} • Pure Rust Office XML"),
        Lang::Ru => format!("Рисунков: {imgs} • Чистый Rust Office XML"),
        Lang::De => format!("Bilder: {imgs} • Reines Rust Office XML"),
        Lang::Fr => format!("Images : {imgs} • Rust pur Office XML"),
        Lang::Es => format!("Imágenes: {imgs} • Rust puro Office XML"),
        Lang::PtBr => format!("Imagens: {imgs} • Rust puro Office XML"),
        Lang::ZhCn => format!("图像：{imgs} • 纯 Rust Office XML"),
        Lang::Ja => format!("画像: {imgs} • 純 Rust Office XML"),
    }
}

#[must_use]
pub const fn xlsx_status_parts(lang: Lang) -> (&'static str, &'static str, &'static str) {
    match lang {
        Lang::En => ("XLSX • Sheet ", " \"", "\" • Cell "),
        Lang::Ru => ("XLSX • Лист ", " «", "» • Ячейка "),
        Lang::De => ("XLSX • Blatt ", " „", "“ • Zelle "),
        Lang::Fr => ("XLSX • Feuille ", " « ", " » • Cellule "),
        Lang::Es => ("XLSX • Hoja ", " «", "» • Celda "),
        Lang::PtBr => ("XLSX • Planilha ", " \"", "\" • Célula "),
        Lang::ZhCn => ("XLSX • 工作表 ", " “", "” • 单元格 "),
        Lang::Ja => ("XLSX • シート ", "「", "」• セル "),
    }
}

#[must_use]
pub const fn zip_status_parts(lang: Lang) -> (&'static str, &'static str) {
    match lang {
        Lang::En => ("ZIP archive • Files: ", " • Selected: "),
        Lang::Ru => ("ZIP-архив • Файлов: ", " • Выбран: "),
        Lang::De => ("ZIP-Archiv • Dateien: ", " • Ausgewählt: "),
        Lang::Fr => ("Archive ZIP • Fichiers : ", " • Sélectionné : "),
        Lang::Es => ("Archivo ZIP • Archivos: ", " • Seleccionado: "),
        Lang::PtBr => ("Arquivo ZIP • Arquivos: ", " • Selecionado: "),
        Lang::ZhCn => ("ZIP 压缩包 • 文件数：", " • 当前选中："),
        Lang::Ja => ("ZIP アーカイブ • ファイル数: ", " • 選択中: "),
    }
}

#[must_use]
pub fn format_media_status_line(
    snap: &MediaPlayerSnapshot,
    audio_hz: u32,
    pos: &str,
    dur: &str,
    lang: Lang,
) -> String {
    let kind_part = if snap.caps.has_video {
        let (vw, vh) = snap.video_dims;
        match lang {
            Lang::En | Lang::De => format!("Video {vw}×{vh}"),
            Lang::Ru => format!("Видео {vw}×{vh}"),
            Lang::Fr => format!("Vidéo {vw}×{vh}"),
            Lang::Es | Lang::PtBr => format!("Vídeo {vw}×{vh}"),
            Lang::ZhCn => format!("视频 {vw}×{vh}"),
            Lang::Ja => format!("映像 {vw}×{vh}"),
        }
    } else {
        match lang {
            Lang::En | Lang::De | Lang::Fr | Lang::Es => format!("Audio {audio_hz} Hz"),
            Lang::Ru => format!("Аудио {audio_hz} Гц"),
            Lang::PtBr => format!("Áudio {audio_hz} Hz"),
            Lang::ZhCn => format!("音频 {audio_hz} Hz"),
            Lang::Ja => format!("音声 {audio_hz} Hz"),
        }
    };
    let vol_part = if snap.muted {
        match lang {
            Lang::En => String::from("Muted"),
            Lang::Ru => String::from("Без звука"),
            Lang::De => String::from("Stumm"),
            Lang::Fr => String::from("Muet"),
            Lang::Es => String::from("Silencio"),
            Lang::PtBr => String::from("Mudo"),
            Lang::ZhCn => String::from("静音"),
            Lang::Ja => String::from("ミュート"),
        }
    } else {
        let vol_pct = snap.volume_pct;
        match lang {
            Lang::En | Lang::Fr | Lang::Es | Lang::PtBr => format!("Vol. {vol_pct}%"),
            Lang::Ru => format!("Громк. {vol_pct}%"),
            Lang::De => format!("Lautst. {vol_pct}%"),
            Lang::ZhCn | Lang::Ja => format!("音量 {vol_pct}%"),
        }
    };
    let src_part = match snap.source_kind {
        MediaSourceKind::RandomAccess => match lang {
            Lang::En => "RAM Stream",
            Lang::Ru => "Поток RAM",
            Lang::De => "RAM-Stream",
            Lang::Fr => "Flux RAM",
            Lang::Es => "Flujo RAM",
            Lang::PtBr => "Fluxo RAM",
            Lang::ZhCn => "RAM 流",
            Lang::Ja => "RAM ストリーム",
        },
        MediaSourceKind::LockedMemory => "ZIP RAM",
    };
    format!(
        "{kind_part} • {pos}/{dur} • {vol_part} • {} • {src_part}",
        snap.speed.label()
    )
}

#[must_use]
pub fn format_image_status(
    fmt_label: &str,
    w: u32,
    h: u32,
    zoom_label: &str,
    rot_deg: u16,
    anim: Option<(usize, usize)>,
    lang: Lang,
) -> String {
    let anim_part = anim.map_or_else(String::new, |(cur, total)| match lang {
        Lang::En | Lang::De => format!(" • Frame {cur}/{total}"),
        Lang::Ru => format!(" • Кадр {cur}/{total}"),
        Lang::Fr => format!(" • Image {cur}/{total}"),
        Lang::Es => format!(" • Fotog. {cur}/{total}"),
        Lang::PtBr => format!(" • Quadro {cur}/{total}"),
        Lang::ZhCn => format!(" • 第 {cur}/{total} 帧"),
        Lang::Ja => format!(" • フレーム {cur}/{total}"),
    });
    match lang {
        Lang::En | Lang::Fr | Lang::Es | Lang::PtBr => {
            format!("{fmt_label} • {w}×{h} • {zoom_label} • Rot. {rot_deg}°{anim_part}")
        }
        Lang::Ru => format!("{fmt_label} • {w}×{h} • {zoom_label} • Поворот {rot_deg}°{anim_part}"),
        Lang::De => format!("{fmt_label} • {w}×{h} • {zoom_label} • Dreh. {rot_deg}°{anim_part}"),
        Lang::ZhCn => format!("{fmt_label} • {w}×{h} • {zoom_label} • 旋转 {rot_deg}°{anim_part}"),
        Lang::Ja => format!("{fmt_label} • {w}×{h} • {zoom_label} • 回転 {rot_deg}°{anim_part}"),
    }
}

#[must_use]
pub fn format_pdf_status(cur_one_based: u32, cnt: u32, zoom: u32, lang: Lang) -> String {
    match lang {
        Lang::En | Lang::Fr => format!("PDF (WinRT) • Page {cur_one_based}/{cnt} • {zoom}%"),
        Lang::Ru => format!("PDF (WinRT) • Стр. {cur_one_based}/{cnt} • {zoom}%"),
        Lang::De => format!("PDF (WinRT) • Seite {cur_one_based}/{cnt} • {zoom}%"),
        Lang::Es | Lang::PtBr => format!("PDF (WinRT) • Pág. {cur_one_based}/{cnt} • {zoom}%"),
        Lang::ZhCn => format!("PDF (WinRT) • 第 {cur_one_based}/{cnt} 页 • {zoom}%"),
        Lang::Ja => format!("PDF (WinRT) • ページ {cur_one_based}/{cnt} • {zoom}%"),
    }
}

#[must_use]
pub fn format_pptx_status(cur_one_based: usize, cnt: usize, lang: Lang) -> String {
    match lang {
        Lang::En | Lang::PtBr => format!("PPTX • Slide {cur_one_based}/{cnt}"),
        Lang::Ru => format!("PPTX • Слайд {cur_one_based}/{cnt}"),
        Lang::De => format!("PPTX • Folie {cur_one_based}/{cnt}"),
        Lang::Fr => format!("PPTX • Diapo {cur_one_based}/{cnt}"),
        Lang::Es => format!("PPTX • Diap. {cur_one_based}/{cnt}"),
        Lang::ZhCn => format!("PPTX • 幻灯片 {cur_one_based}/{cnt}"),
        Lang::Ja => format!("PPTX • スライド {cur_one_based}/{cnt}"),
    }
}

#[must_use]
pub fn format_docx_status(imgs: usize, line: usize, col: usize, lang: Lang) -> String {
    match lang {
        Lang::En => format!("DOCX • Images: {imgs} • Ln {line}, Col {col}"),
        Lang::Ru => format!("DOCX • Рисунков: {imgs} • Стр {line}, Стб {col}"),
        Lang::De => format!("DOCX • Bilder: {imgs} • Zl {line}, Sp {col}"),
        Lang::Fr => format!("DOCX • Images : {imgs} • Lig {line}, Col {col}"),
        Lang::Es => format!("DOCX • Imágenes: {imgs} • Lín {line}, Col {col}"),
        Lang::PtBr => format!("DOCX • Imagens: {imgs} • Lin {line}, Col {col}"),
        Lang::ZhCn => format!("DOCX • 图像：{imgs} • 第 {line} 行，第 {col} 列"),
        Lang::Ja => format!("DOCX • 画像: {imgs} • {line}行 {col}列"),
    }
}

#[must_use]
pub fn format_text_status(
    enc: &str,
    eol: &str,
    line: usize,
    col: usize,
    zoom_pct: u32,
    dirty: bool,
    lang: Lang,
) -> String {
    let dirty_mark = if dirty {
        match lang {
            Lang::En => " • MODIFIED*",
            Lang::Ru => " • ИЗМЕНЁН*",
            Lang::De => " • GEÄNDERT*",
            Lang::Fr => " • MODIFIÉ*",
            Lang::Es => " • MODIFICADO*",
            Lang::PtBr => " • ALTERADO*",
            Lang::ZhCn => " • 已修改*",
            Lang::Ja => " • 変更あり*",
        }
    } else {
        ""
    };
    match lang {
        Lang::En => format!("{enc} • {eol} • Ln {line}, Col {col} • {zoom_pct}%{dirty_mark}"),
        Lang::Ru => format!("{enc} • {eol} • Стр {line}, Стб {col} • {zoom_pct}%{dirty_mark}"),
        Lang::De => format!("{enc} • {eol} • Zl {line}, Sp {col} • {zoom_pct}%{dirty_mark}"),
        Lang::Fr => format!("{enc} • {eol} • Lig {line}, Col {col} • {zoom_pct}%{dirty_mark}"),
        Lang::Es => format!("{enc} • {eol} • Lín {line}, Col {col} • {zoom_pct}%{dirty_mark}"),
        Lang::PtBr => format!("{enc} • {eol} • Lin {line}, Col {col} • {zoom_pct}%{dirty_mark}"),
        Lang::ZhCn => {
            format!("{enc} • {eol} • 第 {line} 行，第 {col} 列 • {zoom_pct}%{dirty_mark}")
        }
        Lang::Ja => format!("{enc} • {eol} • {line}行 {col}列 • {zoom_pct}%{dirty_mark}"),
    }
}
